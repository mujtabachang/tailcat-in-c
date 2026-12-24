// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/ls_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/sftp_server.hpp"
#include "tailcat/socket_bridge.hpp"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
constexpr auto kTimeout = 30s;

struct Entry {
  std::string name;
  std::uint32_t mode = 0;
  std::uint64_t size = 0;
  std::int64_t mtime = 0;
  bool directory = false;
};

struct Listing {
  std::vector<Entry> entries;
  std::string error;
  std::atomic<bool> done{false};
};

Entry to_entry(const sftp_attributes_struct& attributes, std::string name) {
  Entry out;
  out.name = std::move(name);
  out.mode = attributes.permissions;
  out.size = attributes.size;
  out.mtime = static_cast<std::int64_t>(attributes.mtime);
  out.directory = attributes.type == SSH_FILEXFER_TYPE_DIRECTORY;
  return out;
}

using Attributes = std::unique_ptr<sftp_attributes_struct, decltype(&sftp_attributes_free)>;

void check_sftp(bool ok, sftp_session sftp, const std::string& path) {
  if (ok) return;
  std::string reason = "SFTP request failed";
  switch (sftp_get_error(sftp)) {
    case SSH_FX_NO_SUCH_FILE: reason = "no such file or directory"; break;
    case SSH_FX_PERMISSION_DENIED: reason = "permission denied"; break;
    default: break;
  }
  throw std::runtime_error(path + ": " + reason);
}

std::vector<Entry> list(ssh_session session, NativeSocket fd, bool& fd_owned,
                        const std::string& path) {
  const auto check = [&](bool ok, const char* what) {
    if (!ok) throw std::runtime_error(std::string(what) + ": " + ssh_get_error(session));
  };
  bool process_config = false;
  long timeout = std::chrono::seconds(kTimeout).count();
  auto native = static_cast<socket_t>(fd);
  check(ssh_options_set(session, SSH_OPTIONS_HOST, "tailcat") == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &process_config) == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_FD, &native) == SSH_OK,
        "configuring SSH");
  fd_owned = true;
  check(ssh_connect(session) == SSH_OK, "SSH handshake");
  // WireGuard already authenticated the server by the node key in its address,
  // so the SSH host key adds nothing and is not checked.
  auto auth = ssh_userauth_none(session, nullptr);
  if (auth == SSH_AUTH_DENIED) auth = ssh_userauth_publickey_auto(session, nullptr, nullptr);
  check(auth == SSH_AUTH_SUCCESS, "SSH authentication");

  const std::unique_ptr<sftp_session_struct, decltype(&sftp_free)> sftp(sftp_new(session),
                                                                        &sftp_free);
  check(sftp != nullptr && sftp_init(sftp.get()) == SSH_OK, "opening SFTP session");

  const Attributes target(sftp_stat(sftp.get(), path.c_str()), &sftp_attributes_free);
  check_sftp(target != nullptr, sftp.get(), path);
  if (target->type != SSH_FILEXFER_TYPE_DIRECTORY) {
    return {to_entry(*target, path.rfind("./", 0) == 0 ? path.substr(2U) : path)};
  }
  const std::unique_ptr<sftp_dir_struct, decltype(&sftp_closedir)> dir(
      sftp_opendir(sftp.get(), path.c_str()), &sftp_closedir);
  check_sftp(dir != nullptr, sftp.get(), path);
  std::vector<Entry> out;
  for (;;) {
    const Attributes entry(sftp_readdir(sftp.get(), dir.get()), &sftp_attributes_free);
    if (!entry) break;
    const std::string name = entry->name == nullptr ? "" : entry->name;
    if (name != "." && name != "..") out.push_back(to_entry(*entry, name));
  }
  check_sftp(sftp_dir_eof(dir.get()) != 0, sftp.get(), path);
  std::sort(out.begin(), out.end(),
            [](const Entry& a, const Entry& b) { return a.name < b.name; });
  return out;
}

void list_worker(NativeSocket fd, const std::string& path, Listing& result) noexcept {
  bool fd_owned = false;
  ssh_session session = ssh_new();
  try {
    if (session == nullptr) throw std::runtime_error("failed to allocate SSH session");
    result.entries = list(session, fd, fd_owned, path);
  } catch (const std::exception& e) {
    result.error = e.what();
  }
  if (session != nullptr) {
    ssh_disconnect(session);
    ssh_free(session);
  }
  if (!fd_owned) close_native_socket(fd);
  result.done.store(true, std::memory_order_release);
}

void print_entry(const Entry& entry, bool long_format) {
  const auto name = printable_file_name(entry.name) + (entry.directory ? "/" : "");
  if (!long_format) {
    std::cout << name << '\n';
    return;
  }
  std::array<char, 64> size{};
  (void)std::snprintf(size.data(), size.size(), "%12llu",
                      static_cast<unsigned long long>(entry.size));
  std::cout << listing_permissions(entry.mode) << ' ' << size.data() << ' ' << listing_time(entry.mtime) << ' ' << name
            << '\n';
}

}  // namespace

std::pair<std::string, std::string> split_ls_target(std::string_view target) {
  const auto colon = target.find(':');
  std::string path;
  if (colon != std::string_view::npos) path = target.substr(colon + 1U);
  if (path.empty()) path = ".";
  return {std::string(target.substr(0U, colon)), std::move(path)};
}

std::string printable_file_name(std::string_view name) {
  std::string out(name);
  std::replace_if(out.begin(), out.end(), [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return u < 0x20U || u == 0x7fU;
  }, '?');
  return out;
}

int run_ls_command(const std::vector<std::string>& args, bool verbose,
                   std::string_view key_name) {
  bool long_format = false;
  std::string target;
  for (const auto& arg : args) {
    if (arg == "-l") {
      long_format = true;
    } else if (arg.empty() || arg[0] == '-' || !target.empty()) {
      throw std::invalid_argument("usage: tailcat ls [-l] <tc-address|dns-name>[:PATH]");
    } else {
      target = arg;
    }
  }
  if (target.empty()) {
    throw std::invalid_argument("usage: tailcat ls [-l] <tc-address|dns-name>[:PATH]");
  }
  const auto [address, path] = split_ls_target(target);
  auto info = parse_tailcat_addr(resolve_tailcat_address_argument(address).address);
  const auto region = resolve_region(info);
  const auto identity = runtime_identity(std::string(key_name));
  if (verbose) {
    std::cerr << "# connecting through DERP region " << region.region_id << '\n';
  }

  const auto deadline = std::chrono::steady_clock::now() + kTimeout;
  const auto node = primary_derp_node(region);
  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, identity, direct_options(node, verbose));
  TailcatClientDataPlane data(paths, identity, std::move(info));
  data.connect(15s);
  auto stream = data.dial(22U);
  while (!stream->connected()) {
    if (stream->failed()) throw std::runtime_error("TCP connect failed: " + stream->error());
    if (std::chrono::steady_clock::now() >= deadline) {
      throw std::runtime_error("timed out connecting to the file service");
    }
    (void)data.pump_for(20ms);
  }

  Listing result;
  std::string transport_error;
  SocketBridge bridge(stream);
  std::thread worker(list_worker, bridge.release_peer(), path, std::ref(result));
  while (!result.done.load(std::memory_order_acquire)) {
    if (!transport_error.empty()) {  // Closing the bridge makes the worker stop.
      std::this_thread::sleep_for(5ms);
      continue;
    }
    try {
      (void)data.pump_for(5ms);
      bridge.pump();
      if (std::chrono::steady_clock::now() >= deadline) {
        throw std::runtime_error("timed out listing files");
      }
    } catch (const std::exception& e) {
      // Not an error if the worker finished and closed its end meanwhile.
      transport_error = e.what();
      bridge.close();
    }
  }
  worker.join();
  if (!result.error.empty()) {
    throw std::runtime_error(transport_error.empty() ? result.error : transport_error);
  }
  for (const auto& entry : result.entries) print_entry(entry, long_format);
  return 0;
}

}  // namespace tailcat
