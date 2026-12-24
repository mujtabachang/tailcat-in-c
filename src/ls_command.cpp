// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/ls_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/sftp_server.hpp"
#include "tailcat/tunnel_ssh.hpp"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

struct Entry {
  std::string name;
  std::uint32_t mode = 0;
  std::uint64_t size = 0;
  std::int64_t mtime = 0;
  bool directory = false;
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

std::vector<Entry> list(ssh_session session, const std::string& path) {
  const auto check = [&](bool ok, const char* what) {
    if (!ok) throw std::runtime_error(std::string(what) + ": " + ssh_get_error(session));
  };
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
  TunnelSshOptions options;
  options.server = parse_tailcat_addr(resolve_tailcat_address_argument(address).address);
  options.identity = runtime_identity(std::string(key_name));
  options.verbose = verbose;
  std::vector<Entry> entries;
  run_tunnel_ssh(std::move(options),
                 [&, &path = path](ssh_session session) { entries = list(session, path); });
  for (const auto& entry : entries) print_entry(entry, long_format);
  return 0;
}

}  // namespace tailcat
