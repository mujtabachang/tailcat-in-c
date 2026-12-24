// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/ssh_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/tunnel_ssh.hpp"

#include <libssh/libssh.h>
#include <sodium.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <process.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <unistd.h>
#else
#include <limits.h>
#include <unistd.h>
#endif

namespace tailcat {
namespace {

std::string current_executable_path() {
#ifdef _WIN32
  std::vector<char> buffer(32768U, '\0');
  const auto length = GetModuleFileNameA(nullptr, buffer.data(),
                                         static_cast<DWORD>(buffer.size()));
  if (length == 0U || static_cast<std::size_t>(length) >= buffer.size()) {
    throw std::runtime_error("GetModuleFileName failed");
  }
  return std::string(buffer.data(), static_cast<std::size_t>(length));
#elif defined(__APPLE__)
  std::uint32_t size = 0;
  (void)_NSGetExecutablePath(nullptr, &size);
  std::vector<char> buffer(static_cast<std::size_t>(size) + 1U, '\0');
  if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
    throw std::runtime_error("_NSGetExecutablePath failed");
  }
  return std::string(buffer.data());
#else
  std::array<char, PATH_MAX + 1> buffer{};
  const auto length = readlink("/proc/self/exe", buffer.data(), PATH_MAX);
  if (length < 0) {
    throw std::runtime_error(std::string("readlink(/proc/self/exe): ") +
                             std::strerror(errno));
  }
  buffer[static_cast<std::size_t>(length)] = '\0';
  return std::string(buffer.data(), static_cast<std::size_t>(length));
#endif
}

bool has_control(std::string_view value) {
  for (const char c : value) {
    if (c == '\0' || c == '\r' || c == '\n') return true;
  }
  return false;
}

std::string unix_shell_quote(std::string_view value) {
  if (has_control(value)) {
    throw std::invalid_argument(
        "ProxyCommand argument contains a control character");
  }
  std::string escaped;
  escaped.reserve(value.size() + 8U);
  escaped.push_back('\'');
  for (const char c : value) {
    if (c == '%') {
      escaped += "%%";
    } else if (c == '\'') {
      escaped += "'\"'\"'";
    } else {
      escaped.push_back(c);
    }
  }
  escaped.push_back('\'');
  return escaped;
}

#ifdef _WIN32
std::string windows_arg_quote(std::string_view value) {
  if (has_control(value) ||
      value.find_first_of("\"%!") != std::string_view::npos) {
    throw std::invalid_argument("ProxyCommand argument is unsafe for cmd.exe");
  }
  std::string out;
  out.push_back('"');
  std::size_t slash_run = 0U;
  for (const char c : value) {
    if (c == '\\') {
      ++slash_run;
      out.push_back(c);
    } else {
      slash_run = 0U;
      out.push_back(c);
    }
  }
  out.append(slash_run, '\\');
  out.push_back('"');
  return out;
}
#endif

struct ParsedSshArgs {
  std::string port = "22";
  std::string identity_file;
  std::string destination;
  bool check_dns_name = true;
  std::vector<std::string> ssh_tail;
};

ParsedSshArgs parse_ssh_args(const std::vector<std::string>& args) {
  ParsedSshArgs out;
  bool options = true;
  std::size_t i = 0U;
  for (; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (options && arg == "--") {
      options = false;
      continue;
    }
    if (options && (arg == "-p" || arg == "--port")) {
      if (++i >= args.size()) {
        throw std::invalid_argument(arg + " requires a value");
      }
      out.port = args[i];
      continue;
    }
    if (options && arg.rfind("-p", 0) == 0 && arg.size() > 2U) {
      out.port = arg.substr(2U);
      continue;
    }
    if (options && arg.rfind("--port=", 0) == 0) {
      out.port = arg.substr(7U);
      continue;
    }
    if (options && arg == "-i") {
      if (++i >= args.size()) throw std::invalid_argument("-i requires a file");
      out.identity_file = args[i];
      continue;
    }
    if (options && arg.rfind("-i", 0) == 0) {
      out.identity_file = arg.substr(2U);
      continue;
    }
    if (options && arg == "--skip-dns-safety-check") {
      out.check_dns_name = false;
      continue;
    }
    out.destination = arg;
    ++i;
    break;
  }
  if (out.destination.empty()) {
    throw std::invalid_argument("ssh requires [user@]<tc-address|dns-name>");
  }
  out.port = parse_ssh_port(out.port);
  out.ssh_tail.assign(args.begin() + static_cast<std::ptrdiff_t>(i), args.end());
  return out;
}

// Offers this key only, and not also those of ssh-agent.
void add_identity(std::vector<std::string>& args, const std::string& file) {
  if (!file.empty()) args.insert(args.end(), {"-i", file, "-o", "IdentitiesOnly yes"});
}

int exec_program(std::string_view program, const std::vector<std::string>& args) {
#ifdef _WIN32
  std::vector<const char*> argv;
  argv.reserve(args.size() + 1U);
  for (const auto& arg : args) argv.push_back(arg.c_str());
  argv.push_back(nullptr);
  const auto rc = _spawnvp(_P_WAIT, std::string(program).c_str(), argv.data());
  if (rc == -1) {
    throw std::runtime_error("failed to run " + std::string(program) +
                             ": " + std::strerror(errno));
  }
  return static_cast<int>(rc);
#else
  std::vector<char*> argv;
  argv.reserve(args.size() + 1U);
  for (const auto& arg : args) {
    argv.push_back(const_cast<char*>(arg.c_str()));
  }
  argv.push_back(nullptr);
  execvp(std::string(program).c_str(), argv.data());
  throw std::runtime_error("failed to exec " + std::string(program) +
                           ": " + std::strerror(errno));
#endif
}

struct RemoteSpec {
  std::string user;
  std::string host;  // An address or a DNS name.
  std::string path;
};

std::optional<RemoteSpec> parse_tailcat_remote(std::string_view operand) {
  const auto colon = operand.find(':');
  // As for scp, "./a:b" is a file here, and "C:/a" as well.
  if (colon == std::string_view::npos || colon <= 1U ||
      operand.substr(0U, colon).find_first_of("/\\") != std::string_view::npos) {
    return std::nullopt;
  }
  std::string host(operand.substr(0U, colon));
  RemoteSpec out;
  const auto at = host.find('@');
  if (at != std::string::npos) {
    out.user = host.substr(0U, at);
    host.erase(0U, at + 1U);
  }
  out.host = std::move(host);
  out.path = std::string(operand.substr(colon + 1U));
  return out;
}

// OpenSSH 8.7 added "scp -s" to select SFTP, the only protocol the files
// service speaks, and 9.0 made it the default. Older clients can still use the
// legacy protocol against a server that offers a shell.
bool scp_supports_sftp_flag() {
#ifdef _WIN32
  FILE* pipe = _popen("scp -s -- 2>&1", "r");
#else
  FILE* pipe = popen("scp -s -- 2>&1", "r");
#endif
  if (pipe == nullptr) return false;
  std::string output;
  std::array<char, 1024> buffer{};
  while (const auto n = std::fread(buffer.data(), 1U, buffer.size(), pipe)) {
    output.append(buffer.data(), n);
  }
#ifdef _WIN32
  (void)_pclose(pipe);
#else
  (void)pclose(pipe);
#endif
  for (const char* message : {"unknown option -- s", "illegal option -- s",
                              "invalid option -- s"}) {
    if (output.find(message) != std::string::npos) return false;
  }
  return true;
}

std::vector<std::string> ssh_transport_options(const std::string& proxy) {
  return {
      "-o", "UpdateHostKeys no",
      "-o", "StrictHostKeyChecking no",
#ifdef _WIN32
      "-o", "UserKnownHostsFile NUL",
#else
      "-o", "UserKnownHostsFile /dev/null",
#endif
      "-o", "LogLevel ERROR",
      "-o", "ProxyCommand=" + proxy,
  };
}

// Whether a stranger can log in: somebody with a new key and nothing to show to the SSH
// server. Does not run anything there.
bool open_to_strangers(const std::string& address, const std::string& port,
                       const std::string& user, bool verbose) {
  TunnelSshOptions options;
  options.server = parse_tailcat_addr(address);
  options.port = port;
  options.identity = generate_node_key();
  options.timeout = std::chrono::seconds(10);
  bool open = false;
  try {
    run_tunnel_ssh(std::move(options), [&](ssh_session session) {
      open = ssh_userauth_none(session, user.empty() ? nullptr : user.c_str()) == SSH_AUTH_SUCCESS;
    });
  } catch (const std::exception& e) {
    // A server that only lets some keys in does not answer strangers. Any other problem
    // comes again with the real connection.
    if (verbose) std::cerr << "# a stranger cannot connect: " << e.what() << '\n';
  }
  return open;
}

}  // namespace

std::string parse_ssh_port(std::string_view text) {
  std::uint16_t port = 0U;
  const auto* end = text.data() + text.size();
  const auto result = std::from_chars(text.data(), end, port);
  if (result.ec == std::errc{} && result.ptr == end && port != 0U) return std::to_string(port);
  if (const auto address = parse_exit_node_address(std::string(text))) {
    return exit_node_target_text({*address, 22U});
  }
  if (const auto target = parse_exit_node_target(text)) return exit_node_target_text(*target);
  throw std::invalid_argument("invalid SSH port or IP:PORT: " + std::string(text));
}

std::string ssh_destination_host(std::string_view address) {
  std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
  if (crypto_hash_sha256(digest.data(),
                         reinterpret_cast<const unsigned char*>(address.data()),
                         static_cast<unsigned long long>(address.size())) != 0) {
    throw std::runtime_error("SHA-256 failed");
  }
  std::ostringstream out;
  out << "tailcat-" << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < 8U; ++i) {
    out << std::setw(2) << static_cast<unsigned>(digest[i]);
  }
  return out.str();
}

std::string ssh_proxy_command(std::string_view executable,
                              std::string_view address,
                              std::string_view port,
                              bool verbose,
                              std::string_view key_name) {
  std::vector<std::string> parts;
  parts.emplace_back(executable);
  if (verbose) parts.emplace_back("--verbose");
  if (!key_name.empty()) parts.emplace_back("--key=" + std::string(key_name));
  parts.emplace_back(address);
  parts.emplace_back(port);

  std::ostringstream out;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (i != 0U) out << ' ';
#ifdef _WIN32
    out << windows_arg_quote(parts[i]);
#else
    out << unix_shell_quote(parts[i]);
#endif
  }
  return out.str();
}

int run_ssh_command(const std::vector<std::string>& args, bool verbose,
                    std::string_view key_name) {
  const auto parsed = parse_ssh_args(args);

  std::string user;
  std::string address = parsed.destination;
  const auto at = address.find('@');
  if (at != std::string::npos) {
    user = address.substr(0U, at);
    address.erase(0U, at + 1U);
  }
  const auto resolved = resolve_tailcat_address_argument(address);
  address = resolved.address;
  if (resolved.via_dns && parsed.check_dns_name &&
      open_to_strangers(address, parsed.port, user, verbose)) {
    throw std::runtime_error(
        "refusing to connect to " + resolved.dns_name + ": its SSH server is open to everybody.\n\n"
        "The Tailcat address in its DNS record is public, and the server let a new key in\n"
        "without any SSH credentials. Anyone who reads that record can get a shell.\n\n"
        "If this is your server, stop it now. Start it again only with one of these:\n\n"
        "  tailcat serve --allow=<nodekey of the client> ...\n"
        "  tailcat serve --ssh-authorized-keys=<keys> ssh\n\n"
        "To connect anyway, use --skip-dns-safety-check.");
  }

  const auto proxy = ssh_proxy_command(current_executable_path(), address,
                                       parsed.port, verbose, key_name);
  std::string destination = ssh_destination_host(address);
  if (!user.empty()) destination = user + "@" + destination;

  std::vector<std::string> ssh_args = {"ssh"};
  const auto options = ssh_transport_options(proxy);
  ssh_args.insert(ssh_args.end(), options.begin(), options.end());
  add_identity(ssh_args, parsed.identity_file);
  ssh_args.push_back("--");
  ssh_args.push_back(destination);
  ssh_args.insert(ssh_args.end(), parsed.ssh_tail.begin(), parsed.ssh_tail.end());
  return exec_program("ssh", ssh_args);
}

int run_scp_command(const std::vector<std::string>& args, bool verbose,
                    std::string_view key_name) {
  if (args.size() < 2U) {
    throw std::invalid_argument("cp requires a source and destination");
  }

  std::string port = "22";
  std::string identity_file;
  std::optional<RemoteSpec> remote;
  std::string address;
  std::vector<std::string> operands;
  operands.reserve(args.size());

  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (arg == "-P") {
      if (++i >= args.size()) throw std::invalid_argument("-P requires a port");
      port = parse_ssh_port(args[i]);
      continue;
    }
    if (arg.rfind("-P", 0) == 0 && arg.size() > 2U) {
      port = parse_ssh_port(arg.substr(2U));
      continue;
    }
    if (arg == "-i") {
      if (++i >= args.size()) throw std::invalid_argument("-i requires a file");
      identity_file = args[i];
      continue;
    }
    if (arg.starts_with('-')) {  // For scp, some with a value.
      operands.push_back(arg);
      if (arg.size() == 2U && std::string_view("cDFJloSX").find(arg[1]) != std::string_view::npos &&
          i + 1U < args.size()) {
        operands.push_back(args[++i]);
      }
      continue;
    }

    const auto candidate = parse_tailcat_remote(arg);
    if (!candidate) {
      operands.push_back(arg);
      continue;
    }
    if (remote && remote->host != candidate->host) {
      throw std::invalid_argument("all remote cp paths must name the same server");
    }
    if (!remote) address = resolve_tailcat_address_argument(candidate->host).address;
    remote = *candidate;
    std::string rewritten;
    if (!candidate->user.empty()) rewritten = candidate->user + "@";
    rewritten += ssh_destination_host(address);
    rewritten.push_back(':');
    rewritten += candidate->path;
    operands.push_back(std::move(rewritten));
  }

  if (!remote) {
    throw std::invalid_argument(
        "cp requires one remote operand of the form [user@]<tc-address|dns-name>:path");
  }

  const auto proxy = ssh_proxy_command(current_executable_path(), address,
                                       port, verbose, key_name);
  std::vector<std::string> scp_args = {"scp"};
  if (scp_supports_sftp_flag()) scp_args.emplace_back("-s");
  const auto options = ssh_transport_options(proxy);
  scp_args.insert(scp_args.end(), options.begin(), options.end());
  add_identity(scp_args, identity_file);
  scp_args.insert(scp_args.end(), operands.begin(), operands.end());
  return exec_program("scp", scp_args);
}

}  // namespace tailcat
