// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/cli.hpp"
#include "tailcat/address_resolver.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/bounded_io.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/crypto.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/extra_commands.hpp"
#include "tailcat/forward_command.hpp"
#include "tailcat/perf_command.hpp"
#include "tailcat/ping_command.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/serve_command.hpp"
#include "tailcat/ssh_command.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef TAILCAT_VERSION
#define TAILCAT_VERSION "0.1.0"
#endif

namespace tailcat {
namespace {

using namespace std::chrono_literals;
constexpr std::string_view kVersion = TAILCAT_VERSION;

bool is_help(std::string_view arg) { return arg == "-h" || arg == "--help"; }
bool is_version(std::string_view arg) {
  return arg == "-V" || arg == "--version" || arg == "version";
}

std::string key_hex(const Key32& key) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (const auto b : key) out << std::setw(2) << static_cast<unsigned>(b);
  return out.str();
}

std::uint16_t parse_port(std::string_view text) {
  if (text.empty()) throw std::invalid_argument("empty port number");
  std::size_t consumed = 0;
  const auto value = std::stoul(std::string(text), &consumed, 10);
  if (consumed != text.size() || value == 0 || value > 65535U) {
    throw std::invalid_argument("invalid port: " + std::string(text));
  }
  return static_cast<std::uint16_t>(value);
}

int run_parse(const std::vector<std::string>& args) {
  if (args.size() != 1U) {
    throw std::invalid_argument("parse requires one <tc-address>");
  }
  const auto info = parse_tailcat_addr(args[0]);
  std::cout << "serverPublic=" << key_hex(info.server_public) << '\n';
  if (info.server_disco_public) {
    std::cout << "serverDiscoPublic=" << key_hex(*info.server_disco_public)
              << '\n';
  }
  std::cout << "presharedKey=" << (info.preshared_key ? "present" : "absent")
            << '\n';
  std::cout << "regionID=" << info.region_id << '\n';
  std::cout << "embeddedRegions=" << info.regions.size() << '\n';
  return 0;
}

int run_client(std::string_view address_argument,
               const std::vector<std::string>& args, bool verbose,
               const std::string& key_name) {
  if (args.size() > 1U) {
    throw std::invalid_argument(
        "connect accepts at most one TCP port or IP:PORT argument");
  }
  prepare_binary_stdio();
  std::uint16_t port = 1U;
  std::optional<ExitNodeTarget> through_exit_node;
  if (!args.empty()) {
    if (args[0].find(':') == std::string::npos) {
      port = parse_port(args[0]);
    } else {
      through_exit_node = parse_exit_node_target(args[0]);
      if (!through_exit_node) throw std::invalid_argument("invalid IP:PORT: " + args[0]);
    }
  }
  const auto resolved = resolve_tailcat_address_argument(address_argument);
  auto info = parse_tailcat_addr(resolved.address);
  const auto region = resolve_region(info);
  const auto node = primary_derp_node(region);
  const auto identity = runtime_identity(key_name);

  if (verbose) {
    if (resolved.via_dns) {
      std::cerr << "# resolved " << resolved.dns_name << " via tailcat= TXT\n";
    }
    std::cerr << "# connecting through DERP region " << region.region_id
              << " (" << region.region_code << ")\n";
  }

  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, identity, direct_options(node, verbose));
  TailcatClientDataPlane data(paths, identity, std::move(info));
  data.connect(15s);
  auto stream = through_exit_node ? data.dial(through_exit_node->address, through_exit_node->port)
                                  : data.dial(port);

  const auto connect_deadline = std::chrono::steady_clock::now() + 15s;
  while (!stream->connected()) {
    if (stream->failed()) {
      throw std::runtime_error("TCP connect failed: " + stream->error());
    }
    if (std::chrono::steady_clock::now() >= connect_deadline) {
      throw std::runtime_error("timed out establishing Tailcat TCP stream");
    }
    (void)data.pump_for(20ms);
  }

  BackgroundReader input(read_stdin_some);
  // Stdout gets its own thread because the program reading it may be blocked
  // writing to our stdin, which only this loop drains.
  BackgroundWriter output(write_stdout_all);
  const auto check_output = [&output] {
    if (const auto error = output.error(); !error.empty()) {
      throw std::runtime_error(error);
    }
  };
  std::vector<std::uint8_t> pending;
  std::size_t pending_offset = 0U;
  bool write_shutdown = false;

  for (;;) {
    (void)data.pump_for(20ms);
    check_output();
    if (stream->failed()) {
      throw std::runtime_error("Tailcat TCP stream failed: " + stream->error());
    }

    output.write(stream->read_available(output.room()));

    if (pending_offset == pending.size()) {
      if (const auto error = input.error(); !error.empty()) {
        throw std::runtime_error(error);
      }
      pending = input.take();
      pending_offset = 0U;
      if (pending.empty() && input.finished() && !write_shutdown) {
        stream->shutdown_write();
        write_shutdown = true;
      }
    }

    if (pending_offset < pending.size()) {
      const std::span<const std::uint8_t> remaining(
          pending.data() + pending_offset, pending.size() - pending_offset);
      pending_offset += stream->write(remaining);
    }

    if (stream->eof() && stream->buffered() == 0U) {
      stream->close();
      const auto drain_deadline = std::chrono::steady_clock::now() + 250ms;
      while (std::chrono::steady_clock::now() < drain_deadline) {
        (void)data.pump_for(10ms);
      }
      while (!output.drained()) {
        check_output();
        (void)input.take();  // Nobody is left to receive it.
        std::this_thread::sleep_for(10ms);
      }
      return 0;
    }
  }
}

// Which arguments after a command can be options of tailcat itself: for commands
// that pass arguments on to other programs, only those before the first operand.
bool passes_arguments_on(std::string_view command) {
  return command == "ssh" || command == "cp" || command == "socks";
}

bool takes_value(std::string_view option) {
  return option == "-p" || option == "--port" || option == "-P" || option == "-i" ||
         option == "--listen";
}

}  // namespace

CommandLine parse_command_line(int argc, char** argv) {
  const std::vector<std::string> args(argv + std::min(argc, 1), argv + argc);
  CommandLine out;
  bool own = true;  // Whether options of tailcat itself can still follow.
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (own) {
      if (arg == "--") {
        own = false;
      } else if (is_help(arg)) {
        out.show_help = true;
        continue;
      } else if (const auto verbose = take_switch(arg, "--verbose")) {
        out.verbose = *verbose;
        continue;
      } else if (const auto json = take_switch(arg, "--json")) {
        out.json = *json;
        continue;
      } else if (const auto key = take_option(args, i, "--key")) {
        out.key_path = *key;
        continue;
      } else if (const auto url = take_option(args, i, "--derpmap-url")) {
        out.derp_map_url = *url;
        continue;
      } else if (const auto list = take_option(args, i, "--serve")) {
        out.serve_list = *list;
        continue;
      } else if (out.command.empty()) {
        if (is_version(arg)) {
          out.show_version = true;
          continue;
        }
        if (arg == "-v") {
          out.verbose = true;
          continue;
        }
        if (!arg.empty() && arg[0] != '-') {
          out.command = arg;
          continue;
        }
      } else if (passes_arguments_on(out.command)) {
        if (arg.empty() || arg[0] != '-') {
          own = false;
        } else if (takes_value(arg) && i + 1U < args.size()) {
          out.args.push_back(arg);
          out.args.push_back(args[++i]);
          continue;
        }
      }
    }
    out.args.push_back(arg);
  }
  return out;
}

std::string usage() {
  std::ostringstream out;
  out << "tailcat " << kVersion << " (native C++20)\n\n"
      << "Usage:\n"
      << "  tailcat [options]                         Listen for a pipe connection\n"
      << "  tailcat --serve=LIST                      The same as serve LIST\n"
      << "  tailcat <tc-address|dns-name> [PORT|IP:PORT]\n"
      << "                                             Connect to a peer, or to IP through an\n"
      << "                                             exit node\n"
      << "  tailcat serve [serve-options] (ssh|no-auth-ssh|files|exit-node|perf|all|PORTS|\n"
      << "                PORT:TARGET|SOCKET)...       Serve SSH, files, local ports, the whole\n"
      << "                                             network of this computer, and/or perf\n"
      << "  tailcat serve [serve-options] [PORTS]... -- COMMAND [ARGUMENTS]\n"
      << "                                             Run COMMAND for each connection to any\n"
      << "                                             other port; with ssh or no-auth-ssh, let\n"
      << "                                             SSH sessions run nothing but COMMAND\n"
      << "  tailcat ssh [-p PORT|IP|IP:PORT] [-i FILE] [--skip-dns-safety-check]\n"
      << "              [user@]<tc-address|dns-name> [command ...]\n"
      << "                                             Run system OpenSSH through Tailcat\n"
      << "  tailcat cp [scp options] SOURCE DEST      Copy with system scp through Tailcat\n"
      << "  tailcat forward [--bind=ADDR] [--open-browser] DEST [LOCAL:]REMOTE[/udp]...\n"
      << "                                             Forward local ports through Tailcat;\n"
      << "                                             REMOTE is PORT, or IP:PORT with LOCAL\n"
      << "  tailcat browse DEST [PORT]                Open a forwarded HTTP service\n"
      << "  tailcat resolve <tc-address>              Embed the current DERP region\n"
      << "  tailcat genkey --key=NAME|PATH [options] Generate persistent identity\n"
      << "  tailcat genkey --client --key=NAME|PATH   Generate client identity\n"
      << "  tailcat genkey --list                     List named saved identities\n"
      << "  tailcat genkey --delete --key=NAME|PATH   Delete a saved identity\n"
      << "  tailcat printpub                          Print selected client public key\n"
      << "  tailcat recv [--accept-dirs] [serve-options] [DIR]\n"
      << "                                             Receive files into a write-only drop box\n"
      << "  tailcat ls [-l] <tc-address|dns-name>[:PATH]\n"
      << "                                             List files on a server\n"
      << "  tailcat socks [--listen=ADDRESS] [<tc-address|dns-name>] [COMMAND [ARGUMENTS]]\n"
      << "                                             Run a SOCKS5 proxy to one server or, with\n"
      << "                                             their addresses as hostnames, to any; with\n"
      << "                                             COMMAND, only for that command\n"
      << "  tailcat ping [--until-direct] [--timeout=10s] <tc-address|dns-name>\n"
      << "                                             Measure the way to a server\n"
      << "  tailcat perf [perf-options] <tc-address|dns-name>\n"
      << "                                             Measure the throughput to a server that runs\n"
      << "                                             \"tailcat serve perf\", over a direct path\n"
      << "  tailcat parse <tc-address>                Decode a tailcat address\n\n"
      << "Served ports, also as lists such as 80,443:\n"
      << "  8080, 8000-8010, all         TCP ports of this computer; add /udp for UDP\n"
      << "  PORT:TARGET                  TARGET is a port, HOST:PORT, or Unix socket path\n"
      << "  /PATH or unix:PATH           Unix socket for all ports not served otherwise\n\n"
      << "Serve options:\n"
      << "  --allow=NODEKEY,...          Allow only these authenticated Tailcat peers\n"
      << "  --psk=true|false             Include/omit the WireGuard PSK\n"
      << "  --ssh-authorized-keys=SRC    SSH key file, literal key, or alice@github\n"
      << "                               (required for the 'ssh' service)\n"
      << "  --files=DIR[:MODE]           Serve DIR over SFTP; MODE is ro (default), rw,\n"
      << "                               wo (flat drop box), or wo+ (drop box with\n"
      << "                               directories)\n"
      << "  --full-address               Print a longer address that names the relay itself,\n"
      << "                               so that clients need no relay list\n"
      << "  --qr                         Also show the address as a QR code\n"
      << "  --log                        Log each client and connection to standard error\n\n"
      << "Perf options:\n"
      << "  --udp                        Test UDP instead of TCP\n"
      << "  --reverse, --bidir           Let the server send, or both at once\n"
      << "  --time=10s, --bytes=N        How long to send, or how much per stream; N as in 1.5G\n"
      << "  --bitrate=N                  Bits per second per stream (1M for UDP, no limit for TCP);\n"
      << "                               0 is as fast as possible\n"
      << "  --parallel=1                 How many streams\n"
      << "  --length=N                   Bytes per TCP write (128 KiB) or UDP datagram (1232)\n"
      << "  --interval=1s                How often to show the progress; 0 is never\n"
      << "  --timeout=10s                How long to look for a direct path\n"
      << "  --via-derp                   Also test through a relay, if it is your own\n\n"
      << "Options:\n"
      << "  -h, --help       Show this help\n"
      << "  -V, --version    Show version\n"
      << "  -v, --verbose    Enable diagnostic logging\n"
      << "  --key=NAME       Load $CONFIG/tailcat/keys/NAME.private.json\n"
      << "  --key=PATH       Load an explicit persisted Tailcat identity\n"
      << "  --key=new        Force an ephemeral identity\n"
      << "  --json           As a server, write the address to standard output as JSON; with perf,\n"
      << "                   the results\n"
      << "  --derpmap-url=URL\n"
      << "                   Use another relay list, as with TAILCAT_DERPMAP_URL\n";
  return out.str();
}

int run(const CommandLine& cli) {
  initialize_crypto();
  if (cli.show_version) {
    std::cout << "tailcat " << kVersion << " (" << platform_name() << ")\n";
    return 0;
  }
  if (cli.show_help) {
    std::cout << usage();
    return 0;
  }

  if (!cli.derp_map_url.empty()) set_derp_map_url(cli.derp_map_url);

  const ServerOptions server{cli.verbose, cli.key_path, cli.json, cli.serve_list};
  if (cli.command.empty() || cli.command == "serve") return run_serve_command(cli.args, server);
  if (cli.command == "recv") return run_recv_command(cli.args, server);
  if (!cli.serve_list.empty()) {
    throw std::invalid_argument("--serve starts a server and cannot be used with " + cli.command);
  }
  if (cli.command == "parse") return run_parse(cli.args);
  if (cli.command == "ping") return run_ping_command(cli.args, cli.verbose, cli.key_path);
  if (cli.command == "perf") {
    return run_perf_command(cli.args, cli.verbose, cli.json, cli.key_path);
  }
  if (cli.command == "forward") {
    return run_forward_command(cli.args, cli.verbose, cli.key_path);
  }
  if (cli.command == "ssh") {
    return run_ssh_command(cli.args, cli.verbose, cli.key_path);
  }
  if (cli.command.rfind("tc", 0) == 0 || cli.command.find('.') != std::string::npos) {
    return run_client(cli.command, cli.args, cli.verbose, cli.key_path);
  }
  if (const auto extra =
          run_extra_command(cli.command, cli.args, cli.verbose, cli.key_path)) {
    return *extra;
  }

  std::cerr << "tailcat: unknown command or address: " << cli.command << "\n\n"
            << usage();
  return 2;
}

}  // namespace tailcat
