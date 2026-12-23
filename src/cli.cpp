// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/cli.hpp"
#include "tailcat/address_resolver.hpp"
#include "tailcat/bounded_io.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/crypto.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/nearest_relay.hpp"
#include "tailcat/embedded_ssh.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/extra_commands.hpp"
#include "tailcat/forward_command.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/port_forward.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/rendezvous.hpp"
#include "tailcat/saved_key.hpp"
#include "tailcat/serve_spec.hpp"
#include "tailcat/sftp_server.hpp"
#include "tailcat/ssh_authorized_keys.hpp"
#include "tailcat/ssh_command.hpp"
#include "tailcat/udp_forward.hpp"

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
  DirectTransport paths(derp, identity, direct_options(node, verbose));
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

int run_ping(const std::vector<std::string>& args, bool verbose,
             const std::string& key_name) {
  if (args.size() != 1U) {
    throw std::invalid_argument("ping requires one <tc-address-or-dns-name>");
  }
  const auto resolved = resolve_tailcat_address_argument(args[0]);
  const auto info = parse_tailcat_addr(resolved.address);
  const auto region = resolve_region(info);
  const auto node = primary_derp_node(region);
  const auto identity = runtime_identity(key_name);
  const auto disco = derive_disco_key(identity.private_key);
  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  const auto latency = rendezvous_client(derp, identity, disco.public_key,
                                         info.server_public, 10s);
  std::cout << "pong in " << latency.count() << "ms via DERP(";
  if (!region.region_code.empty()) {
    std::cout << region.region_code;
  } else {
    std::cout << region.region_id;
  }
  std::cout << ")\n";
  if (verbose) {
    if (resolved.via_dns) {
      std::cerr << "# resolved " << resolved.dns_name << " via tailcat= TXT\n";
    }
    std::cerr << "# DERP relay " << node.host_name << '\n';
  }
  return 0;
}

struct ServerBootstrap {
  NodeKeyPair identity;
  NodeKeyPair disco;
  std::optional<Key32> psk;
  DerpRegion region;
  DerpNode node;
  ConnInfo info;
  std::string address;
  std::string saved_key_name;
  std::vector<RelayDelay> relay_delays;  // Empty if the relay was already decided.
};

ServerBootstrap make_server_bootstrap(std::optional<bool> psk_override,
                                      const std::string& requested_key) {
  ServerBootstrap out;
  bool find_nearest = true;
  std::int64_t saved_region = 0;
  std::string key_name = requested_key;
  if (key_name.empty() && saved_tailcat_key_exists("default")) key_name = "default";

  if (!key_name.empty() && key_name != "new") {
    const auto saved = load_saved_tailcat_key(key_name);
    out.identity = saved.identity;
    out.psk = saved.preshared_key;
    saved_region = saved.region_id;
    // Upstream saves -1 to look for the nearest relay at each start. Older keys
    // of ours have no region, and their addresses name the first one.
    find_nearest = saved_region < 0;
    out.saved_key_name = key_name;
    if (psk_override && !*psk_override) out.psk.reset();
    if (psk_override && *psk_override && !out.psk) {
      throw std::runtime_error(
          "saved key has no WireGuard PSK; regenerate it with PSK enabled");
    }
  } else {
    out.identity = generate_node_key();
    if (psk_override.value_or(true)) out.psk = generate_secret_key();
  }
  out.disco = derive_disco_key(out.identity.private_key);

  const auto map = fetch_derp_map();
  if (find_nearest) {
    out.relay_delays = measure_relays(map);
    out.region = nearest_derp_region(map, out.relay_delays);
  } else {
    out.region = saved_region != 0 ? region_by_id(map, saved_region) : select_derp_region(map);
  }
  out.node = primary_derp_node(out.region);
  out.info.server_public = out.identity.public_key;
  out.info.server_disco_public = out.disco.public_key;
  out.info.preshared_key = out.psk;
  out.info.region_id = out.region.region_id;
  out.address = encode_tailcat_addr(out.info);
  return out;
}

void log_server_address(const ServerBootstrap& server, bool verbose) {
  std::cerr << "# Selected bootstrap relay region " << server.region.region_id;
  if (!server.region.region_name.empty()) {
    std::cerr << ", " << server.region.region_name;
  }
  std::cerr << '\n';
  std::cerr << "# 🐈 Server listening with address: " << server.address << '\n';
  if (!server.saved_key_name.empty()) {
    std::cerr << "# using saved identity "
              << resolve_tailcat_key_path(server.saved_key_name) << '\n';
  }
  if (verbose) {
    std::cerr << "# DERP relay " << server.node.host_name << '\n';
    for (const auto& relay : server.relay_delays) {
      std::cerr << "# relay region " << relay.region_id << " answered in "
                << std::chrono::round<std::chrono::milliseconds>(relay.delay).count() << " ms\n";
    }
  }
  if (!server.psk) {
    std::cerr << "# ⚠️ WARNING: serving without a WireGuard PSK\n";
  }
}

int run_default_server(bool verbose, const std::string& key_name) {
  prepare_binary_stdio();
  auto server = make_server_bootstrap(std::nullopt, key_name);
  DerpHttpClient derp(server.node, server.identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, server.identity, direct_options(server.node, verbose));
  TailcatServerDataPlane data(paths, server.identity, server.psk);
  auto listener = data.listen(1U);
  log_server_address(server, verbose);

  std::shared_ptr<LwipTcpStream> stream;
  for (;;) {
    (void)data.pump_for(20ms);
    if (!stream) stream = listener->accept();
    if (!stream) continue;
    if (stream->failed()) {
      throw std::runtime_error("Tailcat TCP stream failed: " + stream->error());
    }

    const auto received = stream->read_available();
    if (!received.empty()) write_stdout_all(received);
    if (stream->eof()) {
      stream->close();
      listener->close();
      return 0;
    }
  }
}

std::vector<Key32> parse_allow_list(std::string_view spec) {
  if (spec.empty()) throw std::invalid_argument("--allow requires a value");
  if (spec == "none") return {};
  std::vector<Key32> keys;
  std::size_t start = 0U;
  while (start <= spec.size()) {
    const auto comma = spec.find(',', start);
    const auto end = comma == std::string_view::npos ? spec.size() : comma;
    const auto item = spec.substr(start, end - start);
    if (item.empty()) throw std::invalid_argument("--allow contains an empty key");
    keys.push_back(parse_node_public_text(item));
    if (comma == std::string_view::npos) break;
    start = comma + 1U;
  }
  return keys;
}

int run_serve(const std::vector<std::string>& args, bool verbose,
              const std::string& key_name) {
  std::optional<bool> psk_override;
  std::optional<std::vector<Key32>> allow_keys;
  std::string ssh_authorized_key_sources;
  std::optional<FileService> files;
  ServeSpec spec;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (arg == "--psk=false") {
      psk_override = false;
    } else if (arg == "--psk=true") {
      psk_override = true;
    } else if (arg == "--allow") {
      if (++i >= args.size()) throw std::invalid_argument("--allow requires a value");
      allow_keys = parse_allow_list(args[i]);
    } else if (arg.rfind("--allow=", 0) == 0) {
      allow_keys = parse_allow_list(arg.substr(8U));
    } else if (arg == "--ssh-authorized-keys") {
      if (++i >= args.size()) {
        throw std::invalid_argument("--ssh-authorized-keys requires a value");
      }
      ssh_authorized_key_sources = args[i];
    } else if (arg.rfind("--ssh-authorized-keys=", 0) == 0) {
      ssh_authorized_key_sources = arg.substr(22U);
      if (ssh_authorized_key_sources.empty()) {
        throw std::invalid_argument("--ssh-authorized-keys requires a value");
      }
    } else if (arg == "--files") {
      if (++i >= args.size()) throw std::invalid_argument("--files requires a value");
      files = parse_files_flag(args[i]);
    } else if (arg.rfind("--files=", 0) == 0) {
      files = parse_files_flag(arg.substr(8U));
    } else if (!arg.empty() && arg[0] == '-') {
      throw std::invalid_argument("unsupported serve option: " + arg);
    } else {
      add_serve_argument(spec, arg);
    }
  }
  const bool ssh_service = spec.services.contains("ssh");
  const bool no_auth_ssh_service = spec.services.contains("no-auth-ssh");
  if (spec.services.contains("files") && !files) files = parse_files_flag("");

  if (!ssh_service && !no_auth_ssh_service && !files && !spec.serves_tcp() &&
      spec.udp_targets.empty()) {
    throw std::invalid_argument(
        "serve requires ssh, no-auth-ssh, files, exit-node, or one or more ports");
  }
  for (const auto& [port, target] : spec.tcp_targets) {
    if (!target.socket_path.empty()) check_socket_target(target);
  }
  if (spec.other_ports) check_socket_target(*spec.other_ports);
  if (ssh_service && no_auth_ssh_service) {
    throw std::invalid_argument(
        "the 'ssh' and 'no-auth-ssh' services cannot be served together");
  }
  if (ssh_service && ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument("the 'ssh' service requires --ssh-authorized-keys");
  }
  if (no_auth_ssh_service && !ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument(
        "--ssh-authorized-keys cannot be used with the 'no-auth-ssh' service; use 'ssh' instead");
  }
  if (!ssh_service && !ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument(
        "--ssh-authorized-keys requires the 'ssh' service");
  }
  const bool embedded_ssh_service = ssh_service || no_auth_ssh_service || files;
  if (embedded_ssh_service) {
    if (spec.tcp_targets.contains(22U)) {
      throw std::invalid_argument(
          "cannot serve embedded SSH and forward TCP port 22 at the same time");
    }
    spec.tcp_ports.reset(22U);  // Part of "all" or of a range.
  }

  auto server = make_server_bootstrap(psk_override, key_name);
  DerpHttpClient derp(server.node, server.identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, server.identity, direct_options(server.node, verbose));
  TailcatServerDataPlane::AllowPeer allow;
  if (allow_keys) {
    const auto configured = *allow_keys;
    allow = [configured](const Key32& peer) {
      return std::find(configured.begin(), configured.end(), peer) != configured.end();
    };
  }
  TailcatServerDataPlane data(paths, server.identity, server.psk, std::move(allow));
  std::unique_ptr<EmbeddedSshServer> embedded_ssh;
  std::unique_ptr<ServedTcpPorts> forwarding;
  std::unique_ptr<ServedUdpPorts> udp_forwarding;
  std::unique_ptr<ExitNodeUdp> exit_node_udp;
  if (embedded_ssh_service) {
    EmbeddedSshOptions options;
    // Alone, the file service relies on the Tailcat address and --allow, like
    // no-auth-ssh. Alongside "ssh" it needs an authorized key too.
    options.allow_none = !ssh_service;
    options.allow_shell = ssh_service || no_auth_ssh_service;
    options.files = files;
    options.verbose = verbose;
    if (ssh_service) {
      options.authorized_key_blobs =
          load_ssh_authorized_key_blobs(ssh_authorized_key_sources);
    }
    embedded_ssh =
        std::make_unique<EmbeddedSshServer>(data, std::move(options));
  }
  if (spec.serves_tcp()) {
    const auto own = data.local_address();
    forwarding = std::make_unique<ServedTcpPorts>(
        data.listen_where([&spec, own](const Ip6Address& address, std::uint16_t port) {
          return address == own ? spec.serves_tcp(port) : spec.exit_node();
        }),
        [&spec, own](const Ip6Address& address, std::uint16_t port) {
          return address == own ? spec.tcp_target(port)
                                : HostTarget{exit_node_address_text(address), port, {}};
        },
        verbose);
  }
  if (spec.exit_node()) exit_node_udp = std::make_unique<ExitNodeUdp>();
  if (!spec.udp_targets.empty()) {
    udp_forwarding = std::make_unique<ServedUdpPorts>(spec.udp_targets);
  }

  if (files) {
    std::cerr << "# Serving files from " << files->directory << " ("
              << file_serve_mode_name(files->mode) << ")\n";
  }
  if (spec.exit_node()) {
    std::cerr << "# Exit node: clients can reach every address that this computer can, and all of "
                 "its own TCP ports\n";
  }
  log_server_address(server, verbose);
  if (verbose) {
    if (allow_keys) {
      std::cerr << "# allowing " << allow_keys->size() << " client key(s)\n";
    }
    if (embedded_ssh) {
      std::cerr << "# serving embedded "
                << (ssh_service           ? "public-key-authenticated SSH"
                    : no_auth_ssh_service ? "no-auth SSH"
                                          : "SFTP")
                << " on Tailcat TCP port 22\n";
    }
    for (const auto& line : describe_served_tcp(spec)) {
      std::cerr << "# serving TCP " << line << '\n';
    }
    for (const auto& [port, target] : spec.udp_targets) {
      std::cerr << "# serving UDP " << port << " -> " << host_target_text(target) << '\n';
    }
  }

  if (no_auth_ssh_service && !allow_keys) {
    std::cerr << "# ⚠️ WARNING: no-auth-ssh accepts any client that knows the Tailcat address; "
                 "use --allow or the authenticated ssh service for public/DNS-published addresses\n";
  }

  for (;;) {
    (void)data.pump_for(10ms);
    if (embedded_ssh) embedded_ssh->poll();
    if (forwarding) forwarding->poll();
    if (udp_forwarding) udp_forwarding->poll();
    if (exit_node_udp) exit_node_udp->poll();
  }
}

// "recv [--accept-dirs] [serve options] [DIR]" serves DIR as a drop box.
int run_recv(const std::vector<std::string>& args, bool verbose,
             const std::string& key_name) {
  std::vector<std::string> serve_args;
  std::optional<std::string> directory;
  std::string_view suffix = ":wo";
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (arg == "--accept-dirs") {
      suffix = ":wo+";
    } else if (arg == "--files" || arg.rfind("--files=", 0) == 0) {
      throw std::invalid_argument("recv takes the directory as an argument, not --files");
    } else if (arg == "--allow") {
      serve_args.push_back(arg);
      if (++i >= args.size()) throw std::invalid_argument("--allow requires a value");
      serve_args.push_back(args[i]);
    } else if (arg.empty() || arg[0] == '-') {
      serve_args.push_back(arg);
    } else if (directory) {
      throw std::invalid_argument("recv takes at most one directory argument");
    } else {
      directory = arg;
    }
  }
  serve_args.push_back("--files=" + directory.value_or(".") + std::string(suffix));
  return run_serve(serve_args, verbose, key_name);
}

}  // namespace

CommandLine parse_command_line(int argc, char** argv) {
  CommandLine out;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (out.command.empty()) {
      if (is_help(arg)) {
        out.show_help = true;
        continue;
      }
      if (is_version(arg)) {
        out.show_version = true;
        continue;
      }
      if (arg == "-v" || arg == "--verbose") {
        out.verbose = true;
        continue;
      }
      if (arg == "--key") {
        if (++i >= argc) throw std::invalid_argument("--key requires a path, name, or 'new'");
        out.key_path = argv[i];
        continue;
      }
      constexpr std::string_view key_prefix = "--key=";
      if (arg.rfind(key_prefix, 0) == 0) {
        out.key_path = arg.substr(key_prefix.size());
        if (out.key_path.empty()) {
          throw std::invalid_argument("--key requires a path, name, or 'new'");
        }
        continue;
      }
      if (!arg.empty() && arg[0] != '-') {
        out.command = arg;
        continue;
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
      << "  tailcat <tc-address|dns-name> [PORT|IP:PORT]\n"
      << "                                             Connect to a peer, or to IP through an\n"
      << "                                             exit node\n"
      << "  tailcat serve [serve-options] (ssh|no-auth-ssh|files|exit-node|all|PORTS|\n"
      << "                PORT:TARGET|SOCKET)...       Serve SSH, files, local ports, and/or the\n"
      << "                                             whole network of this computer\n"
      << "  tailcat ssh [-p PORT|IP|IP:PORT] [user@]<tc-address> [command ...]\n"
      << "                                             Run system OpenSSH through Tailcat\n"
      << "  tailcat cp [scp options] SOURCE DEST      Copy with system scp through Tailcat\n"
      << "  tailcat forward [--bind=ADDR] DEST [LOCAL:]REMOTE[/udp]...\n"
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
      << "  tailcat socks ...                         Run a SOCKS proxy\n"
      << "  tailcat ping <tc-address|dns-name>        Probe a peer over DERP\n"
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
      << "                               directories)\n\n"
      << "Options:\n"
      << "  -h, --help       Show this help\n"
      << "  -V, --version    Show version\n"
      << "  -v, --verbose    Enable diagnostic logging\n"
      << "  --key=NAME       Load $CONFIG/tailcat/keys/NAME.private.json\n"
      << "  --key=PATH       Load an explicit persisted Tailcat identity\n"
      << "  --key=new        Force an ephemeral identity\n";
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

  if (cli.command.empty()) return run_default_server(cli.verbose, cli.key_path);
  if (cli.command == "parse") return run_parse(cli.args);
  if (cli.command == "ping") return run_ping(cli.args, cli.verbose, cli.key_path);
  if (cli.command == "serve") return run_serve(cli.args, cli.verbose, cli.key_path);
  if (cli.command == "recv") return run_recv(cli.args, cli.verbose, cli.key_path);
  if (cli.command == "forward") {
    return run_forward_command(cli.args, cli.verbose);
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
