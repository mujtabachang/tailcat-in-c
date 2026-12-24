// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/serve_command.hpp"

#include "tailcat/access_log.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/bounded_io.hpp"
#include "tailcat/command_process.hpp"
#include "tailcat/crypto.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/embedded_ssh.hpp"
#include "tailcat/exec_service.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/nearest_relay.hpp"
#include "tailcat/perf.hpp"
#include "tailcat/perf_command.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/port_forward.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/qr_code.hpp"
#include "tailcat/saved_key.hpp"
#include "tailcat/serve_spec.hpp"
#include "tailcat/sftp_server.hpp"
#include "tailcat/ssh_authorized_keys.hpp"
#include "tailcat/udp_forward.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;

struct ServeArguments {
  std::optional<bool> psk;
  std::optional<std::vector<Key32>> allow_keys;
  bool full_address = false;
  bool qr = false;
  bool log = false;
  std::string ssh_authorized_key_sources;
  std::optional<FileService> files;
  ServeSpec spec;
  std::vector<std::string> command;  // From after "--".

  bool ssh() const { return spec.services.contains("ssh"); }
  bool no_auth_ssh() const { return spec.services.contains("no-auth-ssh"); }
  bool shell() const { return ssh() || no_auth_ssh(); }
  bool embedded_ssh() const { return shell() || files; }
  // What answers on port 22, for the log.
  std::string ssh_name() const {
    std::string out = ssh() ? "ssh" : no_auth_ssh() ? "no-auth-ssh" : "";
    if (files) out += out.empty() ? "files" : "+files";
    return out;
  }
};

std::vector<Key32> parse_allow_list(std::string_view spec) {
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

ServeArguments parse_serve_arguments(const std::vector<std::string>& args,
                                     const std::string& serve_list) {
  ServeArguments out;
  std::vector<std::string> served;
  bool has_command = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--") {
      has_command = true;
      out.command.assign(args.begin() + static_cast<std::ptrdiff_t>(i) + 1, args.end());
      break;
    }
    if (const auto psk = take_switch(args[i], "--psk")) {
      out.psk = psk;
    } else if (const auto full = take_switch(args[i], "--full-address")) {
      out.full_address = *full;
    } else if (const auto qr = take_switch(args[i], "--qr")) {
      out.qr = *qr;
    } else if (const auto log = take_switch(args[i], "--log")) {
      out.log = *log;
    } else if (const auto keys = take_option(args, i, "--allow")) {
      out.allow_keys = parse_allow_list(*keys);
    } else if (const auto sources = take_option(args, i, "--ssh-authorized-keys")) {
      out.ssh_authorized_key_sources = *sources;
    } else if (const auto files = take_option(args, i, "--files")) {
      out.files = parse_files_flag(*files);
    } else if (args[i].starts_with('-')) {
      throw std::invalid_argument("unsupported serve option: " + args[i]);
    } else {
      served.push_back(args[i]);
    }
  }
  if (!serve_list.empty()) {
    if (!served.empty()) {
      throw std::invalid_argument("use either --serve or port and service arguments, not both");
    }
    served.push_back(serve_list);
  }
  for (const auto& argument : served) add_serve_argument(out.spec, argument);
  if (out.spec.services.contains("files") && !out.files) out.files = parse_files_flag("");
  if (has_command) {
    if (out.command.empty()) throw std::invalid_argument("no command given after --");
    out.command.front() = find_program(out.command.front());
    if (out.shell() && out.files) {
      throw std::invalid_argument(
          "the 'files' service cannot be served with an SSH -- command, which allows nothing but "
          "that command");
    }
    if (!out.shell()) out.spec.services.emplace("exec");
    check_serve_spec(out.spec);
  } else if (out.spec.exec()) {
    throw std::invalid_argument("the 'exec' service requires a command after --");
  }

  const auto& spec = out.spec;
  for (const auto& [port, target] : spec.tcp_targets) {
    if (!target.socket_path.empty()) check_socket_target(target);
  }
  if (spec.other_ports) check_socket_target(*spec.other_ports);
  if (out.ssh() && out.no_auth_ssh()) {
    throw std::invalid_argument(
        "the 'ssh' and 'no-auth-ssh' services cannot be served together");
  }
  if (out.ssh() && out.ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument("the 'ssh' service requires --ssh-authorized-keys");
  }
  if (out.no_auth_ssh() && !out.ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument(
        "--ssh-authorized-keys cannot be used with the 'no-auth-ssh' service; use 'ssh' instead");
  }
  if (!out.ssh() && !out.ssh_authorized_key_sources.empty()) {
    throw std::invalid_argument("--ssh-authorized-keys requires the 'ssh' service");
  }
  if (out.embedded_ssh()) {
    if (spec.tcp_targets.contains(22U)) {
      throw std::invalid_argument(
          "cannot serve embedded SSH and forward TCP port 22 at the same time");
    }
    out.spec.tcp_ports.reset(22U);  // Part of "all" or of a range.
  }
  return out;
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
                                      const std::string& requested_key, bool full_address) {
  ServerBootstrap out;
  bool find_nearest = true;
  std::int64_t saved_region = 0;
  std::vector<DerpRegion> saved_regions;
  std::string key_name = requested_key;
  if (key_name.empty() && saved_tailcat_key_exists("default")) key_name = "default";

  if (!key_name.empty() && key_name != "new") {
    auto saved = load_saved_tailcat_key(key_name);
    out.identity = saved.identity;
    out.psk = saved.preshared_key;
    saved_region = saved.region_id;
    saved_regions = std::move(saved.regions);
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

  if (!saved_regions.empty()) {
    // The key names its relays itself, and so must the address.
    out.region = saved_regions.front();
    if (out.region.region_id == 0) out.region.region_id = 1;
    full_address = true;
  } else {
    const auto map = fetch_derp_map();
    if (find_nearest) {
      out.relay_delays = measure_relays(map);
      out.region = nearest_derp_region(map, out.relay_delays);
    } else {
      out.region = saved_region != 0 ? region_by_id(map, saved_region) : select_derp_region(map);
    }
  }
  out.node = primary_derp_node(out.region);
  out.info.server_public = out.identity.public_key;
  out.info.server_disco_public = out.disco.public_key;
  out.info.preshared_key = out.psk;
  if (full_address) {
    out.info.regions.push_back(region_for_address(out.region));
  } else {
    out.info.region_id = out.region.region_id;
  }
  out.address = encode_tailcat_addr(out.info);
  return out;
}

// Not every Linux terminal can show the block characters.
bool terminal_is_ascii() {
#ifdef __linux__
  for (const char* name : {"LC_ALL", "LC_CTYPE", "LANG"}) {
    const char* value = std::getenv(name);
    if (value == nullptr || *value == '\0') continue;
    const std::string_view text(value);
    return text.find("UTF-8") == std::string_view::npos &&
           text.find("utf8") == std::string_view::npos;
  }
  return true;
#else
  return false;
#endif
}

std::string text_of(const DerpRegion& region) {
  return region.region_code.empty() ? std::to_string(region.region_id) : region.region_code;
}

// Everything between the network and the services.
struct Server {
  ServerBootstrap bootstrap;
  DerpHttpClient derp;
  ReconnectingDerpTransport relay;
  DirectTransport paths;
  std::unique_ptr<AccessLog> log;  // Only with --log.
  TailcatServerDataPlane data;

  Server(const ServeArguments& args, const ServerOptions& options)
      : bootstrap(make_server_bootstrap(args.psk, options.key_name, args.full_address)),
        derp(bootstrap.node, bootstrap.identity, "tailcat"),
        relay(connected(derp), log_relay_change),
        paths(relay, bootstrap.identity, direct_options(bootstrap.node, options.verbose)),
        log(args.log ? std::make_unique<AccessLog>(
                           [this](const Ip6Address& address) { return client_at(address); })
                     : nullptr),
        data(paths, bootstrap.identity, bootstrap.psk, allow(args.allow_keys)) {
    if (!log) return;
    data.on_refused([this](const Ip6Address& address, std::uint16_t port) {
      log->refused_connection("proto=tcp " + target_text(address, port, ""));
    });
  }

  static DerpHttpClient& connected(DerpHttpClient& derp) {
    derp.connect();
    return derp;
  }

  TailcatServerDataPlane::AllowPeer allow(const std::optional<std::vector<Key32>>& keys) {
    if (!keys && !log) return {};
    return [keys, access_log = log.get()](const Key32& client) {
      const bool allowed =
          !keys || std::find(keys->begin(), keys->end(), client) != keys->end();
      if (access_log != nullptr) {
        allowed ? access_log->allowed(client) : access_log->refused(client);
      }
      return allowed;
    };
  }

  std::optional<AccessLog::Client> client_at(const Ip6Address& address) const {
    const auto key = data.peer_at(address);
    if (!key) return std::nullopt;
    const auto path = paths.path_to(*key);
    return AccessLog::Client{*key, path ? "direct:" + host_udp_endpoint_text(path->endpoint)
                                        : "derp:" + text_of(bootstrap.region)};
  }

  std::string target_text(const Ip6Address& address, std::uint16_t port,
                          const std::string& service) const {
    if (address != data.local_address()) {
      return "forward=" + exit_node_target_text({address, port});
    }
    return "port=" + std::to_string(port) + (service.empty() ? "" : " service=" + service);
  }

  // Writes the start of a connection, and its end once the result is gone.
  std::shared_ptr<void> log_open(const LwipTcpStream& stream, const std::string& service) const {
    return log->open(stream.remote_address(),
                     "proto=tcp " + target_text(stream.local_address(), stream.local_port(),
                                                service));
  }

  // Tells a command who is connected. The tunnel has already verified the key.
  CommandEnvironment peer_environment(const LwipTcpStream& stream) const {
    CommandEnvironment out{
        {"TAILCAT_REMOTE_ADDR",
         exit_node_target_text({stream.remote_address(), stream.remote_port()})},
        {"TAILCAT_LOCAL_ADDR",
         exit_node_target_text({stream.local_address(), stream.local_port()})}};
    if (const auto key = data.peer_at(stream.remote_address())) {
      out.emplace_back("TAILCAT_PEER_KEY", node_public_text(*key));
    }
    return out;
  }

  void announce(const ServeArguments& args, const ServerOptions& options) const {
    std::cerr << "# Selected bootstrap relay region " << bootstrap.region.region_id;
    if (!bootstrap.region.region_name.empty()) std::cerr << ", " << bootstrap.region.region_name;
    std::cerr << "\n# 🐈 Server listening with address: " << bootstrap.address << '\n';
    if (!bootstrap.saved_key_name.empty()) {
      std::cerr << "# using saved identity " << resolve_tailcat_key_path(bootstrap.saved_key_name)
                << '\n';
    }
    if (options.verbose) {
      std::cerr << "# DERP relay " << bootstrap.node.host_name << '\n';
      for (const auto& delay : bootstrap.relay_delays) {
        std::cerr << "# relay region " << delay.region_id << " answered in "
                  << std::chrono::round<std::chrono::milliseconds>(delay.delay).count() << " ms\n";
      }
    }
    if (!bootstrap.psk) std::cerr << "# ⚠️ WARNING: serving without a WireGuard PSK\n";
    if (args.qr) std::cerr << QrCode(bootstrap.address).text(terminal_is_ascii()) << '\n';
    if (options.json) {
      std::cout << nlohmann::json{{"listenAddr", bootstrap.address}}.dump() << std::endl;
    }
  }
};

// Writes what the first client sends to standard output, whatever port it uses.
int run_pipe_server(const ServeArguments& args, const ServerOptions& options) {
  prepare_binary_stdio();
  Server server(args, options);
  std::shared_ptr<LwipTcpStream> stream;
  auto listener =
      server.data.listen_where([&](const Ip6Address& address, std::uint16_t) {
        return !stream && address == server.data.local_address();
      });
  server.announce(args, options);

  std::shared_ptr<void> logged;
  for (;;) {
    (void)server.data.pump_for(20ms);
    if (!stream) {
      stream = listener->accept();
      if (stream && server.log) logged = server.log_open(*stream, "stdout");
    }
    if (!stream) continue;
    if (stream->failed()) {
      throw std::runtime_error("Tailcat TCP stream failed: " + stream->error());
    }
    const auto received = stream->read_available();
    if (!received.empty()) write_stdout_all(received);
    if (!stream->eof()) continue;

    const auto client = stream->remote_address();
    stream->close();
    listener->close();
    // The client waits for our end of the stream, which can get lost on its way.
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (server.data.has_connection_to(client) && std::chrono::steady_clock::now() < deadline) {
      (void)server.data.pump_for(20ms);
    }
    return 0;
  }
}

}  // namespace

int run_serve_command(const std::vector<std::string>& args, const ServerOptions& options) {
  const auto arguments = parse_serve_arguments(args, options.serve_list);
  const auto& spec = arguments.spec;
  if (!arguments.embedded_ssh() && !spec.serves_tcp() && !spec.perf() &&
      spec.udp_targets.empty()) {
    return run_pipe_server(arguments, options);
  }
  // Read before the server starts, because this can fail.
  std::vector<std::string> authorized_key_blobs;
  if (arguments.ssh()) {
    authorized_key_blobs = load_ssh_authorized_key_blobs(arguments.ssh_authorized_key_sources);
  }

  Server server(arguments, options);
  auto& data = server.data;
  std::unique_ptr<EmbeddedSshServer> embedded_ssh;
  std::unique_ptr<ServedCommand> command;
  std::unique_ptr<ServedTcpPorts> forwarding;
  std::unique_ptr<ServedUdpPorts> udp_forwarding;
  std::unique_ptr<ExitNodeUdp> exit_node_udp;
  std::unique_ptr<PerfServer> perf;
  if (arguments.embedded_ssh()) {
    EmbeddedSshOptions ssh;
    // Alone, the file service relies on the Tailcat address and --allow, like
    // no-auth-ssh. Alongside "ssh" it needs an authorized key too.
    ssh.allow_none = !arguments.ssh();
    ssh.allow_shell = arguments.shell();
    ssh.only_command = arguments.command;
    ssh.environment = [&](const LwipTcpStream& stream) { return server.peer_environment(stream); };
    ssh.files = arguments.files;
    ssh.verbose = options.verbose;
    ssh.authorized_key_blobs = std::move(authorized_key_blobs);
    if (server.log) {
      ssh.on_open = [&](const LwipTcpStream& stream) {
        return server.log_open(stream, arguments.ssh_name());
      };
    }
    embedded_ssh = std::make_unique<EmbeddedSshServer>(data, std::move(ssh));
  }
  if (spec.serves_tcp()) {
    const auto own = data.local_address();
    ServedTcpPorts::OnOpen on_open;
    if (server.log) {
      on_open = [&](const LwipTcpStream& stream) {
        const auto port = stream.local_port();
        const bool forwarded = spec.tcp_ports[port] || spec.other_ports;
        return server.log_open(stream, forwarded ? "forward" : "exit-node");
      };
    }
    ServedTcpPorts::Take take;
    if (spec.exec()) {
      command = std::make_unique<ServedCommand>(
          arguments.command,
          [&](const LwipTcpStream& stream) { return server.peer_environment(stream); },
          options.verbose);
      take = [&, own](const std::shared_ptr<LwipTcpStream>& stream) {
        if (stream->local_address() != own || !spec.runs_command(stream->local_port())) {
          return false;
        }
        command->serve(stream, server.log ? server.log_open(*stream, "exec") : nullptr);
        return true;
      };
    }
    forwarding = std::make_unique<ServedTcpPorts>(
        data.listen_where([&spec, own](const Ip6Address& address, std::uint16_t port) {
          return address == own ? spec.serves_tcp(port) : spec.exit_node();
        }),
        [&spec, own](const Ip6Address& address, std::uint16_t port) {
          return address == own ? spec.tcp_target(port)
                                : HostTarget{exit_node_address_text(address), port, {}};
        },
        options.verbose, std::move(on_open), std::move(take));
  }
  if (spec.exit_node()) {
    ExitNodeUdp::OnOpen on_open;
    if (server.log) {
      on_open = [&](const Ip6Address& client, const ExitNodeTarget& target) {
        return server.log->open(client, "proto=udp forward=" + exit_node_target_text(target));
      };
    }
    exit_node_udp = std::make_unique<ExitNodeUdp>(UdpFlowLimits{.flows = ExitNodeUdp::kMaxFlows},
                                                  std::move(on_open));
  }
  if (!spec.udp_targets.empty()) {
    ServedUdpPorts::OnOpen on_open;
    if (server.log) {
      on_open = [&](const Ip6Address& client, std::uint16_t port) {
        return server.log->open(client,
                                "proto=udp port=" + std::to_string(port) + " service=forward");
      };
    }
    udp_forwarding = std::make_unique<ServedUdpPorts>(spec.udp_targets, UdpFlowLimits{},
                                                      std::move(on_open));
  }

  if (spec.perf()) {
    PerfServerOptions test;
    test.on_result = [](const std::string& client, const PerfResult& result) {
      std::cerr << "# perf test from " << client << ": " << perf_summary(result) << '\n';
    };
    if (options.verbose) {
      test.log = [](const std::string& message) { std::cerr << "# perf: " << message << '\n'; };
    }
    if (server.log) {
      test.on_open = [&](const LwipTcpStream& stream) { return server.log_open(stream, "perf"); };
      test.on_open_udp = [&](const Ip6Address& client) {
        return server.log->open(client,
                                "proto=udp port=" + std::to_string(kPerfPort) + " service=perf");
      };
    }
    // Its own listener, which comes before that for all other ports.
    perf = std::make_unique<PerfServer>(data.listen(kPerfPort), data.bind_udp(kPerfPort),
                                        std::move(test));
  }

  if (arguments.files) {
    std::cerr << "# Serving files from " << arguments.files->directory << " ("
              << file_serve_mode_name(arguments.files->mode) << ")\n";
  }
  if (arguments.shell() && !arguments.command.empty()) {
    std::cerr << "# SSH sessions run only " << command_text(arguments.command) << '\n';
  }
  if (command) {
    std::cerr << "# Running " << command_text(arguments.command) << " for each connection\n";
  }
  if (perf) {
    std::cerr << "# Accepting perf tests on TCP and UDP port " << kPerfPort << '\n';
  }
  if (spec.exit_node()) {
    std::cerr << "# Exit node: clients can reach every address that this computer can, and all of "
                 "its own TCP ports\n";
  }
  server.announce(arguments, options);
  if (options.verbose) {
    if (arguments.allow_keys) {
      std::cerr << "# allowing " << arguments.allow_keys->size() << " client key(s)\n";
    }
    if (embedded_ssh) {
      std::cerr << "# serving embedded "
                << (arguments.ssh()           ? "public-key-authenticated SSH"
                    : arguments.no_auth_ssh() ? "no-auth SSH"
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
  if (arguments.no_auth_ssh() && !arguments.allow_keys && !arguments.command.empty()) {
    std::cerr << "# ⚠️ WARNING: no-auth-ssh runs the command for any client that knows the Tailcat "
                 "address; use --allow or the authenticated ssh service for public/DNS-published "
                 "addresses\n";
  } else if (arguments.no_auth_ssh() && !arguments.allow_keys) {
    std::cerr << "# ⚠️ WARNING: no-auth-ssh accepts any client that knows the Tailcat address; "
                 "use --allow or the authenticated ssh service for public/DNS-published addresses\n";
  }

  for (;;) {
    auto wait = perf ? perf->next_poll() : 10ms;
    const int packets = perf && perf->testing() ? kPerfPacketsPerTurn : 1;
    for (int i = 0; i < packets && data.pump_for(wait); ++i) wait = 0ms;
    if (perf) perf->poll();
    if (embedded_ssh) embedded_ssh->poll();
    if (forwarding) forwarding->poll();
    if (command) command->poll();
    if (udp_forwarding) udp_forwarding->poll();
    if (exit_node_udp) exit_node_udp->poll();
  }
}

int run_recv_command(const std::vector<std::string>& args, const ServerOptions& options) {
  if (!options.serve_list.empty()) {
    throw std::invalid_argument("recv serves only files and does not take --serve");
  }
  std::vector<std::string> serve_args;
  std::optional<std::string> directory;
  std::string_view suffix = ":wo";
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (const auto directories = take_switch(args[i], "--accept-dirs")) {
      suffix = *directories ? ":wo+" : ":wo";
    } else if (args[i] == "--") {
      throw std::invalid_argument("recv serves only files and does not run a command");
    } else if (args[i].starts_with("--files")) {
      throw std::invalid_argument("recv takes the directory as an argument, not --files");
    } else if (const auto keys = take_option(args, i, "--allow")) {
      serve_args.push_back("--allow=" + *keys);
    } else if (args[i].empty() || args[i][0] == '-') {
      serve_args.push_back(args[i]);
    } else if (directory) {
      throw std::invalid_argument("recv takes at most one directory argument");
    } else {
      directory = args[i];
    }
  }
  serve_args.push_back("--files=" + directory.value_or(".") + std::string(suffix));
  return run_serve_command(serve_args, options);
}

}  // namespace tailcat
