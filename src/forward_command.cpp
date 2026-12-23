// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/forward_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/local_forward.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/udp_forward.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tailcat {
namespace {

using namespace std::chrono_literals;

std::uint16_t parse_forward_port(std::string_view text, bool allow_zero = false) {
  if (text.empty()) throw std::invalid_argument("empty forward port");
  std::size_t consumed = 0;
  const auto value = std::stoul(std::string(text), &consumed, 10);
  if (consumed != text.size() || value > 65535U || (!allow_zero && value == 0U)) {
    throw std::invalid_argument("invalid forward port: " + std::string(text));
  }
  return static_cast<std::uint16_t>(value);
}

TcpForwardMapping parse_mapping(std::string_view text) {
  const auto colon = text.find(':');
  if (colon == std::string_view::npos) {
    const auto port = parse_forward_port(text);
    return TcpForwardMapping{port, port};
  }
  if (colon == 0U || colon + 1U >= text.size()) {
    throw std::invalid_argument("invalid forward mapping: " + std::string(text));
  }
  const auto local_port = parse_forward_port(text.substr(0U, colon), true);
  const auto remote = text.substr(colon + 1U);
  if (remote.find(':') == std::string_view::npos) {
    return TcpForwardMapping{local_port, parse_forward_port(remote)};
  }
  const auto target = parse_exit_node_target(remote);
  if (!target) {
    throw std::invalid_argument("remote target " + std::string(remote) +
                                " is not a port or IP:PORT");
  }
  return TcpForwardMapping{local_port, target->port, target->address};
}

template <typename Mapping>
std::string remote_text(const Mapping& mapping) {
  if (!mapping.remote_address) return "tailcat:" + std::to_string(mapping.remote_port);
  return exit_node_target_text({*mapping.remote_address, mapping.remote_port}) +
         " through the exit node";
}

std::string browser_url(const std::string& bind_address, std::uint16_t port) {
  auto host = bind_address;
  if (host == "0.0.0.0" || host == "::") host = "127.0.0.1";  // Every address.
  if (host.find(':') != std::string::npos) host = '[' + host + ']';
  return "http://" + host + ':' + std::to_string(port) + '/';
}

int run_forward_loop(std::string address_argument, std::string bind_address,
                     std::vector<TcpForwardMapping> mappings,
                     std::vector<UdpForwardMapping> udp_mappings, bool verbose,
                     bool open_browser, const std::string& key_name) {
  if (open_browser && (mappings.size() != 1U || !udp_mappings.empty())) {
    throw std::invalid_argument("--open-browser requires exactly one TCP port mapping");
  }
  const auto resolved = resolve_tailcat_address_argument(address_argument);
  const auto address = resolved.address;
  auto info = parse_tailcat_addr(address);
  const auto region = resolve_region(info);
  const auto node = primary_derp_node(region);
  const auto identity = runtime_identity(key_name);

  if (verbose) {
    if (resolved.via_dns) {
      std::cerr << "# resolved " << resolved.dns_name << " via tailcat= TXT\n";
    }
    std::cerr << "# connecting forwarder through DERP region " << region.region_id;
    if (!region.region_code.empty()) std::cerr << " (" << region.region_code << ')';
    std::cerr << '\n';
  }

  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, identity, direct_options(node, verbose));
  TailcatClientDataPlane data(paths, identity, std::move(info));
  data.connect(15s);
  std::optional<LocalTcpForwarder> forwarder;
  if (!mappings.empty()) {
    forwarder.emplace(data, std::move(mappings), bind_address);
    for (const auto& mapping : forwarder->mappings()) {
      std::cerr << "# forwarding " << bind_address << ':' << mapping.local_port
                << " -> " << remote_text(mapping) << '\n';
    }
  }
  std::optional<LocalUdpForwarder> udp_forwarder;
  if (!udp_mappings.empty()) {
    udp_forwarder.emplace(data.server_address(), std::move(udp_mappings), bind_address);
    for (const auto& mapping : udp_forwarder->mappings()) {
      std::cerr << "# forwarding " << bind_address << ':' << mapping.local_port
                << "/udp -> " << remote_text(mapping) << '\n';
    }
  }

  if (open_browser) {
    const auto url =
        browser_url(bind_address, forwarder->mappings().front().local_port);
    std::cerr << "# opening " << url << '\n';
    open_system_url(url);
  }

  for (;;) {
    (void)data.pump_for(10ms);
    if (forwarder) forwarder->poll();
    if (udp_forwarder) udp_forwarder->poll();
  }
}

}  // namespace

int run_forward_command(const std::vector<std::string>& args, bool verbose,
                        std::string_view key_name) {
  std::string bind_address = "127.0.0.1";
  std::string address;
  std::vector<TcpForwardMapping> mappings;
  std::vector<UdpForwardMapping> udp_mappings;
  bool open_browser = false;

  for (std::size_t i = 0; i < args.size(); ++i) {
    if (const auto bind = take_option(args, i, "--bind")) {
      bind_address = *bind;
      continue;
    }
    const auto& arg = args[i];
    if (const auto open = take_switch(arg, "--open-browser")) {
      open_browser = *open;
      continue;
    }
    if (!arg.empty() && arg[0] == '-') {
      throw std::invalid_argument("unsupported forward option: " + arg);
    }
    if (address.empty()) {
      address = arg;
    } else {
      std::string_view text = arg;
      const bool udp = take_udp_suffix(text);
      const auto mapping = parse_mapping(text);
      if (udp) {
        udp_mappings.push_back(
            {mapping.local_port, mapping.remote_port, mapping.remote_address});
      } else {
        mappings.push_back(mapping);
      }
    }
  }

  if (address.empty()) {
    throw std::invalid_argument("forward requires a <tc-address-or-dns-name>");
  }
  if (mappings.empty() && udp_mappings.empty()) {
    throw std::invalid_argument(
        "forward requires one or more [local:]remote[/udp] or local:ip:remote[/udp] mappings");
  }
  return run_forward_loop(std::move(address), std::move(bind_address),
                          std::move(mappings), std::move(udp_mappings), verbose, open_browser,
                          std::string(key_name));
}

int run_browse_command(const std::vector<std::string>& args, bool verbose,
                       std::string_view key_name) {
  if (args.empty() || args.size() > 2U) {
    throw std::invalid_argument("browse requires <tc-address-or-dns-name> [remote-port]");
  }
  const auto remote_port = args.size() == 2U
                               ? parse_forward_port(args[1])
                               : static_cast<std::uint16_t>(80U);
  std::vector<TcpForwardMapping> mappings;
  mappings.push_back(TcpForwardMapping{0U, remote_port});
  return run_forward_loop(args[0], "127.0.0.1", std::move(mappings), {}, verbose,
                          true, std::string(key_name));
}

}  // namespace tailcat
