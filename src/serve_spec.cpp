// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/serve_spec.hpp"

#include "tailcat/perf.hpp"

#include "tailcat/host_udp.hpp"
#include "tailcat/udp_forward.hpp"

#include <algorithm>
#include <charconv>
#include <functional>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

// Each served UDP port has a socket of its own in the network stack.
constexpr std::size_t kMaxUdpPorts = 256U;

std::string quoted(std::string_view text) { return '"' + std::string(text) + '"'; }

bool is_number(std::string_view text) {
  return !text.empty() && std::all_of(text.begin(), text.end(),
                                      [](char c) { return c >= '0' && c <= '9'; });
}

std::uint16_t parse_port(std::string_view text, std::string_view item) {
  std::uint16_t port = 0U;
  const auto* end = text.data() + text.size();
  const auto result = std::from_chars(text.data(), end, port);
  if (!is_number(text) || result.ec != std::errc{} || result.ptr != end || port == 0U) {
    throw std::invalid_argument(quoted(text) + " is not a valid port in " + quoted(item));
  }
  return port;
}

std::string_view trimmed(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1U);
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1U);
  return text;
}

std::optional<HostTarget> parse_socket(std::string_view text) {
  constexpr std::string_view prefix = "unix:";
  const bool prefixed = text.starts_with(prefix);
  if (!prefixed && !text.starts_with('/')) return std::nullopt;
  const auto path = prefixed ? text.substr(prefix.size()) : text;
  if (path.empty()) throw std::invalid_argument(quoted(text) + " has no Unix socket path");
  return HostTarget{{}, 0U, std::string(path)};
}

// The part after the first colon of "port:target".
HostTarget parse_target(std::string_view text, std::string_view item) {
  if (auto socket = parse_socket(text)) return *socket;
  if (is_number(text)) return {"localhost", parse_port(text, item), {}};
  std::string_view host;
  std::string_view port;
  if (text.starts_with('[')) {
    if (const auto end = text.find("]:"); end != std::string_view::npos) {
      host = text.substr(1U, end - 1U);
      port = text.substr(end + 2U);
    }
  } else if (const auto colon = text.find(':');
             colon != std::string_view::npos && colon == text.rfind(':')) {
    host = text.substr(0U, colon);
    port = text.substr(colon + 1U);
  }
  if (host.empty()) {
    throw std::invalid_argument("target " + quoted(text) + " in " + quoted(item) +
                                " is not a port or host:port");
  }
  return {std::string(host), parse_port(port, item), {}};
}

// UDP connects from the event loop, so it must not wait for a name server.
HostTarget udp_target(HostTarget target, std::string_view item) {
  if (!target.socket_path.empty()) {
    throw std::invalid_argument("UDP cannot go to a Unix socket: " + quoted(item));
  }
  if (is_localhost(target.host)) target.host = "127.0.0.1";
  if (!parse_host_udp_endpoint(target.host, false, 0U) &&
      !parse_host_udp_endpoint(target.host, true, 0U)) {
    throw std::invalid_argument("a UDP target needs a numeric address or localhost: " +
                                quoted(item));
  }
  return target;
}

void add_target(std::map<std::uint16_t, HostTarget>& targets, std::uint16_t port,
                HostTarget target) {
  const auto [it, added] = targets.emplace(port, target);
  if (!added && it->second != target) {
    throw std::invalid_argument("port " + std::to_string(port) + " is mapped to both " +
                                host_target_text(it->second) + " and " +
                                host_target_text(target));
  }
}

void add_item(ServeSpec& spec, std::string_view item) {
  if (item == "all") {
    spec.tcp_ports.set();
    spec.tcp_ports.reset(0U);
    return;
  }
  if (item == "ssh" || item == "no-auth-ssh" || item == "files" || item == "exec" ||
      item == "exit-node" || item == "perf") {
    spec.services.emplace(item);
    return;
  }
  if (auto socket = parse_socket(item)) {
    if (spec.other_ports) {
      throw std::invalid_argument("more than one Unix socket (" + spec.other_ports->socket_path +
                                  " and " + socket->socket_path +
                                  ") to serve all other ports; give each one a port, as in \"8022:" +
                                  std::string(item) + '"');
    }
    spec.other_ports = std::move(socket);
    return;
  }

  auto text = item;
  if (const auto colon = item.find(':'); colon != std::string_view::npos) {
    const auto port = parse_port(item.substr(0U, colon), item);
    auto target_text = item.substr(colon + 1U);
    // The path of a socket may end in "/udp" itself.
    const bool udp = !parse_socket(target_text) && take_udp_suffix(target_text);
    auto target = parse_target(target_text, item);
    if (udp) {
      add_target(spec.udp_targets, port, udp_target(std::move(target), item));
    } else {
      add_target(spec.tcp_targets, port, std::move(target));
      spec.tcp_ports.set(port);
    }
  } else {
    const bool udp = take_udp_suffix(text);
    const auto dash = text.find('-');
    const auto low = text.substr(0U, dash);
    const auto high = dash == std::string_view::npos ? low : text.substr(dash + 1U);
    if (!is_number(low) || !is_number(high)) {
      throw std::invalid_argument(
          quoted(item) +
          " is not a port, port range, port mapping, Unix socket path (starting with \"/\" or "
          "\"unix:\"), or service name (all, ssh, no-auth-ssh, files, exit-node)");
    }
    const auto [first, last] = std::minmax({parse_port(low, item), parse_port(high, item)});
    for (std::uint32_t port = first; port <= last; ++port) {
      const auto number = static_cast<std::uint16_t>(port);
      if (!udp) {
        spec.tcp_ports.set(port);
        continue;
      }
      spec.udp_targets.emplace(number, HostTarget{"127.0.0.1", number, {}});
      if (spec.udp_targets.size() > kMaxUdpPorts) break;
    }
  }
  if (spec.udp_targets.size() > kMaxUdpPorts) {
    throw std::invalid_argument("cannot serve more than " + std::to_string(kMaxUdpPorts) +
                                " UDP ports");
  }
}

}  // namespace

HostTarget ServeSpec::tcp_target(std::uint16_t port) const {
  if (const auto it = tcp_targets.find(port); it != tcp_targets.end()) return it->second;
  if (!tcp_ports[port] && other_ports) return *other_ports;
  return {"localhost", port, {}};
}

void add_serve_argument(ServeSpec& spec, std::string_view argument) {
  for (;;) {
    const auto comma = argument.find(',');
    add_item(spec, trimmed(argument.substr(0U, comma)));
    if (comma == std::string_view::npos) break;
    argument.remove_prefix(comma + 1U);
  }
  check_serve_spec(spec);
}

void check_serve_spec(const ServeSpec& spec) {
  for (const std::string service : {"exec", "exit-node"}) {
    if (spec.other_ports && spec.services.contains(service)) {
      throw std::invalid_argument("a Unix socket for all other ports cannot be combined with the " +
                                  service + " service, which also accepts all ports");
    }
  }
  if (spec.perf() && (spec.tcp_ports[kPerfPort] || spec.udp_targets.contains(kPerfPort))) {
    throw std::invalid_argument("port " + std::to_string(kPerfPort) +
                                " is used by the perf service and cannot be served otherwise");
  }
  if (spec.other_ports && spec.tcp_ports.count() == 65535U) {
    throw std::invalid_argument(
        "a Unix socket for all other ports cannot be combined with \"all\", which serves every "
        "port");
  }
}

std::vector<std::string> describe_served_tcp(const ServeSpec& spec) {
  std::vector<std::string> out;
  std::string same_port;
  for (std::uint32_t port = 1U; port < 65536U; ++port) {
    if (!spec.tcp_ports[port]) continue;
    if (const auto it = spec.tcp_targets.find(static_cast<std::uint16_t>(port));
        it != spec.tcp_targets.end()) {
      out.push_back(std::to_string(port) + " -> " + host_target_text(it->second));
      continue;
    }
    const auto first = port;
    while (port < 65535U && spec.tcp_ports[port + 1U] &&
           !spec.tcp_targets.contains(static_cast<std::uint16_t>(port + 1U))) {
      ++port;
    }
    if (!same_port.empty()) same_port += ", ";
    same_port += std::to_string(first);
    if (port != first) same_port += '-' + std::to_string(port);
  }
  if (!same_port.empty()) out.insert(out.begin(), same_port + " -> localhost");
  if (spec.other_ports) out.push_back("all other ports -> " + host_target_text(*spec.other_ports));
  if (spec.exit_node() && !spec.exec() && spec.tcp_ports.count() < 65535U) {
    out.push_back("all other ports -> localhost");
  }
  return out;
}

}  // namespace tailcat
