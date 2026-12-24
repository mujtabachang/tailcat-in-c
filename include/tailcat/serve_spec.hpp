// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_target.hpp"

#include <bitset>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

// What "tailcat serve" offers to its clients.
struct ServeSpec {
  // Served TCP ports. Those without a target go to the same port of localhost.
  std::bitset<65536> tcp_ports;
  std::map<std::uint16_t, HostTarget> tcp_targets;
  // A Unix socket for all TCP ports that are not served otherwise.
  std::optional<HostTarget> other_ports;
  std::map<std::uint16_t, HostTarget> udp_targets;
  // ssh, no-auth-ssh, files, exec, exit-node, perf
  std::set<std::string, std::less<>> services;

  // Whether clients may use this computer to reach every address that it can. That
  // includes all ports of localhost.
  bool exit_node() const { return services.contains("exit-node"); }
  // Whether a command runs for each connection to a port not served otherwise.
  bool exec() const { return services.contains("exec"); }
  // Whether clients may measure the throughput, on kPerfPort.
  bool perf() const { return services.contains("perf"); }
  bool runs_command(std::uint16_t port) const { return exec() && !tcp_ports[port]; }
  bool serves_tcp() const { return tcp_ports.any() || other_ports || exec() || exit_node(); }
  bool serves_tcp(std::uint16_t port) const {
    return tcp_ports[port] || other_ports || exec() || exit_node();
  }
  HostTarget tcp_target(std::uint16_t port) const;
};

// Adds one argument of "tailcat serve" to the spec. It is a list separated by
// commas, in upstream's syntax:
//
//   ssh, no-auth-ssh, files, exec, exit-node, perf
//                             a service
//   all                       every TCP port
//   8080, 8000-8010           a TCP port, or a range with both ends
//   8080:3000                 another port of localhost
//   8080:host:80              a port of another host; IPv6 needs brackets
//   8080:/run/a.sock          a Unix socket; "unix:" allows a relative path
//   /run/a.sock               the same for all ports not served otherwise
//
// This project adds "/udp" to the end of a port, range or host target. UDP
// targets need a numeric address or localhost.
void add_serve_argument(ServeSpec& spec, std::string_view argument);

// Throws if two services want the same ports.
void check_serve_spec(const ServeSpec& spec);

// Served TCP ports for people: "80, 8000-8010 -> localhost" and so on.
std::vector<std::string> describe_served_tcp(const ServeSpec& spec);

}  // namespace tailcat
