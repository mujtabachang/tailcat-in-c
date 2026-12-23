// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/ip.hpp"
#include "tailcat/udp_flow_table.hpp"

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace tailcat {

// An address and port that a client reaches through its server, which must be an
// exit node. The tunnel carries only IPv6, so IPv4 addresses travel inside the
// prefix 64:ff9b::/96 (RFC 6052), as upstream.
struct ExitNodeTarget {
  Ip6Address address{};
  std::uint16_t port = 0;

  auto operator<=>(const ExitNodeTarget&) const = default;
};

// Reads a numeric IPv4 or IPv6 address, without brackets.
std::optional<Ip6Address> parse_exit_node_address(const std::string& text);
// Reads 192.0.2.1:80 or [2001:db8::1]:80.
std::optional<ExitNodeTarget> parse_exit_node_target(std::string_view text);

// The address as people and the exit node's own system write it.
std::string exit_node_address_text(const Ip6Address& address);
// The same with the port, in the form that parse_exit_node_target() reads.
std::string exit_node_target_text(const ExitNodeTarget& target);

// Finds the address of a host name on this computer, or reads a numeric one. IPv4
// comes first, because the exit node may have no IPv6. This can take long.
std::optional<Ip6Address> resolve_exit_node_address(const std::string& host);

// The UDP half of an exit node. Each client socket gets its own host socket for
// each target. The network stack must accept all destinations and outlive this.
class ExitNodeUdp {
 public:
  // DNS and QUIC make many short flows, so there may be more than usual.
  static constexpr std::size_t kMaxFlows = 512U;

  // Called for each new flow with the client and what it sends to. What it returns
  // is kept until the flow ends.
  using OnOpen = std::function<std::shared_ptr<void>(const Ip6Address&, const ExitNodeTarget&)>;

  explicit ExitNodeUdp(UdpFlowLimits limits = {.flows = kMaxFlows}, OnOpen on_open = {});
  ~ExitNodeUdp();
  ExitNodeUdp(const ExitNodeUdp&) = delete;
  ExitNodeUdp& operator=(const ExitNodeUdp&) = delete;

  void poll();
  std::size_t flow_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
