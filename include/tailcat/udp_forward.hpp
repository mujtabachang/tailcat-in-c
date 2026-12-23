// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_target.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/udp_flow_table.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

// Removes "/tcp" or "/udp" from the end of a port argument. Returns whether it
// was "/udp".
bool take_udp_suffix(std::string_view& port);

struct UdpForwardMapping {
  std::uint16_t local_port = 0;
  std::uint16_t remote_port = 0;
  // Another address that the server reaches as an exit node.
  std::optional<Ip6Address> remote_address = std::nullopt;
};

// Passes the datagrams that Tailcat clients send to the served UDP ports on to
// their targets, which need numeric addresses. Each client socket gets its
// own host socket, so that the local service can tell clients apart.
// The Tailcat data plane must outlive this object.
class ServedUdpPorts {
 public:
  // Called for each new flow with the client and the served port. What it returns
  // is kept until the flow ends.
  using OnOpen = std::function<std::shared_ptr<void>(const Ip6Address&, std::uint16_t)>;

  explicit ServedUdpPorts(std::map<std::uint16_t, HostTarget> targets,
                          UdpFlowLimits limits = {}, OnOpen on_open = {});
  ~ServedUdpPorts();
  ServedUdpPorts(const ServedUdpPorts&) = delete;
  ServedUdpPorts& operator=(const ServedUdpPorts&) = delete;

  void poll();
  std::size_t flow_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Listens on host UDP ports and passes what arrives to a Tailcat server.
// The Tailcat data plane must outlive this object.
class LocalUdpForwarder {
 public:
  LocalUdpForwarder(const Ip6Address& server, std::vector<UdpForwardMapping> mappings,
                    const std::string& bind_address = "127.0.0.1", UdpFlowLimits limits = {});
  ~LocalUdpForwarder();
  LocalUdpForwarder(const LocalUdpForwarder&) = delete;
  LocalUdpForwarder& operator=(const LocalUdpForwarder&) = delete;

  void poll();
  std::size_t flow_count() const noexcept;
  // With the ports that the system chose for local port 0.
  const std::vector<UdpForwardMapping>& mappings() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
