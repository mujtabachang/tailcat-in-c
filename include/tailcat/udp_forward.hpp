// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/ip.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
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
};

// UDP has no connections, so a flow (one client socket talking to one port)
// ends when it has been quiet for a while. A new flow beyond the limit replaces
// the one that has been quiet longest: DNS clients use a new port per question.
struct UdpFlowLimits {
  std::size_t flows = 256;
  std::chrono::milliseconds idle = std::chrono::minutes(2);  // As upstream.
};

// Serves UDP ports of this host to Tailcat clients. Each client socket gets its
// own host socket, so that the local service can tell clients apart.
// The Tailcat data plane must outlive this object.
class ServedUdpPorts {
 public:
  explicit ServedUdpPorts(const std::vector<std::uint16_t>& ports, std::string host = "127.0.0.1",
                          UdpFlowLimits limits = {});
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
