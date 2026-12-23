// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/derp.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/protocol.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace tailcat {

// Packet-oriented interface to a DERP relay. Implementations own the DERP
// connection and framing; users exchange authenticated source/destination node
// keys and opaque packet bytes exactly as Tailscale's DERP protocol does.
class DerpTransport {
 public:
  virtual ~DerpTransport() = default;

  virtual void send_packet(const Key32& destination,
                           const std::vector<std::uint8_t>& packet) = 0;
  virtual void send_pong(const std::array<std::uint8_t, 8>& value) = 0;
  virtual std::optional<DerpFrame> receive_for(std::chrono::milliseconds timeout) = 0;
  // How many times a lost connection was replaced. Packets sent in between were
  // dropped.
  virtual std::uint64_t reconnects() const noexcept { return 0U; }

  // From now on, receive_for() returns early, with nothing, when one of these
  // sockets has something to receive.
  virtual void also_wait_for(std::vector<std::shared_ptr<HostUdpSocket>> /*sockets*/) {}

  // For transports that can also reach peers without the relay. The disco key is
  // zero if it is not known yet. Call this again when a peer has started again.
  virtual void add_peer(const Key32& /*node*/, const Key32& /*disco*/) {}
  virtual void remove_peer(const Key32& /*node*/) {}
};

}  // namespace tailcat
