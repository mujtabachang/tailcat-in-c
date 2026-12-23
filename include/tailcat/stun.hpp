// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_udp.hpp"
#include "tailcat/protocol.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace tailcat {

using StunTransactionId = std::array<std::uint8_t, 12>;

constexpr std::int64_t kDefaultStunPort = 3478;

// The binding request that Tailscale's relays answer. They ignore requests
// without this software name and a fingerprint.
std::vector<std::uint8_t> make_stun_request(const StunTransactionId& id);
// Whether the packet is a successful answer. Fills in the request it answers.
bool parse_stun_response(std::span<const std::uint8_t> packet, StunTransactionId& id);
// Our public address as the server saw it, from its answer.
std::optional<HostUdpEndpoint> parse_stun_address(std::span<const std::uint8_t> packet);

// The STUN servers of relay nodes. Nodes without addresses are looked up by name
// on a separate thread, because that can take long.
class StunServers {
 public:
  explicit StunServers(const std::vector<DerpNode>& nodes);

  // Those that are known by now.
  std::vector<HostUdpEndpoint> endpoints() const;

 private:
  struct State;
  std::shared_ptr<State> state_;
};

}  // namespace tailcat
