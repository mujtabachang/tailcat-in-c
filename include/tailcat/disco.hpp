// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/protocol.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <variant>
#include <vector>

namespace tailcat {

// Tailscale's "disco" messages, with which two peers look for a direct path.

using DiscoTransactionId = std::array<std::uint8_t, 12>;

// "Does this path work?"
struct DiscoPing {
  DiscoTransactionId id{};
  Key32 node_key{};  // Of the sender. Zero if unknown. Not proof of anything.
  bool operator==(const DiscoPing&) const = default;
};

// The answer to a ping, sent back along the same path.
struct DiscoPong {
  DiscoTransactionId id{};
  HostUdpEndpoint source;  // Where the ping came from, as its receiver saw it.
  bool operator==(const DiscoPong&) const = default;
};

// Sent through the relay: "I may be reachable at these addresses. Ping them."
struct DiscoCallMeMaybe {
  std::vector<HostUdpEndpoint> endpoints;
  bool operator==(const DiscoCallMeMaybe&) const = default;
};

using DiscoMessage = std::variant<DiscoPing, DiscoPong, DiscoCallMeMaybe>;

// The disco key of the sender, or nothing if this is not a disco packet.
std::optional<Key32> disco_sender(std::span<const std::uint8_t> packet) noexcept;

std::vector<std::uint8_t> seal_disco(const NodeKeyPair& own, const Key32& peer_disco,
                                     const DiscoMessage& message);

// Returns nothing for a packet that is damaged, meant for another key, or of a
// kind that only newer versions of Tailscale know.
std::optional<DiscoMessage> open_disco(const NodeKeyPair& own,
                                       std::span<const std::uint8_t> packet);

}  // namespace tailcat
