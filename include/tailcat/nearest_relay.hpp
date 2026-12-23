// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/derp_map.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <vector>

namespace tailcat {

using StunTransactionId = std::array<std::uint8_t, 12>;

// The binding request that Tailscale's relays answer. They ignore requests
// without this software name and a fingerprint.
std::vector<std::uint8_t> make_stun_request(const StunTransactionId& id);
// Whether the packet is a successful answer. Fills in the request it answers.
bool parse_stun_response(std::span<const std::uint8_t> packet, StunTransactionId& id);

struct RelayDelay {
  std::int64_t region_id = 0;
  std::chrono::microseconds delay{};
};

struct RelayProbeTimeouts {
  std::chrono::milliseconds udp{1000};
  std::chrono::milliseconds https{3000};
};

// Round-trip time to each region that answers, nearest first. Asks over UDP,
// and times HTTPS connections only if no region answers that. Never throws for
// network errors: a region that cannot be reached is left out.
std::vector<RelayDelay> measure_relays(const DerpMap& map, RelayProbeTimeouts timeouts = {});

// The nearest region, or the first one in the map if none answers.
DerpRegion nearest_derp_region(const DerpMap& map, const std::vector<RelayDelay>& delays);

}  // namespace tailcat
