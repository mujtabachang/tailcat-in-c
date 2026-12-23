// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/protocol.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace tailcat {

struct DerpMap {
  std::vector<DerpRegion> regions;
};

// The public relays, or as upstream, the list at the URL in the environment
// variable TAILCAT_DERPMAP_URL.
std::string default_derp_map_url();
DerpMap fetch_derp_map(const std::string& url = default_derp_map_url());
// The first region. New servers use nearest_derp_region() instead.
DerpRegion select_derp_region(const DerpMap& map);
DerpRegion region_by_id(const DerpMap& map, std::int64_t region_id);
DerpNode primary_derp_node(const DerpRegion& region);

}  // namespace tailcat
