// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/client_session.hpp"

#include "tailcat/derp_map.hpp"
#include "tailcat/saved_key.hpp"

#include <stdexcept>

namespace tailcat {

NodeKeyPair runtime_identity(const std::string& key_name) {
  if (key_name == "new") return generate_node_key();
  if (!key_name.empty()) return load_saved_tailcat_key(key_name).identity;
  if (saved_tailcat_key_exists("client-default")) {
    return load_saved_tailcat_key("client-default").identity;
  }
  return generate_node_key();
}

DerpRegion resolve_region(const ConnInfo& info) {
  if (!info.regions.empty() && info.regions.front().region_id == 0) {
    auto region = info.regions.front();
    region.region_id = 1;  // As upstream. Relays of one's own have no number.
    return region;
  }
  if (!info.regions.empty()) {
    if (info.region_id != 0) {
      for (const auto& region : info.regions) {
        if (region.region_id == info.region_id) return region;
      }
    }
    return info.regions.front();
  }
  if (info.region_id == 0) {
    throw std::runtime_error("tailcat address contains no DERP region");
  }
  return region_by_id(fetch_derp_map(),
                      info.region_id);
}

}  // namespace tailcat
