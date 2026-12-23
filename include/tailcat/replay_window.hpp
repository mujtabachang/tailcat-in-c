// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <bitset>
#include <cstddef>
#include <cstdint>

namespace tailcat {

// Remembers which WireGuard packets have arrived, to drop second copies. The
// window of wireguard-lwip holds 32 packets. That is too few when packets change
// from the relay to a faster direct path and overtake those still under way.
class ReplayWindow {
 public:
  static constexpr std::size_t kSize = 2048U;

  // Whether the packet is new. Packets that are too old to tell are not.
  bool accept(std::uint64_t counter) {
    if (counter >= next_) {
      if (counter - next_ >= kSize) {
        seen_.reset();
      } else {
        for (auto it = next_; it < counter; ++it) seen_.reset(it % kSize);
      }
      next_ = counter + 1U;
    } else if (next_ - counter > kSize || seen_.test(counter % kSize)) {
      return false;
    }
    seen_.set(counter % kSize);
    return true;
  }

 private:
  std::bitset<kSize> seen_;
  std::uint64_t next_ = 0U;  // After the newest packet.
};

}  // namespace tailcat
