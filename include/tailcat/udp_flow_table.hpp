// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <map>
#include <utility>

namespace tailcat {

// UDP has no connections, so a flow (one client socket talking to one port)
// ends when it has been quiet for a while. A new flow beyond the limit replaces
// the one that has been quiet longest: DNS clients use a new port per question.
struct UdpFlowLimits {
  std::size_t flows = 256;
  std::chrono::milliseconds idle = std::chrono::minutes(2);  // As upstream.
};

// Datagrams taken from one host socket per round, so that a flood on one
// cannot keep the event loop from everything else.
inline constexpr int kMaxUdpBurst = 128;

template <typename Key, typename Flow>
class UdpFlowTable {
 public:
  explicit UdpFlowTable(UdpFlowLimits limits) : limits_(limits) {}

  // The flow for this key, made by `make` if there is none.
  template <typename Make>
  Flow& use(const Key& key, Make make) {
    auto it = flows_.find(key);
    if (it == flows_.end()) {
      auto flow = make();
      if (flows_.size() >= limits_.flows) {
        flows_.erase(std::min_element(flows_.begin(), flows_.end(), [](const auto& a, const auto& b) {
          return a.second.used < b.second.used;
        }));
      }
      it = flows_.emplace(key, Entry{std::move(flow), {}}).first;
    }
    it->second.used = Clock::now();
    return it->second.flow;
  }

  // Calls `visit` for each flow. It returns whether the flow carried anything.
  template <typename Visit>
  void visit_all(Visit visit) {
    for (auto& [key, entry] : flows_) {
      if (visit(key, entry.flow)) entry.used = Clock::now();
    }
  }

  // Ends the flows whose key matches.
  template <typename Match>
  void remove_if(Match match) {
    std::erase_if(flows_, [&](const auto& item) { return match(item.first); });
  }

  void expire() {
    const auto oldest = Clock::now() - limits_.idle;
    std::erase_if(flows_, [oldest](const auto& item) { return item.second.used < oldest; });
  }

  std::size_t size() const noexcept { return flows_.size(); }

 private:
  using Clock = std::chrono::steady_clock;
  struct Entry {
    Flow flow;
    Clock::time_point used;
  };
  UdpFlowLimits limits_;
  std::map<Key, Entry> flows_;
};

}  // namespace tailcat
