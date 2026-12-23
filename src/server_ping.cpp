// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/server_ping.hpp"

#include "tailcat/duration.hpp"
#include "tailcat/host_udp.hpp"

#include <algorithm>
#include <cstdint>

namespace tailcat {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

void pump_once(TailcatClientDataPlane& data, Clock::time_point end) {
  const auto left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now());
  (void)data.pump_for(std::clamp<std::chrono::milliseconds>(left, 0ms, 20ms));
}

}  // namespace

void run_until(TailcatClientDataPlane& data, Clock::time_point end) {
  while (Clock::now() < end) pump_once(data, end);
}

std::optional<DirectTransport::PingAnswer> ping_server(TailcatClientDataPlane& data,
                                                       DirectTransport& paths, const Key32& server,
                                                       Clock::time_point end) {
  data.nudge();
  paths.start_ping(server);
  auto answer = paths.take_ping_answer();
  while (!answer && Clock::now() < end) {
    pump_once(data, end);
    answer = paths.take_ping_answer();
  }
  return answer;
}

std::string path_text(const DirectTransport::PingAnswer& answer, const DerpRegion& region) {
  if (answer.endpoint) return host_udp_endpoint_text(*answer.endpoint);
  return "DERP(" +
         (region.region_code.empty() ? std::to_string(region.region_id) : region.region_code) + ")";
}

std::string delay_text(std::chrono::nanoseconds delay) {
  constexpr std::int64_t step = 10'000;
  return duration_text(std::chrono::microseconds((delay.count() + step / 2) / step * step / 1000));
}

}  // namespace tailcat
