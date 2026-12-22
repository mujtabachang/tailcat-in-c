// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/derp_reconnect.hpp"

#include <algorithm>
#include <iostream>
#include <random>
#include <stdexcept>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

using Clock = std::chrono::steady_clock;

// Wait between half of delay and all of it, so that the servers of a relay that
// restarts do not all return at the same moment.
std::chrono::milliseconds jittered(std::chrono::milliseconds delay) {
  static thread_local std::minstd_rand random{std::random_device{}()};
  std::uniform_int_distribution<long long> pick(delay.count() / 2, delay.count());
  return std::chrono::milliseconds(pick(random));
}

}  // namespace

void log_relay_change(const std::string& message) {
  std::cerr << "# " << message << '\n';
}

ReconnectingDerpTransport::ReconnectingDerpTransport(DerpHttpClient& client, Log log)
    : client_(client), log_(std::move(log)) {}

void ReconnectingDerpTransport::lost(const std::string& reason) {
  // A failed send may have written part of a frame, so the connection cannot be
  // used again.
  client_.close();
  if (Clock::now() - connected_at_ >= kStableAfter) retry_delay_ = {};
  back_off();
  last_failure_.clear();
  if (log_) log_("lost the relay connection, reconnecting: " + reason);
}

void ReconnectingDerpTransport::back_off() {
  retry_delay_ = std::clamp(retry_delay_ * 2, kFirstRetryDelay, kMaxRetryDelay);
  next_attempt_ = Clock::now() + jittered(retry_delay_);
}

void ReconnectingDerpTransport::reconnect() {
  try {
    client_.connect();
  } catch (const std::runtime_error& e) {
    back_off();
    if (log_ && last_failure_ != e.what()) {
      last_failure_ = e.what();
      log_("cannot reach the relay yet, still trying: " + last_failure_);
    }
    return;
  }
  connected_at_ = Clock::now();
  ++reconnects_;
  if (log_) log_("reconnected to the relay");
}

void ReconnectingDerpTransport::send_packet(const Key32& destination,
                                            const std::vector<std::uint8_t>& packet) {
  if (!client_.connected()) return;
  try {
    client_.send_packet(destination, packet);
  } catch (const std::runtime_error& e) {
    lost(e.what());
  }
}

void ReconnectingDerpTransport::send_pong(const std::array<std::uint8_t, 8>& value) {
  if (!client_.connected()) return;
  try {
    client_.send_pong(value);
  } catch (const std::runtime_error& e) {
    lost(e.what());
  }
}

std::optional<DerpFrame> ReconnectingDerpTransport::receive_for(
    std::chrono::milliseconds timeout) {
  if (!client_.connected()) {
    const auto now = Clock::now();
    if (now < next_attempt_) {
      std::this_thread::sleep_for(std::min<Clock::duration>(timeout, next_attempt_ - now));
      return std::nullopt;
    }
    reconnect();
    return std::nullopt;
  }
  try {
    return client_.receive_for(timeout);
  } catch (const std::runtime_error& e) {
    lost(e.what());
    return std::nullopt;
  }
}

}  // namespace tailcat
