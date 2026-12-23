// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/derp_reconnect.hpp"

#include <algorithm>
#include <iostream>
#include <random>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

using Clock = std::chrono::steady_clock;

// Sockets cannot wake us up for the end of an attempt.
constexpr std::chrono::milliseconds kMaxBlindWait{10};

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

void ReconnectingDerpTransport::start_attempt() {
  try {
    attempt_ = std::async(std::launch::async, [&client = client_]() -> std::string {
      try {
        client.connect();
        return {};
      } catch (const std::runtime_error& e) {
        return *e.what() == '\0' ? "unknown error" : e.what();
      }
    });
  } catch (const std::system_error&) {
    back_off();  // No thread is available right now.
  }
}

void ReconnectingDerpTransport::finish_attempt() {
  const auto failure = attempt_.get();
  client_.also_wait_for(other_sockets_);  // They may have changed meanwhile.
  if (!failure.empty()) {
    back_off();
    if (log_ && last_failure_ != failure) {
      last_failure_ = failure;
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
  if (!usable()) return;
  try {
    client_.send_packet(destination, packet);
  } catch (const std::runtime_error& e) {
    lost(e.what());
  }
}

void ReconnectingDerpTransport::send_pong(const std::array<std::uint8_t, 8>& value) {
  if (!usable()) return;
  try {
    client_.send_pong(value);
  } catch (const std::runtime_error& e) {
    lost(e.what());
  }
}

void ReconnectingDerpTransport::also_wait_for(
    std::vector<std::shared_ptr<HostUdpSocket>> sockets) {
  other_sockets_ = std::move(sockets);
  if (!attempt_.valid()) client_.also_wait_for(other_sockets_);
}

// Waits for an attempt to end or for the next one to be due.
void ReconnectingDerpTransport::wait_for(std::chrono::milliseconds timeout) {
  if (!other_sockets_.empty()) {
    std::vector<HostUdpSocket*> sockets;
    for (const auto& socket : other_sockets_) sockets.push_back(socket.get());
    (void)HostUdpSocket::wait_readable(sockets, std::min(timeout, kMaxBlindWait));
  } else if (attempt_.valid()) {
    (void)attempt_.wait_for(timeout);
  } else {
    std::this_thread::sleep_for(timeout);
  }
}

std::optional<DerpFrame> ReconnectingDerpTransport::receive_for(
    std::chrono::milliseconds timeout) {
  if (!usable()) {
    if (attempt_.valid()) {
      wait_for(timeout);
      if (attempt_.wait_for(std::chrono::seconds{0}) == std::future_status::ready) {
        finish_attempt();
      }
    } else if (const auto now = Clock::now(); now < next_attempt_) {
      wait_for(std::min(timeout, std::chrono::ceil<std::chrono::milliseconds>(next_attempt_ - now)));
    } else {
      start_attempt();
    }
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
