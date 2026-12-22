// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/derp_http.hpp"
#include "tailcat/derp_transport.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace tailcat {

// Keeps a long-running command on its relay: when the DERP connection fails, receive_for
// reconnects with the same node key, retrying until it succeeds.
//
// Packets sent while disconnected are dropped. WireGuard and TCP retransmit, so
// sessions continue once the relay is back.
class ReconnectingDerpTransport final : public DerpTransport {
 public:
  using Log = std::function<void(const std::string&)>;

  static constexpr std::chrono::milliseconds kFirstRetryDelay{250};
  static constexpr std::chrono::milliseconds kMaxRetryDelay{5000};
  // A connection that ends sooner than this counts as a failed attempt, so that
  // a relay that accepts and then closes is not retried ever faster.
  static constexpr std::chrono::milliseconds kStableAfter{10'000};

  // client must outlive this object. Call client.connect() first, so that a
  // relay that cannot be reached at startup is reported as an error.
  explicit ReconnectingDerpTransport(DerpHttpClient& client, Log log = {});

  void send_packet(const Key32& destination,
                   const std::vector<std::uint8_t>& packet) override;
  void send_pong(const std::array<std::uint8_t, 8>& value) override;

  // While disconnected, a call that makes an attempt can exceed timeout by the
  // time the attempt takes.
  std::optional<DerpFrame> receive_for(std::chrono::milliseconds timeout) override;
  std::uint64_t reconnects() const noexcept override { return reconnects_; }

 private:
  void lost(const std::string& reason);
  void reconnect();
  void back_off();

  DerpHttpClient& client_;
  Log log_;
  std::chrono::milliseconds retry_delay_{0};
  std::chrono::steady_clock::time_point connected_at_ = std::chrono::steady_clock::now();
  std::chrono::steady_clock::time_point next_attempt_{};
  std::string last_failure_;
  std::uint64_t reconnects_ = 0U;
};

// Prints the messages of ReconnectingDerpTransport to stderr.
void log_relay_change(const std::string& message);

}  // namespace tailcat
