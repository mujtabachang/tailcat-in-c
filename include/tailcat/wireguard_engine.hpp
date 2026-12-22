// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace tailcat {

struct WireGuardPacketResult {
  std::vector<std::uint8_t> outbound;
  std::optional<std::vector<std::uint8_t>> plaintext_ip;
  bool session_established = false;
};

// One native WireGuard peer relationship. Tailcat's DERP layer determines the
// outer packet destination/source, so this engine only owns WireGuard's Noise
// handshake, preshared-key mixing, replay protection and transport encryption.
class WireGuardPeerEngine {
 public:
  WireGuardPeerEngine(NodeKeyPair local_identity, Key32 peer_public,
                      std::optional<Key32> preshared_key = std::nullopt);
  ~WireGuardPeerEngine();
  WireGuardPeerEngine(const WireGuardPeerEngine&) = delete;
  WireGuardPeerEngine& operator=(const WireGuardPeerEngine&) = delete;
  WireGuardPeerEngine(WireGuardPeerEngine&&) noexcept;
  WireGuardPeerEngine& operator=(WireGuardPeerEngine&&) noexcept;

  static bool is_handshake_initiation(std::span<const std::uint8_t> packet) noexcept;
  std::vector<std::uint8_t> create_handshake_initiation();
  WireGuardPacketResult handle_packet(std::span<const std::uint8_t> packet);

  // For the event loop. Both return the datagrams to transmit now, in order,
  // including a handshake initiation when one is due.
  //
  // send_ip_packet() encrypts a packet. Without a usable key it holds the packet,
  // up to a limit, until a new key has been agreed. poll() releases held packets
  // and retries lost handshakes; call it after handle_packet() and regularly.
  std::vector<std::vector<std::uint8_t>> send_ip_packet(
      std::span<const std::uint8_t> packet);
  std::vector<std::vector<std::uint8_t>> poll();

  // The steps send_ip_packet() is made of, for callers that do their own holding.
  //
  // Call before sending each packet. Returns a handshake initiation to send when
  // the session key is due for renewal, at most once every five seconds.
  std::optional<std::vector<std::uint8_t>> renewal_handshake();
  // Returns nothing while there is no usable key.
  std::optional<std::vector<std::uint8_t>> encrypt_ip_packet(
      std::span<const std::uint8_t> packet);

  bool session_established() const noexcept;
  // Time since the last authenticated packet from the peer, or since this object
  // was created.
  std::chrono::milliseconds quiet_for() const noexcept;
  const Key32& peer_public_key() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
