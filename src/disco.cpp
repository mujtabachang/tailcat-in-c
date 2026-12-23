// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/disco.hpp"

#include <algorithm>
#include <cstddef>
#include <stdexcept>

namespace tailcat {
namespace {

constexpr std::array<std::uint8_t, 6> kMagic{'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
constexpr std::size_t kHeader = kMagic.size() + 32U;
constexpr std::size_t kNonce = 24U;
constexpr std::uint8_t kPing = 1U;
constexpr std::uint8_t kPong = 2U;
constexpr std::uint8_t kCallMeMaybe = 3U;
constexpr std::uint8_t kVersion = 0U;
constexpr std::size_t kEndpointSize = 18U;
constexpr std::array<std::uint8_t, 12> kMappedPrefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

void append_endpoint(std::vector<std::uint8_t>& out, const HostUdpEndpoint& endpoint) {
  if (endpoint.ipv6) {
    out.insert(out.end(), endpoint.address.begin(), endpoint.address.end());
  } else {
    out.insert(out.end(), kMappedPrefix.begin(), kMappedPrefix.end());
    out.insert(out.end(), endpoint.address.begin(), endpoint.address.begin() + 4);
  }
  out.push_back(static_cast<std::uint8_t>(endpoint.port >> 8U));
  out.push_back(static_cast<std::uint8_t>(endpoint.port & 0xffU));
}

HostUdpEndpoint read_endpoint(const std::uint8_t* data) {
  HostUdpEndpoint out;
  if (std::equal(kMappedPrefix.begin(), kMappedPrefix.end(), data)) {
    std::copy_n(data + kMappedPrefix.size(), 4U, out.address.begin());
  } else {
    out.ipv6 = true;
    std::copy_n(data, 16U, out.address.begin());
  }
  out.port = static_cast<std::uint16_t>((data[16] << 8U) | data[17]);
  return out;
}

std::vector<std::uint8_t> encode(const DiscoPing& ping) {
  std::vector<std::uint8_t> out{kPing, kVersion};
  out.insert(out.end(), ping.id.begin(), ping.id.end());
  if (ping.node_key != Key32{}) {
    out.insert(out.end(), ping.node_key.begin(), ping.node_key.end());
  }
  return out;
}

std::vector<std::uint8_t> encode(const DiscoPong& pong) {
  std::vector<std::uint8_t> out{kPong, kVersion};
  out.insert(out.end(), pong.id.begin(), pong.id.end());
  append_endpoint(out, pong.source);
  return out;
}

std::vector<std::uint8_t> encode(const DiscoCallMeMaybe& call) {
  std::vector<std::uint8_t> out{kCallMeMaybe, kVersion};
  for (const auto& endpoint : call.endpoints) append_endpoint(out, endpoint);
  return out;
}

std::optional<DiscoMessage> decode(const std::vector<std::uint8_t>& plain) {
  if (plain.size() < 2U) return std::nullopt;
  const auto body = std::span(plain).subspan(2U);
  // Longer messages than expected are fine, as they are for Tailscale.
  if (plain[0] == kPing) {
    DiscoPing ping;
    if (body.size() < ping.id.size()) return std::nullopt;
    std::copy_n(body.begin(), ping.id.size(), ping.id.begin());
    if (body.size() >= ping.id.size() + ping.node_key.size()) {
      std::copy_n(body.begin() + ping.id.size(), ping.node_key.size(), ping.node_key.begin());
    }
    return ping;
  }
  if (plain[0] == kPong) {
    DiscoPong pong;
    if (body.size() < pong.id.size() + kEndpointSize) return std::nullopt;
    std::copy_n(body.begin(), pong.id.size(), pong.id.begin());
    pong.source = read_endpoint(body.data() + pong.id.size());
    return pong;
  }
  if (plain[0] == kCallMeMaybe) {
    if (plain[1] != kVersion || body.size() % kEndpointSize != 0U) return std::nullopt;
    DiscoCallMeMaybe call;
    for (std::size_t at = 0U; at < body.size(); at += kEndpointSize) {
      call.endpoints.push_back(read_endpoint(body.data() + at));
    }
    return call;
  }
  return std::nullopt;
}

}  // namespace

std::optional<Key32> disco_sender(std::span<const std::uint8_t> packet) noexcept {
  if (packet.size() < kHeader + kNonce ||
      !std::equal(kMagic.begin(), kMagic.end(), packet.begin())) {
    return std::nullopt;
  }
  Key32 out{};
  std::copy_n(packet.begin() + kMagic.size(), out.size(), out.begin());
  return out;
}

std::vector<std::uint8_t> seal_disco(const NodeKeyPair& own, const Key32& peer_disco,
                                     const DiscoMessage& message) {
  const auto plain = std::visit([](const auto& value) { return encode(value); }, message);
  const auto box = nacl_box_seal(own.private_key, peer_disco, plain);
  std::vector<std::uint8_t> out(kMagic.begin(), kMagic.end());
  out.insert(out.end(), own.public_key.begin(), own.public_key.end());
  out.insert(out.end(), box.begin(), box.end());
  return out;
}

std::optional<DiscoMessage> open_disco(const NodeKeyPair& own,
                                       std::span<const std::uint8_t> packet) {
  const auto sender = disco_sender(packet);
  if (!sender) return std::nullopt;
  try {
    return decode(nacl_box_open(own.private_key, *sender,
                                {packet.begin() + static_cast<std::ptrdiff_t>(kHeader),
                                 packet.end()}));
  } catch (const std::runtime_error&) {
    return std::nullopt;
  }
}

}  // namespace tailcat
