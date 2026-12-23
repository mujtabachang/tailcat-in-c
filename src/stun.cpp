// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/stun.hpp"

#include <algorithm>
#include <cstddef>
#include <mutex>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

constexpr std::array<std::uint8_t, 4> kStunCookie{0x21, 0x12, 0xa4, 0x42};
constexpr std::size_t kStunHeader = 20U;

void append_u16(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
  out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

std::uint32_t crc32(std::span<const std::uint8_t> data) {
  std::uint32_t crc = 0xffffffffU;
  for (const auto byte : data) {
    crc ^= byte;
    for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1U) ^ ((crc & 1U) != 0U ? 0xedb88320U : 0U);
  }
  return ~crc;
}

std::uint32_t read_u16(std::span<const std::uint8_t> data, std::size_t at) {
  return (static_cast<std::uint32_t>(data[at]) << 8U) | data[at + 1U];
}

}  // namespace

std::vector<std::uint8_t> make_stun_request(const StunTransactionId& id) {
  constexpr std::string_view software = "tailnode";
  constexpr std::uint32_t fingerprint_size = 8U;
  std::vector<std::uint8_t> out;
  append_u16(out, 0x0001U);  // Binding request.
  append_u16(out, 4U + static_cast<std::uint32_t>(software.size()) + fingerprint_size);
  out.insert(out.end(), kStunCookie.begin(), kStunCookie.end());
  out.insert(out.end(), id.begin(), id.end());
  append_u16(out, 0x8022U);  // SOFTWARE.
  append_u16(out, static_cast<std::uint32_t>(software.size()));
  out.insert(out.end(), software.begin(), software.end());
  const auto fingerprint = crc32(out) ^ 0x5354554eU;
  append_u16(out, 0x8028U);  // FINGERPRINT.
  append_u16(out, 4U);
  append_u16(out, fingerprint >> 16U);
  append_u16(out, fingerprint & 0xffffU);
  return out;
}

bool parse_stun_response(std::span<const std::uint8_t> packet, StunTransactionId& id) {
  if (packet.size() < kStunHeader || packet[0] != 0x01U || packet[1] != 0x01U ||
      !std::equal(kStunCookie.begin(), kStunCookie.end(), packet.begin() + 4)) {
    return false;
  }
  std::copy_n(packet.begin() + 8, id.size(), id.begin());
  return true;
}

std::optional<HostUdpEndpoint> parse_stun_address(std::span<const std::uint8_t> packet) {
  constexpr std::uint32_t mapped_address = 0x0001U;
  constexpr std::uint32_t xor_mapped_address = 0x0020U;
  if (packet.size() < kStunHeader) return std::nullopt;
  const auto end = std::min(packet.size(), kStunHeader + read_u16(packet, 2U));
  std::optional<HostUdpEndpoint> plain;
  for (std::size_t at = kStunHeader; at + 4U <= end;) {
    const auto type = read_u16(packet, at);
    const auto size = read_u16(packet, at + 2U);
    at += 4U;
    if (at + size > end) break;
    const bool obscured = type == xor_mapped_address;
    if ((obscured || type == mapped_address) && size >= 8U) {
      HostUdpEndpoint out;
      out.ipv6 = packet[at + 1U] == 2U;
      const std::size_t length = out.ipv6 ? 16U : 4U;
      if (size < 4U + length) break;
      out.port = static_cast<std::uint16_t>(read_u16(packet, at + 2U));
      std::copy_n(packet.begin() + static_cast<std::ptrdiff_t>(at + 4U), length,
                  out.address.begin());
      if (!obscured) {
        plain = out;
      } else {
        // XORed with the cookie and the ID, so that NATs do not rewrite it.
        out.port = static_cast<std::uint16_t>(out.port ^ read_u16(packet, 4U));
        for (std::size_t i = 0; i < length; ++i) {
          out.address[i] = static_cast<std::uint8_t>(out.address[i] ^ packet[4U + i]);
        }
        return out;
      }
    }
    at += (size + 3U) & ~3U;
  }
  return plain;
}

struct StunServers::State {
  mutable std::mutex mutex;
  std::vector<HostUdpEndpoint> endpoints;
};

StunServers::StunServers(const std::vector<DerpNode>& nodes) : state_(std::make_shared<State>()) {
  std::vector<std::pair<std::string, std::uint16_t>> names;
  for (const auto& node : nodes) {
    const auto port = node.stun_port == 0 ? kDefaultStunPort : node.stun_port;
    if (port < 0 || port > 65535) continue;  // A negative port turns this off.
    const auto number = static_cast<std::uint16_t>(port);
    bool known = false;
    for (const bool ipv6 : {false, true}) {
      if (const auto it = parse_host_udp_endpoint(ipv6 ? node.ipv6 : node.ipv4, ipv6, number)) {
        state_->endpoints.push_back(*it);
        known = true;
      }
    }
    if (!known && !node.host_name.empty()) names.emplace_back(node.host_name, number);
  }
  if (names.empty()) return;
  try {
    std::thread([state = state_, names = std::move(names)] {
      for (const auto& [name, port] : names) {
        const auto found = resolve_host_udp(name, port);
        std::lock_guard<std::mutex> lock(state->mutex);
        state->endpoints.insert(state->endpoints.end(), found.begin(), found.end());
      }
    }).detach();
  } catch (const std::system_error&) {
    // Without a thread there is no public address, only local ones.
  }
}

std::vector<HostUdpEndpoint> StunServers::endpoints() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->endpoints;
}

}  // namespace tailcat
