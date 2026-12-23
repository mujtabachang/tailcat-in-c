// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <array>
#include <chrono>
#include <compare>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace tailcat {

struct HostUdpEndpoint {
  bool ipv6 = false;
  std::array<std::uint8_t, 16> address{};  // IPv4 uses the first four bytes.
  std::uint32_t scope = 0;
  std::uint16_t port = 0;

  auto operator<=>(const HostUdpEndpoint&) const = default;
};

// Reads a numeric address. Returns nothing for a host name.
std::optional<HostUdpEndpoint> parse_host_udp_endpoint(const std::string& address, bool ipv6,
                                                       std::uint16_t port);

// All addresses of a host, or none if the lookup fails. This can take long.
std::vector<HostUdpEndpoint> resolve_host_udp(const std::string& host, std::uint16_t port);

// Such as 192.0.2.1:80 or [2001:db8::1]:80.
std::string host_udp_endpoint_text(const HostUdpEndpoint& endpoint);

enum class UdpSend {
  kSent,
  kBusy,    // Too much is waiting to be sent. The datagram is lost.
  kFailed,  // For example, there is no way to this address.
};

struct HostUdpDatagram {
  HostUdpEndpoint source;
  std::vector<std::uint8_t> payload;
};

// A UDP socket of the host. No call on it waits, except wait_readable().
//
// UDP may lose data at any point, so sending reports failure only through its
// result, and receiving skips errors about earlier datagrams.
class HostUdpSocket {
 public:
  ~HostUdpSocket();
  HostUdpSocket(const HostUdpSocket&) = delete;
  HostUdpSocket& operator=(const HostUdpSocket&) = delete;

  // Not bound to a port until it first sends. Windows cannot receive or wait
  // on it before that. Returns null if the host lacks this address family.
  static std::shared_ptr<HostUdpSocket> open(bool ipv6);
  static std::shared_ptr<HostUdpSocket> bind(const std::string& host, std::uint16_t port);
  static std::shared_ptr<HostUdpSocket> connect(const std::string& host, std::uint16_t port);

  HostUdpEndpoint local_endpoint() const noexcept;
  std::uint16_t port() const noexcept { return local_endpoint().port; }
  bool send(std::span<const std::uint8_t> payload) noexcept;
  bool send_to(const HostUdpEndpoint& to, std::span<const std::uint8_t> payload) noexcept;
  UdpSend try_send_to(const HostUdpEndpoint& to, std::span<const std::uint8_t> payload) noexcept;
  std::optional<HostUdpDatagram> receive();

  // Waits until one of the sockets has something to receive or the time is up.
  // Returns which ones do, in the same order.
  static std::vector<bool> wait_readable(std::span<HostUdpSocket* const> sockets,
                                         std::chrono::milliseconds timeout);

  // For poll() and similar.
  std::intptr_t native_handle() const noexcept;

 private:
  struct Impl;
  explicit HostUdpSocket(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
