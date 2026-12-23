// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_tcp.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/udp_flow_table.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace tailcat {

// Whether a SOCKS5 host name means the Tailcat server: "server.tailcat", its
// own tc... address, or no name at all, as upstream.
bool is_socks_server_name(std::string_view host, std::string_view server_address);

// The server that a SOCKS5 host name means if it is a Tailcat address.
std::optional<ConnInfo> parse_socks_tailcat_address(std::string_view host);

// One SOCKS5 client that asked for UDP ASSOCIATE. It lasts as long as the TCP
// connection on which the client asked.
class SocksUdpAssociation {
 public:
  // Opens a UDP port for a client whose request has been read, and tells the
  // client which one. Answers with a failure and throws if there is none.
  static std::shared_ptr<SocksUdpAssociation> open(std::shared_ptr<HostTcpStream> control);

  // Blocks until the client closes its TCP connection.
  void wait() noexcept;
  // Wakes wait().
  void close() noexcept;
  bool closed() const noexcept { return closed_; }

  HostUdpSocket& socket() noexcept { return *socket_; }
  // Only the client itself may use the port (RFC 1928, section 7).
  bool allows(const HostUdpEndpoint& source) const noexcept;

 private:
  SocksUdpAssociation() = default;
  std::shared_ptr<HostTcpStream> control_;
  std::shared_ptr<HostUdpSocket> socket_;
  std::array<std::uint8_t, 16> client_{};
  std::atomic<bool> closed_{false};
};

// Carries the datagrams of all associations to one Tailcat server or, through it, to
// other hosts, and to other Tailcat servers, and the answers back. The network stack must
// outlive this object.
class SocksUdpRelay {
 public:
  // Returns an address once it is known and can be reached. Throws if it cannot.
  using Pending = std::function<std::optional<Ip6Address>()>;
  // Starts to connect to another server.
  using ConnectOther = std::function<Pending(const ConnInfo&)>;

  // Without a server, only other servers can be reached.
  SocksUdpRelay(std::optional<Ip6Address> server, std::string server_address,
                UdpFlowLimits limits = {}, ConnectOther connect_other = {});
  ~SocksUdpRelay();
  SocksUdpRelay(const SocksUdpRelay&) = delete;
  SocksUdpRelay& operator=(const SocksUdpRelay&) = delete;

  void add(std::shared_ptr<SocksUdpAssociation> association);
  void poll();
  std::size_t association_count() const noexcept;
  std::size_t flow_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
