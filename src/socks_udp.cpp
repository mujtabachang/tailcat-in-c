// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/socks_udp.hpp"

#include "tailcat/lwip_udp.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <iostream>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

namespace tailcat {
namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t kIpv4 = 0x01U;
constexpr std::uint8_t kName = 0x03U;
constexpr std::uint8_t kIpv6 = 0x04U;

struct UdpRequest {
  std::size_t header_size = 0U;  // What follows is the client's data.
  std::optional<std::string_view> name;  // Nothing if the target is an IP address.
  std::uint16_t port = 0U;
};

// Reads the header in front of each datagram: two zero bytes, a fragment
// number, the target's address type, address and port. Fragments are optional
// in SOCKS5, and a proxy without them must drop them.
std::optional<UdpRequest> parse_request(std::span<const std::uint8_t> data) {
  if (data.size() < 5U || data[0] != 0U || data[1] != 0U || data[2] != 0U) return std::nullopt;
  UdpRequest out;
  std::size_t port_at = 0U;
  switch (data[3]) {
    case kIpv4: port_at = 4U + 4U; break;
    case kIpv6: port_at = 4U + 16U; break;
    case kName: port_at = 5U + data[4]; break;
    default: return std::nullopt;
  }
  out.header_size = port_at + 2U;
  if (data.size() < out.header_size) return std::nullopt;
  if (data[3] == kName) {
    out.name = std::string_view(reinterpret_cast<const char*>(data.data()) + 5U, data[4]);
  }
  out.port = static_cast<std::uint16_t>((data[port_at] << 8U) | data[port_at + 1U]);
  return out;
}

Bytes associate_reply(const HostUdpEndpoint& endpoint) {
  Bytes out = {0x05U, 0x00U, 0x00U, endpoint.ipv6 ? kIpv6 : kIpv4};
  out.insert(out.end(), endpoint.address.begin(),
             endpoint.address.begin() + (endpoint.ipv6 ? 16 : 4));
  out.push_back(static_cast<std::uint8_t>(endpoint.port >> 8U));
  out.push_back(static_cast<std::uint8_t>(endpoint.port & 0xffU));
  return out;
}

}  // namespace

bool is_socks_server_name(std::string_view host, std::string_view server_address) {
  constexpr std::string_view name = "server.tailcat";
  if (host.empty() || host == server_address) return true;
  return std::equal(host.begin(), host.end(), name.begin(), name.end(), [](char a, char b) {
    return (a >= 'A' && a <= 'Z' ? static_cast<char>(a - 'A' + 'a') : a) == b;
  });
}

std::shared_ptr<SocksUdpAssociation> SocksUdpAssociation::open(
    std::shared_ptr<HostTcpStream> control) {
  std::shared_ptr<SocksUdpAssociation> out(new SocksUdpAssociation());
  out->control_ = std::move(control);
  try {
    // On the address that the client already reaches.
    out->socket_ = HostUdpSocket::bind(out->control_->local_address(), 0U);
    const auto local = out->socket_->local_endpoint();
    const auto remote = out->control_->remote_address();
    const auto client =
        parse_host_udp_endpoint(remote.substr(0U, remote.find('%')), local.ipv6, 0U);
    if (!client || local.port == 0U) throw std::runtime_error("no address for SOCKS5 UDP");
    out->client_ = client->address;
    out->control_->write_all(associate_reply(local));
  } catch (const std::exception&) {
    const Bytes failure = {0x05U, 0x01U, 0x00U, kIpv4, 0U, 0U, 0U, 0U, 0U, 0U};
    try {
      out->control_->write_all(failure);
    } catch (const std::exception&) {
      // The client is gone already.
    }
    throw;
  }
  return out;
}

void SocksUdpAssociation::wait() noexcept {
  try {
    while (!control_->read_some().empty()) {
      // The client has nothing more to say here.
    }
  } catch (const std::exception&) {
    // A broken connection ends the association like a closed one.
  }
  closed_ = true;
}

void SocksUdpAssociation::close() noexcept {
  closed_ = true;
  control_->close();
}

bool SocksUdpAssociation::allows(const HostUdpEndpoint& source) const noexcept {
  return source.address == client_;
}

struct SocksUdpRelay::Impl {
  // The association, the client's own address and port, and the header of its
  // datagrams, which names the target. Answers start with the same header.
  using Key = std::tuple<std::uint64_t, HostUdpEndpoint, Bytes>;

  Ip6Address server;
  std::string server_address;
  std::map<std::uint64_t, std::shared_ptr<SocksUdpAssociation>> associations;
  std::uint64_t next_id = 0U;
  UdpFlowTable<Key, std::shared_ptr<LwipUdpSocket>> flows;
  bool explained = false;

  Impl(const Ip6Address& address, std::string name, UdpFlowLimits limits)
      : server(address), server_address(std::move(name)), flows(limits) {}

  void remove_closed() {
    for (auto it = associations.begin(); it != associations.end();) {
      if (!it->second->closed()) {
        ++it;
        continue;
      }
      flows.remove_if([id = it->first](const Key& key) { return std::get<0>(key) == id; });
      it->second->close();
      it = associations.erase(it);
    }
  }

  void to_tunnel() {
    std::vector<HostUdpSocket*> sockets;
    sockets.reserve(associations.size());
    for (const auto& [id, association] : associations) sockets.push_back(&association->socket());
    const auto ready = HostUdpSocket::wait_readable(sockets, std::chrono::milliseconds{0});
    std::size_t index = 0U;
    for (const auto& [id, association] : associations) {
      if (!ready[index++]) continue;
      for (int i = 0; i < kMaxUdpBurst; ++i) {
        const auto datagram = association->socket().receive();
        if (!datagram) break;
        if (association->allows(datagram->source)) send(id, *datagram);
      }
    }
  }

  void send(std::uint64_t id, const HostUdpDatagram& datagram) {
    const auto request = parse_request(datagram.payload);
    if (!request) return;
    if (!request->name || !is_socks_server_name(*request->name, server_address)) {
      // SOCKS5 has no way to tell the client.
      if (!explained) {
        std::cerr << "# SOCKS5 UDP reaches only server.tailcat; dropping datagrams for others\n";
      }
      explained = true;
      return;
    }
    if (request->port == 0U) return;
    const auto data = std::span(datagram.payload);
    const auto header = data.first(request->header_size);
    try {
      const auto& tunnel = flows.use({id, datagram.source, Bytes(header.begin(), header.end())},
                                     [&] { return LwipUdpSocket::connect(server, request->port); });
      tunnel->send(data.subspan(request->header_size));
    } catch (const std::exception&) {
      // Too large or out of memory. Drop it, as a busy network would.
    }
  }

  void to_host() {
    flows.visit_all([&](const Key& key, const auto& tunnel) {
      const auto& [id, client, header] = key;
      bool moved = false;
      while (const auto datagram = tunnel->receive()) {
        Bytes answer = header;
        answer.insert(answer.end(), datagram->payload.begin(), datagram->payload.end());
        (void)associations.at(id)->socket().send_to(client, answer);
        moved = true;
      }
      return moved;
    });
  }
};

SocksUdpRelay::SocksUdpRelay(const Ip6Address& server, std::string server_address,
                             UdpFlowLimits limits)
    : impl_(std::make_unique<Impl>(server, std::move(server_address), limits)) {}
SocksUdpRelay::~SocksUdpRelay() {
  for (const auto& [id, association] : impl_->associations) association->close();
}
void SocksUdpRelay::add(std::shared_ptr<SocksUdpAssociation> association) {
  impl_->associations.emplace(impl_->next_id++, std::move(association));
}
void SocksUdpRelay::poll() {
  impl_->remove_closed();
  impl_->to_tunnel();
  impl_->to_host();
  impl_->flows.expire();
}
std::size_t SocksUdpRelay::association_count() const noexcept {
  return impl_->associations.size();
}
std::size_t SocksUdpRelay::flow_count() const noexcept { return impl_->flows.size(); }

}  // namespace tailcat
