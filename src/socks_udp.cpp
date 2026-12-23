// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/socks_udp.hpp"

#include "tailcat/exit_node.hpp"
#include "tailcat/lwip_udp.hpp"
#include "tailcat/protocol.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <thread>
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
  std::string host;              // A name or a numeric address.
  std::uint16_t port = 0U;
};

std::string numeric_host(std::span<const std::uint8_t> address) {
  HostUdpEndpoint endpoint;
  endpoint.ipv6 = address.size() == 16U;
  std::copy(address.begin(), address.end(), endpoint.address.begin());
  auto text = host_udp_endpoint_text(endpoint);
  text.erase(text.rfind(':'));
  return endpoint.ipv6 ? text.substr(1U, text.size() - 2U) : text;
}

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
    out.host.assign(data.begin() + 5, data.begin() + static_cast<std::ptrdiff_t>(port_at));
  } else {
    out.host = numeric_host(data.subspan(4U, port_at - 4U));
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

// Finds the address of a host on a thread of its own, because it can take long.
class PendingAddress {
 public:
  explicit PendingAddress(std::string host) : state_(std::make_shared<State>()) {
    std::thread([state = state_, host = std::move(host)] {
      const auto address = resolve_exit_node_address(host);
      std::lock_guard<std::mutex> lock(state->mutex);
      state->address = address;
      state->done = true;
    }).detach();
  }

  // Nothing while the lookup runs. Throws if the host is unknown.
  std::optional<Ip6Address> operator()() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->done && !state_->address) throw std::runtime_error("unknown host");
    return state_->address;
  }

 private:
  struct State {
    std::mutex mutex;
    bool done = false;
    std::optional<Ip6Address> address;
  };
  std::shared_ptr<State> state_;
};

// Datagrams of one flow that wait for the address of their target.
constexpr std::size_t kMaxWaiting = 16U;
// Names being looked up at once, each on its own thread.
constexpr std::size_t kMaxLookups = 32U;

}  // namespace

std::optional<ConnInfo> parse_socks_tailcat_address(std::string_view host) {
  if (!host.starts_with("tc") || host.find('.') != std::string_view::npos) return std::nullopt;
  try {
    return parse_tailcat_addr(host);
  } catch (const std::exception&) {
    return std::nullopt;  // An ordinary name that starts like one.
  }
}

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
  struct Flow {
    std::shared_ptr<LwipUdpSocket> tunnel;  // Null until the target's address is known.
    std::uint16_t port = 0U;
    Pending address;      // Asked until then.
    bool lookup = false;  // The address is being looked up.
    std::vector<Bytes> waiting;
  };

  std::optional<Ip6Address> server;
  std::string server_address;
  ConnectOther connect_other;
  std::map<std::uint64_t, std::shared_ptr<SocksUdpAssociation>> associations;
  std::uint64_t next_id = 0U;
  UdpFlowTable<Key, Flow> flows;
  bool explained = false;

  Impl(std::optional<Ip6Address> address, std::string name, UdpFlowLimits limits,
       ConnectOther connect)
      : server(address),
        server_address(std::move(name)),
        connect_other(std::move(connect)),
        flows(limits) {}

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
    if (!request || request->port == 0U) return;
    if (!server && !parse_socks_tailcat_address(request->host)) {
      // SOCKS5 has no way to tell the client.
      if (!explained) {
        std::cerr << "# SOCKS5 UDP without a server reaches only tailcat addresses; dropping "
                     "datagrams for other hosts\n";
      }
      explained = true;
      return;
    }
    const auto data = std::span(datagram.payload);
    const auto header = data.first(request->header_size);
    const auto payload = data.subspan(request->header_size);
    try {
      auto& flow = flows.use({id, datagram.source, Bytes(header.begin(), header.end())},
                             [&] { return open_flow(*request); });
      if (flow.tunnel) {
        flow.tunnel->send(payload);
      } else if (flow.waiting.size() < kMaxWaiting) {
        flow.waiting.emplace_back(payload.begin(), payload.end());
      }
    } catch (const std::exception&) {
      // Too large or out of memory. Drop it, as a busy network would.
    }
  }

  Flow open_flow(const UdpRequest& request) {
    Flow flow;
    flow.port = request.port;
    if (server && is_socks_server_name(request.host, server_address)) {
      flow.tunnel = LwipUdpSocket::connect(*server, request.port);
    } else if (const auto other = parse_socks_tailcat_address(request.host)) {
      if (!connect_other) throw std::runtime_error("other Tailcat servers are out of reach");
      flow.address = connect_other(*other);
    } else if (const auto address = parse_exit_node_address(request.host)) {
      flow.tunnel = LwipUdpSocket::connect(*address, request.port);
    } else {
      std::size_t lookups = 0U;
      flows.visit_all([&](const Key&, const Flow& other) {
        if (other.lookup) ++lookups;
        return false;
      });
      if (lookups >= kMaxLookups) throw std::runtime_error("too many names to look up");
      flow.address = PendingAddress(request.host);
      flow.lookup = true;
    }
    return flow;
  }

  void open_waiting_flows() {
    std::vector<Key> unknown;
    flows.visit_all([&](const Key& key, Flow& flow) {
      if (flow.tunnel || !flow.address) return false;
      try {
        const auto address = flow.address();
        if (!address) return false;
        flow.tunnel = LwipUdpSocket::connect(*address, flow.port);
      } catch (const std::exception&) {
        unknown.push_back(key);  // The next datagram tries again.
        return false;
      }
      flow.address = {};
      flow.lookup = false;
      for (const auto& payload : std::exchange(flow.waiting, {})) {
        try {
          flow.tunnel->send(payload);
        } catch (const std::exception&) {
          // Too large or out of memory. Drop it.
        }
      }
      return true;
    });
    for (const auto& key : unknown) {
      flows.remove_if([&key](const Key& other) { return other == key; });
    }
  }

  void to_host() {
    flows.visit_all([&](const Key& key, const Flow& flow) {
      const auto& [id, client, header] = key;
      bool moved = false;
      while (const auto datagram = flow.tunnel ? flow.tunnel->receive() : std::nullopt) {
        Bytes answer = header;
        answer.insert(answer.end(), datagram->payload.begin(), datagram->payload.end());
        (void)associations.at(id)->socket().send_to(client, answer);
        moved = true;
      }
      return moved;
    });
  }
};

SocksUdpRelay::SocksUdpRelay(std::optional<Ip6Address> server, std::string server_address,
                             UdpFlowLimits limits, ConnectOther connect_other)
    : impl_(std::make_unique<Impl>(server, std::move(server_address), limits,
                                   std::move(connect_other))) {}
SocksUdpRelay::~SocksUdpRelay() {
  for (const auto& [id, association] : impl_->associations) association->close();
}
void SocksUdpRelay::add(std::shared_ptr<SocksUdpAssociation> association) {
  impl_->associations.emplace(impl_->next_id++, std::move(association));
}
void SocksUdpRelay::poll() {
  impl_->remove_closed();
  impl_->to_tunnel();
  impl_->open_waiting_flows();
  impl_->to_host();
  impl_->flows.expire();
}
std::size_t SocksUdpRelay::association_count() const noexcept {
  return impl_->associations.size();
}
std::size_t SocksUdpRelay::flow_count() const noexcept { return impl_->flows.size(); }

}  // namespace tailcat
