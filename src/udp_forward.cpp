// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/udp_forward.hpp"

#include "tailcat/host_udp.hpp"
#include "tailcat/lwip_udp.hpp"

#include <algorithm>
#include <exception>
#include <map>
#include <span>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace tailcat {
namespace {

using Clock = std::chrono::steady_clock;

// Datagrams taken from one host socket per round, so that a flood on one
// cannot keep the event loop from everything else.
constexpr int kMaxBurst = 128;

template <typename Key, typename Flow>
class FlowTable {
 public:
  explicit FlowTable(UdpFlowLimits limits) : limits_(limits) {}

  // The flow for this key, made by `make` if there is none.
  template <typename Make>
  Flow& use(const Key& key, Make make) {
    auto it = flows_.find(key);
    if (it == flows_.end()) {
      auto flow = make();
      if (flows_.size() >= limits_.flows) {
        flows_.erase(std::min_element(flows_.begin(), flows_.end(), [](const auto& a, const auto& b) {
          return a.second.used < b.second.used;
        }));
      }
      it = flows_.emplace(key, Entry{std::move(flow), {}}).first;
    }
    it->second.used = Clock::now();
    return it->second.flow;
  }

  // Calls `visit` for each flow. It returns whether the flow carried anything.
  template <typename Visit>
  void visit_all(Visit visit) {
    for (auto& [key, entry] : flows_) {
      if (visit(key, entry.flow)) entry.used = Clock::now();
    }
  }

  void expire() {
    const auto oldest = Clock::now() - limits_.idle;
    std::erase_if(flows_, [oldest](const auto& item) { return item.second.used < oldest; });
  }

  std::size_t size() const noexcept { return flows_.size(); }

 private:
  struct Entry {
    Flow flow;
    Clock::time_point used;
  };
  UdpFlowLimits limits_;
  std::map<Key, Entry> flows_;
};

}  // namespace

bool take_udp_suffix(std::string_view& port) {
  const bool udp = port.ends_with("/udp");
  if (udp || port.ends_with("/tcp")) port.remove_suffix(4U);
  return udp;
}

struct ServedUdpPorts::Impl {
  // The served port, then the client's address and port.
  using Key = std::tuple<std::uint16_t, Ip6Address, std::uint16_t>;

  std::string host;
  std::map<std::uint16_t, std::shared_ptr<LwipUdpSocket>> tunnels;
  FlowTable<Key, std::shared_ptr<HostUdpSocket>> flows;

  Impl(const std::vector<std::uint16_t>& ports, std::string host_name, UdpFlowLimits limits)
      : host(std::move(host_name)), flows(limits) {
    for (const auto port : ports) {
      if (port == 0U) throw std::invalid_argument("cannot serve UDP port zero");
      if (tunnels.contains(port)) throw std::invalid_argument("duplicate served UDP port");
      tunnels.emplace(port, LwipUdpSocket::bind(port));
    }
  }

  void to_host() {
    for (const auto& [port, tunnel] : tunnels) {
      while (const auto datagram = tunnel->receive()) {
        try {
          const auto& socket =
              flows.use({port, datagram->remote_address, datagram->remote_port},
                        [&, port = port] { return HostUdpSocket::connect(host, port); });
          (void)socket->send(datagram->payload);
        } catch (const std::exception&) {
          // Out of sockets. Drop the datagram, as a busy network would.
        }
      }
    }
  }

  void to_tunnel() {
    std::vector<HostUdpSocket*> sockets;
    sockets.reserve(flows.size());
    flows.visit_all([&](const Key&, const auto& socket) {
      sockets.push_back(socket.get());
      return false;
    });
    const auto ready = HostUdpSocket::wait_readable(sockets, std::chrono::milliseconds{0});
    std::size_t index = 0U;
    flows.visit_all([&](const Key& key, const auto& socket) {
      if (!ready[index++]) return false;
      const auto& [port, client, client_port] = key;
      bool moved = false;
      for (int i = 0; i < kMaxBurst; ++i) {
        const auto datagram = socket->receive();
        if (!datagram) break;
        moved = true;
        try {
          tunnels.at(port)->send_to(client, client_port, datagram->payload);
        } catch (const std::exception&) {
          // Too large or out of memory. Drop it.
        }
      }
      return moved;
    });
  }
};

ServedUdpPorts::ServedUdpPorts(const std::vector<std::uint16_t>& ports, std::string host,
                               UdpFlowLimits limits)
    : impl_(std::make_unique<Impl>(ports, std::move(host), limits)) {}
ServedUdpPorts::~ServedUdpPorts() = default;
void ServedUdpPorts::poll() {
  impl_->to_host();
  impl_->to_tunnel();
  impl_->flows.expire();
}
std::size_t ServedUdpPorts::flow_count() const noexcept { return impl_->flows.size(); }

struct LocalUdpForwarder::Impl {
  // The listening socket's index, then the local program's address.
  using Key = std::pair<std::size_t, HostUdpEndpoint>;

  Ip6Address server;
  std::vector<UdpForwardMapping> mappings;
  std::vector<std::shared_ptr<HostUdpSocket>> listeners;
  FlowTable<Key, std::shared_ptr<LwipUdpSocket>> flows;

  Impl(const Ip6Address& server_address, std::vector<UdpForwardMapping> configured,
       const std::string& bind_address, UdpFlowLimits limits)
      : server(server_address), mappings(std::move(configured)), flows(limits) {
    for (auto& mapping : mappings) {
      if (mapping.remote_port == 0U) {
        throw std::invalid_argument("remote forward port must be non-zero");
      }
      listeners.push_back(HostUdpSocket::bind(bind_address, mapping.local_port));
      mapping.local_port = listeners.back()->port();
    }
  }

  void to_tunnel() {
    std::vector<HostUdpSocket*> sockets;
    for (const auto& listener : listeners) sockets.push_back(listener.get());
    const auto ready = HostUdpSocket::wait_readable(sockets, std::chrono::milliseconds{0});
    for (std::size_t index = 0U; index < listeners.size(); ++index) {
      for (int i = 0; ready[index] && i < kMaxBurst; ++i) {
        const auto datagram = listeners[index]->receive();
        if (!datagram) break;
        try {
          const auto& tunnel = flows.use({index, datagram->source}, [&] {
            return LwipUdpSocket::connect(server, mappings[index].remote_port);
          });
          tunnel->send(datagram->payload);
        } catch (const std::exception&) {
          // Too large or out of memory. Drop it, as a busy network would.
        }
      }
    }
  }

  void to_host() {
    flows.visit_all([&](const Key& key, const auto& tunnel) {
      bool moved = false;
      while (const auto datagram = tunnel->receive()) {
        (void)listeners[key.first]->send_to(key.second, datagram->payload);
        moved = true;
      }
      return moved;
    });
  }
};

LocalUdpForwarder::LocalUdpForwarder(const Ip6Address& server,
                                     std::vector<UdpForwardMapping> mappings,
                                     const std::string& bind_address, UdpFlowLimits limits)
    : impl_(std::make_unique<Impl>(server, std::move(mappings), bind_address, limits)) {}
LocalUdpForwarder::~LocalUdpForwarder() = default;
void LocalUdpForwarder::poll() {
  impl_->to_tunnel();
  impl_->to_host();
  impl_->flows.expire();
}
std::size_t LocalUdpForwarder::flow_count() const noexcept { return impl_->flows.size(); }
const std::vector<UdpForwardMapping>& LocalUdpForwarder::mappings() const noexcept {
  return impl_->mappings;
}

}  // namespace tailcat
