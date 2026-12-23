// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/udp_forward.hpp"

#include "tailcat/host_udp.hpp"
#include "tailcat/lwip_udp.hpp"

#include <exception>
#include <map>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace tailcat {

bool take_udp_suffix(std::string_view& port) {
  const bool udp = port.ends_with("/udp");
  if (udp || port.ends_with("/tcp")) port.remove_suffix(4U);
  return udp;
}

struct ServedUdpPorts::Impl {
  // The served port, then the client's address and port.
  using Key = std::tuple<std::uint16_t, Ip6Address, std::uint16_t>;
  struct Flow {
    std::shared_ptr<HostUdpSocket> socket;
    std::shared_ptr<void> kept;  // From on_open.
  };

  std::map<std::uint16_t, HostTarget> targets;
  std::map<std::uint16_t, std::shared_ptr<LwipUdpSocket>> tunnels;
  UdpFlowTable<Key, Flow> flows;
  OnOpen on_open;

  Impl(std::map<std::uint16_t, HostTarget> served, UdpFlowLimits limits, OnOpen opened)
      : targets(std::move(served)), flows(limits), on_open(std::move(opened)) {
    for (const auto& [port, target] : targets) {
      if (port == 0U) throw std::invalid_argument("cannot serve UDP port zero");
      tunnels.emplace(port, LwipUdpSocket::bind(port));
    }
  }

  void to_host() {
    for (const auto& [port, tunnel] : tunnels) {
      while (const auto datagram = tunnel->receive()) {
        try {
          const auto& flow =
              flows.use({port, datagram->remote_address, datagram->remote_port},
                        [&, port = port] {
                          const auto& target = targets.at(port);
                          Flow made{HostUdpSocket::connect(target.host, target.port), nullptr};
                          if (on_open) made.kept = on_open(datagram->remote_address, port);
                          return made;
                        });
          (void)flow.socket->send(datagram->payload);
        } catch (const std::exception&) {
          // Out of sockets. Drop the datagram, as a busy network would.
        }
      }
    }
  }

  void to_tunnel() {
    std::vector<HostUdpSocket*> sockets;
    sockets.reserve(flows.size());
    flows.visit_all([&](const Key&, const Flow& flow) {
      sockets.push_back(flow.socket.get());
      return false;
    });
    const auto ready = HostUdpSocket::wait_readable(sockets, std::chrono::milliseconds{0});
    std::size_t index = 0U;
    flows.visit_all([&](const Key& key, const Flow& flow) {
      if (!ready[index++]) return false;
      const auto& [port, client, client_port] = key;
      bool moved = false;
      for (int i = 0; i < kMaxUdpBurst; ++i) {
        const auto datagram = flow.socket->receive();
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

ServedUdpPorts::ServedUdpPorts(std::map<std::uint16_t, HostTarget> targets, UdpFlowLimits limits,
                               OnOpen on_open)
    : impl_(std::make_unique<Impl>(std::move(targets), limits, std::move(on_open))) {}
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
  UdpFlowTable<Key, std::shared_ptr<LwipUdpSocket>> flows;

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
      for (int i = 0; ready[index] && i < kMaxUdpBurst; ++i) {
        const auto datagram = listeners[index]->receive();
        if (!datagram) break;
        try {
          const auto& tunnel = flows.use({index, datagram->source}, [&] {
            const auto& mapping = mappings[index];
            return LwipUdpSocket::connect(mapping.remote_address.value_or(server),
                                          mapping.remote_port);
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
