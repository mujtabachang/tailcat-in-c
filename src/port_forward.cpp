// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/port_forward.hpp"

#include "tailcat/host_relay.hpp"
#include "tailcat/host_tcp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tailcat {
namespace {

std::vector<ServedTcpMapping> same_port_mappings(
    const std::vector<std::uint16_t>& ports) {
  std::vector<ServedTcpMapping> out;
  out.reserve(ports.size());
  for (const auto port : ports) out.push_back(ServedTcpMapping{port, port});
  return out;
}

}  // namespace

struct ServedTcpPorts::Impl {
  struct Listener {
    ServedTcpMapping mapping;
    std::shared_ptr<LwipTcpListener> listener;
  };

  TailcatServerDataPlane& data;
  std::string host_name;
  std::vector<ServedTcpMapping> served_mappings;
  std::vector<std::uint16_t> exposed_ports;
  std::vector<Listener> listeners;
  std::vector<std::unique_ptr<HostRelay>> connections;

  Impl(TailcatServerDataPlane& data_plane,
       std::vector<ServedTcpMapping> mappings, std::string host)
      : data(data_plane), host_name(std::move(host)),
        served_mappings(std::move(mappings)) {
    if (served_mappings.empty()) {
      throw std::invalid_argument("serve requires at least one TCP port");
    }
    std::sort(served_mappings.begin(), served_mappings.end(),
              [](const ServedTcpMapping& a, const ServedTcpMapping& b) {
                return a.tailcat_port < b.tailcat_port;
              });
    for (std::size_t i = 0; i < served_mappings.size(); ++i) {
      const auto& mapping = served_mappings[i];
      if (mapping.tailcat_port == 0U || mapping.host_port == 0U) {
        throw std::invalid_argument("cannot serve TCP port zero");
      }
      if (i != 0U &&
          served_mappings[i - 1U].tailcat_port == mapping.tailcat_port) {
        throw std::invalid_argument("duplicate served Tailcat TCP port");
      }
      exposed_ports.push_back(mapping.tailcat_port);
      listeners.push_back(Listener{mapping, data.listen(mapping.tailcat_port)});
    }
  }

  void accept_new() {
    for (auto& listening : listeners) {
      for (;;) {
        auto tunnel = listening.listener->accept();
        if (!tunnel) break;
        try {
          auto host = HostTcpStream::connect(host_name, listening.mapping.host_port);
          connections.push_back(
              std::make_unique<HostRelay>(std::move(host), tunnel));
        } catch (...) {
          tunnel->close();
        }
      }
    }
  }

  void poll() {
    accept_new();
    for (auto& connection : connections) connection->pump();
    std::erase_if(connections, [](const auto& c) { return c->finished(); });
  }
};

ServedTcpPorts::ServedTcpPorts(TailcatServerDataPlane& data_plane,
                               std::vector<std::uint16_t> ports,
                               std::string host)
    : impl_(std::make_unique<Impl>(data_plane, same_port_mappings(ports),
                                   std::move(host))) {}

ServedTcpPorts::ServedTcpPorts(TailcatServerDataPlane& data_plane,
                               std::vector<ServedTcpMapping> mappings,
                               std::string host)
    : impl_(std::make_unique<Impl>(data_plane, std::move(mappings),
                                   std::move(host))) {}

ServedTcpPorts::~ServedTcpPorts() = default;

void ServedTcpPorts::poll() { impl_->poll(); }
std::size_t ServedTcpPorts::connection_count() const noexcept {
  return impl_->connections.size();
}
const std::vector<std::uint16_t>& ServedTcpPorts::ports() const noexcept {
  return impl_->exposed_ports;
}
const std::vector<ServedTcpMapping>& ServedTcpPorts::mappings() const noexcept {
  return impl_->served_mappings;
}

}  // namespace tailcat
