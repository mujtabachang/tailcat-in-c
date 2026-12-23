// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/port_forward.hpp"

#include "tailcat/host_relay.hpp"

#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace tailcat {

struct ServedTcpPorts::Impl {
  struct Connection {
    std::shared_ptr<LwipTcpStream> tunnel;
    HostTarget target;
    PendingHostStream host;
    std::shared_ptr<void> kept;        // From on_open.
    std::unique_ptr<HostRelay> relay;  // Set once the host is connected.
    bool finished = false;
  };

  std::shared_ptr<LwipTcpListener> listener;
  ChooseTarget choose_target;
  bool log_failures;
  OnOpen on_open;
  Take take;
  std::vector<std::unique_ptr<Connection>> connections;

  void accept_new() {
    while (auto tunnel = listener->accept()) {
      if (take && take(tunnel)) continue;
      try {
        const auto target = choose_target(tunnel->local_address(), tunnel->local_port());
        connections.push_back(std::make_unique<Connection>(
            Connection{tunnel, target, PendingHostStream(target),
                       on_open ? on_open(*tunnel) : nullptr, nullptr}));
      } catch (const std::exception&) {
        tunnel->close();  // No thread to connect with.
      }
    }
  }

  void service(Connection& connection) {
    if (!connection.relay) {
      if (connection.tunnel->failed()) {
        connection.finished = true;  // The client gave up.
        return;
      }
      try {
        auto host = connection.host.poll();
        if (!host) return;
        connection.relay = std::make_unique<HostRelay>(std::move(host), connection.tunnel);
      } catch (const std::exception& e) {
        if (log_failures) {
          std::cerr << "# cannot reach " << host_target_text(connection.target) << ": " << e.what()
                    << '\n';
        }
        connection.tunnel->close();
        connection.finished = true;
        return;
      }
    }
    connection.relay->pump();
    connection.finished = connection.relay->finished();
  }
};

ServedTcpPorts::ServedTcpPorts(std::shared_ptr<LwipTcpListener> listener,
                               ChooseTarget choose_target, bool log_failures, OnOpen on_open,
                               Take take)
    : impl_(std::make_unique<Impl>(Impl{std::move(listener), std::move(choose_target),
                                        log_failures, std::move(on_open), std::move(take), {}})) {}

ServedTcpPorts::~ServedTcpPorts() = default;

void ServedTcpPorts::poll() {
  impl_->accept_new();
  for (auto& connection : impl_->connections) impl_->service(*connection);
  std::erase_if(impl_->connections, [](const auto& c) { return c->finished; });
}

std::size_t ServedTcpPorts::connection_count() const noexcept {
  return impl_->connections.size();
}

}  // namespace tailcat
