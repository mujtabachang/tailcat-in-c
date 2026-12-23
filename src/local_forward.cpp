// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/local_forward.hpp"

#include "tailcat/host_relay.hpp"
#include "tailcat/host_tcp.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace tailcat {
struct LocalTcpForwarder::Impl {
  struct AcceptedQueue {
    std::mutex mutex;
    std::deque<std::shared_ptr<HostTcpStream>> sockets;
    bool stopped = false;
    std::string error;
  };

  struct Listener {
    TcpForwardMapping mapping;
    std::shared_ptr<HostTcpListener> listener;
    std::shared_ptr<AcceptedQueue> accepted;
  };

  TailcatClientDataPlane& data;
  std::string bind_address;
  std::vector<TcpForwardMapping> configured;
  std::vector<Listener> listeners;
  std::vector<std::unique_ptr<HostRelay>> connections;

  Impl(TailcatClientDataPlane& data_plane,
       std::vector<TcpForwardMapping> mappings, std::string bind)
      : data(data_plane), bind_address(std::move(bind)), configured(std::move(mappings)) {
    if (configured.empty()) {
      throw std::invalid_argument("forward requires at least one port mapping");
    }
    for (auto& mapping : configured) {
      if (mapping.remote_port == 0U) {
        throw std::invalid_argument("remote forward port must be non-zero");
      }
      auto listener = std::make_shared<HostTcpListener>(
          HostTcpListener::listen(bind_address, mapping.local_port));
      if (mapping.local_port == 0U) mapping.local_port = listener->port();
      auto accepted = std::make_shared<AcceptedQueue>();
      listeners.push_back(Listener{mapping, listener, accepted});
      std::thread([listener, accepted] {
        try {
          for (;;) {
            auto socket = listener->accept();
            std::lock_guard<std::mutex> lock(accepted->mutex);
            if (accepted->stopped) {
              socket->close();
              return;
            }
            accepted->sockets.push_back(std::move(socket));
          }
        } catch (const std::exception& e) {
          std::lock_guard<std::mutex> lock(accepted->mutex);
          if (!accepted->stopped) accepted->error = e.what();
        }
      }).detach();
    }
  }

  ~Impl() {
    for (auto& listener : listeners) {
      {
        std::lock_guard<std::mutex> lock(listener.accepted->mutex);
        listener.accepted->stopped = true;
      }
      listener.listener->close();
    }
  }

  void accept_new() {
    for (auto& listening : listeners) {
      std::deque<std::shared_ptr<HostTcpStream>> accepted;
      std::string error;
      {
        std::lock_guard<std::mutex> lock(listening.accepted->mutex);
        accepted.swap(listening.accepted->sockets);
        error = listening.accepted->error;
      }
      if (!error.empty()) {
        throw std::runtime_error("local TCP listener failed: " + error);
      }
      while (!accepted.empty()) {
        auto host = std::move(accepted.front());
        accepted.pop_front();
        try {
          const auto& mapping = listening.mapping;
          auto tunnel = data.dial(mapping.remote_address.value_or(data.server_address()),
                                  mapping.remote_port);
          connections.push_back(
              std::make_unique<HostRelay>(host, std::move(tunnel)));
        } catch (...) {
          host->close();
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

LocalTcpForwarder::LocalTcpForwarder(TailcatClientDataPlane& data_plane,
                                     std::vector<TcpForwardMapping> mappings,
                                     std::string bind_address)
    : impl_(std::make_unique<Impl>(data_plane, std::move(mappings),
                                   std::move(bind_address))) {}
LocalTcpForwarder::~LocalTcpForwarder() = default;
void LocalTcpForwarder::poll() { impl_->poll(); }
std::size_t LocalTcpForwarder::connection_count() const noexcept {
  return impl_->connections.size();
}
const std::vector<TcpForwardMapping>& LocalTcpForwarder::mappings() const noexcept {
  return impl_->configured;
}

}  // namespace tailcat
