// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_target.hpp"
#include "tailcat/lwip_stack.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

namespace tailcat {

// Joins each TCP stream that a Tailcat listener accepts to the host target of
// its address and port. Connecting and reading happen outside the lwIP/DERP event loop, so
// a slow or quiet service cannot stall relay processing.
class ServedTcpPorts {
 public:
  using ChooseTarget = std::function<HostTarget(const Ip6Address& address, std::uint16_t port)>;

  // With log_failures, targets that cannot be reached are named on stderr.
  ServedTcpPorts(std::shared_ptr<LwipTcpListener> listener, ChooseTarget choose_target,
                 bool log_failures = false);
  ~ServedTcpPorts();
  ServedTcpPorts(const ServedTcpPorts&) = delete;
  ServedTcpPorts& operator=(const ServedTcpPorts&) = delete;

  void poll();
  std::size_t connection_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
