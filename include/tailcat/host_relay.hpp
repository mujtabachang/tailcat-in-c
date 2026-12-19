// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/bounded_io.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/lwip_stack.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace tailcat {

// Joins one host TCP connection to one Tailcat TCP stream. Buffers at most
// kBoundedIoLimit bytes from the host, plus one chunk in each direction.
class HostRelay {
 public:
  HostRelay(std::shared_ptr<HostTcpStream> host,
            std::shared_ptr<LwipTcpStream> tunnel);
  ~HostRelay();
  HostRelay(const HostRelay&) = delete;
  HostRelay& operator=(const HostRelay&) = delete;

  // Moves available bytes both ways without blocking, once the tunnel stream
  // is connected. Call from the network event loop. Closes both sides when
  // they have finished or either has failed.
  void pump();
  bool finished() const noexcept { return finished_; }
  void close() noexcept;

 private:
  bool pump_to_host();
  bool pump_to_tunnel();

  std::shared_ptr<HostTcpStream> host_;
  std::shared_ptr<LwipTcpStream> tunnel_;
  BackgroundReader reader_;
  std::vector<std::uint8_t> to_host_;
  std::size_t to_host_offset_ = 0U;
  std::vector<std::uint8_t> to_tunnel_;
  std::size_t to_tunnel_offset_ = 0U;
  bool host_write_shutdown_ = false;
  bool tunnel_write_shutdown_ = false;
  bool finished_ = false;
};

}  // namespace tailcat
