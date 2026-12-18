// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/lwip_stack.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace tailcat {

#ifdef _WIN32
using NativeSocket = std::uintptr_t;  // SOCKET, without requiring winsock2.h here.
#else
using NativeSocket = int;
#endif
inline constexpr NativeSocket kInvalidSocket = static_cast<NativeSocket>(-1);

void close_native_socket(NativeSocket socket) noexcept;

// Joins a Tailcat TCP stream to one end of a local socket pair, so that code
// needing a real socket (libssh) can run on its own thread while the network
// event loop keeps sole ownership of lwIP.
class SocketBridge {
 public:
  explicit SocketBridge(std::shared_ptr<LwipTcpStream> tunnel);
  ~SocketBridge();
  SocketBridge(SocketBridge&& other) noexcept;
  SocketBridge& operator=(SocketBridge&& other) noexcept;
  SocketBridge(const SocketBridge&) = delete;
  SocketBridge& operator=(const SocketBridge&) = delete;

  // Hands over the blocking end of the pair. The caller must close it.
  NativeSocket release_peer() noexcept;

  // Moves available bytes both ways without blocking. Throws if either side
  // failed.
  void pump();

  // The peer closed its end and everything it wrote has reached the tunnel.
  bool drained() const noexcept;

  // Closes both the local socket and the tunnel.
  void close() noexcept;

 private:
  std::shared_ptr<LwipTcpStream> tunnel_;
  NativeSocket socket_ = kInvalidSocket;
  NativeSocket peer_ = kInvalidSocket;
  std::vector<std::uint8_t> to_socket_;
  std::size_t to_socket_offset_ = 0;
  std::vector<std::uint8_t> to_tunnel_;
  std::size_t to_tunnel_offset_ = 0;
  bool socket_write_shutdown_ = false;
  bool socket_eof_ = false;
};

}  // namespace tailcat
