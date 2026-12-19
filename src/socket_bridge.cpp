// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/socket_bridge.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace tailcat {
namespace {

#ifdef _WIN32
void ensure_winsock() {
  static std::once_flag once;
  std::call_once(once, [] {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
      throw std::runtime_error("WSAStartup failed for socket bridge");
    }
  });
}
bool would_block() {
  const int e = WSAGetLastError();
  return e == WSAEWOULDBLOCK || e == WSAEINTR;
}
#else
bool would_block() { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
#endif

class OwnedSocket {
 public:
  explicit OwnedSocket(NativeSocket socket) : socket_(socket) {
    if (socket_ == kInvalidSocket) throw std::runtime_error("failed to create socket bridge");
  }
  ~OwnedSocket() { close_native_socket(socket_); }
  OwnedSocket(const OwnedSocket&) = delete;
  OwnedSocket& operator=(const OwnedSocket&) = delete;
  NativeSocket get() const noexcept { return socket_; }
  NativeSocket release() noexcept { return std::exchange(socket_, kInvalidSocket); }

 private:
  NativeSocket socket_;
};

void set_nonblocking(NativeSocket socket) {
#ifdef _WIN32
  u_long mode = 1;
  const bool ok = ioctlsocket(socket, static_cast<long>(FIONBIO), &mode) == 0;
#else
  const int flags = fcntl(socket, F_GETFL, 0);
  const bool ok = flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
  if (!ok) throw std::runtime_error("failed to make socket bridge nonblocking");
}

// Returns a nonblocking socket and the blocking one connected to it.
std::pair<NativeSocket, NativeSocket> make_socket_pair() {
#ifdef _WIN32
  ensure_winsock();
  const auto require = [](bool ok) {
    if (!ok) throw std::runtime_error("failed to create loopback socket bridge");
  };
  OwnedSocket listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  auto* generic = reinterpret_cast<sockaddr*>(&address);
  int length = static_cast<int>(sizeof(address));
  require(bind(listener.get(), generic, length) == 0 && listen(listener.get(), 1) == 0);
  require(getsockname(listener.get(), generic, &length) == 0);
  OwnedSocket bridge(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  require(connect(bridge.get(), generic, length) == 0);
  OwnedSocket peer(accept(listener.get(), nullptr, nullptr));
#else
  int pair[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
    throw std::runtime_error(std::string("socketpair: ") + std::strerror(errno));
  }
  OwnedSocket bridge(pair[0]);
  OwnedSocket peer(pair[1]);
  // Shell sessions fork; a child holding either end would hide its EOF.
  for (const int fd : pair) (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
  const int on = 1;
  (void)setsockopt(bridge.get(), SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
  (void)setsockopt(peer.get(), SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
#endif
  set_nonblocking(bridge.get());
  return {bridge.release(), peer.release()};
}

std::size_t send_some(NativeSocket socket, std::span<const std::uint8_t> data) {
#ifdef _WIN32
  const int n = send(socket, reinterpret_cast<const char*>(data.data()),
                     static_cast<int>(data.size()), 0);
#else
#ifdef MSG_NOSIGNAL
  constexpr int flags = MSG_NOSIGNAL;
#else
  constexpr int flags = 0;
#endif
  const auto n = send(socket, data.data(), data.size(), flags);
#endif
  if (n >= 0) return static_cast<std::size_t>(n);
  if (would_block()) return 0U;
  throw std::runtime_error("socket bridge send failed");
}

}  // namespace

void close_native_socket(NativeSocket socket) noexcept {
  if (socket == kInvalidSocket) return;
#ifdef _WIN32
  (void)closesocket(socket);
#else
  (void)::close(socket);
#endif
}

SocketBridge::SocketBridge(std::shared_ptr<LwipTcpStream> tunnel) : tunnel_(std::move(tunnel)) {
  std::tie(socket_, peer_) = make_socket_pair();
}

SocketBridge::~SocketBridge() {
  close_native_socket(socket_);
  close_native_socket(peer_);
}

SocketBridge::SocketBridge(SocketBridge&& other) noexcept { *this = std::move(other); }

SocketBridge& SocketBridge::operator=(SocketBridge&& other) noexcept {
  std::swap(tunnel_, other.tunnel_);
  std::swap(socket_, other.socket_);
  std::swap(peer_, other.peer_);
  std::swap(to_socket_, other.to_socket_);
  std::swap(to_socket_offset_, other.to_socket_offset_);
  std::swap(to_tunnel_, other.to_tunnel_);
  std::swap(to_tunnel_offset_, other.to_tunnel_offset_);
  std::swap(socket_write_shutdown_, other.socket_write_shutdown_);
  std::swap(socket_eof_, other.socket_eof_);
  return *this;
}

NativeSocket SocketBridge::release_peer() noexcept {
  return std::exchange(peer_, kInvalidSocket);
}

void SocketBridge::pump() {
  // Bounded, so that one busy connection cannot starve the event loop.
  for (int round = 0; round < 16; ++round) {
    if (tunnel_->failed()) throw std::runtime_error("Tailcat TCP stream: " + tunnel_->error());
    bool progress = false;

    if (to_socket_offset_ == to_socket_.size()) {
      to_socket_ = tunnel_->read_available();
      to_socket_offset_ = 0;
    }
    if (to_socket_offset_ < to_socket_.size()) {
      const auto n =
          send_some(socket_, std::span<const std::uint8_t>(to_socket_).subspan(to_socket_offset_));
      to_socket_offset_ += n;
      progress = n > 0U;
    } else if (tunnel_->eof() && !socket_write_shutdown_) {
#ifdef _WIN32
      (void)shutdown(socket_, SD_SEND);
#else
      (void)shutdown(socket_, SHUT_WR);
#endif
      socket_write_shutdown_ = true;
    }

    if (to_tunnel_offset_ == to_tunnel_.size() && !socket_eof_) {
      std::array<std::uint8_t, 16U * 1024U> buffer;
#ifdef _WIN32
      const int n = recv(socket_, reinterpret_cast<char*>(buffer.data()),
                         static_cast<int>(buffer.size()), 0);
#else
      const auto n = recv(socket_, buffer.data(), buffer.size(), 0);
#endif
      if (n > 0) {
        to_tunnel_.assign(buffer.begin(), buffer.begin() + n);
        to_tunnel_offset_ = 0;
      } else if (n == 0) {
        socket_eof_ = true;
        tunnel_->shutdown_write();
      } else if (!would_block()) {
        throw std::runtime_error("socket bridge receive failed");
      }
    }
    if (to_tunnel_offset_ < to_tunnel_.size()) {
      const auto n =
          tunnel_->write(std::span<const std::uint8_t>(to_tunnel_).subspan(to_tunnel_offset_));
      to_tunnel_offset_ += n;
      progress = progress || n > 0U;
    }
    if (!progress) return;
  }
}

bool SocketBridge::drained() const noexcept {
  return socket_eof_ && to_tunnel_offset_ == to_tunnel_.size();
}

void SocketBridge::close() noexcept {
  close_native_socket(std::exchange(socket_, kInvalidSocket));
  try {
    tunnel_->close();
  } catch (const std::exception&) {
    // The stream already failed.
  }
}

}  // namespace tailcat
