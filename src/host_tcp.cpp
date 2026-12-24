// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/host_tcp.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace tailcat {
namespace {

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
using SocketLength = int;
// As in afunix.h, which older SDKs lack.
struct sockaddr_un {
  ADDRESS_FAMILY sun_family;
  char sun_path[108];
};

int last_socket_error() noexcept { return WSAGetLastError(); }
bool interrupted(int error) noexcept { return error == WSAEINTR; }
void close_socket(NativeSocket socket) noexcept {
  if (socket != kInvalidSocket) (void)closesocket(socket);
}
std::string socket_error(std::string_view operation, int error) {
  return std::string(operation) + " failed (Winsock error " + std::to_string(error) + ")";
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;
using SocketLength = socklen_t;

int last_socket_error() noexcept { return errno; }
bool interrupted(int error) noexcept { return error == EINTR; }
bool would_block(int error) noexcept {
  return error == EAGAIN || error == EWOULDBLOCK;
}
void wait_ready(NativeSocket socket, short events) noexcept {
  pollfd item{socket, events, 0};
  (void)::poll(&item, 1, -1);  // The caller retries, and so sees any error.
}
void close_socket(NativeSocket socket) noexcept {
  if (socket != kInvalidSocket) (void)::close(socket);
}
// Report a closed connection as an error. By default Linux ends the process
// with SIGPIPE. macOS has SO_NOSIGPIPE for this instead.
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif
std::string socket_error(std::string_view operation, int error) {
  return std::string(operation) + " failed: " + std::strerror(error);
}
#endif

bool connect_native(NativeSocket socket, const sockaddr* address,
                    SocketLength length) {
#ifdef _WIN32
  return ::connect(socket, address, length) != SOCKET_ERROR;
#else
  return ::connect(socket, address, length) == 0;
#endif
}

NativeSocket connect_socket(const std::string& host, std::uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo* addresses = nullptr;
  const auto service = std::to_string(port);
  const int gai = getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses);
  if (gai != 0) {
#ifdef _WIN32
    throw std::runtime_error("getaddrinfo failed: " + std::to_string(gai));
#else
    throw std::runtime_error(std::string("getaddrinfo failed: ") + gai_strerror(gai));
#endif
  }

  NativeSocket result = kInvalidSocket;
  int last_error = 0;
  for (auto* address = addresses; address != nullptr; address = address->ai_next) {
    const auto socket = ::socket(address->ai_family, address->ai_socktype,
                                 address->ai_protocol);
    if (socket == kInvalidSocket) {
      last_error = last_socket_error();
      continue;
    }
    if (connect_native(socket, address->ai_addr,
                       static_cast<SocketLength>(address->ai_addrlen))) {
      result = socket;
      break;
    }
    last_error = last_socket_error();
    close_socket(socket);
  }
  freeaddrinfo(addresses);
  if (result == kInvalidSocket) {
    throw std::runtime_error(socket_error("connect", last_error));
  }
  return result;
}

NativeSocket connect_unix_socket(const std::string& path) {
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  if (path.size() >= sizeof(address.sun_path)) {
    throw std::runtime_error("the path of a Unix socket is too long: " + path);
  }
  std::copy(path.begin(), path.end(), address.sun_path);
  const auto socket = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (socket == kInvalidSocket) {
    throw std::runtime_error(socket_error("socket", last_socket_error()));
  }
  if (!connect_native(socket, reinterpret_cast<const sockaddr*>(&address),
                      static_cast<SocketLength>(sizeof(address)))) {
    const int error = last_socket_error();
    close_socket(socket);
    throw std::runtime_error(socket_error("connect", error));
  }
  return socket;
}

// Reads the address of one end of a connection with getsockname or getpeername.
template <typename GetName>
std::string numeric_address(NativeSocket socket, GetName get_name) {
  sockaddr_storage address{};
  SocketLength length = static_cast<SocketLength>(sizeof(address));
  std::array<char, 128> text{};
  if (get_name(socket, reinterpret_cast<sockaddr*>(&address), &length) != 0 ||
      getnameinfo(reinterpret_cast<const sockaddr*>(&address), length, text.data(),
                  static_cast<SocketLength>(text.size()), nullptr, 0, NI_NUMERICHOST) != 0) {
    throw std::runtime_error("cannot read the address of a TCP connection");
  }
  std::string out(text.data());
  // An IPv4 connection to a listener that takes both kinds.
  constexpr std::string_view mapped = "::ffff:";
  if (out.starts_with(mapped) && out.find('.') != std::string::npos) out.erase(0U, mapped.size());
  return out;
}

std::uint16_t socket_port(NativeSocket socket) noexcept {
  sockaddr_storage address{};
  SocketLength length = static_cast<SocketLength>(sizeof(address));
  if (getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length) != 0) return 0U;
  if (address.ss_family == AF_INET) {
    const auto* in = reinterpret_cast<const sockaddr_in*>(&address);
    return ntohs(in->sin_port);
  }
  if (address.ss_family == AF_INET6) {
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&address);
    return ntohs(in6->sin6_port);
  }
  return 0U;
}

NativeSocket listen_socket(const std::string& host, std::uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;
  addrinfo* addresses = nullptr;
  const auto service = std::to_string(port);
  const char* host_ptr = host.empty() ? nullptr : host.c_str();
  const int gai = getaddrinfo(host_ptr, service.c_str(), &hints, &addresses);
  if (gai != 0) {
#ifdef _WIN32
    throw std::runtime_error("getaddrinfo failed: " + std::to_string(gai));
#else
    throw std::runtime_error(std::string("getaddrinfo failed: ") + gai_strerror(gai));
#endif
  }

  NativeSocket result = kInvalidSocket;
  int last_error = 0;
  for (auto* address = addresses; address != nullptr; address = address->ai_next) {
    const auto socket = ::socket(address->ai_family, address->ai_socktype,
                                 address->ai_protocol);
    if (socket == kInvalidSocket) {
      last_error = last_socket_error();
      continue;
    }
    int one = 1;
#ifdef _WIN32
    (void)setsockopt(socket, SOL_SOCKET, SO_REUSEADDR,
                     reinterpret_cast<const char*>(&one), sizeof(one));
#else
    (void)setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
    if (address->ai_family == AF_INET6) {
      // "Every address" includes IPv4. Windows leaves it out unless asked.
      const int v6only = 0;
      (void)setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<const char*>(&v6only), sizeof(v6only));
    }
    const auto len = static_cast<SocketLength>(address->ai_addrlen);
    if (::bind(socket, address->ai_addr, len) == 0 && ::listen(socket, 64) == 0) {
      result = socket;
      break;
    }
    last_error = last_socket_error();
    close_socket(socket);
  }
  freeaddrinfo(addresses);
  if (result == kInvalidSocket) {
    throw std::runtime_error(socket_error("listen", last_error));
  }
  return result;
}

}  // namespace

struct HostTcpStream::Impl {
  explicit Impl(NativeSocket native) : socket(native) {
#ifndef _WIN32
    // Blocking calls wait in poll() instead, because macOS ignores MSG_DONTWAIT
    // when sending.
    const int status = fcntl(socket, F_GETFL, 0);
    if (status < 0 || fcntl(socket, F_SETFL, status | O_NONBLOCK) < 0) {
      const int error = last_socket_error();
      close_socket(socket);
      throw std::runtime_error(socket_error("fcntl", error));
    }
#endif
#ifdef SO_NOSIGPIPE
    const int on = 1;
    (void)setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
  }
  ~Impl() { close_socket(socket); }
  NativeSocket socket = kInvalidSocket;
  std::atomic<bool> closed{false};
  // Whether this is a Unix socket on Windows, which sometimes does not wake a thread in
  // recv() at the end of the data. That happens at both ends of the connection.
  bool misses_end = false;
#ifdef _WIN32
  // Looks at the socket again and again instead. False means that it was closed here.
  bool wait_readable() const {
    while (!closed) {
      fd_set readable;
      FD_ZERO(&readable);
      FD_SET(socket, &readable);
      timeval step{};
      step.tv_usec = 100'000;
      // After an error, recv() reports it.
      if (::select(0, &readable, nullptr, nullptr, &step) != 0) return !closed;
    }
    return false;
  }
#endif
  // For the other end, see can_shutdown_write. In a test, 20 ms were enough on a busy
  // computer.
  static constexpr std::chrono::milliseconds kPauseBeforeEnd{50};
  std::chrono::steady_clock::time_point last_write = std::chrono::steady_clock::now();
};

HostTcpStream::HostTcpStream(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
HostTcpStream::~HostTcpStream() = default;
HostTcpStream::HostTcpStream(HostTcpStream&&) noexcept = default;
HostTcpStream& HostTcpStream::operator=(HostTcpStream&&) noexcept = default;

std::shared_ptr<HostTcpStream> HostTcpStream::connect(const std::string& host,
                                                      std::uint16_t port) {
  return std::shared_ptr<HostTcpStream>(
      new HostTcpStream(std::make_unique<Impl>(connect_socket(host, port))));
}

std::shared_ptr<HostTcpStream> HostTcpStream::connect_unix(const std::string& path) {
  auto impl = std::make_unique<Impl>(connect_unix_socket(path));
#ifdef _WIN32
  impl->misses_end = true;
#endif
  return std::shared_ptr<HostTcpStream>(new HostTcpStream(std::move(impl)));
}

std::vector<std::uint8_t> HostTcpStream::read_some(std::size_t max_bytes) {
  if (!open()) throw std::runtime_error("read from closed host TCP socket");
  if (max_bytes == 0U) return {};
  max_bytes = std::min(max_bytes, static_cast<std::size_t>(INT_MAX));
  std::vector<std::uint8_t> buffer(max_bytes);
  for (;;) {
#ifdef _WIN32
    if (impl_->misses_end && !impl_->wait_readable()) {
      throw std::runtime_error("read from closed host TCP socket");
    }
    const int received = ::recv(impl_->socket,
                                reinterpret_cast<char*>(buffer.data()),
                                static_cast<int>(buffer.size()), 0);
    if (received == SOCKET_ERROR) {
#else
    const auto received = ::recv(impl_->socket, buffer.data(), buffer.size(), 0);
    if (received < 0) {
#endif
      const int error = last_socket_error();
      if (interrupted(error)) continue;
#ifndef _WIN32
      if (would_block(error)) {
        wait_ready(impl_->socket, POLLIN);
        continue;
      }
#endif
      throw std::runtime_error(socket_error("recv", error));
    }
    if (received == 0) return {};
    buffer.resize(static_cast<std::size_t>(received));
    return buffer;
  }
}

void HostTcpStream::write_all(std::span<const std::uint8_t> data) {
  if (!open()) throw std::runtime_error("write to closed host TCP socket");
  std::size_t offset = 0U;
  while (offset < data.size()) {
    const auto amount = std::min(data.size() - offset,
                                 static_cast<std::size_t>(INT_MAX));
#ifdef _WIN32
    const int sent = ::send(impl_->socket,
                            reinterpret_cast<const char*>(data.data() + offset),
                            static_cast<int>(amount), 0);
    if (sent == SOCKET_ERROR) {
#else
    const auto sent = ::send(impl_->socket, data.data() + offset, amount, kSendFlags);
    if (sent < 0) {
#endif
      const int error = last_socket_error();
      if (interrupted(error)) continue;
#ifndef _WIN32
      if (would_block(error)) {
        wait_ready(impl_->socket, POLLOUT);
        continue;
      }
#endif
      throw std::runtime_error(socket_error("send", error));
    }
    if (sent == 0) throw std::runtime_error("send returned zero bytes");
    offset += static_cast<std::size_t>(sent);
    if (impl_->misses_end) impl_->last_write = std::chrono::steady_clock::now();
  }
}

std::size_t HostTcpStream::write_some(std::span<const std::uint8_t> data) {
  if (!open()) throw std::runtime_error("write to closed host TCP socket");
  if (data.empty()) return 0U;
#ifdef _WIN32
  // Winsock has no per-call nonblocking flag, and reads on this socket must stay
  // blocking. A writable socket takes a small send without waiting.
  fd_set writable;
  FD_ZERO(&writable);
  FD_SET(impl_->socket, &writable);
  timeval immediately{};
  const int ready = ::select(0, nullptr, &writable, nullptr, &immediately);
  if (ready == 0) return 0U;
  if (ready == SOCKET_ERROR) {
    throw std::runtime_error(socket_error("select", last_socket_error()));
  }
  const auto amount = std::min<std::size_t>(data.size(), 16U * 1024U);
  const int sent = ::send(impl_->socket, reinterpret_cast<const char*>(data.data()),
                          static_cast<int>(amount), 0);
#else
  const auto sent = ::send(impl_->socket, data.data(), data.size(), kSendFlags);
#endif
  if (sent >= 0) {
    if (impl_->misses_end) impl_->last_write = std::chrono::steady_clock::now();
    return static_cast<std::size_t>(sent);
  }
  const int error = last_socket_error();
#ifdef _WIN32
  const bool full = error == WSAEWOULDBLOCK;
#else
  const bool full = would_block(error);
#endif
  if (full || interrupted(error)) return 0U;
  throw std::runtime_error(socket_error("send", error));
}

bool HostTcpStream::can_shutdown_write() const noexcept {
  return !impl_->misses_end ||
         std::chrono::steady_clock::now() - impl_->last_write >= Impl::kPauseBeforeEnd;
}

void HostTcpStream::shutdown_write() {
  if (!open()) return;
#ifdef _WIN32
  if (::shutdown(impl_->socket, SD_SEND) == SOCKET_ERROR) {
#else
  if (::shutdown(impl_->socket, SHUT_WR) != 0) {
#endif
    const int error = last_socket_error();
    throw std::runtime_error(socket_error("shutdown", error));
  }
}

void HostTcpStream::close() noexcept {
  if (!impl_ || impl_->closed.exchange(true)) return;
#ifdef _WIN32
  if (impl_->misses_end) {
    // Another thread may be about to look at the socket again, so its number must not
    // go to another one yet.
    (void)::shutdown(impl_->socket, SD_BOTH);
    return;
  }
  close_socket(impl_->socket);
  impl_->socket = kInvalidSocket;
#else
  // Ends the connection and wakes a thread blocked on it. The descriptor stays
  // allocated until the last owner is gone: closing it under a thread in poll()
  // can lose the wakeup on macOS, and lets another socket reuse its number.
  (void)::shutdown(impl_->socket, SHUT_RDWR);
#endif
}

bool HostTcpStream::open() const noexcept { return impl_ && !impl_->closed; }

std::string HostTcpStream::local_address() const {
  return numeric_address(impl_->socket, [](auto socket, sockaddr* address, SocketLength* length) {
    return ::getsockname(socket, address, length);
  });
}

std::string HostTcpStream::remote_address() const {
  return numeric_address(impl_->socket, [](auto socket, sockaddr* address, SocketLength* length) {
    return ::getpeername(socket, address, length);
  });
}

struct HostTcpListener::Impl {
  explicit Impl(NativeSocket native) : socket(native), bound_port(socket_port(native)) {}
  ~Impl() { close_socket(socket); }
  NativeSocket socket = kInvalidSocket;
  std::uint16_t bound_port = 0U;
};

HostTcpListener::HostTcpListener(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
HostTcpListener::~HostTcpListener() = default;
HostTcpListener::HostTcpListener(HostTcpListener&&) noexcept = default;
HostTcpListener& HostTcpListener::operator=(HostTcpListener&&) noexcept = default;

HostTcpListener HostTcpListener::listen(const std::string& host, std::uint16_t port) {
  return HostTcpListener(std::make_unique<Impl>(listen_socket(host, port)));
}

std::shared_ptr<HostTcpStream> HostTcpListener::accept() {
  if (!impl_ || impl_->socket == kInvalidSocket) {
    throw std::runtime_error("accept on closed host TCP listener");
  }
  for (;;) {
    const auto socket = ::accept(impl_->socket, nullptr, nullptr);
    if (socket != kInvalidSocket) {
      return std::shared_ptr<HostTcpStream>(
          new HostTcpStream(std::make_unique<HostTcpStream::Impl>(socket)));
    }
    const int error = last_socket_error();
    if (interrupted(error)) continue;
    throw std::runtime_error(socket_error("accept", error));
  }
}

std::uint16_t HostTcpListener::port() const noexcept {
  return impl_ ? impl_->bound_port : 0U;
}

void HostTcpListener::close() noexcept {
  if (!impl_ || impl_->socket == kInvalidSocket) return;
  close_socket(impl_->socket);
  impl_->socket = kInvalidSocket;
}

}  // namespace tailcat
