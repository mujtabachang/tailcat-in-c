// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/host_udp.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

#ifdef _WIN32
using NativeSocket = SOCKET;
using PollItem = WSAPOLLFD;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

int last_error() noexcept { return WSAGetLastError(); }
bool would_block(int error) noexcept { return error == WSAEWOULDBLOCK; }
void close_socket(NativeSocket socket) noexcept { (void)::closesocket(socket); }
std::string error_text(const char* operation, int error) {
  return std::string(operation) + " failed (Winsock error " + std::to_string(error) + ")";
}
bool set_nonblocking(NativeSocket socket) noexcept {
  u_long on = 1;
  return ::ioctlsocket(socket, FIONBIO, &on) == 0;
}
#else
using NativeSocket = int;
using PollItem = pollfd;
constexpr NativeSocket kInvalidSocket = -1;

int last_error() noexcept { return errno; }
bool would_block(int error) noexcept { return error == EAGAIN || error == EWOULDBLOCK; }
void close_socket(NativeSocket socket) noexcept { (void)::close(socket); }
std::string error_text(const char* operation, int error) {
  return std::string(operation) + " failed: " + std::strerror(error);
}
bool set_nonblocking(NativeSocket socket) noexcept {
  const int flags = ::fcntl(socket, F_GETFL, 0);
  return flags >= 0 && ::fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

// macOS reports a full queue of the network interface as ENOBUFS.
bool send_queue_full(int error) noexcept {
#ifdef _WIN32
  return would_block(error) || error == WSAENOBUFS;
#else
  return would_block(error) || error == ENOBUFS;
#endif
}

NativeSocket new_socket(int family) noexcept {
  const auto socket = ::socket(family, SOCK_DGRAM, IPPROTO_UDP);
  if (socket == kInvalidSocket) return socket;
  if (!set_nonblocking(socket)) {
    close_socket(socket);
    return kInvalidSocket;
  }
  // Room for bursts between two rounds of the event loop, and for the largest
  // datagram, which macOS refuses to send with its default. Best effort.
  const int size = 1024 * 1024;
  for (const int option : {SO_RCVBUF, SO_SNDBUF}) {
    (void)::setsockopt(socket, SOL_SOCKET, option, reinterpret_cast<const char*>(&size),
                       sizeof(size));
  }
  if (family == AF_INET6) {
    // "Every address" includes IPv4. Windows leaves it out unless asked.
    const int v6only = 0;
    (void)::setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only),
                       sizeof(v6only));
  }
  return socket;
}

socklen_t to_native(const HostUdpEndpoint& endpoint, sockaddr_storage& out) noexcept {
  out = {};
  if (endpoint.ipv6) {
    auto* in6 = reinterpret_cast<sockaddr_in6*>(&out);
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(endpoint.port);
    in6->sin6_scope_id = endpoint.scope;
    std::memcpy(&in6->sin6_addr, endpoint.address.data(), 16U);
    return sizeof(sockaddr_in6);
  }
  auto* in4 = reinterpret_cast<sockaddr_in*>(&out);
  in4->sin_family = AF_INET;
  in4->sin_port = htons(endpoint.port);
  std::memcpy(&in4->sin_addr, endpoint.address.data(), 4U);
  return sizeof(sockaddr_in);
}

HostUdpEndpoint from_native(const sockaddr_storage& address) noexcept {
  HostUdpEndpoint out;
  if (address.ss_family == AF_INET6) {
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&address);
    out.ipv6 = true;
    out.port = ntohs(in6->sin6_port);
    out.scope = in6->sin6_scope_id;
    std::memcpy(out.address.data(), &in6->sin6_addr, 16U);
  } else if (address.ss_family == AF_INET) {
    const auto* in4 = reinterpret_cast<const sockaddr_in*>(&address);
    out.port = ntohs(in4->sin_port);
    std::memcpy(out.address.data(), &in4->sin_addr, 4U);
  }
  return out;
}

// Tries each address of the host until `use` (bind or connect) accepts one.
template <typename Use>
NativeSocket resolve_socket(const std::string& host, std::uint16_t port, int flags,
                            const char* operation, Use use) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = IPPROTO_UDP;
  hints.ai_flags = flags;
  addrinfo* addresses = nullptr;
  const auto service = std::to_string(port);
  const int gai =
      ::getaddrinfo(host.empty() ? nullptr : host.c_str(), service.c_str(), &hints, &addresses);
  if (gai != 0) throw std::runtime_error("cannot find UDP address " + host);

  NativeSocket result = kInvalidSocket;
  int error = 0;
  for (auto* it = addresses; it != nullptr && result == kInvalidSocket; it = it->ai_next) {
    const auto socket = new_socket(it->ai_family);
    if (socket != kInvalidSocket &&
        use(socket, it->ai_addr, static_cast<socklen_t>(it->ai_addrlen)) == 0) {
      result = socket;
      break;
    }
    error = last_error();
    if (socket != kInvalidSocket) close_socket(socket);
  }
  ::freeaddrinfo(addresses);
  if (result == kInvalidSocket) throw std::runtime_error(error_text(operation, error));
  return result;
}

}  // namespace

struct HostUdpSocket::Impl {
  explicit Impl(NativeSocket native) : socket(native) {}
  ~Impl() { close_socket(socket); }
  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;

  // A connected socket reports here that an earlier datagram found no service,
  // and then does not send this one. Asking again does.
  UdpSend send(const sockaddr* to, socklen_t to_size,
               std::span<const std::uint8_t> data) noexcept {
    for (int attempt = 0; attempt < 2; ++attempt) {
      const auto* bytes = reinterpret_cast<const char*>(data.data());
#ifdef _WIN32
      const auto size = static_cast<int>(data.size());
#else
      const auto size = data.size();
#endif
      const auto sent = to == nullptr ? ::send(socket, bytes, size, 0)
                                      : ::sendto(socket, bytes, size, 0, to, to_size);
      if (sent >= 0) return UdpSend::kSent;
      if (send_queue_full(last_error())) return UdpSend::kBusy;
    }
    return UdpSend::kFailed;
  }

  NativeSocket socket;
};

std::optional<HostUdpEndpoint> parse_host_udp_endpoint(const std::string& address, bool ipv6,
                                                       std::uint16_t port) {
  HostUdpEndpoint out;
  out.ipv6 = ipv6;
  out.port = port;
  if (::inet_pton(ipv6 ? AF_INET6 : AF_INET, address.c_str(), out.address.data()) != 1) {
    return std::nullopt;
  }
  return out;
}

std::vector<HostUdpEndpoint> resolve_host_udp(const std::string& host, std::uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = IPPROTO_UDP;
  addrinfo* addresses = nullptr;
  std::vector<HostUdpEndpoint> out;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &addresses) != 0) return out;
  for (const auto* it = addresses; it != nullptr; it = it->ai_next) {
    if (it->ai_family != AF_INET && it->ai_family != AF_INET6) continue;
    sockaddr_storage address{};
    std::memcpy(&address, it->ai_addr,
                std::min(sizeof(address), static_cast<std::size_t>(it->ai_addrlen)));
    out.push_back(from_native(address));
    out.back().port = port;
  }
  ::freeaddrinfo(addresses);
  return out;
}

std::string host_udp_endpoint_text(const HostUdpEndpoint& endpoint) {
  std::array<char, INET6_ADDRSTRLEN> text{};
  (void)::inet_ntop(endpoint.ipv6 ? AF_INET6 : AF_INET, endpoint.address.data(), text.data(),
                    static_cast<socklen_t>(text.size()));
  const std::string address(text.data());
  return (endpoint.ipv6 ? "[" + address + "]" : address) + ":" + std::to_string(endpoint.port);
}

HostUdpSocket::HostUdpSocket(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
HostUdpSocket::~HostUdpSocket() = default;

std::shared_ptr<HostUdpSocket> HostUdpSocket::open(bool ipv6) {
  const auto socket = new_socket(ipv6 ? AF_INET6 : AF_INET);
  if (socket == kInvalidSocket) return nullptr;
  return std::shared_ptr<HostUdpSocket>(new HostUdpSocket(std::make_unique<Impl>(socket)));
}

std::shared_ptr<HostUdpSocket> HostUdpSocket::bind(const std::string& host, std::uint16_t port) {
  const auto socket = resolve_socket(host, port, AI_PASSIVE, "UDP bind",
                                     [](auto native, const sockaddr* address, socklen_t size) {
                                       return ::bind(native, address, size);
                                     });
  return std::shared_ptr<HostUdpSocket>(new HostUdpSocket(std::make_unique<Impl>(socket)));
}

std::shared_ptr<HostUdpSocket> HostUdpSocket::connect(const std::string& host,
                                                      std::uint16_t port) {
  const auto socket = resolve_socket(host, port, 0, "UDP connect",
                                     [](auto native, const sockaddr* address, socklen_t size) {
                                       return ::connect(native, address, size);
                                     });
  return std::shared_ptr<HostUdpSocket>(new HostUdpSocket(std::make_unique<Impl>(socket)));
}

HostUdpEndpoint HostUdpSocket::local_endpoint() const noexcept {
  sockaddr_storage address{};
  socklen_t size = sizeof(address);
  if (::getsockname(impl_->socket, reinterpret_cast<sockaddr*>(&address), &size) != 0) return {};
  return from_native(address);
}

bool HostUdpSocket::send(std::span<const std::uint8_t> payload) noexcept {
  return impl_->send(nullptr, 0, payload) == UdpSend::kSent;
}

bool HostUdpSocket::send_to(const HostUdpEndpoint& to,
                            std::span<const std::uint8_t> payload) noexcept {
  return try_send_to(to, payload) == UdpSend::kSent;
}

UdpSend HostUdpSocket::try_send_to(const HostUdpEndpoint& to,
                                   std::span<const std::uint8_t> payload) noexcept {
  sockaddr_storage address;
  const auto size = to_native(to, address);
  return impl_->send(reinterpret_cast<const sockaddr*>(&address), size, payload);
}

std::intptr_t HostUdpSocket::native_handle() const noexcept {
  return static_cast<std::intptr_t>(impl_->socket);
}

std::optional<HostUdpDatagram> HostUdpSocket::receive() {
  std::array<std::uint8_t, 65536> buffer;
  // Errors here are about datagrams sent earlier, such as "port unreachable".
  // Reading one clears it. The limit only guards against one that stays.
  for (int attempt = 0; attempt < 16; ++attempt) {
    sockaddr_storage source{};
    socklen_t source_size = sizeof(source);
    const auto size =
        ::recvfrom(impl_->socket, reinterpret_cast<char*>(buffer.data()), buffer.size(), 0,
                   reinterpret_cast<sockaddr*>(&source), &source_size);
    if (size >= 0) {
      return HostUdpDatagram{from_native(source), {buffer.begin(), buffer.begin() + size}};
    }
    if (would_block(last_error())) break;
  }
  return std::nullopt;
}

std::vector<bool> HostUdpSocket::wait_readable(std::span<HostUdpSocket* const> sockets,
                                               std::chrono::milliseconds timeout) {
  std::vector<PollItem> items(sockets.size());
  for (std::size_t i = 0; i < sockets.size(); ++i) {
    items[i].fd = sockets[i]->impl_->socket;
    items[i].events = POLLIN;
  }
  std::vector<bool> ready(sockets.size(), false);
  if (items.empty()) return ready;
  const auto wait = static_cast<int>(timeout.count());
#ifdef _WIN32
  const int count = ::WSAPoll(items.data(), static_cast<ULONG>(items.size()), wait);
#else
  const int count = ::poll(items.data(), static_cast<nfds_t>(items.size()), wait);
#endif
  if (count <= 0) return ready;
  for (std::size_t i = 0; i < items.size(); ++i) ready[i] = items[i].revents != 0;
  return ready;
}

}  // namespace tailcat
