// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/ip.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace tailcat {

class LwipTcpStream {
 public:
  struct Impl;

  ~LwipTcpStream();
  LwipTcpStream(const LwipTcpStream&) = delete;
  LwipTcpStream& operator=(const LwipTcpStream&) = delete;

  bool connected() const noexcept;
  bool eof() const noexcept;
  bool failed() const noexcept;
  const std::string& error() const noexcept;
  std::size_t buffered() const noexcept;
  // The address and port of this side. The address is another than the stack's
  // own only if the stack accepts all destinations.
  const Ip6Address& local_address() const noexcept;
  std::uint16_t local_port() const noexcept;
  const Ip6Address& remote_address() const noexcept;
  std::uint16_t remote_port() const noexcept;

  // Queue up to the currently available TCP send-buffer capacity. Returns the
  // number accepted by lwIP; callers can retry the remainder after poll().
  std::size_t write(std::span<const std::uint8_t> data);
  std::vector<std::uint8_t> read_available(std::size_t max_bytes = static_cast<std::size_t>(-1));
  void shutdown_write();
  // Whether the other side has everything that was written, and knows since
  // shutdown_write() that nothing follows. Closing cannot take anything away then.
  bool output_delivered() const noexcept;
  void close();

 private:
  explicit LwipTcpStream(std::shared_ptr<Impl> impl);
  std::shared_ptr<Impl> impl_;
  friend class LwipStack;
  friend class LwipTcpListener;
};

class LwipTcpListener {
 public:
  struct Impl;

  ~LwipTcpListener();
  LwipTcpListener(const LwipTcpListener&) = delete;
  LwipTcpListener& operator=(const LwipTcpListener&) = delete;

  std::uint16_t port() const noexcept;
  std::shared_ptr<LwipTcpStream> accept();
  void close();

 private:
  explicit LwipTcpListener(std::shared_ptr<Impl> impl);
  std::shared_ptr<Impl> impl_;
  friend class LwipStack;
};

class LwipStack {
 public:
  using SendIp = std::function<void(std::vector<std::uint8_t>)>;

  LwipStack(Ip6Address local_address, SendIp send_ip);
  ~LwipStack();
  LwipStack(const LwipStack&) = delete;
  LwipStack& operator=(const LwipStack&) = delete;

  const Ip6Address& local_address() const noexcept;
  // Also takes the TCP and UDP packets for addresses that are not the stack's own,
  // as an exit node must. The sender of one that nothing listens for is told so,
  // where it would otherwise wait for an answer.
  void accept_all_destinations() noexcept;
  // Told about each attempt to connect to an address and port without a listener.
  void on_refused(std::function<void(const Ip6Address&, std::uint16_t)> told);

  // Listens on the stack's own address.
  std::shared_ptr<LwipTcpListener> listen(std::uint16_t port);
  using AcceptsPort = std::function<bool(const Ip6Address& address, std::uint16_t port)>;
  // Listens on every address and port that `accepts` returns true for, unless the
  // port has a listener of its own. A stack can have one listener of this kind.
  std::shared_ptr<LwipTcpListener> listen_where(AcceptsPort accepts);
  std::shared_ptr<LwipTcpStream> connect(const Ip6Address& remote, std::uint16_t port);

  // Inject one fully formed IPv6 packet from the encrypted Tailcat tunnel.
  void input_ip(std::span<const std::uint8_t> packet);
  // Drive lwIP timers; call regularly from the Tailcat network event loop.
  void poll();
  // Resend unacknowledged TCP data now. TCP waits longer after each lost packet,
  // so after an outage the next retry can be minutes away.
  void retransmit_now();
  // Whether a TCP connection or connected UDP socket to this address exists.
  bool has_connection_to(const Ip6Address& remote) const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
