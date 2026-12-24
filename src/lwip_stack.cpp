// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/lwip_stack.hpp"

extern "C" {
#include "lwip/init.h"
#include "lwip/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
}

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tailcat {
namespace {

std::mutex g_stack_mutex;
bool g_stack_active = false;
std::once_flag g_lwip_once;

ip6_addr_t to_lwip(const Ip6Address& bytes) {
  ip6_addr_t out{};
  IP6_ADDR_PART(&out, 0, bytes[0], bytes[1], bytes[2], bytes[3]);
  IP6_ADDR_PART(&out, 1, bytes[4], bytes[5], bytes[6], bytes[7]);
  IP6_ADDR_PART(&out, 2, bytes[8], bytes[9], bytes[10], bytes[11]);
  IP6_ADDR_PART(&out, 3, bytes[12], bytes[13], bytes[14], bytes[15]);
  ip6_addr_clear_zone(&out);
  return out;
}

Ip6Address from_lwip(const ip6_addr_t& address) {
  Ip6Address out{};
  static_assert(sizeof(address.addr) == sizeof(out));
  std::memcpy(out.data(), address.addr, sizeof(address.addr));  // Both in network order.
  return out;
}

std::string lwip_error(err_t err) {
  if (err == ERR_RST) return "the other side refused or reset the connection";
  if (err == ERR_ABRT) return "the connection was aborted, or the other side did not answer";
  return std::string("lwIP error ") + std::to_string(static_cast<int>(err));
}

}  // namespace

struct LwipTcpStream::Impl {
  tcp_pcb* pcb = nullptr;
  Ip6Address local_address{};
  std::uint16_t local_port = 0;
  Ip6Address remote_address{};
  std::uint16_t remote_port = 0;
  bool is_connected = false;
  bool is_eof = false;
  bool is_failed = false;
  bool write_closed = false;
  std::string error_message;
  std::deque<std::uint8_t> received;

  ~Impl() { abort(); }

  void abort() noexcept {
    if (pcb == nullptr) return;
    tcp_arg(pcb, nullptr);
    tcp_recv(pcb, nullptr);
    tcp_sent(pcb, nullptr);
    tcp_err(pcb, nullptr);
    tcp_poll(pcb, nullptr, 0);
    tcp_abort(pcb);
    pcb = nullptr;
  }

  // Reopen the receive window by the amount the application has consumed.
  void acknowledge(std::size_t size) noexcept {
    // Once both directions have finished, the window no longer matters and lwIP
    // may release the TIME_WAIT pcb without telling us.
    if (pcb == nullptr || (is_eof && write_closed)) return;
    while (size > 0U) {
      const auto step = static_cast<u16_t>(std::min(
          size, static_cast<std::size_t>(std::numeric_limits<u16_t>::max())));
      tcp_recved(pcb, step);
      size -= step;
    }
  }
};

namespace {

void configure_stream(const std::shared_ptr<LwipTcpStream::Impl>& stream);

err_t stream_recv(void* arg, tcp_pcb*, pbuf* p, err_t err) {
  auto* stream = static_cast<LwipTcpStream::Impl*>(arg);
  if (stream == nullptr) {
    if (p != nullptr) pbuf_free(p);
    return ERR_ABRT;
  }
  if (err != ERR_OK) return err;
  if (p == nullptr) {
    stream->is_eof = true;
    return ERR_OK;
  }

  const auto length = static_cast<std::size_t>(p->tot_len);
  std::vector<std::uint8_t> temp(length);
  const auto copied = pbuf_copy_partial(p, temp.data(), p->tot_len, 0);
  if (copied != p->tot_len) {
    pbuf_free(p);
    stream->is_failed = true;
    stream->error_message = "failed to copy lwIP TCP receive buffer";
    return ERR_BUF;
  }
  stream->received.insert(stream->received.end(), temp.begin(), temp.end());
  // The window stays closed by this amount until read_available() takes the
  // data, so a sender cannot outrun the application by more than TCP_WND.
  pbuf_free(p);
  return ERR_OK;
}

err_t stream_sent(void*, tcp_pcb*, u16_t) { return ERR_OK; }

void stream_error(void* arg, err_t err) {
  auto* stream = static_cast<LwipTcpStream::Impl*>(arg);
  if (stream == nullptr) return;
  stream->pcb = nullptr;  // lwIP already freed it before invoking tcp_err.
  stream->is_failed = true;
  stream->error_message = lwip_error(err);
}

err_t stream_poll(void*, tcp_pcb* pcb) { return tcp_output(pcb); }

err_t stream_connected(void* arg, tcp_pcb*, err_t err) {
  auto* stream = static_cast<LwipTcpStream::Impl*>(arg);
  if (stream == nullptr) return ERR_ARG;
  if (err != ERR_OK) {
    stream->is_failed = true;
    stream->error_message = lwip_error(err);
    return err;
  }
  stream->is_connected = true;
  return ERR_OK;
}

void configure_stream(const std::shared_ptr<LwipTcpStream::Impl>& stream) {
  tcp_arg(stream->pcb, stream.get());
  tcp_recv(stream->pcb, stream_recv);
  tcp_sent(stream->pcb, stream_sent);
  tcp_err(stream->pcb, stream_error);
  tcp_poll(stream->pcb, stream_poll, 2);
  // Without this, a small message waits until the one before it is acknowledged, which can
  // take a quarter of a second. Upstream does not wait either.
  tcp_nagle_disable(stream->pcb);
  // A peer that vanishes sends no FIN. After two quiet hours lwIP probes it, and
  // drops the connection if nothing answers for about eleven minutes.
  ip_set_option(stream->pcb, SOF_KEEPALIVE);
}

}  // namespace

struct LwipTcpListener::Impl {
  tcp_pcb* pcb = nullptr;
  std::uint16_t bound_port = 0;
  LwipStack::AcceptsPort accepts;  // Only for listen_where().
  std::deque<std::shared_ptr<LwipTcpStream::Impl>> accepted;

  ~Impl() { close(); }

  void close() noexcept {
    if (pcb == nullptr) return;
    tcp_arg(pcb, nullptr);
    tcp_accept(pcb, nullptr);
    if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
    pcb = nullptr;
  }
};

namespace {

err_t listener_accept(void* arg, tcp_pcb* new_pcb, err_t err) {
  auto* listener = static_cast<LwipTcpListener::Impl*>(arg);
  if (listener == nullptr || new_pcb == nullptr) {
    if (new_pcb != nullptr) tcp_abort(new_pcb);
    return ERR_ABRT;
  }
  if (err != ERR_OK) return err;

  auto stream = std::make_shared<LwipTcpStream::Impl>();
  stream->pcb = new_pcb;
  stream->local_address = from_lwip(*ip_2_ip6(&new_pcb->local_ip));
  stream->local_port = new_pcb->local_port;
  stream->remote_address = from_lwip(*ip_2_ip6(&new_pcb->remote_ip));
  stream->remote_port = new_pcb->remote_port;
  stream->is_connected = true;
  configure_stream(stream);
  listener->accepted.push_back(std::move(stream));
  return ERR_OK;
}

}  // namespace

struct LwipStack::Impl {
  Ip6Address local{};
  SendIp send_ip;
  netif interface{};
  bool added = false;
  bool all_destinations = false;
  std::function<void(const Ip6Address&, std::uint16_t)> refused;
  std::weak_ptr<LwipTcpListener::Impl> many_ports;

  Impl(Ip6Address address, SendIp sender)
      : local(address), send_ip(std::move(sender)) {}

  static constexpr std::size_t kIpHeader = 40U;
  static constexpr std::uint8_t kTcp = 6U;
  static constexpr std::uint8_t kUdp = 17U;
  static constexpr std::uint8_t kFragment = 44U;
  // The interface address that stands for the destination of a packet to others.
  static constexpr std::size_t kOtherAddress = 1U;
  static_assert(LWIP_IPV6_NUM_ADDRESSES > kOtherAddress);

  // lwIP listeners have one port each. This gives the listener for many ports the
  // one that the packet asks for, or else a port that the packet cannot match.
  void choose_listening_port(std::span<const std::uint8_t> packet, const Ip6Address& destination) {
    const auto listener = many_ports.lock();
    if (!listener || listener->pcb == nullptr) return;
    if (packet.size() < kIpHeader + 4U || packet[6] != kTcp) return;
    const auto port =
        static_cast<u16_t>((packet[kIpHeader + 2U] << 8U) | packet[kIpHeader + 3U]);
    bool taken = port == 0U;
    for (const auto* other = tcp_listen_pcbs.pcbs; other != nullptr && destination == local;
         other = other->next) {
      taken = taken || (other != listener->pcb && other->local_port == port);
    }
    listener->pcb->local_port =
        !taken && listener->accepts(destination, port) ? port : static_cast<u16_t>(~port);
  }

  // Call this once the listener for many ports has its port.
  void report_refused(std::span<const std::uint8_t> packet, const Ip6Address& destination) const {
    constexpr std::size_t kFlags = kIpHeader + 13U;
    if (!refused || packet.size() <= kFlags || packet[6] != kTcp) return;
    if ((packet[kFlags] & (TCP_SYN | TCP_ACK)) != TCP_SYN) return;
    if (destination != local && !all_destinations) return;
    const auto port =
        static_cast<u16_t>((packet[kIpHeader + 2U] << 8U) | packet[kIpHeader + 3U]);
    const auto listener = many_ports.lock();
    for (const auto* it = tcp_listen_pcbs.pcbs; it != nullptr; it = it->next) {
      const bool any_address = listener && it == listener->pcb;
      if (it->local_port == port && (any_address || destination == local)) return;
    }
    refused(destination, port);
  }

  // lwIP drops packets for addresses that its interface does not have. Written
  // directly, because lwIP's own function ends the connections of the address that
  // was there before.
  void choose_other_address(std::span<const std::uint8_t> packet, const Ip6Address& destination) {
    const bool wanted = all_destinations && destination != local &&
                        (packet[6] == kTcp || packet[6] == kUdp || packet[6] == kFragment);
    if (wanted) {
      const auto address = to_lwip(destination);
      ip_addr_copy_from_ip6(interface.ip6_addr[kOtherAddress], address);
    }
    interface.ip6_addr_state[kOtherAddress] = wanted ? IP6_ADDR_PREFERRED : IP6_ADDR_INVALID;
  }

  static err_t initialize_netif(netif* n) {
    if (n == nullptr || n->state == nullptr) return ERR_ARG;
    n->name[0] = 't';
    n->name[1] = 'c';
    n->mtu = 1280U;
    n->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    n->output_ip6 = output_ipv6;
    return ERR_OK;
  }

  static err_t output_ipv6(netif* n, pbuf* p, const ip6_addr_t*) {
    if (n == nullptr || n->state == nullptr || p == nullptr) return ERR_ARG;
    auto* self = static_cast<Impl*>(n->state);
    try {
      std::vector<std::uint8_t> packet(static_cast<std::size_t>(p->tot_len));
      const auto copied = pbuf_copy_partial(p, packet.data(), p->tot_len, 0);
      if (copied != p->tot_len) return ERR_BUF;
      self->send_ip(std::move(packet));
      return ERR_OK;
    } catch (...) {
      return ERR_IF;
    }
  }
};

LwipTcpStream::LwipTcpStream(std::shared_ptr<Impl> impl) : impl_(std::move(impl)) {}
LwipTcpStream::~LwipTcpStream() = default;
bool LwipTcpStream::connected() const noexcept { return impl_->is_connected; }
bool LwipTcpStream::eof() const noexcept { return impl_->is_eof; }
bool LwipTcpStream::failed() const noexcept { return impl_->is_failed; }
const std::string& LwipTcpStream::error() const noexcept { return impl_->error_message; }
std::size_t LwipTcpStream::buffered() const noexcept { return impl_->received.size(); }
const Ip6Address& LwipTcpStream::local_address() const noexcept { return impl_->local_address; }
std::uint16_t LwipTcpStream::local_port() const noexcept { return impl_->local_port; }
const Ip6Address& LwipTcpStream::remote_address() const noexcept { return impl_->remote_address; }
std::uint16_t LwipTcpStream::remote_port() const noexcept { return impl_->remote_port; }

std::size_t LwipTcpStream::write(std::span<const std::uint8_t> data) {
  if (impl_->pcb == nullptr || !impl_->is_connected || impl_->write_closed) return 0U;
  const auto available = static_cast<std::size_t>(tcp_sndbuf(impl_->pcb));
  const auto amount = std::min({data.size(), available,
                                static_cast<std::size_t>(std::numeric_limits<u16_t>::max())});
  if (amount == 0U) return 0U;
  const auto err = tcp_write(impl_->pcb, data.data(), static_cast<u16_t>(amount), TCP_WRITE_FLAG_COPY);
  if (err == ERR_MEM) return 0U;
  if (err != ERR_OK) throw std::runtime_error("tcp_write: " + lwip_error(err));
  const auto output_err = tcp_output(impl_->pcb);
  if (output_err != ERR_OK && output_err != ERR_MEM) {
    throw std::runtime_error("tcp_output: " + lwip_error(output_err));
  }
  return amount;
}

std::vector<std::uint8_t> LwipTcpStream::read_available(std::size_t max_bytes) {
  const auto count = std::min(max_bytes, impl_->received.size());
  const auto end = impl_->received.begin() + static_cast<std::ptrdiff_t>(count);
  std::vector<std::uint8_t> out(impl_->received.begin(), end);
  impl_->received.erase(impl_->received.begin(), end);
  impl_->acknowledge(count);
  return out;
}

void LwipTcpStream::shutdown_write() {
  if (impl_->pcb == nullptr || impl_->write_closed) return;
  const auto err = tcp_shutdown(impl_->pcb, 0, 1);
  if (err != ERR_OK) throw std::runtime_error("tcp_shutdown: " + lwip_error(err));
  impl_->write_closed = true;
}

bool LwipTcpStream::output_delivered() const noexcept {
  if (impl_->pcb == nullptr) return true;  // There is nobody to deliver to any more.
  if (!impl_->write_closed) return false;
  // Once both directions have finished, lwIP completes the exchange by itself, and may
  // release the pcb without telling us.
  return impl_->is_eof || impl_->pcb->state == FIN_WAIT_2;
}

void LwipTcpStream::close() {
  if (impl_->pcb == nullptr) return;
  // tcp_close() resets the connection instead of sending FIN when received data
  // is still unacknowledged to lwIP, which would discard our own queued data.
  impl_->acknowledge(impl_->received.size());
  auto* pcb = impl_->pcb;
  tcp_arg(pcb, nullptr);
  tcp_recv(pcb, nullptr);
  tcp_sent(pcb, nullptr);
  tcp_err(pcb, nullptr);
  tcp_poll(pcb, nullptr, 0);
  const auto err = tcp_close(pcb);
  if (err != ERR_OK) {
    tcp_abort(pcb);
  }
  impl_->pcb = nullptr;
}

LwipTcpListener::LwipTcpListener(std::shared_ptr<Impl> impl) : impl_(std::move(impl)) {}
LwipTcpListener::~LwipTcpListener() = default;
std::uint16_t LwipTcpListener::port() const noexcept { return impl_->bound_port; }
std::shared_ptr<LwipTcpStream> LwipTcpListener::accept() {
  if (impl_->accepted.empty()) return {};
  auto stream = std::move(impl_->accepted.front());
  impl_->accepted.pop_front();
  return std::shared_ptr<LwipTcpStream>(new LwipTcpStream(std::move(stream)));
}
void LwipTcpListener::close() { impl_->close(); }

LwipStack::LwipStack(Ip6Address local_address, SendIp send_ip)
    : impl_(std::make_unique<Impl>(local_address, std::move(send_ip))) {
  if (!impl_->send_ip) throw std::invalid_argument("lwIP send callback is required");
  {
    std::lock_guard<std::mutex> lock(g_stack_mutex);
    if (g_stack_active) throw std::runtime_error("only one Tailcat lwIP stack may exist per process");
    g_stack_active = true;
  }
  try {
    std::call_once(g_lwip_once, [] { lwip_init(); });
    if (netif_add_noaddr(&impl_->interface, impl_.get(), Impl::initialize_netif, ip6_input) == nullptr) {
      throw std::runtime_error("netif_add_noaddr failed");
    }
    impl_->added = true;
    const auto local = to_lwip(impl_->local);
    netif_ip6_addr_set(&impl_->interface, 0, &local);
    netif_ip6_addr_set_state(&impl_->interface, 0, IP6_ADDR_PREFERRED);
    netif_set_default(&impl_->interface);
    netif_set_link_up(&impl_->interface);
    netif_set_up(&impl_->interface);
  } catch (...) {
    std::lock_guard<std::mutex> lock(g_stack_mutex);
    g_stack_active = false;
    throw;
  }
}

LwipStack::~LwipStack() {
  if (impl_->added) {
    netif_set_down(&impl_->interface);
    netif_remove(&impl_->interface);
  }
  std::lock_guard<std::mutex> lock(g_stack_mutex);
  g_stack_active = false;
}

const Ip6Address& LwipStack::local_address() const noexcept { return impl_->local; }

void LwipStack::accept_all_destinations() noexcept { impl_->all_destinations = true; }

void LwipStack::on_refused(std::function<void(const Ip6Address&, std::uint16_t)> told) {
  impl_->refused = std::move(told);
}

std::shared_ptr<LwipTcpListener> LwipStack::listen(std::uint16_t port) {
  auto listener = std::make_shared<LwipTcpListener::Impl>();
  auto* pcb = tcp_new_ip_type(IPADDR_TYPE_V6);
  if (pcb == nullptr) throw std::runtime_error("tcp_new_ip_type failed");
  // Not on any address, which would include those of accept_all_destinations().
  if (const auto err = tcp_bind(pcb, netif_ip_addr6(&impl_->interface, 0), port); err != ERR_OK) {
    tcp_abort(pcb);
    throw std::runtime_error("tcp_bind: " + lwip_error(err));
  }
  auto* listening = tcp_listen(pcb);
  if (listening == nullptr) {
    tcp_abort(pcb);
    throw std::runtime_error("tcp_listen failed");
  }
  listener->pcb = listening;
  listener->bound_port = listening->local_port;
  tcp_arg(listening, listener.get());
  tcp_accept(listening, listener_accept);
  return std::shared_ptr<LwipTcpListener>(new LwipTcpListener(std::move(listener)));
}

std::shared_ptr<LwipTcpListener> LwipStack::listen_where(AcceptsPort accepts) {
  if (!accepts) throw std::invalid_argument("a port filter is required");
  if (!impl_->many_ports.expired()) {
    throw std::runtime_error("the stack already has a listener for many ports");
  }
  auto listener = std::make_shared<LwipTcpListener::Impl>();
  listener->accepts = std::move(accepts);
  auto* pcb = tcp_new_ip_type(IPADDR_TYPE_V6);
  if (pcb == nullptr) throw std::runtime_error("tcp_new_ip_type failed");
  auto* listening = tcp_listen(pcb);
  if (listening == nullptr) {
    tcp_abort(pcb);
    throw std::runtime_error("tcp_listen failed");
  }
  listener->pcb = listening;
  tcp_arg(listening, listener.get());
  tcp_accept(listening, listener_accept);
  impl_->many_ports = listener;
  return std::shared_ptr<LwipTcpListener>(new LwipTcpListener(std::move(listener)));
}

std::shared_ptr<LwipTcpStream> LwipStack::connect(const Ip6Address& remote,
                                                  std::uint16_t port) {
  auto stream = std::make_shared<LwipTcpStream::Impl>();
  stream->pcb = tcp_new_ip_type(IPADDR_TYPE_V6);
  if (stream->pcb == nullptr) throw std::runtime_error("tcp_new_ip_type failed");
  configure_stream(stream);

  ip_addr_t destination{};
  IP_SET_TYPE_VAL(destination, IPADDR_TYPE_V6);
  const auto remote6 = to_lwip(remote);
  ip6_addr_copy(*ip_2_ip6(&destination), remote6);
  const auto err = tcp_connect(stream->pcb, &destination, port, stream_connected);
  if (err != ERR_OK) {
    stream->abort();
    throw std::runtime_error("tcp_connect: " + lwip_error(err));
  }
  stream->local_address = impl_->local;
  stream->local_port = stream->pcb->local_port;
  stream->remote_address = remote;
  return std::shared_ptr<LwipTcpStream>(new LwipTcpStream(std::move(stream)));
}

void LwipStack::input_ip(std::span<const std::uint8_t> packet) {
  if (packet.size() < Impl::kIpHeader || (packet[0] >> 4U) != 6U) return;
  if (packet.size() > static_cast<std::size_t>(std::numeric_limits<u16_t>::max())) {
    throw std::length_error("IPv6 packet exceeds lwIP pbuf size");
  }
  auto* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(packet.size()), PBUF_POOL);
  // An exhausted pool is packet loss, not a fatal error: poll() makes lwIP free
  // its out-of-order queues and the sender retransmits.
  if (p == nullptr) return;
  if (pbuf_take(p, packet.data(), packet.size()) != ERR_OK) {
    pbuf_free(p);
    throw std::runtime_error("pbuf_take failed");
  }
  Ip6Address destination{};
  std::copy_n(packet.begin() + 24, destination.size(), destination.begin());
  impl_->choose_listening_port(packet, destination);
  impl_->report_refused(packet, destination);
  impl_->choose_other_address(packet, destination);
  // ip6_input consumes p regardless of whether the packet is accepted.
  (void)ip6_input(p, &impl_->interface);
  impl_->interface.ip6_addr_state[Impl::kOtherAddress] = IP6_ADDR_INVALID;
}

void LwipStack::poll() { sys_check_timeouts(); }

void LwipStack::retransmit_now() {
  for (auto* pcb = tcp_active_pcbs; pcb != nullptr; pcb = pcb->next) {
    if (pcb->unacked != nullptr) {
      // Forget the failed attempts, which only measured the outage.
      pcb->nrtx = 0U;
      pcb->rto = static_cast<s16_t>((pcb->sa >> 3) + pcb->sv);
      pcb->rtime = 0;
      tcp_rexmit_rto(pcb);
    } else if (pcb->state >= ESTABLISHED) {
      // The peer may be waiting for a window update that was lost.
      tcp_ack_now(pcb);
      (void)tcp_output(pcb);
    }
  }
}

bool LwipStack::has_connection_to(const Ip6Address& remote) const noexcept {
  const auto address = to_lwip(remote);
  for (const auto* pcb = tcp_active_pcbs; pcb != nullptr; pcb = pcb->next) {
    if (ip6_addr_eq(ip_2_ip6(&pcb->remote_ip), &address)) return true;
  }
  for (const auto* pcb = udp_pcbs; pcb != nullptr; pcb = pcb->next) {
    if ((pcb->flags & UDP_FLAGS_CONNECTED) != 0U &&
        ip6_addr_eq(ip_2_ip6(&pcb->remote_ip), &address)) {
      return true;
    }
  }
  return false;
}

}  // namespace tailcat
