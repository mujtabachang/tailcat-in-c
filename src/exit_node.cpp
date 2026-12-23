// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/exit_node.hpp"

#include "tailcat/host_udp.hpp"
#include "tailcat/lwip_udp.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <exception>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace tailcat {
namespace {

constexpr std::size_t kPrefixSize = 12U;
constexpr std::array<std::uint8_t, kPrefixSize> kIpv4Prefix = {0U,    0x64U, 0xffU, 0x9bU, 0U, 0U,
                                                               0U,    0U,    0U,    0U,    0U, 0U};
// How IPv6 programs write IPv4 addresses, such as ::ffff:192.0.2.1 (RFC 4291).
constexpr std::array<std::uint8_t, kPrefixSize> kMappedPrefix = {0U, 0U, 0U, 0U, 0U,    0U,
                                                                 0U, 0U, 0U, 0U, 0xffU, 0xffU};

bool has_prefix(const Ip6Address& address, const std::array<std::uint8_t, kPrefixSize>& prefix) {
  return std::equal(prefix.begin(), prefix.end(), address.begin());
}

Ip6Address to_tunnel_address(const HostUdpEndpoint& endpoint) {
  Ip6Address out = endpoint.address;
  if (!endpoint.ipv6) {
    std::copy(kIpv4Prefix.begin(), kIpv4Prefix.end(), out.begin());
    std::copy_n(endpoint.address.begin(), 4U, out.begin() + kPrefixSize);
  } else if (has_prefix(out, kMappedPrefix)) {
    std::copy(kIpv4Prefix.begin(), kIpv4Prefix.end(), out.begin());
  }
  return out;
}

HostUdpEndpoint to_host_endpoint(const ExitNodeTarget& target) {
  HostUdpEndpoint out;
  out.port = target.port;
  out.ipv6 = !has_prefix(target.address, kIpv4Prefix);
  if (out.ipv6) {
    out.address = target.address;
  } else {
    std::copy_n(target.address.begin() + kPrefixSize, 4U, out.address.begin());
  }
  return out;
}

}  // namespace

std::optional<Ip6Address> parse_exit_node_address(const std::string& text) {
  for (const bool ipv6 : {false, true}) {
    if (const auto endpoint = parse_host_udp_endpoint(text, ipv6, 0U)) {
      return to_tunnel_address(*endpoint);
    }
  }
  return std::nullopt;
}

std::optional<ExitNodeTarget> parse_exit_node_target(std::string_view text) {
  const auto colon = text.rfind(':');
  if (colon == std::string_view::npos) return std::nullopt;
  auto host = text.substr(0U, colon);
  const auto port_text = text.substr(colon + 1U);
  const bool brackets = host.size() > 2U && host.front() == '[' && host.back() == ']';
  if (brackets) host = host.substr(1U, host.size() - 2U);
  // Without brackets, the port of an IPv6 address could be a part of it.
  if (brackets != (host.find(':') != std::string_view::npos)) return std::nullopt;

  ExitNodeTarget out;
  const auto* end = port_text.data() + port_text.size();
  const auto result = std::from_chars(port_text.data(), end, out.port);
  if (result.ec != std::errc{} || result.ptr != end || out.port == 0U) return std::nullopt;
  const auto address = parse_exit_node_address(std::string(host));
  if (!address) return std::nullopt;
  out.address = *address;
  return out;
}

std::string exit_node_address_text(const Ip6Address& address) {
  const auto endpoint = to_host_endpoint({address, 0U});
  auto text = host_udp_endpoint_text(endpoint);
  text.erase(text.rfind(':'));
  return endpoint.ipv6 ? text.substr(1U, text.size() - 2U) : text;
}

std::string exit_node_target_text(const ExitNodeTarget& target) {
  return host_udp_endpoint_text(to_host_endpoint(target));
}

std::optional<Ip6Address> resolve_exit_node_address(const std::string& host) {
  if (const auto numeric = parse_exit_node_address(host)) return numeric;
  const auto found = resolve_host_udp(host, 0U);
  if (found.empty()) return std::nullopt;
  const auto ipv4 = std::find_if(found.begin(), found.end(),
                                 [](const HostUdpEndpoint& it) { return !it.ipv6; });
  return to_tunnel_address(ipv4 != found.end() ? *ipv4 : found.front());
}

struct ExitNodeUdp::Impl {
  // The client's address and port, and what it sends to.
  using Key = std::tuple<Ip6Address, std::uint16_t, ExitNodeTarget>;
  struct Flow {
    std::shared_ptr<HostUdpSocket> socket;
    std::shared_ptr<void> kept;  // From on_open.
  };

  LwipUdpGateway tunnel;
  UdpFlowTable<Key, Flow> flows;
  OnOpen on_open;

  Impl(UdpFlowLimits limits, OnOpen opened) : flows(limits), on_open(std::move(opened)) {}

  void to_host() {
    while (const auto datagram = tunnel.receive()) {
      const ExitNodeTarget target{datagram->target_address, datagram->target_port};
      try {
        const auto& flow =
            flows.use({datagram->client_address, datagram->client_port, target}, [&] {
              Flow made{HostUdpSocket::connect(exit_node_address_text(target.address), target.port),
                        nullptr};
              if (on_open) made.kept = on_open(datagram->client_address, target);
              return made;
            });
        (void)flow.socket->send(datagram->payload);
      } catch (const std::exception&) {
        // No way to this address, or out of sockets. Drop the datagram, as a router
        // would.
      }
    }
  }

  void to_tunnel() {
    std::vector<HostUdpSocket*> sockets;
    sockets.reserve(flows.size());
    flows.visit_all([&](const Key&, const Flow& flow) {
      sockets.push_back(flow.socket.get());
      return false;
    });
    const auto ready = HostUdpSocket::wait_readable(sockets, std::chrono::milliseconds{0});
    std::size_t index = 0U;
    flows.visit_all([&](const Key& key, const Flow& flow) {
      if (!ready[index++]) return false;
      const auto& [client, client_port, target] = key;
      bool moved = false;
      for (int i = 0; i < kMaxUdpBurst; ++i) {
        auto datagram = flow.socket->receive();
        if (!datagram) break;
        moved = true;
        try {
          tunnel.answer(
              {client, client_port, target.address, target.port, std::move(datagram->payload)});
        } catch (const std::exception&) {
          // Too large or out of memory. Drop it.
        }
      }
      return moved;
    });
  }
};

ExitNodeUdp::ExitNodeUdp(UdpFlowLimits limits, OnOpen on_open)
    : impl_(std::make_unique<Impl>(limits, std::move(on_open))) {}
ExitNodeUdp::~ExitNodeUdp() = default;
void ExitNodeUdp::poll() {
  impl_->to_host();
  impl_->to_tunnel();
  impl_->flows.expire();
}
std::size_t ExitNodeUdp::flow_count() const noexcept { return impl_->flows.size(); }

}  // namespace tailcat
