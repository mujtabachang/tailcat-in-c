// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/host_addresses.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <map>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace tailcat {
namespace {

HostUdpEndpoint from_native(const sockaddr* address) {
  HostUdpEndpoint out;
  if (address->sa_family == AF_INET6) {
    out.ipv6 = true;
    std::memcpy(out.address.data(), &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr,
                16U);
  } else {
    std::memcpy(out.address.data(), &reinterpret_cast<const sockaddr_in*>(address)->sin_addr, 4U);
  }
  return out;
}

bool is_ip(const sockaddr* address) {
  return address != nullptr &&
         (address->sa_family == AF_INET || address->sa_family == AF_INET6);
}

// The addresses of all networks that are up, except loopback.
std::vector<HostUdpEndpoint> all_addresses() {
  std::vector<HostUdpEndpoint> out;
#ifdef _WIN32
  constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                          GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
  ULONG size = 32U * 1024U;
  std::vector<std::uint64_t> buffer;  // For its alignment.
  ULONG result = ERROR_BUFFER_OVERFLOW;
  for (int attempt = 0; attempt < 4 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
    buffer.resize(size / sizeof(std::uint64_t) + 1U);
    result = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                    reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  }
  if (result != NO_ERROR) return out;
  for (const auto* adapter = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
       adapter != nullptr; adapter = adapter->Next) {
    if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
      continue;
    }
    for (const auto* it = adapter->FirstUnicastAddress; it != nullptr; it = it->Next) {
      if (is_ip(it->Address.lpSockaddr)) out.push_back(from_native(it->Address.lpSockaddr));
    }
  }
#else
  ifaddrs* interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) return out;
  for (const auto* it = interfaces; it != nullptr; it = it->ifa_next) {
    if ((it->ifa_flags & IFF_UP) == 0U || (it->ifa_flags & IFF_LOOPBACK) != 0U ||
        !is_ip(it->ifa_addr)) {
      continue;
    }
    out.push_back(from_native(it->ifa_addr));
  }
  ::freeifaddrs(interfaces);
#endif
  return out;
}

bool starts_with(const HostUdpEndpoint& endpoint, std::initializer_list<std::uint8_t> prefix) {
  return std::equal(prefix.begin(), prefix.end(), endpoint.address.begin());
}

}  // namespace

std::vector<HostUdpEndpoint> host_addresses() {
  std::vector<HostUdpEndpoint> usual;
  std::vector<HostUdpEndpoint> last_resort;
  std::map<std::array<std::uint8_t, 8>, int> per_network;
  for (const auto& it : all_addresses()) {
    const auto& bytes = it.address;
    if (it.ipv6) {
      const bool link_local = bytes[0] == 0xfeU && (bytes[1] & 0xc0U) == 0x80U;
      const bool loopback = std::all_of(bytes.begin(), bytes.end() - 1, [](auto b) { return b == 0U; });
      if (link_local || loopback || starts_with(it, {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0})) continue;
      if ((bytes[0] & 0xfeU) == 0xfcU) {  // Private, "unique local".
        last_resort.push_back(it);
        continue;
      }
      std::array<std::uint8_t, 8> network{};
      std::copy_n(bytes.begin(), network.size(), network.begin());
      if (++per_network[network] <= 2) usual.push_back(it);
      continue;
    }
    const bool tailscale = bytes[0] == 100U && (bytes[1] & 0xc0U) == 64U;
    if (bytes[0] == 127U || bytes[0] == 0U || tailscale) continue;
    (starts_with(it, {169, 254}) ? last_resort : usual).push_back(it);
  }
  auto& out = usual.empty() ? last_resort : usual;
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

}  // namespace tailcat
