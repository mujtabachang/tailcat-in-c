// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/nearest_relay.hpp"

#include "tailcat/host_udp.hpp"

#include <curl/curl.h>
#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <string_view>

namespace tailcat {
namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::microseconds;
using std::chrono::milliseconds;
using Delays = std::map<std::int64_t, microseconds>;

constexpr std::array<std::uint8_t, 4> kStunCookie{0x21, 0x12, 0xa4, 0x42};
constexpr std::size_t kStunHeader = 20U;
constexpr std::int64_t kDefaultStunPort = 3478;

void append_u16(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
  out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

std::uint32_t crc32(std::span<const std::uint8_t> data) {
  std::uint32_t crc = 0xffffffffU;
  for (const auto byte : data) {
    crc ^= byte;
    for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1U) ^ ((crc & 1U) != 0U ? 0xedb88320U : 0U);
  }
  return ~crc;
}

void keep_shortest(Delays& delays, std::int64_t region, microseconds delay) {
  const auto [it, added] = delays.emplace(region, delay);
  if (!added) it->second = std::min(it->second, delay);
}

microseconds shortest(const Delays& delays) {
  auto best = microseconds::max();
  for (const auto& [region, delay] : delays) best = std::min(best, delay);
  return best;
}

struct UdpTarget {
  std::int64_t region_id = 0;
  HostUdpEndpoint endpoint;
};

struct SentProbe {
  std::int64_t region_id = 0;
  Clock::time_point at;
};

// Three probes per region, because one alone may be lost or held up.
Delays measure_over_udp(const DerpMap& map, milliseconds timeout) {
  constexpr int rounds = 3;
  constexpr milliseconds round_gap{150};

  const auto v4 = HostUdpSocket::open(false);
  const auto v6 = HostUdpSocket::open(true);
  std::vector<UdpTarget> targets;
  for (const auto& region : map.regions) {
    if (region.nodes.empty()) continue;
    const auto& node = region.nodes.front();  // The one a server would use.
    const auto port = node.stun_port == 0 ? kDefaultStunPort : node.stun_port;
    if (port < 0 || port > 65535) continue;  // A negative port turns this off.
    for (const bool ipv6 : {false, true}) {
      const auto endpoint = parse_host_udp_endpoint(ipv6 ? node.ipv6 : node.ipv4, ipv6,
                                                    static_cast<std::uint16_t>(port));
      if (endpoint && (ipv6 ? v6 : v4)) targets.push_back({region.region_id, *endpoint});
    }
  }

  std::vector<HostUdpSocket*> sockets;  // Those that have sent something.
  Delays delays;
  std::map<StunTransactionId, SentProbe> waiting;
  const auto started = Clock::now();
  auto last_sent = started;
  int sent_rounds = 0;
  while (true) {
    auto now = Clock::now();
    if (sent_rounds < rounds && now >= started + sent_rounds * round_gap) {
      bool sent = false;
      for (const auto& target : targets) {
        StunTransactionId id{};
        randombytes_buf(id.data(), id.size());
        const auto request = make_stun_request(id);
        const auto at = Clock::now();
        auto* socket = (target.endpoint.ipv6 ? v6 : v4).get();
        if (!socket->send_to(target.endpoint, request)) continue;
        if (std::find(sockets.begin(), sockets.end(), socket) == sockets.end()) {
          sockets.push_back(socket);
        }
        waiting[id] = {target.region_id, at};
        sent = true;
      }
      if (!sent && waiting.empty()) return delays;  // No network, or no addresses.
      ++sent_rounds;
      last_sent = now = Clock::now();
    }

    auto deadline = started + timeout;
    if (sent_rounds < rounds) {
      deadline = std::min(deadline, started + sent_rounds * round_gap);
    } else if (!delays.empty()) {
      // A region that has not answered by now cannot be the nearest one.
      deadline = std::min(deadline, last_sent + shortest(delays) * 3 / 2 + milliseconds{20});
    }
    if (now >= deadline) {
      if (sent_rounds < rounds && now < started + timeout) continue;
      return delays;
    }

    const auto ready =
        HostUdpSocket::wait_readable(sockets, std::chrono::ceil<milliseconds>(deadline - now));
    now = Clock::now();
    for (std::size_t i = 0; i < sockets.size(); ++i) {
      while (ready[i]) {
        const auto datagram = sockets[i]->receive();
        if (!datagram) break;
        StunTransactionId id{};
        if (!parse_stun_response(datagram->payload, id)) continue;
        const auto it = waiting.find(id);
        if (it == waiting.end()) continue;
        keep_shortest(delays, it->second.region_id,
                      std::chrono::duration_cast<microseconds>(now - it->second.at));
        waiting.erase(it);
      }
    }
  }
}

// For networks that block UDP. This also works through a web proxy.
Delays measure_over_https(const DerpMap& map, milliseconds timeout) {
  struct Easy {
    CURL* handle = nullptr;
    std::int64_t region_id = 0;
  };
  Delays delays;
  const std::unique_ptr<CURLM, decltype(&curl_multi_cleanup)> multi(curl_multi_init(),
                                                                    &curl_multi_cleanup);
  if (!multi) return delays;
  std::vector<Easy> probes;
  for (const auto& region : map.regions) {
    if (region.nodes.empty()) continue;
    const auto& node = region.nodes.front();
    CURL* easy = curl_easy_init();
    if (easy == nullptr) continue;
    std::string url = (node.insecure_for_tests ? "http://" : "https://") + node.host_name;
    if (node.derp_port > 0) url += ":" + std::to_string(node.derp_port);
    curl_easy_setopt(easy, CURLOPT_URL, url.c_str());
    curl_easy_setopt(easy, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout.count()));
    if (curl_multi_add_handle(multi.get(), easy) != CURLM_OK) {
      curl_easy_cleanup(easy);
      continue;
    }
    probes.push_back({easy, region.region_id});
  }

  const auto started = Clock::now();
  auto deadline = started + timeout;
  int running = static_cast<int>(probes.size());
  while (running > 0 && Clock::now() < deadline) {
    if (curl_multi_perform(multi.get(), &running) != CURLM_OK) break;
    int left = 0;
    while (const auto* message = curl_multi_info_read(multi.get(), &left)) {
      if (message->msg != CURLMSG_DONE || message->data.result != CURLE_OK) continue;
      curl_off_t lookup = 0;
      curl_off_t connected = 0;
      curl_off_t secured = 0;
      (void)curl_easy_getinfo(message->easy_handle, CURLINFO_NAMELOOKUP_TIME_T, &lookup);
      (void)curl_easy_getinfo(message->easy_handle, CURLINFO_CONNECT_TIME_T, &connected);
      (void)curl_easy_getinfo(message->easy_handle, CURLINFO_APPCONNECT_TIME_T, &secured);
      for (const auto& probe : probes) {
        if (probe.handle != message->easy_handle) continue;
        keep_shortest(delays, probe.region_id,
                      microseconds{std::max(connected, secured) - lookup});
      }
      // Give the others a little longer, in case a name lookup held them up.
      deadline = std::min(deadline, Clock::now() + (Clock::now() - started) / 2);
    }
    if (running > 0) (void)curl_multi_poll(multi.get(), nullptr, 0, 20, nullptr);
  }
  for (const auto& probe : probes) {
    (void)curl_multi_remove_handle(multi.get(), probe.handle);
    curl_easy_cleanup(probe.handle);
  }
  return delays;
}

}  // namespace

std::vector<std::uint8_t> make_stun_request(const StunTransactionId& id) {
  constexpr std::string_view software = "tailnode";
  constexpr std::uint32_t fingerprint_size = 8U;
  std::vector<std::uint8_t> out;
  append_u16(out, 0x0001U);  // Binding request.
  append_u16(out, 4U + static_cast<std::uint32_t>(software.size()) + fingerprint_size);
  out.insert(out.end(), kStunCookie.begin(), kStunCookie.end());
  out.insert(out.end(), id.begin(), id.end());
  append_u16(out, 0x8022U);  // SOFTWARE.
  append_u16(out, static_cast<std::uint32_t>(software.size()));
  out.insert(out.end(), software.begin(), software.end());
  const auto fingerprint = crc32(out) ^ 0x5354554eU;
  append_u16(out, 0x8028U);  // FINGERPRINT.
  append_u16(out, 4U);
  append_u16(out, fingerprint >> 16U);
  append_u16(out, fingerprint & 0xffffU);
  return out;
}

bool parse_stun_response(std::span<const std::uint8_t> packet, StunTransactionId& id) {
  if (packet.size() < kStunHeader || packet[0] != 0x01U || packet[1] != 0x01U ||
      !std::equal(kStunCookie.begin(), kStunCookie.end(), packet.begin() + 4)) {
    return false;
  }
  std::copy_n(packet.begin() + 8, id.size(), id.begin());
  return true;
}

std::vector<RelayDelay> measure_relays(const DerpMap& map, RelayProbeTimeouts timeouts) {
  auto delays = measure_over_udp(map, timeouts.udp);
  if (delays.empty()) delays = measure_over_https(map, timeouts.https);
  std::vector<RelayDelay> out;
  for (const auto& [region, delay] : delays) out.push_back({region, delay});
  std::stable_sort(out.begin(), out.end(),
                   [](const RelayDelay& a, const RelayDelay& b) { return a.delay < b.delay; });
  return out;
}

DerpRegion nearest_derp_region(const DerpMap& map, const std::vector<RelayDelay>& delays) {
  return delays.empty() ? select_derp_region(map)
                        : region_by_id(map, delays.front().region_id);
}

}  // namespace tailcat
