// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/nearest_relay.hpp"

#include <curl/curl.h>
#include <sodium.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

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

class UdpSocket {
 public:
#ifdef _WIN32
  using Native = SOCKET;
  static constexpr Native kInvalid = INVALID_SOCKET;
#else
  using Native = int;
  static constexpr Native kInvalid = -1;
#endif

  explicit UdpSocket(int family) : socket_(::socket(family, SOCK_DGRAM, IPPROTO_UDP)) {
    if (socket_ == kInvalid) return;
    // A ready socket may still have nothing to read, so reads must not wait.
#ifdef _WIN32
    u_long nonblocking = 1;
    const bool ok = ::ioctlsocket(socket_, FIONBIO, &nonblocking) == 0;
#else
    const int flags = ::fcntl(socket_, F_GETFL, 0);
    const bool ok = flags >= 0 && ::fcntl(socket_, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
    if (!ok) close();
  }
  UdpSocket(const UdpSocket&) = delete;
  UdpSocket& operator=(const UdpSocket&) = delete;
  ~UdpSocket() { close(); }

  bool valid() const noexcept { return socket_ != kInvalid; }
  Native native() const noexcept { return socket_; }

  // Whether anything was sent. Windows cannot poll or read a socket before that.
  bool used() const noexcept { return used_; }

  bool send(std::span<const std::uint8_t> data, const sockaddr_storage& to, socklen_t size) {
    const bool sent = ::sendto(socket_, reinterpret_cast<const char*>(data.data()),
#ifdef _WIN32
                    static_cast<int>(data.size()),
#else
                    data.size(),
#endif
                    0, reinterpret_cast<const sockaddr*>(&to), size) >= 0;
    used_ = used_ || sent;
    return sent;
  }

  std::size_t receive(std::span<std::uint8_t> out) {
    const auto n = ::recv(socket_, reinterpret_cast<char*>(out.data()),
#ifdef _WIN32
                          static_cast<int>(out.size()),
#else
                          out.size(),
#endif
                          0);
    return n > 0 ? static_cast<std::size_t>(n) : 0U;
  }

 private:
  void close() noexcept {
    if (socket_ == kInvalid) return;
#ifdef _WIN32
    (void)::closesocket(socket_);
#else
    (void)::close(socket_);
#endif
    socket_ = kInvalid;
  }

  Native socket_;
  bool used_ = false;
};

struct UdpTarget {
  std::int64_t region_id = 0;
  UdpSocket* socket = nullptr;
  sockaddr_storage address{};
  socklen_t size = 0;
};

struct SentProbe {
  std::int64_t region_id = 0;
  Clock::time_point at;
};

// Three probes per region, because one alone may be lost or held up.
Delays measure_over_udp(const DerpMap& map, milliseconds timeout) {
  constexpr int rounds = 3;
  constexpr milliseconds round_gap{150};

  UdpSocket v4(AF_INET);
  UdpSocket v6(AF_INET6);
  std::vector<UdpTarget> targets;
  for (const auto& region : map.regions) {
    if (region.nodes.empty()) continue;
    const auto& node = region.nodes.front();  // The one a server would use.
    const auto port = node.stun_port == 0 ? kDefaultStunPort : node.stun_port;
    if (port < 0 || port > 65535) continue;  // A negative port turns this off.
    const auto network_port = htons(static_cast<std::uint16_t>(port));
    UdpTarget target;
    target.region_id = region.region_id;
    auto* in4 = reinterpret_cast<sockaddr_in*>(&target.address);
    if (v4.valid() && ::inet_pton(AF_INET, node.ipv4.c_str(), &in4->sin_addr) == 1) {
      in4->sin_family = AF_INET;
      in4->sin_port = network_port;
      target.socket = &v4;
      target.size = sizeof(sockaddr_in);
      targets.push_back(target);
    }
    target.address = {};
    auto* in6 = reinterpret_cast<sockaddr_in6*>(&target.address);
    if (v6.valid() && ::inet_pton(AF_INET6, node.ipv6.c_str(), &in6->sin6_addr) == 1) {
      in6->sin6_family = AF_INET6;
      in6->sin6_port = network_port;
      target.socket = &v6;
      target.size = sizeof(sockaddr_in6);
      targets.push_back(target);
    }
  }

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
        if (!target.socket->send(request, target.address, target.size)) continue;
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

    const auto wait = std::chrono::ceil<milliseconds>(deadline - now).count();
#ifdef _WIN32
    WSAPOLLFD ready[2]{};
#else
    pollfd ready[2]{};
#endif
    unsigned count = 0;
    UdpSocket* sockets[2]{};
    for (auto* socket : {&v4, &v6}) {
      if (!socket->used()) continue;
      ready[count].fd = socket->native();
      ready[count].events = POLLIN;
      sockets[count++] = socket;
    }
    if (count == 0U) return delays;
#ifdef _WIN32
    (void)WSAPoll(ready, count, static_cast<int>(wait));
#else
    (void)::poll(ready, count, static_cast<int>(wait));
#endif
    now = Clock::now();
    for (unsigned i = 0; i < count; ++i) {
      if (ready[i].revents == 0) continue;
      std::array<std::uint8_t, 1500> packet;
      const auto size = sockets[i]->receive(packet);
      StunTransactionId id{};
      if (!parse_stun_response(std::span(packet).first(size), id)) continue;
      const auto it = waiting.find(id);
      if (it == waiting.end()) continue;
      keep_shortest(delays, it->second.region_id,
                    std::chrono::duration_cast<microseconds>(now - it->second.at));
      waiting.erase(it);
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
