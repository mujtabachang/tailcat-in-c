// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_relay.hpp"

#include "tailcat/crypto.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/nearest_relay.hpp"
#include "tailcat/stun.hpp"
#include "tailcat/platform.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
using tailcat::test::require;

// Answers each request after a fixed delay, or never.
class FakeStun {
 public:
  enum class Mode { answer, silent, wrong_id };

  explicit FakeStun(std::chrono::milliseconds delay, Mode mode = Mode::answer)
      : delay_(delay), mode_(mode), socket_(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::bind(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "cannot bind a UDP port");
    socklen_t size = sizeof(address);
    require(::getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &size) == 0,
            "cannot read the UDP port");
    address_ = address;
    // Look for a stop request regularly instead of waiting for a packet.
#ifdef _WIN32
    const DWORD wait = 50;
#else
    timeval wait{};
    wait.tv_usec = 50'000;
#endif
    require(::setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&wait),
                         sizeof(wait)) == 0,
            "cannot set the receive timeout");
    thread_ = std::thread([this] { run(); });
  }
  ~FakeStun() {
    stop_ = true;
    thread_.join();
#ifdef _WIN32
    (void)::closesocket(socket_);
#else
    (void)::close(socket_);
#endif
  }
  FakeStun(const FakeStun&) = delete;
  FakeStun& operator=(const FakeStun&) = delete;

  int port() const { return ntohs(address_.sin_port); }
  int requests() const { return requests_; }

 private:
  void run() {
    while (!stop_) {
      std::array<std::uint8_t, 1500> packet{};
      sockaddr_in from{};
      socklen_t from_size = sizeof(from);
      const auto n = ::recvfrom(socket_, reinterpret_cast<char*>(packet.data()), packet.size(), 0,
                                reinterpret_cast<sockaddr*>(&from), &from_size);
      if (stop_ || n < 20) continue;
      ++requests_;
      if (mode_ == Mode::silent) continue;
      // Windows can wake a thread a little early.
      const auto answer_at = std::chrono::steady_clock::now() + delay_;
      while (std::chrono::steady_clock::now() < answer_at) {
        std::this_thread::sleep_until(answer_at);
      }
      packet[0] = 0x01U;
      packet[1] = 0x01U;
      packet[2] = packet[3] = 0U;
      if (mode_ == Mode::wrong_id) packet[8] ^= 0xffU;
      (void)::sendto(socket_, reinterpret_cast<const char*>(packet.data()), 20, 0,
                     reinterpret_cast<const sockaddr*>(&from), from_size);
    }
  }

  std::chrono::milliseconds delay_;
  Mode mode_;
#ifdef _WIN32
  SOCKET socket_;
#else
  int socket_;
#endif
  sockaddr_in address_{};
  std::atomic<bool> stop_{false};
  std::atomic<int> requests_{0};
  std::thread thread_;
};

tailcat::DerpRegion region(std::int64_t id, std::int64_t stun_port, std::int64_t derp_port = 1) {
  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.ipv4 = "127.0.0.1";
  node.stun_port = stun_port;
  node.derp_port = derp_port;
  node.insecure_for_tests = true;
  tailcat::DerpRegion out;
  out.region_id = id;
  out.nodes.push_back(node);
  return out;
}

void test_packets() {
  // Bytes from an independent encoder of the same request.
  const std::vector<std::uint8_t> expected{
      0x00, 0x01, 0x00, 0x14, 0x21, 0x12, 0xa4, 0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x80, 0x22, 0x00, 0x08, 0x74, 0x61, 0x69, 0x6c, 0x6e, 0x6f,
      0x64, 0x65, 0x80, 0x28, 0x00, 0x04, 0xb3, 0x2c, 0x37, 0x0f};
  const tailcat::StunTransactionId id{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  auto packet = tailcat::make_stun_request(id);
  require(packet == expected, "wrong STUN request");

  tailcat::StunTransactionId parsed{};
  require(!tailcat::parse_stun_response(packet, parsed), "took a request for an answer");
  packet[0] = 0x01U;
  packet[1] = 0x01U;
  require(tailcat::parse_stun_response(packet, parsed) && parsed == id, "lost the answer's ID");
  packet.resize(19U);
  require(!tailcat::parse_stun_response(packet, parsed), "accepted a short answer");
}

void test_nearest_wins() {
  FakeStun distant(120ms);
  FakeStun nearby(10ms);
  FakeStun silent(0ms, FakeStun::Mode::silent);
  FakeStun forged(0ms, FakeStun::Mode::wrong_id);
  tailcat::DerpMap map;
  map.regions = {region(1, distant.port()), region(2, silent.port()), region(3, nearby.port()),
                 region(4, forged.port())};
  const auto started = std::chrono::steady_clock::now();
  const auto delays = tailcat::measure_relays(map, {3000ms, 3000ms});
  const auto took = std::chrono::steady_clock::now() - started;
  require(!delays.empty() && delays.front().region_id == 3, "the nearest relay did not win");
  require(delays.front().delay >= 10ms, "measured less than the real delay");
  for (const auto& relay : delays) {
    require(relay.region_id == 1 || relay.region_id == 3, "counted a relay without a valid answer");
  }
  require(tailcat::nearest_derp_region(map, delays).region_id == 3, "chose another relay");
  require(nearby.requests() == 3, "expected three requests");
  require(took < 2500ms, "waited for relays that cannot be the nearest");
}

void test_https_when_udp_is_blocked() {
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0);
  FakeStun silent(0ms, FakeStun::Mode::silent);
  tailcat::DerpMap map;
  // Nothing listens on port 1. A STUN port of -1 means the relay has none.
  map.regions = {region(1, -1, 1), region(2, silent.port(), listener.port())};
  const auto delays = tailcat::measure_relays(map, {200ms, 3000ms});
  require(delays.size() == 1U && delays.front().region_id == 2, "HTTPS did not find the relay");
}

void test_nothing_answers() {
  tailcat::DerpMap map;
  map.regions = {region(5, -1), region(6, -1)};
  const auto delays = tailcat::measure_relays(map, {200ms, 1000ms});
  require(delays.empty(), "an unreachable relay answered");
  require(tailcat::nearest_derp_region(map, delays).region_id == 5, "expected the first relay");
}

}  // namespace

int main() try {
  tailcat::initialize_platform();
  tailcat::initialize_crypto();
  // Name each step, so that a hang on another system shows where it is.
  std::cerr << "packets\n";
  test_packets();
  std::cerr << "nearest wins\n";
  test_nearest_wins();
  std::cerr << "https when udp is blocked\n";
  test_https_when_udp_is_blocked();
  std::cerr << "nothing answers\n";
  test_nothing_answers();
  std::cerr << "done\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "nearest_relay_test: " << e.what() << '\n';
  std::_Exit(1);
}
