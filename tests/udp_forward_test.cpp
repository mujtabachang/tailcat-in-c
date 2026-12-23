// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Local programs talk to a local service through both ends of a UDP forward.
// One network stack plays both ends: what it sends comes back to it.

#include "tailcat/host_udp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/udp_forward.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::HostUdpSocket;

constexpr tailcat::Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                          0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};

constexpr std::uint16_t kServedPort = 53U;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

Bytes bytes(const std::string& text) { return {text.begin(), text.end()}; }

Bytes pattern(std::size_t size) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<std::uint8_t>(i * 7U + i / 251U);
  return out;
}

class Tunnel {
 public:
  explicit Tunnel(tailcat::UdpFlowLimits limits = {})
      : service_(HostUdpSocket::bind("127.0.0.1", 0)),
        port_(service_->port()),
        stack_(kAddress, [this](Bytes packet) { packets_.push_back(std::move(packet)); }),
        served_(std::map<std::uint16_t, tailcat::HostTarget>{
                    {kServedPort, {"127.0.0.1", port_, {}}}},
                limits),
        forward_(kAddress, {{0U, kServedPort}}, "127.0.0.1", limits) {}

  std::shared_ptr<HostUdpSocket> program() {
    return HostUdpSocket::connect("127.0.0.1", forward_.mappings().at(0).local_port);
  }

  void step() {
    forward_.poll();
    deliver();
    served_.poll();
    deliver();
    if (service_) {
      while (const auto datagram = service_->receive()) {
        clients.insert(datagram->source);
        (void)service_->send_to(datagram->source, datagram->payload);
      }
    }
  }

  // The answer to a message, or nothing if none came in time.
  std::optional<Bytes> ask(HostUdpSocket& program, const Bytes& message,
                           std::chrono::milliseconds timeout = 3000ms) {
    require(program.send(message), "a program could not send");
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
      step();
      if (auto reply = program.receive()) return std::move(reply->payload);
      std::this_thread::sleep_for(1ms);
    }
    return std::nullopt;
  }

  void stop_service() { service_.reset(); }
  void start_service() { service_ = HostUdpSocket::bind("127.0.0.1", port_); }
  std::size_t local_flows() const { return forward_.flow_count(); }
  std::size_t served_flows() const { return served_.flow_count(); }
  std::size_t largest_packet() const { return largest_packet_; }

  std::set<tailcat::HostUdpEndpoint> clients;  // As the service sees them.

 private:
  void deliver() {
    while (!packets_.empty()) {
      const auto packet = std::move(packets_.front());
      packets_.pop_front();
      largest_packet_ = std::max(largest_packet_, packet.size());
      stack_.input_ip(packet);
    }
    stack_.poll();
  }

  std::shared_ptr<HostUdpSocket> service_;
  std::uint16_t port_;
  std::deque<Bytes> packets_;
  std::size_t largest_packet_ = 0U;
  tailcat::LwipStack stack_;
  tailcat::ServedUdpPorts served_;
  tailcat::LocalUdpForwarder forward_;
};

void test_suffix() {
  const auto parse = [](std::string_view text) {
    const bool udp = tailcat::take_udp_suffix(text);
    return std::pair{std::string(text), udp};
  };
  require(parse("53") == std::pair{std::string("53"), false}, "plain port");
  require(parse("53/tcp") == std::pair{std::string("53"), false}, "/tcp");
  require(parse("1053:53/udp") == std::pair{std::string("1053:53"), true}, "/udp");
  require(parse("53/sctp") == std::pair{std::string("53/sctp"), false}, "unknown protocol");
}

void test_programs_stay_apart() {
  Tunnel tunnel;
  std::vector<std::shared_ptr<HostUdpSocket>> programs;
  for (int i = 0; i < 5; ++i) programs.push_back(tunnel.program());
  for (int round = 0; round < 3; ++round) {
    for (std::size_t i = 0; i < programs.size(); ++i) {
      const auto message = bytes("program " + std::to_string(i) + " round " + std::to_string(round));
      require(tunnel.ask(*programs[i], message) == message, "wrong or missing answer");
    }
  }
  require(tunnel.clients.size() == 5U, "the service must see one address per program");
  require(tunnel.local_flows() == 5U && tunnel.served_flows() == 5U, "expected five flows");
}

void test_sizes() {
  Tunnel tunnel;
  const auto program = tunnel.program();
  // 1232 bytes fill one packet. Larger datagrams travel in fragments.
  for (const std::size_t size : {0U, 1U, 1232U, 1233U, 9000U, 65000U}) {
    const auto message = pattern(size);
    require(tunnel.ask(*program, message) == message, "lost " + std::to_string(size) + " bytes");
  }
  // With the tunnel's headers this one is too large. It is lost, and only it.
  require(!tunnel.ask(*program, pattern(65507U), 50ms), "unexpected answer");
  require(tunnel.ask(*program, bytes("next")) == bytes("next"), "lost the next datagram");
  require(tunnel.largest_packet() == 1280U, "a packet does not fit the tunnel");
}

void test_quiet_flows_end() {
  Tunnel tunnel({.flows = 256U, .idle = 100ms});
  const auto program = tunnel.program();
  require(tunnel.ask(*program, bytes("a")).has_value(), "no answer");
  std::this_thread::sleep_for(150ms);
  tunnel.step();
  require(tunnel.local_flows() == 0U && tunnel.served_flows() == 0U, "a quiet flow stayed");
  require(tunnel.ask(*program, bytes("b")) == bytes("b"), "a program could not return");
}

void test_newest_flows_win() {
  Tunnel tunnel({.flows = 2U, .idle = 60s});
  const auto first = tunnel.program();
  const auto second = tunnel.program();
  const auto third = tunnel.program();
  for (const auto& program : {first, second, first, third}) {
    require(tunnel.ask(*program, bytes("x")).has_value(), "no answer");
    std::this_thread::sleep_for(2ms);
  }
  require(tunnel.local_flows() == 2U && tunnel.served_flows() == 2U, "too many flows");
  // The second one was quiet longest, so the first one kept its flow.
  const auto seen = tunnel.clients.size();
  require(tunnel.ask(*first, bytes("y")).has_value(), "no answer");
  require(tunnel.clients.size() == seen, "a busy flow was replaced");
}

void test_service_restarts() {
  Tunnel tunnel;
  const auto program = tunnel.program();
  tunnel.stop_service();
  for (int i = 0; i < 3; ++i) {
    require(!tunnel.ask(*program, bytes("lost"), 50ms), "an answer from nowhere");
  }
  tunnel.start_service();
  require(tunnel.ask(*program, bytes("back")) == bytes("back"), "did not find the service again");
}

void test_every_address() {
  const auto any = HostUdpSocket::bind("", 0);
  const auto program = HostUdpSocket::connect("127.0.0.1", any->port());
  require(program->send(bytes("hello")), "could not send over IPv4");
  HostUdpSocket* waiting = any.get();
  (void)HostUdpSocket::wait_readable({&waiting, 1U}, 1000ms);
  const auto question = any->receive();
  require(question && question->payload == bytes("hello"), "an open port refused IPv4");
  require(any->send_to(question->source, bytes("back")), "could not answer over IPv4");
  waiting = program.get();
  (void)HostUdpSocket::wait_readable({&waiting, 1U}, 1000ms);
  const auto answer = program->receive();
  require(answer && answer->payload == bytes("back"), "no answer over IPv4");
}

}  // namespace

int main() try {
  tailcat::initialize_platform();
  test_suffix();
  test_programs_stay_apart();
  test_sizes();
  test_quiet_flows_end();
  test_newest_flows_win();
  test_service_restarts();
  test_every_address();
  return 0;
} catch (const std::exception& e) {
  std::cerr << "udp_forward_test: " << e.what() << '\n';
  std::_Exit(1);
}
