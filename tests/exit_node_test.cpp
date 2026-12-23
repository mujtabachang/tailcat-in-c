// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Connections and datagrams to addresses that are not the server's own.
// One network stack plays both client and server: what it sends comes back to it.

#include "tailcat/exit_node.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/lwip_udp.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/port_forward.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::HostUdpSocket;
using tailcat::Ip6Address;
using tailcat::LwipUdpSocket;

constexpr Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                 0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

Bytes bytes(const std::string& text) { return Bytes(text.begin(), text.end()); }

Ip6Address address(const std::string& text) {
  const auto out = tailcat::parse_exit_node_address(text);
  require(out.has_value(), "not an address: " + text);
  return *out;
}

void test_addresses() {
  const Ip6Address inside = {0U, 0x64U, 0xffU, 0x9bU, 0U, 0U, 0U,   0U,
                             0U, 0U,    0U,    0U,    192U, 0U, 2U, 1U};
  require(address("192.0.2.1") == inside, "IPv4 travels inside 64:ff9b::/96");
  require(address("::ffff:192.0.2.1") == inside, "IPv4 as an IPv6 program writes it");
  require(tailcat::exit_node_address_text(inside) == "192.0.2.1", "IPv4 text");
  require(tailcat::exit_node_address_text(address("2001:db8::1")) == "2001:db8::1", "IPv6 text");

  for (const std::string text : {"192.0.2.1:80", "[2001:db8::1]:65535"}) {
    const auto target = tailcat::parse_exit_node_target(text);
    require(target && tailcat::exit_node_target_text(*target) == text, "changed " + text);
  }
  for (const std::string text :
       {"", ":", "80", ":80", "192.0.2.1", "192.0.2.1:", "192.0.2.1:0", "192.0.2.1:65536",
        "192.0.2.1:80x", "192.0.2.1:-1", "192.0.2.1:+1", "192.0.2.256:80", "example.com:80",
        "2001:db8::1:80", "2001:db8::1", "[2001:db8::1]", "[2001:db8::1]80", "[192.0.2.1]:80",
        "[]:80", "[2001:db8::1:80", "192.0.2.1:80 "}) {
    require(!tailcat::parse_exit_node_target(text), "accepted \"" + text + "\"");
  }

  require(tailcat::resolve_exit_node_address("192.0.2.1") == inside, "a numeric host");
  require(tailcat::resolve_exit_node_address("localhost") == address("127.0.0.1"),
          "IPv4 comes first");
  require(!tailcat::resolve_exit_node_address("no such host").has_value(), "an impossible name");
}

class Tunnel {
 public:
  explicit Tunnel(tailcat::UdpFlowLimits limits = {})
      : stack(kAddress, [this](Bytes packet) { packets.push_back(std::move(packet)); }),
        udp(limits) {
    stack.accept_all_destinations();
  }

  void step() {
    for (auto count = packets.size(); count > 0U; --count) {
      const auto packet = std::move(packets.front());
      packets.pop_front();
      stack.input_ip(packet);
    }
    stack.poll();
    if (tcp) tcp->poll();
    udp.poll();
  }

  void run_until(const std::function<bool()>& done, const std::string& what) {
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!done()) {
      require(std::chrono::steady_clock::now() < deadline, "timed out: " + what);
      step();
      std::this_thread::sleep_for(1ms);
    }
  }

  std::string ask(const Ip6Address& target, std::uint16_t port, const std::string& message) {
    const auto client = stack.connect(target, port);
    run_until([&] { return client->connected() || client->failed(); }, "connect");
    require(client->connected(), "refused");
    (void)client->write(bytes(message));
    client->shutdown_write();
    std::string answer;
    run_until(
        [&] {
          const auto part = client->read_available();
          answer.append(part.begin(), part.end());
          return client->eof() || client->failed();
        },
        "answer");
    client->close();
    return answer;
  }

  bool refused(const Ip6Address& target, std::uint16_t port) {
    const auto client = stack.connect(target, port);
    run_until([&] { return client->connected() || client->failed(); }, "refusal");
    return client->failed();
  }

  std::deque<Bytes> packets;
  tailcat::LwipStack stack;
  tailcat::ExitNodeUdp udp;
  std::unique_ptr<tailcat::ServedTcpPorts> tcp;
};

// Answers one TCP connection after another with its name and what it received.
std::uint16_t start_service(const std::string& name, const std::string& host) {
  auto listener = std::make_shared<tailcat::HostTcpListener>(
      tailcat::HostTcpListener::listen(host, 0U));
  const auto port = listener->port();
  std::thread([listener, name] {
    for (;;) {
      const auto stream = listener->accept();
      auto answer = bytes(name + ":");
      for (auto part = stream->read_some(); !part.empty(); part = stream->read_some()) {
        answer.insert(answer.end(), part.begin(), part.end());
      }
      stream->write_all(answer);
    }
  }).detach();
  return port;
}

bool has_ipv6_loopback() {
  try {
    (void)tailcat::HostTcpListener::listen("::1", 0U);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

void test_tcp() {
  Tunnel tunnel;
  constexpr std::uint16_t kOwnPort = 22U;
  constexpr std::uint16_t kBlocked = 25U;
  const auto own = tunnel.stack.listen(kOwnPort);
  std::vector<std::pair<Ip6Address, std::uint16_t>> asked;
  tunnel.tcp = std::make_unique<tailcat::ServedTcpPorts>(
      tunnel.stack.listen_where([](const Ip6Address& to, std::uint16_t port) {
        return to != kAddress && port != kBlocked;
      }),
      [&](const Ip6Address& to, std::uint16_t port) {
        asked.emplace_back(to, port);
        return tailcat::HostTarget{tailcat::exit_node_address_text(to), port, {}};
      });

  const auto four = start_service("four", "127.0.0.1");
  const auto local = address("127.0.0.1");
  require(tunnel.ask(local, four, "hello") == "four:hello", "wrong answer over IPv4");
  require(asked.size() == 1U && asked[0] == std::pair(local, four),
          "the server must know where the client wanted to go");
  if (has_ipv6_loopback()) {
    require(tunnel.ask(address("::1"), start_service("six", "::1"), "hi") == "six:hi",
            "wrong answer over IPv6");
    asked.pop_back();
  }

  // The stack's own listener is for its own address only, and the other way round.
  require(!tunnel.refused(kAddress, kOwnPort), "own address and port");
  tunnel.run_until([&] { return own->accept() != nullptr; }, "the listener of the port");
  require(tunnel.refused(kAddress, 23U), "own address, where only others are accepted");
  const auto elsewhere = tunnel.stack.connect(address("192.0.2.1"), kOwnPort);
  tunnel.run_until([&] { return asked.size() == 2U; }, "a connection to the same port elsewhere");
  require(asked[1] == std::pair(address("192.0.2.1"), kOwnPort) && own->accept() == nullptr,
          "a listener took a connection for another address");
  require(tunnel.refused(local, kBlocked), "a port that is not accepted");
}

void test_no_exit_node() {
  Tunnel tunnel;
  const auto start = std::chrono::steady_clock::now();
  require(tunnel.refused(address("192.0.2.1"), 80U), "connected to nothing");
  require(std::chrono::steady_clock::now() - start < 2s, "the refusal took too long");
}

class UdpService {
 public:
  explicit UdpService(std::string name)
      : name_(std::move(name)), socket_(HostUdpSocket::bind("127.0.0.1", 0U)) {}
  std::uint16_t port() const { return socket_->port(); }
  void poll() {
    while (const auto datagram = socket_->receive()) {
      auto answer = bytes(name_ + ":");
      answer.insert(answer.end(), datagram->payload.begin(), datagram->payload.end());
      (void)socket_->send_to(datagram->source, answer);
    }
  }

 private:
  std::string name_;
  std::shared_ptr<HostUdpSocket> socket_;
};

void test_udp() {
  Tunnel tunnel({.flows = 256U, .idle = 300ms});
  UdpService one("one");
  UdpService two("two");
  const auto local = address("127.0.0.1");
  const auto client = LwipUdpSocket::bind();

  const auto ask = [&](UdpService& service, const Bytes& message) {
    client->send_to(local, service.port(), message);
    std::optional<tailcat::LwipUdpDatagram> answer;
    tunnel.run_until(
        [&] {
          one.poll();
          two.poll();
          answer = client->receive();
          return answer.has_value();
        },
        "an answer");
    require(answer->remote_address == local && answer->remote_port == service.port(),
            "an answer must come from where the question went");
    return answer->payload;
  };
  require(ask(one, bytes("a")) == bytes("one:a"), "the first service");
  require(ask(two, bytes("b")) == bytes("two:b"), "the second service");
  require(tunnel.udp.flow_count() == 2U, "one client socket and two targets make two flows");
  require(ask(one, {}) == bytes("one:"), "an empty datagram");
  Bytes large(20001U, 0x5aU);
  large.back() = 1U;
  auto expected = bytes("one:");
  expected.insert(expected.end(), large.begin(), large.end());
  require(ask(one, large) == expected, "a datagram in fragments");
  require(tunnel.udp.flow_count() == 2U, "the same sockets use the same flows");

  // What is for the server itself is not for the exit node.
  const auto served = LwipUdpSocket::bind(one.port());
  client->send_to(kAddress, one.port(), bytes("own"));
  tunnel.run_until([&] { return served->receive().has_value(); }, "own address");
  require(ask(one, bytes("c")) == bytes("one:c"), "the same port elsewhere");
  require(!served->receive(), "a socket took a datagram for another address");

  std::this_thread::sleep_for(400ms);
  tunnel.step();
  require(tunnel.udp.flow_count() == 0U, "quiet flows end");
}

void test_bad_datagrams() {
  Tunnel tunnel;
  UdpService service("service");
  const auto client = LwipUdpSocket::bind();
  client->send_to(address("127.0.0.1"), service.port(), bytes("good"));
  require(tunnel.packets.size() == 1U, "expected one packet");
  const auto good = tunnel.packets.front();
  tunnel.packets.clear();
  const auto feed = [&](const std::function<void(Bytes&)>& change) {
    auto packet = good;
    change(packet);
    tunnel.stack.input_ip(packet);
    tunnel.udp.poll();
    return tunnel.udp.flow_count();
  };
  constexpr std::size_t kUdp = 40U;
  require(feed([](Bytes& p) { p.back() ^= 1U; }) == 0U, "a wrong checksum");
  require(feed([](Bytes& p) { p[kUdp + 6U] = p[kUdp + 7U] = 0U; }) == 0U, "no checksum");
  require(feed([](Bytes& p) { p[kUdp + 5U] = 7U; }) == 0U, "shorter than its header");
  require(feed([](Bytes& p) { p[kUdp + 4U] = 1U; }) == 0U, "longer than the packet");
  require(feed([](Bytes& p) {
            p.resize(kUdp + 4U);
            p[5] = 4U;
          }) == 0U,
          "half a header");
  require(feed([](Bytes& p) { p.resize(kUdp - 1U); }) == 0U, "half an IP header");
  require(feed([](Bytes& p) { p[24] = 0xffU; }) == 0U, "a multicast address");
  require(feed([](Bytes&) {}) == 1U, "the unchanged packet");
}

}  // namespace

int main() {
  const std::vector<std::pair<const char*, void (*)()>> tests = {
      {"addresses", test_addresses},
      {"TCP", test_tcp},
      {"no exit node", test_no_exit_node},
      {"UDP", test_udp},
      {"bad datagrams", test_bad_datagrams},
  };
  const char* current = "start";
  try {
    tailcat::initialize_platform();
    for (const auto& [name, test] : tests) {
      current = name;
      test();
    }
    std::_Exit(0);  // The services still wait for connections.
  } catch (const std::exception& e) {
    std::cerr << "exit_node_test: " << current << ": " << e.what() << '\n';
    std::_Exit(1);
  }
}
