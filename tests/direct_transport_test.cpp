// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Two peers that find each other over loopback, with a relay in memory.

#include "tailcat/crypto.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/disco.hpp"
#include "tailcat/host_addresses.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/replay_window.hpp"
#include "tailcat/stun.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;
using tailcat::DirectPath;
using tailcat::DirectTransport;
using tailcat::HostUdpEndpoint;
using tailcat::HostUdpSocket;
using tailcat::Key32;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

Bytes hex(const std::string& text) {
  std::istringstream in(text);
  Bytes out;
  for (std::string byte; in >> byte;) {
    out.push_back(static_cast<std::uint8_t>(std::stoul(byte, nullptr, 16)));
  }
  return out;
}

HostUdpEndpoint endpoint(const std::string& address, std::uint16_t port) {
  const auto out =
      tailcat::parse_host_udp_endpoint(address, address.find(':') != std::string::npos, port);
  require(out.has_value(), "bad address in the test: " + address);
  return *out;
}

// --- The messages, compared with the bytes in Tailscale's own disco tests.

void test_disco_messages() {
  const auto a = tailcat::generate_node_key();
  const auto b = tailcat::generate_node_key();
  const tailcat::DiscoTransactionId id{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  Key32 node{};
  node[1] = 1;
  node[2] = 2;
  node[30] = 30;
  node[31] = 31;
  const std::vector<std::pair<tailcat::DiscoMessage, std::string>> cases{
      {tailcat::DiscoPing{id, {}}, "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c"},
      {tailcat::DiscoPing{id, node},
       "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 00 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 "
       "00 00 00 00 00 00 00 00 00 00 00 00 00 00 1e 1f"},
      {tailcat::DiscoPong{id, endpoint("2.3.4.5", 1234)},
       "02 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 00 00 00 00 00 00 00 00 00 00 ff ff 02 03 04 05 "
       "04 d2"},
      {tailcat::DiscoPong{id, endpoint("fed0::12", 6666)},
       "02 00 01 02 03 04 05 06 07 08 09 0a 0b 0c fe d0 00 00 00 00 00 00 00 00 00 00 00 00 00 12 "
       "1a 0a"},
      {tailcat::DiscoCallMeMaybe{}, "03 00"},
      {tailcat::DiscoCallMeMaybe{{endpoint("1.2.3.4", 567), endpoint("2001::3456", 789)}},
       "03 00 00 00 00 00 00 00 00 00 00 00 ff ff 01 02 03 04 02 37 20 01 00 00 00 00 00 00 00 00 "
       "00 00 00 00 34 56 03 15"}};
  const Bytes magic{'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
  const auto wrap = [&](const Bytes& plain) {
    Bytes out = magic;
    out.insert(out.end(), a.public_key.begin(), a.public_key.end());
    const auto box = tailcat::nacl_box_seal(a.private_key, b.public_key, plain);
    out.insert(out.end(), box.begin(), box.end());
    return out;
  };
  for (const auto& [message, text] : cases) {
    const auto sealed = tailcat::seal_disco(a, b.public_key, message);
    require(tailcat::disco_sender(sealed) == a.public_key, "wrong sender of a disco message");
    require(Bytes(sealed.begin(), sealed.begin() + 6) == magic, "wrong start of a disco message");
    require(tailcat::nacl_box_open(b.private_key, a.public_key,
                                   {sealed.begin() + 38, sealed.end()}) == hex(text),
            "wrong bytes for " + text);
    require(tailcat::open_disco(b, wrap(hex(text))) == message, "cannot read " + text);
    require(!tailcat::open_disco(a, sealed), "opened a message for someone else");
    auto damaged = sealed;
    damaged.back() ^= 1U;
    require(!tailcat::open_disco(b, damaged), "opened a damaged message");
    // Every shorter message must be refused or read, never read past its end.
    for (std::size_t size = 0; size < hex(text).size(); ++size) {
      auto part = hex(text);
      part.resize(size);
      (void)tailcat::open_disco(b, wrap(part));
    }
    for (std::size_t size = 0; size < sealed.size(); ++size) {
      require(!tailcat::open_disco(b, std::span(sealed).first(size)), "opened a cut message");
    }
  }
  // Padding, as in pings that measure the packet size, and unknown kinds.
  require(tailcat::open_disco(b, wrap(hex("01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 00 00 00"))) ==
              tailcat::DiscoMessage(tailcat::DiscoPing{id, {}}),
          "cannot read a padded ping");
  require(!tailcat::open_disco(b, wrap(hex("09 00 01"))), "read an unknown kind of message");
}

void test_stun_address() {
  // The examples of RFC 5769, sections 2.2 and 2.3.
  const std::string start = "01 01 00 0c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae ";
  require(tailcat::parse_stun_address(hex(start + "00 20 00 08 00 01 a1 47 e1 12 a6 43")) ==
              endpoint("192.0.2.1", 32853),
          "wrong IPv4 address from STUN");
  const std::string start6 = "01 01 00 18 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae ";
  const auto six = hex(start6 +
                       "00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9");
  require(tailcat::parse_stun_address(six) ==
              endpoint("2001:db8:1234:5678:11:2233:4455:6677", 32853),
          "wrong IPv6 address from STUN");
  require(tailcat::parse_stun_address(hex(start + "00 01 00 08 00 01 04 d2 c0 00 02 07")) ==
              endpoint("192.0.2.7", 1234),
          "wrong plain address from STUN");
  for (std::size_t size = 0; size < six.size(); ++size) {
    require(!tailcat::parse_stun_address(std::span(six).first(size)), "read a cut STUN answer");
  }
}

void test_better_path() {
  const DirectPath far{endpoint("203.0.113.5", 1), 40ms};
  const DirectPath far6{endpoint("2001:db8::5", 1), 40ms};
  const DirectPath near{endpoint("192.168.1.5", 1), 40ms};
  const DirectPath local{endpoint("127.0.0.1", 1), 40ms};
  const DirectPath fast{endpoint("203.0.113.6", 1), 10ms};
  const DirectPath similar{endpoint("203.0.113.7", 1), std::chrono::microseconds(39900)};
  const auto better = tailcat::better_direct_path;
  require(better(near, far) && !better(far, near), "the local network should win");
  require(better(local, near) && !better(near, local), "this computer should win");
  require(better(far6, far) && !better(far, far6), "IPv6 should win a tie");
  require(better(fast, far) && !better(far, fast), "a much faster path should win");
  require(better(fast, near), "much faster should beat the local network");
  require(!better(similar, far) && !better(far, similar), "a small difference should not count");
  require(!better(far, far), "a path should not replace itself");
  const DirectPath instant{endpoint("203.0.113.8", 1), 0us};
  require(better(instant, far) && !better(instant, instant), "no delay at all should work");
}

void test_replay_window() {
  tailcat::ReplayWindow window;
  constexpr std::uint64_t size = tailcat::ReplayWindow::kSize;
  require(window.accept(0) && !window.accept(0), "the first packet counts once");
  require(window.accept(5) && window.accept(3) && !window.accept(3) && !window.accept(5),
          "packets out of order count once");
  require(window.accept(size + 3) && window.accept(4) && !window.accept(3) && !window.accept(2),
          "wrong edge of the window");
  require(window.accept(10 * size) && !window.accept(size + 4) && window.accept(9 * size + 1),
          "wrong window after a jump");
  for (std::uint64_t i = 10 * size + 1; i < 13 * size; ++i) {
    require(window.accept(i) && !window.accept(i), "wrong result in a row of packets");
  }
}

// Upstream needs a packet between five seconds after our last announcement and the
// next one. The network lab shows what happens; this keeps the reason from being lost.
void test_leaves_time_for_upstream() {
  require(tailcat::DirectOptions{}.discovery_interval >= 5s + 1s + 200ms,
          "one packet per second can miss the gap that upstream needs");
}

void test_host_addresses() {
  for (const auto& it : tailcat::host_addresses()) {
    require(it.port == 0U, "an address of this computer has a port");
    require(it.ipv6 || it.address[0] != 127U, "loopback is not reachable for others");
    require(!it.ipv6 || it.address[0] != 0xfeU, "link-local IPv6 is not reachable for others");
  }
}

// --- Two peers.

struct Relay {
  struct Client final : tailcat::DerpTransport {
    Client(Relay& owner, Key32 node) : relay(owner), key(node) {}
    void send_packet(const Key32& destination, const Bytes& packet) override {
      ++relay.forwarded;
      if (packet.size() >= 32U && packet[0] == 4U) ++relay.forwarded_data;
      const auto it = relay.clients.find(destination);
      if (it == relay.clients.end()) return;
      it->second->incoming.push_back(
          {tailcat::DerpFrameType::RecvPacket, tailcat::make_derp_send_packet(key, packet)});
    }
    void send_pong(const std::array<std::uint8_t, 8>&) override {}
    std::optional<tailcat::DerpFrame> receive_for(std::chrono::milliseconds) override {
      if (incoming.empty()) return std::nullopt;
      auto frame = std::move(incoming.front());
      incoming.pop_front();
      return frame;
    }
    std::uint64_t reconnects() const noexcept override { return 100U; }

    Relay& relay;
    Key32 key;
    std::deque<tailcat::DerpFrame> incoming;
  };

  Client& join(const Key32& key) {
    auto& client = clients[key];
    client = std::make_unique<Client>(*this, key);
    return *client;
  }

  std::map<Key32, std::unique_ptr<Client>> clients;
  int forwarded = 0;
  int forwarded_data = 0;
};

// Like a WireGuard data packet, which is all that the transport looks at.
Bytes data_packet(std::uint8_t mark) {
  Bytes out(64U, mark);
  out[0] = 4U;
  out[1] = out[2] = out[3] = 0U;
  return out;
}

struct Peer {
  tailcat::NodeKeyPair identity = tailcat::generate_node_key();
  Key32 disco = tailcat::derive_disco_key(identity.private_key).public_key;
  std::vector<std::string> log;
  std::vector<std::uint16_t> ports;  // Each different IPv4 port, in order.
  std::function<std::uint16_t(std::uint16_t)> announced_port = [](auto port) { return port; };
  std::unique_ptr<DirectTransport> transport;
  std::vector<std::pair<Key32, Bytes>> received;

  void open(Relay& relay, bool enabled = true, std::chrono::milliseconds interval = 200ms) {
    tailcat::DirectOptions options;
    options.enabled = enabled;
    options.discovery_interval = interval;
    options.log = [this](const std::string& text) { log.push_back(text); };
    // Loopback, because firewalls leave it alone.
    options.own_endpoints = [this](std::uint16_t v4, std::uint16_t) {
      if (ports.empty() || ports.back() != v4) ports.push_back(v4);
      return std::vector<HostUdpEndpoint>{endpoint("127.0.0.1", announced_port(v4))};
    };
    transport = std::make_unique<DirectTransport>(relay.join(identity.public_key), identity,
                                                  std::move(options));
  }

  void send(const Peer& to, const Bytes& packet) {
    transport->send_packet(to.identity.public_key, packet);
  }

  void pump() {
    while (auto frame = transport->receive_for(0ms)) {
      Key32 source{};
      Bytes packet;
      require(tailcat::parse_derp_recv_packet(frame->payload, source, packet), "bad frame");
      received.emplace_back(source, std::move(packet));
    }
  }

  bool direct(const Peer& to) const {
    return transport->path_to(to.identity.public_key).has_value();
  }
};

void pump_until(Peer& a, Peer& b, const std::function<bool()>& done, const std::string& what,
                std::chrono::milliseconds limit = 5s) {
  const auto deadline = Clock::now() + limit;
  while (!done()) {
    require(Clock::now() < deadline, "timed out: " + what);
    a.pump();
    b.pump();
    std::this_thread::sleep_for(1ms);
  }
}

// Both peers know each other, and a has something to say.
void connect(Peer& a, Peer& b) {
  a.transport->add_peer(b.identity.public_key, b.disco);
  b.transport->add_peer(a.identity.public_key, a.disco);
  a.send(b, data_packet(1));
}

void test_finds_and_loses_path() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  connect(a, b);
  require(relay.forwarded_data == 1, "the first packet should use the relay");
  pump_until(a, b, [&] { return a.direct(b); }, "no direct path");
  require(b.received == std::vector<std::pair<Key32, Bytes>>{
                            {a.identity.public_key, data_packet(1)}},
          "wrong first packet");
  // The peer that only answers sends directly as soon as it knows the way, too.
  b.send(a, data_packet(2));
  pump_until(a, b, [&] { return b.direct(a); }, "no direct path back");
  require(a.log.size() == 1U && a.log[0].starts_with("direct path to nodekey:") &&
              a.log[0].find("127.0.0.1:") != std::string::npos,
          "wrong log of a new path");

  // Until then, packets went both ways. Let the second copies arrive.
  for (int i = 0; i < 20; ++i) {
    a.pump();
    b.pump();
    std::this_thread::sleep_for(1ms);
  }
  relay.forwarded_data = 0;
  a.received.clear();
  b.received.clear();
  for (std::uint8_t i = 0; i < 100U; ++i) {
    a.send(b, data_packet(i));
    b.send(a, data_packet(static_cast<std::uint8_t>(i + 100U)));
  }
  pump_until(a, b, [&] { return a.received.size() >= 100U && b.received.size() >= 100U; },
             "direct packets are missing");
  require(relay.forwarded_data == 0, "the relay still carries data");
  for (std::uint8_t i = 0; i < 100U; ++i) {
    require(b.received[i] == std::pair(a.identity.public_key, data_packet(i)) &&
                a.received[i] == std::pair(b.identity.public_key,
                                           data_packet(static_cast<std::uint8_t>(i + 100U))),
            "wrong direct packet");
  }
  // Anything that is not WireGuard still goes through the relay.
  const auto before = relay.forwarded;
  a.send(b, Bytes{'h', 'i'});
  require(relay.forwarded == before + 1, "another kind of packet avoided the relay");
  a.pump();
  b.pump();

  // The path outlives its 6.5 seconds only because of heartbeats. When the peer
  // disappears, packets first go both ways, and then use the relay again.
  const auto start = Clock::now();
  while (Clock::now() - start < 7s) {
    a.send(b, data_packet(3));
    a.pump();
    b.pump();
    std::this_thread::sleep_for(20ms);
  }
  require(a.direct(b) && relay.forwarded_data == 0, "a path in use expired");
  require(a.transport->reconnects() == 100U, "counted a reconnect too many");
  b.transport.reset();
  b.open(relay, false);  // The same peer, without UDP.
  b.transport->add_peer(a.identity.public_key, a.disco);
  b.received.clear();
  const auto gone = Clock::now();
  std::optional<Clock::duration> both_ways;
  while (a.transport->reconnects() == 100U) {
    require(Clock::now() - gone < 15s, "the lost path was not noticed");
    a.send(b, data_packet(4));
    if (!both_ways && relay.forwarded_data > 0) both_ways = Clock::now() - gone;
    a.pump();
    b.pump();
    std::this_thread::sleep_for(5ms);
  }
  require(both_ways && *both_ways < 7s, "packets were lost for too long");
  require(!a.direct(b) && !b.received.empty(), "the relay did not take over");
  require(a.log.size() == 2U && a.log[1].starts_with("lost the direct path"),
          "wrong log of a lost path");
}

// A peer that comes back is known by its relay key alone. Its disco key arrives
// with its first message through the relay.
// The next run of a client with a saved key has the same keys, but another port.
void test_peer_starts_again() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  connect(a, b);
  pump_until(a, b, [&] { return a.direct(b); }, "first direct path");
  b.transport.reset();
  // Nobody says that the old port is gone, as behind a NAT.
  const auto silent = HostUdpSocket::bind("0.0.0.0", b.ports.back());
  b.received.clear();
  b.open(relay);
  b.transport->add_peer(a.identity.public_key, a.disco);
  a.transport->add_peer(b.identity.public_key, b.disco);  // As for each MEOW.
  a.send(b, data_packet(2));
  pump_until(a, b, [&] { return !b.received.empty(); }, "packet for a peer that started again", 1s);
  pump_until(a, b, [&] { return a.direct(b); }, "direct path to a peer that started again");
  require(a.transport->path_to(b.identity.public_key)->endpoint.port == b.ports.back(),
          "kept the path to the port of an earlier run");
}

void test_learns_disco_key() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  a.transport->add_peer(b.identity.public_key, b.disco);
  b.transport->add_peer(a.identity.public_key, {});
  a.send(b, data_packet(1));
  b.send(a, data_packet(2));
  pump_until(a, b, [&] { return a.direct(b) && b.direct(a); }, "no path to a returning peer");
}

void test_strangers() {
  Relay relay;
  Peer a;
  Peer b;
  Peer thief;
  a.open(relay);
  b.open(relay);
  thief.open(relay);
  connect(a, b);
  pump_until(a, b, [&] { return a.direct(b) && !b.ports.empty(); }, "no direct path");

  // b must neither answer nor believe someone it does not know.
  const auto to_b = endpoint("127.0.0.1", b.ports.back());
  auto socket = HostUdpSocket::bind("127.0.0.1", 0U);
  const auto stranger = tailcat::generate_node_key();
  tailcat::DiscoPing ping;
  ping.node_key = a.identity.public_key;
  require(socket->send_to(to_b, tailcat::seal_disco(stranger, b.disco, ping)) &&
              socket->send_to(to_b, data_packet(66)),
          "the stranger cannot send");
  b.received.clear();
  for (int i = 0; i < 50; ++i) {
    a.pump();
    b.pump();
    std::this_thread::sleep_for(2ms);
  }
  require(!socket->receive().has_value(), "answered a stranger");
  require(b.received.empty(), "took a packet from a stranger");

  // Another peer claims the disco key of a. The path to a must survive.
  b.transport->add_peer(thief.identity.public_key, a.disco);
  b.transport->remove_peer(thief.identity.public_key);
  b.send(a, data_packet(5));
  pump_until(a, b, [&] { return b.direct(a); }, "a stolen disco key broke the path");

  // A forgotten peer is a stranger again.
  b.transport->remove_peer(a.identity.public_key);
  b.received.clear();
  a.send(b, data_packet(6));
  for (int i = 0; i < 50; ++i) {
    a.pump();
    b.pump();
    std::this_thread::sleep_for(2ms);
  }
  require(b.received.empty() && !b.direct(a), "a forgotten peer still has a path");
}

void test_disabled() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay, false);
  connect(a, b);
  for (std::uint8_t i = 0; i < 100U; ++i) {
    a.send(b, data_packet(i));
    b.send(a, data_packet(i));
    a.pump();
    b.pump();
    std::this_thread::sleep_for(10ms);
  }
  require(!a.direct(b) && !b.direct(a) && b.ports.empty(), "used a path that is turned off");
  require(a.received.size() == 100U && b.received.size() == 101U, "the relay lost packets");
}

void test_ping() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  a.transport->start_ping(b.identity.public_key);
  require(!a.transport->take_ping_answer(), "an answer from a peer that is not known");
  a.transport->add_peer(b.identity.public_key, b.disco);
  b.transport->add_peer(a.identity.public_key, a.disco);

  std::optional<DirectTransport::PingAnswer> answer;
  const auto measure = [&] {
    answer.reset();
    a.transport->start_ping(b.identity.public_key);
    pump_until(a, b, [&] { return (answer = a.transport->take_ping_answer()).has_value(); },
               "answer to a ping");
    require(!a.transport->take_ping_answer(), "a ping has one answer");
  };
  measure();
  require(!answer->endpoint, "the first answer must come through the relay");
  // Asking is enough to find a direct path.
  pump_until(a, b, [&] { return a.direct(b); }, "direct path after a ping");
  const auto forwarded = relay.forwarded;
  measure();
  require(answer->endpoint == a.transport->path_to(b.identity.public_key)->endpoint &&
              answer->delay < 5s,
          "the second answer must come over the direct path");
  require(relay.forwarded == forwarded, "used the relay in spite of a direct path");

  Peer c;
  c.open(relay, false);
  c.transport->add_peer(b.identity.public_key, b.disco);
  b.transport->add_peer(c.identity.public_key, c.disco);
  c.transport->start_ping(b.identity.public_key);
  pump_until(c, b, [&] { return (answer = c.transport->take_ping_answer()).has_value(); },
             "answer without direct paths");
  require(!answer->endpoint, "used a path that is turned off");
}

// A firewall can block the first pair of ports for good. Here they are simply
// wrong until both sides had to change them.
void test_changes_ports() {
  Relay relay;
  Peer a;
  Peer b;
  const auto nowhere = HostUdpSocket::bind("127.0.0.1", 0U);
  for (auto* peer : {&a, &b}) {
    peer->announced_port = [peer, &nowhere](std::uint16_t port) {
      return peer->ports.size() < 2U ? nowhere->port() : port;
    };
    peer->open(relay);
  }
  connect(a, b);
  const auto deadline = Clock::now() + 5s;
  while (!a.direct(b) || !b.direct(a)) {
    require(Clock::now() < deadline, "new ports did not help");
    a.send(b, data_packet(1));
    b.send(a, data_packet(2));
    a.pump();
    b.pump();
    std::this_thread::sleep_for(5ms);
  }
  require(a.ports.size() + b.ports.size() == 3U, "wrong number of port changes: " +
                                                     std::to_string(a.ports.size()) + " and " +
                                                     std::to_string(b.ports.size()));
}

// A peer decides where we send pings, but not how many.
void test_limits_calls() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  connect(a, b);
  pump_until(a, b, [&] { return b.received.size() == 1U; }, "no first packet");
  auto victim = HostUdpSocket::bind("127.0.0.1", 0U);
  const auto b_disco = tailcat::derive_disco_key(b.identity.private_key);
  const tailcat::DiscoCallMeMaybe call{
      {endpoint("127.0.0.1", victim->port()), endpoint("224.0.0.1", 9), endpoint("0.0.0.0", 9),
       endpoint("127.0.0.1", 0), endpoint("fe80::1", 9), endpoint("::", 9)}};
  int pings = 0;
  for (int i = 0; i < 500; ++i) {
    relay.clients.at(b.identity.public_key)
        ->send_packet(a.identity.public_key, tailcat::seal_disco(b_disco, a.disco, call));
    a.pump();
    while (victim->receive()) ++pings;
  }
  std::this_thread::sleep_for(20ms);
  while (victim->receive()) ++pings;
  // Twenty for the calls, and more if a busy computer takes long to get here.
  require(pings > 0 && pings <= 100, "sent " + std::to_string(pings) + " pings");
}

// A ping with a false source address must not divert the packets of another peer.
void test_keeps_addresses_apart() {
  Relay relay;
  Peer server;
  Peer client;
  Peer attacker;
  server.open(relay);
  client.open(relay);
  attacker.open(relay);
  connect(client, server);
  server.send(client, data_packet(2));
  pump_until(client, server, [&] { return client.direct(server) && server.direct(client); },
             "no direct path");
  server.transport->add_peer(attacker.identity.public_key, attacker.disco);
  // The client's own transport sends it, so that it has the client's address.
  const auto attacker_disco = tailcat::derive_disco_key(attacker.identity.private_key);
  tailcat::DiscoPing ping;
  ping.id[0] = 7U;
  auto packet = tailcat::seal_disco(attacker_disco, server.disco, ping);
  client.transport->send_datagram_for_testing(endpoint("127.0.0.1", server.ports.back()), packet);
  std::this_thread::sleep_for(20ms);
  server.pump();
  server.received.clear();
  client.send(server, data_packet(9));
  pump_until(client, server, [&] { return !server.received.empty(); }, "the packet is missing");
  require(server.received[0].first == client.identity.public_key,
          "the packet was taken for another peer's");
}

// A flood of datagrams must not keep the relay waiting.
void test_relay_gets_its_turn() {
  Relay relay;
  Peer a;
  Peer b;
  a.open(relay);
  b.open(relay);
  connect(a, b);
  pump_until(a, b, [&] { return a.direct(b); }, "no direct path");
  for (int i = 0; i < 300; ++i) a.send(b, data_packet(7));
  relay.clients.at(a.identity.public_key)->send_packet(b.identity.public_key, Bytes{'h', 'i'});
  std::this_thread::sleep_for(50ms);
  int position = 0;
  for (;; ++position) {
    require(position < 100, "the relay had to wait for the flood");
    const auto frame = b.transport->receive_for(100ms);
    require(frame.has_value(), "the packet from the relay is missing");
    if (frame->payload.size() == 34U) break;
  }
}

// STUN: the public address is announced as well.
// Either side can be the first to look for a path. A server often hears from a client
// before it has anything to send.
void check_public_address(bool peer_asks) {
  auto server = HostUdpSocket::bind("127.0.0.1", 0U);
  Relay relay;
  Peer a;
  tailcat::DirectOptions options;
  tailcat::DerpNode node;
  node.ipv4 = "127.0.0.1";
  node.ipv6 = "none";
  node.stun_port = server->port();
  options.stun_nodes = {node};
  options.own_endpoints = [](std::uint16_t v4, std::uint16_t) {
    return std::vector<HostUdpEndpoint>{endpoint("192.0.2.1", v4)};
  };
  const auto peer = tailcat::generate_node_key();
  const auto peer_disco = tailcat::derive_disco_key(peer.private_key);
  auto& inbox = relay.join(peer.public_key);
  DirectTransport transport(relay.join(a.identity.public_key), a.identity, std::move(options));
  transport.add_peer(peer.public_key, peer_disco.public_key);
  if (peer_asks) {
    inbox.send_packet(a.identity.public_key,
                      tailcat::seal_disco(peer_disco, a.disco, tailcat::DiscoCallMeMaybe{
                                                                   {endpoint("127.0.0.1", 9)}}));
  } else {
    transport.send_packet(peer.public_key, data_packet(1));
  }

  // Less than the time until the next round, which would announce it as well.
  const auto deadline = Clock::now() + 3s;
  std::vector<HostUdpEndpoint> announced;
  int requests = 0;
  while (announced.size() < 2U) {
    require(Clock::now() < deadline, "the public address was not announced");
    (void)transport.receive_for(5ms);
    // The first request is lost. The second gets a wrong answer first.
    while (const auto request = server->receive()) {
      if (++requests == 1) continue;
      Bytes answer(32U);
      std::copy_n(request->payload.begin(), 20U, answer.begin());
      answer[0] = 1U;
      answer[1] = 1U;
      answer[2] = 0U;
      answer[3] = 12U;
      const Bytes address = hex("00 01 00 08 00 01 04 d2 c0 00 02 07");
      std::copy(address.begin(), address.end(), answer.begin() + 20);
      auto wrong = answer;
      wrong[19] ^= 1U;
      wrong[31] = 99U;
      (void)server->send_to(request->source, wrong);
      (void)server->send_to(request->source, answer);
    }
    while (!inbox.incoming.empty()) {
      const auto payload = inbox.incoming.front().payload;
      inbox.incoming.pop_front();
      const auto message = tailcat::open_disco(peer_disco, std::span(payload).subspan(32U));
      if (!message) continue;
      announced = std::get<tailcat::DiscoCallMeMaybe>(*message).endpoints;
    }
  }
  require(announced.size() == 2U && announced[0] == endpoint("192.0.2.7", 1234) &&
              announced[1].address[3] == 1U,
          "announced the wrong addresses");
}

void test_public_address() { check_public_address(false); }
void test_public_address_when_asked() { check_public_address(true); }

}  // namespace

int main() try {
  tailcat::initialize_platform();
  tailcat::initialize_crypto();
  std::thread([] {
    std::this_thread::sleep_for(50s);
    std::cerr << "direct_transport_test timed out\n";
    std::_Exit(1);
  }).detach();
  const std::vector<std::pair<std::string, void (*)()>> tests{
      {"disco messages", test_disco_messages},
      {"STUN address", test_stun_address},
      {"better path", test_better_path},
      {"replay window", test_replay_window},
      {"leaves time for upstream", test_leaves_time_for_upstream},
      {"host addresses", test_host_addresses},
      {"finds and loses a path", test_finds_and_loses_path},
      {"peer starts again", test_peer_starts_again},
      {"learns the disco key", test_learns_disco_key},
      {"strangers", test_strangers},
      {"disabled", test_disabled},
      {"ping", test_ping},
      {"changes ports", test_changes_ports},
      {"limits calls", test_limits_calls},
      {"keeps addresses apart", test_keeps_addresses_apart},
      {"relay gets its turn", test_relay_gets_its_turn},
      {"public address", test_public_address},
      {"public address when asked", test_public_address_when_asked}};
  for (const auto& [name, test] : tests) {
    test();
    std::cerr << name << ": ok\n";
  }
  std::cerr.flush();
  std::_Exit(0);
} catch (const std::exception& e) {
  std::cerr << "direct_transport_test: " << e.what() << '\n';
  std::_Exit(1);
}
