// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// One client and several servers. The relays and servers here are fakes that share the
// thread of the client. The servers send each UDP datagram back.

#include "tailcat/client_network.hpp"
#include "tailcat/crypto.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_udp.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/wireguard_engine.hpp"

#include <algorithm>
#include <array>
#include <atomic>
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
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::ClientNetwork;
using tailcat::Ip6Address;
using tailcat::Key32;
using ServerPointer = std::shared_ptr<const ClientNetwork::Server>;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

Bytes bytes(std::string_view text) { return {text.begin(), text.end()}; }

// An address outside of Tailcat, 192.0.2.7, as an exit node knows it.
constexpr Ip6Address kOutside = {0U, 0x64U, 0xffU, 0x9bU, 0U, 0U,   0U, 0U,
                                 0U, 0U,    0U,    0U,    192U, 0U, 2U, 7U};

// Makes the checksum of a UDP datagram right again.
void sum_up(Bytes& packet) {
  packet[46] = packet[47] = 0U;
  std::uint32_t sum = static_cast<std::uint32_t>(packet.size() - 40U) + 17U;
  for (std::size_t i = 8U; i < packet.size(); ++i) {
    sum += static_cast<std::uint32_t>(packet[i]) << (i % 2U == 0U ? 8U : 0U);
  }
  while (sum > 0xffffU) sum = (sum & 0xffffU) + (sum >> 16U);
  packet[46] = static_cast<std::uint8_t>(~sum >> 8U);
  packet[47] = static_cast<std::uint8_t>(~sum);
}

struct FakeServer {
  tailcat::NodeKeyPair identity = tailcat::generate_node_key();
  Key32 psk = tailcat::generate_secret_key();
  std::string relay;
  std::unique_ptr<tailcat::WireGuardPeerEngine> wireguard;
  int meows = 0;
  int datagrams = 0;
  std::optional<Ip6Address> pretend;  // Answer in the name of this address.

  explicit FakeServer(std::string relay_name) : relay(std::move(relay_name)) {}
  Ip6Address address() const { return tailcat::tailcat_ip_for_node(identity.public_key); }
  tailcat::ConnInfo info() const {
    tailcat::ConnInfo out;
    out.server_public = identity.public_key;
    out.preshared_key = psk;
    out.regions = {{5, "", "", {{"5a", 5, relay, "", "", "", 0, 443, false}}}};
    return out;
  }
};

class FakeRelays {
 public:
  explicit FakeRelays(const Key32& client) : client_(client) {}

  void add(FakeServer& server) { servers_[server.identity.public_key] = &server; }

  ClientNetwork::OpenRelay open() {
    return [this](const tailcat::DerpNode& node) -> std::unique_ptr<ClientNetwork::Relay> {
      ++opened;
      std::this_thread::sleep_for(std::chrono::milliseconds(delay));
      if (broken) throw std::runtime_error("no relay today");
      return std::make_unique<Connection>(*this, node.host_name);
    };
  }

  std::atomic<int> opened{0};
  std::atomic<int> closed{0};
  std::atomic<bool> broken{false};
  std::atomic<int> delay{0};

 private:
  class Connection final : public ClientNetwork::Relay, public tailcat::DerpTransport {
   public:
    Connection(FakeRelays& relays, std::string name) : relays_(relays), name_(std::move(name)) {}
    ~Connection() override { ++relays_.closed; }
    tailcat::DerpTransport& transport() override { return *this; }

    void send_pong(const std::array<std::uint8_t, 8>&) override {}
    std::optional<tailcat::DerpFrame> receive_for(std::chrono::milliseconds timeout) override {
      if (incoming_.empty()) {
        std::this_thread::sleep_for(timeout);
        return std::nullopt;
      }
      auto out = std::move(incoming_.front());
      incoming_.pop_front();
      return out;
    }

    void send_packet(const Key32& destination, const Bytes& packet) override {
      const auto it = relays_.servers_.find(destination);
      if (it == relays_.servers_.end() || it->second->relay != name_) return;
      auto& server = *it->second;
      if (tailcat::is_meow_packet(packet)) {
        ++server.meows;
        server.wireguard = std::make_unique<tailcat::WireGuardPeerEngine>(
            server.identity, relays_.client_, server.psk);
        return answer(server, tailcat::encode_meowed());
      }
      if (!server.wireguard) return;
      const auto result = server.wireguard->handle_packet(packet);
      if (!result.outbound.empty()) answer(server, result.outbound);
      for (const auto& datagram : server.wireguard->poll()) answer(server, datagram);
      if (!result.plaintext_ip || result.plaintext_ip->size() < 48U) return;
      auto back = *result.plaintext_ip;
      if (back[6] != 17U) return;
      ++server.datagrams;
      std::swap_ranges(back.begin() + 8, back.begin() + 24, back.begin() + 24);
      std::swap_ranges(back.begin() + 40, back.begin() + 42, back.begin() + 42);
      if (server.pretend) std::copy(server.pretend->begin(), server.pretend->end(), back.begin() + 8);
      sum_up(back);
      for (const auto& datagram : server.wireguard->send_ip_packet(back)) answer(server, datagram);
    }

   private:
    void answer(const FakeServer& server, const Bytes& packet) {
      Bytes payload(server.identity.public_key.begin(), server.identity.public_key.end());
      payload.insert(payload.end(), packet.begin(), packet.end());
      incoming_.push_back({tailcat::DerpFrameType::RecvPacket, std::move(payload)});
    }

    FakeRelays& relays_;
    std::string name_;
    std::deque<tailcat::DerpFrame> incoming_;
  };

  Key32 client_;
  std::map<Key32, FakeServer*> servers_;
};

struct Setup {
  tailcat::NodeKeyPair identity = tailcat::generate_node_key();
  FakeServer a{"one.example"};
  FakeServer b{"one.example"};
  FakeServer c{"two.example"};
  FakeRelays relays{identity.public_key};
  ClientNetwork network{identity, relays.open()};

  Setup() {
    for (auto* server : {&a, &b, &c}) relays.add(*server);
  }

  bool run_until(const std::function<bool()>& done, std::chrono::milliseconds limit = 5000ms) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!done()) {
      if (std::chrono::steady_clock::now() >= deadline) return false;
      network.pump_for(2ms);
    }
    return true;
  }

  ServerPointer connect(const FakeServer& server) {
    auto out = network.connect(server.info());
    require(run_until([&] { return out->ready(); }), "a server did not become ready");
    require(out->address() == server.address(), "wrong address");
    return out;
  }

  bool answers(tailcat::LwipUdpSocket& socket, std::string_view text,
               std::chrono::milliseconds limit = 3000ms) {
    socket.send(bytes(text));
    std::optional<tailcat::LwipUdpDatagram> got;
    return run_until([&] { return (got = socket.receive()).has_value(); }, limit) &&
           got->payload == bytes(text);
  }
};

std::string failure(const std::function<void()>& work) {
  try {
    work();
  } catch (const std::exception& e) {
    return e.what();
  }
  return "";
}

void test_several_servers() {
  Setup s;
  const auto a = s.network.connect(s.a.info());
  const auto b = s.network.connect(s.b.info());
  const auto c = s.network.connect(s.c.info());
  require(s.network.connect(s.a.info()) == a, "a second connection to the same server");
  require(!a->ready(), "ready at once");
  require(failure([&] { (void)s.network.dial(s.a.address(), 1U); }) != "", "dialed too soon");
  require(s.run_until([&] { return a->ready() && b->ready() && c->ready(); }), "all three");
  require(s.network.server_count() == 3U && s.network.relay_count() == 2U && s.relays.opened == 2,
          "servers on the same relay share its connection");

  int port = 1;
  for (auto* server : {&s.a, &s.b, &s.c}) {
    const auto socket =
        tailcat::LwipUdpSocket::connect(server->address(), static_cast<std::uint16_t>(port++));
    require(s.answers(*socket, "to " + std::to_string(port)), "no answer");
    require(server->datagrams == 1, "the datagram took another way");
  }
  require(s.a.datagrams + s.b.datagrams + s.c.datagrams == 3, "too many datagrams");
}

void test_failures() {
  Setup s;
  s.relays.broken = true;
  const auto first = s.network.connect(s.a.info());
  require(failure([&] {
            (void)s.run_until([&] { return first->ready(); });
          }).find("no relay today") != std::string::npos,
          "the reason is lost");
  require(s.network.server_count() == 0U && s.network.relay_count() == 0U, "a failure stays");
  s.relays.broken = false;
  const auto second = s.connect(s.a);
  require(second != first, "the failed attempt came back");

  auto wrong = s.a.info();
  wrong.preshared_key = tailcat::generate_secret_key();
  require(failure([&] { (void)s.network.connect(wrong); }).find("pre-shared") != std::string::npos,
          "another pre-shared key");

  auto unknown = s.b.info();
  unknown.regions.clear();  // And no number of one.
  const auto third = s.network.connect(unknown);
  require(failure([&] { (void)s.run_until([&] { return third->ready(); }); }) != "",
          "an address without a relay");
  const auto socket = tailcat::LwipUdpSocket::connect(s.a.address(), 1U);
  require(s.answers(*socket, "still"), "a failure harmed another server");

  std::vector<ServerPointer> many;
  const auto reason = failure([&] {
    for (std::size_t i = 0; i <= ClientNetwork::kMaxServers; ++i) {
      many.push_back(s.network.connect(FakeServer("one.example").info()));
    }
  });
  require(many.size() == ClientNetwork::kMaxServers - 1U && reason.find("too many") == 0U,
          "the number of servers has a limit");
}

void test_nobody_waits_for_a_slow_relay() {
  Setup s;
  (void)s.connect(s.a);
  s.relays.delay = 700;
  const auto slow = s.network.connect(s.c.info());
  const auto socket = tailcat::LwipUdpSocket::connect(s.a.address(), 1U);
  const auto started = std::chrono::steady_clock::now();
  require(s.answers(*socket, "quick") && !slow->ready(), "waited for another server");
  require(std::chrono::steady_clock::now() - started < 500ms, "answered late");
  require(s.run_until([&] { return slow->ready(); }), "the slow relay");
}

void test_a_server_speaks_for_itself() {
  Setup s;
  (void)s.connect(s.a);
  const auto b = s.connect(s.b);
  const auto to_b = tailcat::LwipUdpSocket::connect(s.b.address(), 9U);
  require(s.answers(*to_b, "honest"), "no answer");

  // A socket that takes datagrams from everyone would see whatever gets through.
  const auto open_to_all = tailcat::LwipUdpSocket::bind(5000U);
  const auto arrives = [&](FakeServer& server, const Ip6Address& in_the_name_of) {
    server.pretend = in_the_name_of;
    const int before = server.datagrams;
    open_to_all->send_to(server.address(), 9U, bytes("x"));
    require(s.run_until([&] { return server.datagrams > before; }), "not sent");
    std::optional<tailcat::LwipUdpDatagram> got;
    const bool out = s.run_until([&] { return (got = open_to_all->receive()).has_value(); }, 200ms);
    require(!out || got->remote_address == in_the_name_of, "from somebody else");
    return out;
  };
  require(arrives(s.b, s.b.address()), "the test itself");
  require(!arrives(s.b, s.a.address()), "one server spoke for another one");
  require(!arrives(s.b, kOutside), "a server that is no exit node spoke for others");
  s.network.use_for_other_addresses(*b);
  require(arrives(s.b, kOutside), "the exit node was not heard");
  require(!arrives(s.a, kOutside), "a server spoke for those behind the exit node");
  require(!arrives(s.b, s.a.address()), "the exit node spoke for another server");
}

void test_exit_node() {
  Setup s;
  const auto a = s.connect(s.a);
  (void)s.connect(s.b);
  require(failure([&] { (void)s.network.dial(kOutside, 80U); }) != "", "no exit node yet");
  const auto outside = tailcat::LwipUdpSocket::connect(kOutside, 53U);
  require(!s.answers(*outside, "lost", 50ms), "an answer without an exit node");
  s.network.use_for_other_addresses(*a);
  require(s.answers(*outside, "found") && s.a.datagrams == 1 && s.b.datagrams == 0,
          "the exit node was not used");
}

void test_start_again() {
  Setup s;
  const auto first = s.connect(s.a);
  const auto socket = tailcat::LwipUdpSocket::connect(s.a.address(), 1U);
  require(s.answers(*socket, "before"), "no answer");
  s.a.wireguard.reset();  // The server has started again and knows nobody.
  require(!s.answers(*socket, "lost", 50ms), "an answer from nobody");
  s.network.forget(*first);
  require(s.network.server_count() == 0U && s.relays.closed == 1, "the relay stays open");
  const auto second = s.connect(s.a);
  require(second != first && s.a.meows == 2, "did not start again");
  require(s.answers(*socket, "after"), "the old connection did not continue");
  s.network.forget(*first);
  require(s.network.server_count() == 1U, "forgot the wrong one");
}

}  // namespace

int main() {
  const std::vector<std::pair<const char*, void (*)()>> tests = {
      {"several servers", test_several_servers},
      {"failures", test_failures},
      {"nobody waits for a slow relay", test_nobody_waits_for_a_slow_relay},
      {"a server speaks for itself", test_a_server_speaks_for_itself},
      {"exit node", test_exit_node},
      {"start again", test_start_again},
  };
  tailcat::initialize_crypto();
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& e) {
      std::cerr << name << ": " << e.what() << '\n';
      return EXIT_FAILURE;
    }
  }
  std::cout << "client network tests passed\n";
  return EXIT_SUCCESS;
}
