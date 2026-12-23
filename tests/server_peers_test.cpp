// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// How many clients and connections a long-running server keeps.

#include "tailcat/crypto.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/wireguard_engine.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tailcat {
void advance_wireguard_clock_for_testing(std::uint32_t millis);
}

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t kSyn = 0x02U;
constexpr std::uint8_t kRst = 0x04U;
constexpr std::uint8_t kAck = 0x10U;
constexpr std::uint32_t kElevenMinutes = 11U * 60U * 1000U;
constexpr std::uint16_t kPort = 80U;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

class FakeDerp final : public tailcat::DerpTransport {
 public:
  void send_packet(const tailcat::Key32& destination, const Bytes& packet) override {
    sent.emplace_back(destination, packet);
  }
  void send_pong(const std::array<std::uint8_t, 8>&) override {}
  std::optional<tailcat::DerpFrame> receive_for(std::chrono::milliseconds) override {
    if (incoming.empty()) return std::nullopt;
    auto frame = std::move(incoming.front());
    incoming.pop_front();
    return frame;
  }
  void inject(const tailcat::Key32& source, const Bytes& packet) {
    Bytes payload(source.begin(), source.end());
    payload.insert(payload.end(), packet.begin(), packet.end());
    incoming.push_back({tailcat::DerpFrameType::RecvPacket, std::move(payload)});
  }

  std::deque<tailcat::DerpFrame> incoming;
  std::vector<std::pair<tailcat::Key32, Bytes>> sent;
};

std::uint32_t load32(const Bytes& bytes, std::size_t at) {
  return (static_cast<std::uint32_t>(bytes[at]) << 24U) |
         (static_cast<std::uint32_t>(bytes[at + 1U]) << 16U) |
         (static_cast<std::uint32_t>(bytes[at + 2U]) << 8U) | bytes[at + 3U];
}

struct Client {
  FakeDerp& derp;
  tailcat::TailcatServerDataPlane& server;
  tailcat::NodeKeyPair server_identity;
  tailcat::NodeKeyPair identity = tailcat::generate_node_key();
  tailcat::WireGuardPeerEngine wireguard{identity, server_identity.public_key};
  tailcat::Ip6Address address = tailcat::tailcat_ip_for_node(identity.public_key);

  // Deliver a packet and return the inner IP packets that come back.
  std::vector<Bytes> deliver(const Bytes& packet) {
    derp.sent.clear();
    derp.inject(identity.public_key, packet);
    require(server.pump_for(0ms), "server did not take the packet");
    std::vector<Bytes> replies;
    const auto sent = derp.sent;
    for (const auto& [destination, datagram] : sent) {
      if (destination != identity.public_key || tailcat::is_meowed_packet(datagram)) continue;
      auto result = wireguard.handle_packet(datagram);
      if (!result.outbound.empty()) {
        derp.inject(identity.public_key, result.outbound);
        (void)server.pump_for(0ms);
      }
      if (result.plaintext_ip) replies.push_back(std::move(*result.plaintext_ip));
    }
    return replies;
  }

  void meow() {
    const auto disco = tailcat::derive_disco_key(identity.private_key);
    (void)deliver(tailcat::encode_meow_ping(identity.public_key, disco.public_key));
  }
  void handshake() { (void)deliver(wireguard.create_handshake_initiation()); }
  bool known() const { return server.has_peer(identity.public_key); }

  std::vector<Bytes> tcp(std::uint16_t source_port, std::uint8_t flags, std::uint32_t seq,
                         std::uint32_t ack) {
    Bytes p(60U, 0U);
    p[0] = 0x60U;
    p[5] = 20U;
    p[6] = 6U;
    p[7] = 64U;
    const auto from = address;
    const auto to = tailcat::tailcat_ip_for_node(server_identity.public_key);
    std::copy(from.begin(), from.end(), p.begin() + 8);
    std::copy(to.begin(), to.end(), p.begin() + 24);
    const auto put = [&p](std::size_t at, std::uint32_t value, unsigned size) {
      for (unsigned i = 0; i < size; ++i) {
        p[at + i] = static_cast<std::uint8_t>(value >> (8U * (size - 1U - i)));
      }
    };
    put(40U, source_port, 2U);
    put(42U, kPort, 2U);
    put(44U, seq, 4U);
    put(48U, ack, 4U);
    p[52] = 0x50U;
    p[53] = flags;
    put(54U, 8192U, 2U);
    std::uint32_t sum = 20U + 6U;
    for (std::size_t i = 8U; i < p.size(); i += 2U) {
      sum += (static_cast<std::uint32_t>(p[i]) << 8U) | p[i + 1U];
    }
    while (sum > 0xffffU) sum = (sum & 0xffffU) + (sum >> 16U);
    put(56U, ~sum & 0xffffU, 2U);
    return deliver(wireguard.encrypt_ip_packet(p).value());
  }

  // Returns the server's next sequence number, or nothing if it did not answer.
  std::optional<std::uint32_t> connect(std::uint16_t source_port) {
    for (const auto& reply : tcp(source_port, kSyn, 1U, 0U)) {
      if (reply.size() < 60U || (reply[53] & (kSyn | kAck)) != (kSyn | kAck)) continue;
      const auto next = load32(reply, 44U) + 1U;
      (void)tcp(source_port, kAck, 2U, next);
      return next;
    }
    return std::nullopt;
  }
};

}  // namespace

int main() try {
  tailcat::initialize_crypto();
  FakeDerp derp;
  const auto server_identity = tailcat::generate_node_key();
  std::set<tailcat::Key32> denied;
  tailcat::TailcatServerDataPlane server(
      derp, server_identity, std::nullopt,
      [&denied](const tailcat::Key32& key) { return !denied.contains(key); });
  const auto listener = server.listen(kPort);
  const auto make_client = [&] {
    return Client{derp, server, server_identity};
  };

  std::cerr << "stage: silent clients are forgotten\n";
  auto quiet = make_client();
  auto busy = make_client();
  for (auto* client : {&quiet, &busy}) {
    client->meow();
    client->handshake();
  }
  for (int i = 0; i < 50; ++i) make_client().meow();  // Never seen again.
  const auto next = busy.connect(5000U);
  require(next.has_value(), "client could not connect");
  auto accepted = listener->accept();
  require(accepted != nullptr, "server did not accept the connection");
  require(server.peer_count() == 52U, "a client is missing");
  tailcat::advance_wireguard_clock_for_testing(9U * 60U * 1000U);
  (void)server.pump_for(0ms);
  require(server.peer_count() == 52U, "a client was forgotten too early");
  tailcat::advance_wireguard_clock_for_testing(2U * 60U * 1000U);
  (void)server.pump_for(0ms);
  require(server.peer_count() == 1U && busy.known(),
          "only the client with an open connection should remain");

  std::cerr << "stage: a client cannot speak for another\n";
  auto liar = make_client();
  liar.meow();
  liar.handshake();
  liar.address = busy.address;
  (void)liar.tcp(5000U, kRst, 2U, *next);
  require(!accepted->failed(), "a client ended the connection of another");
  derp.sent.clear();
  (void)liar.tcp(5100U, kSyn, 1U, 0U);
  require(derp.sent.empty(), "the server answered a client that used the address of another");
  tailcat::advance_wireguard_clock_for_testing(kElevenMinutes);
  (void)server.pump_for(0ms);
  require(!liar.known(), "the client is still there");

  std::cerr << "stage: a forgotten client returns\n";
  (void)quiet.deliver(Bytes(148U, 0U));
  require(!quiet.known(), "a packet that is no handshake brought a client back");
  denied.insert(quiet.identity.public_key);
  quiet.handshake();
  require(!quiet.known(), "a client that is not allowed came back");
  denied.clear();
  quiet.handshake();
  require(server.peer_session_established(quiet.identity.public_key),
          "a forgotten client could not return");
  require(quiet.connect(5001U).has_value(), "a returned client could not connect");
  auto returned = listener->accept();
  require(returned != nullptr, "server did not accept the returned client");

  std::cerr << "stage: a closed connection no longer keeps its client\n";
  busy.handshake();
  (void)busy.tcp(5000U, kRst, 2U, *next);
  require(accepted->failed(), "server ignored the reset");
  tailcat::advance_wireguard_clock_for_testing(kElevenMinutes);
  (void)server.pump_for(0ms);
  require(!busy.known() && quiet.known(), "wrong client forgotten");

  std::cerr << "stage: many connections at once\n";
  std::vector<std::shared_ptr<tailcat::LwipTcpStream>> streams;
  auto many = make_client();
  many.meow();
  many.handshake();
  for (std::uint16_t i = 0; i < 250U; ++i) {
    require(many.connect(static_cast<std::uint16_t>(10'000U + i)).has_value(),
            "connection " + std::to_string(i + 1U) + " was refused");
    streams.push_back(listener->accept());
    require(streams.back() != nullptr, "server did not accept a connection");
  }
  std::cerr << "stage: done\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "server_peers_test: " << e.what() << '\n';
  return 1;
}
