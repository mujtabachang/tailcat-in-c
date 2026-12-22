// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Sessions that outlive WireGuard's key lifetime: the initiator must replace the
// key pair after 120 s (REKEY_AFTER_TIME), and nobody may use it after 180 s
// (REJECT_AFTER_TIME). The WireGuard clock is moved by hand, so none of this
// waits in real time.

#include "tailcat/crypto.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_udp.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/wireguard_engine.hpp"

#include "lwip/tcp.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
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

constexpr std::uint8_t kInitiation = 1U;
// lwIP outlives each test, so every one uses its own port.
std::uint16_t next_port = 4242U;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

void advance_seconds(std::uint32_t seconds) {
  tailcat::advance_wireguard_clock_for_testing(seconds * 1000U);
}

Bytes bytes(const std::string& text) { return Bytes(text.begin(), text.end()); }

// Hands every packet to on_send at once; replies wait in `incoming`.
class FakeDerp final : public tailcat::DerpTransport {
 public:
  void send_packet(const tailcat::Key32&, const Bytes& packet) override {
    if (on_send && !down) on_send(packet);
  }
  std::uint64_t reconnects() const noexcept override { return reconnected; }
  void send_pong(const std::array<std::uint8_t, 8>&) override {}
  std::optional<tailcat::DerpFrame> receive_for(
      std::chrono::milliseconds) override {
    if (incoming.empty()) return std::nullopt;
    auto frame = std::move(incoming.front());
    incoming.pop_front();
    return frame;
  }
  void inject(const tailcat::Key32& source, const Bytes& packet) {
    Bytes payload(source.begin(), source.end());
    payload.insert(payload.end(), packet.begin(), packet.end());
    incoming.push_back(
        tailcat::DerpFrame{tailcat::DerpFrameType::RecvPacket, std::move(payload)});
  }

  std::function<void(const Bytes&)> on_send;
  bool down = false;
  std::uint64_t reconnected = 0U;
  std::deque<tailcat::DerpFrame> incoming;
};

// Accepts one TCP connection on the process-wide lwIP instance and echoes it.
class EchoListener {
 public:
  explicit EchoListener(std::uint16_t port) {
    auto* pcb = tcp_new_ip_type(IPADDR_TYPE_V6);
    require(pcb != nullptr, "tcp_new failed");
    require(tcp_bind(pcb, IP_ANY_TYPE, port) == ERR_OK, "tcp_bind failed");
    listening_ = tcp_listen(pcb);
    require(listening_ != nullptr, "tcp_listen failed");
    tcp_accept(listening_, [](void*, tcp_pcb* accepted, err_t) -> err_t {
      tcp_recv(accepted, [](void*, tcp_pcb* conn, pbuf* p, err_t) -> err_t {
        if (p == nullptr) {
          (void)tcp_close(conn);
          return ERR_OK;
        }
        Bytes data(p->tot_len);
        (void)pbuf_copy_partial(p, data.data(), p->tot_len, 0);
        tcp_recved(conn, p->tot_len);
        (void)pbuf_free(p);
        (void)tcp_write(conn, data.data(), static_cast<u16_t>(data.size()),
                        TCP_WRITE_FLAG_COPY);
        return tcp_output(conn);
      });
      return ERR_OK;
    });
  }
  ~EchoListener() { (void)tcp_close(listening_); }
  EchoListener(const EchoListener&) = delete;
  EchoListener& operator=(const EchoListener&) = delete;

 private:
  tcp_pcb* listening_ = nullptr;
};

// A real client data plane against a WireGuard responder that returns each
// inner packet with its addresses swapped. lwIP allows one stack per process;
// this way the client's own lwIP instance also plays the server's TCP endpoint
// (swapping the addresses leaves the TCP checksum valid).
struct ClientHarness {
  std::uint16_t port = next_port++;
  tailcat::NodeKeyPair client_identity = tailcat::generate_node_key();
  tailcat::NodeKeyPair server_identity = tailcat::generate_node_key();
  FakeDerp derp;
  tailcat::WireGuardPeerEngine server{server_identity, client_identity.public_key};
  std::unique_ptr<tailcat::TailcatClientDataPlane> client;
  std::unique_ptr<EchoListener> echo;
  std::shared_ptr<tailcat::LwipTcpStream> stream;

  int initiations = 0;
  int drop_initiations = 0;
  int drop_responses = 0;
  int client_data_segments = 0;

  ClientHarness() {
    derp.on_send = [this](const Bytes& packet) { on_packet(packet); };
    tailcat::ConnInfo info;
    info.server_public = server_identity.public_key;
    client = std::make_unique<tailcat::TailcatClientDataPlane>(
        derp, client_identity, info);
    client->connect(2s);
    echo = std::make_unique<EchoListener>(port);
    stream = client->dial(port);
    pump_until([&] { return stream->connected(); }, "TCP connect");
  }
  ~ClientHarness() {
    stream->close();
    echo.reset();
    stream.reset();
  }

  void on_packet(const Bytes& packet) {
    if (tailcat::is_meow_packet(packet)) {
      derp.inject(server_identity.public_key, tailcat::encode_meowed());
      return;
    }
    if (packet.at(0) == kInitiation) {
      ++initiations;
      if (drop_initiations > 0) {
        --drop_initiations;
        return;
      }
    }
    auto result = server.handle_packet(packet);
    if (!result.outbound.empty()) {
      if (drop_responses > 0) {
        --drop_responses;
      } else {
        derp.inject(server_identity.public_key, result.outbound);
      }
    }
    if (!result.plaintext_ip || result.plaintext_ip->empty()) return;
    auto ip = std::move(*result.plaintext_ip);
    // Destination `port` and more than a bare header: client stream data.
    if (ip.size() > 60U && ip[6] == 6U && ((ip[42] << 8U) | ip[43]) == port &&
        ip.size() > 40U + static_cast<std::size_t>(ip[52] >> 4U) * 4U) {
      ++client_data_segments;
    }
    std::swap_ranges(ip.begin() + 8, ip.begin() + 24, ip.begin() + 24);
    derp.inject(server_identity.public_key, server.encrypt_ip_packet(ip).value());
  }

  void pump_until(const std::function<bool()>& done, const std::string& what) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!done()) {
      require(std::chrono::steady_clock::now() < deadline, "timed out: " + what);
      (void)client->pump_for(1ms);
    }
  }

  void round_trip(const std::string& text) {
    const auto data = bytes(text);
    try {
      require(stream->write(data) == data.size(), "short TCP write");
    } catch (const std::exception& e) {
      throw std::runtime_error("writing " + text + ": " + e.what());
    }
    Bytes received;
    pump_until(
        [&] {
          const auto part = stream->read_available();
          received.insert(received.end(), part.begin(), part.end());
          return received.size() >= data.size();
        },
        "echo of " + text);
    require(received == data, "corrupted echo of " + text);
  }
};

// Steady traffic for 400 s, one round trip per second.
void test_stream_crosses_key_lifetime() {
  ClientHarness h;
  for (int second = 1; second <= 400; ++second) {
    advance_seconds(1);
    h.round_trip("second " + std::to_string(second));
  }
  require(h.client_data_segments == 400, "rekeying lost TCP segments");
  require(h.initiations == 4, "expected one handshake per 120 s, saw " +
                                  std::to_string(h.initiations));
}

// Handshakes lost either way are retried while the old key pair still works, so
// the stream must not notice: no segment may be sent twice.
void test_lost_handshakes_do_not_disturb_stream() {
  ClientHarness h;
  h.drop_initiations = 3;
  for (int second = 1; second <= 200; ++second) {
    if (second == 130) h.drop_responses = 2;
    advance_seconds(1);
    h.round_trip("second " + std::to_string(second));
  }
  require(h.drop_initiations == 0, "lost initiations were not retried");
  require(h.drop_responses == 0, "lost responses were not retried");
  // The first connection, five lost attempts and the one that succeeds.
  require(h.initiations == 7, "unexpected number of initiations: " +
                                  std::to_string(h.initiations));
  require(h.client_data_segments == 200, "lost handshakes cost TCP segments");
}

// Nothing is sent while a session is idle, so its keys expire. The next write
// has to wait for a handshake, without failing and without losing the segment.
void test_idle_stream_resumes() {
  ClientHarness h;
  h.round_trip("before");
  advance_seconds(1000);
  (void)h.client->pump_for(1ms);
  require(h.initiations == 1, "an idle session must stay silent");
  h.round_trip("after");
  require(h.initiations == 2, "idle session did not rekey");
  require(h.client_data_segments == 2, "the write after the idle time was lost");
}

Bytes ipv6_packet() {
  Bytes packet(40U, 0U);
  packet[0] = 0x60U;
  return packet;
}

// Two engines joined by queues; `client` made the first connection.
struct EnginePair {
  tailcat::NodeKeyPair client_identity = tailcat::generate_node_key();
  tailcat::NodeKeyPair server_identity = tailcat::generate_node_key();
  tailcat::WireGuardPeerEngine client{client_identity, server_identity.public_key};
  tailcat::WireGuardPeerEngine server{server_identity, client_identity.public_key};
  std::deque<Bytes> to_client;
  std::deque<Bytes> to_server;
  int client_received = 0;
  int server_received = 0;

  EnginePair() {
    to_server.push_back(client.create_handshake_initiation());
    deliver();
  }

  static void push(std::deque<Bytes>& queue, std::vector<Bytes> datagrams) {
    for (auto& datagram : datagrams) queue.push_back(std::move(datagram));
  }
  static void step(tailcat::WireGuardPeerEngine& engine, std::deque<Bytes>& in,
                   std::deque<Bytes>& out, int& received) {
    if (in.empty()) return;
    const auto result = engine.handle_packet(in.front());
    in.pop_front();
    if (!result.outbound.empty()) out.push_back(result.outbound);
    push(out, engine.poll());
    if (result.plaintext_ip) ++received;
  }
  void deliver() {
    while (!to_client.empty() || !to_server.empty()) {
      step(client, to_client, to_server, client_received);
      step(server, to_server, to_client, server_received);
    }
  }
};

// Renewal is normally decided when sending. The side that created the key must
// also renew it, shortly before it expires, if all it does is receive.
// After an outage, TCP must not sit out the retry delay it built up.
void test_stream_resumes_when_relay_returns() {
  ClientHarness h;
  h.round_trip("before the outage");
  h.derp.down = true;
  const auto data = bytes("sent during the outage");
  require(h.stream->write(data) == data.size(), "short TCP write");
  auto until = std::chrono::steady_clock::now() + 5s;
  while (std::chrono::steady_clock::now() < until) (void)h.client->pump_for(1ms);
  h.derp.down = false;
  ++h.derp.reconnected;
  Bytes received;
  until = std::chrono::steady_clock::now() + 400ms;
  while (received != data) {
    require(std::chrono::steady_clock::now() < until, "stream did not resume at once");
    (void)h.client->pump_for(1ms);
    const auto chunk = h.stream->read_available();
    received.insert(received.end(), chunk.begin(), chunk.end());
  }
  h.round_trip("after the outage");
}

void test_receiving_initiator_renews() {
  EnginePair pair;
  const auto receive = [&] {
    EnginePair::push(pair.to_client, pair.server.send_ip_packet(ipv6_packet()));
    EnginePair::step(pair.client, pair.to_client, pair.to_server, pair.client_received);
  };
  advance_seconds(160);
  receive();
  require(pair.to_server.empty(), "receiver renewed too early");
  advance_seconds(6);
  receive();
  require(pair.to_server.size() == 1U && pair.to_server[0].at(0) == kInitiation,
          "receiver did not renew before the key expired");
  pair.deliver();
  advance_seconds(30);  // Past the first key's lifetime.
  receive();
  require(pair.client_received == 3, "the renewed key does not work");
}

// Both sides have data after the key expired. Whichever handshake wins, the
// packets held on both sides must arrive.
void test_held_packets_survive_simultaneous_start() {
  EnginePair pair;
  advance_seconds(1000);
  for (int i = 0; i < 2; ++i) {
    EnginePair::push(pair.to_server, pair.client.send_ip_packet(ipv6_packet()));
    EnginePair::push(pair.to_client, pair.server.send_ip_packet(ipv6_packet()));
  }
  require(pair.to_client.size() == 1U && pair.to_server.size() == 1U,
          "expected one initiation from each side");
  pair.deliver();
  require(pair.client_received == 2 && pair.server_received == 2,
          "held packets were lost");
}

// Holding is bounded: the newest 128 packets are kept.
void test_held_packets_are_bounded() {
  EnginePair pair;
  advance_seconds(1000);
  for (int i = 0; i < 1000; ++i) {
    EnginePair::push(pair.to_server, pair.client.send_ip_packet(ipv6_packet()));
  }
  pair.deliver();
  require(pair.server_received == 128, "unexpected number of held packets: " +
                                           std::to_string(pair.server_received));
}

// An absent peer gets one initiation per 5 s, for 90 s; then only new traffic
// starts another attempt, without the packets held for the abandoned one.
void test_absent_peer_is_not_flooded() {
  EnginePair pair;
  advance_seconds(1000);
  auto sent = pair.client.send_ip_packet(ipv6_packet()).size();
  require(sent == 1U, "no initiation for the first packet");
  for (int second = 0; second < 600; ++second) {
    advance_seconds(1);
    sent += pair.client.poll().size();
  }
  require(sent >= 15U && sent <= 18U,
          "unexpected number of initiations: " + std::to_string(sent));
  EnginePair::push(pair.to_server, pair.client.send_ip_packet(ipv6_packet()));
  require(pair.to_server.size() == 1U, "new traffic did not start a new attempt");
  pair.deliver();
  require(pair.server_received == 1, "expected only the new packet");
}

// Server data plane: it is the responder, so a client that has gone quiet will
// not rekey. Server data after an idle time must reach the client anyway.
void test_idle_server_can_send() {
  const auto server_identity = tailcat::generate_node_key();
  const auto client_identity = tailcat::generate_node_key();
  const auto disco = tailcat::derive_disco_key(client_identity.private_key);
  FakeDerp derp;
  tailcat::TailcatServerDataPlane server(derp, server_identity);
  tailcat::WireGuardPeerEngine client(client_identity, server_identity.public_key);

  int server_initiations = 0;
  int server_datagrams = 0;
  int drop_initiations = 1;
  derp.on_send = [&](const Bytes& packet) {
    if (tailcat::is_meowed_packet(packet)) return;
    if (packet.at(0) == kInitiation) {
      ++server_initiations;
      if (drop_initiations-- > 0) return;
    }
    const auto result = client.handle_packet(packet);
    if (!result.outbound.empty()) {
      derp.inject(client_identity.public_key, result.outbound);
    }
    if (result.plaintext_ip && result.plaintext_ip->size() > 40U &&
        (*result.plaintext_ip)[6] == 17U) {
      ++server_datagrams;
    }
  };
  const auto pump = [&] {
    do {
      (void)server.pump_for(1ms);
    } while (!derp.incoming.empty());
  };

  derp.inject(client_identity.public_key,
              tailcat::encode_meow_ping(client_identity.public_key, disco.public_key));
  derp.inject(client_identity.public_key, client.create_handshake_initiation());
  pump();

  auto socket = tailcat::LwipUdpSocket::connect(
      tailcat::tailcat_ip_for_node(client_identity.public_key), next_port++);
  socket->send(bytes("fresh"));
  pump();
  require(server_datagrams == 1, "server could not send on the fresh session");

  advance_seconds(1000);
  pump();
  require(server_initiations == 0, "an idle server must stay silent");
  socket->send(bytes("after idle"));
  pump();
  require(server_datagrams == 1 && server_initiations == 1,
          "the server's first initiation should have been lost");
  advance_seconds(5);
  pump();
  require(server_initiations == 2, "server did not retry its handshake");
  require(server_datagrams == 2, "server data after the idle time was lost");
  socket->close();
}

void run(const char* name, void (*test)(), int& failures) {
  try {
    test();
    std::cerr << "ok: " << name << '\n';
  } catch (const std::exception& e) {
    ++failures;
    std::cerr << "FAILED: " << name << ": " << e.what() << '\n';
  }
}

}  // namespace

int main() {
  tailcat::initialize_crypto();
  int failures = 0;
#define RUN(test) run(#test, test, failures)
  RUN(test_stream_crosses_key_lifetime);
  RUN(test_lost_handshakes_do_not_disturb_stream);
  RUN(test_idle_stream_resumes);
  RUN(test_stream_resumes_when_relay_returns);
  RUN(test_receiving_initiator_renews);
  RUN(test_held_packets_survive_simultaneous_start);
  RUN(test_held_packets_are_bounded);
  RUN(test_absent_peer_is_not_flooded);
  RUN(test_idle_server_can_send);
#undef RUN
  return failures == 0 ? 0 : 1;
}
