// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_relay.hpp"

#include "tailcat/crypto.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/platform.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
using tailcat::test::RelayConnection;
using tailcat::test::require;

const std::vector<std::uint8_t> kHello{1, 2, 3};
const std::vector<std::uint8_t> kReply{4, 5, 6};

// Connect through a relay that fails the first connection as first describes,
// then works. The same client object must carry packets both ways afterwards.
void test_recovers(
    const std::string& name,
    const std::function<void(tailcat::HostTcpListener&, const std::function<void(
        RelayConnection&)>&)>& first) {
  const auto relay_key = tailcat::generate_node_key();
  const auto client_key = tailcat::generate_node_key();
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  std::exception_ptr relay_error;
  std::thread relay([&] {
    try {
      const auto handshake = [&](RelayConnection& connection) {
        connection.handshake(relay_key, client_key.public_key);
      };
      first(listener, handshake);
      const auto stream = listener.accept();
      RelayConnection connection(*stream);
      handshake(connection);
      const auto frame = connection.frame();
      require(frame.type == tailcat::DerpFrameType::SendPacket &&
                  std::vector<std::uint8_t>(frame.payload.begin() + 32, frame.payload.end()) ==
                      kHello,
              "relay received the wrong packet after the reconnect");
      connection.send(tailcat::DerpFrameType::RecvPacket,
                      tailcat::make_derp_send_packet(relay_key.public_key, kReply));
      (void)stream->read_some();  // Until the client closes.
    } catch (...) {
      relay_error = std::current_exception();
    }
  });

  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.derp_port = listener.port();
  node.insecure_for_tests = true;
  std::vector<std::string> log;
  {
    tailcat::DerpHttpClient client(node, client_key, "test", {.handshake = 300ms, .silence = 600ms});
    client.connect();
    tailcat::ReconnectingDerpTransport transport(
        client, [&log](const std::string& message) { log.push_back(message); });

    while (client.connected()) require(!transport.receive_for(20ms), "unexpected frame");
    // Dropped, like any packet sent while there is no relay.
    transport.send_packet(relay_key.public_key, {9, 9, 9});
    transport.send_pong({});
    while (transport.reconnects() == 0U) require(!transport.receive_for(20ms), "unexpected frame");

    transport.send_packet(relay_key.public_key, kHello);
    const auto frame = transport.receive_for(5s);
    require(frame.has_value(), "no packet after the reconnect");
    tailcat::Key32 source{};
    std::vector<std::uint8_t> body;
    require(tailcat::parse_derp_recv_packet(frame->payload, source, body) && body == kReply,
            "client received the wrong packet after the reconnect");
  }
  relay.join();
  if (relay_error) std::rethrow_exception(relay_error);
  require(log.size() >= 2U && log.front().starts_with("lost the relay connection") &&
              log.back() == "reconnected to the relay",
          "wrong log for " + name);
  std::cerr << name << ": ok\n";
}

// A relay that accepts and then closes must be retried less and less often.
void test_backs_off() {
  const auto relay_key = tailcat::generate_node_key();
  const auto client_key = tailcat::generate_node_key();
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  constexpr int kConnections = 5;
  std::thread relay([&] {
    for (int i = 0; i < kConnections; ++i) {
      const auto stream = listener.accept();
      RelayConnection connection(*stream);
      connection.handshake(relay_key, client_key.public_key);
      stream->close();
    }
  });
  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.derp_port = listener.port();
  node.insecure_for_tests = true;
  tailcat::DerpHttpClient client(node, client_key, "test");
  client.connect();
  int reconnects = 0;
  tailcat::ReconnectingDerpTransport transport(client, [&](const std::string& message) {
    if (message == "reconnected to the relay") ++reconnects;
  });
  const auto started = std::chrono::steady_clock::now();
  while (reconnects < kConnections - 1) (void)transport.receive_for(20ms);
  // Four waits of at least half of 250, 500, 1000 and 2000 ms. Waits that did
  // not grow would add up to at most 1000 ms.
  require(std::chrono::steady_clock::now() - started >= 1875ms, "retried too fast");
  relay.join();
  std::cerr << "backs off: ok\n";
}

// Sending can be what discovers the failure. It must not throw either.
void test_send_after_close() {
  const auto relay_key = tailcat::generate_node_key();
  const auto client_key = tailcat::generate_node_key();
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  std::thread relay([&] {
    const auto stream = listener.accept();
    RelayConnection connection(*stream);
    connection.handshake(relay_key, client_key.public_key);
    stream->close();
  });
  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.derp_port = listener.port();
  node.insecure_for_tests = true;
  tailcat::DerpHttpClient client(node, client_key, "test");
  client.connect();
  relay.join();
  tailcat::ReconnectingDerpTransport transport(client);
  const std::vector<std::uint8_t> packet(1300U, 7U);
  while (client.connected()) transport.send_packet(relay_key.public_key, packet);
  std::cerr << "send after close: ok\n";
}

// Direct paths use other sockets while the relay is quiet, gone, or stuck.
void test_other_sockets() {
  using Clock = std::chrono::steady_clock;
  const auto relay_key = tailcat::generate_node_key();
  const auto client_key = tailcat::generate_node_key();
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  std::promise<void> close_first;
  std::thread relay([&] {
    {
      const auto stream = listener.accept();
      RelayConnection connection(*stream);
      connection.handshake(relay_key, client_key.public_key);
      close_first.get_future().wait();
    }
    const auto stuck = listener.accept();
    while (!stuck->read_some().empty()) {
    }
  });
  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.derp_port = listener.port();
  node.insecure_for_tests = true;
  std::string log;
  {
    tailcat::DerpHttpClient client(node, client_key, "test", {.handshake = 1000ms});
    client.connect();
    tailcat::ReconnectingDerpTransport transport(
        client, [&log](const std::string& message) { log += message + '\n'; });
    const std::shared_ptr<tailcat::HostUdpSocket> socket =
        tailcat::HostUdpSocket::bind("127.0.0.1", 0U);
    tailcat::HostUdpEndpoint self;
    self.address = {127, 0, 0, 1};
    self.port = socket->port();
    transport.also_wait_for({socket});

    auto started = Clock::now();
    std::thread sender([&] {
      std::this_thread::sleep_for(100ms);
      (void)socket->send_to(self, std::vector<std::uint8_t>{1});
    });
    require(!transport.receive_for(5s), "unexpected frame");
    require(Clock::now() - started < 2s, "a datagram did not end the wait");
    sender.join();
    require(socket->receive().has_value(), "the datagram is missing");
    started = Clock::now();
    require(!transport.receive_for(100ms), "unexpected frame");
    require(Clock::now() - started >= 100ms, "waited too short without a datagram");

    // The next attempt hangs for a second. Calls must not take that long.
    close_first.set_value();
    while (log.find("cannot reach the relay yet") == std::string::npos) {
      started = Clock::now();
      require(!transport.receive_for(20ms), "unexpected frame");
      require(Clock::now() - started < 500ms, "an attempt to connect blocked the caller");
    }
    transport.also_wait_for({});
  }
  relay.join();
  std::cerr << "other sockets: ok\n";
}

}  // namespace

int main() try {
  tailcat::initialize_platform();
  tailcat::initialize_crypto();
  std::thread([] {
    std::this_thread::sleep_for(30s);
    std::cerr << "derp_reconnect_test timed out\n";
    std::_Exit(1);
  }).detach();

  test_recovers("relay closes", [](auto& listener, const auto& handshake) {
    const auto stream = listener.accept();
    RelayConnection connection(*stream);
    handshake(connection);
    stream->close();
  });
  test_recovers("relay goes silent", [](auto& listener, const auto& handshake) {
    const auto stream = listener.accept();
    RelayConnection connection(*stream);
    handshake(connection);
    (void)stream->read_some();  // Until the client gives up.
  });
  test_recovers("relay accepts but does not answer", [](auto& listener, const auto& handshake) {
    {
      const auto stream = listener.accept();
      RelayConnection connection(*stream);
      handshake(connection);
      stream->close();
    }
    const auto stuck = listener.accept();
    while (!stuck->read_some().empty()) {
    }
  });
  test_backs_off();
  test_send_after_close();
  test_other_sockets();
  return 0;
} catch (const std::exception& e) {
  std::cerr << "derp_reconnect_test: " << e.what() << '\n';
  std::_Exit(1);
}
