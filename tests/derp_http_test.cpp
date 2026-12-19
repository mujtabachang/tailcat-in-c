// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_relay.hpp"

#include "tailcat/crypto.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/platform.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using tailcat::test::RelayConnection;
using tailcat::test::require;

constexpr std::size_t kPacketSize = 1300U;
constexpr std::size_t kRelayPackets = 2400U;   // About 3 MB toward the client.
constexpr std::size_t kClientPackets = 6400U;  // About 8 MB toward the relay.

std::vector<std::uint8_t> packet(std::size_t index) {
  std::vector<std::uint8_t> out(kPacketSize, static_cast<std::uint8_t>(index & 0xffU));
  out[0] = static_cast<std::uint8_t>((index >> 8U) & 0xffU);
  return out;
}

// A relay that pushes a large burst before it reads anything. The client must
// keep reading while its own sends are blocked, or both sides wait forever.
void run_relay(tailcat::HostTcpListener& listener, const tailcat::NodeKeyPair& relay_key,
               const tailcat::Key32& client_key) {
  auto stream = listener.accept();
  RelayConnection relay(*stream);
  relay.handshake(relay_key, client_key);

  for (std::size_t i = 0; i < kRelayPackets; ++i) {
    relay.send(tailcat::DerpFrameType::RecvPacket,
               tailcat::make_derp_send_packet(relay_key.public_key, packet(i)));
  }
  for (std::size_t i = 0; i < kClientPackets; ++i) {
    const auto frame = relay.frame();
    require(frame.type == tailcat::DerpFrameType::SendPacket, "expected SendPacket");
    const auto expected = packet(i);
    require(std::equal(frame.payload.begin() + 32, frame.payload.end(), expected.begin(),
                       expected.end()),
            "relay received a damaged packet");
  }
}

}  // namespace

int main() try {
  using namespace std::chrono_literals;
  tailcat::initialize_platform();
  tailcat::initialize_crypto();
  const auto relay_key = tailcat::generate_node_key();
  const auto client_key = tailcat::generate_node_key();
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);

  std::exception_ptr relay_error;
  std::thread relay([&] {
    try {
      run_relay(listener, relay_key, client_key.public_key);
    } catch (...) {
      relay_error = std::current_exception();
    }
  });
  // A deadlock must fail the test rather than hang it.
  std::thread([] {
    std::this_thread::sleep_for(30s);
    std::cerr << "derp_http_test timed out\n";
    std::_Exit(1);
  }).detach();

  tailcat::DerpNode node;
  node.host_name = "127.0.0.1";
  node.derp_port = listener.port();
  node.insecure_for_tests = true;
  tailcat::DerpHttpClient client(node, client_key, "test");
  client.connect();
  for (std::size_t i = 0; i < kClientPackets; ++i) {
    client.send_packet(relay_key.public_key, packet(i));
  }
  for (std::size_t i = 0; i < kRelayPackets; ++i) {
    const auto frame = client.receive_for(5s);
    require(frame.has_value(), "client lost a relayed packet");
    tailcat::Key32 source{};
    std::vector<std::uint8_t> body;
    require(tailcat::parse_derp_recv_packet(frame->payload, source, body) && body == packet(i),
            "client received a damaged packet");
  }
  relay.join();
  if (relay_error) std::rethrow_exception(relay_error);
  return 0;
} catch (const std::exception& e) {
  std::cerr << "derp_http_test: " << e.what() << '\n';
  std::_Exit(1);
}
