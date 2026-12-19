// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/crypto.hpp"
#include "tailcat/wireguard_engine.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <string_view>
#include <vector>

namespace tailcat {
void advance_wireguard_clock_for_testing(std::uint32_t millis);
}

namespace {

std::vector<std::uint8_t> ipv6_packet(std::string_view payload) {
  assert(payload.size() <= 65535U);
  std::vector<std::uint8_t> packet(40U + payload.size(), 0U);
  packet[0] = 0x60U;
  packet[4] = static_cast<std::uint8_t>(payload.size() >> 8U);
  packet[5] = static_cast<std::uint8_t>(payload.size());
  packet[6] = 59U;  // No next header; enough for a WireGuard plaintext vector test.
  packet[7] = 64U;
  packet[8] = 0xfdU;
  packet[9] = 0x7aU;
  packet[10] = 0x11U;
  packet[11] = 0x5cU;
  packet[24] = 0xfdU;
  packet[25] = 0x7aU;
  packet[26] = 0x11U;
  packet[27] = 0x5cU;
  std::copy(payload.begin(), payload.end(), packet.begin() + 40);
  return packet;
}

using Engine = tailcat::WireGuardPeerEngine;

// Delivers one plaintext and reports whether it arrived.
bool delivers(Engine& from, Engine& to, std::string_view payload) {
  const auto plaintext = ipv6_packet(payload);
  const auto encrypted = from.encrypt_ip_packet(plaintext);
  if (!encrypted) return false;
  const auto received = to.handle_packet(*encrypted);
  return received.plaintext_ip && *received.plaintext_ip == plaintext;
}

// Completes a handshake, including the keepalive that confirms the new key.
void finish_handshake(Engine& from, Engine& to, const std::vector<std::uint8_t>& initiation) {
  const auto response = to.handle_packet(initiation);
  assert(response.outbound.size() == 92U);
  const auto confirmed = from.handle_packet(response.outbound);
  assert(confirmed.session_established);
  assert(confirmed.outbound.size() == 32U);
  const auto keepalive = to.handle_packet(confirmed.outbound);
  assert(keepalive.session_established && !keepalive.plaintext_ip);
}

void test_key_renewal(const tailcat::NodeKeyPair& client_identity,
                      const tailcat::NodeKeyPair& server_identity) {
  const auto advance = [](unsigned seconds) {
    tailcat::advance_wireguard_clock_for_testing(seconds * 1000U);
  };
  Engine client(client_identity, server_identity.public_key);
  Engine server(server_identity, client_identity.public_key);
  assert(!client.renewal_handshake());
  finish_handshake(client, server, client.create_handshake_initiation());

  // The keepalive alone lets the responder send first.
  assert(delivers(server, client, "server first"));
  assert(!client.renewal_handshake() && !server.renewal_handshake());

  // Only the initiator renews early, and the old key works meanwhile.
  advance(121);
  assert(!server.renewal_handshake());
  assert(client.renewal_handshake());  // This one is lost.
  assert(!client.renewal_handshake());
  assert(delivers(client, server, "old key") && delivers(server, client, "old key"));
  advance(5);
  const auto retry = client.renewal_handshake();
  assert(retry);
  const auto in_flight = client.encrypt_ip_packet(ipv6_packet("in flight"));
  finish_handshake(client, server, *retry);
  assert(server.handle_packet(*in_flight).plaintext_ip);
  assert(delivers(client, server, "new key") && delivers(server, client, "new key"));

  // Past the first key's lifetime, the renewed one still works.
  advance(60);
  assert(delivers(client, server, "later") && delivers(server, client, "later"));

  // After a long idle period nothing is sent, and either side can recover.
  advance(600);
  assert(!delivers(server, client, "expired") && !delivers(client, server, "expired"));
  const auto from_server = server.renewal_handshake();
  assert(from_server);
  finish_handshake(server, client, *from_server);
  assert(delivers(client, server, "recovered") && delivers(server, client, "recovered"));

  // When both start at once, the connecting side's handshake wins.
  advance(600);
  const auto client_started = client.renewal_handshake();
  const auto server_started = server.renewal_handshake();
  assert(client_started && server_started);
  assert(client.handle_packet(*server_started).outbound.empty());
  finish_handshake(client, server, *client_started);
  assert(delivers(client, server, "both") && delivers(server, client, "both"));
}

}  // namespace

int main() {
  tailcat::initialize_crypto();
  const auto client_identity = tailcat::generate_node_key();
  const auto server_identity = tailcat::generate_node_key();

  tailcat::Key32 psk{};
  for (std::size_t i = 0; i < psk.size(); ++i) {
    psk[i] = static_cast<std::uint8_t>(i + 1U);
  }

  tailcat::WireGuardPeerEngine client(client_identity, server_identity.public_key, psk);
  tailcat::WireGuardPeerEngine server(server_identity, client_identity.public_key, psk);

  const auto initiation = client.create_handshake_initiation();
  assert(initiation.size() == 148U);
  assert(initiation[0] == 1U);

  const auto on_server = server.handle_packet(initiation);
  assert(on_server.session_established);
  assert(on_server.outbound.size() == 92U);
  assert(on_server.outbound[0] == 2U);

  const auto on_client = client.handle_packet(on_server.outbound);
  assert(on_client.session_established);
  assert(client.session_established());
  assert(server.session_established());

  const auto first_plaintext = ipv6_packet("tailcat native WireGuard over DERP");
  const auto first_ciphertext = client.encrypt_ip_packet(first_plaintext).value();
  assert(first_ciphertext.size() >= first_plaintext.size() + 32U);
  assert(first_ciphertext[0] == 4U);

  const auto first_received = server.handle_packet(first_ciphertext);
  assert(first_received.plaintext_ip.has_value());
  assert(*first_received.plaintext_ip == first_plaintext);

  // The exact same authenticated packet must be rejected by WireGuard replay protection.
  const auto replayed = server.handle_packet(first_ciphertext);
  assert(!replayed.plaintext_ip.has_value());

  // Once the responder has received transport data it can send on the session too.
  const auto second_plaintext = ipv6_packet("reply from native responder");
  const auto second_ciphertext = server.encrypt_ip_packet(second_plaintext).value();
  const auto second_received = client.handle_packet(second_ciphertext);
  assert(second_received.plaintext_ip.has_value());
  assert(*second_received.plaintext_ip == second_plaintext);

  test_key_renewal(client_identity, server_identity);

  return 0;
}
