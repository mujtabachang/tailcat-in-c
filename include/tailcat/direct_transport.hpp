// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/derp_transport.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace tailcat {

struct DirectPath {
  HostUdpEndpoint endpoint;
  std::chrono::microseconds delay{};
};

struct DirectOptions {
  // Without this, everything uses the relay.
  bool enabled = true;
  // STUN servers, which tell us our public address: the nodes of the relay.
  std::vector<DerpNode> stun_nodes;
  // Told when a peer gets or loses a direct path.
  std::function<void(const std::string&)> log;
  // For tests: what to announce instead of this computer's own addresses, given
  // the ports of the IPv4 and IPv6 sockets.
  std::function<std::vector<HostUdpEndpoint>(std::uint16_t, std::uint16_t)> own_endpoints;
  // How often to look for a path while there is none. Upstream announces its own
  // addresses only when it sends something at least five seconds after it last
  // looked for a path, and each announcement of ours makes it look. So this needs to
  // be long enough for another packet in between, even with only one per second.
  std::chrono::milliseconds discovery_interval{6500};
};

// Sends WireGuard packets straight to a peer over UDP when that works, and
// through the relay when it does not. Everything else still uses the relay.
//
// Both sides tell each other their addresses through the relay and ping them, as
// upstream does with Tailscale's magicsock. The pings also open the way through
// NATs and firewalls. A path counts as working for 6.5 seconds after each answer,
// and is pinged every three seconds while it is in use. In doubt, packets take
// both ways; WireGuard drops the second copy.
//
// Some firewalls, such as the one of macOS, block a pair of addresses for good if
// a packet arrives before we sent one. If the first attempt fails, one side after
// the other therefore changes its ports and pings before it announces them.
//
// Call receive_for() regularly. It also runs the timers.
class DirectTransport final : public DerpTransport {
 public:
  // relay must outlive this object.
  DirectTransport(DerpTransport& relay, NodeKeyPair identity, DirectOptions options = {});
  ~DirectTransport() override;
  DirectTransport(const DirectTransport&) = delete;
  DirectTransport& operator=(const DirectTransport&) = delete;

  void send_packet(const Key32& destination, const std::vector<std::uint8_t>& packet) override;
  void send_pong(const std::array<std::uint8_t, 8>& value) override;
  std::optional<DerpFrame> receive_for(std::chrono::milliseconds timeout) override;
  // Counts lost direct paths too, because packets were lost then as well.
  std::uint64_t reconnects() const noexcept override;
  void add_peer(const Key32& node, const Key32& disco) override;
  void remove_peer(const Key32& node) override;

  // Measures the way to a peer as upstream's ping command does: over the direct path
  // if there is one, or else through the relay and to all addresses of the peer.
  void start_ping(const Key32& node);
  struct PingAnswer {
    std::optional<HostUdpEndpoint> endpoint;  // None: through the relay.
    std::chrono::microseconds delay{};
  };
  // The first answer since start_ping(), once.
  std::optional<PingAnswer> take_ping_answer();

  // The direct path to a peer that currently works, if there is one.
  std::optional<DirectPath> path_to(const Key32& node) const;

  void send_datagram_for_testing(const HostUdpEndpoint& to,
                                 const std::vector<std::uint8_t>& packet);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Whether path a should replace path b: it is faster, or about as fast and on
// the local network. Small differences do not count, so that paths do not flap.
bool better_direct_path(const DirectPath& a, const DirectPath& b);

// The options for a command that uses this relay. Changes of the path are written
// to standard error if verbose is set. As upstream, the environment variable
// TS_DEBUG_NEVER_DIRECT_UDP=true turns direct paths off.
DirectOptions direct_options(const DerpNode& relay, bool verbose);

}  // namespace tailcat
