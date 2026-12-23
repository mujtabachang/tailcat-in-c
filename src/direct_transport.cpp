// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/direct_transport.hpp"

#include "tailcat/derp.hpp"
#include "tailcat/disco.hpp"
#include "tailcat/host_addresses.hpp"
#include "tailcat/stun.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdlib>
#include <deque>
#include <exception>
#include <iostream>
#include <map>
#include <span>
#include <string_view>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using std::chrono::microseconds;
using std::chrono::milliseconds;

// The same times as upstream's magicsock.
constexpr auto kHeartbeat = 3s;
constexpr auto kTrustPath = 6500ms;
constexpr auto kPingTimeout = 5s;
constexpr auto kIdleAfter = 45s;
constexpr auto kLookForBetterPath = 60s;
constexpr auto kFastEnough = 5ms;
constexpr auto kPublicAddressAge = 27s;

constexpr auto kTick = 50ms;
constexpr auto kStunRetry = 300ms;
constexpr int kStunAttempts = 3;
constexpr std::size_t kMaxCandidates = 64U;
constexpr std::size_t kMaxInbox = 64U;
constexpr int kMaxCalls = 20;  // From one peer within kCallPeriod.
constexpr auto kCallPeriod = 5s;

bool is_wireguard(const std::vector<std::uint8_t>& packet) {
  return packet.size() >= 32U && packet[0] >= 1U && packet[0] <= 4U && packet[1] == 0U &&
         packet[2] == 0U && packet[3] == 0U;
}

// Addresses of single computers that a socket for all networks can send to.
bool can_ping(const HostUdpEndpoint& endpoint) {
  const auto& bytes = endpoint.address;
  if (endpoint.port == 0U) return false;
  if (!endpoint.ipv6) return bytes[0] != 0U && bytes[0] < 224U;
  const bool link_local = bytes[0] == 0xfeU && (bytes[1] & 0xc0U) == 0x80U;
  const bool unspecified =
      std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0U; });
  return bytes[0] != 0xffU && !link_local && !unspecified;
}

int network_points(const HostUdpEndpoint& endpoint) {
  const auto& bytes = endpoint.address;
  if (endpoint.ipv6) {
    const bool loopback =
        bytes[15] == 1U && std::all_of(bytes.begin(), bytes.end() - 1, [](auto b) { return b == 0U; });
    return 10 + (loopback ? 50 : (bytes[0] & 0xfeU) == 0xfcU ? 20 : 0);
  }
  if (bytes[0] == 127U) return 50;
  if (bytes[0] == 169U && bytes[1] == 254U) return 30;
  const bool is_private = bytes[0] == 10U || (bytes[0] == 172U && (bytes[1] & 0xf0U) == 16U) ||
                          (bytes[0] == 192U && bytes[1] == 168U);
  return is_private ? 20 : 0;
}

}  // namespace

bool better_direct_path(const DirectPath& a, const DirectPath& b) {
  // Points for a path are the percentage by which it is faster than the other,
  // and more for networks that are likely to be nearby.
  const auto percent_faster = [](microseconds fast, microseconds slow) {
    return slow > fast ? static_cast<int>(100 - fast.count() * 100 / slow.count()) : 0;
  };
  const int points_a = percent_faster(a.delay, b.delay) + network_points(a.endpoint);
  const int points_b = percent_faster(b.delay, a.delay) + network_points(b.endpoint);
  if (points_a <= 1 && points_b == 0) return false;
  return points_a > points_b;
}

DirectOptions direct_options(const DerpNode& relay, bool verbose) {
  DirectOptions out;
  out.stun_nodes = {relay};
  if (verbose) {
    out.log = [](const std::string& message) { std::cerr << "# " << message << '\n'; };
  }
  if (const char* value = std::getenv("TS_DEBUG_NEVER_DIRECT_UDP")) {
    const std::string_view text(value);
    out.enabled = text != "1" && text != "true" && text != "TRUE" && text != "True" &&
                  text != "t" && text != "T";
  }
  return out;
}

struct DirectTransport::Impl {
  struct Candidate {
    Clock::time_point last_ping{};      // From us.
    Clock::time_point last_got_ping{};  // From the peer.
    bool announced = false;             // In the peer's latest list.
  };

  struct Peer {
    Key32 disco{};  // Zero until known.
    std::map<HostUdpEndpoint, Candidate> candidates;
    std::optional<DirectPath> best;
    Clock::time_point trusted_until{};
    Clock::time_point last_send{};
    Clock::time_point last_heartbeat{};
    Clock::time_point last_discovery{};
    bool in_use = false;  // The path was reported to the log.
    int failed_rounds = 0;
    Clock::time_point calls_since{};
    int calls = 0;
    bool changed_ports = false;  // Since the last path.
  };

  struct SentPing {
    Key32 node{};
    HostUdpEndpoint to;
    Clock::time_point at;
    bool measured = false;  // By start_ping().
    bool through_relay = false;
  };

  DerpTransport& relay;
  NodeKeyPair identity;
  NodeKeyPair disco;
  DirectOptions options;
  std::shared_ptr<HostUdpSocket> v4;
  std::shared_ptr<HostUdpSocket> v6;

  std::map<Key32, Peer> peers;
  std::map<Key32, Key32> node_by_disco;
  std::map<HostUdpEndpoint, Key32> node_by_endpoint;  // Proven by a ping or pong.
  std::map<DiscoTransactionId, SentPing> pings;
  std::optional<PingAnswer> ping_answer;
  std::deque<DerpFrame> inbox;
  std::size_t taken_from_inbox = 0U;  // Since the relay was last asked.
  std::uint64_t lost_paths = 0U;
  Clock::time_point next_tick{};

  std::vector<HostUdpEndpoint> own;         // As last announced.
  std::vector<HostUdpEndpoint> own_public;  // From STUN.
  std::unique_ptr<StunServers> stun_servers;
  std::map<StunTransactionId, bool> stun_waiting;  // Value: whether it is IPv6.
  Clock::time_point stun_asked{};
  int stun_attempts = 0;
  bool stun_v4_answered = false;
  bool stun_v6_answered = false;

  Impl(DerpTransport& relay_transport, NodeKeyPair node_identity, DirectOptions configured)
      : relay(relay_transport),
        identity(std::move(node_identity)),
        disco(derive_disco_key(identity.private_key)),
        options(std::move(configured)) {
    if (!options.enabled) return;
    open_sockets();
    if (!options.stun_nodes.empty() && (v4 || v6)) {
      stun_servers = std::make_unique<StunServers>(options.stun_nodes);
    }
  }

  ~Impl() { relay.also_wait_for({}); }

  // Also replaces the sockets by ones with other ports.
  void open_sockets() {
    std::vector<std::shared_ptr<HostUdpSocket>> sockets;
    for (auto* socket : {&v4, &v6}) {
      try {
        *socket = HostUdpSocket::bind(socket == &v4 ? "0.0.0.0" : "::", 0U);
      } catch (const std::exception&) {
        // This computer has no such addresses.
      }
      if (*socket) sockets.push_back(*socket);
    }
    relay.also_wait_for(std::move(sockets));
    own_public.clear();
    stun_waiting.clear();
    stun_asked = {};
    stun_attempts = 0;
  }

  UdpSend send_udp(const HostUdpEndpoint& to, const std::vector<std::uint8_t>& packet) {
    const auto& socket = to.ipv6 ? v6 : v4;
    return socket ? socket->try_send_to(to, packet) : UdpSend::kFailed;
  }

  bool trusted(const Peer& peer, Clock::time_point now) const {
    return peer.best && now < peer.trusted_until;
  }

  bool active(const Peer& peer, Clock::time_point now) const {
    return peer.last_send != Clock::time_point{} && now - peer.last_send < kIdleAfter;
  }

  void log(const std::string& text) const {
    if (options.log) options.log(text);
  }

  // --- Our own addresses.

  std::vector<HostUdpEndpoint> local_endpoints() const {
    const std::uint16_t v4_port = v4 ? v4->port() : std::uint16_t{0};
    const std::uint16_t v6_port = v6 ? v6->port() : std::uint16_t{0};
    if (options.own_endpoints) return options.own_endpoints(v4_port, v6_port);
    auto out = host_addresses();
    for (auto& endpoint : out) endpoint.port = endpoint.ipv6 ? v6_port : v4_port;
    std::erase_if(out, [](const auto& endpoint) { return endpoint.port == 0U; });
    return out;
  }

  // Returns whether anything changed since the last announcement.
  bool refresh_own_endpoints() {
    auto endpoints = own_public;
    for (const auto& endpoint : local_endpoints()) {
      if (std::find(endpoints.begin(), endpoints.end(), endpoint) == endpoints.end()) {
        endpoints.push_back(endpoint);
      }
    }
    if (endpoints == own) return false;
    own = std::move(endpoints);
    return true;
  }

  // Asks for our public address if the last answer is getting old. NATs forget
  // an unused port after a while, and choose another one then.
  void start_stun(Clock::time_point now) {
    if (!stun_servers || stun_attempts > 0) return;
    if (stun_asked != Clock::time_point{} && now - stun_asked < kPublicAddressAge) return;
    stun_v4_answered = !v4;
    stun_v6_answered = !v6;
    stun_waiting.clear();
    send_stun(now);
  }

  void send_stun(Clock::time_point now) {
    stun_asked = now;
    ++stun_attempts;
    for (const auto& server : stun_servers->endpoints()) {
      if (server.ipv6 ? stun_v6_answered : stun_v4_answered) continue;
      StunTransactionId id{};
      randombytes_buf(id.data(), id.size());
      if (send_udp(server, make_stun_request(id)) == UdpSend::kSent) {
        stun_waiting[id] = server.ipv6;
      }
    }
  }

  void continue_stun(Clock::time_point now) {
    if (stun_attempts == 0 || now - stun_asked < kStunRetry) return;
    if ((stun_v4_answered && stun_v6_answered) || stun_attempts >= kStunAttempts) {
      stun_attempts = 0;
      return;
    }
    send_stun(now);
  }

  void got_stun(const StunTransactionId& id, const HostUdpEndpoint& mapped) {
    const auto it = stun_waiting.find(id);
    if (it == stun_waiting.end()) return;
    const bool ipv6 = it->second;
    stun_waiting.erase(it);
    auto& answered = ipv6 ? stun_v6_answered : stun_v4_answered;
    if (answered || mapped.ipv6 != ipv6) return;
    answered = true;
    std::erase_if(own_public, [&](const auto& endpoint) { return endpoint.ipv6 == ipv6; });
    own_public.push_back(mapped);
    if (refresh_own_endpoints()) announce_to_all();
  }

  // --- Finding a path.

  void send_through_relay(const Key32& node, const Peer& peer, const DiscoMessage& message) {
    relay.send_packet(node, seal_disco(disco, peer.disco, message));
  }

  void announce(const Key32& node, const Peer& peer) {
    if (peer.disco == Key32{} || own.empty()) return;
    send_through_relay(node, peer, DiscoCallMeMaybe{own});
  }

  // To every peer that a path is being looked for. That includes peers that asked
  // for one before we had anything to send to them.
  void announce_to_all() {
    const auto now = Clock::now();
    for (const auto& [node, peer] : peers) {
      const bool searching = peer.last_discovery != Clock::time_point{} &&
                             now - peer.last_discovery < options.discovery_interval;
      if ((active(peer, now) || searching) && !trusted(peer, now)) announce(node, peer);
    }
  }

  DiscoPing new_ping() const {
    DiscoPing message;
    randombytes_buf(message.id.data(), message.id.size());
    message.node_key = identity.public_key;
    return message;
  }

  void ping(const Key32& node, Peer& peer, const HostUdpEndpoint& to, Clock::time_point now,
            bool measured = false) {
    const auto message = new_ping();
    if (const auto it = peer.candidates.find(to); it != peer.candidates.end()) {
      it->second.last_ping = now;
    }
    if (send_udp(to, seal_disco(disco, peer.disco, message)) == UdpSend::kSent) {
      pings[message.id] = {node, to, now, measured};
    }
  }

  void measure(const Key32& node, Peer& peer, Clock::time_point now) {
    ping_answer.reset();
    if (peer.disco == Key32{}) return;
    peer.last_send = now;  // Look for a direct path.
    if (trusted(peer, now)) {
      ping(node, peer, peer.best->endpoint, now, true);
      return;
    }
    const auto message = new_ping();
    pings[message.id] = {node, {}, now, true, true};
    send_through_relay(node, peer, message);
    for (const auto& [endpoint, candidate] : peer.candidates) {
      ping(node, peer, endpoint, now, true);
    }
    if (wants_discovery(peer, now)) discover(node, peer, now);
  }

  void answered(const SentPing& sent, Clock::time_point now) {
    if (!sent.measured || ping_answer) return;
    ping_answer = {sent.through_relay ? std::nullopt : std::optional(sent.to),
                   std::chrono::duration_cast<microseconds>(now - sent.at)};
  }

  // Remembers whose packets come from an address. Pings can be sent with a false
  // source address, so nobody can take the address that another peer is using.
  void claim(const HostUdpEndpoint& endpoint, const Key32& node, Clock::time_point now) {
    const auto [it, added] = node_by_endpoint.emplace(endpoint, node);
    if (added || it->second == node) return;
    const auto owner = peers.find(it->second);
    if (owner != peers.end() && trusted(owner->second, now) &&
        owner->second.best->endpoint == endpoint) {
      return;
    }
    it->second = node;
  }

  void forget_old_candidates(const Key32& node, Peer& peer, Clock::time_point now) {
    std::erase_if(peer.candidates, [&](const auto& it) {
      const auto& [endpoint, candidate] = it;
      if (candidate.announced || (peer.best && peer.best->endpoint == endpoint) ||
          (candidate.last_got_ping != Clock::time_point{} &&
           now - candidate.last_got_ping <= kIdleAfter)) {
        return false;
      }
      const auto owned = node_by_endpoint.find(endpoint);
      if (owned != node_by_endpoint.end() && owned->second == node) node_by_endpoint.erase(owned);
      return true;
    });
  }

  void ping_candidates(const Key32& node, Peer& peer, Clock::time_point now) {
    for (auto it = peer.candidates.begin(); it != peer.candidates.end();) {
      const auto& candidate = it->second;
      const auto endpoint = it->first;
      ++it;
      if (candidate.last_ping == Clock::time_point{} ||
          now - candidate.last_ping >= options.discovery_interval) {
        ping(node, peer, endpoint, now);
      }
    }
  }

  void discover(const Key32& node, Peer& peer, Clock::time_point now) {
    if (peer.disco == Key32{} || (!v4 && !v6)) return;
    if (peer.last_discovery != Clock::time_point{} && !trusted(peer, now)) ++peer.failed_rounds;
    peer.last_discovery = now;
    if (should_change_ports(peer, now)) {
      peer.changed_ports = true;
      open_sockets();
      for (auto& [endpoint, candidate] : peer.candidates) candidate.last_ping = {};
    }
    start_stun(now);
    (void)refresh_own_endpoints();
    forget_old_candidates(node, peer, now);
    ping_candidates(node, peer, now);
    announce(node, peer);
  }

  // Not at the same time as the peer, which would only repeat the failure.
  bool should_change_ports(const Peer& peer, Clock::time_point now) const {
    const int rounds = disco.public_key < peer.disco ? 1 : 2;
    return !peer.changed_ports && peer.failed_rounds >= rounds && !peer.candidates.empty() &&
           std::none_of(peers.begin(), peers.end(),
                        [&](const auto& it) { return trusted(it.second, now); });
  }

  bool wants_discovery(const Peer& peer, Clock::time_point now) const {
    if (peer.last_discovery == Clock::time_point{}) return true;
    const auto since = now - peer.last_discovery;
    if (!trusted(peer, now)) return since >= options.discovery_interval;
    return peer.best->delay > kFastEnough && since >= kLookForBetterPath;
  }

  void lose_path(const Key32& node, Peer& peer) {
    if (!peer.best) return;
    peer.best.reset();
    peer.trusted_until = {};
    ++lost_paths;
    if (std::exchange(peer.in_use, false)) {
      log("lost the direct path to " + short_key(node) + ", using the relay");
    }
  }

  static std::string short_key(const Key32& key) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out = "nodekey:";
    for (std::size_t i = 0; i < 4U; ++i) {
      out.push_back(digits[key[i] >> 4U]);
      out.push_back(digits[key[i] & 15U]);
    }
    return out;
  }

  // --- Received messages.

  void got_ping(const Key32& node, Peer& peer, const DiscoPing& message,
                const HostUdpEndpoint& from, Clock::time_point now) {
    if (peer.candidates.size() >= kMaxCandidates && !peer.candidates.contains(from)) {
      forget_old_candidates(node, peer, now);
      if (peer.candidates.size() >= kMaxCandidates) return;
    }
    claim(from, node, now);
    (void)send_udp(from, seal_disco(disco, peer.disco, DiscoPong{message.id, from}));
    auto& candidate = peer.candidates[from];
    candidate.last_got_ping = now;
    // The way in is open, so this is the best moment to open the way out.
    if (!trusted(peer, now) && now - candidate.last_ping > 1s) ping(node, peer, from, now);
  }

  void got_pong(const Key32& node, Peer& peer, const DiscoPong& message, Clock::time_point now) {
    const auto it = pings.find(message.id);
    if (it == pings.end() || it->second.node != node || it->second.through_relay) return;
    answered(it->second, now);
    const DirectPath path{it->second.to,
                          std::chrono::duration_cast<microseconds>(now - it->second.at)};
    pings.erase(it);
    claim(path.endpoint, node, now);
    if (!peer.best || !trusted(peer, now) || better_direct_path(path, *peer.best)) {
      const bool changed = !peer.best || peer.best->endpoint != path.endpoint;
      peer.best = path;
      if (changed || !peer.in_use) {
        log("direct path to " + short_key(node) + ": " + host_udp_endpoint_text(path.endpoint) +
            ", " + std::to_string(std::chrono::round<milliseconds>(path.delay).count()) + " ms");
      }
      peer.in_use = true;
    }
    if (peer.best->endpoint == path.endpoint) {
      peer.best->delay = path.delay;
      peer.trusted_until = now + kTrustPath;
      peer.failed_rounds = 0;
      peer.changed_ports = false;
    }
  }

  void got_call(const Key32& node, Peer& peer, const DiscoCallMeMaybe& message,
                Clock::time_point now) {
    if (now - peer.calls_since > kCallPeriod) {
      peer.calls_since = now;
      peer.calls = 0;
    }
    // Each call makes us send packets to addresses that the peer chooses.
    if (++peer.calls > kMaxCalls) return;
    for (auto& [endpoint, candidate] : peer.candidates) candidate.announced = false;
    std::size_t taken = 0U;
    for (const auto& endpoint : message.endpoints) {
      if (!can_ping(endpoint)) continue;
      if (++taken > kMaxCandidates) break;
      auto& candidate = peer.candidates[endpoint];
      candidate.announced = true;
      candidate.last_ping = {};  // The peer is listening right now.
    }
    forget_old_candidates(node, peer, now);
    if (peer.last_discovery == Clock::time_point{}) {
      discover(node, peer, now);
    } else {
      ping_candidates(node, peer, now);
    }
  }

  // Returns whether the packet from the relay was for us and not for WireGuard.
  bool take_relayed_disco(const DerpFrame& frame) {
    if (frame.type != DerpFrameType::RecvPacket || frame.payload.size() <= 32U) return false;
    const auto packet = std::span(frame.payload).subspan(32U);
    const auto sender = disco_sender(packet);
    if (!sender) return false;
    Key32 node{};
    std::copy_n(frame.payload.begin(), node.size(), node.begin());
    const auto it = peers.find(node);
    if (it == peers.end()) return true;
    auto& peer = it->second;
    if (peer.disco != Key32{} && peer.disco != *sender) return true;
    const auto message = open_disco(disco, packet);
    if (!message) return true;
    // The relay vouches for the node, and the seal for the disco key.
    if (peer.disco == Key32{}) set_disco(node, peer, *sender);
    if (peer.disco != *sender) return true;
    if (const auto* call = std::get_if<DiscoCallMeMaybe>(&*message)) {
      got_call(node, peer, *call, Clock::now());
    } else if (const auto* asked = std::get_if<DiscoPing>(&*message)) {
      // Upstream's ping command measures the way through the relay like this. The
      // address is the one that Tailscale uses for relays.
      HostUdpEndpoint relay_address;
      relay_address.address = {127, 3, 3, 40};
      relay_address.port = 1U;
      send_through_relay(node, peer, DiscoPong{asked->id, relay_address});
    } else if (const auto* answer = std::get_if<DiscoPong>(&*message)) {
      const auto sent = pings.find(answer->id);
      if (sent != pings.end() && sent->second.node == node && sent->second.through_relay) {
        answered(sent->second, Clock::now());
        pings.erase(sent);
      }
    }
    return true;
  }

  void take_datagram(HostUdpDatagram datagram, Clock::time_point now) {
    const auto& packet = datagram.payload;
    if (const auto sender = disco_sender(packet)) {
      const auto known = node_by_disco.find(*sender);
      if (known == node_by_disco.end()) return;
      const auto node = known->second;
      const auto message = open_disco(disco, packet);
      if (!message) return;
      auto& peer = peers.at(node);
      if (const auto* asked = std::get_if<DiscoPing>(&*message)) {
        got_ping(node, peer, *asked, datagram.source, now);
      } else if (const auto* answer = std::get_if<DiscoPong>(&*message)) {
        got_pong(node, peer, *answer, now);
      }
      return;
    }
    if (is_wireguard(packet)) {
      const auto it = node_by_endpoint.find(datagram.source);
      if (it == node_by_endpoint.end()) return;
      DerpFrame frame{DerpFrameType::RecvPacket, {}};
      frame.payload.reserve(32U + packet.size());
      frame.payload.assign(it->second.begin(), it->second.end());
      frame.payload.insert(frame.payload.end(), packet.begin(), packet.end());
      inbox.push_back(std::move(frame));
      return;
    }
    StunTransactionId id{};
    if (!parse_stun_response(packet, id)) return;
    if (const auto mapped = parse_stun_address(packet)) got_stun(id, *mapped);
  }

  void read_sockets() {
    const auto now = Clock::now();
    for (const auto& socket : {v4, v6}) {
      if (!socket) continue;
      for (std::size_t i = 0; i < kMaxInbox; ++i) {
        auto datagram = socket->receive();
        if (!datagram) break;
        take_datagram(std::move(*datagram), now);
      }
    }
  }

  // --- Timers.

  void tick() {
    const auto now = Clock::now();
    if (now < next_tick) return;
    next_tick = now + kTick;
    continue_stun(now);
    for (auto it = pings.begin(); it != pings.end();) {
      if (now - it->second.at < kPingTimeout) {
        ++it;
        continue;
      }
      const auto sent = it->second;
      it = pings.erase(it);
      const auto found = peers.find(sent.node);
      if (found == peers.end()) continue;
      auto& peer = found->second;
      if (peer.best && peer.best->endpoint == sent.to && !trusted(peer, now)) {
        lose_path(sent.node, peer);
      }
    }
    for (auto& [node, peer] : peers) {
      if (!active(peer, now)) continue;
      if (peer.best && now - peer.last_heartbeat >= kHeartbeat) {
        peer.last_heartbeat = now;
        ping(node, peer, peer.best->endpoint, now);
      }
      if (wants_discovery(peer, now)) discover(node, peer, now);
    }
  }

  void set_disco(const Key32& node, Peer& peer, const Key32& key) {
    if (key == Key32{} || peer.disco == key) return;
    // A peer only claims to own its disco key. Do not let it take another's.
    if (!node_by_disco.emplace(key, node).second) return;
    node_by_disco.erase(peer.disco);
    peer.disco = key;
  }
};

DirectTransport::DirectTransport(DerpTransport& relay, NodeKeyPair identity, DirectOptions options)
    : impl_(std::make_unique<Impl>(relay, std::move(identity), std::move(options))) {}
DirectTransport::~DirectTransport() = default;

void DirectTransport::send_packet(const Key32& destination,
                                  const std::vector<std::uint8_t>& packet) {
  const auto it = impl_->peers.find(destination);
  if (it == impl_->peers.end() || !is_wireguard(packet)) {
    impl_->relay.send_packet(destination, packet);
    return;
  }
  auto& peer = it->second;
  const auto now = Clock::now();
  peer.last_send = now;
  if (peer.best) {
    const bool enough = impl_->trusted(peer, now);
    const auto result = impl_->send_udp(peer.best->endpoint, packet);
    if (result == UdpSend::kFailed) {
      impl_->lose_path(destination, peer);  // For example, the network is gone.
    } else if (enough) {
      return;
    }
  }
  impl_->relay.send_packet(destination, packet);
  if (impl_->wants_discovery(peer, now)) impl_->discover(destination, peer, now);
}

void DirectTransport::send_pong(const std::array<std::uint8_t, 8>& value) {
  impl_->relay.send_pong(value);
}

std::optional<DerpFrame> DirectTransport::receive_for(milliseconds timeout) {
  const auto deadline = Clock::now() + timeout;
  for (;;) {
    impl_->tick();
    if (impl_->inbox.empty()) impl_->read_sockets();
    // Under a steady stream of datagrams, the relay still gets its turn.
    const bool relay_waits = impl_->taken_from_inbox >= kMaxInbox;
    if (!impl_->inbox.empty() && !relay_waits) {
      auto frame = std::move(impl_->inbox.front());
      impl_->inbox.pop_front();
      ++impl_->taken_from_inbox;
      return frame;
    }
    impl_->taken_from_inbox = 0U;
    const auto left = relay_waits ? 0ms : std::chrono::ceil<milliseconds>(deadline - Clock::now());
    // Returns early when there is something to read from our own sockets.
    auto frame = impl_->relay.receive_for(std::clamp<milliseconds>(left, 0ms, kTick));
    if (frame && !impl_->take_relayed_disco(*frame)) return frame;
    if (impl_->inbox.empty() && Clock::now() >= deadline) return std::nullopt;
  }
}

std::uint64_t DirectTransport::reconnects() const noexcept {
  return impl_->relay.reconnects() + impl_->lost_paths;
}

void DirectTransport::add_peer(const Key32& node, const Key32& disco) {
  auto& peer = impl_->peers[node];
  impl_->set_disco(node, peer, disco);
  // A program that has just started does not have the ports of its last run.
  peer.best.reset();
  peer.trusted_until = {};
  peer.last_discovery = {};
  peer.in_use = false;
}

void DirectTransport::remove_peer(const Key32& node) {
  const auto it = impl_->peers.find(node);
  if (it == impl_->peers.end()) return;
  if (it->second.disco != Key32{}) impl_->node_by_disco.erase(it->second.disco);
  std::erase_if(impl_->node_by_endpoint, [&](const auto& entry) { return entry.second == node; });
  std::erase_if(impl_->pings, [&](const auto& entry) { return entry.second.node == node; });
  impl_->peers.erase(it);
}

void DirectTransport::start_ping(const Key32& node) {
  const auto it = impl_->peers.find(node);
  if (it != impl_->peers.end()) impl_->measure(node, it->second, Clock::now());
}

std::optional<DirectTransport::PingAnswer> DirectTransport::take_ping_answer() {
  return std::exchange(impl_->ping_answer, std::nullopt);
}

std::optional<DirectPath> DirectTransport::path_to(const Key32& node) const {
  const auto it = impl_->peers.find(node);
  if (it == impl_->peers.end() || !impl_->trusted(it->second, Clock::now())) return std::nullopt;
  return it->second.best;
}

void DirectTransport::send_datagram_for_testing(const HostUdpEndpoint& to,
                                                const std::vector<std::uint8_t>& packet) {
  (void)impl_->send_udp(to, packet);
}

}  // namespace tailcat
