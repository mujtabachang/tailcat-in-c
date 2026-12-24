// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/client_network.hpp"

#include "tailcat/client_session.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/wireguard_engine.hpp"

#include <algorithm>
#include <array>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr auto kMeowInterval = 1s;
constexpr auto kHandshakeInterval = 5s;  // WireGuard's REKEY_TIMEOUT.
// Frames of one relay before the others get their turn.
constexpr int kMaxFrames = 64;

// What a function returns, which runs on a thread of its own.
template <typename Result>
class Later {
 public:
  explicit Later(std::function<Result()> work) : state_(std::make_shared<State>()) {
    std::thread([state = state_, work = std::move(work)] {
      std::optional<Result> result;
      std::exception_ptr error;
      try {
        result.emplace(work());
      } catch (...) {
        error = std::current_exception();
      }
      const std::lock_guard<std::mutex> lock(state->mutex);
      state->result = std::move(result);
      state->error = std::move(error);
    }).detach();
  }

  // Nothing while it runs. Returns the result once, or throws what the function threw.
  std::optional<Result> take() {
    const std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->error) std::rethrow_exception(state_->error);
    return std::exchange(state_->result, std::nullopt);
  }

 private:
  struct State {
    std::mutex mutex;
    std::optional<Result> result;
    std::exception_ptr error;
  };
  std::shared_ptr<State> state_;
};

class UsualRelay final : public ClientNetwork::Relay {
 public:
  UsualRelay(const DerpNode& node, const NodeKeyPair& identity, bool verbose)
      : derp_(node, identity, "tailcat"),
        relay_(connected(derp_), log_relay_change),
        paths_(relay_, identity, direct_options(node, verbose)) {}
  DerpTransport& transport() override { return paths_; }

 private:
  static DerpHttpClient& connected(DerpHttpClient& derp) {
    derp.connect();
    return derp;
  }

  DerpHttpClient derp_;
  ReconnectingDerpTransport relay_;
  DirectTransport paths_;
};

std::optional<Ip6Address> packet_address(std::span<const std::uint8_t> packet, std::size_t at) {
  if (packet.size() < 40U || (packet[0] >> 4U) != 6U) return std::nullopt;
  Ip6Address out{};
  std::copy_n(packet.begin() + static_cast<std::ptrdiff_t>(at), out.size(), out.begin());
  return out;
}

}  // namespace

ClientNetwork::OpenRelay ClientNetwork::relays(const NodeKeyPair& identity, bool verbose) {
  return [identity, verbose](const DerpNode& node) -> std::unique_ptr<Relay> {
    return std::make_unique<UsualRelay>(node, identity, verbose);
  };
}

struct ClientNetwork::Impl {
  struct Link {
    Later<std::unique_ptr<Relay>> opening;
    std::unique_ptr<Relay> relay{};  // Set once it is open.
    std::string error{};
    std::uint64_t reconnects_seen = 0U;
  };

  enum class Stage { finding_relay, opening_relay, greeting, handshake, ready, failed };

  struct Peer final : Server {
    ConnInfo info;
    Ip6Address ip;
    WireGuardPeerEngine wireguard;
    Later<DerpNode> node;
    std::shared_ptr<Link> link;
    Stage stage = Stage::finding_relay;
    std::string error;
    Clock::time_point deadline{};
    Clock::time_point next_send{};

    Peer(const NodeKeyPair& identity, const ConnInfo& server)
        : info(server),
          ip(tailcat_ip_for_node(server.server_public)),
          wireguard(identity, server.server_public, server.preshared_key),
          node([server] { return primary_derp_node(resolve_region(server)); }) {}

    bool ready() const override {
      if (stage == Stage::failed) throw std::runtime_error(error);
      return stage == Stage::ready;
    }
    const Ip6Address& address() const override { return ip; }

    void enter(Stage next) {
      stage = next;
      deadline = Clock::now() + kStepTimeout;
      next_send = {};
    }
    DerpTransport& transport() const { return link->relay->transport(); }
    void send_all(const std::vector<std::vector<std::uint8_t>>& datagrams) const {
      for (const auto& datagram : datagrams) transport().send_packet(info.server_public, datagram);
    }
  };

  NodeKeyPair identity;
  Key32 disco;
  OpenRelay open_relay;
  std::map<std::string, std::shared_ptr<Link>> links;
  std::map<Key32, std::shared_ptr<Peer>> peers;
  std::optional<Key32> other_addresses;
  LwipStack stack;

  Impl(NodeKeyPair own, OpenRelay open)
      : identity(std::move(own)),
        disco(derive_disco_key(identity.private_key).public_key),
        open_relay(std::move(open)),
        stack(tailcat_ip_for_node(identity.public_key),
              [this](std::vector<std::uint8_t> packet) { send_ip(packet); }) {}

  // The peer that packets from or to this address belong to.
  Peer* owner(const Ip6Address& address) {
    for (const auto& [key, peer] : peers) {
      if (peer->ip == address) return peer.get();
    }
    if (!other_addresses) return nullptr;
    const auto it = peers.find(*other_addresses);
    return it == peers.end() ? nullptr : it->second.get();
  }

  void send_ip(std::span<const std::uint8_t> packet) {
    const auto destination = packet_address(packet, 24U);
    auto* const peer = destination ? owner(*destination) : nullptr;
    if (peer == nullptr || peer->stage != Stage::ready) return;
    peer->send_all(peer->wireguard.send_ip_packet(packet));
  }

  std::shared_ptr<Link> link_to(const DerpNode& node) {
    auto& link = links[node.host_name + ':' + std::to_string(node.derp_port)];
    if (!link) {
      link = std::make_shared<Link>(
          Link{Later<std::unique_ptr<Relay>>([open = open_relay, node] { return open(node); })});
    }
    return link;
  }

  // Closes relays that no server needs.
  void close_links() {
    std::erase_if(links, [&](const auto& entry) {
      return std::none_of(peers.begin(), peers.end(),
                          [&](const auto& peer) { return peer.second->link == entry.second; });
    });
  }

  void open_link(Link& link) {
    if (link.relay || !link.error.empty()) return;
    try {
      if (auto opened = link.opening.take()) link.relay = std::move(*opened);
    } catch (const std::exception& e) {
      link.error = e.what();
    }
  }

  // Everything that a server needs without a packet from it.
  void advance(Peer& peer) {
    const auto now = Clock::now();
    const bool due = now >= peer.next_send;
    switch (peer.stage) {
      case Stage::finding_relay:
        if (const auto node = peer.node.take()) {
          peer.link = link_to(*node);
          peer.stage = Stage::opening_relay;
        }
        return;
      case Stage::opening_relay:
        if (!peer.link->error.empty()) throw std::runtime_error(peer.link->error);
        if (!peer.link->relay) return;
        peer.transport().add_peer(peer.info.server_public,
                                  peer.info.server_disco_public.value_or(Key32{}));
        peer.enter(Stage::greeting);
        return;
      case Stage::greeting:
        if (now >= peer.deadline) {
          throw std::runtime_error("timed out waiting for Tailcat MEOWED acknowledgment");
        }
        if (!due) return;
        peer.transport().send_packet(peer.info.server_public,
                                     encode_meow_ping(identity.public_key, disco));
        peer.next_send = now + kMeowInterval;
        return;
      case Stage::handshake:
        if (now >= peer.deadline) {
          throw std::runtime_error("timed out establishing WireGuard session over DERP");
        }
        if (!due) return;
        peer.transport().send_packet(peer.info.server_public,
                                     peer.wireguard.create_handshake_initiation());
        peer.next_send = now + kHandshakeInterval;
        return;
      case Stage::ready:
        peer.send_all(peer.wireguard.poll());
        return;
      case Stage::failed:
        return;
    }
  }

  void advance_all() {
    for (const auto& [name, link] : links) open_link(*link);
    bool failed = false;
    for (const auto& [key, peer] : peers) {
      try {
        advance(*peer);
      } catch (const std::exception& e) {
        peer->error = e.what();
        peer->stage = Stage::failed;
        failed = true;
      }
    }
    if (!failed) return;
    // Those who wait still hold it. The next connect() tries again.
    for (auto it = peers.begin(); it != peers.end();) {
      it = it->second->stage == Stage::failed ? remove(it) : std::next(it);
    }
    close_links();
  }

  std::map<Key32, std::shared_ptr<Peer>>::iterator remove(
      std::map<Key32, std::shared_ptr<Peer>>::iterator it) {
    auto& peer = *it->second;
    if (peer.link && peer.link->relay) peer.transport().remove_peer(it->first);
    peer.link.reset();  // Somebody may keep the server for longer than we need the relay.
    return peers.erase(it);
  }

  void handle(Link& link, const DerpFrame& frame) {
    auto& transport = link.relay->transport();
    if (frame.type == DerpFrameType::Ping && frame.payload.size() == 8U) {
      std::array<std::uint8_t, 8> value{};
      std::copy(frame.payload.begin(), frame.payload.end(), value.begin());
      transport.send_pong(value);
      return;
    }
    if (frame.type != DerpFrameType::RecvPacket) return;
    Key32 source{};
    std::vector<std::uint8_t> packet;
    if (!parse_derp_recv_packet(frame.payload, source, packet)) {
      throw std::runtime_error("malformed DERP RecvPacket frame");
    }
    const auto it = peers.find(source);
    if (it == peers.end() || it->second->link.get() != &link) return;
    auto& peer = *it->second;
    if (is_meowed_packet(packet)) {
      if (peer.stage == Stage::greeting) peer.enter(Stage::handshake);
      return;
    }
    if (peer.stage != Stage::handshake && peer.stage != Stage::ready) return;
    const auto result = peer.wireguard.handle_packet(packet);
    if (!result.outbound.empty()) transport.send_packet(source, result.outbound);
    if (peer.stage == Stage::handshake && peer.wireguard.session_established()) {
      peer.stage = Stage::ready;
    }
    peer.send_all(peer.wireguard.poll());
    if (!result.plaintext_ip) return;
    // A server speaks for itself and, if it is our exit node, for addresses of no server.
    const auto sender = packet_address(*result.plaintext_ip, 8U);
    if (sender && owner(*sender) == &peer) stack.input_ip(*result.plaintext_ip);
  }

  void pump_for(std::chrono::milliseconds timeout) {
    advance_all();
    const auto open = std::count_if(links.begin(), links.end(),
                                    [](const auto& link) { return link.second->relay != nullptr; });
    if (open == 0) std::this_thread::sleep_for(timeout);
    // Each relay is waited for in turn, until one has something.
    auto wait = open == 0 ? 0ms : (timeout + std::chrono::milliseconds(open - 1)) / open;
    for (const auto& [name, link] : links) {
      if (!link->relay) continue;
      auto& transport = link->relay->transport();
      for (int i = 0; i < kMaxFrames; ++i) {
        const auto frame = transport.receive_for(wait);
        if (!frame) break;
        wait = 0ms;
        handle(*link, *frame);
      }
      if (const auto count = transport.reconnects(); count != link->reconnects_seen) {
        link->reconnects_seen = count;
        stack.retransmit_now();
      }
    }
    stack.poll();
  }
};

ClientNetwork::ClientNetwork(NodeKeyPair identity, OpenRelay open_relay)
    : impl_(std::make_unique<Impl>(std::move(identity), std::move(open_relay))) {}
ClientNetwork::~ClientNetwork() = default;

std::shared_ptr<const ClientNetwork::Server> ClientNetwork::connect(const ConnInfo& info) {
  auto& peers = impl_->peers;
  const auto it = peers.find(info.server_public);
  if (it != peers.end()) {
    if (it->second->info.preshared_key != info.preshared_key) {
      throw std::runtime_error("this server is in use with another pre-shared key");
    }
    return it->second;
  }
  if (peers.size() >= kMaxServers) throw std::runtime_error("too many Tailcat servers at once");
  auto peer = std::make_shared<Impl::Peer>(impl_->identity, info);
  peers.emplace(info.server_public, peer);
  return peer;
}

void ClientNetwork::forget(const Server& server) {
  for (auto it = impl_->peers.begin(); it != impl_->peers.end(); ++it) {
    if (it->second.get() != &server) continue;
    impl_->remove(it);
    impl_->close_links();
    return;
  }
}

void ClientNetwork::use_for_other_addresses(const Server& server) {
  for (const auto& [key, peer] : impl_->peers) {
    if (peer.get() == &server) impl_->other_addresses = key;
  }
}

std::shared_ptr<LwipTcpStream> ClientNetwork::dial(const Ip6Address& address, std::uint16_t port) {
  const auto* const peer = impl_->owner(address);
  if (peer == nullptr || !peer->ready()) throw std::runtime_error("no tunnel to this address");
  return impl_->stack.connect(address, port);
}

void ClientNetwork::pump_for(std::chrono::milliseconds timeout) { impl_->pump_for(timeout); }
std::size_t ClientNetwork::server_count() const noexcept { return impl_->peers.size(); }
std::size_t ClientNetwork::relay_count() const noexcept { return impl_->links.size(); }

}  // namespace tailcat
