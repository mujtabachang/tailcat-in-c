// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/derp_transport.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace tailcat {

// One client that talks to several Tailcat servers at once, for commands that learn of
// servers while they run. TailcatClientDataPlane is for those that have only one.
//
// All servers see the same client, and share one network stack: the address of a packet
// decides whose tunnel it takes. Servers on the same relay share the connection to it,
// because a relay serves only one connection of each client. Nothing here blocks for
// longer than asked, also while servers are being connected.
class ClientNetwork {
 public:
  // More servers than this at once are refused.
  static constexpr std::size_t kMaxServers = 64U;
  // For each of the two steps, once the relay is connected.
  static constexpr std::chrono::seconds kStepTimeout{15};

  // The connection to one relay.
  class Relay {
   public:
    virtual ~Relay() = default;
    virtual DerpTransport& transport() = 0;
  };
  // Runs on a thread of its own and may block. Throws if there is no connection.
  using OpenRelay = std::function<std::unique_ptr<Relay>(const DerpNode&)>;
  // The usual way, with reconnecting and direct paths.
  static OpenRelay relays(const NodeKeyPair& identity, bool verbose);

  // One attempt to connect to a server, and its tunnel after that.
  class Server {
   public:
    virtual ~Server() = default;
    // Throws if the server could not be connected.
    virtual bool ready() const = 0;
    virtual const Ip6Address& address() const = 0;
  };

  ClientNetwork(NodeKeyPair identity, OpenRelay open_relay);
  ~ClientNetwork();
  ClientNetwork(const ClientNetwork&) = delete;
  ClientNetwork& operator=(const ClientNetwork&) = delete;

  // Starts to connect, or returns the server that is connected already.
  std::shared_ptr<const Server> connect(const ConnInfo& info);
  // Makes the next connect() start again. Its connections continue then.
  void forget(const Server& server);
  // Sends packets for addresses of no server to this one, which must be an exit node.
  void use_for_other_addresses(const Server& server);

  // Once the server is ready. The port belongs to the server's address or, through an
  // exit node, to another one.
  std::shared_ptr<LwipTcpStream> dial(const Ip6Address& address, std::uint16_t port);

  void pump_for(std::chrono::milliseconds timeout);
  std::size_t server_count() const noexcept;
  std::size_t relay_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
