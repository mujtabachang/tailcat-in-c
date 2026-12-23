// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_tcp.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace tailcat {

// Where the connections to a served port go: a host and port, or a Unix socket.
struct HostTarget {
  std::string host;
  std::uint16_t port = 0;
  std::string socket_path;  // If not empty, the only field that counts.

  bool operator==(const HostTarget&) const = default;
};

// Whether the name always means this computer: localhost, or a name below it.
bool is_localhost(std::string_view host);

// Such as localhost:80, [fd7a::1]:80 or unix:/run/service.sock.
std::string host_target_text(const HostTarget& target);

// Throws unless the path names an existing Unix socket.
void check_socket_target(const HostTarget& target);

// Blocks until connected, and throws if that fails. "localhost" tries both
// 127.0.0.1 and ::1, because some services listen on only one of them.
std::shared_ptr<HostTcpStream> connect_host_target(const HostTarget& target);

// Connects on a thread of its own, so that a slow or silent target cannot hold
// up an event loop.
class PendingHostStream {
 public:
  // Throws if too many connections are being made already.
  explicit PendingHostStream(HostTarget target);

  // Returns null while connecting. Throws once if the connection failed.
  std::shared_ptr<HostTcpStream> poll();

 private:
  struct State;
  std::shared_ptr<State> state_;
};

}  // namespace tailcat
