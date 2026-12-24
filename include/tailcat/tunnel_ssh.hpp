// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <functional>
#include <string>

struct ssh_session_struct;  // From libssh.

namespace tailcat {

struct TunnelSshOptions {
  ConnInfo server;
  std::string port = "22";  // As parse_ssh_port() returns it.
  NodeKeyPair identity;
  std::chrono::seconds timeout{30};  // For everything together.
  bool verbose = false;
};

// An SSH client of our own, for what does not need the one of the system. Connects through
// a tunnel and calls `use` on another thread once the SSH handshake is done. Throws if
// there is no connection, `use` throws, or the time is up.
void run_tunnel_ssh(TunnelSshOptions options,
                    const std::function<void(ssh_session_struct*)>& use);

}  // namespace tailcat
