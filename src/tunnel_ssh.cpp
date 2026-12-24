// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/tunnel_ssh.hpp"

#include "tailcat/client_session.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/socket_bridge.hpp"

#include <libssh/libssh.h>

#include <algorithm>
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using Use = std::function<void(ssh_session_struct*)>;

struct Result {
  std::string error;
  std::atomic<bool> done{false};
};

void handshake(ssh_session session, NativeSocket fd, bool& fd_owned, long timeout) {
  const auto check = [&](bool ok, const char* what) {
    if (!ok) throw std::runtime_error(std::string(what) + ": " + ssh_get_error(session));
  };
  bool process_config = false;
  auto native = static_cast<socket_t>(fd);
  check(ssh_options_set(session, SSH_OPTIONS_HOST, "tailcat") == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &process_config) == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) == SSH_OK &&
            ssh_options_set(session, SSH_OPTIONS_FD, &native) == SSH_OK,
        "configuring SSH");
  fd_owned = true;
  // WireGuard already authenticated the server by the node key in its address,
  // so the SSH host key adds nothing and is not checked.
  check(ssh_connect(session) == SSH_OK, "SSH handshake");
}

void work(NativeSocket fd, long timeout, const Use& use, Result& result) noexcept {
  bool fd_owned = false;
  ssh_session session = ssh_new();
  try {
    if (session == nullptr) throw std::runtime_error("failed to allocate SSH session");
    handshake(session, fd, fd_owned, timeout);
    use(session);
  } catch (const std::exception& e) {
    result.error = e.what();
  }
  if (session != nullptr) {
    ssh_disconnect(session);
    ssh_free(session);
  }
  if (!fd_owned) close_native_socket(fd);
  result.done.store(true, std::memory_order_release);
}

}  // namespace

void run_tunnel_ssh(TunnelSshOptions options, const Use& use) {
  const auto deadline = std::chrono::steady_clock::now() + options.timeout;
  const auto region = resolve_region(options.server);
  if (options.verbose) {
    std::cerr << "# connecting through DERP region " << region.region_id << '\n';
  }
  const auto node = primary_derp_node(region);
  DerpHttpClient derp(node, options.identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, options.identity, direct_options(node, options.verbose));
  TailcatClientDataPlane data(paths, options.identity, std::move(options.server));
  data.connect(std::min<std::chrono::milliseconds>(15s, options.timeout));
  const auto target = parse_exit_node_target(options.port);
  auto stream = target ? data.dial(target->address, target->port)
                       : data.dial(static_cast<std::uint16_t>(std::stoul(options.port)));
  while (!stream->connected()) {
    if (stream->failed()) throw std::runtime_error("TCP connect failed: " + stream->error());
    if (std::chrono::steady_clock::now() >= deadline) {
      throw std::runtime_error("timed out connecting to the SSH server");
    }
    (void)data.pump_for(20ms);
  }

  Result result;
  std::string transport_error;
  SocketBridge bridge(stream);
  std::thread worker(work, bridge.release_peer(), static_cast<long>(options.timeout.count()),
                     std::cref(use), std::ref(result));
  while (!result.done.load(std::memory_order_acquire)) {
    if (!transport_error.empty()) {  // Closing the bridge makes the worker stop.
      std::this_thread::sleep_for(5ms);
      continue;
    }
    try {
      (void)data.pump_for(5ms);
      bridge.pump();
      if (std::chrono::steady_clock::now() >= deadline) {
        throw std::runtime_error("timed out waiting for the SSH server");
      }
    } catch (const std::exception& e) {
      // Not an error if the worker finished and closed its end meanwhile.
      transport_error = e.what();
      bridge.close();
    }
  }
  worker.join();
  if (!result.error.empty()) {
    throw std::runtime_error(transport_error.empty() ? result.error : transport_error);
  }
}

}  // namespace tailcat
