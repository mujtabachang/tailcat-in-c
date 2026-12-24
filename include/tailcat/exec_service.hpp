// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/command_process.hpp"
#include "tailcat/lwip_stack.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace tailcat {

// Runs a command for each connection, as inetd does: the connection is its standard
// input and output. Its input ends when the client stops sending, and the client's when
// the command closes its output. The connection ends with the command.
class ServedCommand {
 public:
  // More connections than this are refused.
  static constexpr std::size_t kMaxRunning = 256U;

  // The variables for the command of one connection.
  using Environment = std::function<CommandEnvironment(const LwipTcpStream&)>;

  // With log_failures, commands that cannot start or end with an error are reported on
  // stderr.
  ServedCommand(std::vector<std::string> argv, Environment environment,
                bool log_failures = false);
  ~ServedCommand();
  ServedCommand(const ServedCommand&) = delete;
  ServedCommand& operator=(const ServedCommand&) = delete;

  // Starts the command for this connection. `kept` is kept until the connection ends.
  void serve(std::shared_ptr<LwipTcpStream> tunnel, std::shared_ptr<void> kept = nullptr);
  // Moves bytes both ways without blocking. Call from the network event loop.
  void poll();
  std::size_t running() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
