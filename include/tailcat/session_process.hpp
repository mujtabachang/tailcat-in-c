// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/command_process.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace tailcat {

struct TerminalSize {
  int width = 80;
  int height = 24;
};

// The program of an SSH session, with pipes or a terminal to this process. Nothing here
// waits for the program, except the destructor.
class SessionProcess {
 public:
  // Runs `only_command`, whose first element must be a path. If that is empty, runs
  // `command` in the shell of this user, or just the shell if that is empty too. Throws if
  // it cannot start.
  SessionProcess(const std::vector<std::string>& only_command, const std::string& command,
                 const CommandEnvironment& environment, std::optional<TerminalSize> terminal);
  // Ends the program if it still runs.
  ~SessionProcess();
  SessionProcess(const SessionProcess&) = delete;
  SessionProcess& operator=(const SessionProcess&) = delete;

  // False also if a terminal was wanted, but this version of Windows has none for us.
  bool has_terminal() const noexcept;
  void resize(TerminalSize size) noexcept;

  // Returns how much the program took, which is zero while it does not read. Once it
  // reads no more at all, the rest is dropped, so that nobody waits for it.
  std::size_t write_some(std::span<const std::uint8_t> data);
  // A terminal stays open, because it could not show the rest of the output otherwise.
  void close_input() noexcept;

  // Returns zero if there is nothing now, or nothing more. In a terminal, errors are part
  // of the normal output.
  std::size_t read_some(bool errors, std::span<std::uint8_t> buffer);

  // The exit code once the program has ended; 128 and the signal if that ended it. There
  // can still be output to read.
  std::optional<int> poll_exit();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
