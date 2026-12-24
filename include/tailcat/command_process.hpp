// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tailcat {

// Variables that a command gets on top of those of this process.
using CommandEnvironment = std::vector<std::pair<std::string, std::string>>;

// The path of the program that a shell would run for this name. Throws if there is
// none.
std::string find_program(const std::string& name);

// The command for people, with its arguments separated by spaces.
std::string command_text(const std::vector<std::string>& argv);

// Writing to a command that no longer reads would otherwise end this whole process on
// Unix. Pipes have no option for this, unlike sockets.
void ignore_broken_pipes();

#ifdef _WIN32
// One line that the program splits into these arguments again.
std::string windows_command_line(const std::vector<std::string>& argv);
// From this encoding, a code page such as CP_UTF8.
std::wstring windows_text(std::string_view text, unsigned int code_page);
// The variables of this process and these, which are UTF-8, as CreateProcess takes them
// with CREATE_UNICODE_ENVIRONMENT.
std::wstring windows_environment(const CommandEnvironment& extra);
#else
// Call this between fork() and exec(), with standard input, output and error in place.
// Closes all files from `first` on, because the command would otherwise keep the
// connections and pipes of others open. Also makes it end again when nobody reads its
// output, as programs expect.
void prepare_child(int first) noexcept;
#endif

// A running command that uses the standard input, output and error of this process.
class ForegroundCommand {
 public:
  // Starts argv[0], which must be a path. Throws if that fails. From then on, Ctrl-C
  // ends only the command, not this process.
  ForegroundCommand(const std::vector<std::string>& argv, const CommandEnvironment& extra);
  ~ForegroundCommand();
  ForegroundCommand(const ForegroundCommand&) = delete;
  ForegroundCommand& operator=(const ForegroundCommand&) = delete;

  // As CommandProcess::poll_exit().
  std::optional<int> poll_exit();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// A running command whose standard input and output are pipes to this process. Its
// standard error is that of this process. Nothing here waits for the command.
class CommandProcess {
 public:
  // Starts argv[0], which must be a path. Throws if that fails.
  CommandProcess(const std::vector<std::string>& argv, const CommandEnvironment& extra);
  // Closes the pipes. A command that still runs is not ended.
  ~CommandProcess();
  CommandProcess(const CommandProcess&) = delete;
  CommandProcess& operator=(const CommandProcess&) = delete;

  // Returns how much the command took, which is zero while its pipe is full.
  std::size_t write_some(std::span<const std::uint8_t> data);
  void close_input() noexcept;
  // Closed by close_input(), or because the command reads no more.
  bool input_closed() const noexcept;

  // Empty if there is nothing yet or the output has ended.
  std::vector<std::uint8_t> read_some(std::size_t max_bytes);
  void close_output() noexcept;
  bool output_ended() const noexcept;

  // The exit code once the command has ended; 128 and the signal if that ended it.
  std::optional<int> poll_exit();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
