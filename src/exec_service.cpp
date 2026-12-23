// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/exec_service.hpp"

#include "tailcat/bounded_io.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <stdexcept>
#include <utility>

namespace tailcat {

struct ServedCommand::Impl {
  struct Connection {
    std::shared_ptr<LwipTcpStream> tunnel;
    std::shared_ptr<void> kept;
    CommandProcess command;
    std::vector<std::uint8_t> to_command{};
    std::size_t to_command_offset = 0U;
    std::vector<std::uint8_t> to_client{};
    std::size_t to_client_offset = 0U;
    bool client_gone = false;
    bool output_shut = false;
    bool finished = false;

    bool pump_to_command() {
      if (to_command_offset == to_command.size()) {
        to_command = tunnel->read_available(kBoundedIoChunk);
        to_command_offset = 0U;
      }
      if (to_command_offset == to_command.size()) {
        if (tunnel->eof()) command.close_input();
        return false;
      }
      const auto sent =
          command.write_some(std::span<const std::uint8_t>(to_command).subspan(to_command_offset));
      to_command_offset += sent;
      if (!command.input_closed()) return sent > 0U;
      // The command reads no more. A client that sends everything before it reads must
      // still get to the answer.
      to_command_offset = to_command.size();
      return true;
    }

    bool pump_to_client() {
      if (to_client_offset == to_client.size()) {
        to_client = command.read_some(kBoundedIoChunk);
        to_client_offset = 0U;
      }
      if (to_client_offset < to_client.size()) {
        const auto sent =
            tunnel->write(std::span<const std::uint8_t>(to_client).subspan(to_client_offset));
        to_client_offset += sent;
        return sent > 0U;
      }
      if (command.output_ended() && !output_shut) {
        tunnel->shutdown_write();
        output_shut = true;
      }
      return false;
    }

    void pump() {
      try {
        // Bounded, so that one busy connection cannot starve the event loop.
        for (int round = 0; round < 16 && !tunnel->failed(); ++round) {
          const bool to_command_progress = pump_to_command();
          const bool to_client_progress = pump_to_client();
          if (!to_command_progress && !to_client_progress) break;
        }
        client_gone = tunnel->failed();
      } catch (const std::exception&) {
        client_gone = true;
      }
      if (!client_gone) return;
      // The command learns of it when it reads or writes.
      command.close_input();
      command.close_output();
    }

    void close_tunnel() noexcept {
      try {
        tunnel->close();
      } catch (const std::exception&) {
        // The stream already failed.
      }
    }
  };

  std::vector<std::string> argv;
  Environment environment;
  bool log_failures;
  std::vector<std::unique_ptr<Connection>> connections;

  void report(const std::string& what) const {
    if (log_failures) std::cerr << "# " << argv.front() << ": " << what << '\n';
  }

  void service(Connection& connection) const {
    if (!connection.client_gone) connection.pump();
    const auto code = connection.command.poll_exit();
    if (!code) return;
    // Closing sooner would reset the connection if the client still sends, and take what
    // it has not received yet away from it.
    const bool delivered = connection.output_shut && connection.tunnel->output_delivered();
    if (!connection.client_gone && !delivered) return;
    if (*code != 0) report("ended with status " + std::to_string(*code));
    connection.close_tunnel();
    connection.finished = true;
  }
};

ServedCommand::ServedCommand(std::vector<std::string> argv, Environment environment,
                             bool log_failures)
    : impl_(std::make_unique<Impl>(
          Impl{std::move(argv), std::move(environment), log_failures, {}})) {
  if (impl_->argv.empty()) throw std::invalid_argument("no command to serve");
  ignore_broken_pipes();
}

ServedCommand::~ServedCommand() = default;

void ServedCommand::serve(std::shared_ptr<LwipTcpStream> tunnel, std::shared_ptr<void> kept) {
  if (tunnel->failed()) return;  // The client gave up already.
  try {
    if (running() >= kMaxRunning) throw std::runtime_error("too many connections at once");
    const auto variables =
        impl_->environment ? impl_->environment(*tunnel) : CommandEnvironment{};
    impl_->connections.push_back(std::unique_ptr<Impl::Connection>(
        new Impl::Connection{tunnel, std::move(kept), {impl_->argv, variables}}));
  } catch (const std::exception& e) {
    impl_->report(e.what());
    tunnel->close();
  }
}

void ServedCommand::poll() {
  for (auto& connection : impl_->connections) impl_->service(*connection);
  std::erase_if(impl_->connections, [](const auto& c) { return c->finished; });
}

std::size_t ServedCommand::running() const noexcept { return impl_->connections.size(); }

}  // namespace tailcat
