// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/host_target.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace tailcat {
namespace {

// A target that never answers keeps its thread for a minute or more, even after
// the client has left.
constexpr int kMaxPending = 256;
std::atomic<int> g_pending{0};

}  // namespace

bool is_localhost(std::string_view host) {
  constexpr std::string_view name = "localhost";
  if (host.ends_with('.')) host.remove_suffix(1U);
  if (host.size() < name.size()) return false;
  const auto rest = host.size() - name.size();
  return (rest == 0U || (rest > 1U && host[rest - 1U] == '.')) &&
         std::equal(name.begin(), name.end(), host.begin() + static_cast<std::ptrdiff_t>(rest),
                    [](char a, char b) {
                      return a == std::tolower(static_cast<unsigned char>(b));
                    });
}

std::string host_target_text(const HostTarget& target) {
  if (!target.socket_path.empty()) return "unix:" + target.socket_path;
  const bool ipv6 = target.host.find(':') != std::string::npos;
  return (ipv6 ? "[" + target.host + "]" : target.host) + ":" + std::to_string(target.port);
}

void check_socket_target(const HostTarget& target) {
  std::error_code error;
  const auto status = std::filesystem::status(target.socket_path, error);
  if (!std::filesystem::exists(status)) {
    throw std::invalid_argument("there is no Unix socket at " + target.socket_path);
  }
#ifndef _WIN32
  // Windows does not report the type of these files.
  if (!std::filesystem::is_socket(status)) {
    throw std::invalid_argument(target.socket_path + " is not a Unix socket");
  }
#endif
}

std::shared_ptr<HostTcpStream> connect_host_target(const HostTarget& target) {
  if (!target.socket_path.empty()) return HostTcpStream::connect_unix(target.socket_path);
  if (!is_localhost(target.host)) return HostTcpStream::connect(target.host, target.port);
  try {
    return HostTcpStream::connect("127.0.0.1", target.port);
  } catch (const std::exception&) {
    return HostTcpStream::connect("::1", target.port);
  }
}

struct PendingHostStream::State {
  State() {
    if (g_pending.fetch_add(1) >= kMaxPending) {
      g_pending.fetch_sub(1);
      throw std::runtime_error("too many connections are being made");
    }
  }
  std::mutex mutex;
  std::shared_ptr<HostTcpStream> stream;
  std::exception_ptr error;
};

PendingHostStream::PendingHostStream(HostTarget target) : state_(std::make_shared<State>()) {
  std::thread([state = state_, target = std::move(target)] {
    std::shared_ptr<HostTcpStream> stream;
    std::exception_ptr error;
    try {
      stream = connect_host_target(target);
    } catch (...) {
      error = std::current_exception();
    }
    std::lock_guard<std::mutex> lock(state->mutex);
    state->stream = std::move(stream);
    state->error = std::move(error);
    g_pending.fetch_sub(1);
  }).detach();
}

std::shared_ptr<HostTcpStream> PendingHostStream::poll() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  if (state_->error) std::rethrow_exception(std::exchange(state_->error, nullptr));
  return std::move(state_->stream);
}

}  // namespace tailcat
