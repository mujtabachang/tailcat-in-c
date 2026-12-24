// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/host_relay.hpp"

#include <exception>
#include <span>
#include <stdexcept>
#include <utility>

namespace tailcat {

HostRelay::HostRelay(std::shared_ptr<HostTcpStream> host,
                     std::shared_ptr<LwipTcpStream> tunnel)
    : host_(std::move(host)),
      tunnel_(std::move(tunnel)),
      reader_([host = host_](std::size_t max_bytes) {
        return host->read_some(max_bytes);
      }) {}

HostRelay::~HostRelay() { close(); }

// Must not block: while the host waits for its own output to be read, it may
// not read ours, and only this event loop makes room for that output.
bool HostRelay::pump_to_host() {
  if (to_host_offset_ == to_host_.size()) {
    to_host_ = tunnel_->read_available(kBoundedIoChunk);
    to_host_offset_ = 0U;
  }
  if (to_host_offset_ < to_host_.size()) {
    const auto sent = host_->write_some(
        std::span<const std::uint8_t>(to_host_).subspan(to_host_offset_));
    to_host_offset_ += sent;
    return sent > 0U;
  }
  if (tunnel_->eof() && !host_write_shutdown_ && host_->can_shutdown_write()) {
    host_->shutdown_write();
    host_write_shutdown_ = true;
  }
  return false;
}

bool HostRelay::pump_to_tunnel() {
  if (const auto error = reader_.error(); !error.empty()) {
    throw std::runtime_error(error);
  }
  if (to_tunnel_offset_ == to_tunnel_.size()) {
    to_tunnel_ = reader_.take();
    to_tunnel_offset_ = 0U;
  }
  if (to_tunnel_offset_ < to_tunnel_.size()) {
    const auto sent = tunnel_->write(
        std::span<const std::uint8_t>(to_tunnel_).subspan(to_tunnel_offset_));
    to_tunnel_offset_ += sent;
    return sent > 0U;
  }
  if (reader_.finished() && !tunnel_write_shutdown_) {
    tunnel_->shutdown_write();
    tunnel_write_shutdown_ = true;
  }
  return false;
}

void HostRelay::pump() {
  if (finished_) return;
  try {
    // Bounded, so that one busy connection cannot starve the event loop.
    for (int round = 0; round < 16; ++round) {
      if (tunnel_->failed()) return close();
      if (!tunnel_->connected()) return;
      const bool host_progress = pump_to_host();
      const bool tunnel_progress = pump_to_tunnel();
      if (!host_progress && !tunnel_progress) break;
    }
    if (host_write_shutdown_ && tunnel_write_shutdown_) close();
  } catch (const std::exception&) {
    close();
  }
}

void HostRelay::close() noexcept {
  if (finished_) return;
  finished_ = true;
  // First, so that a paused reader exits without using the closed socket.
  reader_.close();
  host_->close();
  try {
    tunnel_->close();
  } catch (const std::exception&) {
    // The stream already failed.
  }
}

}  // namespace tailcat
