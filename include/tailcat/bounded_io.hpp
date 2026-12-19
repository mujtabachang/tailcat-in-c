// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace tailcat {

inline constexpr std::size_t kBoundedIoChunk = 16U * 1024U;
inline constexpr std::size_t kBoundedIoLimit = 1024U * 1024U;

// Reads a blocking source on its own thread, so that a quiet source cannot
// stall the network event loop, and pauses while `limit` bytes are waiting, so
// that a fast one cannot fill memory.
class BackgroundReader {
 public:
  // Blocks for up to the given number of bytes. Empty means EOF. Whatever it
  // captures is released when the thread exits.
  using Source = std::function<std::vector<std::uint8_t>(std::size_t)>;

  explicit BackgroundReader(Source source, std::size_t limit = kBoundedIoLimit);
  ~BackgroundReader();
  BackgroundReader(const BackgroundReader&) = delete;
  BackgroundReader& operator=(const BackgroundReader&) = delete;

  // Takes the next waiting bytes, at most kBoundedIoChunk. Empty means none.
  std::vector<std::uint8_t> take();
  // The source ended and everything it produced has been taken.
  bool finished() const;
  // Why the source failed, or empty.
  std::string error() const;
  std::size_t buffered() const;

  // Discards waiting bytes and stops the thread without waiting for it. A
  // paused thread exits without touching the source again; one already blocked
  // in the source exits when that call returns.
  void close() noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
};

// Writes to a blocking sink on its own thread. The caller offers no more than
// room() bytes at a time, and so never waits for the sink.
class BackgroundWriter {
 public:
  using Sink = std::function<void(std::span<const std::uint8_t>)>;

  explicit BackgroundWriter(Sink sink, std::size_t limit = kBoundedIoLimit);
  // Waits until everything has been written or the sink has failed.
  ~BackgroundWriter();
  BackgroundWriter(const BackgroundWriter&) = delete;
  BackgroundWriter& operator=(const BackgroundWriter&) = delete;

  std::size_t room() const;
  void write(std::span<const std::uint8_t> data);
  // Everything offered so far has reached the sink.
  bool drained() const;
  // Why the sink failed, or empty.
  std::string error() const;

 private:
  struct State;
  std::shared_ptr<State> state_;
  std::thread thread_;
};

}  // namespace tailcat
