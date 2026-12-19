// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/bounded_io.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;

std::uint8_t pattern(std::size_t offset) {
  return static_cast<std::uint8_t>(offset * 31U + offset / 251U);
}

template <typename Predicate>
void wait_until(Predicate done) {
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  while (!done()) {
    assert(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(1ms);
  }
}

struct FastSource {
  std::size_t total = 0U;
  std::size_t largest_read = 0U;
  std::atomic<std::size_t> produced{0U};
  std::atomic<std::size_t> reads{0U};

  std::vector<std::uint8_t> read(std::size_t max_bytes) {
    ++reads;
    const std::size_t start = produced;
    std::vector<std::uint8_t> out(std::min({max_bytes, largest_read, total - start}));
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = pattern(start + i);
    produced += out.size();
    return out;
  }
};

// A source much faster than its consumer stays within the limit, counting the
// bytes the reader thread holds, and arrives intact.
void test_fast_source(std::size_t total, std::size_t limit, std::size_t largest_read) {
  const auto source = std::make_shared<FastSource>();
  source->total = total;
  source->largest_read = largest_read;
  tailcat::BackgroundReader reader(
      [source](std::size_t max_bytes) { return source->read(max_bytes); }, limit);

  // Nothing is taken yet, so the reader fills up and pauses.
  wait_until([&] {
    return reader.buffered() + std::min(limit, tailcat::kBoundedIoChunk) > limit;
  });
  const auto paused_reads = source->reads.load();
  std::this_thread::sleep_for(50ms);
  assert(source->reads == paused_reads);

  std::size_t taken = 0U;
  while (!reader.finished()) {
    assert(reader.buffered() <= limit);
    assert(source->produced - taken <= limit);
    const auto chunk = reader.take();
    if (chunk.empty()) std::this_thread::yield();
    for (const auto byte : chunk) {
      assert(byte == pattern(taken));
      ++taken;
    }
  }
  assert(taken == total);
  assert(reader.error().empty());
}

// A paused reader exits, without reading again, when its owner closes it or
// goes away. The thread owns the source, so the source's release proves it.
void test_close_while_paused(bool destroy) {
  auto source = std::make_shared<FastSource>();
  source->total = static_cast<std::size_t>(-1);
  source->largest_read = tailcat::kBoundedIoChunk;
  const auto& reads = source->reads;
  auto reader = std::make_unique<tailcat::BackgroundReader>(
      [source](std::size_t max_bytes) { return source->read(max_bytes); });
  wait_until([&] { return reader->buffered() == tailcat::kBoundedIoLimit; });
  std::this_thread::sleep_for(20ms);
  const auto paused_reads = reads.load();
  assert(source.use_count() > 1);

  if (destroy) {
    reader.reset();
  } else {
    reader->close();
    assert(reader->buffered() == 0U);
    assert(reader->take().empty());
  }
  wait_until([&] { return source.use_count() == 1; });
  assert(reads == paused_reads);
}

void test_source_error() {
  tailcat::BackgroundReader reader(
      [](std::size_t) -> std::vector<std::uint8_t> {
        throw std::runtime_error("source broke");
      });
  wait_until([&] { return reader.finished(); });
  assert(reader.error() == "source broke");
}

// A stalled sink uses up the room but never blocks the caller.
void test_writer() {
  constexpr std::size_t limit = 100U * 1000U;
  constexpr std::size_t total = 1000U * 1000U;
  std::atomic<bool> stalled{true};
  std::vector<std::uint8_t> written;
  std::size_t offered = 0U;
  {
    tailcat::BackgroundWriter writer(
        [&](std::span<const std::uint8_t> data) {
          while (stalled) std::this_thread::sleep_for(1ms);
          written.insert(written.end(), data.begin(), data.end());
        },
        limit);
    const auto offer = [&] {
      std::vector<std::uint8_t> data(
          std::min({writer.room(), total - offered, std::size_t{7000U}}));
      for (auto& byte : data) byte = pattern(offered++);
      writer.write(data);
      return data.size();
    };
    while (offer() > 0U) {
    }
    assert(offered == limit);
    assert(!writer.drained());

    stalled = false;
    wait_until([&] {
      (void)offer();
      return offered == total;
    });
  }  // The destructor writes what is left.
  assert(written.size() == total);
  for (std::size_t i = 0; i < total; ++i) assert(written[i] == pattern(i));
}

void test_sink_error() {
  tailcat::BackgroundWriter writer([](std::span<const std::uint8_t>) {
    throw std::runtime_error("sink broke");
  });
  writer.write(std::vector<std::uint8_t>(1U));
  wait_until([&] { return writer.error() == "sink broke"; });
  assert(!writer.drained());
}

}  // namespace

int main() {
  test_fast_source(16U * 1024U * 1024U, tailcat::kBoundedIoLimit, 16U * 1024U);
  test_fast_source(1000U * 1000U, 100U * 1000U, 777U);
  test_fast_source(50U * 1000U, 1000U, 16U * 1024U);
  test_close_while_paused(false);
  test_close_while_paused(true);
  test_source_error();
  test_writer();
  test_sink_error();
  return 0;
}
