// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/bounded_io.hpp"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <exception>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace tailcat {

struct BackgroundReader::State {
  explicit State(std::size_t max_bytes) : limit(max_bytes) {}

  const std::size_t limit;
  mutable std::mutex mutex;
  std::condition_variable changed;
  std::deque<std::vector<std::uint8_t>> chunks;
  std::size_t size = 0U;
  bool done = false;
  bool closed = false;
  std::string error;

  void run(const Source& source) {
    const auto chunk_size = std::min(limit, kBoundedIoChunk);
    for (;;) {
      {
        // Waiting for room before reading keeps the bytes in hand within the
        // limit as well.
        std::unique_lock<std::mutex> lock(mutex);
        changed.wait(lock, [&] { return closed || limit - size >= chunk_size; });
        if (closed) return;
      }
      auto chunk = source(chunk_size);
      std::lock_guard<std::mutex> lock(mutex);
      if (closed) return;
      if (chunk.empty()) {
        done = true;
        return;
      }
      size += chunk.size();
      // Merge small reads, so that a source producing a few bytes at a time
      // does not cost an allocation for each.
      if (!chunks.empty() && chunks.back().size() + chunk.size() <= chunk_size) {
        chunks.back().insert(chunks.back().end(), chunk.begin(), chunk.end());
      } else {
        chunks.push_back(std::move(chunk));
      }
    }
  }
};

BackgroundReader::BackgroundReader(Source source, std::size_t limit)
    : state_(std::make_shared<State>(limit)) {
  if (limit == 0U) throw std::invalid_argument("reader limit must be non-zero");
  std::thread([state = state_, source = std::move(source)] {
    try {
      state->run(source);
    } catch (const std::exception& e) {
      std::lock_guard<std::mutex> lock(state->mutex);
      state->error = e.what();
      state->done = true;
    }
  }).detach();
}

BackgroundReader::~BackgroundReader() { close(); }

std::vector<std::uint8_t> BackgroundReader::take() {
  std::vector<std::uint8_t> out;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->chunks.empty()) return out;
    out = std::move(state_->chunks.front());
    state_->chunks.pop_front();
    state_->size -= out.size();
  }
  state_->changed.notify_one();
  return out;
}

bool BackgroundReader::finished() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->done && state_->chunks.empty();
}

std::string BackgroundReader::error() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->error;
}

std::size_t BackgroundReader::buffered() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->size;
}

void BackgroundReader::close() noexcept {
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->closed = true;
    state_->chunks.clear();
    state_->size = 0U;
  }
  state_->changed.notify_one();
}

struct BackgroundWriter::State {
  explicit State(std::size_t max_bytes) : limit(max_bytes) {}

  const std::size_t limit;
  mutable std::mutex mutex;
  std::condition_variable changed;
  std::vector<std::uint8_t> waiting;
  std::size_t writing = 0U;
  bool finishing = false;
  std::string error;

  void run(const Sink& sink) {
    for (;;) {
      std::vector<std::uint8_t> data;
      {
        std::unique_lock<std::mutex> lock(mutex);
        writing = 0U;
        changed.wait(lock, [&] { return finishing || !waiting.empty(); });
        if (waiting.empty()) return;
        data.swap(waiting);
        writing = data.size();
      }
      sink(data);
    }
  }
};

BackgroundWriter::BackgroundWriter(Sink sink, std::size_t limit)
    : state_(std::make_shared<State>(limit)) {
  if (limit == 0U) throw std::invalid_argument("writer limit must be non-zero");
  thread_ = std::thread([state = state_, sink = std::move(sink)] {
    try {
      state->run(sink);
    } catch (const std::exception& e) {
      std::lock_guard<std::mutex> lock(state->mutex);
      state->error = e.what();
    }
  });
}

BackgroundWriter::~BackgroundWriter() {
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->finishing = true;
  }
  state_->changed.notify_one();
  thread_.join();
}

std::size_t BackgroundWriter::room() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->limit - state_->waiting.size() - state_->writing;
}

void BackgroundWriter::write(std::span<const std::uint8_t> data) {
  if (data.empty()) return;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (data.size() > state_->limit - state_->waiting.size() - state_->writing) {
      throw std::length_error("background write exceeds the available room");
    }
    state_->waiting.insert(state_->waiting.end(), data.begin(), data.end());
  }
  state_->changed.notify_one();
}

bool BackgroundWriter::drained() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->waiting.empty() && state_->writing == 0U;
}

std::string BackgroundWriter::error() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->error;
}

}  // namespace tailcat
