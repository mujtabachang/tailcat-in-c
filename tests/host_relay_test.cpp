// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/crypto.hpp"
#include "tailcat/host_relay.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/platform.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;

constexpr std::size_t kTotal = 12U * 1024U * 1024U;

std::vector<std::uint8_t> make_payload(std::size_t seed) {
  std::vector<std::uint8_t> out(kTotal);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<std::uint8_t>(i * seed + i / 251U);
  }
  return out;
}

// Both ends of a Tailcat TCP stream on one looped-back lwIP stack.
struct Loop {
  tailcat::Ip6Address local =
      tailcat::tailcat_ip_for_node(tailcat::generate_node_key().public_key);
  std::deque<std::vector<std::uint8_t>> wire;
  tailcat::LwipStack stack{local, [this](std::vector<std::uint8_t> packet) {
                             wire.push_back(std::move(packet));
                           }};
  std::shared_ptr<tailcat::LwipTcpListener> listener = stack.listen(24567);

  void pump() {
    stack.poll();
    for (int i = 0; i < 1000 && !wire.empty(); ++i) {
      const auto packet = std::move(wire.front());
      wire.pop_front();
      stack.input_ip(packet);
    }
  }

  std::pair<std::shared_ptr<tailcat::LwipTcpStream>,
            std::shared_ptr<tailcat::LwipTcpStream>>
  connect() {
    auto client = stack.connect(local, 24567);
    std::shared_ptr<tailcat::LwipTcpStream> server;
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!client->connected() || !server) {
      assert(std::chrono::steady_clock::now() < deadline);
      pump();
      if (!server) server = listener->accept();
    }
    return {client, server};
  }
};

// The service sends everything before it reads anything. With its output
// capped, waiting for it to accept our data would block the event loop forever.
void test_service_that_writes_first(Loop& loop) {
  const auto upload = make_payload(31U);
  const auto download = make_payload(17U);
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  std::vector<std::uint8_t> received_by_service;
  std::thread service([&] {
    const auto stream = listener.accept();
    stream->write_all(download);
    for (;;) {
      const auto chunk = stream->read_some();
      if (chunk.empty()) break;
      received_by_service.insert(received_by_service.end(), chunk.begin(), chunk.end());
    }
    stream->close();
  });

  auto [client, server] = loop.connect();
  tailcat::HostRelay relay(
      tailcat::HostTcpStream::connect("127.0.0.1", listener.port()), server);
  std::vector<std::uint8_t> received_by_client;
  std::size_t sent = 0U;
  bool shut = false;
  const auto deadline = std::chrono::steady_clock::now() + 60s;
  while (!relay.finished() || !client->eof()) {
    assert(std::chrono::steady_clock::now() < deadline);
    assert(!client->failed());
    loop.pump();
    relay.pump();
    sent += client->write(std::span<const std::uint8_t>(upload).subspan(sent));
    if (sent == upload.size() && !shut) {
      client->shutdown_write();
      shut = true;
    }
    const auto chunk = client->read_available();
    received_by_client.insert(received_by_client.end(), chunk.begin(), chunk.end());
  }
  service.join();
  const auto rest = client->read_available();
  received_by_client.insert(received_by_client.end(), rest.begin(), rest.end());
  assert(received_by_service == upload);
  assert(received_by_client == download);
  client->close();
  loop.pump();
  listener.close();
}

// With the tunnel stalled, a fast service is held back by the cap. Closing the
// relay then releases the paused reader's socket.
void test_close_while_paused(Loop& loop) {
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  std::atomic<std::size_t> written{0U};
  std::atomic<bool> stopped{false};
  std::thread service([&] {
    const auto stream = listener.accept();
    const std::vector<std::uint8_t> block(64U * 1024U, 1U);
    try {
      for (;;) {
        stream->write_all(block);
        written += block.size();
      }
    } catch (const std::exception&) {
      stopped = true;
    }
  });

  auto [client, server] = loop.connect();
  auto host = tailcat::HostTcpStream::connect("127.0.0.1", listener.port());
  const std::weak_ptr<tailcat::HostTcpStream> host_alive = host;
  auto relay = std::make_unique<tailcat::HostRelay>(std::move(host), server);

  // Wait for the service to make no more progress.
  std::size_t last = 0U;
  do {
    last = written;
    std::this_thread::sleep_for(200ms);
  } while (written != last || last == 0U);
  // The cap, plus what the kernel's socket buffers hold.
  assert(last < 32U * 1024U * 1024U);
  assert(!stopped);

  relay.reset();
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  while (!stopped || !host_alive.expired()) {
    assert(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(1ms);
  }
  service.join();
  client->close();
  loop.pump();
  listener.close();
}

// A reader waiting for a quiet service also exits when the relay closes.
void test_close_while_idle(Loop& loop) {
  auto listener = tailcat::HostTcpListener::listen("127.0.0.1", 0U);
  auto [client, server] = loop.connect();
  auto host = tailcat::HostTcpStream::connect("127.0.0.1", listener.port());
  const auto service = listener.accept();
  const std::weak_ptr<tailcat::HostTcpStream> host_alive = host;
  auto relay = std::make_unique<tailcat::HostRelay>(std::move(host), server);
  std::this_thread::sleep_for(50ms);
  relay.reset();
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  while (!host_alive.expired()) {
    assert(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(1ms);
  }
  client->close();
  loop.pump();
}

}  // namespace

int main() {
  tailcat::initialize_platform();
  tailcat::initialize_crypto();
  {
    Loop loop;
    test_service_that_writes_first(loop);
    test_close_while_paused(loop);
    test_close_while_idle(loop);
    loop.listener->close();
  }
  tailcat::shutdown_platform();
  return 0;
}
