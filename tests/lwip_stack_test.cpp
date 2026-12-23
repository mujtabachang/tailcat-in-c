// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/crypto.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_stack.hpp"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

// The receive window before window scaling was enabled, and the largest window
// that can be advertised without it.
constexpr std::size_t kOldWindow = 16U * 1280U;
constexpr std::size_t kUnscaledWindow = 65535U;
constexpr std::size_t kMaxWindow = 512U * 1024U;

std::vector<std::uint8_t> pattern(std::size_t size, unsigned seed) {
  std::vector<std::uint8_t> out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<std::uint8_t>((i * 31U + (i >> 8U) * 7U + seed) & 0xffU);
  }
  return out;
}

// Transfers larger than the window on several connections whose readers stall,
// with packet loss. Received data must stay within the window while nobody
// reads, and arrive intact once they do.
void test_large_transfers(tailcat::LwipStack& stack,
                          std::deque<std::vector<std::uint8_t>>& wire,
                          const tailcat::Ip6Address& local) {
  using Clock = std::chrono::steady_clock;
  struct Transfer {
    std::shared_ptr<tailcat::LwipTcpStream> sender;
    std::shared_ptr<tailcat::LwipTcpStream> receiver;
    std::vector<std::uint8_t> data;
    std::vector<std::uint8_t> got;
    std::size_t sent = 0U;
  };

  std::size_t packets = 0U;
  std::size_t drop_every = 0U;
  // Packets carry a full 1220-byte segment only when they are bulk data.
  auto step = [&] {
    stack.poll();
    for (auto count = wire.size(); count > 0U; --count) {
      auto packet = std::move(wire.front());
      wire.pop_front();
      if (packet.size() > 1000U && drop_every != 0U && ++packets % drop_every == 0U) continue;
      stack.input_ip(packet);
    }
  };

  auto listener = stack.listen(24568);
  std::vector<Transfer> transfers;
  for (unsigned i = 0; i < 4U; ++i) {
    Transfer transfer;
    transfer.data = pattern(3U * kMaxWindow + 12345U, i);
    transfer.sender = stack.connect(local, 24568);
    for (int round = 0; round < 1000 && !transfer.receiver; ++round) {
      step();
      transfer.receiver = listener->accept();
    }
    assert(transfer.receiver && transfer.sender->connected());
    transfers.push_back(std::move(transfer));
  }

  auto send_more = [](Transfer& transfer) {
    const auto remaining = std::span<const std::uint8_t>(transfer.data).subspan(transfer.sent);
    transfer.sent += transfer.sender->write(remaining);
  };

  // Nobody reads: every connection fills its own window and then stops.
  auto deadline = Clock::now() + std::chrono::seconds(20);
  const auto stalled = [&] {
    return std::all_of(transfers.begin(), transfers.end(), [](const Transfer& transfer) {
      return transfer.receiver->buffered() > kMaxWindow - 2U * 1280U;
    });
  };
  while (!stalled()) {
    assert(Clock::now() < deadline);
    for (auto& transfer : transfers) send_more(transfer);
    step();
  }
  for (int i = 0; i < 200; ++i) {
    for (auto& transfer : transfers) send_more(transfer);
    step();
  }
  for (const auto& transfer : transfers) {
    assert(transfer.receiver->buffered() > kOldWindow);
    assert(transfer.receiver->buffered() > kUnscaledWindow);
    assert(transfer.receiver->buffered() <= kMaxWindow);
    assert(transfer.sent <= 2U * kMaxWindow);
    assert(transfer.sent < transfer.data.size());
  }

  // Reading reopens the windows; lost segments are retransmitted.
  drop_every = 401U;
  deadline = Clock::now() + std::chrono::seconds(40);
  const auto finished = [&] {
    return std::all_of(transfers.begin(), transfers.end(), [](const Transfer& transfer) {
      return transfer.got.size() == transfer.data.size();
    });
  };
  while (!finished()) {
    assert(Clock::now() < deadline);
    for (auto& transfer : transfers) {
      send_more(transfer);
      const auto chunk = transfer.receiver->read_available(100000U);
      transfer.got.insert(transfer.got.end(), chunk.begin(), chunk.end());
      assert(!transfer.sender->failed() && !transfer.receiver->failed());
    }
    step();
  }
  for (const auto& transfer : transfers) assert(transfer.got == transfer.data);
  drop_every = 0U;

  // Closing with unread data still ends the stream with FIN rather than RST.
  auto& last = transfers.front();
  const auto extra = pattern(5000U, 9U);
  assert(last.sender->write(extra) == extra.size());
  deadline = Clock::now() + std::chrono::seconds(5);
  while (last.receiver->buffered() < extra.size()) {
    assert(Clock::now() < deadline);
    step();
  }
  last.receiver->close();
  while (!last.sender->eof()) {
    assert(Clock::now() < deadline);
    assert(!last.sender->failed());
    step();
  }

  for (auto& transfer : transfers) {
    transfer.receiver->close();
    transfer.sender->close();
  }
  listener->close();
  for (int i = 0; i < 100; ++i) step();
}

// Small messages leave at once, also while nobody has acknowledged the one before.
void test_small_messages(tailcat::LwipStack& stack, std::deque<std::vector<std::uint8_t>>& wire,
                         const tailcat::Ip6Address& local) {
  auto step = [&] {
    stack.poll();
    for (auto count = wire.size(); count > 0U; --count) {
      const auto packet = std::move(wire.front());
      wire.pop_front();
      stack.input_ip(packet);
    }
  };
  auto listener = stack.listen(24569);
  const auto client = stack.connect(local, 24569);
  std::shared_ptr<tailcat::LwipTcpStream> server;
  for (int i = 0; i < 1000 && !server; ++i) {
    step();
    server = listener->accept();
  }
  assert(server && client->connected());
  for (int i = 0; i < 10; ++i) step();
  for (const auto& stream : {client, server}) {
    assert(wire.empty());
    for (std::uint8_t i = 1U; i <= 3U; ++i) assert(stream->write({&i, 1U}) == 1U);
    assert(wire.size() == 3U);
    step();
    step();
  }
  assert(client->read_available() == (std::vector<std::uint8_t>{1U, 2U, 3U}));
  assert(server->read_available() == (std::vector<std::uint8_t>{1U, 2U, 3U}));
  client->close();
  server->close();
  listener->close();
  for (int i = 0; i < 100; ++i) step();
}

}  // namespace

int main() {
  tailcat::initialize_crypto();
  const auto identity = tailcat::generate_node_key();
  const auto local = tailcat::tailcat_ip_for_node(identity.public_key);

  std::deque<std::vector<std::uint8_t>> wire;
  tailcat::LwipStack stack(local, [&](std::vector<std::uint8_t> packet) {
    wire.push_back(std::move(packet));
  });

  auto pump = [&] {
    for (int rounds = 0; rounds < 1000; ++rounds) {
      stack.poll();
      if (wire.empty()) return;
      auto packet = std::move(wire.front());
      wire.pop_front();
      stack.input_ip(packet);
    }
    assert(false && "lwIP loop did not quiesce");
  };

  auto listener = stack.listen(24567);
  auto client = stack.connect(local, 24567);
  std::shared_ptr<tailcat::LwipTcpStream> server;
  for (int i = 0; i < 1000 && (!client->connected() || !server); ++i) {
    pump();
    server = listener->accept();
  }
  assert(client->connected());
  assert(server && server->connected());

  const std::string request = "hello through lwIP";
  assert(client->write(std::span<const std::uint8_t>(
             reinterpret_cast<const std::uint8_t*>(request.data()), request.size())) == request.size());
  pump();
  const auto got_request = server->read_available();
  assert(std::string(got_request.begin(), got_request.end()) == request);

  const std::string response = "native userspace TCP works";
  assert(server->write(std::span<const std::uint8_t>(
             reinterpret_cast<const std::uint8_t*>(response.data()), response.size())) == response.size());
  pump();
  const auto got_response = client->read_available();
  assert(std::string(got_response.begin(), got_response.end()) == response);

  client->shutdown_write();
  pump();
  assert(server->eof());

  server->close();
  client->close();
  listener->close();

  test_small_messages(stack, wire, local);
  test_large_transfers(stack, wire, local);
  return 0;
}
