// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/lwip_stack.hpp"
#include "tailcat/lwip_udp.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace tailcat {

// Upstream's throughput and latency test, in the style of iperf.
//
// The client opens a TCP control connection to kPerfPort and sends the parameters of the
// test. Data then flows on further TCP connections or UDP flows to the same port, one per
// stream. Whoever finishes sending or receiving tells the other side what it counted, so
// that the client has both views. Control messages are JSON lines. UDP datagrams start
// with a header that has a sequence number and the time of sending.

constexpr std::uint16_t kPerfPort = 5201U;
constexpr std::int64_t kPerfUdpHeader = 32;  // The smallest UDP length.
// How many packets to take from the network between two turns of a test. It sends fewer
// datagrams in a turn, because else those of the other side would be lost here.
constexpr int kPerfPacketsPerTurn = 64;

enum class PerfDirection { kUp, kDown, kBoth };  // From the client's point of view.

struct PerfParams {
  bool udp = false;
  PerfDirection direction = PerfDirection::kUp;
  std::chrono::nanoseconds duration{0};  // How long to send, unless bytes is set.
  std::int64_t bytes = 0;                // How much each stream sends, if not zero.
  std::int64_t streams = 1;
  std::int64_t length = 0;               // Of each TCP write or UDP datagram.
  std::int64_t bitrate = 0;              // Of each stream. Zero is as fast as possible.
  std::chrono::nanoseconds interval{0};  // Between two reports of progress. Zero is never.
};

// What a server accepts.
struct PerfLimits {
  std::int64_t streams = 128;
  std::chrono::nanoseconds duration = std::chrono::minutes(10);
};

// Throws std::invalid_argument if there is no such test, or if it exceeds the limits.
void check_perf_params(const PerfParams& params,
                       const std::optional<PerfLimits>& limits = std::nullopt);

struct PerfCount {
  std::int64_t bytes = 0;
  std::int64_t datagrams = 0;
};

// What one side sent or received.
struct PerfStats {
  PerfCount total;
  std::chrono::nanoseconds duration{0};  // From the first to the last byte.
  std::vector<PerfCount> intervals;      // Only what the client itself counted.
  std::int64_t reordered = 0;            // UDP datagrams that came after a later one.
  std::chrono::nanoseconds jitter{0};    // Of UDP datagrams, as in RFC 3550.
};

// Round trips on the control connection during the test.
struct PerfRtt {
  std::chrono::nanoseconds min{0};
  std::chrono::nanoseconds average{0};
  std::chrono::nanoseconds max{0};
  std::int64_t count = 0;
};

// Without the statistics of a direction that was not tested.
struct PerfResult {
  PerfParams params;
  std::optional<PerfStats> client_sent;
  std::optional<PerfStats> server_received;
  std::optional<PerfStats> server_sent;
  std::optional<PerfStats> client_received;
  std::optional<PerfRtt> rtt;  // Only at the client.
};

// In upstream's format.
nlohmann::ordered_json perf_result_json(const PerfResult& result);

struct PerfProgress {
  std::chrono::nanoseconds elapsed{0};  // Since the test started.
  PerfCount sent;                       // Since the last report.
  PerfCount received;
  std::optional<std::chrono::nanoseconds> rtt;  // The last one.
};

struct PerfTimeouts {
  std::chrono::milliseconds handshake{15'000};  // For each step before the test.
  std::chrono::milliseconds report{15'000};     // For the counts of the other side.
  // The client sends something every 200 ms, and the server answers. Without this, a
  // client that has vanished would keep others from testing.
  std::chrono::milliseconds silence{60'000};
  // After this much of it, another client may take the place of that one. The goodbye of a
  // client that is stopped can get lost.
  std::chrono::milliseconds abandoned{5'000};
};

struct PerfServerOptions {
  PerfLimits limits;
  PerfTimeouts timeouts;
  std::function<void(const std::string& client, const PerfResult&)> on_result;
  std::function<void(const std::string& message)> log;  // About tests that failed.
  // Called for each connection, and for each UDP flow with the client's address. What
  // they return is kept until the end of it.
  std::function<std::shared_ptr<void>(const LwipTcpStream&)> on_open;
  std::function<std::shared_ptr<void>(const Ip6Address&)> on_open_udp;
};

// Takes part in one test at a time, and refuses others while its client is there.
class PerfServer {
 public:
  PerfServer(std::shared_ptr<LwipTcpListener> listener, std::shared_ptr<LwipUdpSocket> socket,
             PerfServerOptions options);
  ~PerfServer();
  PerfServer(const PerfServer&) = delete;
  PerfServer& operator=(const PerfServer&) = delete;

  // Does what is due without waiting. Call from the network event loop.
  void poll();
  // How long the loop may wait for the network until the next call.
  std::chrono::milliseconds next_poll() const;
  bool testing() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

struct PerfClientOptions {
  std::function<std::shared_ptr<LwipTcpStream>()> dial_tcp;  // To kPerfPort.
  std::function<std::shared_ptr<LwipUdpSocket>()> dial_udp;
  // Runs the network for at most this time.
  std::function<void(std::chrono::milliseconds)> pump;
  std::function<void(const PerfProgress&)> on_progress;
  PerfTimeouts timeouts;
};

// Runs one test. Throws if the server refuses it, or if it fails.
PerfResult run_perf_client(const PerfParams& params, const PerfClientOptions& options);

}  // namespace tailcat
