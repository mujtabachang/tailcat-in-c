// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/perf.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

struct PerfArguments {
  std::string address;
  PerfParams params;
  std::chrono::microseconds timeout{0};  // For finding a direct path.
  bool via_derp = false;
};

PerfArguments parse_perf_arguments(const std::vector<std::string>& args);

// "10M" or "1.5G": a number with a suffix for powers of 1000. Throws
// std::invalid_argument if the text is none.
std::int64_t parse_si_number(std::string_view text);

// The name of a relay in the region that Tailscale shares between everyone, if there is one.
std::optional<std::string> shared_tailscale_relay(const DerpRegion& region);

// Text for people, as upstream writes it.
std::string bytes_text(std::int64_t bytes);
std::string rate_text(std::int64_t bytes, std::chrono::nanoseconds duration);
std::string describe_perf_test(const PerfParams& params);
std::string perf_progress_line(const PerfParams& params, const PerfProgress& progress);
std::vector<std::string> perf_result_lines(const PerfResult& result);
std::string perf_summary(const PerfResult& result);  // One line, for the server.

// "tailcat perf [options] <tc-address>": measures throughput and latency to a server that
// runs "tailcat serve perf".
int run_perf_command(const std::vector<std::string>& args, bool verbose, bool json,
                     const std::string& key_name);

}  // namespace tailcat
