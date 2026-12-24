// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/perf_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/derp_reconnect.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/duration.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/server_ping.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using std::chrono::nanoseconds;
using Clock = std::chrono::steady_clock;

constexpr std::int64_t kTcpLength = 128 * 1024;
// What fits into one packet of the tunnel.
constexpr std::int64_t kMaxUdpPayload = 1232;

template <typename... Arguments>
std::string format(const char* pattern, Arguments... arguments) {
  std::array<char, 256> out{};
  (void)std::snprintf(out.data(), out.size(), pattern, arguments...);
  return out.data();
}

double seconds(nanoseconds duration) { return std::chrono::duration<double>(duration).count(); }

// Three digits and a unit, as in "1.18 GB".
std::string si_text(double value, const char* unit) {
  constexpr std::array<const char*, 5> prefixes{"", "K", "M", "G", "T"};
  std::size_t i = 0U;
  for (; value >= 1000.0 && i + 1U < prefixes.size(); ++i) value /= 1000.0;
  const char* pattern = i == 0U || value >= 100.0 ? "%.0f %s%s"
                        : value >= 10.0          ? "%.1f %s%s"
                                                 : "%.2f %s%s";
  return format(pattern, value, prefixes[i], unit);
}

// In percent.
double lost(const PerfStats& sent, const PerfStats& received) {
  if (sent.total.datagrams == 0) return 0.0;
  return static_cast<double>(sent.total.datagrams - received.total.datagrams) * 100.0 /
         static_cast<double>(sent.total.datagrams);
}

void add_lines(std::vector<std::string>& lines, const std::string& indent, bool udp,
               const std::optional<PerfStats>& sent, const std::optional<PerfStats>& received) {
  if (!sent || !received) return;
  const auto line = [&](const char* what, const PerfStats& stats) {
    return indent + format("%-9s %9s in %6.1fs %13s", what, bytes_text(stats.total.bytes).c_str(),
                           seconds(stats.duration),
                           rate_text(stats.total.bytes, stats.duration).c_str());
  };
  auto first = line("sent", *sent);
  auto second = line("received", *received);
  if (udp) {
    const auto text = [](std::int64_t number) { return std::to_string(number); };
    first += "  " + text(sent->total.datagrams) + " datagrams";
    second += "  " + text(received->total.datagrams) + " datagrams, " +
              text(sent->total.datagrams - received->total.datagrams) + " lost (" +
              format("%.1f%%", lost(*sent, *received)) + "), " + text(received->reordered) +
              " reordered, jitter " + delay_text(received->jitter);
  }
  lines.push_back(std::move(first));
  lines.push_back(std::move(second));
}

std::string text_of(const DirectTransport::PingAnswer& path, const DerpRegion& region) {
  return (path.endpoint ? "direct via " : "relayed via ") + path_text(path, region) + ", rtt " +
         delay_text(path.delay);
}

nlohmann::ordered_json json_of(const DirectTransport::PingAnswer& path, const DerpRegion& region) {
  nlohmann::ordered_json out{{"direct", path.endpoint.has_value()}};
  if (path.endpoint) {
    out["endpoint"] = host_udp_endpoint_text(*path.endpoint);
  } else {
    out["derpRegion"] =
        region.region_code.empty() ? std::to_string(region.region_id) : region.region_code;
  }
  out["rtt"] = nanoseconds(path.delay).count();
  return out;
}

// Ctrl-C ends the test at the server too, so that it is free for the next one.
volatile std::sig_atomic_t g_interrupted = 0;
extern "C" void interrupted(int) { g_interrupted = 1; }

void check_interrupted() {
  if (g_interrupted != 0) throw std::runtime_error("perf: interrupted");
}

}  // namespace

PerfArguments parse_perf_arguments(const std::vector<std::string>& args) {
  PerfArguments out;
  auto& params = out.params;
  params.duration = 10s;
  params.interval = 1s;
  out.timeout = 10s;
  bool reverse = false;
  bool both = false;
  std::optional<std::int64_t> bitrate;
  const auto whole = [](const std::string& text, const char* option) {
    std::int64_t number = -1;
    try {
      if (text.find_first_not_of("0123456789") == std::string::npos) number = std::stoll(text);
    } catch (const std::out_of_range&) {
      // Reported below.
    }
    if (number < 0) throw std::invalid_argument("invalid " + std::string(option) + " value: " + text);
    return number;
  };
  const auto amount = [](const std::string& text, const char* option, std::int64_t smallest) {
    try {
      const auto number = parse_si_number(text);
      if (number >= smallest) return number;
    } catch (const std::invalid_argument&) {
      // Reported below.
    }
    throw std::invalid_argument("invalid " + std::string(option) + " value: " + text +
                                " (examples: 500K, 10M, 1.5G)");
  };
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (const auto udp = take_switch(args[i], "--udp")) {
      params.udp = *udp;
    } else if (const auto on = take_switch(args[i], "--reverse")) {
      reverse = *on;
    } else if (const auto bidir = take_switch(args[i], "--bidir")) {
      both = *bidir;
    } else if (const auto relayed = take_switch(args[i], "--via-derp")) {
      out.via_derp = *relayed;
    } else if (const auto time = take_option(args, i, "--time")) {
      params.duration = parse_duration(*time);
    } else if (const auto bytes = take_option(args, i, "--bytes")) {
      params.bytes = amount(*bytes, "--bytes", 1);
    } else if (const auto rate = take_option(args, i, "--bitrate")) {
      bitrate = amount(*rate, "--bitrate", 0);
    } else if (const auto parallel = take_option(args, i, "--parallel")) {
      params.streams = whole(*parallel, "--parallel");
    } else if (const auto length = take_option(args, i, "--length")) {
      params.length = whole(*length, "--length");
    } else if (const auto interval = take_option(args, i, "--interval")) {
      params.interval = parse_duration(*interval);
    } else if (const auto timeout = take_option(args, i, "--timeout")) {
      out.timeout = parse_duration(*timeout);
    } else if (args[i].starts_with('-')) {
      throw std::invalid_argument("unsupported perf option: " + args[i]);
    } else if (!out.address.empty()) {
      throw std::invalid_argument("perf takes one <tc-address-or-dns-name>");
    } else {
      out.address = args[i];
    }
  }
  if (out.address.empty()) throw std::invalid_argument("perf requires one <tc-address-or-dns-name>");
  if (reverse && both) throw std::invalid_argument("--reverse and --bidir exclude each other");
  if (reverse) params.direction = PerfDirection::kDown;
  if (both) params.direction = PerfDirection::kBoth;
  if (params.bytes > 0) params.duration = 0ns;
  if (params.length == 0) params.length = params.udp ? kMaxUdpPayload : kTcpLength;
  params.bitrate = bitrate.value_or(params.udp ? 1'000'000 : 0);
  check_perf_params(params);
  return out;
}

std::int64_t parse_si_number(std::string_view text) {
  const auto invalid = std::invalid_argument("not a number: " + std::string(text));
  double factor = 1.0;
  if (!text.empty()) {
    switch (text.back()) {
      case 'k': case 'K': factor = 1e3; break;
      case 'm': case 'M': factor = 1e6; break;
      case 'g': case 'G': factor = 1e9; break;
      default: break;
    }
    if (factor != 1.0) text.remove_suffix(1U);
  }
  if (text.empty() || text.find_first_not_of("0123456789.") != std::string_view::npos) {
    throw invalid;
  }
  double number = 0.0;
  try {
    std::size_t used = 0U;
    number = std::stod(std::string(text), &used) * factor;
    if (used != text.size()) throw invalid;
  } catch (const std::out_of_range&) {
    throw invalid;
  }
  if (number >= 9.2e18) throw invalid;
  return static_cast<std::int64_t>(number);
}

std::optional<std::string> shared_tailscale_relay(const DerpRegion& region) {
  for (const auto& node : region.nodes) {
    auto name = node.host_name;
    if (name.ends_with('.')) name.pop_back();
    std::transform(name.begin(), name.end(), name.begin(),
                   [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    if (name.ends_with(".ipn.dev") || name.ends_with(".tailscale.com")) return node.host_name;
  }
  return std::nullopt;
}

std::string bytes_text(std::int64_t bytes) { return si_text(static_cast<double>(bytes), "B"); }

std::string rate_text(std::int64_t bytes, nanoseconds duration) {
  if (duration <= 0ns) return "-";
  return si_text(static_cast<double>(bytes) * 8.0 / seconds(duration), "bit/s");
}

std::string describe_perf_test(const PerfParams& params) {
  std::string out = params.udp ? "UDP, " : "TCP, ";
  switch (params.direction) {
    case PerfDirection::kUp: out += "client -> server"; break;
    case PerfDirection::kDown: out += "server -> client"; break;
    case PerfDirection::kBoth: out += "both directions"; break;
  }
  out += ", " + std::to_string(params.streams) + (params.streams == 1 ? " stream, " : " streams, ");
  out += params.bytes > 0
             ? bytes_text(params.bytes) + " per stream"
             : duration_text(std::chrono::duration_cast<std::chrono::microseconds>(params.duration));
  if (params.bitrate > 0) {
    out += ", " + si_text(static_cast<double>(params.bitrate), "bit/s") + " per stream";
  }
  return out;
}

std::string perf_progress_line(const PerfParams& params, const PerfProgress& progress) {
  auto out = format("[%6.1fs]", seconds(progress.elapsed));
  const auto add = [&](const char* what, const PerfCount& count) {
    out += format("  %s %9s %13s", what, bytes_text(count.bytes).c_str(),
                  rate_text(count.bytes, params.interval).c_str());
  };
  if (params.direction != PerfDirection::kDown) add("sent", progress.sent);
  if (params.direction != PerfDirection::kUp) add("received", progress.received);
  if (progress.rtt) out += "  rtt " + delay_text(*progress.rtt);
  return out;
}

std::vector<std::string> perf_result_lines(const PerfResult& result) {
  std::vector<std::string> out;
  const bool udp = result.params.udp;
  const bool both = result.params.direction == PerfDirection::kBoth;
  const std::string indent = both ? "  " : "";
  if (both) out.emplace_back("client -> server:");
  add_lines(out, indent, udp, result.client_sent, result.server_received);
  if (both) out.emplace_back("server -> client:");
  add_lines(out, indent, udp, result.server_sent, result.client_received);
  if (result.rtt) {
    out.push_back("rtt under load  min " + delay_text(result.rtt->min) + "  avg " +
                  delay_text(result.rtt->average) + "  max " + delay_text(result.rtt->max) + "  (" +
                  std::to_string(result.rtt->count) + " samples)");
  }
  return out;
}

std::string perf_summary(const PerfResult& result) {
  const auto rate = [&](const char* direction, const std::optional<PerfStats>& sent,
                        const std::optional<PerfStats>& received) {
    std::string out = direction;
    if (!received) return out + '?';
    out += rate_text(received->total.bytes, received->duration);
    if (result.params.udp && sent && sent->total.datagrams > 0) {
      out += format(" (%.1f%% lost)", lost(*sent, *received));
    }
    return out;
  };
  std::string out = result.params.udp ? "UDP " : "TCP ";
  if (result.params.direction != PerfDirection::kDown) {
    out += rate("client -> server ", result.client_sent, result.server_received);
  }
  if (result.params.direction == PerfDirection::kBoth) out += ", ";
  if (result.params.direction != PerfDirection::kUp) {
    out += rate("server -> client ", result.server_sent, result.client_received);
  }
  return out;
}

int run_perf_command(const std::vector<std::string>& args, bool verbose, bool json,
                     const std::string& key_name) {
  const auto arguments = parse_perf_arguments(args);
  const auto& params = arguments.params;
  const auto deadline = Clock::now() + arguments.timeout;
  (void)std::signal(SIGINT, interrupted);
  (void)std::signal(SIGTERM, interrupted);

  const auto resolved = resolve_tailcat_address_argument(arguments.address);
  auto info = parse_tailcat_addr(resolved.address);
  const auto region = resolve_region(info);
  const auto node = primary_derp_node(region);
  if (verbose) {
    if (resolved.via_dns) std::cerr << "# resolved " << resolved.dns_name << " via tailcat= TXT\n";
    std::cerr << "# DERP relay " << node.host_name << '\n';
  }
  const auto identity = runtime_identity(key_name);
  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  ReconnectingDerpTransport relay(derp, log_relay_change);
  DirectTransport paths(relay, identity, direct_options(node, verbose));
  const auto server = info.server_public;
  TailcatClientDataPlane data(paths, identity, std::move(info));
  std::optional<DirectTransport::PingAnswer> before{
      {std::nullopt, data.connect(std::max<std::chrono::milliseconds>(
                         std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()),
                         1ms))}};

  // The pings also help to find a direct path.
  for (;;) {
    const auto start = Clock::now();
    if (auto answer = ping_server(data, paths, server, std::min(deadline, start + 1s))) {
      before = answer;
    }
    check_interrupted();
    if (before->endpoint || deadline - Clock::now() < 500ms) break;
    run_until(data, start + 1s);
  }
  std::cerr << "# path: " << text_of(*before, region) << std::endl;
  if (!before->endpoint) {
    if (!arguments.via_derp) {
      throw std::runtime_error(
          "perf: no direct path to the server after " + duration_text(arguments.timeout) +
          "; refusing to run a throughput test through a DERP relay (--via-derp allows it, for a "
          "relay you run yourself)");
    }
    if (const auto name = shared_tailscale_relay(region)) {
      throw std::runtime_error(
          "perf: refusing to run a throughput test through Tailscale's shared DERP relay " + *name +
          "; --via-derp is only for relays you run yourself");
    }
  }
  if (params.udp && params.length > kMaxUdpPayload) {
    std::cerr << "# ⚠️ WARNING: " << params.length << "-byte datagrams exceed the "
              << kMaxUdpPayload << " bytes that fit into a packet of the tunnel, and may not arrive\n";
  }

  PerfClientOptions options;
  options.dial_tcp = [&] { return data.dial(kPerfPort); };
  options.dial_udp = [&] { return data.dial_udp(kPerfPort); };
  options.pump = [&](std::chrono::milliseconds timeout) {
    check_interrupted();
    for (int i = 0; i < kPerfPacketsPerTurn && data.pump_for(timeout); ++i) timeout = 0ms;
  };
  if (!json) {
    std::cout << describe_perf_test(params) << std::endl;
    options.on_progress = [&](const PerfProgress& progress) {
      std::cout << perf_progress_line(params, progress) << std::endl;
    };
  }
  PerfResult result;
  try {
    result = run_perf_client(params, options);
  } catch (const std::exception& e) {
    check_interrupted();
    throw std::runtime_error(std::string("perf: ") + e.what());
  }

  // Results from two different paths are hard to understand without knowing of it.
  const auto after = ping_server(data, paths, server, Clock::now() + 3s);
  if (json) {
    nlohmann::ordered_json out{{"path", json_of(*before, region)}};
    if (after) out["pathAfter"] = json_of(*after, region);
    out.update(perf_result_json(result));
    std::cout << out.dump(1, '\t') << std::endl;
    return 0;
  }
  for (const auto& line : perf_result_lines(result)) std::cout << line << '\n';
  std::cout << std::flush;
  if (after && after->endpoint.has_value() != before->endpoint.has_value()) {
    std::cerr << "# path changed during the test, now: " << text_of(*after, region) << '\n';
  }
  return 0;
}

}  // namespace tailcat
