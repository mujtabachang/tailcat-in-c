// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/ping_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/derp_http.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/duration.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/protocol.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

void receive_until(TailcatClientDataPlane& data, Clock::time_point end) {
  const auto left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now());
  (void)data.pump_for(std::clamp<std::chrono::milliseconds>(left, 0ms, 20ms));
}

std::string text_of(std::chrono::microseconds delay) {
  constexpr std::int64_t step = 10;
  return duration_text(std::chrono::microseconds((delay.count() + step / 2) / step * step));
}

}  // namespace

int run_ping_command(const std::vector<std::string>& args, bool verbose,
                     const std::string& key_name) {
  bool until_direct = false;
  std::chrono::microseconds timeout = 10s;
  std::string address;
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (const auto value = take_switch(args[i], "--until-direct")) {
      until_direct = *value;
    } else if (const auto text = take_option(args, i, "--timeout")) {
      timeout = parse_duration(*text);
    } else if (args[i].starts_with('-')) {
      throw std::invalid_argument("unsupported ping option: " + args[i]);
    } else if (!address.empty()) {
      throw std::invalid_argument("ping takes one <tc-address-or-dns-name>");
    } else {
      address = args[i];
    }
  }
  if (address.empty()) throw std::invalid_argument("ping requires one <tc-address-or-dns-name>");
  const auto deadline = Clock::now() + timeout;

  const auto resolved = resolve_tailcat_address_argument(address);
  auto info = parse_tailcat_addr(resolved.address);
  const auto region = resolve_region(info);
  const auto node = primary_derp_node(region);
  if (verbose) {
    if (resolved.via_dns) {
      std::cerr << "# resolved " << resolved.dns_name << " via tailcat= TXT\n";
    }
    std::cerr << "# DERP relay " << node.host_name << '\n';
  }
  const auto relay_text =
      "DERP(" +
      (region.region_code.empty() ? std::to_string(region.region_id) : region.region_code) + ")";

  const auto identity = runtime_identity(key_name);
  DerpHttpClient derp(node, identity, "tailcat");
  derp.connect();
  DirectTransport paths(derp, identity, direct_options(node, verbose));
  const auto server = info.server_public;
  TailcatClientDataPlane data(paths, identity, std::move(info));
  const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
  // Servers of our releases up to 0.2.0-beta.4 do not answer the pings below.
  std::optional<std::chrono::microseconds> greeting =
      data.connect(std::max<std::chrono::milliseconds>(left, 1ms));

  for (;;) {
    const auto start = Clock::now();
    data.nudge();
    paths.start_ping(server);
    auto answer = paths.take_ping_answer();
    while (!answer && Clock::now() < std::min(deadline, start + 1s)) {
      receive_until(data, std::min(deadline, start + 1s));
      answer = paths.take_ping_answer();
    }
    if (!answer && greeting) answer = {std::nullopt, *greeting};
    greeting.reset();
    if (answer) {
      std::cout << "pong in " << text_of(answer->delay) << " via "
                << (answer->endpoint ? host_udp_endpoint_text(*answer->endpoint) : relay_text)
                << std::endl;
      if (answer->endpoint || !until_direct) return 0;
    }
    if (deadline - Clock::now() < 500ms) {
      throw std::runtime_error(until_direct ? "no direct path to the server after " +
                                                  duration_text(timeout)
                                            : "no answer after " + duration_text(timeout));
    }
    while (Clock::now() < start + 1s) receive_until(data, start + 1s);
  }
}

}  // namespace tailcat
