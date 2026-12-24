// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/data_plane.hpp"
#include "tailcat/direct_transport.hpp"
#include "tailcat/protocol.hpp"

#include <chrono>
#include <optional>
#include <string>

namespace tailcat {

// Runs the network until the time has come.
void run_until(TailcatClientDataPlane& data, std::chrono::steady_clock::time_point end);

// Measures the way to the server once, and also helps to find a direct one. Waits for the
// answer until the time has come.
std::optional<DirectTransport::PingAnswer> ping_server(TailcatClientDataPlane& data,
                                                       DirectTransport& paths, const Key32& server,
                                                       std::chrono::steady_clock::time_point end);

// "1.23.4.5:678" for a direct path, or "DERP(region)".
std::string path_text(const DirectTransport::PingAnswer& answer, const DerpRegion& region);

// A delay to 10 microseconds, as upstream shows it.
std::string delay_text(std::chrono::nanoseconds delay);

}  // namespace tailcat
