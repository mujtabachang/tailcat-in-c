// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <chrono>
#include <string>
#include <string_view>

namespace tailcat {

// Durations as Go writes them: "1.5s", "2m30s", "640µs".
std::string duration_text(std::chrono::microseconds duration);
// Throws std::invalid_argument if the text is not one, or is negative.
std::chrono::microseconds parse_duration(std::string_view text);

}  // namespace tailcat
