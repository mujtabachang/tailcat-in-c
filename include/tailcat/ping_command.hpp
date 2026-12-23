// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <string>
#include <vector>

namespace tailcat {

// "tailcat ping [--until-direct] [--timeout=10s] <tc-address>"
int run_ping_command(const std::vector<std::string>& args, bool verbose,
                     const std::string& key_name);

}  // namespace tailcat
