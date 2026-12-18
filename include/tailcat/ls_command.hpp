// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tailcat {

// Lists files on a Tailcat server over SFTP, without an ssh or sftp binary.
int run_ls_command(const std::vector<std::string>& args, bool verbose,
                   std::string_view key_name = {});

// Splits "<address>[:path]". A missing or empty path becomes ".".
std::pair<std::string, std::string> split_ls_target(std::string_view target);

// Replaces control characters, so that a server cannot send terminal escape
// sequences in file names.
std::string printable_file_name(std::string_view name);

}  // namespace tailcat
