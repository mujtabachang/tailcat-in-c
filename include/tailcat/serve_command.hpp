// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <string>
#include <vector>

namespace tailcat {

struct ServerOptions {
  bool verbose = false;
  std::string key_name;
  bool json = false;        // Write the address to standard output as JSON.
  std::string serve_list;   // From --serve, instead of arguments.
};

// "tailcat serve [options] [PORTS|SERVICES]... [-- COMMAND]". Without anything to
// serve, it writes what the first client sends to standard output, as "tailcat" alone
// does.
int run_serve_command(const std::vector<std::string>& args, const ServerOptions& options);
// "tailcat recv [--accept-dirs] [serve options] [DIR]" serves DIR as a drop box.
int run_recv_command(const std::vector<std::string>& args, const ServerOptions& options);

}  // namespace tailcat
