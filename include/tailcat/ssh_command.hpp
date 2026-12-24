// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

// Runs the system OpenSSH client with Tailcat itself as ProxyCommand.
// On POSIX this replaces the current process; on Windows it waits for ssh.exe
// and returns its exit code. Refuses a server whose address is in public DNS if everybody
// can log in there, unless told to skip that check.
int run_ssh_command(const std::vector<std::string>& args, bool verbose,
                    std::string_view key_name = {});

// Runs the system scp client with Tailcat itself as ProxyCommand. At least
// one operand must be remote, and all remote ones must name the same address or
// DNS name.
int run_scp_command(const std::vector<std::string>& args, bool verbose,
                    std::string_view key_name = {});

// Exposed for hermetic tests and for scp/cp command construction.
std::string ssh_proxy_command(std::string_view executable,
                              std::string_view address,
                              std::string_view port,
                              bool verbose,
                              std::string_view key_name = {});
// The port argument of "ssh" and "cp" as "tailcat <address>" takes it: a port, or an
// IP:port that the server reaches as an exit node. A bare IP means its port 22.
std::string parse_ssh_port(std::string_view text);

std::string ssh_destination_host(std::string_view address);

}  // namespace tailcat
