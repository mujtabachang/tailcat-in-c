// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

struct SocksListenAddress {
  std::string host;
  std::uint16_t port = 0;
};

// Matches upstream's --listen normalization: a bare port binds localhost, a
// bare address gets an OS-assigned port, and [IPv6]:port is accepted.
SocksListenAddress parse_socks_listen_address(std::string_view value);

struct SocksArguments {
  std::string listen;
  std::string address;               // Of the server, or a DNS name that has it. Can be empty.
  std::vector<std::string> command;  // With the path of the program. Can be empty.
};

// "socks [--listen=ADDRESS] [SERVER] [COMMAND [ARGUMENTS]]". As upstream, a first argument
// that is no tailcat address is a program if there is one, and else a DNS name.
SocksArguments parse_socks_arguments(const std::vector<std::string>& args);

// How programs on this computer reach a proxy that listens there.
std::string socks_proxy_url(const std::string& host, std::uint16_t port);

// Runs a SOCKS5 proxy for TCP CONNECT and UDP ASSOCIATE. "server.tailcat" is the server
// of the arguments, which also reaches other hosts if it is an exit node. Names that are
// tailcat addresses are servers too. With a command, the proxy runs until that ends, and
// the command finds it in the variable all_proxy.
int run_socks_command(const std::vector<std::string>& args, bool verbose,
                      std::string_view key_name = {});

}  // namespace tailcat
