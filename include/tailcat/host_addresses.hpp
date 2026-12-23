// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/host_udp.hpp"

#include <vector>

namespace tailcat {

// The addresses of this computer that others may reach it at, with port zero.
// Like upstream, this leaves out loopback, link-local and Tailscale addresses,
// and lists at most two IPv6 addresses of each network. Only a computer without
// any other address reports its IPv4 link-local and private IPv6 ones.
std::vector<HostUdpEndpoint> host_addresses();

}  // namespace tailcat
