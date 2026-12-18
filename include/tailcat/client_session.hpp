// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/protocol.hpp"

#include <string>

namespace tailcat {

// The identity a client command runs with: the named key, else the saved
// "client-default" key, else a fresh one.
NodeKeyPair runtime_identity(const std::string& key_name);

// The DERP region named by an address, fetching the DERP map if the address
// does not embed it.
DerpRegion resolve_region(const ConnInfo& info);

}  // namespace tailcat
