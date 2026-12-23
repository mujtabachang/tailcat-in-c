// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/ip.hpp"
#include "tailcat/protocol.hpp"

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>

namespace tailcat {

// The log of "tailcat serve --log", in upstream's format: one line for each client
// that is let in or refused, and for the start and end of each connection.
class AccessLog {
 public:
  struct Client {
    Key32 key{};
    std::string path;  // "direct:" and an address, or "derp:" and a relay.
  };
  using FindClient = std::function<std::optional<Client>(const Ip6Address&)>;

  // Writes to standard error by default.
  explicit AccessLog(FindClient find_client, std::ostream* out = nullptr);

  void allowed(const Key32& client);
  // Clients retry, so each is written once. After 1024 of them, others are not
  // written, because anyone who has the address could invent more.
  void refused(const Key32& client);
  void refused_connection(std::string_view target);
  // The connection lasts as long as the returned object. That may be longer than
  // the log.
  std::shared_ptr<void> open(const Ip6Address& client, std::string_view target);

 private:
  FindClient find_client_;
  std::ostream* out_;
  std::set<Key32> refused_;
};

}  // namespace tailcat
