// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

// The value of "NAME VALUE" or "NAME=VALUE" at args[i], if that is there. Moves i to
// the last argument that belongs to it.
inline std::optional<std::string> take_option(const std::vector<std::string>& args,
                                              std::size_t& i, std::string_view name) {
  const std::string_view arg = args[i];
  std::optional<std::string> value;
  if (arg == name) {
    if (i + 1U < args.size()) value = args[++i];
  } else if (arg.size() > name.size() && arg.starts_with(name) && arg[name.size()] == '=') {
    value = arg.substr(name.size() + 1U);
  } else {
    return std::nullopt;
  }
  if (!value || value->empty()) throw std::invalid_argument(std::string(name) + " requires a value");
  return value;
}

// The value of "NAME", "NAME=true" or "NAME=false", if arg is that.
inline std::optional<bool> take_switch(std::string_view arg, std::string_view name) {
  if (!arg.starts_with(name)) return std::nullopt;
  arg.remove_prefix(name.size());
  if (arg.empty() || arg == "=true") return true;
  if (arg == "=false") return false;
  if (arg.front() != '=') return std::nullopt;
  throw std::invalid_argument(std::string(name) + " takes only true or false");
}

}  // namespace tailcat
