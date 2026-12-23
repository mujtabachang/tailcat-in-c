// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/duration.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

// count / unit, without zeros at the end.
std::string decimal(std::int64_t count, std::int64_t unit) {
  auto out = std::to_string(count / unit);
  if (count % unit == 0) return out;
  auto digits = std::to_string(unit + count % unit).substr(1U);
  digits.erase(digits.find_last_not_of('0') + 1U);
  return out + '.' + digits;
}

}  // namespace

std::string duration_text(std::chrono::microseconds duration) {
  constexpr std::int64_t second = 1'000'000;
  const auto count = duration.count();
  if (count < 0) return "-" + duration_text(-duration);
  if (count == 0) return "0s";
  if (count < 1000) return std::to_string(count) + "µs";
  if (count < second) return decimal(count, 1000) + "ms";
  const auto minutes = count / second / 60;
  std::string out;
  if (minutes >= 60) out += std::to_string(minutes / 60) + 'h';
  if (minutes > 0) out += std::to_string(minutes % 60) + 'm';
  return out + decimal(count % (60 * second), second) + 's';
}

std::chrono::microseconds parse_duration(std::string_view text) {
  constexpr std::array<std::pair<std::string_view, double>, 8> units{{
      {"ns", 1e-3}, {"us", 1.0}, {"µs", 1.0}, {"μs", 1.0},
      {"ms", 1e3}, {"s", 1e6}, {"m", 60e6}, {"h", 3600e6}}};
  const auto invalid = [&] {
    return std::invalid_argument("invalid duration: " + std::string(text) +
                                 " (examples: 10s, 1m30s, 500ms)");
  };
  if (text == "0") return {};
  if (text.empty()) throw invalid();
  double total = 0.0;
  auto rest = text;
  while (!rest.empty()) {
    const auto number_size = std::min(rest.find_first_not_of("0123456789."), rest.size());
    const std::string number(rest.substr(0U, number_size));
    rest.remove_prefix(number_size);
    const auto unit_size = std::min(rest.find_first_of("0123456789."), rest.size());
    const auto unit = std::find_if(units.begin(), units.end(), [&](const auto& it) {
      return it.first == rest.substr(0U, unit_size);
    });
    if (unit == units.end() || number.empty() || number.size() > 15U || number == "." ||
        std::count(number.begin(), number.end(), '.') > 1) {
      throw invalid();
    }
    total += std::stod(number) * unit->second;
    rest.remove_prefix(unit_size);
  }
  if (total > 1e15) throw invalid();  // More than thirty years.
  return std::chrono::microseconds(static_cast<std::int64_t>(total));
}

}  // namespace tailcat
