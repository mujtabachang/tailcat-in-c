// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

// A QR code (ISO/IEC 18004) for a text of up to 2331 bytes. Like upstream's, it can
// still be read with about 15% of it damaged (level M).
class QrCode {
 public:
  // The mask is one of eight patterns, normally the one that is easiest to scan.
  explicit QrCode(std::string_view text, std::optional<int> mask = std::nullopt);

  int size() const noexcept { return size_; }
  bool dark(int x, int y) const { return dark_[index(x, y)]; }

  // The code and the empty border that it needs, for a terminal with bright text on
  // a dark background; today's scanners also read the inverse. Each line has two
  // rows in half blocks, or one row in ASCII.
  std::string text(bool ascii = false) const;

 private:
  std::size_t index(int x, int y) const {
    return static_cast<std::size_t>(y) * static_cast<std::size_t>(size_) +
           static_cast<std::size_t>(x);
  }
  void set(int x, int y, bool dark);  // Part of the frame, not of the data.
  void draw_frame(int version);
  void draw_format(int mask);
  void draw_data(const std::vector<unsigned char>& codewords);
  void apply_mask(int mask);
  long penalty() const;

  int size_ = 0;
  std::vector<bool> dark_;
  std::vector<bool> frame_;
};

}  // namespace tailcat
