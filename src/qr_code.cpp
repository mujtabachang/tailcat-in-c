// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/qr_code.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

using Bytes = std::vector<unsigned char>;

constexpr int kVersions = 40;
constexpr int kBorder = 4;

// For level M, by version.
constexpr std::array<int, kVersions + 1> kCheckBytesPerBlock = {
    0,  10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
    26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28};
constexpr std::array<int, kVersions + 1> kBlocks = {
    0,  1,  1,  1,  2,  2,  4,  4,  4,  5,  5,  5,  8,  9,  9,  10, 10, 11, 13, 14, 16,
    17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49};

// All bytes of a code, for data and checks.
int total_bytes(int version) {
  int modules = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const int alignments = version / 7 + 2;
    modules -= (25 * alignments - 10) * alignments - 55;
    if (version >= 7) modules -= 36;
  }
  return modules / 8;
}

int data_bytes(int version) {
  const auto v = static_cast<std::size_t>(version);
  return total_bytes(version) - kCheckBytesPerBlock[v] * kBlocks[v];
}

int length_bits(int version) { return version < 10 ? 8 : 16; }

// The smallest version that has room for this many bytes.
int version_for(std::size_t size) {
  for (int version = 1; version <= kVersions; ++version) {
    const auto bits = static_cast<std::size_t>(data_bytes(version)) * 8U;
    if (4U + static_cast<std::size_t>(length_bits(version)) + size * 8U <= bits) return version;
  }
  throw std::length_error("the text is too long for a QR code");
}

Bytes encode_data(std::string_view text, int version) {
  std::vector<bool> bits;
  const auto append = [&](unsigned value, int count) {
    for (int i = count - 1; i >= 0; --i) bits.push_back(((value >> i) & 1U) != 0U);
  };
  append(0b0100U, 4);  // Bytes.
  append(static_cast<unsigned>(text.size()), length_bits(version));
  for (const char c : text) append(static_cast<unsigned char>(c), 8);
  const auto capacity = static_cast<std::size_t>(data_bytes(version)) * 8U;
  append(0U, static_cast<int>(std::min<std::size_t>(4U, capacity - bits.size())));
  while (bits.size() % 8U != 0U) bits.push_back(false);
  for (unsigned pad = 0xecU; bits.size() < capacity; pad ^= 0xecU ^ 0x11U) append(pad, 8);

  Bytes out(bits.size() / 8U);
  for (std::size_t i = 0; i < bits.size(); ++i) {
    if (bits[i]) out[i / 8U] = static_cast<unsigned char>(out[i / 8U] | (0x80U >> (i % 8U)));
  }
  return out;
}

// In the field with 256 elements that QR codes use.
unsigned char multiply(unsigned a, unsigned b) {
  unsigned out = 0U;
  for (int i = 7; i >= 0; --i) {
    out = (out << 1U) ^ ((out >> 7U) * 0x11dU);
    out ^= ((b >> i) & 1U) * a;
  }
  return static_cast<unsigned char>(out);
}

// The polynomial with the roots 1, 2, 4 and so on, without its first coefficient.
Bytes check_polynomial(std::size_t degree) {
  Bytes out(degree, 0U);
  out.back() = 1U;
  unsigned char root = 1U;
  for (std::size_t i = 0; i < degree; ++i) {
    for (std::size_t j = 0; j < degree; ++j) {
      out[j] = multiply(out[j], root);
      if (j + 1U < degree) out[j] = static_cast<unsigned char>(out[j] ^ out[j + 1U]);
    }
    root = multiply(root, 2U);
  }
  return out;
}

Bytes check_bytes(const Bytes& data, const Bytes& polynomial) {
  Bytes out(polynomial.size(), 0U);
  for (const auto byte : data) {
    const unsigned factor = byte ^ out.front();
    out.erase(out.begin());
    out.push_back(0U);
    for (std::size_t i = 0; i < out.size(); ++i) {
      out[i] = static_cast<unsigned char>(out[i] ^ multiply(polynomial[i], factor));
    }
  }
  return out;
}

// Splits the data into blocks with checks of their own, and mixes the blocks, so
// that damage in one place is spread over all of them.
Bytes add_checks(const Bytes& data, int version) {
  const auto blocks = static_cast<std::size_t>(kBlocks[static_cast<std::size_t>(version)]);
  const auto polynomial = check_polynomial(
      static_cast<std::size_t>(kCheckBytesPerBlock[static_cast<std::size_t>(version)]));
  const auto short_size = data.size() / blocks;
  const auto short_blocks = blocks - data.size() % blocks;  // The others have one more.
  std::vector<Bytes> parts;
  std::vector<Bytes> checks;
  auto next = data.begin();
  for (std::size_t i = 0; i < blocks; ++i) {
    const auto end = next + static_cast<std::ptrdiff_t>(short_size + (i < short_blocks ? 0U : 1U));
    parts.emplace_back(next, end);
    checks.push_back(check_bytes(parts.back(), polynomial));
    next = end;
  }
  Bytes out;
  for (const auto* group : {&parts, &checks}) {
    for (std::size_t i = 0; i < group->back().size(); ++i) {
      for (const auto& part : *group) {
        if (i < part.size()) out.push_back(part[i]);
      }
    }
  }
  return out;
}

bool masked(int mask, int x, int y) {
  switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (x / 3 + y / 2) % 2 == 0;
    case 5: return x * y % 2 + x * y % 3 == 0;
    case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
    default: return ((x + y) % 2 + x * y % 3) % 2 == 0;
  }
}

}  // namespace

QrCode::QrCode(std::string_view text, std::optional<int> mask) {
  if (mask && (*mask < 0 || *mask > 7)) throw std::invalid_argument("invalid QR code mask");
  const int version = version_for(text.size());
  size_ = version * 4 + 17;
  const auto modules = static_cast<std::size_t>(size_) * static_cast<std::size_t>(size_);
  dark_.assign(modules, false);
  frame_.assign(modules, false);
  draw_frame(version);
  draw_data(add_checks(encode_data(text, version), version));

  if (!mask) {
    long best = 0;
    for (int candidate = 0; candidate < 8; ++candidate) {
      apply_mask(candidate);
      draw_format(candidate);
      const auto points = penalty();
      if (!mask || points < best) {
        mask = candidate;
        best = points;
      }
      apply_mask(candidate);  // Twice is the same as never.
    }
  }
  apply_mask(*mask);
  draw_format(*mask);
}

void QrCode::set(int x, int y, bool dark) {
  dark_[index(x, y)] = dark;
  frame_[index(x, y)] = true;
}

void QrCode::draw_frame(int version) {
  for (int i = 0; i < size_; ++i) {
    set(6, i, i % 2 == 0);
    set(i, 6, i % 2 == 0);
  }
  // The large squares in three corners.
  for (const auto& [cx, cy] : {std::pair{3, 3}, {size_ - 4, 3}, {3, size_ - 4}}) {
    for (int dy = -4; dy <= 4; ++dy) {
      for (int dx = -4; dx <= 4; ++dx) {
        const int x = cx + dx;
        const int y = cy + dy;
        const int ring = std::max(std::abs(dx), std::abs(dy));
        if (x >= 0 && x < size_ && y >= 0 && y < size_) set(x, y, ring != 2 && ring != 4);
      }
    }
  }
  // The small squares in between.
  if (version >= 2) {
    const int count = version / 7 + 2;
    const int step = (version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
    std::vector<int> centers{6};
    for (int i = count - 2; i >= 0; --i) centers.push_back(size_ - 7 - i * step);
    for (const int cx : centers) {
      for (const int cy : centers) {
        const bool corner = (cx == 6 && cy == 6) || (cx == 6 && cy == size_ - 7) ||
                            (cx == size_ - 7 && cy == 6);
        for (int dy = -2; dy <= 2 && !corner; ++dy) {
          for (int dx = -2; dx <= 2; ++dx) {
            set(cx + dx, cy + dy, std::max(std::abs(dx), std::abs(dy)) != 1);
          }
        }
      }
    }
  }
  if (version >= 7) {
    unsigned rest = static_cast<unsigned>(version);
    for (int i = 0; i < 12; ++i) rest = (rest << 1U) ^ ((rest >> 11U) * 0x1f25U);
    const unsigned bits = (static_cast<unsigned>(version) << 12U) | rest;
    for (int i = 0; i < 18; ++i) {
      const bool dark = ((bits >> i) & 1U) != 0U;
      set(size_ - 11 + i % 3, i / 3, dark);
      set(i / 3, size_ - 11 + i % 3, dark);
    }
  }
  draw_format(0);  // Reserves its place.
}

void QrCode::draw_format(int mask) {
  const auto data = static_cast<unsigned>(mask);  // Level M is zero.
  unsigned rest = data;
  for (int i = 0; i < 10; ++i) rest = (rest << 1U) ^ ((rest >> 9U) * 0x537U);
  const unsigned bits = ((data << 10U) | rest) ^ 0x5412U;
  for (int i = 0; i < 15; ++i) {
    const bool dark = ((bits >> i) & 1U) != 0U;
    // Around the square at the top left, without the dotted lines.
    if (i < 8) {
      set(8, i < 6 ? i : i + 1, dark);
    } else {
      set(i == 8 ? 7 : 14 - i, 8, dark);
    }
    // And again next to the other two.
    if (i < 8) {
      set(size_ - 1 - i, 8, dark);
    } else {
      set(8, size_ - 15 + i, dark);
    }
  }
  set(8, size_ - 8, true);
}

// In columns two wide, from the right, alternately up and down.
void QrCode::draw_data(const Bytes& codewords) {
  std::size_t bit = 0U;
  bool up = true;
  for (int right = size_ - 1; right >= 1; right -= 2) {
    if (right == 6) right = 5;
    for (int i = 0; i < size_; ++i) {
      for (int x = right; x > right - 2; --x) {
        const int y = up ? size_ - 1 - i : i;
        if (frame_[index(x, y)] || bit >= codewords.size() * 8U) continue;
        dark_[index(x, y)] = ((codewords[bit / 8U] >> (7U - bit % 8U)) & 1U) != 0U;
        ++bit;
      }
    }
    up = !up;
  }
}

void QrCode::apply_mask(int mask) {
  for (int y = 0; y < size_; ++y) {
    for (int x = 0; x < size_; ++x) {
      if (!frame_[index(x, y)] && masked(mask, x, y)) dark_[index(x, y)] = !dark_[index(x, y)];
    }
  }
}

// How hard the code is to scan, by the rules of the standard.
long QrCode::penalty() const {
  long points = 0;
  long dark_modules = 0;
  for (const bool columns : {false, true}) {
    const auto at = [&](int line, int i) { return columns ? dark(line, i) : dark(i, line); };
    for (int line = 0; line < size_; ++line) {
      int run = 0;
      unsigned last = 0U;  // The latest eleven modules.
      for (int i = 0; i < size_; ++i) {
        run = i > 0 && at(line, i) == at(line, i - 1) ? run + 1 : 1;
        if (run == 5) points += 3;
        if (run > 5) ++points;
        last = ((last << 1U) | (at(line, i) ? 1U : 0U)) & 0x7ffU;
        // Looks like one of the large squares.
        if (i >= 10 && (last == 0b10111010000U || last == 0b00001011101U)) points += 40;
      }
    }
  }
  for (int y = 0; y < size_; ++y) {
    for (int x = 0; x < size_; ++x) {
      if (dark(x, y)) ++dark_modules;
      if (x > 0 && y > 0 && dark(x, y) == dark(x - 1, y) && dark(x, y) == dark(x, y - 1) &&
          dark(x, y) == dark(x - 1, y - 1)) {
        points += 3;
      }
    }
  }
  const long percent = dark_modules * 100 / (static_cast<long>(size_) * size_);
  return points + std::labs(percent - 50) / 5 * 10;
}

std::string QrCode::text(bool ascii) const {
  const auto light = [&](int x, int y) {
    return x < 0 || y < 0 || x >= size_ || y >= size_ || !dark(x, y);
  };
  std::string out;
  for (int y = -kBorder; y < size_ + kBorder; y += ascii ? 1 : 2) {
    for (int x = -kBorder; x < size_ + kBorder; ++x) {
      if (ascii) {
        out += light(x, y) ? "##" : "  ";
        continue;
      }
      const bool upper = light(x, y);
      const bool lower = y + 1 < size_ + kBorder && light(x, y + 1);
      out += upper ? (lower ? "█" : "▀") : (lower ? "▄" : " ");
    }
    out += '\n';
  }
  return out;
}

}  // namespace tailcat
