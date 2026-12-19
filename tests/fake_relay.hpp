// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/crypto.hpp"
#include "tailcat/derp.hpp"
#include "tailcat/host_tcp.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace tailcat::test {

inline void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

// The relay's side of one DERP connection.
class RelayConnection {
 public:
  explicit RelayConnection(HostTcpStream& stream) : stream_(stream) {}

  std::vector<std::uint8_t> take(std::size_t size) {
    while (buffer_.size() - offset_ < size) {
      if (offset_ > 1024U * 1024U) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset_));
        offset_ = 0U;
      }
      const auto chunk = stream_.read_some(64U * 1024U);
      require(!chunk.empty(), "client closed the relay connection early");
      buffer_.insert(buffer_.end(), chunk.begin(), chunk.end());
    }
    const auto begin = buffer_.begin() + static_cast<std::ptrdiff_t>(offset_);
    offset_ += size;
    return {begin, begin + static_cast<std::ptrdiff_t>(size)};
  }

  DerpFrame frame() {
    auto bytes = take(5U);
    const auto length = (static_cast<std::size_t>(bytes[1]) << 24U) |
                        (static_cast<std::size_t>(bytes[2]) << 16U) |
                        (static_cast<std::size_t>(bytes[3]) << 8U) |
                        static_cast<std::size_t>(bytes[4]);
    return {static_cast<DerpFrameType>(bytes[0]), take(length)};
  }

  void send(DerpFrameType type, const std::vector<std::uint8_t>& payload) {
    stream_.write_all(encode_derp_frame(type, payload));
  }

  // Accept a client the way a real relay does.
  void handshake(const NodeKeyPair& relay_key, const Key32& client_key) {
    std::string request;
    while (request.find("\r\n\r\n") == std::string::npos) {
      request.push_back(static_cast<char>(take(1U)[0]));
    }
    const std::string magic = "DERP\xf0\x9f\x94\x91";
    std::vector<std::uint8_t> greeting(magic.begin(), magic.end());
    greeting.insert(greeting.end(), relay_key.public_key.begin(), relay_key.public_key.end());
    send(DerpFrameType::ServerKey, greeting);
    require(this->frame().type == DerpFrameType::ClientInfo, "expected ClientInfo");
    const std::string info = "{\"version\":2}";
    send(DerpFrameType::ServerInfo,
         nacl_box_seal(relay_key.private_key, client_key,
                       std::vector<std::uint8_t>(info.begin(), info.end())));
  }

 private:
  HostTcpStream& stream_;
  std::vector<std::uint8_t> buffer_;
  std::size_t offset_ = 0U;
};

}  // namespace tailcat::test
