// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/access_log.hpp"

#include "tailcat/duration.hpp"
#include "tailcat/saved_key.hpp"

#include <chrono>
#include <cstddef>
#include <ctime>
#include <exception>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <utility>

namespace tailcat {
namespace {

constexpr std::size_t kMaxRefused = 1024U;

void write_line(std::ostream& out, const std::string& text) {
  const auto now = std::time(nullptr);
  std::tm local{};
#ifdef _WIN32
  (void)localtime_s(&local, &now);
#else
  (void)localtime_r(&now, &local);
#endif
  std::ostringstream line;  // Written at once, because others use the stream too.
  line << std::put_time(&local, "%Y/%m/%d %H:%M:%S ") << text << '\n';
  out << line.str() << std::flush;
}

}  // namespace

AccessLog::AccessLog(FindClient find_client, std::ostream* out)
    : find_client_(std::move(find_client)), out_(out != nullptr ? out : &std::cerr) {}

void AccessLog::allowed(const Key32& client) {
  write_line(*out_, "[peer] allowed key=" + node_public_text(client));
}

void AccessLog::refused(const Key32& client) {
  if (refused_.size() >= kMaxRefused || !refused_.insert(client).second) return;
  write_line(*out_, "[peer] refused key=" + node_public_text(client) + " reason=not-in-allow");
}

void AccessLog::refused_connection(std::string_view target) {
  write_line(*out_, "[conn] refused " + std::string(target));
}

std::shared_ptr<void> AccessLog::open(const Ip6Address& client, std::string_view target) {
  const auto found = find_client_(client);
  const auto who = " peer=" + (found ? node_public_text(found->key) : "unknown") + ' ' +
                   std::string(target);
  write_line(*out_, "[conn] open" + who + " via=" + (found ? found->path : "unknown"));

  struct Connection {
    std::ostream& out;
    std::string who;
    std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    ~Connection() {
      try {
        const auto time = std::chrono::round<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start);
        write_line(out, "[conn] close" + who + " duration=" + duration_text(time));
      } catch (const std::exception&) {
        // Out of memory. The connection must still end.
      }
    }
  };
  return std::shared_ptr<Connection>(new Connection{*out_, who});
}

}  // namespace tailcat
