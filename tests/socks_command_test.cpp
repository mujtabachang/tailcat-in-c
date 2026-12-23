// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/command_process.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/socks_command.hpp"

#include <cassert>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect(std::string input, std::string host, std::uint16_t port) {
  const auto got = tailcat::parse_socks_listen_address(input);
  assert(got.host == host);
  assert(got.port == port);
}

}  // namespace

int main() {
  expect("1234", "127.0.0.1", 1234U);
  expect(":1234", "", 1234U);
  expect("127.0.0.1", "127.0.0.1", 0U);
  expect("[2001:db8::1]", "2001:db8::1", 0U);
  expect("[2001:db8::1]:1080", "2001:db8::1", 1080U);
  expect("2001:db8::1", "2001:db8::1", 0U);
  expect("foo", "foo", 0U);

  bool bad_port = false;
  try {
    (void)tailcat::parse_socks_listen_address("127.0.0.1:99999");
  } catch (const std::invalid_argument&) {
    bad_port = true;
  }
  assert(bad_port);

  bool bad_brackets = false;
  try {
    (void)tailcat::parse_socks_listen_address("[2001:db8::1");
  } catch (const std::invalid_argument&) {
    bad_brackets = true;
  }
  assert(bad_brackets);

  assert(tailcat::socks_proxy_url("127.0.0.1", 1080U) == "socks5h://127.0.0.1:1080");
  assert(tailcat::socks_proxy_url("", 1080U) == "socks5h://127.0.0.1:1080");
  assert(tailcat::socks_proxy_url("::", 1080U) == "socks5h://[::1]:1080");

  tailcat::ConnInfo info;
  info.server_public.fill(7U);
  info.region_id = 1;
  const auto server = tailcat::encode_tailcat_addr(info);
#ifdef _WIN32
  const std::string program = "cmd";
#else
  const std::string program = "sh";
#endif
  using Args = std::vector<std::string>;
  const auto parse = [](const Args& args) { return tailcat::parse_socks_arguments(args); };
  const auto none = parse({});
  assert(none.address.empty() && none.command.empty() && none.listen.empty());
  const auto fixed = parse({"--listen=1080", server});
  assert(fixed.listen == "1080" && fixed.address == server && fixed.command.empty());
  assert(parse({"--listen", "1080"}).listen == "1080");
  const auto both = parse({server, program, "--listen=x", "--"});
  assert(both.address == server && both.command.size() == 3U && both.listen.empty());
  assert(both.command[0] == tailcat::find_program(program) && both.command[2] == "--");
  assert(parse({program, "-c"}).address.empty() && parse({program, "-c"}).command.size() == 2U);
  assert(parse({"--", program}).command.size() == 1U);
  assert(parse({server, "--", program}).command.size() == 1U);
  assert(parse({"cat.example.com"}).address == "cat.example.com");
  for (const auto& bad : {Args{"tcNoSuchAddress"}, Args{server, "no-such-program-of-tailcat"},
                          Args{"--port=1"}, Args{server, "--"}}) {
    bool refused = false;
    try {
      (void)parse(bad);
    } catch (const std::invalid_argument&) {
      refused = true;
    }
    assert(refused);
  }
  return 0;
}
