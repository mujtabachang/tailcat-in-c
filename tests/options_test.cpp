// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The small parts behind command line options: QR codes, durations, the access log
// and relays that an address or key names itself.

#include "tailcat/access_log.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/crypto.hpp"
#include "tailcat/derp_map.hpp"
#include "tailcat/duration.hpp"
#include "tailcat/qr_code.hpp"
#include "tailcat/saved_key.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace std::chrono_literals;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

template <typename Call>
void require_refused(Call call, const std::string& what) {
  try {
    call();
  } catch (const std::exception&) {
    return;
  }
  throw std::runtime_error("accepted " + what);
}

void test_qr_code() {
  // Made by the Go library that upstream uses.
  const std::vector<std::string> expected{
      "111111100101101111111", "100000101010001000001", "101110100100101011101",
      "101110100010001011101", "101110101100101011101", "100000100000101000001",
      "111111101010101111111", "000000000101100000000", "101010100111000010010",
      "001100011010001101011", "011010111010100011111", "011101010100001100010",
      "001011100100101110011", "000000001111010011101", "111111100111011111111",
      "100000100001110000001", "101110101111011010011", "101110100010001110110",
      "101110101110100110101", "100000100010001010010", "111111101000101010011"};
  const tailcat::QrCode code("tailcat");
  require(code.size() == 21, "wrong size of a QR code");
  for (int y = 0; y < 21; ++y) {
    for (int x = 0; x < 21; ++x) {
      const char module = expected[static_cast<std::size_t>(y)][static_cast<std::size_t>(x)];
      require(code.dark(x, y) == (module == '1'), "wrong QR code");
    }
  }
  const auto ascii = code.text(true);
  require(ascii.substr(4U * 59U, 59U) ==
              "########              ####  ##    ##              ########\n",
          "wrong first row in ASCII");
  // Two rows of the border, then the first two rows of the code.
  const auto text = code.text();
  std::vector<std::string> lines;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) lines.push_back(line);
  require(lines.size() == 15U && lines[2].starts_with("████ ▄▄▄▄▄ "), "wrong text of a QR code");

  require(tailcat::QrCode(std::string(2331U, 'x')).size() == 177, "the largest QR code");
  require_refused([] { tailcat::QrCode(std::string(2332U, 'x')); }, "a text that is too long");
}

void test_durations() {
  using tailcat::duration_text;
  using tailcat::parse_duration;
  require(duration_text(0us) == "0s" && duration_text(640us) == "640µs", "short durations");
  require(duration_text(12340us) == "12.34ms" && duration_text(500ms) == "500ms", "milliseconds");
  require(duration_text(1500ms) == "1.5s" && duration_text(10s) == "10s", "seconds");
  require(duration_text(150s) == "2m30s" && duration_text(1h + 50ms) == "1h0m0.05s", "long ones");
  require(parse_duration("10s") == 10s && parse_duration("1m30s") == 90s, "whole durations");
  require(parse_duration("1.5h") == 90min && parse_duration("250ms") == 250ms, "other units");
  require(parse_duration("0") == 0s && parse_duration("7µs") == 7us, "zero and microseconds");
  for (const auto* bad : {"", "10", "s", "-1s", "1x", "1..5s", ".s", "1 s", "99999999999999h"}) {
    require_refused([&] { (void)parse_duration(bad); }, std::string("the duration ") + bad);
  }
}

void test_arguments() {
  const std::vector<std::string> args{"--a", "1", "--b=2", "--bc=3", "--b=", "--b"};
  std::size_t i = 0U;
  require(tailcat::take_option(args, i, "--a") == "1" && i == 1U, "a value of its own");
  i = 2U;
  require(tailcat::take_option(args, i, "--b") == "2" && i == 2U, "a value after =");
  i = 3U;
  require(!tailcat::take_option(args, i, "--b") && i == 3U, "a longer name");
  for (const std::size_t missing : {4U, 5U}) {
    i = missing;
    require_refused([&] { (void)tailcat::take_option(args, i, "--b"); }, "a missing value");
  }
  require(tailcat::take_switch("--x", "--x") == true, "a switch");
  require(tailcat::take_switch("--x=false", "--x") == false, "a switch turned off");
  require(!tailcat::take_switch("--xy", "--x") && !tailcat::take_switch("x", "--x"), "no switch");
  require_refused([] { (void)tailcat::take_switch("--x=1", "--x"); }, "another value of a switch");
}

void test_access_log() {
  const auto key = tailcat::generate_node_key().public_key;
  const auto name = tailcat::node_public_text(key);
  const tailcat::Ip6Address known{1U};
  std::ostringstream out;
  const auto next = [&] {
    const auto line = out.str();
    out.str("");
    std::smatch match;
    require(std::regex_match(line, match,
                             std::regex(R"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d (.*)\n)")),
            "wrong line in the log: " + line);
    return match[1].str();
  };
  tailcat::AccessLog log(
      [&](const tailcat::Ip6Address& address) -> std::optional<tailcat::AccessLog::Client> {
        if (address != known) return std::nullopt;
        return tailcat::AccessLog::Client{key, "derp:lab"};
      },
      &out);
  log.allowed(key);
  require(next() == "[peer] allowed key=" + name, "an allowed client");
  log.refused_connection("proto=tcp port=22");
  require(next() == "[conn] refused proto=tcp port=22", "a refused connection");
  auto connection = log.open(known, "proto=tcp port=80 service=forward");
  require(next() == "[conn] open peer=" + name + " proto=tcp port=80 service=forward via=derp:lab",
          "the start of a connection");
  connection.reset();
  require(std::regex_match(next(), std::regex(R"(\[conn\] close peer=)" + name +
                                              R"( proto=tcp port=80 service=forward duration=\S+s)")),
          "the end of a connection");
  connection = log.open({}, "proto=udp port=53");
  require(next() == "[conn] open peer=unknown proto=udp port=53 via=unknown", "an unknown client");
  connection.reset();
  out.str("");

  log.refused(key);
  require(next() == "[peer] refused key=" + name + " reason=not-in-allow", "a refused client");
  log.refused(key);
  require(out.str().empty(), "a client that retries is written once");
  for (std::uint16_t i = 0; i < 2000U; ++i) {
    tailcat::Key32 invented{};
    invented[0] = static_cast<std::uint8_t>(i);
    invented[1] = static_cast<std::uint8_t>(i >> 8U);
    log.refused(invented);
  }
  const auto lines = out.str();
  require(std::count(lines.begin(), lines.end(), '\n') == 1023, "invented clients fill the log");
}

void test_regions() {
  tailcat::DerpNode node;
  node.name = "9a";
  node.region_id = 9;
  node.host_name = "relay.example.com";
  node.cert_name = "sha256-raw:00";
  node.ipv4 = "192.0.2.1";
  node.ipv6 = "none";
  node.stun_port = -1;
  node.derp_port = 8443;
  node.insecure_for_tests = true;
  const tailcat::DerpRegion region{9, "lab", "Lab", {node, node}};
  const auto same = tailcat::parse_derp_region_json(tailcat::derp_region_json(region));
  tailcat::ConnInfo info;
  info.server_public = tailcat::generate_node_key().public_key;
  const auto text_of = [&](const tailcat::DerpRegion& it) {
    info.regions = {it};
    return tailcat::encode_tailcat_addr(info);
  };
  require(text_of(same) == text_of(region), "a region changes when it is saved");

  const auto shorter = tailcat::region_for_address(region);
  require(shorter.region_id == 9 && shorter.region_code.empty() && shorter.region_name == "Lab" &&
              shorter.nodes.size() == 1U && shorter.nodes[0].region_id == 0 &&
              shorter.nodes[0].derp_port == 8443,
          "wrong region for an address");

  // A key as upstream saves it with "genkey --region=relay.example.com".
  const auto path = std::filesystem::temp_directory_path() /
                    ("tailcat-options-" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                     ".json");
  auto key = tailcat::new_saved_tailcat_key(true, 0);
  key.regions = {region};
  tailcat::save_tailcat_key(path.string(), key);
  auto loaded = tailcat::load_saved_tailcat_key(path.string());
  require(loaded.region_id == 0 && loaded.regions.size() == 1U &&
              text_of(loaded.regions[0]) == text_of(region),
          "a saved key forgets its relays");
  std::string json;
  {
    std::ifstream in(path);
    json.assign(std::istreambuf_iterator<char>(in), {});
  }
  const auto start = json.find("\"Region\"");
  const auto end = json.find("\"RegionID\"", json.rfind(']'));
  const auto stop = end == std::string::npos ? json.rfind(']') + 1U : end;
  require(start != std::string::npos && start < stop, "the key file has no relays");
  json.replace(start, stop - start,
               R"("Region": [{"RegionID": 0, "RegionCode": "", "RegionName": "",
      "Nodes": [{"Name": "", "RegionID": 0, "HostName": "relay.example.com"}]}])");
  {
    std::ofstream(path) << json;
  }
  loaded = tailcat::load_saved_tailcat_key(path.string());
  require(loaded.regions.size() == 1U && loaded.regions[0].nodes.size() == 1U &&
              loaded.regions[0].nodes[0].host_name == "relay.example.com",
          "cannot read the relays in upstream's key");
  std::filesystem::remove(path);
}

}  // namespace

int main() try {
  tailcat::initialize_crypto();
  test_qr_code();
  test_durations();
  test_arguments();
  test_access_log();
  test_regions();
  std::cout << "options tests passed\n";
  return EXIT_SUCCESS;
} catch (const std::exception& e) {
  std::cerr << "options test failed: " << e.what() << '\n';
  return EXIT_FAILURE;
}
