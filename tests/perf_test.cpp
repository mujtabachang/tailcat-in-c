// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The speed test. Client and server share one network stack, whose packets come back to
// it, so that a test can also lose, repeat and reorder them.

#include "tailcat/crypto.hpp"
#include "tailcat/perf.hpp"
#include "tailcat/perf_command.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::PerfDirection;
using tailcat::PerfParams;
using tailcat::PerfResult;

constexpr tailcat::Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                          0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

std::string failure(const std::function<void()>& work) {
  try {
    work();
  } catch (const std::exception& e) {
    return e.what();
  }
  return "";
}

bool contains(const std::string& text, std::string_view part) {
  return text.find(part) != std::string::npos;
}

// One for the whole program, so that no port is taken twice.
struct Network {
  std::deque<Bytes> packets;
  // What becomes of a packet: how many copies of it arrive.
  std::function<int(const Bytes&)> fate;
  tailcat::LwipStack stack{kAddress, [this](Bytes packet) {
                             const int copies = fate ? fate(packet) : 1;
                             for (int i = 0; i < copies; ++i) packets.push_back(packet);
                           }};
  std::shared_ptr<tailcat::LwipTcpListener> listener = stack.listen(tailcat::kPerfPort);
  std::shared_ptr<tailcat::LwipUdpSocket> socket =
      tailcat::LwipUdpSocket::bind(tailcat::kPerfPort);

  void step() {
    for (auto count = std::min<std::size_t>(packets.size(), 64U); count > 0U; --count) {
      const auto packet = std::move(packets.front());
      packets.pop_front();
      stack.input_ip(packet);
    }
    stack.poll();
  }
};

Network& network() {
  static Network out;
  return out;
}

struct Setup {
  Network& net = network();
  std::vector<std::pair<std::string, PerfResult>> results;
  std::vector<std::string> log;
  int opened = 0;
  int opened_udp = 0;
  std::weak_ptr<int> kept;
  std::vector<tailcat::PerfProgress> progress;
  tailcat::PerfTimeouts client_timeouts;
  std::function<void()> meanwhile;
  std::unique_ptr<tailcat::PerfServer> server;

  explicit Setup(tailcat::PerfServerOptions options = {}) {
    options.on_result = [this](const std::string& client, const PerfResult& result) {
      results.emplace_back(client, result);
    };
    options.log = [this](const std::string& message) { log.push_back(message); };
    options.on_open = [this](const tailcat::LwipTcpStream&) {
      ++opened;
      const auto out = std::make_shared<int>(0);
      kept = out;
      return out;
    };
    options.on_open_udp = [this](const tailcat::Ip6Address& client) {
      require(client == kAddress, "the address of a flow");
      ++opened_udp;
      return nullptr;
    };
    server = std::make_unique<tailcat::PerfServer>(net.listener, net.socket, std::move(options));
  }

  ~Setup() {
    net.fate = {};
    server.reset();
    for (int i = 0; i < 50; ++i) net.step();
  }

  void step(std::chrono::milliseconds wait) {
    net.step();
    server->poll();
    if (meanwhile) meanwhile();
    if (net.packets.empty() && wait > 0ms && server->next_poll() > 0ms) {
      std::this_thread::sleep_for(1ms);
    }
  }

  void run_until(const std::function<bool()>& done, const std::string& what,
                 std::chrono::milliseconds limit = 10s) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!done()) {
      require(std::chrono::steady_clock::now() < deadline, "timed out: " + what);
      step(1ms);
    }
  }

  PerfResult run(const PerfParams& params) {
    tailcat::PerfClientOptions options;
    options.dial_tcp = [this] { return net.stack.connect(kAddress, tailcat::kPerfPort); };
    options.dial_udp = [] { return tailcat::LwipUdpSocket::connect(kAddress, tailcat::kPerfPort); };
    options.pump = [this](std::chrono::milliseconds wait) { step(wait); };
    options.on_progress = [this](const tailcat::PerfProgress& now) { progress.push_back(now); };
    options.timeouts = client_timeouts;
    return tailcat::run_perf_client(params, options);
  }

  // Speaks to the server as a client that does not follow the rules.
  struct Raw {
    Setup& setup;
    std::shared_ptr<tailcat::LwipTcpStream> stream;
    std::string got;

    void send(const std::string& text) {
      setup.run_until([&] { return stream->connected(); }, "connection");
      std::size_t sent = 0U;
      setup.run_until(
          [&] {
            if (stream->failed()) return true;
            const auto rest = std::string_view(text).substr(sent);
            sent += stream->write({reinterpret_cast<const std::uint8_t*>(rest.data()), rest.size()});
            return sent == text.size();
          },
          "sending");
    }
    bool ended() {
      const auto data = stream->read_available();
      got.append(data.begin(), data.end());
      return stream->eof() || stream->failed();
    }
    std::string line() {
      setup.run_until([&] { return ended() || contains(got, "\n"); }, "a line");
      const auto out = got.substr(0U, got.find('\n'));
      got.erase(0U, out.size() + 1U);
      return out;
    }
    std::string rest() {
      setup.run_until([&] { return ended(); }, "the end");
      return got;
    }
    ~Raw() { stream->close(); }
  };
  Raw raw() { return {*this, net.stack.connect(kAddress, tailcat::kPerfPort), {}}; }
};

PerfParams tcp(PerfDirection direction, std::int64_t bytes, std::int64_t streams = 1) {
  PerfParams out;
  out.direction = direction;
  out.bytes = bytes;
  out.streams = streams;
  out.length = 128 * 1024;
  return out;
}

PerfParams udp(PerfDirection direction, std::chrono::milliseconds duration,
               std::int64_t streams = 1) {
  PerfParams out;
  out.udp = true;
  out.direction = direction;
  out.duration = duration;
  out.streams = streams;
  out.length = 1232;
  out.bitrate = 4'000'000;
  return out;
}

void test_tcp_bytes() {
  for (const auto direction : {PerfDirection::kUp, PerfDirection::kDown, PerfDirection::kBoth}) {
    Setup s;
    const std::int64_t size = 3'000'001;
    const auto result = s.run(tcp(direction, size, 3));
    s.run_until([&] { return !s.server->testing(); }, "the server");
    require(s.results.size() == 1U && s.log.empty(), "the server saw something else");
    const auto& seen = s.results[0].second;
    const bool up = direction != PerfDirection::kDown;
    const bool down = direction != PerfDirection::kUp;
    require(result.client_sent.has_value() == up && result.server_received.has_value() == up &&
                result.server_sent.has_value() == down &&
                result.client_received.has_value() == down,
            "counts for the wrong direction");
    for (const auto* one : {&result, &seen}) {
      for (const auto* stats : {&one->client_sent, &one->server_received, &one->server_sent,
                                &one->client_received}) {
        if (!*stats) continue;
        require((*stats)->total.bytes == 3 * size && (*stats)->total.datagrams == 0,
                "wrong number of bytes");
        require((*stats)->duration > 0ns, "no duration");
      }
    }
    require(contains(s.results[0].first, "[fd7a:115c:a1e0::1]:"), "the client's name");
    require(s.opened == 4 && s.opened_udp == 0, "one control connection and three streams");
    require(!seen.rtt, "the server has no round trips");
    s.run_until([&] { return s.kept.expired(); }, "the end of the connections");
  }
}

void test_tcp_time() {
  Setup s;
  auto params = tcp(PerfDirection::kBoth, 0);
  params.duration = 1000ms;
  params.interval = 200ms;
  params.bitrate = 16'000'000;
  params.length = 10'000;
  const auto result = s.run(params);
  // A slow computer may not keep up with it.
  for (const auto* stats : {&result.client_sent, &result.server_sent}) {
    const auto bytes = (*stats)->total.bytes;
    require(bytes > 300'000 && bytes < 2'300'000, "the bitrate: " + std::to_string(bytes));
  }
  require(result.client_sent->total.bytes == result.server_received->total.bytes &&
              result.server_sent->total.bytes == result.client_received->total.bytes,
          "bytes got lost");
  require(result.client_sent->duration >= 1000ms, "stopped too soon");
  require(result.rtt && result.rtt->count >= 1 && result.rtt->min <= result.rtt->average &&
              result.rtt->average <= result.rtt->max,
          "round trips");
  // One direction can end before the other one.
  for (const auto* stats : {&result.client_sent, &result.client_received}) {
    const auto count = (*stats)->intervals.size();
    require(count >= 1U && count <= 6U && count <= s.progress.size(), "reports of the progress");
  }
  std::int64_t sum = 0;
  for (const auto& progress : s.progress) sum += progress.sent.bytes;
  require(sum > 0 && sum <= result.client_sent->total.bytes, "the sum of the progress");
}

void test_udp() {
  Setup s;
  const auto result = s.run(udp(PerfDirection::kBoth, 600ms, 2));
  for (const auto& [sent, received] :
       {std::pair(result.client_sent, result.server_received),
        std::pair(result.server_sent, result.client_received)}) {
    // Two streams of 4 Mbit/s for 0.6 seconds are 487 datagrams.
    require(sent->total.datagrams > 100 && sent->total.datagrams < 640, "the bitrate");
    require(sent->total.bytes == sent->total.datagrams * 1232, "the length");
    require(received->total.datagrams == sent->total.datagrams &&
                received->total.bytes == sent->total.bytes && received->reordered == 0,
            "datagrams got lost");
    require(received->jitter > 0ns && received->jitter < 100ms, "the jitter");
  }
  require(s.opened == 1 && s.opened_udp == 2, "one control connection and two flows");

  auto fast = udp(PerfDirection::kDown, 0ms);
  fast.bitrate = 0;
  fast.bytes = 1'000'000;
  const auto down = s.run(fast);
  require(down.server_sent->total.datagrams == 812 && down.client_received->total.datagrams == 812,
          "a number of bytes");
}

void test_bad_network() {
  Setup s;
  int count = 0;
  std::optional<Bytes> late;
  s.net.fate = [&](const Bytes& packet) {
    // Datagrams with data only, of which every tenth is lost and every tenth comes late.
    if (packet[6] != 17U || packet.size() < 1000U) return 1;
    ++count;
    if (late) {
      s.net.packets.push_back(packet);
      s.net.packets.push_back(*std::exchange(late, std::nullopt));
      return 0;
    }
    if (count % 10 == 3) return 0;
    if (count % 10 == 7) {
      late = packet;
      return 0;
    }
    return 1;
  };
  const auto result = s.run(udp(PerfDirection::kUp, 600ms));
  const auto sent = result.client_sent->total.datagrams;
  const auto lost = sent - result.server_received->total.datagrams;
  require(lost >= sent / 10 - 1 && lost <= sent / 10 + 2, "lost datagrams");
  require(result.server_received->reordered >= sent / 10 - 1 &&
              result.server_received->reordered <= sent / 10 + 1,
          "reordered datagrams");

  // The marks for the start and the end of the flows get lost as well.
  int openers = 0;
  s.net.fate = [&](const Bytes& packet) {
    if (packet[6] != 17U || packet.size() > 1000U) return 1;
    const auto flags = packet[40 + 8 + 10];
    if (flags == 1U) return ++openers == 2 ? 1 : 0;
    return flags == 2U ? 0 : 1;
  };
  const auto begin = std::chrono::steady_clock::now();
  const auto again = s.run(udp(PerfDirection::kUp, 200ms));
  require(again.server_received->total.datagrams == again.client_sent->total.datagrams,
          "a flow without an end");
  require(std::chrono::steady_clock::now() - begin > 2s, "did not wait for the end of the flow");
}

const std::string kHello = R"({"type":"hello","params":{"proto":"tcp","dir":"up","bytes":10,"streams":1,"length":5}})"
                           "\n";

std::string id_in(const std::string& reply) {
  const auto message = nlohmann::json::parse(reply);
  require(message.at("type") == "ok", "refused: " + reply);
  return message.at("id").get<std::string>();
}

void test_one_test_at_a_time() {
  Setup s;
  auto first = s.raw();
  first.send(kHello);
  const auto id = id_in(first.line());
  require(id.size() == 16U && s.server->testing(), "the first test");
  require(contains(failure([&] { (void)s.run(tcp(PerfDirection::kUp, 10)); }),
                   "server rejected the test: the server is busy"),
          "a second test at the same time");

  // The rest of the first one, by hand. The data comes together with the first message.
  for (const auto& wrong : {R"({"type":"stream","id":"0011223344556677"})" "\n",
                            R"({"type":"stream","id":")", R"({"type":"other"})" "\n"}) {
    auto stream = s.raw();
    std::string text = wrong;
    if (!contains(text, "\n")) text += id + "\",\"stream\":1}\n";
    stream.send(text);
    require(stream.rest().empty(), "an answer to: " + text);
  }
  auto stream = s.raw();
  stream.send(R"({"type":"stream","id":")" + id + "\"}\n0123456789");
  require(contains(first.line(), "\"ready\""), "not ready");
  first.send(R"({"type":"ping","t":1234567890123456789})" "\n");
  require(contains(first.line(), "\"t\":1234567890123456789"), "no answer to a ping");
  stream.stream->shutdown_write();
  first.send(R"({"type":"unknown"})" "\n"
             R"({"type":"done","stats":{"bytes":10,"duration":5}})" "\n");
  const auto result = nlohmann::json::parse(first.line());
  require(result.at("type") == "result" && result.at("stats").at("bytes") == 10, "the result");
  s.run_until([&] { return !s.server->testing(); }, "the end");
  require(s.results.size() == 1U && s.results[0].second.client_sent->duration == 5ns,
          "the server's view");
  require(s.run(tcp(PerfDirection::kUp, 10)).server_received->total.bytes == 10, "the next test");
}

void test_bad_clients() {
  Setup s;
  const auto params = [](const std::string& text) {
    return R"({"type":"hello","params":{)" + text + "}}\n";
  };
  const std::string good = R"("proto":"tcp","dir":"up","bytes":10,"streams":1,"length":5)";
  for (const auto& [text, reason] : std::vector<std::pair<std::string, std::string>>{
           {R"({"type":"hello"})" "\n", "without params"},
           {params(R"("proto":"icmp")"), "unknown protocol"},
           {params(R"("proto":"tcp","dir":"left")"), "unknown direction"},
           {params(good + R"(,"streams":129)"), "limit of 128"},
           {params(good + R"(,"bytes":0,"duration":600000000001)"), "limit of 10m0s"},
           {params(good + R"(,"bytes":1.5)"), "whole number"},
           {params(good + R"(,"bytes":18446744073709551615)"), "whole number"},
           {params(good + R"(,"length":1048577)"), "exceeds 1048576"},
           {params(good + R"(,"proto":"udp")"), "header"},
           {params(good + R"(,"interval":1)"), "shorter than 100ms"},
           {params(good + R"(,"bitrate":-1)"), "negative bitrate"}}) {
    auto client = s.raw();
    client.send(text);
    const auto reply = client.rest();
    require(contains(reply, "\"error\"") && contains(reply, reason), text + reply);
  }
  for (const std::string text : {std::string("GET / HTTP/1.0\r\n"), std::string("\n"),
                                 std::string("[1]\n"), std::string(70'000U, 'x')}) {
    auto client = s.raw();
    client.send(text);
    require(client.rest().empty(), "an answer to nonsense");
  }
  require(!s.server->testing(), "a test has started");

  // Clients that vanish, or that send nonsense during the test, make room for the next.
  for (const std::string text : {"", "nonsense\n", R"({"type":"done","stats":{"bytes":-1}})" "\n",
                                 R"({"type":"error","error":"no \u001b[2J"})" "\n"}) {
    auto client = s.raw();
    client.send(kHello);
    (void)id_in(client.line());
    if (text.empty()) client.stream->close();
    else client.send(text);
    s.run_until([&] { return !s.server->testing(); }, "the end of: " + text);
  }
  require(contains(s.log.back(), "reports: no ?[2J"), "the log: " + s.log.back());
  require(s.results.empty(), "a result");
}

void test_timeouts() {
  tailcat::PerfServerOptions options;
  options.timeouts = {300ms, 300ms, 500ms, 5s};
  options.limits.duration = 60s;
  Setup s(std::move(options));
  auto silent = s.raw();
  require(silent.rest().empty() && contains(s.log.back(), "first message"), "a silent client");
  auto lonely = s.raw();
  lonely.send(kHello);
  (void)id_in(lonely.line());
  require(contains(lonely.rest(), "waiting for the streams"), "a client without streams");
  auto lazy = s.raw();
  lazy.send(kHello);
  auto stream = s.raw();
  stream.send(R"({"type":"stream","id":")" + id_in(lazy.line()) + "\"}\n");
  require(contains(lazy.rest(), "nothing heard"), "a client that sends nothing");

  // A server that does not answer.
  s.client_timeouts = {300ms, 300ms, 500ms, 5s};
  s.net.fate = [](const Bytes&) { return 0; };
  require(contains(failure([&] { (void)s.run(tcp(PerfDirection::kUp, 10)); }), "timed out"),
          "no server");
  // One that disappears.
  s.net.fate = {};
  auto endless = tcp(PerfDirection::kDown, 0);
  endless.duration = 20s;
  endless.bitrate = 8'000'000;
  const auto begin = std::chrono::steady_clock::now();
  s.meanwhile = [&] {
    if (std::chrono::steady_clock::now() - begin > 300ms) s.net.fate = [](const Bytes&) { return 0; };
  };
  require(contains(failure([&] { (void)s.run(endless); }), "nothing heard"), "a lost server");
}

void test_abandoned() {
  tailcat::PerfServerOptions options;
  options.timeouts.abandoned = 300ms;
  Setup s(std::move(options));
  auto gone = s.raw();
  gone.send(kHello);
  (void)id_in(gone.line());
  require(contains(failure([&] { (void)s.run(tcp(PerfDirection::kUp, 10)); }), "busy"), "too soon");
  const auto begin = std::chrono::steady_clock::now();
  s.run_until([&] { return std::chrono::steady_clock::now() - begin > 350ms; }, "time");
  require(s.run(tcp(PerfDirection::kUp, 10)).server_received->total.bytes == 10,
          "nobody can test after a client that has vanished");
  require(contains(gone.rest(), "vanished") && contains(s.log.back(), "vanished"), "the reason");
}

void test_limit_of_time() {
  tailcat::PerfServerOptions options;
  options.limits.duration = 200ms;
  options.timeouts = {100ms, 100ms, 60s, 5s};
  Setup s(std::move(options));
  auto slow = tcp(PerfDirection::kUp, 1'000'000'000);
  slow.bitrate = 8'000'000;
  require(contains(failure([&] { (void)s.run(slow); }), "longer than the server allows"),
          "a number of bytes that takes too long");
}

void test_many_streams() {
  Setup s;
  const auto up = s.run(tcp(PerfDirection::kBoth, 20'000, 100));
  require(up.server_received->total.bytes == 2'000'000 &&
              up.client_received->total.bytes == 2'000'000,
          "a hundred connections");
  auto params = udp(PerfDirection::kDown, 200ms, 128);
  params.bitrate = 200'000;
  const auto down = s.run(params);
  require(down.client_received->total.datagrams == down.server_sent->total.datagrams &&
              down.server_sent->total.datagrams >= 128,
          "128 flows");
}

void test_arguments() {
  using Args = std::vector<std::string>;
  const auto parse = [](const Args& args) { return tailcat::parse_perf_arguments(args); };
  const auto plain = parse({"tcADDRESS"});
  require(plain.address == "tcADDRESS" && !plain.params.udp && plain.params.duration == 10s &&
              plain.params.length == 128 * 1024 && plain.params.bitrate == 0 &&
              plain.params.streams == 1 && plain.params.interval == 1s && plain.timeout == 10s &&
              !plain.via_derp && plain.params.direction == PerfDirection::kUp,
          "the defaults");
  const auto datagrams = parse({"--udp", "--reverse", "tcADDRESS", "--parallel=4", "--time", "1m30s"});
  require(datagrams.params.udp && datagrams.params.length == 1232 &&
              datagrams.params.bitrate == 1'000'000 && datagrams.params.streams == 4 &&
              datagrams.params.duration == 90s &&
              datagrams.params.direction == PerfDirection::kDown,
          "the options for UDP");
  const auto bytes = parse({"--bytes=1.5G", "--bidir", "--udp", "--bitrate=0", "--interval=0",
                            "--via-derp", "--timeout=0", "tcA", "--length=100"});
  require(bytes.params.bytes == 1'500'000'000 && bytes.params.duration == 0ns &&
              bytes.params.bitrate == 0 && bytes.params.interval == 0ns && bytes.via_derp &&
              bytes.timeout == 0s && bytes.params.length == 100 &&
              bytes.params.direction == PerfDirection::kBoth,
          "the other options");
  for (const auto& bad :
       {Args{}, Args{"tcA", "tcB"}, Args{"tcA", "--reverse", "--bidir"}, Args{"tcA", "--time=0"},
        Args{"tcA", "--bytes=0"}, Args{"tcA", "--bytes=1X"}, Args{"tcA", "--bytes=-1"},
        Args{"tcA", "--parallel=0"}, Args{"tcA", "--parallel=2x"}, Args{"tcA", "--parallel=-1"},
        Args{"tcA", "--length=2000000"}, Args{"tcA", "--udp", "--length=31"},
        Args{"tcA", "--interval=50ms"}, Args{"tcA", "--bitrate=fast"}, Args{"tcA", "--window=1"},
        Args{"tcA", "--parallel=99999999999999999999"}}) {
    require(!failure([&] { (void)parse(bad); }).empty(),
            "accepted " + (bad.empty() ? "nothing" : bad.back()));
  }

  for (const auto& [text, number] : std::vector<std::pair<std::string, std::int64_t>>{
           {"0", 0}, {"1234", 1234}, {"10K", 10'000}, {"10k", 10'000}, {"1.5M", 1'500'000},
           {"2G", 2'000'000'000}}) {
    require(tailcat::parse_si_number(text) == number, text);
  }
  for (const std::string text : {"", "M", "1X", "1e400", "nan", "1.2.3", ".", "99999999999G"}) {
    require(!failure([&] { (void)tailcat::parse_si_number(text); }).empty(), "a number: " + text);
  }

  const auto shared = [](const std::vector<std::string>& names) {
    tailcat::DerpRegion region;
    for (const auto& name : names) {
      region.nodes.emplace_back();
      region.nodes.back().host_name = name;
    }
    return tailcat::shared_tailscale_relay(region).value_or("");
  };
  require(shared({}).empty() && shared({"derp.example.com", "ipn.dev.example.com"}).empty() &&
              shared({"nottailscale.com"}).empty(),
          "a relay of somebody else");
  for (const std::string name : {"tc302a.ipn.dev", "derp1.tailscale.com.", "DERP2.Tailscale.COM"}) {
    require(shared({"derp.example.com", name}) == name, "a shared relay");
  }
}

void test_text() {
  for (const auto& [bytes, text] : std::vector<std::pair<std::int64_t, std::string>>{
           {0, "0 B"}, {999, "999 B"}, {1000, "1.00 KB"}, {12'345, "12.3 KB"},
           {123'456, "123 KB"}, {1'180'000'000, "1.18 GB"}}) {
    require(tailcat::bytes_text(bytes) == text, text);
  }
  require(tailcat::rate_text(1'180'000'000, 10s) == "944 Mbit/s" && tailcat::rate_text(1, 0s) == "-",
          "a rate");

  // The same lines as upstream's.
  PerfResult result;
  result.params = udp(PerfDirection::kUp, 10s);
  tailcat::PerfStats sent;
  sent.total = {1'232'000, 1000};
  sent.duration = 10s;
  auto received = sent;
  received.total = {1'219'680, 990};
  received.reordered = 2;
  received.jitter = 1'234'567ns;
  result.client_sent = sent;
  result.server_received = received;
  result.rtt = tailcat::PerfRtt{1ms, 2500us, 10ms, 49};
  require(tailcat::describe_perf_test(result.params) ==
              "UDP, client -> server, 1 stream, 10s, 4.00 Mbit/s per stream",
          "the description");
  const std::vector<std::string> lines = {
      "sent        1.23 MB in   10.0s    986 Kbit/s  1000 datagrams",
      "received    1.22 MB in   10.0s    976 Kbit/s  990 datagrams, 10 lost (1.0%), 2 reordered, "
      "jitter 1.23ms",
      "rtt under load  min 1ms  avg 2.5ms  max 10ms  (49 samples)"};
  require(tailcat::perf_result_lines(result) == lines, "the result");
  require(tailcat::perf_summary(result) == "UDP client -> server 976 Kbit/s (1.0% lost)",
          "the summary");
  auto params = tcp(PerfDirection::kBoth, 0, 2);
  params.duration = 90s;
  params.interval = 1s;
  require(tailcat::describe_perf_test(params) == "TCP, both directions, 2 streams, 1m30s",
          "the description of TCP");
  require(tailcat::perf_progress_line(params, {1s, {1'000'000, 0}, {0, 0}, 1500us}) ==
              "[   1.0s]  sent   1.00 MB   8.00 Mbit/s  received       0 B       0 bit/s  rtt 1.5ms",
          "the progress");

  const auto json = tailcat::perf_result_json(result);
  require(json.dump() ==
              R"({"params":{"proto":"udp","dir":"up","duration":10000000000,"streams":1,)"
              R"("length":1232,"bitrate":4000000},"clientSent":{"bytes":1232000,"datagrams":1000,)"
              R"("duration":10000000000},"serverReceived":{"bytes":1219680,"datagrams":990,)"
              R"("duration":10000000000,"reordered":2,"jitter":1234567},"rtt":{"min":1000000,)"
              R"("avg":2500000,"max":10000000,"count":49}})",
          json.dump());
}

}  // namespace

int main() {
  tailcat::initialize_crypto();
  const std::vector<std::pair<const char*, void (*)()>> tests = {
      {"arguments", test_arguments},
      {"text", test_text},
      {"TCP, a number of bytes", test_tcp_bytes},
      {"TCP, a time", test_tcp_time},
      {"UDP", test_udp},
      {"bad network", test_bad_network},
      {"one test at a time", test_one_test_at_a_time},
      {"bad clients", test_bad_clients},
      {"many streams", test_many_streams},
      {"abandoned", test_abandoned},
      {"limit of time", test_limit_of_time},
      {"timeouts", test_timeouts},
  };
  int failed = 0;
  for (const auto& [name, test] : tests) {
    const auto reason = failure(test);
    if (reason.empty()) continue;
    std::cerr << name << ": " << reason << '\n';
    ++failed;
  }
  if (failed > 0) return EXIT_FAILURE;
  std::cout << "perf tests passed\n";
  return EXIT_SUCCESS;
}
