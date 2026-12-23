// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/perf.hpp"

#include "tailcat/duration.hpp"
#include "tailcat/exit_node.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <list>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using std::chrono::milliseconds;
using std::chrono::nanoseconds;
using Clock = std::chrono::steady_clock;
using Json = nlohmann::ordered_json;
using TestId = std::array<std::uint8_t, 8>;

constexpr std::int64_t kMaxTcpLength = 1 << 20;
constexpr std::int64_t kMaxUdpLength = 65507;
constexpr auto kMinInterval = 100ms;

// How long to wait for data that is on its way after the other side has sent everything.
// Normally each stream says itself that it ends.
constexpr auto kTcpGrace = 5s;
constexpr auto kUdpGrace = 2s;
constexpr auto kOpenerInterval = 200ms;
constexpr auto kPingInterval = 200ms;
constexpr auto kCloseTimeout = 5s;
constexpr int kFinRepeat = 3;  // Any one may be lost.
constexpr std::size_t kMaxControlLine = 64U * 1024U;
constexpr std::size_t kMaxWaiting = 256U;  // Connections that have not said what they are.

// What one stream moves before the network and the other streams get their turn.
constexpr std::size_t kTcpTurn = 256U * 1024U;
constexpr int kUdpTurn = 8;

// The flags of the UDP header.
constexpr std::uint8_t kOpen = 1U;  // Opens a flow. Has no data.
constexpr std::uint8_t kFin = 2U;   // The sender has finished. Has no data.

// Nanoseconds since 1970 that never jump during a test.
std::int64_t clock_now() {
  static const nanoseconds offset =
      std::chrono::system_clock::now().time_since_epoch() - Clock::now().time_since_epoch();
  return (Clock::now().time_since_epoch() + offset).count();
}

void put_big_endian(std::uint8_t* out, std::uint64_t value, std::size_t size) {
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8U * (size - 1U - i)));
  }
}

std::uint64_t get_big_endian(const std::uint8_t* in, std::size_t size) {
  std::uint64_t out = 0U;
  for (std::size_t i = 0; i < size; ++i) out = out << 8U | in[i];
  return out;
}

struct UdpHeader {
  TestId id{};
  std::uint16_t stream = 0U;
  std::uint8_t flags = 0U;
  std::uint64_t sequence = 0U;
  std::int64_t sent_at = 0;

  // id, stream, flags, five zeros, sequence, time; all big-endian.
  void put(std::span<std::uint8_t> out) const {
    std::copy(id.begin(), id.end(), out.begin());
    put_big_endian(&out[8], stream, 2U);
    out[10] = flags;
    std::fill_n(out.begin() + 11, 5, std::uint8_t{0});
    put_big_endian(&out[16], sequence, 8U);
    put_big_endian(&out[24], static_cast<std::uint64_t>(sent_at), 8U);
  }

  static std::optional<UdpHeader> parse(std::span<const std::uint8_t> in) {
    if (in.size() < static_cast<std::size_t>(kPerfUdpHeader)) return std::nullopt;
    UdpHeader out;
    std::copy_n(in.begin(), out.id.size(), out.id.begin());
    out.stream = static_cast<std::uint16_t>(get_big_endian(&in[8], 2U));
    out.flags = in[10];
    out.sequence = get_big_endian(&in[16], 8U);
    out.sent_at = static_cast<std::int64_t>(get_big_endian(&in[24], 8U));
    return out;
  }
};

std::string hex(const TestId& id) {
  std::string out;
  for (const auto byte : id) {
    out += "0123456789abcdef"[byte >> 4U];
    out += "0123456789abcdef"[byte & 15U];
  }
  return out;
}

const char* direction_name(PerfDirection direction) {
  switch (direction) {
    case PerfDirection::kUp: return "up";
    case PerfDirection::kDown: return "down";
    case PerfDirection::kBoth: break;
  }
  return "both";
}

// The fields of a message from the other side. What is missing counts as empty.
std::int64_t number_in(const Json& object, const char* name) {
  const auto it = object.find(name);
  if (it == object.end() || it->is_null()) return 0;
  if (!it->is_number_integer() ||
      (it->is_number_unsigned() &&
       it->get<std::uint64_t>() >
           static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))) {
    throw std::invalid_argument(std::string(name) + " is no whole number");
  }
  return it->get<std::int64_t>();
}

std::string text_in(const Json& object, const char* name) {
  const auto it = object.find(name);
  if (it == object.end() || it->is_null()) return {};
  if (!it->is_string()) throw std::invalid_argument(std::string(name) + " is no text");
  auto out = it->get<std::string>();
  // It may end up in a terminal.
  std::replace_if(out.begin(), out.end(), [](unsigned char c) { return c < 0x20U || c == 0x7fU; },
                  '?');
  return out;
}

const Json* object_in(const Json& object, const char* name) {
  const auto it = object.find(name);
  if (it == object.end() || it->is_null()) return nullptr;
  if (!it->is_object()) throw std::invalid_argument(std::string(name) + " is no object");
  return &*it;
}

void add_if_set(Json& object, const char* name, std::int64_t value) {
  if (value != 0) object[name] = value;
}

Json params_json(const PerfParams& params) {
  Json out{{"proto", params.udp ? "udp" : "tcp"}, {"dir", direction_name(params.direction)}};
  add_if_set(out, "duration", params.duration.count());
  add_if_set(out, "bytes", params.bytes);
  out["streams"] = params.streams;
  out["length"] = params.length;
  add_if_set(out, "bitrate", params.bitrate);
  add_if_set(out, "interval", params.interval.count());
  return out;
}

PerfParams parse_params(const Json& object) {
  PerfParams out;
  const auto protocol = text_in(object, "proto");
  if (protocol != "tcp" && protocol != "udp") {
    throw std::invalid_argument("unknown protocol \"" + protocol + '"');
  }
  out.udp = protocol == "udp";
  const auto direction = text_in(object, "dir");
  if (direction == "up") {
    out.direction = PerfDirection::kUp;
  } else if (direction == "down") {
    out.direction = PerfDirection::kDown;
  } else if (direction == "both") {
    out.direction = PerfDirection::kBoth;
  } else {
    throw std::invalid_argument("unknown direction \"" + direction + '"');
  }
  out.duration = nanoseconds(number_in(object, "duration"));
  out.bytes = number_in(object, "bytes");
  out.streams = number_in(object, "streams");
  out.length = number_in(object, "length");
  out.bitrate = number_in(object, "bitrate");
  out.interval = nanoseconds(number_in(object, "interval"));
  return out;
}

Json count_json(const PerfCount& count) {
  Json out{{"bytes", count.bytes}};
  add_if_set(out, "datagrams", count.datagrams);
  return out;
}

Json stats_json(const PerfStats& stats, bool with_intervals) {
  auto out = count_json(stats.total);
  out["duration"] = stats.duration.count();
  if (with_intervals && !stats.intervals.empty()) {
    auto& intervals = out["intervals"] = Json::array();
    for (const auto& interval : stats.intervals) intervals.push_back(count_json(interval));
  }
  add_if_set(out, "reordered", stats.reordered);
  add_if_set(out, "jitter", stats.jitter.count());
  return out;
}

std::optional<PerfStats> parse_stats(const Json& message) {
  const auto* object = object_in(message, "stats");
  if (object == nullptr) return std::nullopt;
  PerfStats out;
  out.total = {number_in(*object, "bytes"), number_in(*object, "datagrams")};
  out.duration = nanoseconds(number_in(*object, "duration"));
  out.reordered = number_in(*object, "reordered");
  out.jitter = nanoseconds(number_in(*object, "jitter"));
  if (std::min({out.total.bytes, out.total.datagrams, out.reordered}) < 0 ||
      std::min(out.duration, out.jitter) < 0ns) {
    throw std::invalid_argument("negative counts");
  }
  return out;
}

std::string text_of(nanoseconds duration) {
  return duration_text(std::chrono::duration_cast<std::chrono::microseconds>(duration));
}

// JSON lines on a TCP connection.
class Control {
 public:
  explicit Control(std::shared_ptr<LwipTcpStream> stream) : stream_(std::move(stream)) {}

  const std::shared_ptr<LwipTcpStream>& stream() const { return stream_; }

  void send(const Json& message) {
    // The other side may have sent text that is not UTF-8.
    out_ += message.dump(-1, ' ', false, Json::error_handler_t::replace) + '\n';
    flush();
  }

  void flush() {
    if (stream_->failed()) out_.clear();
    while (!out_.empty() && stream_->connected()) {
      const auto sent = stream_->write(
          {reinterpret_cast<const std::uint8_t*>(out_.data()), out_.size()});
      if (sent == 0U) break;
      out_.erase(0U, sent);
    }
  }
  bool flushed() const { return out_.empty(); }

  // The next message that is here, if any.
  std::optional<Json> receive() {
    // Whoever does not read our answers has to wait.
    if (out_.size() > kMaxControlLine) return std::nullopt;
    auto end = in_.find('\n', searched_);
    if (end == std::string::npos) {
      const auto data = stream_->read_available(kMaxControlLine - in_.size());
      searched_ = in_.size();
      in_.append(data.begin(), data.end());
      end = in_.find('\n', searched_);
      if (end == std::string::npos) {
        searched_ = in_.size();
        if (in_.size() >= kMaxControlLine) throw std::runtime_error("a message is too long");
        return std::nullopt;
      }
    }
    auto message = Json::parse(in_.begin(), in_.begin() + static_cast<std::ptrdiff_t>(end),
                               nullptr, false);
    in_.erase(0U, end + 1U);
    searched_ = 0U;
    if (!message.is_object()) throw std::runtime_error("a message is damaged");
    return message;
  }

  // Whether nothing can follow what receive() has returned.
  bool ended() const {
    if (in_.find('\n') != std::string::npos) return false;
    return stream_->failed() || (stream_->eof() && stream_->buffered() == 0U);
  }

  // What came after the last message.
  std::vector<std::uint8_t> take_rest() {
    std::vector<std::uint8_t> out(in_.begin(), in_.end());
    in_.clear();
    return out;
  }

 private:
  std::shared_ptr<LwipTcpStream> stream_;
  std::string in_;
  std::size_t searched_ = 0U;  // There is no end of a line before this.
  std::string out_;
};

void close_quietly(LwipTcpStream& stream) noexcept {
  try {
    stream.close();
  } catch (const std::exception&) {
    // It has failed already.
  }
}

// Ends control connections so that the last message still arrives.
class Farewells {
 public:
  void add(Control control, std::shared_ptr<void> kept = nullptr) {
    items_.push_back({std::move(control), std::move(kept), Clock::now() + kCloseTimeout});
  }

  void poll() {
    for (auto it = items_.begin(); it != items_.end();) {
      it = finished(*it) ? items_.erase(it) : std::next(it);
    }
  }
  bool empty() const { return items_.empty(); }

  ~Farewells() {
    for (auto& item : items_) close_quietly(*item.control.stream());
  }

 private:
  struct Item {
    Control control;
    std::shared_ptr<void> kept;
    Clock::time_point until;
  };

  static bool finished(Item& item) {
    auto& stream = *item.control.stream();
    try {
      item.control.flush();
      if (item.control.flushed()) stream.shutdown_write();
      (void)stream.read_available();
      if (!stream.failed() && !stream.output_delivered() && Clock::now() < item.until) return false;
    } catch (const std::exception&) {
      // It has failed.
    }
    close_quietly(stream);
    return true;
  }

  std::list<Item> items_;
};

// One data connection or UDP flow.
struct Stream {
  std::shared_ptr<LwipTcpStream> tcp;
  std::shared_ptr<LwipUdpSocket> udp;
  // The client's side of the flow, at the server, where all flows share a socket.
  std::optional<std::pair<Ip6Address, std::uint16_t>> client;
  std::vector<std::uint8_t> early;  // Data that came together with the first message.
  std::shared_ptr<void> kept;

  std::int64_t sent = 0;
  std::int64_t rest_of_write = 0;
  std::uint64_t sequence = 0U;
  std::optional<Clock::time_point> next_send;  // To keep to a bitrate.
  bool sent_all = false;

  bool received_all = false;
  std::optional<Clock::time_point> first;
  Clock::time_point last{};
  std::uint64_t expected = 0U;
  std::int64_t reordered = 0;
  double jitter = 0.0;
  std::optional<std::int64_t> transit;

  bool attached() const { return tcp || udp; }
  void send_datagram(std::span<const std::uint8_t> payload) const {
    client ? udp->send_to(client->first, client->second, payload) : udp->send(payload);
  }
};

// A test, at either side. Throws where the test has failed.
class Test {
 public:
  Test(PerfParams params, const TestId& id, bool server, Control control,
       const PerfTimeouts& timeouts)
      : id_(id),
        control_(std::move(control)),
        params_(params),
        server_(server),
        timeouts_(timeouts),
        streams_(static_cast<std::size_t>(params.streams)),
        data_(static_cast<std::size_t>(params.length)),
        created_(Clock::now()),
        heard_(created_) {
    for (std::size_t i = 0; i < data_.size(); ++i) data_[i] = static_cast<std::uint8_t>(i);
    if (params.bitrate > 0) {
      step_ = nanoseconds(static_cast<std::int64_t>(static_cast<double>(params.length) * 8e9 /
                                                    static_cast<double>(params.bitrate)));
    }
  }

  ~Test() {
    for (auto& stream : streams_) {
      if (stream.tcp) close_quietly(*stream.tcp);
    }
  }
  Test(const Test&) = delete;
  Test& operator=(const Test&) = delete;

  std::function<void(const PerfProgress&)> on_progress;

  const TestId& id() const { return id_; }
  const PerfParams& params() const { return params_; }
  std::vector<Stream>& streams() { return streams_; }
  Control& control() { return control_; }
  bool finished() const { return finished_; }
  // How long the other side has sent no message.
  nanoseconds quiet() const { return Clock::now() - heard_; }

  void poll() {
    if (finished_) return;
    now_ = Clock::now();
    busy_ = false;
    read_control();
    if (!started_ && !start()) return;
    if (!sent_ || !received_) {
      if (now_ - heard_ > timeouts_.silence) {
        throw std::runtime_error("nothing heard from the other side for " +
                                 text_of(timeouts_.silence));
      }
      if (!server_) ping();
      if (!server_) report_progress();
      if (!sent_) send();
      if (!received_) receive();
      if (sent_ && received_) report_by_ = now_ + timeouts_.report;
    }
    control_.flush();
    if (!sent_ || !received_) return;
    if (peer_reported() && control_.flushed()) {
      finished_ = true;
    } else if (now_ >= report_by_) {
      throw std::runtime_error("timed out waiting for the counts of the other side");
    }
  }

  // Of a flow to this stream.
  void take_datagram(Stream& stream, std::span<const std::uint8_t> payload) {
    const auto header = UdpHeader::parse(payload);
    if (!header || header->id != id_ || !started_ || received_ || stream.received_all) return;
    if ((header->flags & kFin) != 0U) {
      stream.received_all = true;
      return;
    }
    if ((header->flags & kOpen) != 0U) return;
    count(stream, payload.size());
    ++total_received_.datagrams;
    if (header->sequence < stream.expected) {
      ++stream.reordered;
    } else {
      stream.expected = header->sequence + 1U;
    }
    // The clocks of the two computers differ, but always by the same time.
    const auto transit = static_cast<std::int64_t>(static_cast<std::uint64_t>(clock_now()) -
                                                   static_cast<std::uint64_t>(header->sent_at));
    if (stream.transit) {
      const auto difference =
          std::abs(static_cast<double>(transit) - static_cast<double>(*stream.transit));
      stream.jitter += (difference - stream.jitter) / 16.0;
    }
    stream.transit = transit;
  }

  milliseconds next_poll() const {
    if (busy_) return 0ms;
    auto out = 10ms;
    if (!started_ || sent_ || step_ == 0ns) return out;
    const auto now = Clock::now();
    for (const auto& stream : streams_) {
      if (stream.sent_all || !stream.next_send || stream.rest_of_write > 0) continue;
      out = std::clamp(std::chrono::floor<milliseconds>(*stream.next_send - now), 0ms, out);
    }
    return out;
  }

  PerfResult result() const {
    PerfResult out{params_, {}, {}, {}, {}, {}};
    (server_ ? out.server_sent : out.client_sent) = own_sent_;
    (server_ ? out.server_received : out.client_received) = own_received_;
    if (receives()) (server_ ? out.client_sent : out.server_sent) = peer_sent_;
    if (sends()) (server_ ? out.client_received : out.server_received) = peer_received_;
    if (rtt_.count > 0) out.rtt = rtt_;
    return out;
  }

 private:
  bool sends() const {
    return params_.direction != (server_ ? PerfDirection::kUp : PerfDirection::kDown);
  }
  bool receives() const {
    return params_.direction != (server_ ? PerfDirection::kDown : PerfDirection::kUp);
  }
  bool peer_reported() const {
    return (!receives() || peer_done_) && (!sends() || peer_has_result_);
  }

  void read_control() {
    // Bounded, as everything here, so that nobody can keep us from the rest.
    for (int i = 0; i < 64; ++i) {
      const auto message = control_.receive();
      if (!message) break;
      heard_ = now_;
      take(*message);
    }
    if (control_.ended() && !peer_reported()) {
      const auto& reason = control_.stream()->error();
      throw std::runtime_error("the other side ended the test" +
                               (reason.empty() ? "" : ": " + reason));
    }
  }

  void take(const Json& message) {
    const auto type = text_in(message, "type");
    if (type == "ping") {
      control_.send({{"type", "pong"}, {"t", number_in(message, "t")}});
    } else if (type == "pong") {
      const auto then = static_cast<std::uint64_t>(number_in(message, "t"));
      add_rtt(nanoseconds(
          std::max<std::int64_t>(0, static_cast<std::int64_t>(
                                        static_cast<std::uint64_t>(clock_now()) - then))));
    } else if (type == "ready") {
      ready_ = true;
    } else if (type == "done") {
      if (!peer_done_) peer_done_ = now_;
      peer_sent_ = parse_stats(message);
    } else if (type == "result") {
      peer_has_result_ = true;
      peer_received_ = parse_stats(message);
    } else if (type == "error") {
      throw std::runtime_error("the other side reports: " + text_in(message, "error"));
    }
  }

  void add_rtt(nanoseconds rtt) {
    rtt_.min = rtt_.count == 0 ? rtt : std::min(rtt_.min, rtt);
    rtt_.max = std::max(rtt_.max, rtt);
    ++rtt_.count;
    rtt_sum_ += static_cast<double>(rtt.count());
    rtt_.average = nanoseconds(
        static_cast<std::int64_t>(rtt_sum_ / static_cast<double>(rtt_.count)));
    last_rtt_ = rtt;
  }

  // The server says when all streams are there, which starts the test.
  bool start() {
    if (server_) {
      ready_ = std::all_of(streams_.begin(), streams_.end(),
                           [](const Stream& stream) { return stream.attached(); });
      if (ready_) control_.send({{"type", "ready"}});
    } else if (params_.udp && !ready_ && now_ >= next_opener_) {
      // The server cannot send to a flow before it has seen something from it.
      next_opener_ = now_ + kOpenerInterval;
      for (std::size_t i = 0; i < streams_.size(); ++i) send_mark(i, kOpen, 0);
    }
    if (!ready_) {
      if (now_ - created_ > timeouts_.handshake) {
        throw std::runtime_error("timed out waiting for the streams of the test");
      }
      return false;
    }
    started_ = true;
    started_at_ = heard_ = now_;
    next_ping_ = now_ + kPingInterval;
    if (!server_) next_progress_ = now_ + params_.interval;
    sent_ = !sends();
    received_ = !receives();
    return true;
  }

  void send_mark(std::size_t index, std::uint8_t flags, std::int64_t time) const {
    std::array<std::uint8_t, static_cast<std::size_t>(kPerfUdpHeader)> header;
    UdpHeader{id_, static_cast<std::uint16_t>(index), flags, 0U, time}.put(header);
    streams_[index].send_datagram(header);
  }

  void ping() {
    if (now_ < next_ping_) return;
    next_ping_ = now_ + kPingInterval;
    control_.send({{"type", "ping"}, {"t", clock_now()}});
  }

  void report_progress() {
    if (params_.interval == 0ns || now_ < next_progress_) return;
    next_progress_ += params_.interval * ((now_ - next_progress_) / params_.interval + 1);
    const auto since = [](const PerfCount& total, PerfCount& before) {
      const PerfCount out{total.bytes - before.bytes, total.datagrams - before.datagrams};
      before = total;
      return out;
    };
    const PerfProgress progress{now_ - started_at_, since(total_sent_, reported_sent_),
                                since(total_received_, reported_received_), last_rtt_};
    if (sends()) sent_intervals_.push_back(progress.sent);
    if (receives()) received_intervals_.push_back(progress.received);
    if (on_progress) on_progress(progress);
  }

  // Whether the stream has something to send now.
  bool may_send(Stream& stream) {
    const auto now = Clock::now();
    if (params_.bytes > 0 ? stream.sent >= params_.bytes : now - started_at_ >= params_.duration) {
      stream.sent_all = true;
      return false;
    }
    if (stream.rest_of_write > 0 || step_ == 0ns) return true;
    if (!stream.next_send) stream.next_send = now;
    if (now < *stream.next_send) return false;
    // Whoever is late sends more at once to catch up.
    *stream.next_send += step_;
    return true;
  }

  void send() {
    for (std::size_t i = 0; i < streams_.size(); ++i) {
      if (streams_[i].sent_all) continue;
      params_.udp ? send_udp(i) : send_tcp(i);
    }
    if (!std::all_of(streams_.begin(), streams_.end(),
                     [](const Stream& stream) { return stream.sent_all; })) {
      return;
    }
    own_sent_ = PerfStats{total_sent_, Clock::now() - started_at_, sent_intervals_, 0, {}};
    for (std::size_t i = 0; i < streams_.size(); ++i) {
      if (!params_.udp) {
        streams_[i].tcp->shutdown_write();
        continue;
      }
      for (int repeat = 0; repeat < kFinRepeat; ++repeat) send_mark(i, kFin, clock_now());
    }
    control_.send({{"type", "done"}, {"stats", stats_json(*own_sent_, false)}});
    sent_ = true;
  }

  void send_tcp(std::size_t index) {
    auto& stream = streams_[index];
    check(stream, index);
    std::size_t moved = 0U;
    while (moved < kTcpTurn) {
      if (!may_send(stream)) return;
      if (stream.rest_of_write == 0) {
        stream.rest_of_write = params_.bytes > 0
                                   ? std::min(params_.length, params_.bytes - stream.sent)
                                   : params_.length;
      }
      const auto written = stream.tcp->write(std::span<const std::uint8_t>(data_).first(
          static_cast<std::size_t>(stream.rest_of_write)));
      if (written == 0U) return;  // The network has to take some of it first.
      moved += written;
      stream.rest_of_write -= static_cast<std::int64_t>(written);
      stream.sent += static_cast<std::int64_t>(written);
      total_sent_.bytes += static_cast<std::int64_t>(written);
    }
    busy_ = true;
  }

  void send_udp(std::size_t index) {
    auto& stream = streams_[index];
    for (int i = 0; i < kUdpTurn; ++i) {
      if (!may_send(stream)) return;
      UdpHeader{id_, static_cast<std::uint16_t>(index), 0U, stream.sequence++, clock_now()}.put(
          data_);
      stream.send_datagram(data_);
      stream.sent += params_.length;
      total_sent_.bytes += params_.length;
      ++total_sent_.datagrams;
    }
    busy_ = true;
  }

  static void check(const Stream& stream, std::size_t index) {
    if (stream.tcp->failed()) {
      throw std::runtime_error("stream " + std::to_string(index) + ": " + stream.tcp->error());
    }
  }

  void count(Stream& stream, std::size_t bytes) {
    stream.last = Clock::now();
    if (!stream.first) stream.first = stream.last;
    total_received_.bytes += static_cast<std::int64_t>(bytes);
  }

  void receive() {
    const auto grace = params_.udp ? nanoseconds(kUdpGrace) : nanoseconds(kTcpGrace);
    const bool waited = peer_done_ && now_ - *peer_done_ >= grace;
    bool all = true;
    for (std::size_t i = 0; i < streams_.size(); ++i) {
      auto& stream = streams_[i];
      if (!stream.received_all) params_.udp ? receive_udp(stream) : receive_tcp(stream, i);
      all = all && (stream.received_all || waited);
    }
    if (!all) return;

    PerfStats stats{total_received_, 0ns, received_intervals_, 0, {}};
    std::optional<Clock::time_point> first;
    Clock::time_point last{};
    double jitter = 0.0;
    for (const auto& stream : streams_) {
      if (stream.first && (!first || *stream.first < *first)) first = stream.first;
      last = std::max(last, stream.last);
      stats.reordered += stream.reordered;
      jitter += stream.jitter;
    }
    if (first) stats.duration = last - *first;
    stats.jitter =
        nanoseconds(static_cast<std::int64_t>(jitter / static_cast<double>(streams_.size())));
    own_received_ = std::move(stats);
    control_.send({{"type", "result"}, {"stats", stats_json(*own_received_, false)}});
    received_ = true;
  }

  void receive_tcp(Stream& stream, std::size_t index) {
    if (!stream.early.empty()) {
      count(stream, stream.early.size());
      stream.early = {};
    }
    std::size_t moved = 0U;
    while (moved < kTcpTurn) {
      const auto data = stream.tcp->read_available(kTcpTurn);
      if (data.empty()) break;
      count(stream, data.size());
      moved += data.size();
    }
    if (moved >= kTcpTurn) {
      busy_ = true;
    } else if (stream.tcp->eof()) {
      stream.received_all = true;
    } else if (stream.tcp->failed()) {
      if (!peer_done_) check(stream, index);
      stream.received_all = true;
    }
  }

  void receive_udp(Stream& stream) {
    if (stream.client) return;  // The server hands out what comes for all flows.
    while (const auto datagram = stream.udp->receive()) take_datagram(stream, datagram->payload);
  }

  TestId id_;
  Control control_;
  PerfParams params_;
  bool server_;
  PerfTimeouts timeouts_;
  std::vector<Stream> streams_;
  std::vector<std::uint8_t> data_;
  nanoseconds step_{0};  // From one write to the next. Zero is as fast as possible.

  Clock::time_point created_;
  Clock::time_point now_{};
  Clock::time_point heard_;
  bool ready_ = false;
  bool started_ = false;
  bool finished_ = false;
  bool busy_ = false;  // Something ended only because its turn was over.
  Clock::time_point started_at_{};
  Clock::time_point next_opener_{};
  Clock::time_point next_ping_{};
  Clock::time_point next_progress_{};
  Clock::time_point report_by_{};

  bool sent_ = false;      // This side has sent and reported everything.
  bool received_ = false;  // The same for what it receives.
  PerfCount total_sent_, total_received_;
  PerfCount reported_sent_, reported_received_;
  std::vector<PerfCount> sent_intervals_, received_intervals_;
  std::optional<PerfStats> own_sent_, own_received_;

  std::optional<Clock::time_point> peer_done_;
  bool peer_has_result_ = false;
  std::optional<PerfStats> peer_sent_, peer_received_;

  PerfRtt rtt_;
  double rtt_sum_ = 0.0;
  std::optional<nanoseconds> last_rtt_;
};

}  // namespace

void check_perf_params(const PerfParams& params, const std::optional<PerfLimits>& limits) {
  const auto fail = [](const std::string& message) { throw std::invalid_argument(message); };
  const auto text = [](std::int64_t number) { return std::to_string(number); };
  if (params.bytes < 0) fail("negative byte count");
  if (params.bytes == 0) {
    if (params.duration <= 0ns) fail("a duration or byte count is required");
    if (limits && params.duration > limits->duration) {
      fail("duration " + text_of(params.duration) + " exceeds the server's limit of " +
           text_of(limits->duration));
    }
  }
  if (params.streams < 1) fail("at least one stream is required");
  // The header has two bytes for the number of a stream.
  if (params.streams > 65535) fail("too many streams");
  if (limits && params.streams > limits->streams) {
    fail(text(params.streams) + " streams exceeds the server's limit of " + text(limits->streams));
  }
  if (params.length < 1) fail("a positive length is required");
  if (params.udp && params.length < kPerfUdpHeader) {
    fail("UDP length " + text(params.length) + " is smaller than the " + text(kPerfUdpHeader) +
         "-byte header");
  }
  const auto longest = params.udp ? kMaxUdpLength : kMaxTcpLength;
  if (params.length > longest) {
    fail(std::string(params.udp ? "UDP" : "TCP") + " length " + text(params.length) + " exceeds " +
         text(longest));
  }
  if (params.bitrate < 0) fail("negative bitrate");
  if (params.interval != 0ns && params.interval < kMinInterval) {
    fail("interval " + text_of(params.interval) + " is shorter than " + text_of(kMinInterval));
  }
}

nlohmann::ordered_json perf_result_json(const PerfResult& result) {
  Json out{{"params", params_json(result.params)}};
  const auto add = [&](const char* name, const std::optional<PerfStats>& stats) {
    if (stats) out[name] = stats_json(*stats, true);
  };
  add("clientSent", result.client_sent);
  add("serverReceived", result.server_received);
  add("serverSent", result.server_sent);
  add("clientReceived", result.client_received);
  if (result.rtt) {
    out["rtt"] = Json{{"min", result.rtt->min.count()},
                      {"avg", result.rtt->average.count()},
                      {"max", result.rtt->max.count()},
                      {"count", result.rtt->count}};
  }
  return out;
}

struct PerfServer::Impl {
  // A connection that has not said yet what it is.
  struct Waiting {
    Control control;
    std::shared_ptr<void> kept;
    Clock::time_point until;
  };

  std::shared_ptr<LwipTcpListener> listener;
  std::shared_ptr<LwipUdpSocket> socket;
  PerfServerOptions options;
  std::list<Waiting> waiting{};
  Farewells farewells{};
  std::unique_ptr<Test> test{};
  std::string client{};  // Of the test.
  std::shared_ptr<void> kept{};
  Clock::time_point test_until{};

  static std::string name_of(const LwipTcpStream& stream) {
    return exit_node_target_text({stream.remote_address(), stream.remote_port()});
  }

  void log(const std::string& message) const {
    if (options.log) options.log(message);
  }

  void accept() {
    while (auto stream = listener->accept()) {
      if (waiting.size() >= kMaxWaiting) {
        close_quietly(*stream);
        continue;
      }
      auto opened = options.on_open ? options.on_open(*stream) : nullptr;
      waiting.push_back({Control(std::move(stream)), std::move(opened),
                         Clock::now() + options.timeouts.handshake});
    }
  }

  // Whether the connection has found its place, or has none.
  bool settle(Waiting& item) {
    const auto stream = item.control.stream();
    try {
      const auto message = item.control.receive();
      if (message) {
        const auto type = text_in(*message, "type");
        if (type == "hello") {
          begin(*message, item);
          return true;
        }
        if (type == "stream" && attach(*message, item)) return true;
        throw std::runtime_error("unexpected first message");
      }
      if (item.control.ended()) throw std::runtime_error("the connection ended at once");
      if (Clock::now() < item.until) return false;
      throw std::runtime_error("timed out waiting for the first message");
    } catch (const std::exception& e) {
      log(name_of(*stream) + ": " + e.what());
      close_quietly(*stream);
      return true;
    }
  }

  void begin(const Json& hello, Waiting& item) {
    PerfParams params;
    try {
      const auto* object = object_in(hello, "params");
      if (object == nullptr) throw std::invalid_argument("hello without params");
      params = parse_params(*object);
      check_perf_params(params, options.limits);
      if (test && test->quiet() < options.timeouts.abandoned) {
        throw std::runtime_error("the server is busy with another test");
      }
    } catch (const std::exception& e) {
      item.control.send({{"type", "error"}, {"error", e.what()}});
      farewells.add(std::move(item.control), std::move(item.kept));
      return;
    }
    if (test) end_test("its client has vanished");
    TestId id;
    randombytes_buf(id.data(), id.size());
    client = name_of(*item.control.stream());
    kept = std::move(item.kept);
    test = std::make_unique<Test>(params, id, true, std::move(item.control), options.timeouts);
    test->control().send({{"type", "ok"}, {"id", hex(id)}});
    // A number of bytes can take any time, so the limit counts for that too.
    test_until = Clock::now() + options.limits.duration + options.timeouts.handshake +
                 options.timeouts.report;
  }

  bool attach(const Json& message, Waiting& item) {
    const auto index = number_in(message, "stream");
    auto* stream = test ? find_stream(index, item.control.stream()->remote_address()) : nullptr;
    if (stream == nullptr || stream->attached() || test->params().udp ||
        text_in(message, "id") != hex(test->id())) {
      return false;
    }
    stream->early = item.control.take_rest();
    stream->tcp = item.control.stream();
    stream->kept = std::move(item.kept);
    return true;
  }

  // Only the client of the test has streams.
  Stream* find_stream(std::int64_t index, const Ip6Address& from) {
    if (from != test->control().stream()->remote_address() || index < 0 ||
        index >= static_cast<std::int64_t>(test->streams().size())) {
      return nullptr;
    }
    return &test->streams()[static_cast<std::size_t>(index)];
  }

  void receive_datagrams() {
    while (const auto datagram = socket->receive()) {
      const auto header = UdpHeader::parse(datagram->payload);
      if (!header || !test || header->id != test->id() || !test->params().udp) continue;
      auto* stream = find_stream(header->stream, datagram->remote_address);
      if (stream == nullptr) continue;
      const auto flow = std::pair(datagram->remote_address, datagram->remote_port);
      if (!stream->attached()) {
        stream->udp = socket;
        stream->client = flow;
        if (options.on_open_udp) stream->kept = options.on_open_udp(flow.first);
      }
      if (stream->client == flow) test->take_datagram(*stream, datagram->payload);
    }
  }

  void run_test() {
    if (!test) return;
    try {
      test->poll();
      if (!test->finished()) {
        if (Clock::now() < test_until) return;
        throw std::runtime_error("the test takes longer than the server allows");
      }
      if (options.on_result) options.on_result(client, test->result());
      end_test();
    } catch (const std::exception& e) {
      end_test(e.what());
    }
  }

  void end_test(const std::string& failure = {}) {
    if (!failure.empty()) {
      log("test from " + client + " failed: " + failure);
      test->control().send({{"type", "error"}, {"error", failure}});
    }
    farewells.add(std::move(test->control()), std::move(kept));
    test.reset();
  }
};

PerfServer::PerfServer(std::shared_ptr<LwipTcpListener> listener,
                       std::shared_ptr<LwipUdpSocket> socket, PerfServerOptions options)
    : impl_(std::make_unique<Impl>(
          Impl{std::move(listener), std::move(socket), std::move(options)})) {}

PerfServer::~PerfServer() = default;

void PerfServer::poll() {
  impl_->accept();
  for (auto it = impl_->waiting.begin(); it != impl_->waiting.end();) {
    it = impl_->settle(*it) ? impl_->waiting.erase(it) : std::next(it);
  }
  impl_->receive_datagrams();
  impl_->run_test();
  impl_->farewells.poll();
}

std::chrono::milliseconds PerfServer::next_poll() const {
  return impl_->test ? impl_->test->next_poll() : 10ms;
}

bool PerfServer::testing() const noexcept { return impl_->test != nullptr; }

PerfResult run_perf_client(const PerfParams& params, const PerfClientOptions& options) {
  check_perf_params(params);
  const auto wait_for = [&](const std::string& what, const auto& done) {
    const auto deadline = Clock::now() + options.timeouts.handshake;
    while (!done()) {
      if (Clock::now() >= deadline) throw std::runtime_error("timed out waiting for " + what);
      options.pump(10ms);
    }
  };
  const auto connected = [](const LwipTcpStream& stream) {
    if (stream.failed()) {
      throw std::runtime_error("cannot connect to the perf service: " + stream.error());
    }
    return stream.connected();
  };

  Control control(options.dial_tcp());
  TestId id{};
  try {
    wait_for("the perf service", [&] { return connected(*control.stream()); });
    control.send({{"type", "hello"}, {"params", params_json(params)}});
    std::optional<Json> reply;
    wait_for("the server's answer", [&] {
      control.flush();
      if ((reply = control.receive())) return true;
      if (control.ended()) throw std::runtime_error("the server ended the connection");
      return false;
    });
    const auto type = text_in(*reply, "type");
    if (type == "error") {
      throw std::runtime_error("server rejected the test: " + text_in(*reply, "error"));
    }
    const auto text = text_in(*reply, "id");
    std::size_t size = 0U;
    if (type != "ok" || text.size() != 2U * id.size() ||
        sodium_hex2bin(id.data(), id.size(), text.data(), text.size(), nullptr, &size, nullptr) !=
            0 ||
        size != id.size()) {
      throw std::runtime_error("unexpected answer of the server");
    }
  } catch (...) {
    close_quietly(*control.stream());
    throw;
  }

  Test test(params, id, false, std::move(control), options.timeouts);
  test.on_progress = options.on_progress;
  try {
    for (auto& stream : test.streams()) {
      params.udp ? void(stream.udp = options.dial_udp()) : void(stream.tcp = options.dial_tcp());
    }
    if (!params.udp) {
      for (std::size_t i = 0; i < test.streams().size(); ++i) {
        const auto& stream = test.streams()[i].tcp;
        wait_for("a stream of the test", [&] { return connected(*stream); });
        Control(stream).send({{"type", "stream"}, {"id", hex(id)}, {"stream", i}});
      }
    }
    for (test.poll(); !test.finished(); test.poll()) options.pump(test.next_poll());
  } catch (...) {
    close_quietly(*test.control().stream());
    throw;
  }
  // The server still waits for our counts.
  Farewells farewells;
  farewells.add(std::move(test.control()));
  for (farewells.poll(); !farewells.empty(); farewells.poll()) options.pump(10ms);
  return test.result();
}

}  // namespace tailcat
