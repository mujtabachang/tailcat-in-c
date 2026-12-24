// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Commands that run for a connection. This program is its own command: started with
// "--child", it does what the next argument says. One network stack plays both client
// and server: what it sends comes back to it.

#include "tailcat/command_process.hpp"
#include "tailcat/exec_service.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/platform.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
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

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::CommandProcess;
using tailcat::ServedCommand;

constexpr tailcat::Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                          0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};
// Each tunnel has its own, because lwIP keeps those of ended connections for a while.
std::uint16_t g_port = 1000U;

std::string g_self;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

std::string text(const Bytes& bytes) { return {bytes.begin(), bytes.end()}; }
Bytes bytes(std::string_view text) { return {text.begin(), text.end()}; }

std::string pattern(std::size_t size) {
  std::string out(size, '\0');
  for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<char>((i * 31U + i / 251U) & 0xffU);
  return out;
}

void write_out(std::string_view data) { tailcat::write_stdout_all(bytes(data)); }

void close_standard_input() {
#ifdef _WIN32
  CloseHandle(GetStdHandle(STD_INPUT_HANDLE));
#else
  (void)close(STDIN_FILENO);
#endif
}

// What this program does as a command.
int child(const std::vector<std::string>& args) {
  tailcat::prepare_binary_stdio();
  const auto& what = args.at(0);
  if (what == "echo") {
    for (;;) {
      const auto data = tailcat::read_stdin_some();
      if (data.empty()) return 0;
      tailcat::write_stdout_all(data);
    }
  }
  if (what == "count") {
    std::size_t size = 0U;
    for (auto data = tailcat::read_stdin_some(); !data.empty(); data = tailcat::read_stdin_some()) {
      size += data.size();
    }
    write_out(std::to_string(size));
    return 0;
  }
  if (what == "arguments") {
    for (std::size_t i = 1; i < args.size(); ++i) write_out("[" + args[i] + "]");
    return 0;
  }
  if (what == "variable") {
    const char* value = std::getenv(args.at(1).c_str());
    write_out(value == nullptr ? "(none)" : value);
    return 0;
  }
  if (what == "status") return std::stoi(args.at(1));
  if (what == "one") {  // Answers the first bytes at once, and leaves the rest.
    (void)tailcat::read_stdin_some(1U);
    write_out(pattern(std::stoul(args.at(1))));
    return 0;
  }
  if (what == "deaf") {
    close_standard_input();
    std::this_thread::sleep_for(300ms);
    write_out("end");
    return 0;
  }
  if (what == "flood") {
    const auto data = pattern(64U * 1024U);
    for (;;) write_out(data);
  }
  if (what == "sleep") {
    std::this_thread::sleep_for(std::chrono::milliseconds(std::stoi(args.at(1))));
    return 0;
  }
  return 99;
}

std::vector<std::string> self(std::vector<std::string> args) {
  args.insert(args.begin(), {g_self, "--child"});
  return args;
}

void wait_for(const std::function<bool()>& done, const std::string& what,
              std::chrono::seconds limit = 20s) {
  const auto deadline = std::chrono::steady_clock::now() + limit;
  while (!done()) {
    require(std::chrono::steady_clock::now() < deadline, "timed out: " + what);
    std::this_thread::sleep_for(1ms);
  }
}

struct Result {
  std::string output;
  int code = -1;
};

Result run(const std::vector<std::string>& args, const std::string& input = "",
           const tailcat::CommandEnvironment& extra = {}) {
  CommandProcess command(self(args), extra);
  Result out;
  const auto data = bytes(input);
  std::size_t sent = 0U;
  wait_for(
      [&] {
        sent += command.write_some(std::span<const std::uint8_t>(data).subspan(sent));
        if (sent == data.size()) command.close_input();
        out.output += text(command.read_some(16U * 1024U));
        return command.output_ended();
      },
      args.front());
  wait_for([&] { return command.poll_exit().has_value(); }, "end of " + args.front());
  out.code = *command.poll_exit();
  return out;
}

void test_find_program() {
  const std::filesystem::path path(g_self);
  require(tailcat::find_program(g_self) == g_self, "a path stays as it is");
#ifdef _WIN32
  const std::string known = "cmd";
  require(tailcat::find_program((path.parent_path() / path.stem()).string()) ==
              (path.parent_path() / path.stem()).string() + ".exe" ||
              std::filesystem::exists(tailcat::find_program(
                  (path.parent_path() / path.stem()).string())),
          "the extension can be left out");
#else
  const std::string known = "sh";
#endif
  const auto found = tailcat::find_program(known);
  require(std::filesystem::path(found).is_absolute() && std::filesystem::exists(found),
          "a program in PATH");
  for (const std::string name : {"", "no-such-program-of-tailcat", "./no-such-program"}) {
    bool refused = false;
    try {
      (void)tailcat::find_program(name);
    } catch (const std::invalid_argument&) {
      refused = true;
    }
    require(refused, "found a program for '" + name + "'");
  }
  // A program in the current directory does not count.
  bool refused = false;
  try {
    (void)tailcat::find_program(path.filename().string());
  } catch (const std::invalid_argument&) {
    refused = true;
  }
  require(refused, "found a program outside of PATH");
}

void test_process() {
  const std::vector<std::string> arguments{
      "arguments", "", "a b", "say \"hi\"", R"(C:\dir\)", R"(a\\"b c\)", "tab\there", "$HOME", "*"};
  std::string expected;
  for (std::size_t i = 1; i < arguments.size(); ++i) expected += "[" + arguments[i] + "]";
  const auto got = run(arguments);
  require(got.output == expected && got.code == 0, "arguments changed: " + got.output);

  require(run({"variable", "TAILCAT_TEST_A"}, "", {{"TAILCAT_TEST_A", "x = y"}}).output == "x = y",
          "an added variable");
  require(run({"variable", "PATH"}).output == std::getenv("PATH"), "an inherited variable");
  require(run({"variable", "PATH"}, "", {{"PATH", "other"}}).output == "other",
          "a replaced variable");
  require(run({"status", "3"}).code == 3, "the exit code");

  const auto data = pattern(3'000'000U);
  require(run({"echo"}, data).output == data, "3 MB through a command");
}

void test_broken_program() {
  const auto broken = std::filesystem::temp_directory_path() /
                      ("tailcat-exec-test-" +
                       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                       ".exe");
  std::ofstream(broken) << "not a program";
  std::filesystem::permissions(broken, std::filesystem::perms::owner_all);
  bool failed = false;
  try {
    CommandProcess command({broken.string()}, {});
  } catch (const std::exception& e) {
    failed = std::string_view(e.what()).find(broken.string()) != std::string_view::npos;
  }
  std::filesystem::remove(broken);
  require(failed, "a file that is no program must fail to start");
}

// A client and a server that runs a command for each connection.
struct Tunnel {
  explicit Tunnel(const std::vector<std::string>& args, ServedCommand::Environment environment = {})
      : stack(kAddress, [this](Bytes packet) { packets.push_back(std::move(packet)); }),
        listener(stack.listen(++g_port)),
        served(self(args), std::move(environment)) {}

  std::deque<Bytes> packets;
  tailcat::LwipStack stack;
  std::shared_ptr<tailcat::LwipTcpListener> listener;
  ServedCommand served;
  std::shared_ptr<void> kept;

  void step() {
    for (auto count = packets.size(); count > 0U; --count) {
      const auto packet = std::move(packets.front());
      packets.pop_front();
      stack.input_ip(packet);
    }
    stack.poll();
    while (auto stream = listener->accept()) served.serve(std::move(stream), kept);
    served.poll();
  }

  void run_until(const std::function<bool()>& done, const std::string& what) {
    wait_for(
        [&] {
          step();
          return done();
        },
        what);
  }

  std::shared_ptr<tailcat::LwipTcpStream> connect() {
    auto client = stack.connect(kAddress, g_port);
    run_until([&] { return client->connected(); }, "connect");
    return client;
  }

  // Sends all of the message, and returns what comes back up to the end.
  std::string ask(const std::string& message, bool shut = true) {
    const auto client = connect();
    const auto data = bytes(message);
    std::size_t sent = 0U;
    std::string answer;
    bool open = true;
    run_until(
        [&] {
          sent += client->write(std::span<const std::uint8_t>(data).subspan(sent));
          if (shut && open && sent == data.size()) {
            client->shutdown_write();
            open = false;
          }
          answer += text(client->read_available());
          require(!client->failed(), "the connection failed: " + client->error());
          return client->eof() && client->buffered() == 0U;
        },
        "answer");
    client->close();
    run_until([&] { return served.running() == 0U; }, "end of the command");
    return answer;
  }
};

void test_connections() {
  const auto data = pattern(2'000'000U);
  require(Tunnel({"echo"}).ask(data) == data, "2 MB through a connection");
  require(Tunnel({"count"}).ask(data) == "2000000", "the command sees the end of the input");
  require(Tunnel({"variable", "WHO"}, [](const tailcat::LwipTcpStream& stream) {
            require(stream.local_port() == g_port && stream.remote_port() != 0U, "ports");
            return tailcat::CommandEnvironment{{"WHO", "peer"}};
          }).ask("") == "peer",
          "variables of the connection");

  // The command ends first, while the client still sends or just waits.
  const auto answer = pattern(400'000U);
  require(Tunnel({"one", "400000"}).ask("x", false) == answer, "the client need not end first");
  require(Tunnel({"one", "400000"}).ask(data) == answer, "an answer before all was sent");
  require(Tunnel({"deaf"}).ask(data) == "end", "a command that closes its input");

  Tunnel tunnel({"echo"});
  tunnel.kept = std::make_shared<int>(1);
  const std::weak_ptr<void> kept = tunnel.kept;
  const auto client = tunnel.connect();
  tunnel.run_until([&] { return tunnel.served.running() == 1U; }, "start");
  tunnel.kept.reset();
  require(!kept.expired(), "kept until the end");
  client->shutdown_write();
  tunnel.run_until([&] { return kept.expired(); }, "end");
}

// A command must not hold the input of another one open.
void test_two_commands() {
  CommandProcess first(self({"count"}), {});
  CommandProcess second(self({"sleep", "5000"}), {});
  first.close_input();
  wait_for([&] { return first.poll_exit().has_value(); }, "end of the first command", 3s);
  require(!second.poll_exit(), "the second command still runs");
}

void test_vanished_client() {
  Tunnel tunnel({"flood"});  // Ends only when it can write no more.
  {
    const auto client = tunnel.connect();
    tunnel.run_until([&] { return client->buffered() > 0U; }, "first output");
  }  // Resets the connection.
  tunnel.run_until([&] { return tunnel.served.running() == 0U; }, "end after a reset");
}

void test_limit() {
  Tunnel tunnel({"echo"});
  std::vector<std::shared_ptr<tailcat::LwipTcpStream>> clients;
  // Many more would take long on a slow computer.
  constexpr std::size_t kSome = 20U;
  static_assert(kSome < ServedCommand::kMaxRunning);
  for (std::size_t i = 0; i < kSome; ++i) clients.push_back(tunnel.connect());
  tunnel.run_until([&] { return tunnel.served.running() == kSome; }, "many commands");
  for (std::size_t i = 0; i < kSome; ++i) {
    const auto message = bytes("client " + std::to_string(i));
    require(clients[i]->write(message) == message.size(), "short write");
    clients[i]->shutdown_write();
  }
  for (std::size_t i = 0; i < kSome; ++i) {
    std::string answer;
    tunnel.run_until(
        [&] {
          answer += text(clients[i]->read_available());
          return clients[i]->eof() && clients[i]->buffered() == 0U;
        },
        "answer of one of many");
    require(answer == "client " + std::to_string(i), "mixed up answers");
  }
  tunnel.run_until([&] { return tunnel.served.running() == 0U; }, "end of all");
}

}  // namespace

int main(int argc, char** argv) {
  const std::vector<std::string> args(argv + 1, argv + argc);
  try {
    if (!args.empty() && args.front() == "--child") {
      return child({args.begin() + 1, args.end()});
    }
    tailcat::initialize_platform();
    tailcat::ignore_broken_pipes();
    g_self = std::filesystem::absolute(argv[0]).string();
    const std::vector<std::pair<const char*, void (*)()>> tests = {
        {"find a program", test_find_program},
        {"run a program", test_process},
        {"a broken program", test_broken_program},
        {"two commands", test_two_commands},
        {"connections", test_connections},
        {"a vanished client", test_vanished_client},
        {"many connections", test_limit},
    };
    for (const auto& [name, test] : tests) {
      std::cerr << "- " << name << std::endl;  // Shows where the test hangs, if it does.
      test();
    }
  } catch (const std::exception& e) {
    std::cerr << "exec test failed: " << e.what() << '\n';
    return EXIT_FAILURE;
  }
  std::cout << "exec tests passed\n";
  return EXIT_SUCCESS;
}
