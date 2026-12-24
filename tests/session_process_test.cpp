// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The programs of SSH sessions, with pipes and in a terminal. This program is its own
// command: started with "--child", it does what the next argument says.

#include "tailcat/command_process.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/session_process.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using tailcat::SessionProcess;
using tailcat::TerminalSize;

std::string g_self;

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

// Readable, although a terminal sends control characters.
std::string shown(std::string_view text) {
  std::string out;
  for (const char c : text.substr(text.size() > 1500U ? text.size() - 1500U : 0U)) {
    if (c == '\n' || (c >= ' ' && c <= '~')) {
      out += c;
    } else {
      constexpr std::string_view digits = "0123456789abcdef";
      const auto value = static_cast<unsigned char>(c);
      out += {'<', digits[value >> 4U], digits[value & 15U], '>'};
    }
  }
  return out;
}

// Without control sequences, which Windows also puts in the middle of a text.
std::string plain(std::string_view text) {
  std::string out;
  std::size_t i = 0U;
  const auto skip_to = [&](auto end) {
    while (i < text.size() && !end(text[i])) ++i;
    ++i;
  };
  while (i < text.size()) {
    const char c = text[i++];
    if (c != '\x1b') {
      out += c;
    } else if (i < text.size()) {
      const char kind = text[i++];
      if (kind == '[') skip_to([](char end) { return end >= '@' && end <= '~'; });
      if (kind == ']') skip_to([](char end) { return end == '\x07'; });
    }
  }
  return out;
}

std::string terminal_size() {
#ifdef _WIN32
  CONSOLE_SCREEN_BUFFER_INFO info{};
  if (!GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) return "none";
  return std::to_string(info.srWindow.Right - info.srWindow.Left + 1) + "x" +
         std::to_string(info.srWindow.Bottom - info.srWindow.Top + 1);
#else
  winsize size{};
  if (isatty(STDIN_FILENO) == 0 || ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0) return "none";
  return std::to_string(size.ws_col) + "x" + std::to_string(size.ws_row);
#endif
}

unsigned long own_id() {
#ifdef _WIN32
  return GetCurrentProcessId();
#else
  return static_cast<unsigned long>(getpid());
#endif
}

bool runs(unsigned long id) {
#ifdef _WIN32
  const HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, id);
  if (process == nullptr) return false;
  const bool ended = WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
  CloseHandle(process);
  return !ended;
#else
  return kill(static_cast<pid_t>(id), 0) == 0;
#endif
}

// What this program does as a command. Texts have no spaces, because Windows can replace
// those in a terminal.
int child(const std::vector<std::string>& args) {
  const auto& what = args.at(0);
  if (what == "lines") {  // Answers each line.
    std::cout << "size=" << terminal_size() << std::endl;
    for (std::string line; std::getline(std::cin, line);) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line == "end") return 3;
      std::cout << (line == "size" ? "size=" + terminal_size() : "got=" + line) << std::endl;
    }
    return 4;
  }
  if (what == "many") {
    for (int i = 1; i <= 3000; ++i) std::cout << "line=" << i << ".\n";
    std::cout << std::flush;
    return 5;
  }
  if (what == "sleep") {
    std::cout << "id=" << own_id() << "." << std::endl;
    std::this_thread::sleep_for(60s);
    return 6;
  }
  if (what == "count") {  // Begins to read late.
    std::this_thread::sleep_for(500ms);
    tailcat::prepare_binary_stdio();
    std::size_t size = 0U;
    for (auto data = tailcat::read_stdin_some(); !data.empty(); data = tailcat::read_stdin_some()) {
      size += data.size();
    }
    std::cout << "count=" << size << std::endl;
    std::cerr << "problem" << std::endl;
    return 7;
  }
  if (what == "deaf") {
#ifdef _WIN32
    CloseHandle(GetStdHandle(STD_INPUT_HANDLE));
#else
    (void)close(STDIN_FILENO);
#endif
    std::this_thread::sleep_for(500ms);
    return 8;
  }
  if (what == "variable") {
    const char* value = std::getenv(args.at(1).c_str());
    std::cout << "value=" << (value == nullptr ? "(none)" : value) << std::endl;
    return 0;
  }
  return 99;
}

class Session {
 public:
  Session(const std::vector<std::string>& args, const std::string& command,
          std::optional<TerminalSize> terminal,
          const tailcat::CommandEnvironment& environment = {})
      : process(std::make_unique<SessionProcess>(self(args), command, environment, terminal)) {}

  void write(std::string_view text) {
    const std::vector<std::uint8_t> data(text.begin(), text.end());
    std::size_t sent = 0U;
    wait_for(
        [&] {
          for (std::size_t taken = 1U; taken > 0U && sent < data.size(); sent += taken) {
            taken = process->write_some(std::span<const std::uint8_t>(data).subspan(sent));
          }
          return sent == data.size();
        },
        "input");
  }

  void expect(const std::string& text) {
    wait_for([&] { return shows(text); }, text);
  }

  bool shows(const std::string& text) const {
    return plain(output).find(text) != std::string::npos;
  }

  // The number after "id=".
  std::optional<unsigned long> id() const {
    const auto text = plain(output);
    for (std::size_t at = 0U; (at = text.find("id=", at)) != std::string::npos;) {
      at += 3U;
      const auto end = text.find('.', at);
      if (end != std::string::npos && end > at &&
          text.find_first_not_of("0123456789", at) == end) {
        return std::stoul(text.substr(at, end - at));
      }
    }
    return std::nullopt;
  }

  unsigned long expect_id() {
    wait_for([&] { return id().has_value(); }, "process id");
    return *id();
  }

  // The exit code, once all output is here. Reads like the SSH server.
  int finish() {
    std::optional<int> code;
    int quiet = 0;
    wait_for(
        [&] {
          code = process->poll_exit();
          quiet = read() ? 0 : quiet + 1;
          return code && quiet >= 5;
        },
        "the end");
    return *code;
  }

  std::unique_ptr<SessionProcess> process;
  std::string output;
  std::string errors;

 private:
  static std::vector<std::string> self(std::vector<std::string> args) {
    if (!args.empty()) args.insert(args.begin(), {g_self, "--child"});
    return args;
  }

  bool read() {
    std::array<std::uint8_t, 4096U> buffer;
    const auto count = process->read_some(false, buffer);
    output.append(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
    const auto error_count = process->read_some(true, buffer);
    errors.append(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(error_count));
    return count + error_count > 0U;
  }

  void wait_for(const std::function<bool()>& done, const std::string& what) {
    const auto deadline = Clock::now() + 60s;
    while (!done()) {
      if (Clock::now() > deadline) {
        throw std::runtime_error("timed out: " + what + ", after this output:\n" + shown(output) +
                                 "\n" + shown(errors));
      }
      if (!read()) std::this_thread::sleep_for(2ms);
    }
  }
};

void test_pipes() {
  Session session({"count"}, "", std::nullopt);
  require(!session.process->has_terminal(), "a terminal that nobody asked for");
  session.write(std::string(1'000'000U, 'x'));  // More than a pipe holds.
  session.process->close_input();
  require(session.finish() == 7, "exit code with pipes");
  require(session.output.starts_with("count=1000000"), "input: " + shown(session.output));
  require(session.errors.starts_with("problem"), "errors: " + shown(session.errors));

  Session deaf({"deaf"}, "", std::nullopt);
  deaf.write(std::string(1'000'000U, 'x'));  // Must not wait for ever.
  require(deaf.finish() == 8, "exit code of a program that does not read");
}

void test_environment() {
  Session session({"variable", "TAILCAT_TEST"}, "", std::nullopt,
                  {{"TAILCAT_TEST", "1"}, {"TAILCAT_TEST", "2"}});
  require(session.finish() == 0 && session.output.starts_with("value=2"),
          "variable: " + shown(session.output));
}

void test_terminal() {
  Session session({"lines"}, "", TerminalSize{101, 31});
  require(session.process->has_terminal(), "no terminal");
  session.expect("size=101x31");
  session.write("hello\r");
  session.expect("got=hello");
  session.process->resize({90, 25});
  // Windows changes the size a little later.
  for (int i = 0; i < 100 && !session.shows("size=90x25"); ++i) {
    session.write("size\r");
    std::this_thread::sleep_for(50ms);
    session.write("next" + std::to_string(i) + "\r");
    session.expect("got=next" + std::to_string(i));
  }
  session.expect("size=90x25");
  session.process->close_input();  // The program must still be able to end by itself.
  std::this_thread::sleep_for(200ms);
  require(!session.process->poll_exit(), "the end of the input ended the terminal");
}

void test_last_output() {
  for (int i = 0; i < 5; ++i) {
    Session session({"many"}, "", TerminalSize{});
    const int code = session.finish();
    require(code == 5, "exit code in a terminal: " + std::to_string(code));
    require(session.shows("line=3000."), "lost the last output: " + shown(session.output));
  }
}

void test_interrupt() {
  Session session({"sleep"}, "", TerminalSize{});
  (void)session.expect_id();
  session.write("\x03");
  const int code = session.finish();
  require(code != 0 && code != 6, "Ctrl-C: " + std::to_string(code));
}

void test_vanished_client() {
  for (const bool terminal : {false, true}) {
    Session session({"sleep"}, "", terminal ? std::optional(TerminalSize{}) : std::nullopt);
    const auto id = session.expect_id();
    require(runs(id), "the program does not run");
    const auto started = Clock::now();
    session.process.reset();
    require(Clock::now() - started < 5s, "ending a program takes long");
    for (int i = 0; i < 500 && runs(id); ++i) std::this_thread::sleep_for(10ms);
    require(!runs(id), "the program still runs without its client");
  }
}

void test_shell() {
#ifdef _WIN32
  const std::string command =
      "Write-Output \"a  b\"; Write-Output ([int][char]'\xc3\xbc'); (Get-Location).Path; exit 5";
  const std::string line_end = "\r\n";
  const char* const home = std::getenv("USERPROFILE");
#else
  const std::string command = "echo \"a  b\"; printf '%s' '\xc3\xbc' | wc -c | tr -d ' '; pwd; exit 5";
  const std::string line_end = "\n";
  const char* const home = std::getenv("HOME");
#endif
  Session session({}, command, std::nullopt);
  const int code = session.finish();
  require(code == 5, "exit code of a command: " + std::to_string(code) + shown(session.errors));
#ifdef _WIN32
  const std::string number = "252";
#else
  const std::string number = "2";
#endif
  const auto expected = "a  b" + line_end + number + line_end;
  require(session.output.starts_with(expected), "command: " + shown(session.output));
  require(home != nullptr && session.output.substr(expected.size()) == home + line_end,
          "home directory: " + shown(session.output));
}

void test_shell_in_terminal() {
  Session session({}, "", TerminalSize{});
#ifdef _WIN32
  session.write("echo \"a$(40+2)b\"\r");
#else
  session.write("echo \"a$((40+2))b\"\r");
#endif
  session.expect("a42b");
  session.write("exit 9\r");
  const int code = session.finish();
  require(code == 9, "exit code of a shell: " + std::to_string(code));
}

// A shell in a terminal ignores a request to end.
void test_vanished_client_of_shell() {
  auto session = std::make_unique<Session>(std::vector<std::string>{}, "", TerminalSize{});
#ifdef _WIN32
  session->write("echo \"id=$PID.\"\r");
#else
  session->write("echo \"id=$$.\"\r");
#endif
  const auto id = session->expect_id();
  const auto started = Clock::now();
  session.reset();
  require(Clock::now() - started < 8s, "ending a shell takes long");
  for (int i = 0; i < 1000 && runs(id); ++i) std::this_thread::sleep_for(10ms);
  require(!runs(id), "the shell still runs without its client");
}

}  // namespace

int main(int argc, char** argv) {
  const std::vector<std::string> args(argv + 1, argv + argc);
  try {
    if (!args.empty() && args.front() == "--child") {
      return child({args.begin() + 1, args.end()});
    }
    tailcat::ignore_broken_pipes();
#ifndef _WIN32
    (void)setenv("SHELL", "/bin/sh", 1);
#endif
    g_self = std::filesystem::absolute(argv[0]).string();
    const std::vector<std::pair<const char*, void (*)()>> tests = {
        {"pipes", test_pipes},
        {"environment", test_environment},
        {"terminal", test_terminal},
        {"last output", test_last_output},
        {"Ctrl-C", test_interrupt},
        {"a vanished client", test_vanished_client},
        {"a command in the shell", test_shell},
        {"the shell in a terminal", test_shell_in_terminal},
        {"a vanished client of a shell", test_vanished_client_of_shell},
    };
    for (const auto& [name, test] : tests) {
      std::cerr << "- " << name << std::flush;  // Shows where the test hangs, if it does.
      const auto started = Clock::now();
      test();
      std::cerr << ": "
                << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started)
                       .count()
                << " ms" << std::endl;
    }
  } catch (const std::exception& e) {
    std::cerr << "session process test failed: " << e.what() << '\n';
    return EXIT_FAILURE;
  }
  std::cout << "session process tests passed\n";
  return EXIT_SUCCESS;
}
