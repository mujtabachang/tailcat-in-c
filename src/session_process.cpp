// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/session_process.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#if defined(__APPLE__)
#include <util.h>
#else
#include <pty.h>
#endif
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace tailcat {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

std::string variable(const char* name) {
  const char* value = std::getenv(name);
  return value == nullptr ? "" : value;
}

}  // namespace

#ifdef _WIN32

namespace {

struct Close {
  void operator()(HANDLE handle) const noexcept { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, Close>;

[[noreturn]] void fail(const std::string& what, DWORD error = GetLastError()) {
  throw std::runtime_error(what + ": " +
                           std::system_category().message(static_cast<int>(error)));
}

// The functions for terminals, which Windows has since version 10 1809.
struct Terminals {
  HRESULT(WINAPI* create)(COORD, HANDLE, HANDLE, DWORD, void**) = nullptr;
  HRESULT(WINAPI* resize)(void*, COORD) = nullptr;
  void(WINAPI* close)(void*) = nullptr;

  bool available() const noexcept {
    return create != nullptr && resize != nullptr && close != nullptr;
  }
};

const Terminals& terminals() {
  static const Terminals found = [] {
    Terminals out;
    const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    const auto find = [&](auto& function, const char* name) {
      const auto address = kernel == nullptr ? nullptr : GetProcAddress(kernel, name);
      static_assert(sizeof(function) == sizeof(address));
      std::memcpy(&function, &address, sizeof(function));
    };
    find(out.create, "CreatePseudoConsole");
    find(out.resize, "ResizePseudoConsole");
    find(out.close, "ClosePseudoConsole");
    return out;
  }();
  return found;
}

COORD windows_size(TerminalSize size) {
  const auto limit = [](int value) { return static_cast<SHORT>(std::clamp(value, 1, 32767)); };
  return {limit(size.width), limit(size.height)};
}

void make_pipe(Handle& read_end, Handle& write_end) {
  HANDLE read = nullptr;
  HANDLE write = nullptr;
  if (!CreatePipe(&read, &write, nullptr, 64U * 1024U)) fail("cannot create a pipe");
  read_end.reset(read);
  write_end.reset(write);
}

// The same choice as upstream: the shell set for OpenSSH if that is a PowerShell, or else
// the newest PowerShell.
std::string find_shell() {
  std::vector<std::string> candidates;
  char configured[MAX_PATH] = {};
  DWORD size = sizeof(configured);
  if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\OpenSSH", "DefaultShell", RRF_RT_REG_SZ,
                   nullptr, configured, &size) == ERROR_SUCCESS) {
    auto name = std::filesystem::path(configured).filename().string();
    std::transform(name.begin(), name.end(), name.begin(),
                   [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    if (name == "pwsh.exe" || name == "powershell.exe") candidates.emplace_back(configured);
  }
  candidates.emplace_back("pwsh.exe");
  candidates.push_back(variable("ProgramFiles") + "\\PowerShell\\7\\pwsh.exe");
  candidates.emplace_back("powershell.exe");
  for (const auto& candidate : candidates) {
    try {
      return find_program(candidate);
    } catch (const std::invalid_argument&) {
    }
  }
  return variable("SystemRoot") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
}

// Empty, which means the current directory, if there is no home directory.
std::wstring home_directory() {
  const wchar_t* const home = _wgetenv(L"USERPROFILE");
  std::error_code error;
  if (home == nullptr || !std::filesystem::is_directory(home, error)) return {};
  return home;
}

// For CreateProcessW, with one attribute.
class Attribute {
 public:
  Attribute(DWORD_PTR kind, void* value, SIZE_T size) {
    SIZE_T needed = 0U;
    (void)InitializeProcThreadAttributeList(nullptr, 1, 0, &needed);
    storage_.resize(needed);
    if (!InitializeProcThreadAttributeList(list(), 1, 0, &needed)) {
      fail("cannot prepare the program");
    }
    if (!UpdateProcThreadAttribute(list(), 0, kind, value, size, nullptr, nullptr)) {
      const DWORD error = GetLastError();
      DeleteProcThreadAttributeList(list());
      fail("cannot prepare the program", error);
    }
  }
  ~Attribute() { DeleteProcThreadAttributeList(list()); }
  Attribute(const Attribute&) = delete;
  Attribute& operator=(const Attribute&) = delete;

  LPPROC_THREAD_ATTRIBUTE_LIST list() noexcept {
    return reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
  }

 private:
  std::vector<std::uint8_t> storage_;
};

}  // namespace

struct SessionProcess::Impl {
  Handle process;
  Handle input;
  Handle output;
  Handle errors;
  void* terminal = nullptr;
  bool has_terminal = false;
  bool input_closed = false;
  bool output_ended = false;
  std::optional<int> code;
  Clock::time_point last_output;  // Or when the terminal was closed.

  ~Impl() {
    if (process && !code) TerminateProcess(process.get(), 1);
    // Windows does not wait for us to read from a terminal that nobody can read from.
    output.reset();
    close_terminal();
  }

  // Ends the programs that are left in the terminal. Windows can wait there until all
  // output has been read, so this has a thread of its own.
  void close_terminal() noexcept {
    if (terminal == nullptr) return;
    void* const closing = std::exchange(terminal, nullptr);
    try {
      std::thread([closing, close = terminals().close] { close(closing); }).detach();
    } catch (const std::system_error&) {
      output.reset();
      output_ended = true;
      terminals().close(closing);
    }
  }

  // Either with these three files, or in our terminal.
  void start(std::wstring line, const CommandEnvironment& extra, const std::wstring& directory,
             std::array<HANDLE, 3> files) {
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    // Without this, output would go to the terminal of this process, not to the new one.
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT |
                  CREATE_DEFAULT_ERROR_MODE;
    std::optional<Attribute> attribute;
    if (has_terminal) {
      constexpr DWORD_PTR kPseudoConsole = 0x00020016;  // Not in all versions of windows.h.
      attribute.emplace(kPseudoConsole, terminal, sizeof(terminal));
    } else {
      startup.StartupInfo.hStdInput = files[0];
      startup.StartupInfo.hStdOutput = files[1];
      startup.StartupInfo.hStdError = files[2];
      // Without this list, the program would keep files of other sessions open.
      attribute.emplace(static_cast<DWORD_PTR>(PROC_THREAD_ATTRIBUTE_HANDLE_LIST), files.data(),
                        sizeof(files));
      flags |= CREATE_NO_WINDOW;
    }
    startup.lpAttributeList = attribute->list();
    auto environment = windows_environment(extra);
    // Windows shows a window about some broken programs, and we would wait for somebody to
    // close it. The program itself does not get this setting.
    (void)SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    PROCESS_INFORMATION started{};
    if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, has_terminal ? FALSE : TRUE,
                        flags, environment.data(), directory.empty() ? nullptr : directory.c_str(),
                        &startup.StartupInfo, &started)) {
      fail("cannot start the program");
    }
    CloseHandle(started.hThread);
    process.reset(started.hProcess);
  }
};

SessionProcess::SessionProcess(const std::vector<std::string>& only_command,
                               const std::string& command, const CommandEnvironment& environment,
                               std::optional<TerminalSize> terminal)
    : impl_(std::make_unique<Impl>()) {
  std::wstring line;
  std::wstring directory;
  if (only_command.empty()) {
    line = windows_text(windows_command_line({find_shell(), "-NoLogo"}), CP_ACP);
    // What a client sends is UTF-8.
    if (!command.empty()) {
      line += L" -Command " + windows_text(windows_command_line({command}), CP_UTF8);
    }
    directory = home_directory();
  } else {
    line = windows_text(windows_command_line(only_command), CP_ACP);
  }

  Handle child_input;
  Handle child_output;
  Handle child_errors;
  make_pipe(child_input, impl_->input);
  make_pipe(impl_->output, child_output);
  // A program that does not read must not stop us.
  DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
  if (!SetNamedPipeHandleState(impl_->input.get(), &mode, nullptr, nullptr)) {
    fail("cannot set up a pipe");
  }
  if (terminal && terminals().available()) {
    const HRESULT result = terminals().create(windows_size(*terminal), child_input.get(),
                                              child_output.get(), 0, &impl_->terminal);
    if (FAILED(result)) fail("cannot create a terminal", static_cast<DWORD>(result));
    impl_->has_terminal = true;
    // If this process was told to ignore Ctrl-C, the program would ignore it as well.
    (void)SetConsoleCtrlHandler(nullptr, FALSE);
  } else {
    make_pipe(impl_->errors, child_errors);
    for (const auto* file : {&child_input, &child_output, &child_errors}) {
      if (!SetHandleInformation(file->get(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        fail("cannot set up a pipe");
      }
    }
  }
  impl_->start(std::move(line), environment, directory,
               {child_input.get(), child_output.get(), child_errors.get()});
}

void SessionProcess::resize(TerminalSize size) noexcept {
  if (impl_->terminal != nullptr) (void)terminals().resize(impl_->terminal, windows_size(size));
}

std::size_t SessionProcess::write_some(std::span<const std::uint8_t> data) {
  if (impl_->input_closed) return data.size();
  // Windows may refuse a write that does not fit as a whole.
  const auto amount = static_cast<DWORD>(std::min<std::size_t>(data.size(), 4096U));
  DWORD written = 0;
  if (WriteFile(impl_->input.get(), data.data(), amount, &written, nullptr)) return written;
  close_input();
  return data.size();
}

void SessionProcess::close_input() noexcept {
  impl_->input_closed = true;
  if (!impl_->has_terminal) impl_->input.reset();
}

std::size_t SessionProcess::read_some(bool errors, std::span<std::uint8_t> buffer) {
  const HANDLE file = errors ? impl_->errors.get() : impl_->output.get();
  if (file == nullptr) return 0U;
  DWORD available = 0;
  if (!PeekNamedPipe(file, nullptr, 0, nullptr, &available, nullptr)) {
    if (!errors) impl_->output_ended = true;
    return 0U;
  }
  if (available == 0) return 0U;
  DWORD count = 0;
  const auto wanted = static_cast<DWORD>(std::min<std::size_t>(available, buffer.size()));
  if (!ReadFile(file, buffer.data(), wanted, &count, nullptr)) return 0U;
  impl_->last_output = Clock::now();
  return count;
}

std::optional<int> SessionProcess::poll_exit() {
  auto& impl = *impl_;
  if (!impl.code) {
    if (WaitForSingleObject(impl.process.get(), 0) != WAIT_OBJECT_0) return std::nullopt;
    DWORD value = 1;
    if (!GetExitCodeProcess(impl.process.get(), &value)) value = 1;
    impl.code = static_cast<int>(value);
    impl.last_output = Clock::now();
    // Only then does Windows send the last output of a terminal.
    impl.close_terminal();
  }
  // The end of that output is the end of the pipe. The limit is for the case that Windows
  // cannot end another program in the terminal.
  if (impl.has_terminal && !impl.output_ended && Clock::now() - impl.last_output < 10s) {
    return std::nullopt;
  }
  return impl.code;
}

#else

namespace {

class File {
 public:
  File() = default;
  ~File() { close(); }
  File(const File&) = delete;
  File& operator=(const File&) = delete;

  int get() const noexcept { return fd_; }
  bool open() const noexcept { return fd_ >= 0; }
  void close() noexcept {
    if (fd_ >= 0) (void)::close(fd_);
    fd_ = -1;
  }
  void take(int fd) noexcept {
    close();
    fd_ = fd;
  }

 private:
  int fd_ = -1;
};

[[noreturn]] void fail(const char* what) {
  throw std::system_error(errno, std::generic_category(), what);
}

void make_pipe(File& read_end, File& write_end) {
  int ends[2] = {-1, -1};
  if (pipe(ends) != 0) fail("pipe");
  read_end.take(ends[0]);
  write_end.take(ends[1]);
}

void set_nonblocking(const File& file) {
  const int flags = fcntl(file.get(), F_GETFL, 0);
  if (flags < 0 || fcntl(file.get(), F_SETFL, flags | O_NONBLOCK) < 0) fail("fcntl");
}

winsize unix_size(TerminalSize size) {
  const auto limit = [](int value) {
    return static_cast<unsigned short>(std::clamp(value, 1, 65535));
  };
  winsize out{};
  out.ws_col = limit(size.width);
  out.ws_row = limit(size.height);
  return out;
}

// In the new process, with its standard files in place.
[[noreturn]] void run_child(const std::vector<std::string>& only_command,
                            const std::string& command, const CommandEnvironment& environment) {
  prepare_child(STDERR_FILENO + 1);
  for (const auto& [key, value] : environment) setenv(key.c_str(), value.c_str(), 1);
  if (!only_command.empty()) {
    std::vector<char*> arguments;
    for (const auto& argument : only_command) {
      arguments.push_back(const_cast<char*>(argument.c_str()));
    }
    arguments.push_back(nullptr);
    execv(arguments.front(), arguments.data());
    _exit(127);
  }
  const auto home = variable("HOME");
  if (!home.empty()) (void)!chdir(home.c_str());
  const auto configured_shell = variable("SHELL");
  const std::string shell = configured_shell.empty() ? "/bin/sh" : configured_shell;
  if (command.empty()) {
    execl(shell.c_str(), shell.c_str(), "-l", static_cast<char*>(nullptr));
  } else {
    execl(shell.c_str(), shell.c_str(), "-c", command.c_str(), static_cast<char*>(nullptr));
  }
  _exit(127);
}

}  // namespace

struct SessionProcess::Impl {
  pid_t pid = -1;
  File input;
  File output;  // Also takes the input if this is a terminal.
  File errors;
  bool has_terminal = false;
  bool input_closed = false;
  std::optional<int> code;

  ~Impl() {
    if (pid <= 0 || code) return;
    // A shell in a terminal ignores SIGTERM, but not the loss of its terminal.
    input.close();
    output.close();
    errors.close();
    (void)kill(pid, SIGTERM);
    const auto deadline = Clock::now() + 5s;
    int status = 0;
    while (waitpid(pid, &status, WNOHANG) == 0) {
      if (Clock::now() > deadline) (void)kill(pid, SIGKILL);
      std::this_thread::sleep_for(10ms);
    }
  }
};

SessionProcess::SessionProcess(const std::vector<std::string>& only_command,
                               const std::string& command, const CommandEnvironment& environment,
                               std::optional<TerminalSize> terminal)
    : impl_(std::make_unique<Impl>()) {
  File child_input;
  File child_output;
  File child_errors;
  if (terminal) {
    auto size = unix_size(*terminal);
    int ours = -1;
    int theirs = -1;
    if (openpty(&ours, &theirs, nullptr, nullptr, &size) != 0) fail("openpty");
    impl_->output.take(ours);
    child_output.take(theirs);
    impl_->has_terminal = true;
  } else {
    make_pipe(child_input, impl_->input);
    make_pipe(impl_->output, child_output);
    make_pipe(impl_->errors, child_errors);
    set_nonblocking(impl_->input);
    set_nonblocking(impl_->errors);
  }
  set_nonblocking(impl_->output);

  impl_->pid = fork();
  if (impl_->pid < 0) fail("fork");
  if (impl_->pid > 0) return;
  if (terminal && (setsid() < 0 || ioctl(child_output.get(), TIOCSCTTY, 0) < 0)) _exit(127);
  const int input = terminal ? child_output.get() : child_input.get();
  const int errors = terminal ? child_output.get() : child_errors.get();
  if (dup2(input, STDIN_FILENO) < 0 || dup2(child_output.get(), STDOUT_FILENO) < 0 ||
      dup2(errors, STDERR_FILENO) < 0) {
    _exit(127);
  }
  run_child(only_command, command, environment);
}

void SessionProcess::resize(TerminalSize size) noexcept {
  if (!impl_->has_terminal) return;
  auto window = unix_size(size);
  (void)ioctl(impl_->output.get(), TIOCSWINSZ, &window);
}

std::size_t SessionProcess::write_some(std::span<const std::uint8_t> data) {
  if (impl_->input_closed) return data.size();
  const auto& file = impl_->has_terminal ? impl_->output : impl_->input;
  const auto count = write(file.get(), data.data(), data.size());
  if (count >= 0) return static_cast<std::size_t>(count);
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0U;
  close_input();
  return data.size();
}

void SessionProcess::close_input() noexcept {
  impl_->input_closed = true;
  impl_->input.close();
}

std::size_t SessionProcess::read_some(bool errors, std::span<std::uint8_t> buffer) {
  const auto& file = errors ? impl_->errors : impl_->output;
  if (!file.open()) return 0U;
  const auto count = read(file.get(), buffer.data(), buffer.size());
  return count > 0 ? static_cast<std::size_t>(count) : 0U;
}

std::optional<int> SessionProcess::poll_exit() {
  if (impl_->code) return impl_->code;
  int status = 0;
  const auto result = waitpid(impl_->pid, &status, WNOHANG);
  if (result == 0 || (result < 0 && errno == EINTR)) return std::nullopt;
  if (result > 0 && WIFEXITED(status)) {
    impl_->code = WEXITSTATUS(status);
  } else {
    impl_->code = result > 0 && WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
  }
  return impl_->code;
}

#endif

SessionProcess::~SessionProcess() = default;
bool SessionProcess::has_terminal() const noexcept { return impl_->has_terminal; }

}  // namespace tailcat
