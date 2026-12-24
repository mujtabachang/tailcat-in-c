// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/command_process.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif
#endif

namespace tailcat {
namespace {

namespace fs = std::filesystem;

std::vector<std::string> split(std::string_view text, char separator) {
  std::vector<std::string> out;
  for (;;) {
    const auto end = text.find(separator);
    out.emplace_back(text.substr(0U, end));
    if (end == std::string_view::npos) return out;
    text.remove_prefix(end + 1U);
  }
}

std::string variable(const char* name) {
  const char* value = std::getenv(name);
  return value == nullptr ? "" : value;
}

bool is_program(const fs::path& path) {
  std::error_code error;
  if (!fs::is_regular_file(path, error)) return false;
#ifdef _WIN32
  return true;
#else
  return access(path.c_str(), X_OK) == 0;
#endif
}

// Windows finds "name.exe" for "name".
std::optional<std::string> program_at(const fs::path& path) {
#ifdef _WIN32
  auto extensions = variable("PATHEXT");
  if (extensions.empty()) extensions = ".COM;.EXE;.BAT;.CMD";
  if (path.has_extension() && is_program(path)) return path.string();
  for (const auto& extension : split(extensions, ';')) {
    if (extension.empty()) continue;
    const fs::path candidate = path.string() + extension;
    if (is_program(candidate)) return candidate.string();
  }
  return std::nullopt;
#else
  return is_program(path) ? std::optional(path.string()) : std::nullopt;
#endif
}

bool is_path(const std::string& name) {
#ifdef _WIN32
  return name.find_first_of("/\\:") != std::string::npos;
#else
  return name.find('/') != std::string::npos;
#endif
}

}  // namespace

std::string find_program(const std::string& name) {
  if (name.empty()) throw std::invalid_argument("the command to run has no name");
  if (is_path(name)) {
    if (auto found = program_at(name)) return *found;
    throw std::invalid_argument("there is no program at " + name);
  }
#ifdef _WIN32
  constexpr char separator = ';';
#else
  constexpr char separator = ':';
#endif
  for (const auto& directory : split(variable("PATH"), separator)) {
    // An empty or relative entry would run what happens to be in the current directory.
    if (!fs::path(directory).is_absolute()) continue;
    if (auto found = program_at(fs::path(directory) / name)) return *found;
  }
  throw std::invalid_argument("there is no program " + name + " in PATH");
}

std::string command_text(const std::vector<std::string>& argv) {
  std::string out;
  for (const auto& argument : argv) out += (out.empty() ? "" : " ") + argument;
  return out;
}

#ifdef _WIN32

void ignore_broken_pipes() {}

std::string windows_command_line(const std::vector<std::string>& argv) {
  std::string out;
  for (const auto& argument : argv) {
    if (!out.empty()) out += ' ';
    // Some programs would replace * and ? outside of quotes by the names of files.
    if (!argument.empty() && argument.find_first_of(" \t\n\v\"*?") == std::string::npos) {
      out += argument;
      continue;
    }
    // Backslashes count only before a quote, where each needs another one.
    out += '"';
    std::size_t backslashes = 0U;
    for (const char c : argument) {
      if (c == '\\') {
        ++backslashes;
        continue;
      }
      out.append(c == '"' ? 2U * backslashes + 1U : backslashes, '\\');
      backslashes = 0U;
      out += c;
    }
    out.append(2U * backslashes, '\\');
    out += '"';
  }
  return out;
}

std::wstring windows_text(std::string_view text, unsigned int code_page) {
  const int size = static_cast<int>(text.size());
  std::wstring out(text.size(), L'\0');  // It never needs more characters than bytes.
  out.resize(static_cast<std::size_t>(
      size == 0 ? 0 : MultiByteToWideChar(code_page, 0, text.data(), size, out.data(), size)));
  return out;
}

std::wstring windows_environment(const CommandEnvironment& extra) {
  // Windows itself has some whose name begins with '='.
  const auto name = [](std::wstring_view entry) { return entry.substr(0U, entry.find(L'=', 1U)); };
  std::vector<std::wstring> entries;
  const auto set = [&](std::wstring entry) {
    const auto wanted = name(entry);
    std::erase_if(entries, [&](const std::wstring& other) {
      const auto had = name(other);
      return CompareStringOrdinal(had.data(), static_cast<int>(had.size()), wanted.data(),
                                  static_cast<int>(wanted.size()), TRUE) == CSTR_EQUAL;
    });
    entries.push_back(std::move(entry));
  };
  wchar_t* const block = GetEnvironmentStringsW();
  if (block == nullptr) throw std::runtime_error("cannot read the environment");
  for (const wchar_t* at = block; *at != L'\0'; at += entries.back().size() + 1U) {
    entries.emplace_back(at);
  }
  FreeEnvironmentStringsW(block);
  for (const auto& [key, value] : extra) set(windows_text(key + '=' + value, CP_UTF8));
  std::wstring out;
  for (const auto& entry : entries) out.append(entry).push_back(L'\0');
  out += L'\0';
  return out;
}

namespace {

class Handle {
 public:
  Handle() = default;
  ~Handle() { close(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;

  HANDLE get() const noexcept { return handle_; }
  HANDLE* out() noexcept { return &handle_; }
  bool open() const noexcept { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }
  void close() noexcept {
    if (open()) CloseHandle(handle_);
    handle_ = nullptr;
  }

 private:
  HANDLE handle_ = nullptr;
};

[[noreturn]] void fail(const std::string& what) {
  throw std::runtime_error(
      what + ": " + std::system_category().message(static_cast<int>(GetLastError())));
}

struct Process {
  Handle handle;
  std::optional<int> code;

  // Both files must be inheritable. Standard error is ours.
  void start(const std::vector<std::string>& argv, const CommandEnvironment& extra, HANDLE input,
             HANDLE output);
  std::optional<int> poll_exit();
};

// A copy of one of our standard files that a command can inherit. Not open if there is
// no such file.
void copy_standard_file(DWORD which, Handle& copy) {
  const HANDLE own = GetStdHandle(which);
  if (own == nullptr || own == INVALID_HANDLE_VALUE) return;
  if (!DuplicateHandle(GetCurrentProcess(), own, GetCurrentProcess(), copy.out(), 0, TRUE,
                       DUPLICATE_SAME_ACCESS)) {
    *copy.out() = nullptr;
  }
}

void Process::start(const std::vector<std::string>& argv, const CommandEnvironment& extra,
                    HANDLE input, HANDLE output) {
  Handle error_copy;
  copy_standard_file(STD_ERROR_HANDLE, error_copy);
  // Without this list, the command would keep all our connections open.
  std::vector<HANDLE> passed_on;
  for (const HANDLE file : {input, output, error_copy.get()}) {
    if (file != nullptr) passed_on.push_back(file);
  }
  SIZE_T size = 0U;
  (void)InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
  std::vector<std::uint8_t> storage(size);
  auto* const attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
  if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) {
    fail("cannot prepare the command");
  }
  STARTUPINFOEXA startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = input;
  startup.StartupInfo.hStdOutput = output;
  startup.StartupInfo.hStdError = error_copy.get();
  startup.lpAttributeList = attributes;
  auto line = windows_command_line(argv);
  auto environment = windows_environment(extra);
  // Windows shows a window about some broken programs, and we would wait for somebody to
  // close it. The command itself does not get this setting.
  (void)SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
  PROCESS_INFORMATION started{};
  const bool ok =
      (passed_on.empty() ||
       UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                 passed_on.data(), passed_on.size() * sizeof(HANDLE), nullptr,
                                 nullptr) != FALSE) &&
      CreateProcessA(nullptr, line.data(), nullptr, nullptr, passed_on.empty() ? FALSE : TRUE,
                     EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT |
                         CREATE_DEFAULT_ERROR_MODE,
                     environment.data(), nullptr, &startup.StartupInfo, &started) != FALSE;
  const DWORD error = GetLastError();
  DeleteProcThreadAttributeList(attributes);
  if (!ok) {
    SetLastError(error);
    fail("cannot start " + argv.front());
  }
  CloseHandle(started.hThread);
  *handle.out() = started.hProcess;
}

std::optional<int> Process::poll_exit() {
  if (code || WaitForSingleObject(handle.get(), 0) != WAIT_OBJECT_0) return code;
  DWORD value = 1;
  if (!GetExitCodeProcess(handle.get(), &value)) value = 1;
  code = static_cast<int>(value);
  return code;
}

}  // namespace

struct CommandProcess::Impl {
  static constexpr DWORD kPipeSize = 64U * 1024U;

  Process process;
  Handle input;
  Handle output;
};

struct ForegroundCommand::Impl {
  Process process;
};

ForegroundCommand::ForegroundCommand(const std::vector<std::string>& argv,
                                     const CommandEnvironment& extra)
    : impl_(std::make_unique<Impl>()) {
  Handle input;
  Handle output;
  copy_standard_file(STD_INPUT_HANDLE, input);
  copy_standard_file(STD_OUTPUT_HANDLE, output);
  impl_->process.start(argv, extra, input.get(), output.get());
  // A handler of our own, because the other way to ignore Ctrl-C is inherited.
  (void)SetConsoleCtrlHandler([](DWORD event) -> BOOL { return event == CTRL_C_EVENT; }, TRUE);
}

CommandProcess::CommandProcess(const std::vector<std::string>& argv,
                               const CommandEnvironment& extra)
    : impl_(std::make_unique<Impl>()) {
  SECURITY_ATTRIBUTES inherited{};
  inherited.nLength = sizeof(inherited);
  inherited.bInheritHandle = TRUE;
  Handle child_input;
  Handle child_output;
  if (!CreatePipe(child_input.out(), impl_->input.out(), &inherited, Impl::kPipeSize) ||
      !CreatePipe(impl_->output.out(), child_output.out(), &inherited, Impl::kPipeSize)) {
    fail("cannot create a pipe");
  }
  SetHandleInformation(impl_->input.get(), HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(impl_->output.get(), HANDLE_FLAG_INHERIT, 0);
  // A command that does not read must not stop us.
  DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
  if (!SetNamedPipeHandleState(impl_->input.get(), &mode, nullptr, nullptr)) {
    fail("cannot set up a pipe");
  }
  impl_->process.start(argv, extra, child_input.get(), child_output.get());
}

std::size_t CommandProcess::write_some(std::span<const std::uint8_t> data) {
  // Windows may refuse a write that does not fit as a whole, so none is larger than
  // what fits once the command reads.
  constexpr std::size_t kStep = 4096U;
  std::size_t total = 0U;
  while (total < data.size() && impl_->input.open()) {
    DWORD written = 0;
    const auto amount = static_cast<DWORD>(std::min(kStep, data.size() - total));
    if (!WriteFile(impl_->input.get(), data.data() + total, amount, &written, nullptr)) {
      close_input();  // The command reads no more.
      break;
    }
    if (written == 0) break;
    total += written;
  }
  return total;
}

std::vector<std::uint8_t> CommandProcess::read_some(std::size_t max_bytes) {
  if (!impl_->output.open()) return {};
  DWORD available = 0;
  if (!PeekNamedPipe(impl_->output.get(), nullptr, 0, nullptr, &available, nullptr)) {
    close_output();
    return {};
  }
  if (available == 0) return {};
  std::vector<std::uint8_t> out(std::min<std::size_t>(available, max_bytes));
  DWORD count = 0;
  if (!ReadFile(impl_->output.get(), out.data(), static_cast<DWORD>(out.size()), &count,
                nullptr)) {
    close_output();
    return {};
  }
  out.resize(count);
  return out;
}

#else

void ignore_broken_pipes() { (void)std::signal(SIGPIPE, SIG_IGN); }

void prepare_child(int first) noexcept {
  (void)std::signal(SIGPIPE, SIG_DFL);
#if defined(__linux__) && defined(SYS_close_range)
  if (syscall(SYS_close_range, static_cast<unsigned int>(first), ~0U, 0U) == 0) return;
#endif
  long limit = sysconf(_SC_OPEN_MAX);
  if (limit < 0 || limit > 65536) limit = 65536;
  for (int fd = first; fd < static_cast<int>(limit); ++fd) (void)::close(fd);
}

namespace {

// After standard input, output and error comes the pipe that reports a failed start.
constexpr int kFailureFd = 3;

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
  // Takes over the file, under a number that the child does not need for another.
  void take(int fd) {
    fd_ = fcntl(fd, F_DUPFD_CLOEXEC, kFailureFd + 1);
    const int error = errno;
    (void)::close(fd);
    if (fd_ < 0) throw std::system_error(error, std::generic_category(), "pipe");
  }

 private:
  int fd_ = -1;
};

void make_pipe(File& read_end, File& write_end) {
  int ends[2] = {-1, -1};
#ifdef __linux__
  // Another thread may be starting a program at this moment.
  const int result = pipe2(ends, O_CLOEXEC);
#else
  const int result = pipe(ends);
#endif
  if (result != 0) throw std::system_error(errno, std::generic_category(), "pipe");
  try {
    read_end.take(ends[0]);
  } catch (...) {
    (void)::close(ends[1]);
    throw;
  }
  write_end.take(ends[1]);
}

void set_nonblocking(const File& file) {
  const int flags = fcntl(file.get(), F_GETFL, 0);
  if (flags < 0 || fcntl(file.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
    throw std::system_error(errno, std::generic_category(), "fcntl");
  }
}

// Prepared before fork(), after which a process with threads can do little.
std::vector<std::string> environment_with(const CommandEnvironment& extra) {
#ifdef __APPLE__
  char** entry = *_NSGetEnviron();
#else
  char** entry = environ;
#endif
  std::vector<std::string> out;
  for (; entry != nullptr && *entry != nullptr; ++entry) {
    const std::string_view text(*entry);
    const auto name = text.substr(0U, text.find('='));
    if (std::none_of(extra.begin(), extra.end(),
                     [&](const auto& added) { return added.first == name; })) {
      out.emplace_back(text);
    }
  }
  for (const auto& [name, value] : extra) out.push_back(name + '=' + value);
  return out;
}

std::vector<char*> pointers(std::vector<std::string>& texts) {
  std::vector<char*> out;
  for (auto& text : texts) out.push_back(text.data());
  out.push_back(nullptr);
  return out;
}

bool try_again(int error) { return error == EAGAIN || error == EWOULDBLOCK || error == EINTR; }

struct Process {
  pid_t pid = -1;
  std::optional<int> code;

  // Standard error is ours.
  void start(const std::vector<std::string>& argv, const CommandEnvironment& extra, int input,
             int output);
  std::optional<int> poll_exit();
};

void Process::start(const std::vector<std::string>& argv, const CommandEnvironment& extra,
                    int input, int output) {
  auto arguments = argv;
  auto environment = environment_with(extra);
  const auto argument_pointers = pointers(arguments);
  const auto environment_pointers = pointers(environment);
  File failure;
  File child_failure;
  make_pipe(failure, child_failure);

  pid = fork();
  if (pid < 0) throw std::system_error(errno, std::generic_category(), "fork");
  if (pid == 0) {
    if (dup2(input, STDIN_FILENO) < 0 || dup2(output, STDOUT_FILENO) < 0 ||
        dup2(child_failure.get(), kFailureFd) < 0 ||
        fcntl(kFailureFd, F_SETFD, FD_CLOEXEC) < 0) {
      _exit(127);
    }
    prepare_child(kFailureFd + 1);
    execve(argument_pointers.front(), argument_pointers.data(), environment_pointers.data());
    const int error = errno;
    (void)!write(kFailureFd, &error, sizeof(error));
    _exit(127);
  }
  child_failure.close();
  int error = 0;
  ssize_t count = 0;
  do {
    count = read(failure.get(), &error, sizeof(error));
  } while (count < 0 && errno == EINTR);
  if (count == static_cast<ssize_t>(sizeof(error))) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    throw std::system_error(error, std::generic_category(), "cannot start " + argv.front());
  }
}

std::optional<int> Process::poll_exit() {
  if (code) return code;
  int status = 0;
  const auto result = waitpid(pid, &status, WNOHANG);
  if (result == 0 || (result < 0 && errno == EINTR)) return std::nullopt;
  if (result > 0 && WIFEXITED(status)) {
    code = WEXITSTATUS(status);
  } else {
    code = result > 0 && WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
  }
  return code;
}

}  // namespace

struct CommandProcess::Impl {
  Process process;
  File input;
  File output;
};

struct ForegroundCommand::Impl {
  Process process;
};

ForegroundCommand::ForegroundCommand(const std::vector<std::string>& argv,
                                     const CommandEnvironment& extra)
    : impl_(std::make_unique<Impl>()) {
  impl_->process.start(argv, extra, STDIN_FILENO, STDOUT_FILENO);
  (void)std::signal(SIGINT, SIG_IGN);
  (void)std::signal(SIGQUIT, SIG_IGN);
}

CommandProcess::CommandProcess(const std::vector<std::string>& argv,
                               const CommandEnvironment& extra)
    : impl_(std::make_unique<Impl>()) {
  File child_input;
  File child_output;
  make_pipe(child_input, impl_->input);
  make_pipe(impl_->output, child_output);
  set_nonblocking(impl_->input);
  set_nonblocking(impl_->output);
  impl_->process.start(argv, extra, child_input.get(), child_output.get());
}

std::size_t CommandProcess::write_some(std::span<const std::uint8_t> data) {
  if (!impl_->input.open() || data.empty()) return 0U;
  const auto count = write(impl_->input.get(), data.data(), data.size());
  if (count >= 0) return static_cast<std::size_t>(count);
  if (!try_again(errno)) close_input();
  return 0U;
}

std::vector<std::uint8_t> CommandProcess::read_some(std::size_t max_bytes) {
  if (!impl_->output.open()) return {};
  std::vector<std::uint8_t> out(max_bytes);
  const auto count = read(impl_->output.get(), out.data(), out.size());
  if (count == 0 || (count < 0 && !try_again(errno))) close_output();
  out.resize(count > 0 ? static_cast<std::size_t>(count) : 0U);
  return out;
}

#endif

ForegroundCommand::~ForegroundCommand() = default;
std::optional<int> ForegroundCommand::poll_exit() { return impl_->process.poll_exit(); }
CommandProcess::~CommandProcess() = default;
std::optional<int> CommandProcess::poll_exit() { return impl_->process.poll_exit(); }
void CommandProcess::close_input() noexcept { impl_->input.close(); }
bool CommandProcess::input_closed() const noexcept { return !impl_->input.open(); }
void CommandProcess::close_output() noexcept { impl_->output.close(); }
bool CommandProcess::output_ended() const noexcept { return !impl_->output.open(); }

}  // namespace tailcat
