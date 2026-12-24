// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/embedded_ssh.hpp"

#include "tailcat/session_process.hpp"
#include "tailcat/sftp_server.hpp"
#include "tailcat/socket_bridge.hpp"

#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <sys/stat.h>
#endif

namespace tailcat {
namespace {

namespace fs = std::filesystem;
using namespace std::chrono_literals;

std::string env_value(const char* name) {
  const char* value = std::getenv(name);
  return value == nullptr ? std::string{} : std::string(value);
}

fs::path user_config_root() {
#ifdef _WIN32
  const auto appdata = env_value("APPDATA");
  if (!appdata.empty()) return fs::path(appdata);
  const auto home = env_value("USERPROFILE");
  if (!home.empty()) return fs::path(home) / "AppData" / "Roaming";
#elif defined(__APPLE__)
  const auto home = env_value("HOME");
  if (!home.empty()) return fs::path(home) / "Library" / "Application Support";
#else
  const auto xdg = env_value("XDG_CONFIG_HOME");
  if (!xdg.empty()) return fs::path(xdg);
  const auto home = env_value("HOME");
  if (!home.empty()) return fs::path(home) / ".config";
#endif
  throw std::runtime_error("cannot determine the user configuration directory");
}

std::string ensure_ssh_host_key() {
  static std::mutex key_mutex;
  std::lock_guard<std::mutex> lock(key_mutex);
  const fs::path dir = user_config_root() / "tailcat" / "ssh";
  const fs::path path = dir / "ssh_host_ed25519_key";
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) throw std::runtime_error("failed to create Tailcat SSH key directory: " + ec.message());
  if (fs::exists(path, ec) && !ec) return path.string();
  if (ec) throw std::runtime_error("failed to inspect Tailcat SSH host key: " + ec.message());

  ssh_key key = nullptr;
  if (ssh_pki_generate_key(SSH_KEYTYPE_ED25519, nullptr, &key) != SSH_OK || key == nullptr) {
    throw std::runtime_error("failed to generate Tailcat SSH Ed25519 host key");
  }
  const int rc = ssh_pki_export_privkey_file(key, nullptr, nullptr, nullptr,
                                              path.string().c_str());
  ssh_key_free(key);
  if (rc != SSH_OK) throw std::runtime_error("failed to persist Tailcat SSH host key");
#ifdef _WIN32
  (void)_chmod(path.string().c_str(), _S_IREAD | _S_IWRITE);
#else
  (void)chmod(path.string().c_str(), S_IRUSR | S_IWUSR);
#endif
  return path.string();
}

bool accepted_env(std::string_view key) {
  return key == "TERM" || key == "LANG" || key.rfind("LC_", 0) == 0;
}

// What belongs to one connection, and to the session that it carries. A client can have
// another session after the first one, as OpenSSH does with ControlMaster, but no two at
// a time.
struct SessionContext {
  ssh_channel channel = nullptr;
  ssh_channel_callbacks_struct channel_callbacks{};
  std::unique_ptr<SessionProcess> process;
  std::unique_ptr<SftpServer> sftp;
  bool allow_shell = false;
  std::optional<FileService> files;
  const std::vector<std::string>* only_command = nullptr;
  CommandEnvironment connection_environment;
  CommandEnvironment environment;  // Also has the variables of the client.
  const std::vector<std::string>* authorized_key_blobs = nullptr;
  bool allow_none = false;
  std::optional<TerminalSize> terminal;  // If the client asked for one.
  // What the client sent and the program has not taken yet.
  std::vector<std::uint8_t> input;
  std::size_t input_offset = 0U;
  bool client_full = false;     // Whether it had no room for the last output.
  int quiet_rounds = 0;         // Since the program last read or wrote something.
  std::size_t after_exit = 0U;  // Output that came after the end of the program.
  std::string error;

  bool input_waits() const noexcept { return input_offset < input.size(); }

  bool started() const noexcept { return process != nullptr || sftp != nullptr; }

  void end_session() {
    process.reset();
    sftp.reset();
    if (channel != nullptr) ssh_channel_free(channel);
    channel = nullptr;
    environment = connection_environment;
    terminal.reset();
    input.clear();
    input_offset = 0U;
    client_full = false;
    quiet_rounds = 0;
    after_exit = 0U;
  }
};

int auth_none(ssh_session, const char*, void* userdata) {
  const auto* context = static_cast<const SessionContext*>(userdata);
  return context != nullptr && context->allow_none ? SSH_AUTH_SUCCESS
                                                    : SSH_AUTH_DENIED;
}

int auth_pubkey(ssh_session, const char*, ssh_key key, char signature_state,
                void* userdata) {
  const auto* context = static_cast<const SessionContext*>(userdata);
  if (context == nullptr || context->authorized_key_blobs == nullptr || key == nullptr) {
    return SSH_AUTH_DENIED;
  }
  if (signature_state != SSH_PUBLICKEY_STATE_NONE &&
      signature_state != SSH_PUBLICKEY_STATE_VALID) {
    return SSH_AUTH_DENIED;
  }
  char* encoded = nullptr;
  if (ssh_pki_export_pubkey_base64(key, &encoded) != SSH_OK || encoded == nullptr) {
    if (encoded != nullptr) ssh_string_free_char(encoded);
    return SSH_AUTH_DENIED;
  }
  const std::string blob(encoded);
  ssh_string_free_char(encoded);
  return std::find(context->authorized_key_blobs->begin(),
                   context->authorized_key_blobs->end(), blob) !=
                 context->authorized_key_blobs->end()
             ? SSH_AUTH_SUCCESS
             : SSH_AUTH_DENIED;
}

int channel_env(ssh_session, ssh_channel, const char* name, const char* value,
                void* userdata) {
  auto* context = static_cast<SessionContext*>(userdata);
  if (context == nullptr || name == nullptr || value == nullptr ||
      !accepted_env(name) || context->started()) {
    return SSH_ERROR;
  }
  context->environment.emplace_back(name, value);
  return SSH_OK;
}

// Clients that have no terminal of their own can send zero.
void set_terminal_size(TerminalSize& size, int width, int height) {
  if (width > 0) size.width = width;
  if (height > 0) size.height = height;
}

int channel_pty(ssh_session, ssh_channel, const char* term, int width, int height,
                int, int, void* userdata) {
  auto* context = static_cast<SessionContext*>(userdata);
  if (context == nullptr || context->started() || !context->allow_shell) return SSH_ERROR;
  context->terminal.emplace();
  set_terminal_size(*context->terminal, width, height);
  if (term != nullptr && *term != '\0') context->environment.emplace_back("TERM", term);
  return SSH_OK;
}

int channel_window(ssh_session, ssh_channel, int width, int height, int, int,
                   void* userdata) {
  auto* context = static_cast<SessionContext*>(userdata);
  if (context == nullptr || !context->terminal) return SSH_ERROR;
  set_terminal_size(*context->terminal, width, height);
  if (context->process) context->process->resize(*context->terminal);
  return SSH_OK;
}

int start_session_process(SessionContext* context, const char* command) {
  if (context == nullptr || context->started() || !context->allow_shell) return SSH_ERROR;
  try {
    const std::string wanted = command == nullptr ? "" : command;
    const bool shell = context->only_command->empty();
    auto environment = context->environment;
    if (!shell && !wanted.empty()) environment.emplace_back("SSH_ORIGINAL_COMMAND", wanted);
    context->process = std::make_unique<SessionProcess>(*context->only_command, wanted,
                                                        environment, context->terminal);
    if (context->terminal && !context->process->has_terminal()) {
      static constexpr std::string_view note =
          "tailcat: this version of Windows has no terminal for SSH sessions; running without "
          "one\r\n";
      (void)ssh_channel_write_stderr(context->channel, note.data(),
                                     static_cast<uint32_t>(note.size()));
    }
    if (shell && context->terminal && wanted.empty()) {
      static constexpr std::string_view motd = "🐈 Connected via tailcat SSH.\r\n";
      (void)ssh_channel_write(context->channel, motd.data(),
                              static_cast<uint32_t>(motd.size()));
    }
    return SSH_OK;
  } catch (const std::exception& e) {
    context->error = e.what();
    context->process.reset();
    return SSH_ERROR;
  }
}

int channel_shell(ssh_session, ssh_channel, void* userdata) {
  return start_session_process(static_cast<SessionContext*>(userdata), nullptr);
}

int channel_exec(ssh_session, ssh_channel, const char* command, void* userdata) {
  return start_session_process(static_cast<SessionContext*>(userdata), command);
}

int channel_subsystem(ssh_session, ssh_channel, const char* subsystem, void* userdata) {
  auto* context = static_cast<SessionContext*>(userdata);
  if (context == nullptr || context->started() || !context->only_command->empty() ||
      subsystem == nullptr || std::string_view(subsystem) != "sftp") {
    return SSH_ERROR;
  }
  try {
    if (context->files) {
      context->sftp = std::make_unique<SftpServer>(*context->files);
    } else if (context->allow_shell) {
      context->sftp = SftpServer::with_shell_access();
    } else {
      return SSH_ERROR;
    }
    return SSH_OK;
  } catch (const std::exception&) {
    return SSH_ERROR;
  }
}

// Leaves it to the client to hang up. If we did, OpenSSH could fail to send a last small
// message, and would then forget the output that it has not passed on yet.
void finish_session(ssh_session session, SessionContext& context, int exit_status) {
  (void)ssh_channel_request_send_exit_status(context.channel, exit_status);
  (void)ssh_channel_send_eof(context.channel);
  (void)ssh_channel_close(context.channel);
  (void)ssh_blocking_flush(session, 10000);
  context.end_session();
}

// Moves what the client sent to the program. It is read here rather than in a callback of
// libssh: what a callback does not take, it gets again only when more arrives, so the last
// part could stay behind. Like this, it also stops the client from sending faster than the
// program reads. Returns the number of bytes.
std::size_t pump_input(SessionContext& context) {
  constexpr std::size_t kStep = 32U * 1024U;
  std::size_t total = 0U;
  for (int round = 0; round < 64; ++round) {
    if (!context.input_waits()) {
      context.input.resize(kStep);
      context.input_offset = 0U;
      const int count = ssh_channel_read_nonblocking(context.channel, context.input.data(),
                                                     static_cast<std::uint32_t>(kStep), 0);
      context.input.resize(count > 0 ? static_cast<std::size_t>(count) : 0U);
      if (count <= 0) {
        if (ssh_channel_is_eof(context.channel) != 0) context.process->close_input();
        break;
      }
    }
    const auto taken = context.process->write_some(
        std::span<const std::uint8_t>(context.input).subspan(context.input_offset));
    if (taken == 0U) break;
    context.input_offset += taken;
    total += taken;
  }
  return total;
}

// Moves output to the client, but no more than it has room for: a slow client must slow
// down the program and not this thread. Returns the number of bytes.
std::size_t pump_output(SessionContext& context) {
  std::array<std::uint8_t, 32U * 1024U> buffer;
  std::size_t total = 0U;
  context.client_full = false;
  for (const bool errors : {false, true}) {
    // Bounded, so that endless output cannot keep the client's input waiting.
    for (int round = 0; round < 16; ++round) {
      const auto room =
          std::min<std::size_t>(buffer.size(), ssh_channel_window_size(context.channel));
      context.client_full = room == 0U;
      if (context.client_full) break;
      const auto count = context.process->read_some(errors, std::span(buffer).first(room));
      if (count == 0U) break;
      const auto length = static_cast<std::uint32_t>(count);
      const int wrote = errors ? ssh_channel_write_stderr(context.channel, buffer.data(), length)
                               : ssh_channel_write(context.channel, buffer.data(), length);
      if (wrote == SSH_ERROR) break;
      total += count;
    }
  }
  return total;
}

enum class SftpProgress { idle, active, finished };

// Moves SFTP bytes between the channel and the server. Leaving bytes in libssh's buffer
// is what stops the client from sending faster than requests are served.
SftpProgress pump_sftp(SessionContext& context) {
  constexpr std::size_t kHighWater = 512U * 1024U;
  auto& sftp = *context.sftp;
  auto& out = sftp.output();
  for (int round = 0; round < 64; ++round) {
    bool progress = false;
    while (out.size() < kHighWater && sftp.step()) progress = true;

    bool eof = false;
    if (sftp.buffered_input() < kHighWater) {
      std::array<std::uint8_t, 32U * 1024U> buffer;
      const int n = ssh_channel_read_nonblocking(context.channel, buffer.data(),
                                                 static_cast<std::uint32_t>(buffer.size()), 0);
      if (n == SSH_ERROR) throw std::runtime_error("SFTP channel read failed");
      if (n > 0) {
        sftp.input(std::span<const std::uint8_t>(buffer).first(static_cast<std::size_t>(n)));
        progress = true;
      }
      eof = n <= 0 && ssh_channel_is_eof(context.channel) != 0;
    }

    // Writing no more than the window keeps libssh from blocking on it.
    const std::size_t window = ssh_channel_window_size(context.channel);
    const auto amount = std::min(out.size(), window);
    if (amount > 0U) {
      const int n = ssh_channel_write(context.channel, out.data(),
                                      static_cast<std::uint32_t>(amount));
      if (n < 0) throw std::runtime_error("SFTP channel write failed");
      out.erase(out.begin(), out.begin() + n);
      progress = progress || n > 0;
    }
    if (!progress) return eof && out.empty() ? SftpProgress::finished : SftpProgress::idle;
  }
  return SftpProgress::active;
}

ssh_channel channel_open(ssh_session session, void* userdata) {
  auto* context = static_cast<SessionContext*>(userdata);
  if (context == nullptr || context->channel != nullptr) return nullptr;
  context->channel = ssh_channel_new(session);
  if (context->channel == nullptr) return nullptr;
  ssh_callbacks_init(&context->channel_callbacks);
  if (ssh_set_channel_callbacks(context->channel, &context->channel_callbacks) != SSH_OK) {
    ssh_channel_free(context->channel);
    context->channel = nullptr;
    return nullptr;
  }
  return context->channel;
}

struct WorkerState {
  std::atomic<bool> done{false};
  std::mutex mutex;
  std::string error;
};

void run_ssh_session(NativeSocket fd, const std::string& host_key,
                     EmbeddedSshOptions options, CommandEnvironment environment,
                     const std::shared_ptr<WorkerState>& state) noexcept {
  bool fd_owned_by_libssh = false;
  ssh_bind binding = nullptr;
  ssh_session session = nullptr;
  ssh_event event = nullptr;
  SessionContext context;
  context.authorized_key_blobs = &options.authorized_key_blobs;
  context.allow_none = options.allow_none;
  context.allow_shell = options.allow_shell;
  context.only_command = &options.only_command;
  context.connection_environment = std::move(environment);
  context.environment = context.connection_environment;
  context.files = options.files;
  try {
    binding = ssh_bind_new();
    session = ssh_new();
    if (binding == nullptr || session == nullptr) {
      throw std::runtime_error("failed to allocate embedded SSH server session");
    }
    bool process_config = false;
    if (ssh_bind_options_set(binding, SSH_BIND_OPTIONS_HOSTKEY, host_key.c_str()) != SSH_OK ||
        ssh_bind_options_set(binding, SSH_BIND_OPTIONS_PROCESS_CONFIG, &process_config) != SSH_OK) {
      throw std::runtime_error(std::string("failed to configure embedded SSH server: ") +
                               ssh_get_error(binding));
    }

    context.channel_callbacks.userdata = &context;
    context.channel_callbacks.channel_pty_request_function = channel_pty;
    context.channel_callbacks.channel_shell_request_function = channel_shell;
    context.channel_callbacks.channel_pty_window_change_function = channel_window;
    context.channel_callbacks.channel_exec_request_function = channel_exec;
    context.channel_callbacks.channel_env_request_function = channel_env;
    context.channel_callbacks.channel_subsystem_request_function = channel_subsystem;

    ssh_server_callbacks_struct callbacks{};
    callbacks.userdata = &context;
    callbacks.auth_none_function = auth_none;
    callbacks.auth_pubkey_function = auth_pubkey;
    callbacks.channel_open_request_session_function = channel_open;
    ssh_callbacks_init(&callbacks);
    if (ssh_set_server_callbacks(session, &callbacks) != SSH_OK) {
      throw std::runtime_error("failed to install embedded SSH server callbacks");
    }
    ssh_set_auth_methods(session, options.allow_none ? SSH_AUTH_METHOD_NONE
                                                     : SSH_AUTH_METHOD_PUBLICKEY);
    long timeout_seconds = 10;
    (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout_seconds);

    if (ssh_bind_accept_fd(binding, session, static_cast<socket_t>(fd)) != SSH_OK) {
      throw std::runtime_error(std::string("embedded SSH accept failed: ") + ssh_get_error(binding));
    }
    fd_owned_by_libssh = true;
    if (ssh_handle_key_exchange(session) != SSH_OK) {
      throw std::runtime_error(std::string("embedded SSH key exchange failed: ") + ssh_get_error(session));
    }
    event = ssh_event_new();
    if (event == nullptr || ssh_event_add_session(event, session) != SSH_OK) {
      throw std::runtime_error("failed to create embedded SSH event loop");
    }

    int wait_ms = 20;
    while (ssh_is_connected(session)) {
      if (ssh_event_dopoll(event, wait_ms) == SSH_ERROR) break;
      wait_ms = 20;
      if (context.sftp && context.channel != nullptr &&
          !ssh_channel_is_closed(context.channel)) {
        const auto progress = pump_sftp(context);
        if (progress == SftpProgress::active) wait_ms = 0;
        if (progress == SftpProgress::finished) finish_session(session, context, 0);
      }
      if (context.process && context.channel != nullptr) {
        const auto exit_code = context.process->poll_exit();
        const auto taken = pump_input(context);
        const auto written = pump_output(context);
        auto& quiet = context.quiet_rounds;
        quiet = taken + written > 0U ? 0 : quiet + 1;
        // Soon again while there is something to do, because nothing wakes us then.
        wait_ms = quiet == 0 ? 0 : quiet < 20 || context.input_waits() ? 2 : 20;
        if (exit_code) {
          // Its last output is still to be sent. More than a pipe can hold comes from
          // another program that it left behind.
          constexpr std::size_t kPipeLimit = 1024U * 1024U;
          context.after_exit += written;
          if ((quiet >= 5 && !context.client_full) || context.after_exit > kPipeLimit) {
            finish_session(session, context, *exit_code);
          }
        }
      }
      if (context.channel != nullptr && ssh_channel_is_closed(context.channel)) {
        context.end_session();
      }
      if (!context.error.empty()) throw std::runtime_error(context.error);
    }
  } catch (const std::exception& e) {
    std::lock_guard<std::mutex> lock(state->mutex);
    state->error = e.what();
  }

  context.end_session();
  if (event != nullptr) ssh_event_free(event);
  if (session != nullptr) {
    ssh_disconnect(session);
    ssh_free(session);
  }
  if (binding != nullptr) ssh_bind_free(binding);
  if (!fd_owned_by_libssh) close_native_socket(fd);
  state->done.store(true, std::memory_order_release);
}

}  // namespace

struct EmbeddedSshServer::Impl {
  struct Connection {
    SocketBridge bridge;
    std::shared_ptr<WorkerState> worker;
    std::thread thread;
    std::shared_ptr<void> kept;  // From on_open.
    bool closing = false;
    bool finished = false;
  };

  TailcatServerDataPlane& data;
  std::shared_ptr<LwipTcpListener> listener;
  std::string host_key;
  EmbeddedSshOptions options;
  std::vector<Connection> connections;

  Impl(TailcatServerDataPlane& data_plane, EmbeddedSshOptions server_options)
      : data(data_plane), listener(data.listen(22U)),
        host_key(ensure_ssh_host_key()), options(std::move(server_options)) {
    if (!options.allow_none && options.authorized_key_blobs.empty()) {
      throw std::invalid_argument(
          "embedded SSH requires authorized keys unless no-auth-ssh is selected");
    }
  }

  ~Impl() {
    listener->close();
    for (auto& connection : connections) {
      connection.bridge.close();
      if (connection.thread.joinable()) connection.thread.join();
    }
  }

  void accept_new() {
    for (;;) {
      auto tunnel = listener->accept();
      if (!tunnel) return;
      try {
        SocketBridge bridge(tunnel);
        auto kept = options.on_open ? options.on_open(*tunnel) : nullptr;
        auto worker = std::make_shared<WorkerState>();
        auto environment =
            options.environment ? options.environment(*tunnel) : CommandEnvironment{};
        const NativeSocket ssh_fd = bridge.release_peer();
        std::thread thread([ssh_fd, key = host_key, session_options = options,
                            variables = std::move(environment), worker] {
          run_ssh_session(ssh_fd, key, session_options, variables, worker);
        });
        connections.push_back(
            Connection{std::move(bridge), std::move(worker), std::move(thread), std::move(kept)});
      } catch (...) {
        tunnel->close();
        throw;
      }
    }
  }

  void service(Connection& connection) {
    // Read before pumping, so that everything the worker wrote is seen.
    const bool worker_done = connection.worker->done.load(std::memory_order_acquire);
    if (!connection.closing) {
      try {
        connection.bridge.pump();
        connection.closing = worker_done && connection.bridge.drained();
      } catch (const std::exception& e) {
        if (options.verbose) std::cerr << "# embedded SSH bridge: " << e.what() << '\n';
        connection.closing = true;
      }
      // Closing the bridge also makes a worker that is still running stop.
      if (connection.closing) connection.bridge.close();
    }
    if (!connection.closing || !worker_done) return;
    connection.thread.join();
    connection.finished = true;
    const std::lock_guard<std::mutex> lock(connection.worker->mutex);
    if (options.verbose && !connection.worker->error.empty()) {
      std::cerr << "# embedded SSH session: " << connection.worker->error << '\n';
    }
  }

  void poll() {
    accept_new();
    for (auto& connection : connections) service(connection);
    connections.erase(
        std::remove_if(connections.begin(), connections.end(),
                       [](const Connection& connection) { return connection.finished; }),
        connections.end());
  }
};

EmbeddedSshServer::EmbeddedSshServer(TailcatServerDataPlane& data_plane,
                                     EmbeddedSshOptions options)
    : impl_(std::make_unique<Impl>(data_plane, std::move(options))) {
  ignore_broken_pipes();
}
EmbeddedSshServer::~EmbeddedSshServer() = default;
void EmbeddedSshServer::poll() { impl_->poll(); }

}  // namespace tailcat
