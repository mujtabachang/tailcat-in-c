// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tailcat {

enum class FileServeMode {
  // List, stat, and download only.
  read_only,
  read_write,
  // Flat drop box. Each upload is stored under a new, server-chosen name, so
  // clients cannot use name collisions to discover existing files.
  write_only,
  // Recursive drop box. Clients can make and stat directories, which reveals
  // some existing names; uploads keep their name when it is free.
  write_only_recursive,
};

struct FileService {
  std::string directory;
  FileServeMode mode = FileServeMode::read_only;
};

// Parses a --files value: a directory with an optional :ro, :rw, :wo, or :wo+
// suffix. An empty directory means the current one. Throws if it is not an
// existing directory.
FileService parse_files_flag(std::string_view value);
std::string_view file_serve_mode_name(FileServeMode mode);

// The permission and time columns of "ls -l".
std::string listing_permissions(std::uint32_t mode);
std::string listing_time(std::int64_t seconds);

// One SFTP version 3 session, independent of its transport. The owner feeds
// it bytes from the client and sends whatever accumulates in output().
class SftpServer {
 public:
  // Confined to service.directory and restricted to service.mode.
  explicit SftpServer(const FileService& service);
  // Whole filesystem, with relative paths resolved against the home directory,
  // for servers whose SSH already grants a shell.
  static std::unique_ptr<SftpServer> with_shell_access();
  ~SftpServer();
  SftpServer(const SftpServer&) = delete;
  SftpServer& operator=(const SftpServer&) = delete;

  void input(std::span<const std::uint8_t> data);
  std::size_t buffered_input() const noexcept;

  // Handles one complete request, if one is buffered. Returns false when more
  // input is needed. Throws std::runtime_error if the stream cannot be parsed
  // any further; request-level failures are reported to the client instead.
  bool step();

  // Bytes to send. The owner erases what it has sent.
  std::vector<std::uint8_t>& output() noexcept;

 private:
  struct Impl;
  explicit SftpServer(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
