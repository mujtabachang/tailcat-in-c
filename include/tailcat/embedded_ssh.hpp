// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "tailcat/command_process.hpp"
#include "tailcat/data_plane.hpp"
#include "tailcat/sftp_server.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace tailcat {

struct EmbeddedSshOptions {
  // Upstream's explicit no-auth-ssh service relies on the already-authenticated
  // Tailcat/WireGuard peer identity and permits SSH's "none" auth method.
  bool allow_none = false;

  // Canonical public-key base64 blobs accepted for SSH public-key auth. The
  // ordinary "ssh" service requires at least one key; no-auth-ssh leaves this
  // empty and sets allow_none instead.
  std::vector<std::string> authorized_key_blobs;

  // Whether clients may run a shell or commands. SFTP is then available with
  // the same access, unless `files` restricts it.
  bool allow_shell = true;

  // If not empty, sessions run this instead of a shell or what the client asks for, and
  // there is no SFTP. The first element is the path of the program.
  std::vector<std::string> only_command;

  // Variables for the processes of a connection, on top of those the client may set.
  std::function<CommandEnvironment(const LwipTcpStream&)> environment;

  // Serves SFTP from this directory only.
  std::optional<FileService> files;

  bool verbose = false;

  // Called for each connection. What it returns is kept until the connection ends.
  std::function<std::shared_ptr<void>(const LwipTcpStream&)> on_open;
};

// Terminates SSH directly on Tailcat TCP port 22. Unlike ordinary served TCP
// ports this does not connect to a host-side sshd; SSH protocol handling and
// shell/exec process management stay inside the Tailcat process.
class EmbeddedSshServer {
 public:
  explicit EmbeddedSshServer(TailcatServerDataPlane& data_plane,
                             EmbeddedSshOptions options = {});
  ~EmbeddedSshServer();
  EmbeddedSshServer(const EmbeddedSshServer&) = delete;
  EmbeddedSshServer& operator=(const EmbeddedSshServer&) = delete;

  // Pump newly accepted Tailcat streams and bytes between lwIP and the
  // in-process SSH engine. TailcatServerDataPlane::pump_for must be called by
  // the owner before this method.
  void poll();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
