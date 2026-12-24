// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/socks_command.hpp"

#include "tailcat/address_resolver.hpp"
#include "tailcat/arguments.hpp"
#include "tailcat/client_network.hpp"
#include "tailcat/client_session.hpp"
#include "tailcat/command_process.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/host_relay.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/socks_udp.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <deque>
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

namespace tailcat {
namespace {

using namespace std::chrono_literals;

// From the client's request to a connection.
constexpr auto kDialTimeout = 15s;

std::uint16_t parse_port(std::string_view text, bool allow_zero) {
  if (text.empty()) throw std::invalid_argument("empty SOCKS listen port");
  std::size_t consumed = 0U;
  const auto value = std::stoul(std::string(text), &consumed, 10);
  if (consumed != text.size() || value > 65535U || (!allow_zero && value == 0U)) {
    throw std::invalid_argument("invalid port: " + std::string(text));
  }
  return static_cast<std::uint16_t>(value);
}

bool decimal_only(std::string_view value) {
  return !value.empty() &&
         std::all_of(value.begin(), value.end(), [](unsigned char c) {
           return std::isdigit(c) != 0;
         });
}

std::vector<std::uint8_t> read_exact(const std::shared_ptr<HostTcpStream>& stream,
                                     std::size_t size) {
  std::vector<std::uint8_t> out;
  out.reserve(size);
  while (out.size() < size) {
    auto part = stream->read_some(size - out.size());
    if (part.empty()) throw std::runtime_error("unexpected EOF in SOCKS5 handshake");
    out.insert(out.end(), part.begin(), part.end());
  }
  return out;
}

void socks_reply(const std::shared_ptr<HostTcpStream>& stream, std::uint8_t code) {
  const std::array<std::uint8_t, 10> reply = {
      0x05U, code, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U};
  stream->write_all(reply);
}

class SocksProxy {
 public:
  using ServerPointer = std::shared_ptr<const ClientNetwork::Server>;

  // Without a server, clients can reach only servers that they name by address.
  SocksProxy(ClientNetwork& network, ServerPointer server, std::string server_address,
             std::string bind_host, std::uint16_t bind_port, bool verbose)
      : network_(network),
        server_(std::move(server)),
        server_address_(std::move(server_address)),
        verbose_(verbose),
        udp_(server_ ? std::optional(server_->address()) : std::nullopt, server_address_, {},
             [&network](const ConnInfo& info) -> SocksUdpRelay::Pending {
               return [other = network.connect(info)] {
                 return other->ready() ? std::optional(other->address()) : std::nullopt;
               };
             }),
        listener_(std::make_shared<HostTcpListener>(
            HostTcpListener::listen(bind_host, bind_port))),
        accepted_(std::make_shared<AcceptedQueue>()),
        handshakes_(std::make_shared<HandshakeQueue>()) {
    bind_host_ = std::move(bind_host);
    std::thread([listener = listener_, queue = accepted_] {
      try {
        for (;;) {
          auto socket = listener->accept();
          std::lock_guard<std::mutex> lock(queue->mutex);
          if (queue->stopped) {
            socket->close();
            return;
          }
          queue->sockets.push_back(std::move(socket));
        }
      } catch (const std::exception& e) {
        std::lock_guard<std::mutex> lock(queue->mutex);
        if (!queue->stopped) queue->error = e.what();
      }
    }).detach();
  }

  ~SocksProxy() {
    {
      std::lock_guard<std::mutex> lock(accepted_->mutex);
      accepted_->stopped = true;
    }
    {
      std::lock_guard<std::mutex> lock(handshakes_->mutex);
      handshakes_->stopped = true;
    }
    listener_->close();
    for (auto& connection : connections_) {
      connection.relay.reset();
      connection.host->close();
      if (connection.tunnel) connection.tunnel->close();
    }
  }

  std::uint16_t port() const noexcept { return listener_->port(); }
  const std::string& host() const noexcept { return bind_host_; }

  void poll() {
    accept_new();
    adopt_handshakes();
    for (auto& connection : connections_) service(connection);
    udp_.poll();
    connections_.erase(
        std::remove_if(connections_.begin(), connections_.end(),
                       [](const Connection& c) { return c.finished; }),
        connections_.end());
  }

 private:
  struct AcceptedQueue {
    std::mutex mutex;
    std::deque<std::shared_ptr<HostTcpStream>> sockets;
    bool stopped = false;
    std::string error;
  };

  struct HandshakeResult {
    std::shared_ptr<HostTcpStream> host;
    std::optional<ConnInfo> other;      // Another server than the one of this proxy.
    std::optional<Ip6Address> address;  // Behind the server. Nothing means the server.
    std::uint16_t port = 0U;
  };

  struct HandshakeQueue {
    std::mutex mutex;
    std::deque<HandshakeResult> ready;
    std::deque<std::shared_ptr<SocksUdpAssociation>> udp;
    bool stopped = false;
  };

  struct Connection {
    std::shared_ptr<HostTcpStream> host;
    ServerPointer server;
    bool other = false;  // Not the server of this proxy.
    std::optional<Ip6Address> address;
    std::uint16_t port = 0U;
    std::chrono::steady_clock::time_point deadline{};
    std::shared_ptr<LwipTcpStream> tunnel{};  // Set once the server is connected.
    std::unique_ptr<HostRelay> relay{};       // Set once the client has its reply.
    bool finished = false;
  };

  void begin_handshake(const std::shared_ptr<HostTcpStream>& host) {
    auto queue = handshakes_;
    const auto server_address = server_address_;
    const bool has_server = server_ != nullptr;
    std::thread([host, queue, server_address, has_server] {
      try {
        const auto greeting = read_exact(host, 2U);
        if (greeting[0] != 0x05U || greeting[1] == 0U) {
          throw std::runtime_error("invalid SOCKS5 greeting");
        }
        const auto methods = read_exact(host, greeting[1]);
        if (std::find(methods.begin(), methods.end(), 0x00U) == methods.end()) {
          const std::array<std::uint8_t, 2> response = {0x05U, 0xffU};
          host->write_all(response);
          host->close();
          return;
        }
        const std::array<std::uint8_t, 2> response = {0x05U, 0x00U};
        host->write_all(response);

        const auto header = read_exact(host, 4U);
        if (header[0] != 0x05U || header[2] != 0x00U) {
          throw std::runtime_error("invalid SOCKS5 request");
        }
        const bool udp = header[1] == 0x03U;
        if (header[1] != 0x01U && !udp) {
          socks_reply(host, 0x07U);
          host->close();
          return;
        }

        std::string target_host;
        if (header[3] == 0x01U) {
          const auto address = read_exact(host, 4U);
          target_host = std::to_string(address[0]) + "." +
                        std::to_string(address[1]) + "." +
                        std::to_string(address[2]) + "." +
                        std::to_string(address[3]);
        } else if (header[3] == 0x03U) {
          const auto length = read_exact(host, 1U)[0];
          const auto name = read_exact(host, length);
          target_host.assign(name.begin(), name.end());
        } else if (header[3] == 0x04U) {
          const auto address = read_exact(host, 16U);
          Ip6Address ip{};
          std::copy(address.begin(), address.end(), ip.begin());
          target_host = exit_node_address_text(ip);
        } else {
          socks_reply(host, 0x08U);
          host->close();
          return;
        }
        const auto port_bytes = read_exact(host, 2U);
        const auto port = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(port_bytes[0]) << 8U) |
            static_cast<std::uint16_t>(port_bytes[1]));
        if (udp) {
          // The address is where the client expects to send from. Most do not
          // know it yet and send zeros, so it is not used, as upstream.
          const auto association = SocksUdpAssociation::open(host);
          {
            std::lock_guard<std::mutex> lock(queue->mutex);
            if (queue->stopped) {
              host->close();
              return;
            }
            queue->udp.push_back(association);
          }
          association->wait();
          return;
        }
        if (port == 0U) {
          socks_reply(host, 0x01U);
          host->close();
          return;
        }

        HandshakeResult result{host, std::nullopt, std::nullopt, port};
        if (!has_server || !is_socks_server_name(target_host, server_address)) {
          result.other = parse_socks_tailcat_address(target_host);
          if (!result.other && has_server) result.address = resolve_exit_node_address(target_host);
          if (!result.other && !result.address) {
            socks_reply(host, has_server ? 0x04U : 0x02U);
            host->close();
            return;
          }
        }

        std::lock_guard<std::mutex> lock(queue->mutex);
        if (queue->stopped) {
          host->close();
          return;
        }
        queue->ready.push_back(std::move(result));
      } catch (...) {
        host->close();
      }
    }).detach();
  }

  void accept_new() {
    std::deque<std::shared_ptr<HostTcpStream>> sockets;
    std::string error;
    {
      std::lock_guard<std::mutex> lock(accepted_->mutex);
      sockets.swap(accepted_->sockets);
      error = accepted_->error;
    }
    if (!error.empty()) throw std::runtime_error("SOCKS5 listener failed: " + error);
    while (!sockets.empty()) {
      auto socket = std::move(sockets.front());
      sockets.pop_front();
      begin_handshake(socket);
    }
  }

  void adopt_handshakes() {
    std::deque<HandshakeResult> ready;
    std::deque<std::shared_ptr<SocksUdpAssociation>> udp;
    {
      std::lock_guard<std::mutex> lock(handshakes_->mutex);
      ready.swap(handshakes_->ready);
      udp.swap(handshakes_->udp);
    }
    for (auto& association : udp) udp_.add(std::move(association));
    while (!ready.empty()) {
      auto item = std::move(ready.front());
      ready.pop_front();
      Connection connection{item.host, server_, item.other.has_value(), item.address, item.port,
                            std::chrono::steady_clock::now() + kDialTimeout};
      try {
        if (item.other) connection.server = network_.connect(*item.other);
        connections_.push_back(std::move(connection));
      } catch (const std::exception& e) {
        refuse(connection, 0x01U, e.what());
      }
    }
  }

  void service(Connection& connection) {
    if (connection.relay) {
      connection.relay->pump();
      connection.finished = connection.relay->finished();
      return;
    }
    try {
      if (!connection.tunnel && connection.server->ready()) {
        connection.tunnel = network_.dial(
            connection.address.value_or(connection.server->address()), connection.port);
      }
      if (connection.tunnel && connection.tunnel->failed()) {
        return refuse(connection, 0x05U, connection.tunnel->error());
      }
      if (connection.tunnel && connection.tunnel->connected()) {
        socks_reply(connection.host, 0x00U);
        connection.relay = std::make_unique<HostRelay>(connection.host, connection.tunnel);
        connection.relay->pump();
        connection.finished = connection.relay->finished();
        return;
      }
      if (std::chrono::steady_clock::now() < connection.deadline) return;
      // A server that has started again needs a new tunnel.
      if (connection.other && connection.tunnel) network_.forget(*connection.server);
      refuse(connection, 0x04U, "no answer");
    } catch (const std::exception& e) {
      refuse(connection, 0x04U, e.what());
    }
  }

  void refuse(Connection& connection, std::uint8_t code, const std::string& reason) const {
    if (verbose_) std::cerr << "# SOCKS5 connection failed: " << reason << '\n';
    try {
      socks_reply(connection.host, code);
    } catch (const std::exception&) {
      // The client is gone already.
    }
    if (connection.tunnel) connection.tunnel->close();
    connection.host->close();
    connection.finished = true;
  }

  ClientNetwork& network_;
  ServerPointer server_;
  std::string server_address_;
  bool verbose_;
  SocksUdpRelay udp_;
  std::string bind_host_;
  std::shared_ptr<HostTcpListener> listener_;
  std::shared_ptr<AcceptedQueue> accepted_;
  std::shared_ptr<HandshakeQueue> handshakes_;
  std::vector<Connection> connections_;
};

}  // namespace

SocksListenAddress parse_socks_listen_address(std::string_view value) {
  if (value.empty()) value = "127.0.0.1:0";
  if (decimal_only(value)) {
    return SocksListenAddress{"127.0.0.1", parse_port(value, true)};
  }
  if (value.front() == '[') {
    const auto close = value.find(']');
    if (close == std::string_view::npos) {
      throw std::invalid_argument("invalid bracketed SOCKS listen address");
    }
    const std::string host(value.substr(1U, close - 1U));
    if (close + 1U == value.size()) return SocksListenAddress{host, 0U};
    if (value[close + 1U] != ':') {
      throw std::invalid_argument("invalid bracketed SOCKS listen address");
    }
    return SocksListenAddress{host, parse_port(value.substr(close + 2U), true)};
  }
  const auto first_colon = value.find(':');
  if (first_colon == std::string_view::npos) {
    return SocksListenAddress{std::string(value), 0U};
  }
  if (value.find(':', first_colon + 1U) != std::string_view::npos) {
    return SocksListenAddress{std::string(value), 0U};
  }
  return SocksListenAddress{std::string(value.substr(0U, first_colon)),
                            parse_port(value.substr(first_colon + 1U), true)};
}

SocksArguments parse_socks_arguments(const std::vector<std::string>& args) {
  SocksArguments out;
  std::size_t i = 0U;
  for (; i < args.size() && !args[i].empty() && args[i][0] == '-' && args[i] != "--"; ++i) {
    if (const auto listen = take_option(args, i, "--listen")) {
      out.listen = *listen;
    } else {
      throw std::invalid_argument("unsupported socks option: " + args[i]);
    }
  }
  const auto find = [](const std::string& name) -> std::optional<std::string> {
    try {
      return find_program(name);
    } catch (const std::exception&) {
      return std::nullopt;
    }
  };
  if (i < args.size() && args[i] != "--") {
    const auto& first = args[i];
    if (parse_socks_tailcat_address(first)) {
      out.address = first;
      ++i;
    } else if (!find(first)) {
      if (first.find('.') == std::string::npos) {
        throw std::invalid_argument(first + " is neither a tailcat address nor a program in PATH");
      }
      out.address = first;  // A DNS name that has the address.
      ++i;
    }
  }
  if (i < args.size() && args[i] == "--") {
    if (++i == args.size()) throw std::invalid_argument("no command given after --");
  }
  out.command.assign(args.begin() + static_cast<std::ptrdiff_t>(i), args.end());
  if (!out.command.empty()) out.command.front() = find_program(out.command.front());
  return out;
}

std::string socks_proxy_url(const std::string& host, std::uint16_t port) {
  std::string reachable = host;
  if (host.empty() || host == "0.0.0.0") reachable = "127.0.0.1";
  if (host == "::") reachable = "::1";
  if (reachable.find(':') != std::string::npos) reachable = '[' + reachable + ']';
  return "socks5h://" + reachable + ':' + std::to_string(port);
}

int run_socks_command(const std::vector<std::string>& args, bool verbose,
                      std::string_view key_name) {
  const auto arguments = parse_socks_arguments(args);
  const auto bind = parse_socks_listen_address(arguments.listen);
  const auto identity = runtime_identity(std::string(key_name));
  ClientNetwork network(identity, ClientNetwork::relays(identity, verbose));

  std::shared_ptr<const ClientNetwork::Server> server;
  std::string address;
  if (!arguments.address.empty()) {
    address = resolve_tailcat_address_argument(arguments.address).address;
    server = network.connect(parse_tailcat_addr(address));
    network.use_for_other_addresses(*server);
    while (!server->ready()) network.pump_for(10ms);
  }

  SocksProxy proxy(network, server, address, bind.host, bind.port, verbose);
  const auto url = socks_proxy_url(proxy.host(), proxy.port());
  const bool alone = arguments.command.empty();
  if (alone || verbose) {
    std::cerr << "# SOCKS5 listening on "
              << (proxy.host().empty() ? "0.0.0.0:" + std::to_string(proxy.port())
                                       : url.substr(url.find("//") + 2U))
              << '\n';
  }
  if (alone && server) {
    std::cerr << "# use the hostname server.tailcat for services on this Tailcat server; other "
                 "hosts need it to be an exit node\n";
  } else if (alone) {
    std::cerr << "# use tailcat addresses as hostnames; other hosts need the address of an exit "
                 "node as an argument\n";
  }

  std::unique_ptr<ForegroundCommand> command;
  if (!alone) {
    command = std::make_unique<ForegroundCommand>(arguments.command,
                                                  CommandEnvironment{{"all_proxy", url}});
  }
  for (;;) {
    network.pump_for(10ms);
    proxy.poll();
    if (!command) continue;
    if (const auto code = command->poll_exit()) return *code;
  }
}

}  // namespace tailcat
