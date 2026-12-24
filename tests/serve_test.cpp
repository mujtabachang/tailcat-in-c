// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The arguments of "tailcat serve", and connections to the ports they serve.
// One network stack plays both client and server: what it sends comes back to it.

#include "tailcat/host_target.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/port_forward.hpp"
#include "tailcat/serve_spec.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::HostTarget;
using tailcat::ServeSpec;

constexpr tailcat::Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                          0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

ServeSpec parse(std::initializer_list<std::string_view> arguments) {
  ServeSpec spec;
  for (const auto argument : arguments) tailcat::add_serve_argument(spec, argument);
  return spec;
}

void test_ports() {
  const auto list = parse({"80,443", "8000-8002"});
  require(list.tcp_ports.count() == 5U, "expected five ports");
  for (const std::uint16_t port : {80, 443, 8000, 8001, 8002}) {
    require(list.serves_tcp(port), "missing port " + std::to_string(port));
    require(list.tcp_target(port) == HostTarget{"localhost", port, {}}, "wrong default target");
  }
  require(!list.serves_tcp(8003U), "a port after the range");
  require(parse({"8002-8000"}).tcp_ports.count() == 3U, "a range may start with its end");
  require(parse({" 80 , 443 "}).tcp_ports.count() == 2U, "spaces around items");

  const auto all = parse({"all"});
  require(all.tcp_ports.count() == 65535U && !all.serves_tcp(0U), "all ports but zero");
  require(parse({"65535"}).serves_tcp(65535U), "the last port");
  require(parse({"65000-65535"}).tcp_ports.count() == 536U, "a range to the last port");

  const auto services = parse({"ssh,files", "80"});
  require(services.services.contains("ssh") && services.services.contains("files"), "services");
  require(!parse({"ssh"}).serves_tcp(), "services are not ports");

  const auto exit_node = parse({"exit-node", "8080:db.lan:80"});
  require(exit_node.exit_node() && !list.exit_node(), "the exit node service");
  require(exit_node.serves_tcp() && exit_node.serves_tcp(9U) &&
              exit_node.tcp_target(9U) == HostTarget{"localhost", 9U, {}},
          "an exit node serves all ports of localhost");
  require(exit_node.tcp_target(8080U) == HostTarget{"db.lan", 80U, {}},
          "a mapping keeps its target");
}

// The cases of upstream's TestParsePortSetTargets.
void test_targets() {
  const auto tcp = [](std::string_view argument, std::uint16_t port, const HostTarget& target) {
    const auto spec = parse({argument});
    require(spec.serves_tcp(port) && spec.tcp_target(port) == target,
            "wrong target for " + std::string(argument));
  };
  tcp("5555:10.2.200.213:5555", 5555U, {"10.2.200.213", 5555U, {}});
  tcp("8080:80,443", 8080U, {"localhost", 80U, {}});
  tcp("8080:80,443", 443U, {"localhost", 443U, {}});
  tcp("5555:[fd7a::1]:5556", 5555U, {"fd7a::1", 5556U, {}});
  tcp("5555:android.lan:5555", 5555U, {"android.lan", 5555U, {}});
  tcp("5555:10.2.200.213:5555,5555:10.2.200.213:5555", 5555U, {"10.2.200.213", 5555U, {}});
  tcp("8022:/run/annex.sock", 8022U, {{}, 0U, "/run/annex.sock"});
  tcp("8022:/run/a:b.sock", 8022U, {{}, 0U, "/run/a:b.sock"});
  tcp("8022:unix:rel.sock", 8022U, {{}, 0U, "rel.sock"});
  tcp("8022:unix:80", 8022U, {{}, 0U, "80"});
  tcp("8022:/run/udp", 8022U, {{}, 0U, "/run/udp"});
  tcp("8080-8090,8085:80", 8085U, {"localhost", 80U, {}});

  const auto rest = parse({"22, /run/a:b.sock ,8080:80"});
  require(rest.tcp_target(22U) == HostTarget{"localhost", 22U, {}}, "a port keeps its target");
  require(rest.tcp_target(8080U) == HostTarget{"localhost", 80U, {}}, "a mapping keeps its target");
  require(rest.serves_tcp(9U) && rest.tcp_target(9U) == HostTarget{{}, 0U, "/run/a:b.sock"},
          "the socket takes the other ports");
  require(parse({"unix:rel.sock"}).other_ports == HostTarget{{}, 0U, "rel.sock"}, "relative path");

  require(tailcat::host_target_text({"fd7a::1", 80U, {}}) == "[fd7a::1]:80", "IPv6 text");
  require(tailcat::host_target_text({"localhost", 80U, {}}) == "localhost:80", "host text");
  require(tailcat::host_target_text({{}, 0U, "/a.sock"}) == "unix:/a.sock", "socket text");
}

void test_udp() {
  const auto spec = parse({"53/udp,80/tcp", "1053:9.9.9.9:53/udp", "6000-6002/udp", "70:71/udp"});
  require(spec.udp_targets.size() == 6U, "six UDP ports");
  require(spec.tcp_ports.count() == 1U && spec.serves_tcp(80U), "one TCP port");
  require(spec.udp_targets.at(53U) == HostTarget{"127.0.0.1", 53U, {}}, "a UDP port");
  require(spec.udp_targets.at(1053U) == HostTarget{"9.9.9.9", 53U, {}}, "a UDP mapping");
  require(spec.udp_targets.at(70U) == HostTarget{"127.0.0.1", 71U, {}}, "a UDP port of localhost");
}

void test_errors() {
  const auto fails = [](std::string_view argument, std::string_view expected) {
    try {
      (void)parse({argument});
    } catch (const std::invalid_argument& e) {
      require(std::string_view(e.what()).find(expected) != std::string_view::npos,
              "wrong error for " + std::string(argument) + ": " + e.what());
      return;
    }
    throw std::runtime_error("accepted " + std::string(argument));
  };
  fails("5555:10.2.200.213:5555,5555:10.2.200.214:5555", "mapped to both");
  fails("5555:10.2.200.213", "not a port or host:port");
  fails("5555::5555", "not a port or host:port");
  fails("5555:fd7a::1:5555", "not a port or host:port");
  fails("5555:[fd7a::1]", "not a port or host:port");
  for (const auto* argument :
       {"0:10.2.200.213:5555", "5555:10.2.200.213:0", "5555:10.2.200.213:99999",
        "http:10.2.200.213:5555", "0", "0-100", "100-0", "5555:0", "5555:65536", "65536",
        "99999999999999999999", "80-65536"}) {
    fails(argument, "not a valid port");
  }
  fails("unix:", "no Unix socket path");
  fails("8022:unix:", "no Unix socket path");
  fails("/a.sock,/b.sock", "more than one Unix socket");
  fails("all,/a.sock", "\"all\"");
  for (const auto* argument : {"run/a.sock", "", "80,", "http", "80-", "-80", "80/sctp", "+80"}) {
    fails(argument, "is not a port");
  }
  fails("perf,5201", "used by the perf service");
  fails("5000-5300,perf", "used by the perf service");
  fails("perf,5201/udp", "used by the perf service");
  fails("exec,/a.sock", "exec service");
  fails("exit-node,/a.sock", "exit-node service");
  fails("53:/run/a.sock,1-300/udp", "more than 256 UDP ports");
  fails("53:dns.example:53/udp", "numeric address");
  fails("53:unix:a.sock/udp,unix:", "no Unix socket path");
}

void test_description() {
  const auto lines = tailcat::describe_served_tcp(
      parse({"443,80,8000-8010,8005:db.lan:5432", "/run/a.sock"}));
  require(lines == std::vector<std::string>{"80, 443, 8000-8004, 8006-8010 -> localhost",
                                            "8005 -> db.lan:5432",
                                            "all other ports -> unix:/run/a.sock"},
          "description of a list");
  require(tailcat::describe_served_tcp(parse({"all"})) ==
              std::vector<std::string>{"1-65535 -> localhost"},
          "description of all ports");
  require(tailcat::describe_served_tcp(parse({"ssh"})).empty(), "no ports");
  require(tailcat::describe_served_tcp(parse({"exit-node", "80:81"})) ==
              std::vector<std::string>{"80 -> localhost:81", "all other ports -> localhost"},
          "description of an exit node");
}

void test_localhost() {
  for (const auto* name : {"localhost", "LocalHost.", "app.localhost"}) {
    require(tailcat::is_localhost(name), std::string(name) + " is this computer");
  }
  for (const auto* name : {"", ".localhost", "notlocalhost", "localhost.lan", "127.0.0.1"}) {
    require(!tailcat::is_localhost(name), std::string(name) + " is not a localhost name");
  }
}

class Tunnel {
 public:
  Tunnel() : stack([this](Bytes packet) { packets_.push_back(std::move(packet)); }) {}

  void step() {
    // Only what is there now, so that answers to answers cannot go on forever.
    for (auto count = packets_.size(); count > 0U; --count) {
      const auto packet = std::move(packets_.front());
      packets_.pop_front();
      stack.input_ip(packet);
    }
    stack.poll();
    if (served) served->poll();
  }

  void run_until(const std::function<bool()>& done, const std::string& what) {
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!done()) {
      require(std::chrono::steady_clock::now() < deadline, "timed out: " + what);
      step();
      std::this_thread::sleep_for(1ms);
    }
  }

  // What the service at this port answers, up to the end of the connection.
  std::string ask(std::uint16_t port, const std::string& message) {
    const auto client = stack.connect(kAddress, port);
    run_until([&] { return client->connected() || client->failed(); }, "connect");
    require(client->connected(), "port " + std::to_string(port) + " refused the connection");
    require(client->write(Bytes(message.begin(), message.end())) == message.size(), "short write");
    client->shutdown_write();
    std::string answer;
    run_until(
        [&] {
          const auto bytes = client->read_available();
          answer.append(bytes.begin(), bytes.end());
          return client->eof() || client->failed();
        },
        "answer from port " + std::to_string(port));
    client->close();
    return answer;
  }

  bool refused(std::uint16_t port) {
    const auto client = stack.connect(kAddress, port);
    run_until([&] { return client->connected() || client->failed(); }, "refusal");
    return client->failed();
  }

  struct Stack : tailcat::LwipStack {
    explicit Stack(SendIp send) : LwipStack(kAddress, std::move(send)) {}
  };

 private:
  std::deque<Bytes> packets_;

 public:
  Stack stack;
  std::unique_ptr<tailcat::ServedTcpPorts> served;
};

void test_listening_on_many_ports() {
  Tunnel tunnel;
  auto many = tunnel.stack.listen_where(
      [](const auto&, std::uint16_t port) { return port == 22U || port >= 1000U; });
  const auto own = tunnel.stack.listen(22U);
  std::vector<std::shared_ptr<tailcat::LwipTcpStream>> clients;
  // More ports than the stack can have listeners.
  for (std::uint32_t port = 1000U; port < 65536U; port += 1627U) {
    clients.push_back(tunnel.stack.connect(kAddress, static_cast<std::uint16_t>(port)));
    std::shared_ptr<tailcat::LwipTcpStream> server;
    tunnel.run_until(
        [&] {
          server = many->accept();
          return server != nullptr;
        },
        "accept");
    require(server->local_port() == port, "a stream must know the port it came to");
    clients.push_back(std::move(server));
  }
  // Streams to different ports do not mix.
  for (std::size_t i = 0; i < clients.size(); i += 2U) {
    (void)clients[i]->write(Bytes(i + 1U, 0x5aU));
  }
  tunnel.run_until(
      [&] {
        for (std::size_t i = 0; i < clients.size(); i += 2U) {
          if (clients[i + 1U]->buffered() != i + 1U) return false;
        }
        return true;
      },
      "data on every port");

  const auto ssh = tunnel.stack.connect(kAddress, 22U);
  tunnel.run_until([&] { return ssh->connected(); }, "connect to the port with its own listener");
  tunnel.run_until([&] { return own->accept() != nullptr; }, "accept at the listener of the port");
  require(many->accept() == nullptr, "the port's own listener comes first");

  std::vector<std::uint16_t> refused;
  tunnel.stack.on_refused([&](const tailcat::Ip6Address& address, std::uint16_t port) {
    require(address == kAddress, "wrong address of a refused connection");
    refused.push_back(port);
  });
  require(tunnel.refused(999U) && tunnel.refused(1U), "ports outside the filter");
  require(!tunnel.refused(22U) && !tunnel.refused(1000U), "ports with a listener");
  require(refused == std::vector<std::uint16_t>{999U, 1U}, "wrong report of refused connections");
  bool second = true;
  try {
    (void)tunnel.stack.listen_where([](const auto&, std::uint16_t) { return true; });
  } catch (const std::runtime_error&) {
    second = false;
  }
  require(!second, "only one listener for many ports");
  many->close();
  require(tunnel.refused(1000U), "a closed listener accepts nothing");
  many.reset();
  many = tunnel.stack.listen_where([](const auto&, std::uint16_t) { return true; });
  require(!tunnel.refused(1U), "a new listener after the old one");
}

// Answers each connection with its name and what it received.
class Service {
 public:
  Service(std::string name, const std::string& host)
      : listener_(tailcat::HostTcpListener::listen(host, 0U)), port(listener_.port()) {
    std::thread([name = std::move(name), listener = std::move(listener_)]() mutable {
      for (;;) {
        const auto stream = listener.accept();
        std::string got;
        for (auto bytes = stream->read_some(); !bytes.empty(); bytes = stream->read_some()) {
          got.append(bytes.begin(), bytes.end());
        }
        const auto answer = name + ":" + got;
        stream->write_all(Bytes(answer.begin(), answer.end()));
      }
    }).detach();
  }

 private:
  tailcat::HostTcpListener listener_;

 public:
  std::uint16_t port;
};

void serve(Tunnel& tunnel, const ServeSpec& spec) {
  tunnel.served = std::make_unique<tailcat::ServedTcpPorts>(
      tunnel.stack.listen_where(
          [&spec](const auto&, std::uint16_t port) { return spec.serves_tcp(port); }),
      [&spec](const auto&, std::uint16_t port) { return spec.tcp_target(port); });
}

bool has_ipv6_loopback() {
  try {
    (void)tailcat::HostTcpListener::listen("::1", 0U);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

void test_served_targets() {
  const Service v4("v4", "127.0.0.1");
  const auto v4_port = std::to_string(v4.port);
  // A port that nobody listens on.
  std::string closed;
  {
    closed = std::to_string(tailcat::HostTcpListener::listen("127.0.0.1", 0U).port());
  }
  const auto spec = parse({v4_port, "81:" + v4_port, "82:127.0.0.1:" + v4_port,
                           "83:LocalHost.:" + v4_port, "84:127.0.0.1:" + closed});
  Tunnel tunnel;
  serve(tunnel, spec);
  for (const std::uint16_t port : {v4.port, std::uint16_t{81}, std::uint16_t{82}, std::uint16_t{83}}) {
    const auto text = "to " + std::to_string(port);
    require(tunnel.ask(port, text) == "v4:" + text, "wrong answer from " + text);
  }
  require(tunnel.ask(84U, "hello").empty(), "nobody answers at a closed target");
  require(tunnel.refused(85U), "a port that is not served");
  tunnel.run_until([&] { return tunnel.served->connection_count() == 0U; }, "all are finished");

  if (!has_ipv6_loopback()) {
    std::cout << "skipped: no IPv6 on this computer\n";
    return;
  }
  const Service v6("v6", "::1");
  const auto v6_spec =
      parse({"81:" + std::to_string(v6.port), "82:[::1]:" + std::to_string(v6.port)});
  tunnel.served.reset();
  serve(tunnel, v6_spec);
  require(tunnel.ask(81U, "a") == "v6:a", "localhost must include ::1");
  require(tunnel.ask(82U, "b") == "v6:b", "an IPv6 target");
}

// Connecting to an address that never answers must not delay other clients.
void test_silent_target() {
  const Service service("ok", "127.0.0.1");
  // TEST-NET-1, which no network should answer for.
  const auto spec = parse({"81:192.0.2.1:9", "82:" + std::to_string(service.port)});
  Tunnel tunnel;
  serve(tunnel, spec);
  const auto stuck = tunnel.stack.connect(kAddress, 81U);
  tunnel.run_until([&] { return stuck->connected(); }, "connect");
  const auto start = std::chrono::steady_clock::now();
  require(tunnel.ask(82U, "x") == "ok:x", "another client must get its answer");
  require(std::chrono::steady_clock::now() - start < 2s, "another client had to wait");
}

#ifdef _WIN32
struct sockaddr_un {
  ADDRESS_FAMILY sun_family;
  char sun_path[108];
};
#else
int closesocket(int socket) { return ::close(socket); }
#endif

void test_unix_sockets() {
  // Not in the usual folder for temporary files on macOS, because the path of a
  // socket has at most about 100 characters.
#ifdef _WIN32
  const auto parent = std::filesystem::temp_directory_path();
#else
  const std::filesystem::path parent = "/tmp";
#endif
  const auto id = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto directory = (parent / ("tailcat-serve-" + std::to_string(id))).string();
  require(std::filesystem::create_directory(directory), "create a folder");
  const auto path = (std::filesystem::path(directory) / "a.sock").string();
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  path.copy(address.sun_path, sizeof(address.sun_path) - 1U);
  const auto listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
  require(::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
              ::listen(listener, 8) == 0,
          "listen on a Unix socket");
  std::thread service([listener] {
    for (int i = 0; i < 2; ++i) {
      const auto client = ::accept(listener, nullptr, nullptr);
      char buffer[64];
      std::string got;
      for (auto n = ::recv(client, buffer, sizeof(buffer), 0); n > 0;
           n = ::recv(client, buffer, sizeof(buffer), 0)) {
        got.append(buffer, static_cast<std::size_t>(n));
      }
      got = "unix:" + got;
      (void)::send(client, got.data(), static_cast<int>(got.size()), 0);
      (void)closesocket(client);
    }
  });

  // If a check fails, the service still waits for a connection.
  struct Release {
    std::thread& thread;
    ~Release() {
      if (thread.joinable()) thread.detach();
    }
  } release{service};

  const auto spec = parse({"81:unix:" + path, "unix:" + path});
  tailcat::check_socket_target(spec.tcp_target(81U));
  Tunnel tunnel;
  serve(tunnel, spec);
  const auto mapped = tunnel.ask(81U, "mapped");
  const auto other = tunnel.ask(65535U, "other");
  service.join();
  (void)closesocket(listener);
  std::filesystem::remove(path);

  bool missing = false;
  try {
    tailcat::check_socket_target({{}, 0U, path});
  } catch (const std::invalid_argument&) {
    missing = true;
  }
#ifdef _WIN32
  const bool wrong_type = true;  // Not checked there.
#else
  bool wrong_type = false;
  try {
    tailcat::check_socket_target({{}, 0U, directory});
  } catch (const std::invalid_argument&) {
    wrong_type = true;
  }
#endif
  std::filesystem::remove(directory);
  require(mapped == "unix:mapped" && other == "unix:other", "answers from a Unix socket");
  require(missing && wrong_type, "a target that is not a socket");
}

}  // namespace

int main() {
  try {
    tailcat::initialize_platform();
    test_ports();
    test_targets();
    test_udp();
    test_errors();
    test_description();
    test_localhost();
    test_listening_on_many_ports();
    test_served_targets();
    test_silent_target();
    test_unix_sockets();
  } catch (const std::exception& e) {
    std::cerr << "serve test failed: " << e.what() << '\n';
    return EXIT_FAILURE;
  }
  std::cout << "serve tests passed\n";
  // The services of the tests still wait for connections.
  std::cout.flush();
  std::_Exit(EXIT_SUCCESS);
}
