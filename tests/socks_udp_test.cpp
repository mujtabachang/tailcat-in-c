// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// A SOCKS5 client sends UDP through the proxy to services of a server.
// One network stack plays both ends: what it sends comes back to it.

#include "tailcat/crypto.hpp"
#include "tailcat/exit_node.hpp"
#include "tailcat/host_tcp.hpp"
#include "tailcat/host_udp.hpp"
#include "tailcat/ip.hpp"
#include "tailcat/lwip_stack.hpp"
#include "tailcat/platform.hpp"
#include "tailcat/protocol.hpp"
#include "tailcat/socks_udp.hpp"
#include "tailcat/udp_forward.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;
using tailcat::HostTcpListener;
using tailcat::HostTcpStream;
using tailcat::HostUdpEndpoint;
using tailcat::HostUdpSocket;
using tailcat::SocksUdpAssociation;

constexpr tailcat::Ip6Address kAddress = {0xfdU, 0x7aU, 0x11U, 0x5cU, 0xa1U, 0xe0U, 0U, 0U,
                                          0U,    0U,    0U,    0U,    0U,    0U,    0U, 1U};
const std::string kServer = "server.tailcat";

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

Bytes operator+(Bytes left, const Bytes& right) {
  left.insert(left.end(), right.begin(), right.end());
  return left;
}

Bytes bytes(const std::string& text) { return {text.begin(), text.end()}; }

Bytes port_bytes(std::uint16_t port) {
  return {static_cast<std::uint8_t>(port >> 8U), static_cast<std::uint8_t>(port & 0xffU)};
}

// The header of a datagram for a host name.
Bytes header(const std::string& host, std::uint16_t port) {
  return Bytes{0U, 0U, 0U, 3U, static_cast<std::uint8_t>(host.size())} + bytes(host) +
         port_bytes(port);
}

// A client after its UDP ASSOCIATE request.
struct Client {
  std::shared_ptr<HostTcpStream> control;
  std::thread waiting;  // As the proxy's thread for this client.
  HostUdpEndpoint proxy;

  std::shared_ptr<HostUdpSocket> program() const {
    return HostUdpSocket::connect(proxy.ipv6 ? "::1" : "127.0.0.1", proxy.port);
  }
  ~Client() {
    if (control) control->close();
    if (waiting.joinable()) waiting.join();
  }
};

class Proxy {
 public:
  explicit Proxy(tailcat::UdpFlowLimits limits = {})
      : services_{HostUdpSocket::bind("127.0.0.1", 0), HostUdpSocket::bind("127.0.0.1", 0)},
        stack_(kAddress, [this](Bytes packet) { packets_.push_back(std::move(packet)); }),
        served_(std::map<std::uint16_t, tailcat::HostTarget>{
            {port(0), {"127.0.0.1", port(0), {}}}, {port(1), {"127.0.0.1", port(1), {}}}}),
        relay_(kAddress, "tcADDRESS", limits,
               [this](const tailcat::ConnInfo&) -> tailcat::SocksUdpRelay::Pending {
                 if (!others) throw std::runtime_error("no other servers");
                 return [this]() -> std::optional<tailcat::Ip6Address> {
                   if (others > 0) return kAddress;
                   if (++others == 0) throw std::runtime_error("cannot connect");
                   return std::nullopt;
                 };
               }) {
    stack_.accept_all_destinations();
  }

  // Other servers: 0 for none, 1 for this one under another name, less for one that
  // fails after so many questions.
  int others = 0;

  std::uint16_t port(std::size_t service) const { return services_.at(service)->port(); }
  tailcat::SocksUdpRelay& relay() { return relay_; }

  std::unique_ptr<Client> associate(const std::string& listen = "127.0.0.1",
                                    const std::string& connect = "127.0.0.1") {
    auto client = std::make_unique<Client>();
    auto listener = HostTcpListener::listen(listen, 0);
    client->control = HostTcpStream::connect(connect, listener.port());
    const auto association = SocksUdpAssociation::open(listener.accept());
    client->waiting = std::thread([association] { association->wait(); });
    relay_.add(association);

    Bytes reply;
    const std::size_t size = connect == "::1" ? 22U : 10U;
    while (reply.size() < size) reply = reply + client->control->read_some(size - reply.size());
    const bool ipv6 = size == 22U;
    require(reply[0] == 5U && reply[1] == 0U && reply[2] == 0U && reply[3] == (ipv6 ? 4U : 1U),
            "unexpected reply to UDP ASSOCIATE");
    const auto port = static_cast<std::uint16_t>((reply[size - 2U] << 8U) | reply[size - 1U]);
    client->proxy = *tailcat::parse_host_udp_endpoint(connect, ipv6, port);
    require(port != 0U && Bytes(reply.begin() + 4, reply.end() - 2) ==
                              Bytes(client->proxy.address.begin(),
                                    client->proxy.address.begin() + (ipv6 ? 16 : 4)),
            "the reply names another address than the one the client uses");
    return client;
  }

  void step() {
    relay_.poll();
    deliver();
    served_.poll();
    exit_node_.poll();
    deliver();
    for (std::size_t i = 0; i < services_.size(); ++i) {
      while (const auto datagram = services_[i]->receive()) {
        const auto answer = bytes("service " + std::to_string(i) + ": ") + datagram->payload;
        (void)services_[i]->send_to(datagram->source, answer);
      }
    }
  }

  // The answer to a datagram, or nothing if none came in time.
  std::optional<Bytes> ask(HostUdpSocket& program, const Bytes& datagram,
                           std::chrono::milliseconds timeout = 3000ms) {
    require(program.send(datagram), "a program could not send");
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
      step();
      if (auto reply = program.receive()) return std::move(reply->payload);
      std::this_thread::sleep_for(1ms);
    }
    return std::nullopt;
  }

 private:
  void deliver() {
    while (!packets_.empty()) {
      const auto packet = std::move(packets_.front());
      packets_.pop_front();
      stack_.input_ip(packet);
    }
    stack_.poll();
  }

  std::vector<std::shared_ptr<HostUdpSocket>> services_;
  std::deque<Bytes> packets_;
  tailcat::LwipStack stack_;
  tailcat::ServedUdpPorts served_;
  tailcat::ExitNodeUdp exit_node_;
  tailcat::SocksUdpRelay relay_;
};

void test_names() {
  for (const char* name : {"server.tailcat", "Server.TAILCAT", "tcADDRESS", ""}) {
    require(tailcat::is_socks_server_name(name, "tcADDRESS"), std::string("refused ") + name);
  }
  for (const char* name : {"server.tailcat.", "server", "TCaddress", "example.com", "127.0.0.1"}) {
    require(!tailcat::is_socks_server_name(name, "tcADDRESS"), std::string("accepted ") + name);
  }
}

// The address of a server that the proxy is not connected to.
std::string other_server() {
  tailcat::ConnInfo info;
  info.server_public = tailcat::generate_node_key().public_key;
  info.region_id = 1;
  return tailcat::encode_tailcat_addr(info);
}

void test_answers_name_their_target() {
  Proxy proxy;
  const auto client = proxy.associate();
  const auto one = client->program();
  const auto two = client->program();
  for (const auto& program : {one, two}) {
    for (std::size_t service = 0; service < 2U; ++service) {
      for (const std::string& host : {kServer, std::string("Server.Tailcat"),
                                      std::string("tcADDRESS"), std::string()}) {
        const auto head = header(host, proxy.port(service));
        const auto text = program == one ? "one" : "two";
        require(proxy.ask(*program, head + bytes(text)) ==
                    head + bytes("service " + std::to_string(service) + ": " + text),
                "wrong or missing answer for \"" + host + "\"");
      }
    }
  }
  const auto head = header(kServer, proxy.port(0));
  require(proxy.ask(*one, head) == head + bytes("service 0: "), "lost an empty datagram");
  const Bytes large(20000U, 7U);
  require(proxy.ask(*one, head + large) == head + bytes("service 0: ") + large,
          "lost a large datagram");
}

void test_exit_node() {
  Proxy proxy;
  const auto client = proxy.associate();
  const auto program = client->program();
  const auto ipv4 = Bytes{0U, 0U, 0U, 1U, 127U, 0U, 0U, 1U} + port_bytes(proxy.port(0));
  require(proxy.ask(*program, ipv4 + bytes("x")) == ipv4 + bytes("service 0: x"),
          "no answer from an IPv4 address");
  // The same address, as programs that only know IPv6 write it.
  const auto mapped = Bytes{0U, 0U, 0U, 4U} + Bytes(10U, 0U) +
                      Bytes{255U, 255U, 127U, 0U, 0U, 1U} + port_bytes(proxy.port(1));
  require(proxy.ask(*program, mapped + bytes("x")) == mapped + bytes("service 1: x"),
          "no answer from an IPv4 address inside IPv6");
  const auto name = header("localhost", proxy.port(0));
  require(proxy.ask(*program, name + bytes("x")) == name + bytes("service 0: x"),
          "no answer from a host name");
  require(proxy.ask(*program, name + bytes("y")) == name + bytes("service 0: y"),
          "no second answer from a host name");
  require(proxy.relay().flow_count() == 3U, "expected one flow for each target");
  require(!tailcat::parse_socks_tailcat_address("tcp.example") &&
              !tailcat::parse_socks_tailcat_address("tcwhatever") &&
              tailcat::parse_socks_tailcat_address(other_server()),
          "other tailcat addresses");
}

void test_other_servers() {
  Proxy proxy;
  const auto client = proxy.associate();
  const auto program = client->program();
  const auto head = header(other_server(), proxy.port(1));
  proxy.others = -3;
  require(!proxy.ask(*program, head + bytes("x"), 50ms), "an answer from a failed server");
  require(proxy.relay().flow_count() == 0U, "a flow for a failed server");
  proxy.others = 1;
  require(proxy.ask(*program, head + bytes("x")) == head + bytes("service 1: x"),
          "no answer from another server");
}

void test_bad_datagrams_are_dropped() {
  Proxy proxy;
  const auto client = proxy.associate();
  const auto program = client->program();
  const auto port = port_bytes(proxy.port(0));
  auto fragment = header(kServer, proxy.port(0));
  fragment[2] = 1U;
  auto reserved = header(kServer, proxy.port(0));
  reserved[1] = 1U;
  const auto whole = header(kServer, proxy.port(0));
  const std::vector<Bytes> bad = {
      {},
      {0U, 0U, 0U, 3U},
      {0U, 0U, 0U, 3U, 255U, 's'},
      Bytes(whole.begin(), whole.end() - 1),
      {0U, 0U, 0U, 1U, 127U, 0U, 0U, 1U, 0U},
      fragment + bytes("x"),
      reserved + bytes("x"),
      Bytes{0U, 0U, 0U, 9U} + port + bytes("xxxxxxxx"),
      header(kServer, 0U) + bytes("x"),
      header(other_server(), proxy.port(0)) + bytes("x"),
  };
  for (std::size_t i = 0; i < bad.size(); ++i) {
    require(!proxy.ask(*program, bad[i], 20ms), "an answer to bad datagram " + std::to_string(i));
    require(proxy.relay().flow_count() == 0U, "a flow for bad datagram " + std::to_string(i));
  }
  require(proxy.ask(*program, whole + bytes("good")).has_value(), "stopped after bad datagrams");
}

void test_only_the_client_may_send() {
  Proxy proxy;
  const auto client = proxy.associate("127.0.0.1");
  std::shared_ptr<HostUdpSocket> stranger;
  try {
    stranger = HostUdpSocket::bind("127.0.0.2", 0);
  } catch (const std::exception&) {
    return;  // macOS has only 127.0.0.1.
  }
  const auto message = header(kServer, proxy.port(0)) + bytes("x");
  require(stranger->send_to(client->proxy, message), "could not send");
  for (int i = 0; i < 20; ++i) {
    proxy.step();
    std::this_thread::sleep_for(1ms);
  }
  require(proxy.relay().flow_count() == 0U && !stranger->receive(), "a stranger used the proxy");
  require(proxy.ask(*client->program(), message).has_value(), "the client was refused");
}

void test_tcp_connection_ends_association() {
  Proxy proxy;
  auto first = proxy.associate();
  const auto second = proxy.associate();
  const auto message = header(kServer, proxy.port(0)) + bytes("x");
  const auto left = first->program();
  const auto stays = second->program();
  require(proxy.ask(*left, message).has_value() && proxy.ask(*stays, message).has_value(),
          "no answer");
  require(proxy.relay().association_count() == 2U && proxy.relay().flow_count() == 2U,
          "expected two associations");
  first.reset();
  proxy.step();
  require(proxy.relay().association_count() == 1U && proxy.relay().flow_count() == 1U,
          "an association outlived its TCP connection");
  require(!proxy.ask(*left, message, 50ms), "an answer without an association");
  require(proxy.ask(*stays, message).has_value(), "the other association ended too");
}

void test_quiet_flows_end() {
  Proxy proxy({.flows = 256U, .idle = 100ms});
  const auto client = proxy.associate();
  const auto program = client->program();
  const auto message = header(kServer, proxy.port(0)) + bytes("x");
  require(proxy.ask(*program, message).has_value(), "no answer");
  std::this_thread::sleep_for(150ms);
  proxy.step();
  require(proxy.relay().flow_count() == 0U && proxy.relay().association_count() == 1U,
          "a quiet flow stayed, or its association ended");
  require(proxy.ask(*program, message).has_value(), "a program could not return");
}

void test_addresses() {
  // A listener on every address must still name the one that the client uses.
  Proxy proxy;
  const auto message = header(kServer, proxy.port(0)) + bytes("x");
  const auto any = proxy.associate("", "127.0.0.1");
  require(proxy.ask(*any->program(), message).has_value(), "no answer on any address");
  try {
    (void)HostTcpListener::listen("::1", 0);
  } catch (const std::exception&) {
    return;  // This host has no IPv6.
  }
  const auto ipv6 = proxy.associate("::1", "::1");
  require(proxy.ask(*ipv6->program(), message).has_value(), "no answer over IPv6");
}

}  // namespace

int main() {
  const std::vector<std::pair<const char*, void (*)()>> tests = {
      {"names", test_names},
      {"answers name their target", test_answers_name_their_target},
      {"exit node", test_exit_node},
      {"other servers", test_other_servers},
      {"bad datagrams are dropped", test_bad_datagrams_are_dropped},
      {"only the client may send", test_only_the_client_may_send},
      {"TCP connection ends association", test_tcp_connection_ends_association},
      {"quiet flows end", test_quiet_flows_end},
      {"addresses", test_addresses},
  };
  const char* current = "start";
  try {
    tailcat::initialize_platform();
    tailcat::initialize_crypto();
    for (const auto& [name, test] : tests) {
      current = name;
      test();
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "socks_udp_test: " << current << ": " << e.what() << '\n';
    std::_Exit(1);
  }
}
