<p align="center">
  <img src="tailcat.png" alt="Tailcat in C++" width="900">
</p>

# Tailcat in C++

This repository is a native C++20 rewrite of [tailscale/tailcat](https://github.com/tailscale/tailcat). The shipped implementation contains no Go runtime, Go helper process, or Go source dependency.

The compatibility target is upstream Tailcat's `tc...` protocol. Compatibility is verified in GitHub Actions with separate runners: C++↔C++ is tested first, followed by upstream Go→C++ and C++→upstream Go data-plane connections.

## Current status

| Area | Status | Notes |
| --- | --- | --- |
| `tc...` addresses | ✅ | CBOR/base64url encoding and decoding, including embedded DERP region data |
| Node/disco keys, PSK, saved identities | ✅ | Native key generation, named/default client and server identities, `genkey`, `printpub`, list/delete |
| DERP v2 + rendezvous | ✅ | HTTPS/TLS, authenticated DERP framing, MEOW/MEOWED, nearest relay chosen by measured delay |
| WireGuard data plane | ✅ | Native C WireGuard engine with optional preshared key |
| Userspace IPv6/TCP | ✅ | lwIP TCP over WireGuard, without TUN devices or host routes |
| C++↔C++ transport | ✅ | Live two-runner GitHub Actions interoperability test |
| Upstream Go interoperability | ✅ | Live Go client→C++ server and C++ client→Go server tests against a pinned upstream revision |
| Pipe/listen/connect | ✅ | Binary-safe stdin/stdout transport |
| `serve`, `forward`, `browse` | 🟡 | Ports, ranges, `all`, mappings to other hosts, Unix sockets, and local forwarding, for TCP and UDP; `serve -- COMMAND` runs a command for each connection; upstream's experimental `--hybrid` option remains |
| `ping`, `parse`, `resolve` | ✅ | Native implementations; `ping --until-direct` waits for a direct path |
| `perf` | ✅ | Throughput and latency over TCP and UDP, in both directions; compatible with upstream both ways |
| DNS `tailcat=` TXT names | ✅ | Native TXT resolution and anti-leak address classification; `ssh` refuses a server with a public name that lets everybody in |
| Userspace UDP | ✅ | `serve PORT/udp` and `forward PORT/udp`; also reachable from upstream clients |
| SOCKS5 | ✅ | TCP CONNECT and UDP ASSOCIATE to one Tailcat server and, if it is an exit node, to other hosts, and to any number of servers by their `tc...` addresses; can run a single command with the proxy |
| SSH client | ✅ | System OpenSSH using Tailcat as `ProxyCommand` |
| Embedded SSH server | ✅ | In-process libssh server, persistent Ed25519 host key, public-key auth, `no-auth-ssh`, shell/exec, sessions limited to one command, SFTP, terminals with window resize on Unix and Windows |
| `cp` | ✅ | System `scp` over SFTP through Tailcat |
| `files`, `recv`, `ls` | ✅ | Rooted SFTP service with read-only, read-write, and write-only drop-box modes; native SFTP listing |
| Exit-node forwarding | ✅ | `serve exit-node` for TCP and UDP to IPv4 and IPv6 addresses, used through `socks`, `forward`, `ssh -p` and the pipe client; compatible with upstream both ways |
| Direct NAT traversal | 🟡 | STUN, disco and direct UDP over IPv4 and IPv6, compatible with upstream; the relay carries traffic until a path works and takes over if it stops. No port mapping (UPnP, NAT-PMP, PCP) yet |

`✅` means the native path exists and has automated coverage. `🟡` means useful functionality exists but upstream parity is incomplete. `❌` is intentionally not presented as implemented.

## SSH

SSH is terminated inside Tailcat; a host `sshd` is not required.

On Windows, sessions run PowerShell: the one that is set as `DefaultShell` for OpenSSH, or else the newest one. Terminals need Windows 10 1809 or later; sessions on older versions run without one.

### Public-key-authenticated server

Current upstream semantics require authorized keys for the `ssh` service:

```sh
tailcat serve --ssh-authorized-keys="$HOME/.ssh/authorized_keys" ssh
# 🐈 Server listening with address: tc...
```

`--ssh-authorized-keys` accepts an authorized_keys file, a literal OpenSSH public-key line, or a GitHub key source such as `alice@github`.

You can additionally restrict which authenticated Tailcat node keys may reach the server:

```sh
tailcat serve --allow=nodekey:... \
  --ssh-authorized-keys="$HOME/.ssh/authorized_keys" ssh
```

### Address-auth-only SSH

```sh
tailcat serve no-auth-ssh
```

This deliberately skips a second SSH public-key check. Anyone who can establish the Tailcat session can receive a shell, so keep the address secret and preferably combine it with `--allow`.

### One command only

With a command after `--`, SSH sessions run that and nothing else: no shell, no other command and no SFTP. The command finds what the client asked for in `SSH_ORIGINAL_COMMAND`, as with OpenSSH's `ForceCommand`:

```sh
tailcat serve --ssh-authorized-keys=alice@github ssh -- /usr/local/bin/backup-shell
```

### Client

```sh
tailcat ssh tc...
tailcat ssh user@tc...
tailcat ssh tc... uname -a
```

Instead of the address, `ssh` and `cp` also take a DNS name with a `tailcat=` TXT record. Everybody can read that record, so `ssh` first tries to log in as a stranger would: with a new key and without SSH credentials. If the server accepts that, `ssh` refuses to connect. `--skip-dns-safety-check` skips this check, which can take ten seconds if the server uses `--allow`.

Tailcat launches the system OpenSSH client with Tailcat as its `ProxyCommand`. The proxy stream is unbuffered and binary-safe.

## Files

Serve a directory. It is read-only unless you add `:rw`:

```sh
tailcat serve files                  # current directory
tailcat serve --files=/pub:rw files
```

List and copy from another machine:

```sh
tailcat ls -l tc...
tailcat cp tc...:report.pdf .
tailcat cp -r ./photos tc...:photos
```

`cp` runs the system `scp`, so file services need OpenSSH 8.7 or later on the client. `ls` speaks SFTP itself and needs no OpenSSH.

To receive files, run a write-only drop box. Senders cannot list it, read anything back, or touch existing files, and each upload gets a new server-chosen name:

```sh
tailcat recv ~/inbox
tailcat recv --accept-dirs ~/inbox   # also accept directory trees
```

With `--accept-dirs`, uploads keep their names when those are free, so senders can learn whether some names already exist.

Clients cannot leave the served directory through `..` or symlinks. On Windows, symlinks and junctions inside it are not followed at all. Like `no-auth-ssh`, the file service is open to anyone who has the address, so restrict it with `--allow` when needed. Serving `ssh` and `files` together requires an authorized key and limits SFTP, but not the shell, to the directory.

`ssh` and `no-auth-ssh` servers also offer SFTP, with the same access as their shell and paths relative to the home directory.

## Basic transport examples

Start the default pipe server:

```sh
tailcat
# 🐈 Server listening with address: tc...
```

Send bytes from another Tailcat:

```sh
echo hello | tailcat tc...
```

Expose host services. Ports are TCP unless they end in `/udp`:

```sh
tailcat serve 8080 8443              # or 8080,8443
tailcat serve 8000-8010              # a range
tailcat serve all                    # every TCP port of this computer
tailcat serve 53 53/udp
```

A port can lead somewhere else: another local port, another host, or a Unix socket. A socket without a port gets the connections to all ports that are not served otherwise.

```sh
tailcat serve 80:3000
tailcat serve 5432:db.lan:5432 8080:[fd7a::1]:80
tailcat serve 2375:/var/run/docker.sock
tailcat serve /run/app.sock          # unix:app.sock for a relative path
tailcat serve 53:192.168.1.1:53/udp  # a numeric address or localhost for UDP
```

Clients can use everything you serve here, so `all` includes databases and admin pages that listen only on this computer. Restrict the clients with `--allow` where that matters.

`serve` and `recv` also take these options:

```sh
tailcat serve --log 8080             # log each client and connection to standard error
tailcat serve --qr 8080              # also show the address as a QR code
tailcat serve --full-address 8080    # a longer address that names the relay itself
tailcat --json serve 8080            # {"listenAddr":"tc..."} on standard output
```

`--log` names clients by their public key, in the form that `--allow` takes. Clients of a `--full-address` server need no list of relays, so they connect a little faster.

Run a command for each connection, with the connection as its input and output, as `inetd` does:

```sh
tailcat serve -- cat                       # on every port
tailcat serve 8080 -- ./status.sh          # on every port but 8080
```

The command runs directly, without a shell, and with your rights. Anyone who has the address can start it unless you limit the clients with `--allow`. It finds the client in the variables `TAILCAT_PEER_KEY`, `TAILCAT_REMOTE_ADDR` and `TAILCAT_LOCAL_ADDR`; the key is already verified. At most 256 commands run at once.

Connect or forward locally:

```sh
tailcat tc... 8080
tailcat forward tc... 18080:8080
tailcat forward tc... 0:8080
tailcat forward tc... 1053:53/udp
```

UDP ports of `serve` and `forward` are an addition of this project: upstream's own commands reach a UDP port only through its `socks` proxy. Each local program that sends gets its own flow, which ends after two minutes without traffic. As with any UDP, datagrams can be lost, for example while the relay connection is down. Keep them at or below 1232 bytes when the other side is upstream Tailcat, which drops larger ones.

Reach any TCP or UDP port of the server through a SOCKS5 proxy, under the name `server.tailcat`:

```sh
tailcat socks --listen=1080 tc...
curl --proxy socks5h://127.0.0.1:1080 http://server.tailcat:8080/
```

The addresses of other servers work as host names in the same proxy, also without a server of its own. With a command, the proxy runs only as long as that does, and the command finds it in the variable `all_proxy`, which `curl`, `git` and others use:

```sh
tailcat socks --listen=1080                # http://tc...:8080/ reaches that server
tailcat socks tc... curl http://server.tailcat:8080/
tailcat socks curl http://tc...:8080/
```

Open a remote HTTP service:

```sh
tailcat browse tc...
tailcat forward --open-browser tc... 0:8080
```

See how a server can be reached, or wait until there is a direct path to it:

```sh
tailcat ping tc...
tailcat ping --until-direct --timeout=30s tc...
```

Measure how fast the way to a server is, in the style of `iperf`:

```sh
tailcat serve perf                          # on the server
tailcat perf tc...                          # from the client to the server
tailcat perf --reverse --time=30s tc...     # the other way; --bidir for both at once
tailcat perf --udp --bitrate=50M tc...      # with lost and reordered datagrams
tailcat --json perf --parallel=4 --bytes=1G tc...
```

A test needs a direct path, because one through a relay measures the relay and slows down everyone else who uses it. `--via-derp` allows a relay of your own; Tailscale's shared relays are always refused. A server takes part in one test at a time, on TCP and UDP port 5201.

## Keys

Without a saved key, a server gets a new address each time it starts. `genkey` saves one. The name `default` is used by servers and `client-default` by clients, unless `--key` says otherwise:

```sh
tailcat genkey --key=default
tailcat genkey --client --key=client-default   # prints the public key for --allow
tailcat --key=work serve --allow=nodekey:... 8080
```

The address names one relay: the nearest, or the one of `--region`. `--region=list` shows all, and `--region=relay.example.com` uses a relay of your own. With `--embed-derp-map`, the address also contains the host names of the relay.

## Exit node

An exit node lets clients reach everything that the server can reach, such as the other computers in its network:

```sh
tailcat serve exit-node
```

Name those computers by IP address and port, or use the SOCKS5 proxy:

```sh
tailcat tc... 192.168.1.10:80
tailcat forward tc... 13306:192.168.1.10:3306 1053:192.168.1.1:53/udp
tailcat ssh -p 192.168.1.10 tc...
tailcat socks --listen=1080 tc...
curl --proxy socks5h://127.0.0.1:1080 http://192.168.1.10/
```

The proxy looks host names up on the client, as upstream does, and prefers IPv4. A name that only the server's network knows therefore needs its IP address.

Clients of an exit node can use every service that trusts the server's network or listens only on the server itself, so restrict them with `--allow`. All clients of a server together can have 256 TCP connections and, through an exit node, 512 UDP flows.

## Build

Requirements:

- CMake 3.24+
- Ninja
- a C++20 compiler
- network access during configure for pinned native dependencies
- system OpenSSH `ssh` for `tailcat ssh`
- system `scp` for `tailcat cp`

Linux:

```sh
cmake --preset linux
cmake --build --preset linux
ctest --preset linux
```

macOS:

```sh
cmake --preset macos
cmake --build --preset macos
ctest --preset macos
```

Windows:

```powershell
cmake --preset windows
cmake --build --preset windows
ctest --preset windows
```

See [INSTALL.md](INSTALL.md) for installation details.

## Native dependencies

The shipped program is C/C++. CMake pins the native dependencies used by the implementation:

- libsodium for Curve25519/NaCl primitives
- wireguard-lwip's C WireGuard engine
- lwIP for the userspace IP/TCP/UDP stack
- libcurl for verified DERP HTTPS/TLS transport
- libssh for the embedded SSH server
- Mbed TLS as libssh's Windows crypto backend
- nlohmann/json for DERP maps and persisted configuration

## Network and interoperability model

A new server measures the delay to each relay and uses the nearest one. `genkey` does the same once and saves the result, so the key's address stays valid; `--region` picks another relay. Keys made by 0.2.0-beta.3 or earlier without `--region` keep the relay that their address names.

Connections start through the relay. Both sides then tell each other their addresses and try to connect directly over UDP, also through NATs. If that works, traffic goes straight to the other side, usually within seconds; if it stops working, traffic returns to the relay. WireGuard encrypts everything end to end either way, so a relay only sees ciphertext. `--verbose` shows when the path changes. If the link to the relay drops, running commands connect to it again, and their connections continue.

Some NATs prevent a direct path, mainly those that use a different port for each destination, and so do firewalls that block UDP. Then all traffic uses the relay. Set `TS_DEBUG_NEVER_DIRECT_UDP=true` to always use the relay, for example because the other side should not learn your IP address. To use relays of your own, give the URL of their DERP map with `--derpmap-url` or in `TAILCAT_DERPMAP_URL`.

The `.github/workflows/interop.yml` gate builds a pinned upstream Go Tailcat reference and verifies both cross-language directions on separate GitHub runners. `.github/workflows/ssh-interop.yml` separately exercises the embedded C++ SSH server, including remote exec, file copies and listings, SSH public-key authentication, and a Unix PTY session. `.github/workflows/nat-lab.yml` tests direct connections, also with upstream, on simulated networks with NATs and firewalls.

## Releases

The repository version is stored in [VERSION](VERSION). A version change on `main` runs the release workflow, which builds, tests, installs, and version-checks Linux x86_64 and Windows x86_64 artifacts before publishing a GitHub Release and `SHA256SUMS`. A script adds the macOS arm64 download, built on a Mac.

See [RELEASING.md](RELEASING.md) for the release policy.

Until the remaining parity rows are complete, releases are prereleases and are not a claim of full upstream Tailcat replacement.

## Security

A `tc...` address can contain secret connection material, including a WireGuard preshared key. Treat secret-bearing addresses like credentials. See [SECURITY.md](SECURITY.md).

## License

BSD-3-Clause, matching upstream. See [LICENSE](LICENSE).

## Upstream

Original project: https://github.com/tailscale/tailcat
