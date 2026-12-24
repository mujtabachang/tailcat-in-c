# Changelog

This is the changelog of Tailcat in C++. The changes of upstream Tailcat are in [its own changelog](https://github.com/tailscale/tailcat/blob/main/CHANGELOG.md).

## 0.2.0-beta.5

Everyone who runs a server should update, because of the first two points.

### Security

- A server did not check that a client uses only its own address inside the tunnel. A client that may connect could send in the name of another client and, for example, end its connections. Such packets are now dropped (#30).

### Fixes

- SSH sessions could lose data without an error: the end of the input if a command read it slowly, and the end of the output if the client was slow to take it (#35).
- On Unix, a command that closed its input while the client was still sending could end the whole SSH server (#32).
- On Unix, the shell of a client that went away kept running for as long as the server did (#37).
- On Windows, SSH commands with quotes or with characters of other languages were passed on wrongly (#37).
- One silent target could hold up all clients of a server (#27).
- Small TCP messages could wait up to a quarter of a second for the one before (#33).
- `forward` and `browse` ignored `--key`, so a server with `--allow` always refused them (#31).

### Before you update

- **Both sides now learn each other's IP addresses**, because they look for a direct path. Upstream does the same. To keep yours private and use only the relay, set `TS_DEBUG_NEVER_DIRECT_UDP=true` on your side (#29).
- `ssh` refuses a server that it found by a public DNS name and that lets everybody in. `--skip-dns-safety-check` connects anyway (#36).

### New

- **Direct connections.** Traffic goes directly between the two sides if their networks allow it, and through the relay otherwise. Open connections survive a change between the two (#29).
- **Exit nodes.** With `serve exit-node`, clients reach every address that the server can, over TCP and UDP (#30).
- **Commands as a service.** `serve -- COMMAND` runs a command for each connection. Together with `ssh`, sessions can run only that command (#33).
- **Speed test** between two computers with `serve perf` and `perf` (#33).
- **SSH terminals on Windows servers**, with line editing, Ctrl-C and window resize. They need Windows 10 1809 or later (#37).
- **`serve`** takes lists, ranges, `all`, other hosts and Unix sockets, such as `serve 80,443 8000-8010` or `serve 5432:db.lan:5432` (#27). New options are `--log`, `--qr`, `--json` and `--full-address` (#31).
- **`socks`** reaches any number of servers by their `tc...` addresses, and can run a single command with the proxy (#33).
- **`ssh` and `cp`** take DNS names (#36) and a key file with `-i` (#31). Several sessions, one after the other, can share a connection (#35).
- **Pipes and `ls`** continue after their relay restarts, as the other commands already did (#34).
- `ping --until-direct`, `forward --open-browser`, `--derpmap-url`, and more ways to choose a relay with `genkey` (#31).

### Known limits

- Upstream's experimental `serve --hybrid` is missing, and routers are not asked to open a port (UPnP, NAT-PMP, PCP).
- On Windows, a connection to a Unix socket that `serve` offers hung about once in a million times in a stress test. The cause is not known yet.

## 0.2.0-beta.4 (2026-12-23)

- New servers choose the nearest relay. Saved keys keep their address (#23).
- UDP ports with `serve` and `forward`, such as `serve 53/udp` (#24).
- UDP through the SOCKS5 proxy (#25).

## 0.2.0-beta.3 (2026-12-23)

- Servers, `forward` and `socks` connect again when the link to their relay drops (#19, #20).
- Servers forget clients that went silent, and allow 256 connections at a time (#21).

## Earlier versions

See the [releases](https://github.com/mujtabachang/tailcat-in-c/releases).
