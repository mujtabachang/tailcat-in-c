// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/crypto.hpp"
#include "tailcat/ls_command.hpp"
#include "tailcat/sftp_server.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <regex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using tailcat::FileServeMode;
using tailcat::SftpServer;
using Bytes = std::vector<std::uint8_t>;

namespace {

constexpr std::uint32_t kOk = 0, kEof = 1, kNoFile = 2, kDenied = 3, kFailure = 4, kBad = 5,
                        kUnsupported = 8;
constexpr std::uint32_t kRead = 1, kWrite = 2, kAppend = 4, kCreate = 8, kTrunc = 16, kExcl = 32;

class TempDir {
 public:
  TempDir() {
    std::random_device random;
    path = fs::temp_directory_path() / ("tailcat-sftp-" + std::to_string(random()) +
                                        std::to_string(random()));
    fs::create_directory(path);
  }
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path, ec);
  }
  fs::path path;
};

void put_file(const fs::path& path, const std::string& content) {
  std::ofstream(path, std::ios::binary) << content;
}

std::string get_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  assert(in);
  return {std::istreambuf_iterator<char>(in), {}};
}

// Builds one request body.
struct Body {
  Bytes data;
  Body& u32(std::uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) {
      data.push_back(static_cast<std::uint8_t>(v >> shift));
    }
    return *this;
  }
  Body& u64(std::uint64_t v) {
    return u32(static_cast<std::uint32_t>(v >> 32)).u32(static_cast<std::uint32_t>(v));
  }
  Body& str(const std::string& s) {
    u32(static_cast<std::uint32_t>(s.size()));
    data.insert(data.end(), s.begin(), s.end());
    return *this;
  }
};

struct Reply {
  std::uint8_t type = 0;
  Bytes body;  // After the request id.
  std::uint32_t u32(std::size_t at = 0) const {
    assert(body.size() >= at + 4);
    return (std::uint32_t{body[at]} << 24) | (std::uint32_t{body[at + 1]} << 16) |
           (std::uint32_t{body[at + 2]} << 8) | body[at + 3];
  }
  std::string str(std::size_t at = 0) const {
    const auto n = u32(at);
    assert(body.size() >= at + 4 + n);
    return {body.begin() + static_cast<std::ptrdiff_t>(at + 4),
            body.begin() + static_cast<std::ptrdiff_t>(at + 4 + n)};
  }
  std::uint32_t status() const {
    assert(type == 101);
    return u32();
  }
};

class Client {
 public:
  Client(const fs::path& dir, FileServeMode mode)
      : server_(std::make_unique<SftpServer>(tailcat::FileService{dir.string(), mode})) {
    init();
  }
  explicit Client(std::unique_ptr<SftpServer> server) : server_(std::move(server)) { init(); }

  Reply call(std::uint8_t type, const Body& body) {
    Body packet;
    packet.u32(static_cast<std::uint32_t>(body.data.size() + 5));
    packet.data.push_back(type);
    packet.u32(++id_);
    packet.data.insert(packet.data.end(), body.data.begin(), body.data.end());
    server_->input(packet.data);
    assert(server_->step());
    assert(!server_->step());
    auto out = std::exchange(server_->output(), {});
    Reply reply;
    reply.body = out;
    assert(out.size() >= 9 && reply.u32() == out.size() - 4 && reply.u32(5) == id_);
    reply.type = out[4];
    reply.body.erase(reply.body.begin(), reply.body.begin() + 9);
    return reply;
  }

  Reply open(const std::string& path, std::uint32_t flags) {
    return call(3, Body().str(path).u32(flags).u32(0));
  }
  std::uint32_t close(const std::string& handle) { return call(4, Body().str(handle)).status(); }
  std::uint32_t write(const std::string& handle, std::uint64_t at, const std::string& data) {
    return call(6, Body().str(handle).u64(at).str(data)).status();
  }
  // Returns the status of the first step that failed.
  std::uint32_t upload(const std::string& path, const std::string& data,
                       std::uint32_t flags = kWrite | kCreate | kTrunc) {
    const auto opened = open(path, flags);
    if (opened.type != 102) return opened.status();
    const auto status = write(opened.str(), 0, data);
    assert(close(opened.str()) == kOk);
    return status;
  }
  std::pair<std::uint32_t, std::string> download(const std::string& path) {
    const auto opened = open(path, kRead);
    if (opened.type != 102) return {opened.status(), ""};
    std::string out;
    for (;;) {
      const auto reply = call(5, Body().str(opened.str()).u64(out.size()).u32(7));
      if (reply.type == 101) {
        assert(reply.status() == kEof);
        assert(close(opened.str()) == kOk);
        return {kOk, out};
      }
      out += reply.str();
    }
  }
  std::uint32_t path_op(std::uint8_t type, const std::string& path) {
    const auto reply = call(type, Body().str(path));
    return reply.type == 101 ? reply.status() : kOk;
  }
  std::uint32_t lstat(const std::string& p) { return path_op(7, p); }
  std::uint32_t stat(const std::string& p) { return path_op(17, p); }
  std::uint32_t opendir(const std::string& p) { return path_op(11, p); }
  std::uint32_t remove(const std::string& p) { return path_op(13, p); }
  std::uint32_t rmdir(const std::string& p) { return path_op(15, p); }
  std::uint32_t readlink(const std::string& p) { return path_op(19, p); }
  std::uint32_t mkdir(const std::string& p) { return call(14, Body().str(p).u32(0)).status(); }
  std::uint32_t rename(const std::string& a, const std::string& b) {
    return call(18, Body().str(a).str(b)).status();
  }
  std::uint32_t posix_rename(const std::string& a, const std::string& b) {
    return call(200, Body().str("posix-rename@openssh.com").str(a).str(b)).status();
  }
  std::uint32_t hard_link(const std::string& a, const std::string& b) {
    return call(200, Body().str("hardlink@openssh.com").str(a).str(b)).status();
  }
  std::uint32_t symlink(const std::string& target, const std::string& link) {
    return call(20, Body().str(target).str(link)).status();
  }
  std::uint32_t chmod(const std::string& p, std::uint32_t mode) {
    return call(9, Body().str(p).u32(4).u32(mode)).status();
  }
  std::string realpath(const std::string& p) {
    const auto reply = call(16, Body().str(p));
    assert(reply.type == 104 && reply.u32() == 1);
    return reply.str(4);
  }
  SftpServer& server() { return *server_; }

 private:
  void init() {
    server_->input(Body().u32(5).data);
    assert(!server_->step());
    Bytes rest = {1, 0, 0, 0, 3};
    server_->input(rest);
    assert(server_->step());
    assert(server_->output().size() > 9 && server_->output()[4] == 2);
    server_->output().clear();
  }
  std::unique_ptr<SftpServer> server_;
  std::uint32_t id_ = 0;
};

// existing.txt, sub/inner.txt and, outside the served directory, secret.txt
// with symlinks inside that point at it and its directory.
struct Fixture {
  Fixture() {
    dir = temp.path / "served";
    fs::create_directories(dir / "sub");
    put_file(dir / "existing.txt", "existing content");
    put_file(dir / "sub" / "inner.txt", "inner");
    put_file(temp.path / "secret.txt", "secret");
#ifndef _WIN32
    fs::create_symlink(temp.path / "secret.txt", dir / "absolute");
    fs::create_symlink("../secret.txt", dir / "relative");
    fs::create_symlink("..", dir / "parent");
    fs::create_symlink("sub/../sub/inner.txt", dir / "inside");
    fs::create_symlink("sub", dir / "subdir");
    fs::create_symlink("loop", dir / "loop");
    fs::create_symlink("../planted.txt", dir / "dangling");
#endif
  }
  TempDir temp;
  fs::path dir;
};

void test_read_only() {
  const Fixture f;
  Client c(f.dir, FileServeMode::read_only);
  assert(c.download("existing.txt") == std::pair(kOk, std::string("existing content")));
  assert(c.download("/sub/inner.txt").second == "inner");
  assert(c.download("missing").first == kNoFile);
  assert(c.stat("existing.txt") == kOk);
  assert(c.stat("sub") == kOk);

  const auto dir = c.call(11, Body().str("/"));
  assert(dir.type == 102);
  const auto names = c.call(12, Body().str(dir.str()));
  assert(names.type == 104 && names.u32() >= 2);
  assert(c.call(12, Body().str(dir.str())).status() == kEof);
  assert(c.close(dir.str()) == kOk);
  assert(c.close(dir.str()) == kFailure);

  assert(c.upload("new.txt", "x") == kDenied);
  assert(c.open("existing.txt", kRead | kTrunc).status() == kDenied);
  assert(c.open("new.txt", kRead | kCreate).status() == kDenied);
  assert(c.remove("existing.txt") == kDenied);
  assert(c.mkdir("d") == kDenied);
  assert(c.rmdir("sub") == kDenied);
  assert(c.rename("existing.txt", "r") == kDenied);
  assert(c.posix_rename("existing.txt", "r") == kDenied);
  assert(c.hard_link("existing.txt", "r") == kDenied);
  assert(c.symlink("existing.txt", "r") == kDenied);
  assert(c.chmod("existing.txt", 0600) == kDenied);
  // The same through an open handle.
  const auto h = c.open("existing.txt", kRead).str();
  assert(c.write(h, 0, "x") == kDenied);
  assert(c.call(10, Body().str(h).u32(1).u64(0)).status() == kDenied);
  assert(c.call(10, Body().str(h).u32(4).u32(0777)).status() == kDenied);
  assert(get_file(f.dir / "existing.txt") == "existing content");
  assert(!fs::exists(f.dir / "new.txt"));
}

void test_read_write() {
  const Fixture f;
  Client c(f.dir, FileServeMode::read_write);
  assert(c.upload("new.txt", "hello") == kOk);
  assert(c.download("new.txt").second == "hello");
  assert(c.upload("new.txt", "x", kWrite | kCreate | kExcl) == kFailure);
  assert(c.upload("new.txt", " more", kWrite | kAppend) == kOk);
  assert(c.download("new.txt").second == "hello more");
  assert(c.mkdir("newdir") == kOk);
  assert(c.mkdir("newdir") == kFailure);
  assert(c.rename("new.txt", "newdir/moved.txt") == kOk);
  assert(c.chmod("newdir/moved.txt", 0600) == kOk);
  // A plain rename must not overwrite; the POSIX extension does.
  assert(c.rename("newdir/moved.txt", "existing.txt") == kFailure);
  assert(get_file(f.dir / "existing.txt") == "existing content");
  assert(c.posix_rename("newdir/moved.txt", "existing.txt") == kOk);
  assert(get_file(f.dir / "existing.txt") == "hello more");
  // Truncate and set times by path.
  assert(c.call(9, Body().str("existing.txt").u32(1 | 8).u64(5).u32(1000).u32(2000)).status() ==
         kOk);
  const auto attrs = c.call(17, Body().str("existing.txt"));
  assert(attrs.type == 105 && attrs.u32(8) == 5 && attrs.u32(28) == 2000);
  assert(c.hard_link("existing.txt", "hard.txt") == kOk);
  assert(c.download("hard.txt").second == "hello");
  assert(c.remove("hard.txt") == kOk);
  assert(c.rmdir("sub") == kFailure);  // Not empty.
  assert(c.rmdir("newdir") == kOk);
  // Sparse and out-of-range writes.
  const auto h = c.open("sparse", kRead | kWrite | kCreate).str();
  assert(c.write(h, 10, "end") == kOk);
  assert(c.write(h, ~std::uint64_t{0}, "end") == kFailure);
  assert(c.call(5, Body().str(h).u64(~std::uint64_t{0}).u32(1)).status() == kFailure);
  assert(c.call(200, Body().str("fsync@openssh.com").str(h)).status() == kOk);
  assert(c.close(h) == kOk);
  assert(get_file(f.dir / "sparse").size() == 13);
  // The root itself stays put.
  assert(c.rmdir("/") == kDenied);
  assert(c.rename("/", "/sub/x") != kOk);
#ifndef _WIN32
  assert((fs::status(f.dir / "existing.txt").permissions() & fs::perms::all) ==
         static_cast<fs::perms>(0600));
  assert(c.chmod("existing.txt", 07755) == kOk);
  assert((fs::status(f.dir / "existing.txt").permissions() & fs::perms::mask) ==
         static_cast<fs::perms>(0755));
#else
  assert(c.upload("existing.txt:stream", "x") == kNoFile);
  assert(c.download("sub\\inner.txt").first == kNoFile);
  assert(c.download("existing.txt.").first == kNoFile);
#endif
}

void test_confinement() {
  const Fixture f;
  for (const auto mode : {FileServeMode::read_only, FileServeMode::read_write}) {
    Client c(f.dir, mode);
    assert(c.realpath(".") == "/");
    assert(c.realpath("../../a//b/./../c") == "/a/c");
    assert(c.download("../secret.txt").first == kNoFile);
    assert(c.download("/../../secret.txt").first == kNoFile);
    assert(c.download((f.temp.path / "secret.txt").string()).first == kNoFile);
    assert(c.download(std::string("existing.txt\0x", 14)).first == kNoFile);
#ifndef _WIN32
    for (const auto* name : {"absolute", "relative", "parent/secret.txt", "parent"}) {
      assert(c.download(name).first == kDenied);
      assert(c.stat(name) == kDenied);
    }
    assert(c.opendir("parent") == kDenied);
    assert(c.lstat("absolute") == kOk);  // The link itself is inside.
    assert(c.stat("loop") == kNoFile);
    assert(c.download("inside").second == "inner");
    assert(c.download("subdir/inner.txt").second == "inner");
    assert(c.opendir("subdir") == kOk);
#endif
  }
#ifndef _WIN32
  Client c(f.dir, FileServeMode::read_write);
  assert(c.upload("absolute", "overwritten") == kDenied);
  assert(c.upload("dangling", "planted") == kDenied);
  assert(c.upload("parent/planted.txt", "planted") == kDenied);
  assert(c.chmod("absolute", 0) == kDenied);
  assert(c.remove("parent/secret.txt") == kDenied);
  assert(c.rename("parent/secret.txt", "stolen") == kDenied);
  assert(c.rename("existing.txt", "parent/planted.txt") == kDenied);
  assert(c.hard_link("parent/secret.txt", "stolen") == kDenied);
  assert(c.mkdir("parent/planted") == kDenied);
  assert(get_file(f.temp.path / "secret.txt") == "secret");
  assert(!fs::exists(f.temp.path / "planted.txt") && !fs::exists(f.temp.path / "planted"));
  // Clients cannot plant links that lead outside either.
  assert(c.symlink("/etc/passwd", "link") == kDenied);
  assert(c.symlink("../secret.txt", "link") == kDenied);
  assert(c.symlink("../../secret.txt", "sub/link") == kDenied);
  assert(c.symlink("../existing.txt", "sub/link") == kOk);
  assert(c.download("sub/link").second == "existing content");
  assert(c.remove("absolute") == kOk);  // Removes the link, not its target.
  assert(fs::exists(f.temp.path / "secret.txt"));
#endif
}

std::vector<std::string> matching(const fs::path& dir, const std::string& pattern) {
  std::vector<std::string> out;
  for (const auto& entry : fs::directory_iterator(dir)) {
    if (std::regex_match(entry.path().filename().string(), std::regex(pattern))) {
      out.push_back(get_file(entry.path()));
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

void test_flat_drop_box() {
  const Fixture f;
  Client c(f.dir, FileServeMode::write_only);
  assert(c.upload("existing.txt", "first") == kOk);
  assert(c.upload("existing.txt", "second") == kOk);
  assert(get_file(f.dir / "existing.txt") == "existing content");
  assert((matching(f.dir, R"(existing\.[0-9]{14}\.[0-9a-f]{16}\.txt)") ==
          std::vector<std::string>{"first", "second"}));
  assert(c.stat("existing.txt") == kOk);  // This session's own upload.
  assert(c.chmod("existing.txt", 0600) == kOk);

  // Existing and absent names must be indistinguishable.
  Client other(f.dir, FileServeMode::write_only);
  for (const auto* name : {"existing.txt", "absent.txt", "sub"}) {
    assert(other.open(name, kWrite).status() == kDenied);
    assert(other.open(name, kRead).status() == kDenied);
    assert(other.open(name, kRead | kWrite | kCreate).status() == kDenied);
    assert(other.stat(name) == kNoFile);
    assert(other.lstat(name) == kNoFile);
    assert(other.opendir(name) == kDenied);
    assert(other.remove(name) == kDenied);
    assert(other.rmdir(name) == kDenied);
    assert(other.mkdir(name) == kDenied);
    assert(other.rename(name, "x") == kDenied);
    assert(other.posix_rename(name, "x") == kDenied);
    assert(other.hard_link(name, "x") == kDenied);
    assert(other.symlink(name, "x") == kDenied);
    assert(other.readlink(name) == kDenied);
    assert(other.chmod(name, 0600) == kDenied);
  }
  assert(other.upload("sub/nested.txt", "x") == kDenied);
  assert(other.stat("/") == kOk);
  assert(other.opendir("/") == kDenied);
  const auto h = other.open("mine.txt", kWrite | kCreate).str();
  assert(other.call(5, Body().str(h).u64(0).u32(1)).status() == kDenied);
}

void test_recursive_drop_box() {
  const Fixture f;
  Client c(f.dir, FileServeMode::write_only_recursive);
  assert(c.upload("drop.txt", "first") == kOk);
  assert(c.upload("drop.txt", "second") == kOk);
  assert(get_file(f.dir / "drop.txt") == "first");
  assert(matching(f.dir, R"(drop\.[0-9]{14}\.[0-9a-f]{16}\.txt)") ==
         std::vector<std::string>{"second"});
  assert(c.stat("sub") == kOk);
  assert(c.stat("existing.txt") == kNoFile);
  assert(c.mkdir("newdir") == kOk);
  assert(c.upload("newdir/nested.txt", "nested") == kOk);
  assert(get_file(f.dir / "newdir" / "nested.txt") == "nested");
  assert(c.opendir("/") == kDenied);
  assert(c.download("drop.txt").first == kDenied);
  assert(c.remove("drop.txt") == kDenied);
#ifndef _WIN32
  assert(c.upload("parent/planted.txt", "x") == kDenied);
  assert(!fs::exists(f.temp.path / "planted.txt"));
#endif
}

void test_shell_access() {
  const Fixture f;
  Client c(SftpServer::with_shell_access());
  assert(c.realpath(".") != "/" || std::getenv("HOME") == nullptr);
  auto path = (f.dir / "existing.txt").generic_string();
  if (path.front() != '/') path.insert(0, "/");
  assert(c.download(path).second == "existing content");
#ifndef _WIN32
  assert(c.download((f.dir / "absolute").string()).second == "secret");
  assert(c.download((f.dir / "parent/secret.txt").string()).second == "secret");
#endif
}

bool breaks_stream(const fs::path& dir, const Bytes& data) {
  Client c(dir, FileServeMode::read_write);
  try {
    c.server().input(data);
    while (c.server().step()) {
    }
    return false;
  } catch (const std::runtime_error&) {
    return true;
  }
}

void test_malformed() {
  const Fixture f;
  Client c(f.dir, FileServeMode::read_write);
  // Attribute flags that claim more than the packet holds.
  assert(c.call(9, Body().str("existing.txt").u32(4)).status() == kBad);
  assert(c.call(9, Body().str("existing.txt").u32(0x80000000U).u32(0xffffffffU)).status() == kBad);
  assert(c.call(9, Body()).status() == kBad);
  assert(c.call(3, Body().u32(0xffffffffU)).status() == kBad);
  assert(c.call(6, Body().str("").u64(0).u32(5)).status() == kFailure);
  assert(c.call(5, Body().str("nope").u64(0).u32(5)).status() == kFailure);
  assert(c.call(99, Body()).status() == kUnsupported);
  assert(c.call(200, Body().str("nope@example.com")).status() == kUnsupported);
  assert(c.open("existing.txt", 0).status() == kFailure);
  assert(c.download("sub").first == kFailure);

  assert(breaks_stream(f.dir, {0, 0, 0, 0}));
  assert(breaks_stream(f.dir, {0xff, 0xff, 0xff, 0xff}));
  assert(breaks_stream(f.dir, {0, 0, 0, 2, 17, 0}));
  assert(breaks_stream(f.dir, {0, 0, 0, 5, 1, 0, 0, 0, 3}));  // A second INIT.
  SftpServer uninitialized(tailcat::FileService{f.dir.string(), FileServeMode::read_write});
  uninitialized.input(Bytes{0, 0, 0, 5, 17, 0, 0, 0, 1});
  bool threw = false;
  try {
    (void)uninitialized.step();
  } catch (const std::runtime_error&) {
    threw = true;
  }
  assert(threw);

  // Open files are limited, and closing one frees a slot.
  std::vector<std::string> handles;
  for (;;) {
    const auto reply = c.open("existing.txt", kRead);
    if (reply.type != 102) {
      assert(reply.status() == kFailure);
      break;
    }
    handles.push_back(reply.str());
    assert(handles.size() <= 256);
  }
  assert(c.close(handles.front()) == kOk);
  assert(c.open("existing.txt", kRead).type == 102);

  // Random requests must never crash or escape, whatever they contain.
  std::mt19937 random(1);
  Client fuzz(f.dir, FileServeMode::read_only);
  for (int i = 0; i < 20000; ++i) {
    Body body;
    const auto length = random() % 40U;
    for (unsigned n = 0; n < length; ++n) {
      body.data.push_back(static_cast<std::uint8_t>(random() % 4U == 0U ? random() : 0U));
    }
    (void)fuzz.call(static_cast<std::uint8_t>(random() % 18U + 3U), body);
  }
  assert(get_file(f.dir / "existing.txt") == "existing content");
}

void test_parsing() {
  const Fixture f;
  const auto dir = f.dir.string();
  const auto mode = [&](const char* suffix) {
    const auto service = tailcat::parse_files_flag(dir + suffix);
    assert(service.directory == dir);
    return service.mode;
  };
  assert(mode("") == FileServeMode::read_only);
  assert(mode(":ro") == FileServeMode::read_only);
  assert(mode(":rw") == FileServeMode::read_write);
  assert(mode(":wo") == FileServeMode::write_only);
  assert(mode(":wo+") == FileServeMode::write_only_recursive);
  assert(fs::path(tailcat::parse_files_flag("").directory).is_absolute());
  for (const auto& bad : {dir + "/missing", dir + "/existing.txt", dir + ":xx"}) {
    bool threw = false;
    try {
      (void)tailcat::parse_files_flag(bad);
    } catch (const std::invalid_argument&) {
      threw = true;
    }
    assert(threw);
  }

  assert((tailcat::split_ls_target("tcabc") == std::pair<std::string, std::string>("tcabc", ".")));
  assert((tailcat::split_ls_target("tcabc:") == std::pair<std::string, std::string>("tcabc", ".")));
  assert((tailcat::split_ls_target("tcabc:a:b") ==
          std::pair<std::string, std::string>("tcabc", "a:b")));
  assert(tailcat::printable_file_name("a\x1b[31mb\n") == "a?[31mb?");
}

}  // namespace

int main() {
  tailcat::initialize_crypto();
  test_parsing();
  test_read_only();
  test_read_write();
  test_confinement();
  test_flat_drop_box();
  test_recursive_drop_box();
  test_shell_access();
  test_malformed();
  return 0;
}
