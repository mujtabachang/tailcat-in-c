// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "tailcat/sftp_server.hpp"

#include "tailcat/rooted_fs.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <utility>

namespace tailcat {
namespace {

// draft-ietf-secsh-filexfer-02.
enum : std::uint8_t {
  kInit = 1,
  kVersion = 2,
  kOpen = 3,
  kClose = 4,
  kRead = 5,
  kWrite = 6,
  kLstat = 7,
  kFstat = 8,
  kSetstat = 9,
  kFsetstat = 10,
  kOpendir = 11,
  kReaddir = 12,
  kRemove = 13,
  kMkdir = 14,
  kRmdir = 15,
  kRealpath = 16,
  kStat = 17,
  kRename = 18,
  kReadlink = 19,
  kSymlink = 20,
  kStatus = 101,
  kHandle = 102,
  kData = 103,
  kName = 104,
  kAttrs = 105,
  kExtended = 200,
};

enum class Status : std::uint32_t {
  ok = 0,
  eof = 1,
  no_such_file = 2,
  permission_denied = 3,
  failure = 4,
  bad_message = 5,
  unsupported = 8,
};

enum : std::uint32_t {
  kOpenRead = 0x01U,
  kOpenWrite = 0x02U,
  kOpenAppend = 0x04U,
  kOpenCreate = 0x08U,
  kOpenTruncate = 0x10U,
  kOpenExclusive = 0x20U,
};

enum : std::uint32_t {
  kAttrSize = 0x01U,
  kAttrUidGid = 0x02U,
  kAttrPermissions = 0x04U,
  kAttrTimes = 0x08U,
  kAttrExtended = 0x80000000U,
};

// The same limits as OpenSSH's sftp-server.
constexpr std::size_t kMaxPacket = 256U * 1024U;
constexpr std::size_t kMaxRead = kMaxPacket - 1024U;
constexpr std::size_t kMaxHandles = 256U;
constexpr std::size_t kNamesPerReply = 100U;

struct RequestError {
  Status status;
  std::string message;
};

[[noreturn]] void fail(Status status, std::string message) {
  throw RequestError{status, std::move(message)};
}

[[noreturn]] void deny() { fail(Status::permission_denied, "Permission denied"); }

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}

  std::uint8_t u8() { return take(1)[0]; }
  std::uint32_t u32() {
    const auto b = take(4);
    return (static_cast<std::uint32_t>(b[0]) << 24U) | (static_cast<std::uint32_t>(b[1]) << 16U) |
           (static_cast<std::uint32_t>(b[2]) << 8U) | static_cast<std::uint32_t>(b[3]);
  }
  std::uint64_t u64() {
    const std::uint64_t high = u32();
    return (high << 32U) | u32();
  }
  std::span<const std::uint8_t> bytes() { return take(u32()); }
  std::string string() {
    const auto b = bytes();
    return std::string(b.begin(), b.end());
  }
  FsChange attributes() {
    FsChange out;
    const auto flags = u32();
    if ((flags & kAttrSize) != 0U) out.size = u64();
    // Client uid and gid numbers mean nothing here, so they are not applied.
    if ((flags & kAttrUidGid) != 0U) (void)take(8);
    if ((flags & kAttrPermissions) != 0U) out.permissions = u32();
    if ((flags & kAttrTimes) != 0U) {
      const auto atime = u32();
      const auto mtime = u32();
      out.times = std::pair<std::int64_t, std::int64_t>(atime, mtime);
    }
    if ((flags & kAttrExtended) != 0U) {
      for (auto count = u32(); count > 0U; --count) {
        (void)bytes();
        (void)bytes();
      }
    }
    return out;
  }

 private:
  std::span<const std::uint8_t> take(std::size_t n) {
    if (n > data_.size()) fail(Status::bad_message, "Bad message");
    const auto out = data_.first(n);
    data_ = data_.subspan(n);
    return out;
  }
  std::span<const std::uint8_t> data_;
};

// Appends one length-prefixed packet to `out`.
class Writer {
 public:
  Writer(std::vector<std::uint8_t>& out, std::uint8_t type) : out_(out), start_(out.size()) {
    u32(0);
    out_.push_back(type);
  }
  void u32(std::uint32_t v) {
    for (const unsigned shift : {24U, 16U, 8U, 0U}) {
      out_.push_back(static_cast<std::uint8_t>((v >> shift) & 0xffU));
    }
  }
  void u64(std::uint64_t v) {
    u32(static_cast<std::uint32_t>(v >> 32U));
    u32(static_cast<std::uint32_t>(v & 0xffffffffU));
  }
  void string(std::string_view s) {
    u32(static_cast<std::uint32_t>(s.size()));
    out_.insert(out_.end(), s.begin(), s.end());
  }
  void bytes(std::span<const std::uint8_t> b) {
    u32(static_cast<std::uint32_t>(b.size()));
    out_.insert(out_.end(), b.begin(), b.end());
  }
  void attributes(const FsInfo& info) {
    u32(kAttrSize | kAttrUidGid | kAttrPermissions | kAttrTimes);
    u64(info.size);
    u32(info.uid);
    u32(info.gid);
    u32(info.mode);
    u32(seconds(info.atime));
    u32(seconds(info.mtime));
  }
  void finish() {
    const auto length = static_cast<std::uint32_t>(out_.size() - start_ - 4U);
    for (unsigned i = 0; i < 4U; ++i) {
      out_[start_ + i] = static_cast<std::uint8_t>((length >> (24U - 8U * i)) & 0xffU);
    }
  }

 private:
  static std::uint32_t seconds(std::int64_t t) {
    return static_cast<std::uint32_t>(
        std::clamp<std::int64_t>(t, 0, std::numeric_limits<std::uint32_t>::max()));
  }
  std::vector<std::uint8_t>& out_;
  std::size_t start_;
};

// Resolves `path` against the absolute path `base` without consulting the
// filesystem. ".." at the root stays at the root.
std::string clean_path(std::string_view base, std::string_view path) {
  if (path.find('\0') != std::string_view::npos) {
    fail(Status::no_such_file, "No such file or directory");
  }
  std::string joined;
  if (path.empty() || path.front() != '/') {
    joined.assign(base);
    joined += '/';
  }
  joined.append(path);
  std::vector<std::string_view> parts;
  const std::string_view all(joined);
  std::size_t start = 0;
  while (start <= all.size()) {
    const auto slash = std::min(all.find('/', start), all.size());
    const auto part = all.substr(start, slash - start);
    if (part == "..") {
      if (!parts.empty()) parts.pop_back();
    } else if (!part.empty() && part != ".") {
      parts.push_back(part);
    }
    start = slash + 1U;
  }
  std::string out;
  for (const auto part : parts) {
    out += '/';
    out.append(part);
  }
  return out.empty() ? "/" : out;
}

// Reports whether a symlink at `link` with text `target` would point outside
// the root, taking every directory on the way at face value.
bool link_escapes(std::string_view link, std::string_view target) {
  if (!target.empty() && target.front() == '/') return true;
  auto depth = std::count(link.begin(), link.end(), '/') - 1;
  std::size_t start = 0;
  while (start <= target.size()) {
    const auto slash = std::min(target.find('/', start), target.size());
    const auto part = target.substr(start, slash - start);
    if (part == "..") {
      if (--depth < 0) return true;
    } else if (!part.empty() && part != ".") {
      ++depth;
    }
    start = slash + 1U;
  }
  return false;
}

std::tm to_tm(std::time_t t, bool utc) {
  std::tm out{};
#ifdef _WIN32
  (void)(utc ? gmtime_s(&out, &t) : localtime_s(&out, &t));
#else
  (void)(utc ? gmtime_r(&t, &out) : localtime_r(&t, &out));
#endif
  return out;
}

// A server-chosen sibling of `path`: "/a.txt" becomes
// "/a.<UTC time>.<random>.txt".
std::string unique_upload_path(const std::string& path) {
  std::array<unsigned char, 8> random{};
  randombytes_buf(random.data(), random.size());
  std::array<char, 17> hex{};
  sodium_bin2hex(hex.data(), hex.size(), random.data(), random.size());
  const auto now = to_tm(std::time(nullptr), true);
  std::array<char, 32> stamp{};
  (void)std::strftime(stamp.data(), stamp.size(), "%Y%m%d%H%M%S", &now);
  const auto slash = path.rfind('/');
  const auto dot = path.rfind('.');
  const auto split = dot == std::string::npos || dot < slash ? path.size() : dot;
  return path.substr(0, split) + "." + stamp.data() + "." + hex.data() + path.substr(split);
}

// The "ls -l" style line that SFTP v3 sends along with each name.
std::string long_name(const FsEntry& entry) {
  std::array<char, 128> head{};
  (void)std::snprintf(head.data(), head.size(), "%s    1 %-8u %-8u %8llu %s ",
                      listing_permissions(entry.info.mode).c_str(), entry.info.uid, entry.info.gid,
                      static_cast<unsigned long long>(entry.info.size),
                      listing_time(entry.info.mtime).c_str());
  return head.data() + entry.name;
}

std::string home_directory() {
#ifdef _WIN32
  const char* home = std::getenv("USERPROFILE");
  if (home == nullptr || *home == '\0') return "/";
  std::string out(home);
  std::replace(out.begin(), out.end(), '\\', '/');
  return clean_path("/", "/" + out);
#else
  const char* home = std::getenv("HOME");
  return home == nullptr || *home != '/' ? "/" : clean_path("/", home);
#endif
}

}  // namespace

std::string listing_permissions(std::uint32_t mode) {
  const auto type = mode & kFsTypeMask;
  std::string out(1U, type == kFsTypeRegular     ? '-'
                      : type == kFsTypeDirectory ? 'd'
                      : type == kFsTypeSymlink   ? 'l'
                                                 : '?');
  for (unsigned bit = 9U; bit-- > 0U;) {
    out += (mode & (1U << bit)) != 0U ? "xwr"[bit % 3U] : '-';
  }
  return out;
}

std::string listing_time(std::int64_t seconds) {
  const auto time = static_cast<std::time_t>(seconds);
  const auto when = to_tm(time, false);
  const auto age = std::difftime(std::time(nullptr), time);
  const bool recent = age >= 0 && age < 180.0 * 24 * 3600;
  // strftime's space-padded day, %e, is missing from older Windows runtimes.
  std::array<char, 16> month{};
  (void)std::strftime(month.data(), month.size(), "%b", &when);
  std::array<char, 16> rest{};
  (void)std::strftime(rest.data(), rest.size(), recent ? "%H:%M" : " %Y", &when);
  return std::string(month.data()) + (when.tm_mday < 10 ? "  " : " ") +
         std::to_string(when.tm_mday) + " " + rest.data();
}

FileService parse_files_flag(std::string_view value) {
  FileService out;
  constexpr std::array<std::pair<std::string_view, FileServeMode>, 4> suffixes{{
      {":ro", FileServeMode::read_only},
      {":rw", FileServeMode::read_write},
      {":wo+", FileServeMode::write_only_recursive},
      {":wo", FileServeMode::write_only},
  }};
  for (const auto& [suffix, mode] : suffixes) {
    if (value.ends_with(suffix)) {
      value.remove_suffix(suffix.size());
      out.mode = mode;
      break;
    }
  }
  const std::filesystem::path given(value.empty() ? std::string(".") : std::string(value));
  std::error_code ec;
  const auto absolute = std::filesystem::absolute(given, ec);
  if (ec || !std::filesystem::is_directory(absolute, ec)) {
    throw std::invalid_argument("--files: " + given.string() + " is not a directory");
  }
  out.directory = absolute.lexically_normal().string();
  return out;
}

std::string_view file_serve_mode_name(FileServeMode mode) {
  switch (mode) {
    case FileServeMode::read_only: return "read-only";
    case FileServeMode::read_write: return "read-write";
    case FileServeMode::write_only: return "flat write-only";
    case FileServeMode::write_only_recursive: return "recursive write-only";
  }
  return "unknown";
}

struct SftpServer::Impl {
  struct OpenHandle {
    std::unique_ptr<FsFile> file;  // Null for a directory.
    bool readable = false;
    bool writable = false;
    std::vector<FsEntry> entries;
    std::size_t next_entry = 0;
  };

  std::unique_ptr<RootedFs> fs;
  // Unset when the session has shell-equivalent access.
  std::optional<FileServeMode> mode;
  std::string start_directory = "/";
  bool initialized = false;

  std::vector<std::uint8_t> in;
  std::size_t in_offset = 0;
  std::vector<std::uint8_t> out;

  std::map<std::uint32_t, OpenHandle> handles;
  std::uint32_t next_handle = 0;
  // In the drop-box modes, the paths this session created: requested path to
  // actual path. It may stat and adjust these without learning their names.
  std::map<std::string, std::string> own;

  bool drop_box() const {
    return mode == FileServeMode::write_only || mode == FileServeMode::write_only_recursive;
  }
  bool rooted() const { return mode.has_value(); }
  void require_readable() const {
    if (drop_box()) deny();
  }
  void require_writable() const {
    if (mode && *mode != FileServeMode::read_write) deny();
  }

  std::string path(Reader& in_packet) const {
    return clean_path(start_directory, in_packet.string());
  }

  void status(std::uint32_t id, Status code, std::string_view message) {
    Writer w(out, kStatus);
    w.u32(id);
    w.u32(static_cast<std::uint32_t>(code));
    w.string(message);
    w.string("en");
    w.finish();
  }
  void ok(std::uint32_t id) { status(id, Status::ok, "Success"); }

  void name(std::uint32_t id, const std::string& text) {
    Writer w(out, kName);
    w.u32(id);
    w.u32(1);
    w.string(text);
    w.string(text);
    w.u32(0);  // No attributes.
    w.finish();
  }

  void attributes(std::uint32_t id, const FsInfo& info) {
    Writer w(out, kAttrs);
    w.u32(id);
    w.attributes(info);
    w.finish();
  }

  OpenHandle& handle(Reader& packet, std::uint32_t* key = nullptr) {
    const auto text = packet.bytes();
    if (text.size() == 4U) {
      const auto value = Reader(text).u32();
      const auto it = handles.find(value);
      if (it != handles.end()) {
        if (key != nullptr) *key = value;
        return it->second;
      }
    }
    fail(Status::failure, "Invalid handle");
  }

  OpenHandle& file_handle(Reader& packet) {
    auto& h = handle(packet);
    if (!h.file) fail(Status::failure, "Not a file handle");
    return h;
  }

  void add_handle(std::uint32_t id, OpenHandle h) {
    while (handles.contains(next_handle)) ++next_handle;
    const auto key = next_handle++;
    handles.emplace(key, std::move(h));
    Writer w(out, kHandle);
    w.u32(id);
    w.u32(4);
    w.u32(key);
    w.finish();
  }
  void require_handle_slot() const {
    if (handles.size() >= kMaxHandles) fail(Status::failure, "Too many open files");
  }

  // Keeps only the bits a client may set. The file service never grants
  // setuid, setgid, or sticky bits.
  std::uint32_t permitted(std::uint32_t permissions) const {
    return permissions & (rooted() ? 0777U : 07777U);
  }
  FsChange sanitized(FsChange change) const {
    if (change.permissions) change.permissions = permitted(*change.permissions);
    return change;
  }

  void open(std::uint32_t id, Reader& packet) {
    const auto requested = path(packet);
    const auto flags = packet.u32();
    const auto attrs = packet.attributes();
    FsOpenOptions options;
    options.read = (flags & kOpenRead) != 0U;
    options.write = (flags & kOpenWrite) != 0U;
    options.append = options.write && (flags & kOpenAppend) != 0U;
    options.create = (flags & kOpenCreate) != 0U;
    options.truncate = (flags & kOpenTruncate) != 0U;
    options.exclusive = options.create && (flags & kOpenExclusive) != 0U;
    if (!options.read && !options.write) fail(Status::failure, "Invalid open flags");
    const bool writes = options.write || options.create || options.truncate;
    if (mode == FileServeMode::read_only && writes) deny();
    if (!options.write && writes) fail(Status::failure, "Invalid open flags");
    options.permissions = rooted() ? 0644U : permitted(attrs.permissions.value_or(0666U));
    require_handle_slot();

    OpenHandle h;
    h.readable = options.read;
    h.writable = options.write;
    if (drop_box()) {
      // Requiring creation makes a plain open fail the same way whether or not
      // the path exists, and exclusive creation makes "never touch an existing
      // file" atomic.
      if (options.read || !options.write || !options.create) deny();
      const bool flat = mode == FileServeMode::write_only;
      if (requested == "/" || (flat && requested.find('/', 1) != std::string::npos)) deny();
      options.exclusive = true;
      options.truncate = false;
      auto actual = flat ? unique_upload_path(requested) : requested;
      try {
        h.file = fs->open(actual, options);
      } catch (const FsError& e) {
        if (flat || e.code() != FsErrorCode::exists) throw;
        actual = unique_upload_path(requested);
        h.file = fs->open(actual, options);
      }
      own[requested] = actual;
    } else {
      h.file = fs->open(requested, options);
    }
    add_handle(id, std::move(h));
  }

  void read(std::uint32_t id, Reader& packet) {
    auto& h = file_handle(packet);
    const auto offset = packet.u64();
    const auto length = std::min<std::size_t>(packet.u32(), kMaxRead);
    if (!h.readable) deny();
    std::vector<std::uint8_t> data(length);
    const auto n = length == 0U ? 0U : h.file->read_at(offset, data);
    if (n == 0U && length != 0U) return status(id, Status::eof, "End of file");
    Writer w(out, kData);
    w.u32(id);
    w.bytes(std::span<const std::uint8_t>(data).first(n));
    w.finish();
  }

  void write(std::uint32_t id, Reader& packet) {
    auto& h = file_handle(packet);
    const auto offset = packet.u64();
    const auto data = packet.bytes();
    if (!h.writable) deny();
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) -
                     data.size()) {
      fail(Status::failure, "File offset is out of range");
    }
    h.file->write_at(offset, data);
    ok(id);
  }

  void stat(std::uint32_t id, Reader& packet, bool follow) {
    const auto requested = path(packet);
    if (!drop_box()) return attributes(id, fs->stat(requested, follow));
    if (const auto it = own.find(requested); it != own.end()) {
      return attributes(id, fs->stat(it->second, follow));
    }
    if (mode == FileServeMode::write_only_recursive || requested == "/") {
      try {
        const auto info = fs->stat(requested, follow);
        if (info.is_directory()) return attributes(id, info);
      } catch (const FsError&) {
        // Reported exactly like something that is not a directory.
      }
    }
    fail(Status::no_such_file, "No such file or directory");
  }

  void setstat(std::uint32_t id, Reader& packet) {
    auto target = path(packet);
    const auto change = sanitized(packet.attributes());
    if (drop_box()) {
      const auto it = own.find(target);
      if (it == own.end()) deny();
      target = it->second;
    } else {
      require_writable();
    }
    fs->change(target, change);
    ok(id);
  }

  void fsetstat(std::uint32_t id, Reader& packet) {
    auto& h = file_handle(packet);
    const auto change = sanitized(packet.attributes());
    // A drop box only ever hands out handles to the session's own uploads.
    if (!drop_box()) require_writable();
    if (change.size && !h.writable) deny();
    h.file->change(change);
    ok(id);
  }

  void readdir(std::uint32_t id, Reader& packet) {
    auto& h = handle(packet);
    if (h.file) fail(Status::failure, "Not a directory handle");
    const auto count = std::min(kNamesPerReply, h.entries.size() - h.next_entry);
    if (count == 0U) return status(id, Status::eof, "End of file");
    Writer w(out, kName);
    w.u32(id);
    w.u32(static_cast<std::uint32_t>(count));
    for (std::size_t i = 0; i < count; ++i) {
      const auto& entry = h.entries[h.next_entry++];
      w.string(entry.name);
      w.string(long_name(entry));
      w.attributes(entry.info);
    }
    w.finish();
  }

  void mkdir(std::uint32_t id, Reader& packet) {
    const auto target = path(packet);
    const auto attrs = packet.attributes();
    const bool recursive_drop = mode == FileServeMode::write_only_recursive;
    if (!recursive_drop) require_writable();
    fs->make_directory(target,
                       rooted() ? 0755U : permitted(attrs.permissions.value_or(0777U)));
    if (recursive_drop) own[target] = target;
    ok(id);
  }

  void rename(std::uint32_t id, Reader& packet, bool replace) {
    const auto from = path(packet);
    const auto to = path(packet);
    require_writable();
    if (!replace) {
      // SFTP v3 says a plain rename must not overwrite.
      bool exists = true;
      try {
        (void)fs->stat(to, false);
      } catch (const FsError& e) {
        if (e.code() != FsErrorCode::not_found) throw;
        exists = false;
      }
      if (exists) fail(Status::failure, "File exists");
    }
    fs->rename(from, to);
    ok(id);
  }

  void symlink(std::uint32_t id, Reader& packet) {
    // The draft puts the link first, but OpenSSH sends the target first and
    // every other implementation follows it.
    const auto target = packet.string();
    const auto link = path(packet);
    require_writable();
    if (target.empty() || target.find('\0') != std::string::npos) {
      fail(Status::failure, "Invalid symlink target");
    }
    if (rooted() && link_escapes(link, target)) deny();
    fs->symlink(target, link);
    ok(id);
  }

  void extended(std::uint32_t id, Reader& packet) {
    const auto request = packet.string();
    if (request == "posix-rename@openssh.com") return rename(id, packet, true);
    if (request == "hardlink@openssh.com") {
      const auto existing = path(packet);
      const auto link = path(packet);
      require_writable();
      fs->hard_link(existing, link);
      return ok(id);
    }
    if (request == "fsync@openssh.com") {
      auto& h = file_handle(packet);
      if (!h.writable) deny();
      h.file->sync();
      return ok(id);
    }
    fail(Status::unsupported, "Operation unsupported");
  }

  void dispatch(std::uint8_t type, std::uint32_t id, Reader& packet) {
    switch (type) {
      case kOpen: return open(id, packet);
      case kClose: {
        std::uint32_t key = 0;
        (void)handle(packet, &key);
        handles.erase(key);
        return ok(id);
      }
      case kRead: return read(id, packet);
      case kWrite: return write(id, packet);
      case kLstat: return stat(id, packet, false);
      case kStat: return stat(id, packet, true);
      case kFstat: return attributes(id, file_handle(packet).file->info());
      case kSetstat: return setstat(id, packet);
      case kFsetstat: return fsetstat(id, packet);
      case kOpendir: {
        const auto target = path(packet);
        require_readable();
        require_handle_slot();
        OpenHandle h;
        h.entries = fs->list(target);
        return add_handle(id, std::move(h));
      }
      case kReaddir: return readdir(id, packet);
      case kRemove: {
        const auto target = path(packet);
        require_writable();
        fs->remove_file(target);
        return ok(id);
      }
      case kMkdir: return mkdir(id, packet);
      case kRmdir: {
        const auto target = path(packet);
        require_writable();
        fs->remove_directory(target);
        return ok(id);
      }
      case kRealpath: return name(id, path(packet));
      case kRename: return rename(id, packet, false);
      case kReadlink: {
        const auto target = path(packet);
        require_readable();
        return name(id, fs->read_link(target));
      }
      case kSymlink: return symlink(id, packet);
      case kExtended: return extended(id, packet);
      default: fail(Status::unsupported, "Operation unsupported");
    }
  }

  void init(Reader& packet) {
    if (packet.u32() < 3U) throw std::runtime_error("SFTP client version is too old");
    initialized = true;
    Writer w(out, kVersion);
    w.u32(3);
    for (const std::string_view extension :
         {"posix-rename@openssh.com", "hardlink@openssh.com", "fsync@openssh.com"}) {
      w.string(extension);
      w.string("1");
    }
    w.finish();
  }

  void handle_packet(std::span<const std::uint8_t> data) {
    Reader packet(data);
    std::uint32_t id = 0;
    std::uint8_t type = 0;
    try {
      type = packet.u8();
      if (type == kInit && !initialized) return init(packet);
      id = packet.u32();
    } catch (const RequestError&) {
      throw std::runtime_error("truncated SFTP packet");
    }
    if (!initialized || type == kInit) throw std::runtime_error("unexpected SFTP packet");

    const auto reply_start = out.size();
    try {
      dispatch(type, id, packet);
    } catch (const RequestError& e) {
      out.resize(reply_start);
      status(id, e.status, e.message);
    } catch (const FsError& e) {
      out.resize(reply_start);
      switch (e.code()) {
        case FsErrorCode::not_found:
          return status(id, Status::no_such_file, "No such file or directory");
        case FsErrorCode::permission:
          return status(id, Status::permission_denied, "Permission denied");
        case FsErrorCode::unsupported:
          return status(id, Status::unsupported, "Operation unsupported");
        case FsErrorCode::exists:
          return status(id, Status::failure, "File exists");
        case FsErrorCode::failure:
          return status(id, Status::failure, e.what());
      }
    }
  }
};

SftpServer::SftpServer(const FileService& service) : impl_(std::make_unique<Impl>()) {
  impl_->fs = std::make_unique<RootedFs>(service.directory);
  impl_->mode = service.mode;
}
SftpServer::SftpServer(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
SftpServer::~SftpServer() = default;

std::unique_ptr<SftpServer> SftpServer::with_shell_access() {
  auto impl = std::make_unique<Impl>();
  impl->fs = RootedFs::whole_filesystem();
  impl->start_directory = home_directory();
  return std::unique_ptr<SftpServer>(new SftpServer(std::move(impl)));
}

void SftpServer::input(std::span<const std::uint8_t> data) {
  auto& in = impl_->in;
  in.erase(in.begin(), in.begin() + static_cast<std::ptrdiff_t>(impl_->in_offset));
  impl_->in_offset = 0;
  in.insert(in.end(), data.begin(), data.end());
}

std::size_t SftpServer::buffered_input() const noexcept {
  return impl_->in.size() - impl_->in_offset;
}

bool SftpServer::step() {
  const auto buffered = std::span<const std::uint8_t>(impl_->in).subspan(impl_->in_offset);
  if (buffered.size() < 4U) return false;
  const std::size_t length = Reader(buffered).u32();
  if (length == 0U || length > kMaxPacket) throw std::runtime_error("invalid SFTP packet length");
  if (buffered.size() - 4U < length) return false;
  impl_->in_offset += 4U + length;
  impl_->handle_packet(buffered.subspan(4U, length));
  return true;
}

std::vector<std::uint8_t>& SftpServer::output() noexcept { return impl_->out; }

}  // namespace tailcat
