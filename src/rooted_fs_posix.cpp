// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#ifndef _WIN32

#include "tailcat/rooted_fs.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <deque>
#include <limits>
#include <string_view>

namespace tailcat {
namespace {

// Descriptors used only to look names up need search permission, not read.
#if defined(O_PATH)
constexpr int kSearchFlags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#elif defined(O_SEARCH)
constexpr int kSearchFlags = O_SEARCH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
constexpr int kSearchFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#endif

constexpr int kMaxSymlinks = 40;

[[noreturn]] void throw_errno(int error) {
  auto code = FsErrorCode::failure;
  switch (error) {
    case ENOENT:
    case ENOTDIR:
    case ELOOP:
      code = FsErrorCode::not_found;
      break;
    case EACCES:
    case EPERM:
    case EROFS:
      code = FsErrorCode::permission;
      break;
    case EEXIST:
      code = FsErrorCode::exists;
      break;
    case ENOSYS:
    case ENOTSUP:
#if EOPNOTSUPP != ENOTSUP
    case EOPNOTSUPP:
#endif
      code = FsErrorCode::unsupported;
      break;
    default:
      break;
  }
  throw FsError(code, std::strerror(error));
}

void check(int rc) {
  if (rc != 0) throw_errno(errno);
}

class Fd {
 public:
  Fd() = default;
  explicit Fd(int fd) : fd_(fd) {}
  ~Fd() { reset(); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& other) noexcept : fd_(other.release()) {}
  Fd& operator=(Fd&& other) noexcept {
    if (this != &other) {
      reset();
      fd_ = other.release();
    }
    return *this;
  }
  int get() const noexcept { return fd_; }
  int release() noexcept { return std::exchange(fd_, -1); }

 private:
  void reset() noexcept {
    if (fd_ >= 0) (void)::close(fd_);
    fd_ = -1;
  }
  int fd_ = -1;
};

FsInfo to_info(const struct stat& st) {
  FsInfo out;
  out.size = st.st_size > 0 ? static_cast<std::uint64_t>(st.st_size) : 0U;
  out.mode = static_cast<std::uint32_t>(st.st_mode);
  out.uid = static_cast<std::uint32_t>(st.st_uid);
  out.gid = static_cast<std::uint32_t>(st.st_gid);
  out.atime = static_cast<std::int64_t>(st.st_atime);
  out.mtime = static_cast<std::int64_t>(st.st_mtime);
  return out;
}

std::array<timespec, 2> to_timespecs(const std::pair<std::int64_t, std::int64_t>& times) {
  std::array<timespec, 2> out{};
  out[0].tv_sec = static_cast<time_t>(times.first);
  out[1].tv_sec = static_cast<time_t>(times.second);
  return out;
}

off_t to_offset(std::uint64_t value) {
  if (value > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
    throw FsError(FsErrorCode::failure, "file offset is out of range");
  }
  return static_cast<off_t>(value);
}

class PosixFile final : public FsFile {
 public:
  PosixFile(Fd fd, bool append) : fd_(std::move(fd)), append_(append) {}

  std::size_t read_at(std::uint64_t offset, std::span<std::uint8_t> out) override {
    for (;;) {
      const auto n = ::pread(fd_.get(), out.data(), out.size(), to_offset(offset));
      if (n >= 0) return static_cast<std::size_t>(n);
      if (errno != EINTR) throw_errno(errno);
    }
  }

  void write_at(std::uint64_t offset, std::span<const std::uint8_t> data) override {
    (void)to_offset(offset);
    while (!data.empty()) {
      const auto n = append_ ? ::write(fd_.get(), data.data(), data.size())
                             : ::pwrite(fd_.get(), data.data(), data.size(), to_offset(offset));
      if (n < 0) {
        if (errno == EINTR) continue;
        throw_errno(errno);
      }
      if (n == 0) throw FsError(FsErrorCode::failure, "short write");
      data = data.subspan(static_cast<std::size_t>(n));
      offset += static_cast<std::uint64_t>(n);
    }
  }

  FsInfo info() override {
    struct stat st {};
    check(::fstat(fd_.get(), &st));
    return to_info(st);
  }

  void change(const FsChange& change) override {
    if (change.size) check(::ftruncate(fd_.get(), to_offset(*change.size)));
    if (change.permissions) {
      check(::fchmod(fd_.get(), static_cast<mode_t>(*change.permissions)));
    }
    if (change.times) check(::futimens(fd_.get(), to_timespecs(*change.times).data()));
  }

  void sync() override { check(::fsync(fd_.get())); }

 private:
  Fd fd_;
  bool append_;
};

void push_components_front(std::deque<std::string>& queue, std::string_view path) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start <= path.size()) {
    const auto slash = path.find('/', start);
    const auto end = slash == std::string_view::npos ? path.size() : slash;
    const auto part = path.substr(start, end - start);
    if (!part.empty() && part != ".") parts.emplace_back(part);
    if (slash == std::string_view::npos) break;
    start = slash + 1;
  }
  queue.insert(queue.begin(), parts.begin(), parts.end());
}

}  // namespace

struct RootedFs::Impl {
  Fd root;
  bool whole = false;

  // A name to be used relative to an open directory. `leaf` is "." when the
  // path named the directory itself.
  struct Location {
    std::vector<Fd> parents;
    int root_fd = -1;
    std::string leaf;
    int dir() const noexcept { return parents.empty() ? root_fd : parents.back().get(); }
    bool is_root() const noexcept { return parents.empty() && leaf == "."; }
  };

  static std::string link_target(int dir, const std::string& name) {
    std::string target(4096U, '\0');
    const auto n = ::readlinkat(dir, name.c_str(), target.data(), target.size());
    if (n < 0) throw_errno(errno);
    if (static_cast<std::size_t>(n) == target.size()) throw_errno(ENAMETOOLONG);
    target.resize(static_cast<std::size_t>(n));
    return target;
  }

  static bool is_symlink(int dir, const std::string& name) {
    struct stat st {};
    return ::fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode);
  }

  Location resolve(const std::string& path, bool follow_last) const {
    Location at;
    at.root_fd = root.get();
    std::deque<std::string> queue;
    push_components_front(queue, path);
    int links = 0;
    while (!queue.empty()) {
      const std::string name = std::move(queue.front());
      queue.pop_front();
      if (name == "..") {
        if (!at.parents.empty()) {
          at.parents.pop_back();
        } else if (!whole) {
          throw FsError(FsErrorCode::permission, "path escapes the served directory");
        }
        continue;
      }
      const bool last = queue.empty();
      if (!last) {
        Fd next(::openat(at.dir(), name.c_str(), kSearchFlags));
        if (next.get() >= 0) {
          at.parents.push_back(std::move(next));
          continue;
        }
        const int error = errno;
        if (!is_symlink(at.dir(), name)) throw_errno(error);
      } else if (!follow_last || !is_symlink(at.dir(), name)) {
        at.leaf = name;
        return at;
      }
      if (++links > kMaxSymlinks) throw_errno(ELOOP);
      const auto target = link_target(at.dir(), name);
      if (!target.empty() && target.front() == '/') {
        if (!whole) {
          throw FsError(FsErrorCode::permission, "symlink escapes the served directory");
        }
        at.parents.clear();
      }
      push_components_front(queue, target);
    }
    at.leaf = ".";
    return at;
  }

  // Like resolve, but for operations that act on a directory entry and so
  // make no sense for the root itself.
  Location resolve_entry(const std::string& path) const {
    auto at = resolve(path, false);
    if (at.leaf == ".") {
      throw FsError(FsErrorCode::permission, "operation not allowed on this directory");
    }
    return at;
  }
};

RootedFs::RootedFs(const std::string& directory) : impl_(std::make_unique<Impl>()) {
  impl_->root = Fd(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (impl_->root.get() < 0) throw_errno(errno);
}
RootedFs::RootedFs(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
RootedFs::~RootedFs() = default;

std::unique_ptr<RootedFs> RootedFs::whole_filesystem() {
  auto out = std::make_unique<RootedFs>("/");
  out->impl_->whole = true;
  return out;
}

std::unique_ptr<FsFile> RootedFs::open(const std::string& path, const FsOpenOptions& options) {
  // O_NONBLOCK keeps a FIFO from blocking the session before it is refused.
  int flags = O_CLOEXEC | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK;
  flags |= options.read && options.write ? O_RDWR : options.write ? O_WRONLY : O_RDONLY;
  if (options.append) flags |= O_APPEND;
  if (options.create) flags |= O_CREAT;
  if (options.truncate) flags |= O_TRUNC;
  if (options.exclusive) flags |= O_EXCL;
  const auto at = impl_->resolve(path, !(options.create && options.exclusive));
  Fd fd(::openat(at.dir(), at.leaf.c_str(), flags, static_cast<mode_t>(options.permissions)));
  if (fd.get() < 0) throw_errno(errno);
  struct stat st {};
  check(::fstat(fd.get(), &st));
  if (!S_ISREG(st.st_mode) && !(impl_->whole && S_ISCHR(st.st_mode))) {
    throw FsError(FsErrorCode::failure, "not a regular file");
  }
  return std::make_unique<PosixFile>(std::move(fd), options.append);
}

FsInfo RootedFs::stat(const std::string& path, bool follow_symlink) {
  const auto at = impl_->resolve(path, follow_symlink);
  struct stat st {};
  check(::fstatat(at.dir(), at.leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW));
  return to_info(st);
}

std::vector<FsEntry> RootedFs::list(const std::string& path) {
  const auto at = impl_->resolve(path, true);
  Fd fd(::openat(at.dir(), at.leaf.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (fd.get() < 0) throw_errno(errno);
  std::unique_ptr<DIR, int (*)(DIR*)> dir(::fdopendir(fd.get()), &::closedir);
  if (!dir) throw_errno(errno);
  (void)fd.release();  // Now owned by dir.
  std::vector<FsEntry> out;
  for (;;) {
    errno = 0;
    const auto* entry = ::readdir(dir.get());
    if (entry == nullptr) {
      if (errno != 0) throw_errno(errno);
      return out;
    }
    const std::string name(entry->d_name);
    if (name == "." || name == "..") continue;
    struct stat st {};
    if (::fstatat(::dirfd(dir.get()), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
      if (errno == ENOENT) continue;  // Removed while listing.
      throw_errno(errno);
    }
    out.push_back({name, to_info(st)});
  }
}

void RootedFs::change(const std::string& path, const FsChange& change) {
  const auto at = impl_->resolve(path, true);
  if (change.size) {
    FsOpenOptions options;
    options.write = true;
    FsChange size_only;
    size_only.size = change.size;
    open(path, options)->change(size_only);
  }
  if (change.permissions) {
    check(::fchmodat(at.dir(), at.leaf.c_str(), static_cast<mode_t>(*change.permissions),
                     AT_SYMLINK_NOFOLLOW));
  }
  if (change.times) {
    check(::utimensat(at.dir(), at.leaf.c_str(), to_timespecs(*change.times).data(),
                      AT_SYMLINK_NOFOLLOW));
  }
}

void RootedFs::make_directory(const std::string& path, std::uint32_t permissions) {
  const auto at = impl_->resolve(path, false);
  if (at.leaf == ".") throw_errno(EEXIST);
  check(::mkdirat(at.dir(), at.leaf.c_str(), static_cast<mode_t>(permissions)));
}

void RootedFs::remove_file(const std::string& path) {
  const auto at = impl_->resolve_entry(path);
  check(::unlinkat(at.dir(), at.leaf.c_str(), 0));
}

void RootedFs::remove_directory(const std::string& path) {
  const auto at = impl_->resolve_entry(path);
  check(::unlinkat(at.dir(), at.leaf.c_str(), AT_REMOVEDIR));
}

void RootedFs::rename(const std::string& from, const std::string& to) {
  const auto source = impl_->resolve_entry(from);
  const auto target = impl_->resolve_entry(to);
  check(::renameat(source.dir(), source.leaf.c_str(), target.dir(), target.leaf.c_str()));
}

void RootedFs::hard_link(const std::string& existing, const std::string& link) {
  const auto source = impl_->resolve_entry(existing);
  const auto target = impl_->resolve_entry(link);
  check(::linkat(source.dir(), source.leaf.c_str(), target.dir(), target.leaf.c_str(), 0));
}

void RootedFs::symlink(const std::string& target, const std::string& link) {
  const auto at = impl_->resolve_entry(link);
  check(::symlinkat(target.c_str(), at.dir(), at.leaf.c_str()));
}

std::string RootedFs::read_link(const std::string& path) {
  const auto at = impl_->resolve_entry(path);
  return Impl::link_target(at.dir(), at.leaf);
}

}  // namespace tailcat

#endif  // !_WIN32
