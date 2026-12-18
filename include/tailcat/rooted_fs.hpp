// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tailcat {

enum class FsErrorCode { not_found, permission, exists, unsupported, failure };

class FsError : public std::runtime_error {
 public:
  FsError(FsErrorCode code, const std::string& message)
      : std::runtime_error(message), code_(code) {}
  FsErrorCode code() const noexcept { return code_; }

 private:
  FsErrorCode code_;
};

// POSIX file-type bits, used on every platform because SFTP v3 transmits them.
inline constexpr std::uint32_t kFsTypeMask = 0170000U;
inline constexpr std::uint32_t kFsTypeDirectory = 0040000U;
inline constexpr std::uint32_t kFsTypeRegular = 0100000U;
inline constexpr std::uint32_t kFsTypeSymlink = 0120000U;

struct FsInfo {
  std::uint64_t size = 0;
  std::uint32_t mode = 0;  // Type and permission bits.
  std::uint32_t uid = 0;
  std::uint32_t gid = 0;
  std::int64_t atime = 0;
  std::int64_t mtime = 0;
  bool is_directory() const noexcept { return (mode & kFsTypeMask) == kFsTypeDirectory; }
};

struct FsEntry {
  std::string name;
  FsInfo info;
};

struct FsChange {
  std::optional<std::uint64_t> size;
  std::optional<std::uint32_t> permissions;
  std::optional<std::pair<std::int64_t, std::int64_t>> times;  // atime, mtime
};

struct FsOpenOptions {
  bool read = false;
  bool write = false;
  bool append = false;
  bool create = false;
  bool truncate = false;
  bool exclusive = false;
  std::uint32_t permissions = 0644;
};

class FsFile {
 public:
  virtual ~FsFile() = default;
  // Returns the number of bytes read; zero means end of file.
  virtual std::size_t read_at(std::uint64_t offset, std::span<std::uint8_t> out) = 0;
  virtual void write_at(std::uint64_t offset, std::span<const std::uint8_t> data) = 0;
  virtual FsInfo info() = 0;
  virtual void change(const FsChange& change) = 0;
  virtual void sync() = 0;
};

// File operations confined to one directory. Paths are virtual: absolute,
// slash-separated, and already lexically cleaned, with "/" naming the root.
//
// Confinement does not rely on checking a path and then using it. On POSIX
// every component is opened relative to its parent's descriptor without
// following symlinks, and symlinks are expanded here, so a concurrent rename
// cannot redirect an operation outside the root. On Windows every parent is
// held open without delete sharing, and symlinks and junctions are refused.
class RootedFs {
 public:
  explicit RootedFs(const std::string& directory);
  // The whole filesystem, with the access a shell session already has.
  static std::unique_ptr<RootedFs> whole_filesystem();
  ~RootedFs();
  RootedFs(const RootedFs&) = delete;
  RootedFs& operator=(const RootedFs&) = delete;

  std::unique_ptr<FsFile> open(const std::string& path, const FsOpenOptions& options);
  FsInfo stat(const std::string& path, bool follow_symlink);
  std::vector<FsEntry> list(const std::string& path);
  void change(const std::string& path, const FsChange& change);
  void make_directory(const std::string& path, std::uint32_t permissions);
  void remove_file(const std::string& path);
  void remove_directory(const std::string& path);
  void rename(const std::string& from, const std::string& to);
  void hard_link(const std::string& existing, const std::string& link);
  void symlink(const std::string& target, const std::string& link);
  std::string read_link(const std::string& path);

 private:
  struct Impl;
  explicit RootedFs(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace tailcat
