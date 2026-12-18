// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

#ifdef _WIN32

#include "tailcat/rooted_fs.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <limits>
#include <string_view>

namespace tailcat {
namespace {

constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
// Seconds between 1601-01-01 and 1970-01-01.
constexpr std::int64_t kEpochDelta = 11644473600LL;

[[noreturn]] void throw_windows(DWORD error) {
  auto code = FsErrorCode::failure;
  switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
      code = FsErrorCode::not_found;
      break;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_WRITE_PROTECT:
      code = FsErrorCode::permission;
      break;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
      code = FsErrorCode::exists;
      break;
    case ERROR_NOT_SUPPORTED:
    case ERROR_INVALID_FUNCTION:
      code = FsErrorCode::unsupported;
      break;
    default:
      break;
  }
  throw FsError(code, "Windows error " + std::to_string(error));
}

void check(BOOL ok) {
  if (!ok) throw_windows(GetLastError());
}

class Handle {
 public:
  Handle() = default;
  explicit Handle(HANDLE handle) : handle_(handle) {}
  ~Handle() {
    if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
  }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  Handle(Handle&& other) noexcept
      : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
  Handle& operator=(Handle&& other) noexcept {
    std::swap(handle_, other.handle_);
    return *this;
  }
  HANDLE get() const noexcept { return handle_; }
  explicit operator bool() const noexcept { return handle_ != INVALID_HANDLE_VALUE; }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
};

std::wstring widen(std::string_view text) {
  if (text.empty()) return {};
  const int size = static_cast<int>(text.size());
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), size, nullptr, 0);
  if (n <= 0) throw FsError(FsErrorCode::not_found, "file name is not valid UTF-8");
  std::wstring out(static_cast<std::size_t>(n), L'\0');
  (void)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), size, out.data(), n);
  return out;
}

std::string narrow(std::wstring_view text) {
  if (text.empty()) return {};
  const int size = static_cast<int>(text.size());
  const int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), size, nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<std::size_t>(std::max(n, 0)), '\0');
  (void)WideCharToMultiByte(CP_UTF8, 0, text.data(), size, out.data(), n, nullptr, nullptr);
  return out;
}

std::int64_t to_unix(const FILETIME& time) {
  ULARGE_INTEGER value{};
  value.LowPart = time.dwLowDateTime;
  value.HighPart = time.dwHighDateTime;
  return static_cast<std::int64_t>(value.QuadPart / 10000000ULL) - kEpochDelta;
}

LARGE_INTEGER from_unix(std::int64_t seconds) {
  LARGE_INTEGER out{};
  out.QuadPart = (seconds + kEpochDelta) * 10000000LL;
  return out;
}

LARGE_INTEGER to_offset(std::uint64_t value) {
  if (value > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max())) {
    throw FsError(FsErrorCode::failure, "file offset is out of range");
  }
  LARGE_INTEGER out{};
  out.QuadPart = static_cast<LONGLONG>(value);
  return out;
}

FsInfo make_info(DWORD attributes, bool is_link, std::uint64_t size, const FILETIME& atime,
                 const FILETIME& mtime) {
  FsInfo out;
  out.size = size;
  const std::uint32_t writable = (attributes & FILE_ATTRIBUTE_READONLY) != 0U ? 0U : 0200U;
  if (is_link) {
    out.mode = kFsTypeSymlink | 0777U;
  } else if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
    out.mode = kFsTypeDirectory | 0755U;
  } else {
    out.mode = kFsTypeRegular | 0444U | writable;
  }
  out.atime = to_unix(atime);
  out.mtime = to_unix(mtime);
  return out;
}

// Symlinks and junctions redirect a name; other reparse points (such as
// cloud placeholders and deduplicated files) do not.
bool is_link(HANDLE handle) {
  FILE_ATTRIBUTE_TAG_INFO info{};
  check(GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)));
  return (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U &&
         IsReparseTagNameSurrogate(info.ReparseTag);
}

FsInfo info_of(HANDLE handle) {
  BY_HANDLE_FILE_INFORMATION info{};
  check(GetFileInformationByHandle(handle, &info));
  const std::uint64_t size =
      (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32U) | info.nFileSizeLow;
  return make_info(info.dwFileAttributes, is_link(handle), size, info.ftLastAccessTime,
                   info.ftLastWriteTime);
}

void change_handle(HANDLE handle, const FsChange& change) {
  if (change.size) {
    FILE_END_OF_FILE_INFO end{};
    end.EndOfFile = to_offset(*change.size);
    check(SetFileInformationByHandle(handle, FileEndOfFileInfo, &end, sizeof(end)));
  }
  if (!change.permissions && !change.times) return;
  FILE_BASIC_INFO basic{};
  check(GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)));
  if (change.permissions && (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
    if ((*change.permissions & 0222U) == 0U) {
      basic.FileAttributes |= FILE_ATTRIBUTE_READONLY;
    } else {
      basic.FileAttributes &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
      if (basic.FileAttributes == 0U) basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
  }
  if (change.times) {
    basic.LastAccessTime = from_unix(change.times->first);
    basic.LastWriteTime = from_unix(change.times->second);
  }
  check(SetFileInformationByHandle(handle, FileBasicInfo, &basic, sizeof(basic)));
}

class WindowsFile final : public FsFile {
 public:
  WindowsFile(Handle handle, bool append) : handle_(std::move(handle)), append_(append) {}

  std::size_t read_at(std::uint64_t offset, std::span<std::uint8_t> out) override {
    OVERLAPPED at = position(offset);
    DWORD n = 0;
    if (!ReadFile(handle_.get(), out.data(), static_cast<DWORD>(out.size()), &n, &at)) {
      const auto error = GetLastError();
      if (error == ERROR_HANDLE_EOF) return 0U;
      throw_windows(error);
    }
    return n;
  }

  void write_at(std::uint64_t offset, std::span<const std::uint8_t> data) override {
    while (!data.empty()) {
      OVERLAPPED at = position(offset);
      if (append_) at.Offset = at.OffsetHigh = 0xffffffffU;
      DWORD n = 0;
      check(WriteFile(handle_.get(), data.data(), static_cast<DWORD>(data.size()), &n, &at));
      if (n == 0U) throw FsError(FsErrorCode::failure, "short write");
      data = data.subspan(n);
      offset += n;
    }
  }

  FsInfo info() override { return info_of(handle_.get()); }
  void change(const FsChange& change) override { change_handle(handle_.get(), change); }
  void sync() override { check(FlushFileBuffers(handle_.get())); }

 private:
  static OVERLAPPED position(std::uint64_t offset) {
    const auto value = to_offset(offset);
    OVERLAPPED out{};
    out.Offset = value.LowPart;
    out.OffsetHigh = static_cast<DWORD>(value.HighPart);
    return out;
  }

  Handle handle_;
  bool append_;
};

std::vector<std::string> split(const std::string& path) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= path.size()) {
    const auto slash = path.find('/', start);
    const auto end = slash == std::string::npos ? path.size() : slash;
    if (end > start) out.push_back(path.substr(start, end - start));
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  return out;
}

// Rejects names that Windows would not treat as one ordinary path component,
// including alternate data streams ("file:stream").
void validate_component(const std::string& name) {
  const bool bad_char = std::any_of(name.begin(), name.end(), [](char c) {
    return static_cast<unsigned char>(c) < 0x20U ||
           std::string_view("<>:\"/\\|?*").find(c) != std::string_view::npos;
  });
  if (bad_char || name == "." || name == ".." || name.back() == '.' || name.back() == ' ') {
    throw FsError(FsErrorCode::not_found, "file name is not valid on Windows");
  }
}

bool is_drive(const std::string& name) {
  return name.size() == 2U && name[1] == ':' &&
         ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z'));
}

}  // namespace

struct RootedFs::Impl {
  std::wstring root;  // \\?\ form without a trailing separator; empty when whole.
  Handle root_handle;
  bool whole = false;

  struct Location {
    std::wstring path;
    // Parents stay open without FILE_SHARE_DELETE for as long as the path is
    // in use, so none of them can be renamed or replaced meanwhile.
    std::vector<Handle> parents;
    bool is_root = false;
  };

  static Handle hold_directory(const std::wstring& path) {
    // FILE_LIST_DIRECTORY, unlike attribute-only access, makes the kernel
    // enforce the sharing mode.
    Handle handle(CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!handle) throw_windows(GetLastError());
    const auto info = info_of(handle.get());
    if ((info.mode & kFsTypeMask) == kFsTypeSymlink) {
      throw FsError(FsErrorCode::permission, "links are not followed in the served directory");
    }
    if (!info.is_directory()) throw_windows(ERROR_PATH_NOT_FOUND);
    return handle;
  }

  Location resolve(const std::string& path) const {
    auto parts = split(path);
    Location at;
    at.path = root;
    at.is_root = parts.empty();
    if (whole) {
      if (parts.empty()) return at;
      if (!is_drive(parts.front())) throw_windows(ERROR_PATH_NOT_FOUND);
      at.path = L"\\\\?\\" + widen(parts.front());
      parts.erase(parts.begin());
      if (parts.empty()) {
        at.path += L"\\";
        at.is_root = true;
        return at;
      }
    }
    for (std::size_t i = 0; i < parts.size(); ++i) {
      validate_component(parts[i]);
      at.path += L"\\" + widen(parts[i]);
      if (!whole && i + 1U < parts.size()) at.parents.push_back(hold_directory(at.path));
    }
    return at;
  }

  Location resolve_entry(const std::string& path) const {
    auto at = resolve(path);
    if (at.is_root) {
      throw FsError(FsErrorCode::permission, "operation not allowed on this directory");
    }
    return at;
  }

  // Opens `at`, never following a link unless the whole filesystem is served.
  Handle open_entry(const Location& at, DWORD access, DWORD disposition, bool follow) const {
    if (at.path.empty()) throw_windows(ERROR_ACCESS_DENIED);
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!whole || !follow) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    Handle handle(CreateFileW(at.path.c_str(), access | FILE_READ_ATTRIBUTES, kShareAll, nullptr,
                              disposition, flags, nullptr));
    if (!handle) throw_windows(GetLastError());
    if (follow && is_link(handle.get())) {
      throw FsError(FsErrorCode::permission, "links are not followed in the served directory");
    }
    return handle;
  }
};

RootedFs::RootedFs(const std::string& directory) : impl_(std::make_unique<Impl>()) {
  impl_->root_handle = Handle(CreateFileW(
      widen(directory).c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
      nullptr));
  if (!impl_->root_handle) throw_windows(GetLastError());
  if (!info_of(impl_->root_handle.get()).is_directory()) throw_windows(ERROR_PATH_NOT_FOUND);
  std::wstring path(32768U, L'\0');
  const auto n = GetFinalPathNameByHandleW(impl_->root_handle.get(), path.data(),
                                           static_cast<DWORD>(path.size()), VOLUME_NAME_DOS);
  if (n == 0U || n >= path.size()) throw_windows(GetLastError());
  path.resize(n);
  while (!path.empty() && path.back() == L'\\') path.pop_back();
  impl_->root = std::move(path);
}
RootedFs::RootedFs(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
RootedFs::~RootedFs() = default;

std::unique_ptr<RootedFs> RootedFs::whole_filesystem() {
  auto impl = std::make_unique<Impl>();
  impl->whole = true;
  return std::unique_ptr<RootedFs>(new RootedFs(std::move(impl)));
}

std::unique_ptr<FsFile> RootedFs::open(const std::string& path, const FsOpenOptions& options) {
  const auto at = impl_->resolve_entry(path);
  DWORD access = 0;
  if (options.read) access |= GENERIC_READ;
  if (options.write) access |= GENERIC_WRITE;
  const DWORD disposition = options.create ? (options.exclusive ? CREATE_NEW : OPEN_ALWAYS)
                                           : OPEN_EXISTING;
  auto handle = impl_->open_entry(at, access, disposition, true);
  if (info_of(handle.get()).is_directory() || GetFileType(handle.get()) != FILE_TYPE_DISK) {
    throw FsError(FsErrorCode::failure, "not a regular file");
  }
  // Truncate only now that the handle is known not to be a link.
  if (options.truncate && options.write) {
    FsChange empty;
    empty.size = 0U;
    change_handle(handle.get(), empty);
  }
  return std::make_unique<WindowsFile>(std::move(handle), options.append);
}

FsInfo RootedFs::stat(const std::string& path, bool follow_symlink) {
  const auto at = impl_->resolve(path);
  if (at.path.empty()) {  // The virtual directory holding the drives.
    FsInfo out;
    out.mode = kFsTypeDirectory | 0755U;
    return out;
  }
  if (at.is_root && !impl_->whole) return info_of(impl_->root_handle.get());
  return info_of(impl_->open_entry(at, 0, OPEN_EXISTING, follow_symlink).get());
}

std::vector<FsEntry> RootedFs::list(const std::string& path) {
  auto at = impl_->resolve(path);
  std::vector<FsEntry> out;
  if (at.path.empty()) {
    const DWORD drives = GetLogicalDrives();
    for (unsigned i = 0; i < 26U; ++i) {
      if ((drives & (1U << i)) == 0U) continue;
      FsEntry entry;
      entry.name = std::string(1U, static_cast<char>('A' + i)) + ":";
      entry.info.mode = kFsTypeDirectory | 0755U;
      out.push_back(std::move(entry));
    }
    return out;
  }
  if (!impl_->whole && !at.is_root) at.parents.push_back(Impl::hold_directory(at.path));
  std::wstring pattern = at.path;
  if (pattern.back() != L'\\') pattern += L'\\';
  pattern += L'*';
  WIN32_FIND_DATAW data{};
  const HANDLE find = FindFirstFileW(pattern.c_str(), &data);
  if (find == INVALID_HANDLE_VALUE) throw_windows(GetLastError());
  const std::unique_ptr<void, BOOL(WINAPI*)(HANDLE)> closer(find, &FindClose);
  do {
    const std::wstring_view name(data.cFileName);
    if (name == L"." || name == L"..") continue;
    const bool link = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U &&
                      IsReparseTagNameSurrogate(data.dwReserved0);
    const std::uint64_t size =
        (static_cast<std::uint64_t>(data.nFileSizeHigh) << 32U) | data.nFileSizeLow;
    out.push_back({narrow(name), make_info(data.dwFileAttributes, link, size,
                                           data.ftLastAccessTime, data.ftLastWriteTime)});
  } while (FindNextFileW(find, &data));
  if (GetLastError() != ERROR_NO_MORE_FILES) throw_windows(GetLastError());
  return out;
}

void RootedFs::change(const std::string& path, const FsChange& change) {
  const auto at = impl_->resolve(path);
  const DWORD access = FILE_WRITE_ATTRIBUTES | (change.size ? GENERIC_WRITE : 0U);
  change_handle(impl_->open_entry(at, access, OPEN_EXISTING, true).get(), change);
}

void RootedFs::make_directory(const std::string& path, std::uint32_t) {
  const auto at = impl_->resolve(path);
  if (at.is_root) throw_windows(ERROR_ALREADY_EXISTS);
  check(CreateDirectoryW(at.path.c_str(), nullptr));
}

void RootedFs::remove_file(const std::string& path) {
  check(DeleteFileW(impl_->resolve_entry(path).path.c_str()));
}

void RootedFs::remove_directory(const std::string& path) {
  check(RemoveDirectoryW(impl_->resolve_entry(path).path.c_str()));
}

void RootedFs::rename(const std::string& from, const std::string& to) {
  const auto source = impl_->resolve_entry(from);
  const auto target = impl_->resolve_entry(to);
  check(MoveFileExW(source.path.c_str(), target.path.c_str(), MOVEFILE_REPLACE_EXISTING));
}

void RootedFs::hard_link(const std::string& existing, const std::string& link) {
  const auto source = impl_->resolve_entry(existing);
  const auto target = impl_->resolve_entry(link);
  const auto held = impl_->open_entry(source, 0, OPEN_EXISTING, true);  // Refuses links.
  check(CreateHardLinkW(target.path.c_str(), source.path.c_str(), nullptr));
}

void RootedFs::symlink(const std::string&, const std::string&) {
  throw FsError(FsErrorCode::unsupported, "symlinks are not supported on Windows");
}

std::string RootedFs::read_link(const std::string&) {
  throw FsError(FsErrorCode::unsupported, "symlinks are not supported on Windows");
}

}  // namespace tailcat

#endif  // _WIN32
