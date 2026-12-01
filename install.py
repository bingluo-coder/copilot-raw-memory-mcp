#!/usr/bin/env python3
"""
Cross-platform zero-dependency installer for copilot-raw-memory-mcp
(Windows, macOS, Linux; Python 3.10+ stdlib only).

Default mode (`python install.py`):
  - Registers this cloned repo's `server.py` in `~/.copilot/mcp-config.json`
    under an OS kernel handle-backed exclusive lock (`<target>.k.lock`) while
    preserving ALL existing sibling MCP servers, existing custom `RAW_MEMORY_*`
    env vars, and any explicit `tools` allowlist (including `[]`) on upgrade.
  - Creates secret-bearing backups and staging files private-from-creation
    (`0600` on POSIX; Windows `CreateFileW` protected owner-only DACL),
    enforces bounded backup retention (at most 3 retained), performs atomic
    replace (or atomic no-clobber on first install) with post-replace SHA-256
    verification, and never echoes `env`/`headers` values in `--dry-run`.
  - Sets `RAW_MEMORY_CACHE_DIR` to `~/.copilot/raw-memory/cache` so the git
    working tree remains clean.
  - Installs `skills/raw-memory-recall/SKILL.md` to
    `~/.copilot/skills/raw-memory-recall/SKILL.md` (unless `--no-skill`).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Iterator, Sequence

if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", ctypes.c_void_p),
        ]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.LockFileEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = ctypes.c_int
    _kernel32.UnlockFileEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = ctypes.c_int
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD
    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    _kernel32.MoveFileExW.restype = wintypes.BOOL

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    _advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
    _FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _CREATE_NEW = 1
    _OPEN_ALWAYS = 4
    _ERROR_FILE_EXISTS = 80
    _ERROR_ALREADY_EXISTS = 183
    _LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    _LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    _SDDL_REVISION_1 = 1
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
else:
    import fcntl

REPO_ROOT = Path(__file__).resolve().parent
SERVER_KEY = "raw-memory"
SKILL_NAME = "raw-memory-recall"
MAX_RETAINED_BACKUPS = 3
DEFAULT_LOCK_TIMEOUT_SEC = 2.0
_RE_BACKUP_STAMP = re.compile(r"^\d{8}T\d{6,12}Z$")
RUNTIME_FILES = (
    "server.py",
    "indexer.py",
    "sources.py",
    "retriever.py",
    "sanitizer.py",
    "config.py",
    "config.example.json",
)

_CACHED_OWNER_SID: str | None = None


def canonical_kernel_lock_path(target: Path) -> Path:
    """Canonical target-derived OS kernel lock path shared by cooperating MCP config writers."""
    return target.with_name(f"{target.name}.k.lock")


def legacy_lock_path(target: Path) -> Path:
    """Legacy pre-v1.1.2 advisory lock path checked fail-closed during transition."""
    return target.with_name(f"{target.name}.lock")


def _harden_posix_dir(path: Path, mode: int = 0o700) -> None:
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _current_windows_user_sid() -> str | None:
    global _CACHED_OWNER_SID
    if _CACHED_OWNER_SID:
        return _CACHED_OWNER_SID
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except OSError:
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    line = proc.stdout.strip().splitlines()[0]
    parts = [p.strip().strip('"') for p in line.split(",")]
    if len(parts) >= 2 and parts[1].startswith("S-1-"):
        _CACHED_OWNER_SID = parts[1]
        return _CACHED_OWNER_SID
    return None


@contextlib.contextmanager
def _windows_owner_only_sd() -> Iterator[Any]:
    """Allocate a protected owner-only Windows SECURITY_DESCRIPTOR and free it on exit."""
    sid = _current_windows_user_sid()
    if not sid:
        raise RuntimeError("Could not resolve current Windows user SID for private file ACL")
    sddl = f"D:P(A;;FA;;;{sid})"
    sd_ptr = ctypes.c_void_p()
    ok = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        _SDDL_REVISION_1,
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        raise RuntimeError("Failed to construct owner-only Windows security descriptor")
    try:
        yield sd_ptr
    finally:
        _kernel32.LocalFree(sd_ptr)


def _create_private_exclusive_fd(path: Path) -> int:
    """
    Create a brand-new regular file exclusively with owner-only permissions FROM CREATION TIME:
      - Windows: CreateFileW(CREATE_NEW) with protected owner-only SECURITY_ATTRIBUTES
        (zero inherited-ACL TOCTOU window) -> msvcrt.open_osfhandle().
      - POSIX: os.open(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600) + fchmod(0o600).
    Raises FileExistsError if the path already exists.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        with _windows_owner_only_sd() as sd_ptr:
            sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd_ptr, 0)
            handle = _kernel32.CreateFileW(
                str(path),
                _GENERIC_WRITE | _GENERIC_READ,
                0,
                ctypes.byref(sa),
                _CREATE_NEW,
                _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if handle == _INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                if err in (_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS):
                    raise FileExistsError(f"File already exists: {path.name}")
                raise OSError(err, f"CreateFileW failed for {path.name}")
            try:
                return msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
            except Exception:
                _kernel32.CloseHandle(handle)
                raise

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
            raise RuntimeError(f"Failed to enforce owner-only permissions on {path.name}")
        return fd
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _enforce_existing_private_file_acl(path: Path) -> None:
    """Verify and enforce strictly owner-only permissions on an already-existing secret-bearing file."""
    if not path.exists():
        return
    if os.name != "nt":
        os.chmod(path, 0o600)
        mode = path.stat().st_mode & 0o777
        if (mode & 0o077) != 0:
            raise RuntimeError(f"Failed to enforce owner-only POSIX permissions on {path.name}")
        return
    with _windows_owner_only_sd() as sd_ptr:
        dacl_present = wintypes.BOOL()
        dacl_ptr = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        ok = _advapi32.GetSecurityDescriptorDacl(
            sd_ptr,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl_ptr),
            ctypes.byref(dacl_defaulted),
        )
        if not ok or not dacl_present.value:
            raise RuntimeError("Failed to extract owner-only DACL from security descriptor")
        rc = _advapi32.SetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl_ptr,
            None,
        )
        if rc != 0:
            raise RuntimeError(f"Failed to enforce owner-only Windows DACL on {path.name} (err={rc})")


def _validate_python_executable(python_exe: str) -> None:
    """Verify the target Python interpreter executes, is >= 3.10, and has SQLite FTS5 (no raw echoing)."""
    probe = (
        "import sqlite3, sys; "
        "assert sys.version_info >= (3, 10); "
        "c = sqlite3.connect(':memory:'); "
        "c.execute('CREATE VIRTUAL TABLE _fts5_check USING fts5(x)'); "
        "c.close(); "
        "print('RAW_MEMORY_PY_OK')"
    )
    try:
        proc = subprocess.run(
            [python_exe, "-c", probe],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except OSError as exc:
        raise RuntimeError("Configured --python executable could not be launched.") from exc
    if proc.returncode != 0 or "RAW_MEMORY_PY_OK" not in proc.stdout:
        raise RuntimeError("Configured --python executable failed Python 3.10+ and SQLite FTS5 validation.")


class OsFileLock:
    """
    OS kernel handle-backed exclusive non-blocking file lock (`LockFileEx` / `flock`).
    Never uses stealable TTLs; automatically released by the OS kernel if the holder crashes.
    Rejects symlinks, Windows reparse points, directories, and hard-linked files (`st_nlink != 1`)
    BEFORE locking or writing/truncating metadata.
    """

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: int | None = None

    def _open_verified_lock_fd(self) -> int:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            attrs = _kernel32.GetFileAttributesW(str(self.lock_path))
            if attrs != _INVALID_FILE_ATTRIBUTES:
                if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                    raise RuntimeError("Refusing to follow symlink or reparse point for config kernel lock.")
                if attrs & _FILE_ATTRIBUTE_DIRECTORY:
                    raise RuntimeError("Config kernel lock path is a directory.")

            handle = _kernel32.CreateFileW(
                str(self.lock_path),
                _GENERIC_READ | _GENERIC_WRITE,
                _FILE_SHARE_READ | _FILE_SHARE_WRITE,
                None,
                _OPEN_ALWAYS,
                _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if handle == _INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                raise RuntimeError(f"Failed to open config kernel lock handle (err={err}).")

            info = _BY_HANDLE_FILE_INFORMATION()
            if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                _kernel32.CloseHandle(handle)
                raise RuntimeError("Failed to inspect opened config kernel lock handle.")
            if info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                _kernel32.CloseHandle(handle)
                raise RuntimeError("Refusing to follow symlink or reparse point for config kernel lock.")
            if info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY:
                _kernel32.CloseHandle(handle)
                raise RuntimeError("Config kernel lock path is a directory.")
            if info.nNumberOfLinks != 1:
                _kernel32.CloseHandle(handle)
                raise RuntimeError("Refusing hard-linked file for config kernel lock.")

            try:
                return msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
            except Exception:
                _kernel32.CloseHandle(handle)
                raise

        # POSIX: check lstat + O_NOFOLLOW + fstat(S_ISREG & st_nlink == 1)
        try:
            lst = os.lstat(self.lock_path)
            if stat.S_ISLNK(lst.st_mode):
                raise RuntimeError("Refusing to follow symlink for config kernel lock.")
            if not stat.S_ISREG(lst.st_mode):
                raise RuntimeError("Config kernel lock path is not a regular file.")
        except FileNotFoundError:
            pass

        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(self.lock_path), flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RuntimeError("Refusing to follow symlink for config kernel lock.") from exc
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError("Config kernel lock handle is not a regular file.")
            if st.st_nlink != 1:
                raise RuntimeError("Refusing hard-linked file for config kernel lock.")
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            return fd
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def try_acquire(self, owner: str = "copilot-raw-memory-install") -> bool:
        if self._fd is not None:
            raise RuntimeError("Kernel lock already acquired by this handle")
        fd = self._open_verified_lock_fd()
        try:
            if os.name == "nt":
                handle = msvcrt.get_osfhandle(fd)
                ov = _OVERLAPPED()
                ok = _kernel32.LockFileEx(
                    ctypes.c_void_p(handle),
                    _LOCKFILE_EXCLUSIVE_LOCK | _LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    ctypes.byref(ov),
                )
                if not ok:
                    raise OSError(ctypes.get_last_error(), "LockFileEx failed")
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False

        try:
            meta = json.dumps(
                {"owner": owner, "pid": os.getpid(), "acquired_at": time.time()}
            ).encode("utf-8")
            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\n")
            os.lseek(fd, 1, os.SEEK_SET)
            os.write(fd, meta)
            os.ftruncate(fd, 1 + len(meta))
            os.fsync(fd)
        except OSError:
            pass
        self._fd = fd
        return True

    def acquire(
        self,
        owner: str = "copilot-raw-memory-install",
        *,
        timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    ) -> None:
        deadline = time.monotonic() + max(0.0, float(timeout_sec))
        while True:
            if self.try_acquire(owner):
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Cooperating OS kernel lock is held by another live writer: {self.lock_path}"
                )
            time.sleep(0.05)

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            if os.name == "nt":
                handle = msvcrt.get_osfhandle(fd)
                ov = _OVERLAPPED()
                _kernel32.UnlockFileEx(ctypes.c_void_p(handle), 0, 1, 0, ctypes.byref(ov))
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def _cleanup_abandoned_staging_files(target: Path) -> int:
    """Under exclusive kernel lock, prune orphaned staging temp files left by crashed writers."""
    removed = 0
    parent = target.parent
    if not parent.is_dir():
        return 0
    prefix = f".{target.name}."
    for entry in parent.iterdir():
        if entry.is_file() and entry.name.startswith(prefix) and entry.name.endswith(".tmp"):
            try:
                entry.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass
    return removed


def _iter_install_backups(target: Path) -> list[Path]:
    """Enumerate install.py backups by literal basename prefix + strict UTC timestamp suffix (safe for '[1]' etc.)."""
    parent = target.parent
    if not parent.is_dir():
        return []
    prefix = f"{target.name}.bak."
    matches: list[Path] = []
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        if not entry.name.startswith(prefix):
            continue
        suffix = entry.name[len(prefix) :]
        if _RE_BACKUP_STAMP.match(suffix):
            matches.append(entry)
    return matches


def _prune_old_backups(
    target: Path,
    *,
    max_retained: int = MAX_RETAINED_BACKUPS,
    protected_names: set[str] | None = None,
) -> list[str]:
    """Keep at most `max_retained` newest `install.py` backups under exclusive kernel lock."""
    keep_names = set(protected_names or ())
    baks = _iter_install_backups(target)
    baks.sort(key=lambda p: (p.name, p.stat().st_mtime_ns), reverse=True)
    pruned: list[str] = []
    kept = 0
    for bak in baks:
        if bak.name in keep_names:
            kept += 1
            continue
        if kept < max_retained:
            kept += 1
            continue
        try:
            bak.unlink(missing_ok=True)
            pruned.append(bak.name)
        except OSError:
            pass
    return pruned


@contextlib.contextmanager
def _kernel_config_lock(
    target: Path,
    *,
    timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
    owner: str = "copilot-raw-memory-install",
) -> Iterator[None]:
    """
    Hold canonical `<target>.k.lock` continuously across read, backup, atomic replace,
    post-replace SHA-256 verification, and bounded backup pruning.
    Fails closed (without deleting!) if a legacy `<target>.lock` file is simultaneously present.
    """
    lock = OsFileLock(canonical_kernel_lock_path(target))
    lock.acquire(owner=owner, timeout_sec=timeout_sec)
    try:
        legacy = legacy_lock_path(target)
        if legacy.exists():
            raise RuntimeError(
                f"Competing legacy lock present ({legacy}); refusing to mutate config fail-closed."
            )
        _cleanup_abandoned_staging_files(target)
        yield
    finally:
        lock.release()


def _atomic_write_text(
    target: Path,
    content: str,
    *,
    expected_orig_bytes: bytes | None = None,
    expect_absent: bool = False,
    check_legacy_lock: Path | None = None,
    private_mode: bool = False,
    verify_post_replace: bool = False,
) -> str:
    """
    Atomically write UTF-8 text via temp file + fsync + commit.
    - When `private_mode=True`, creates temp file private-from-creation and writes
      directly through the original handle (zero inherited-ACL TOCTOU window).
    - When `expect_absent=True`, commits with atomic no-clobber (`MoveFileExW(..., 0)`
      on Windows; `os.link` on POSIX) so a newly created config is never overwritten.
    - When `check_legacy_lock` is supplied, re-checks legacy lock absence immediately
      before committing.
    Returns SHA-256 hex digest of written bytes.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = content.encode("utf-8")
    expected_sha = hashlib.sha256(payload_bytes).hexdigest()
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")

    fd = -1
    try:
        if private_mode:
            fd = _create_private_exclusive_fd(tmp_path)
        else:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(str(tmp_path), flags, 0o644)

        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload_bytes)
            fh.flush()
            os.fsync(fh.fileno())

        if check_legacy_lock is not None and check_legacy_lock.exists():
            raise RuntimeError(
                f"Competing legacy lock appeared before commit ({check_legacy_lock}); aborting fail-closed."
            )

        if expect_absent:
            if target.exists():
                raise RuntimeError(
                    f"Target config appeared concurrently during first install ({target.name}); refusing to clobber."
                )
            if os.name == "nt":
                ok = _kernel32.MoveFileExW(str(tmp_path), str(target), 0)
                if not ok:
                    err = ctypes.get_last_error()
                    if err in (_ERROR_ALREADY_EXISTS, _ERROR_FILE_EXISTS):
                        raise RuntimeError(
                            f"Target config appeared concurrently during first install ({target.name}); refusing to clobber."
                        )
                    raise OSError(err, f"MoveFileExW failed on {target.name}")
            else:
                try:
                    os.link(str(tmp_path), str(target))
                except FileExistsError as exc:
                    raise RuntimeError(
                        f"Target config appeared concurrently during first install ({target.name}); refusing to clobber."
                    ) from exc
                finally:
                    tmp_path.unlink(missing_ok=True)
        else:
            if expected_orig_bytes is not None:
                current = target.read_bytes() if target.exists() else None
                if current != expected_orig_bytes:
                    raise RuntimeError(
                        f"Concurrent modification detected on {target}; aborting to preserve sibling entries."
                    )
            os.replace(tmp_path, target)

        if private_mode and os.name != "nt":
            mode = target.stat().st_mode & 0o777
            if (mode & 0o077) != 0:
                raise RuntimeError(f"Non-owner POSIX permissions detected after replace on {target.name}")

        if verify_post_replace:
            actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"Post-replace SHA-256 verification failed on {target.name}; concurrent external write detected."
                )
        return expected_sha
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _backup_bytes(path: Path, raw_bytes: bytes) -> Path:
    """Create a private-from-creation timestamped backup writing directly through the original handle."""
    path.parent.mkdir(parents=True, exist_ok=True)
    backup: Path | None = None
    fd = -1
    for _ in range(10):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        cand = path.with_name(f"{path.name}.bak.{stamp}")
        try:
            fd = _create_private_exclusive_fd(cand)
            backup = cand
            break
        except FileExistsError:
            time.sleep(0.002)
    if backup is None or fd < 0:
        raise RuntimeError(f"Unable to allocate unique backup filename for {path.name}")

    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return backup


def _load_mcp_config_bytes(path: Path) -> tuple[dict[str, Any], bytes | None]:
    if not path.exists():
        return {"mcpServers": {}}, None
    orig_bytes = path.read_bytes()
    raw = orig_bytes.decode("utf-8-sig")
    if not raw.strip():
        return {"mcpServers": {}}, orig_bytes
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Existing MCP config is not valid JSON ({path.name}): {exc.msg} (line {exc.lineno}, col {exc.colno})"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(f"Existing MCP config root must be a JSON object ({path.name})")
    servers = data.get("mcpServers")
    if servers is None:
        data["mcpServers"] = {}
    elif not isinstance(servers, dict):
        raise ValueError(f"Existing MCP config 'mcpServers' must be a JSON object ({path.name})")
    return data, orig_bytes


def _build_server_entry(
    python_exe: str,
    server_script: Path,
    cache_dir: Path,
    config_path: Path | None,
    *,
    sources_spec: str | None = None,
    existing_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    env: dict[str, str] = {}
    # Preserve existing custom RAW_MEMORY_* / user env vars when upgrading an existing registration
    if isinstance(existing_entry, dict) and isinstance(existing_entry.get("env"), dict):
        for k, v in existing_entry["env"].items():
            if isinstance(k, str) and isinstance(v, str):
                env[k] = v
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["RAW_MEMORY_CACHE_DIR"] = str(cache_dir)
    if config_path is not None:
        env["RAW_MEMORY_CONFIG"] = str(config_path)
    if sources_spec is not None:
        env["RAW_MEMORY_SOURCES"] = sources_spec

    # Preserve existing explicit tools allowlist (including empty `[]`); fail closed on malformed `tools`!
    tools: list[str] = ["*"]
    if isinstance(existing_entry, dict) and "tools" in existing_entry:
        existing_tools = existing_entry["tools"]
        if not isinstance(existing_tools, list):
            raise ValueError(
                f"Existing '{SERVER_KEY}' entry has malformed 'tools' field (expected JSON array of strings)."
            )
        if not all(isinstance(t, str) and t.strip() for t in existing_tools):
            raise ValueError(
                f"Existing '{SERVER_KEY}' entry has malformed 'tools' items (expected non-empty strings)."
            )
        tools = list(existing_tools)

    return {
        "type": "local",
        "command": python_exe,
        "args": ["-u", str(server_script)],
        "env": env,
        "tools": tools,
    }


def _redact_entry_for_preview(entry: dict[str, Any]) -> dict[str, Any]:
    """Never echo env values, headers, or opaque secret fields in --dry-run stdout."""
    preview: dict[str, Any] = {}
    for k, v in entry.items():
        if k in ("env", "headers") and isinstance(v, dict):
            preview[k] = {ek: "<redacted>" for ek in sorted(v.keys())}
        elif k in ("type", "command", "args", "tools"):
            preview[k] = v
        else:
            preview[k] = "<redacted>"
    return preview


def _detect_optional_local_sources() -> list[str]:
    """Read-only probe for optional local stores (informational hint only; never auto-enables)."""
    sys.path.insert(0, str(REPO_ROOT))
    import config as cfg_mod

    detected: list[str] = []
    if cfg_mod.default_opencode_db_path().is_file():
        detected.append("opencode")
    if any(p.is_dir() for p in cfg_mod.default_vscode_user_dirs()):
        detected.append("vscode-copilot")
    if cfg_mod.default_codex_sessions_dir().is_dir():
        detected.append("codex")
    if cfg_mod.default_claude_projects_dir().is_dir():
        detected.append("claude-code")
    return detected


def _copy_runtime_files(dest_dir: Path, *, dry_run: bool) -> list[Path]:
    copied: list[Path] = []
    if not dry_run:
        dest_dir.mkdir(parents=True, exist_ok=True)
    for rel in RUNTIME_FILES:
        src = REPO_ROOT / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required runtime file in repository: {src}")
        dst = dest_dir / rel
        copied.append(dst)
        if not dry_run:
            _atomic_write_text(dst, src.read_text(encoding="utf-8"))
    return copied


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    home = Path.home()
    copilot_dir = home / ".copilot"
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Install or uninstall copilot-raw-memory-mcp for GitHub Copilot.",
    )
    parser.add_argument(
        "--copy",
        action="store_true",
        help="Install a standalone copy of runtime files into ~/.copilot/raw-memory/ (or --install-dir).",
    )
    parser.add_argument(
        "--install-dir",
        type=Path,
        default=copilot_dir / "raw-memory",
        help="Destination directory for --copy mode (default: ~/.copilot/raw-memory).",
    )
    parser.add_argument(
        "--no-skill",
        action="store_true",
        help="Skip installing (or uninstalling) the companion raw-memory-recall SKILL.md.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print redacted planned actions without writing or deleting any files.",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove raw-memory from mcp-config.json (preserving sibling servers) and remove the skill.",
    )
    parser.add_argument(
        "--config-path",
        type=Path,
        default=None,
        help="Optional path to custom config.json wired into RAW_MEMORY_CONFIG.",
    )
    parser.add_argument(
        "--mcp-config",
        type=Path,
        default=copilot_dir / "mcp-config.json",
        help="Path to Copilot mcp-config.json (default: ~/.copilot/mcp-config.json).",
    )
    parser.add_argument(
        "--skill-dir",
        type=Path,
        default=copilot_dir / "skills",
        help="Base Copilot skills directory (default: ~/.copilot/skills).",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=copilot_dir / "raw-memory" / "cache",
        help="Directory for rebuildable SQLite FTS5 cache (default: ~/.copilot/raw-memory/cache).",
    )
    parser.add_argument(
        "--python",
        dest="python_exe",
        default=sys.executable,
        help="Python executable path to write into mcp-config.json (default: current interpreter).",
    )
    parser.add_argument(
        "--sources",
        default=None,
        help=(
            "Optional comma-separated local sources to wire into RAW_MEMORY_SOURCES "
            "(e.g. 'copilot-cli,opencode,vscode-copilot,codex' or 'copilot-cli,opencode:auto'). "
            "Defaults to copilot-cli only (or preserves existing RAW_MEMORY_SOURCES on upgrade)."
        ),
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT_SEC,
        help=f"Seconds to wait for canonical OS kernel config lock (default: {DEFAULT_LOCK_TIMEOUT_SEC}).",
    )
    return parser.parse_args(argv)


def run_install(args: argparse.Namespace) -> int:
    mcp_config_path = args.mcp_config.expanduser().resolve()
    skill_base = args.skill_dir.expanduser().resolve()
    skill_target = skill_base / SKILL_NAME / "SKILL.md"
    cache_dir = args.cache_dir.expanduser().resolve()
    install_dir = args.install_dir.expanduser().resolve()
    config_path = args.config_path.expanduser().resolve() if args.config_path is not None else None
    lock_timeout = max(0.05, min(60.0, float(args.lock_timeout)))
    prefix = "[dry-run] " if args.dry_run else ""

    if args.uninstall:
        if mcp_config_path.exists():
            if args.dry_run:
                data, _ = _load_mcp_config_bytes(mcp_config_path)
                if SERVER_KEY in data["mcpServers"]:
                    print(f"{prefix}Would back up {mcp_config_path} and remove '{SERVER_KEY}' from mcpServers.")
                else:
                    print(f"{prefix}'{SERVER_KEY}' not present in {mcp_config_path}; nothing to remove.")
            else:
                with _kernel_config_lock(mcp_config_path, timeout_sec=lock_timeout):
                    protected: set[str] = set()
                    try:
                        data, orig_bytes = _load_mcp_config_bytes(mcp_config_path)
                        servers = data["mcpServers"]
                        if SERVER_KEY in servers:
                            assert orig_bytes is not None
                            backup = _backup_bytes(mcp_config_path, orig_bytes)
                            protected.add(backup.name)
                            del servers[SERVER_KEY]
                            new_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
                            _atomic_write_text(
                                mcp_config_path,
                                new_text,
                                expected_orig_bytes=orig_bytes,
                                check_legacy_lock=legacy_lock_path(mcp_config_path),
                                private_mode=True,
                                verify_post_replace=True,
                            )
                            print(f"Backed up MCP config to: {backup}")
                            print(f"Removed '{SERVER_KEY}' from: {mcp_config_path}")
                        else:
                            print(f"{prefix}'{SERVER_KEY}' not present in {mcp_config_path}; nothing to remove.")
                    finally:
                        _prune_old_backups(mcp_config_path, protected_names=protected)
        else:
            print(f"{prefix}MCP config does not exist at {mcp_config_path}; nothing to remove.")

        if not args.no_skill:
            if skill_target.exists():
                if args.dry_run:
                    print(f"{prefix}Would remove skill file: {skill_target}")
                else:
                    skill_target.unlink()
                    try:
                        skill_target.parent.rmdir()
                    except OSError:
                        pass
                    print(f"Removed companion skill: {skill_target}")
            else:
                print(f"{prefix}Companion skill not present at {skill_target}.")

        print(f"Note: rebuildable cache directory (if present) was left untouched at: {cache_dir}")
        return 0

    _validate_python_executable(str(args.python_exe))

    sources_spec: str | None = None
    if args.sources is not None:
        sys.path.insert(0, str(REPO_ROOT))
        import config as cfg_mod

        try:
            cfg_mod._parse_sources_env_modes(args.sources)
        except cfg_mod.ConfigError as exc:
            raise ValueError(
                "Invalid --sources specification; expected comma-separated built-in source names "
                "with optional :enabled, :auto, or :disabled mode."
            ) from exc
        sources_spec = args.sources.strip()

    if args.copy:
        copied = _copy_runtime_files(install_dir, dry_run=args.dry_run)
        server_script = install_dir / "server.py"
        if args.dry_run:
            print(f"{prefix}Would copy {len(copied)} runtime files to {install_dir}")
        else:
            print(f"Copied {len(copied)} runtime files to: {install_dir}")
    else:
        server_script = (REPO_ROOT / "server.py").resolve()
        if not server_script.is_file():
            raise FileNotFoundError(f"server.py not found at {server_script}")

    if args.dry_run:
        existing_data, _ = _load_mcp_config_bytes(mcp_config_path)
        entry = _build_server_entry(
            python_exe=str(args.python_exe),
            server_script=server_script,
            cache_dir=cache_dir,
            config_path=config_path,
            sources_spec=sources_spec,
            existing_entry=existing_data["mcpServers"].get(SERVER_KEY),
        )
        preview = _redact_entry_for_preview(entry)
        print(f"{prefix}Would register '{SERVER_KEY}' in {mcp_config_path} (env values redacted):")
        print(json.dumps({SERVER_KEY: preview}, indent=2, ensure_ascii=False))
    else:
        with _kernel_config_lock(mcp_config_path, timeout_sec=lock_timeout):
            protected: set[str] = set()
            try:
                data, orig_bytes = _load_mcp_config_bytes(mcp_config_path)
                entry = _build_server_entry(
                    python_exe=str(args.python_exe),
                    server_script=server_script,
                    cache_dir=cache_dir,
                    config_path=config_path,
                    sources_spec=sources_spec,
                    existing_entry=data["mcpServers"].get(SERVER_KEY),
                )
                data["mcpServers"][SERVER_KEY] = entry
                new_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
                new_bytes = new_text.encode("utf-8")
                if orig_bytes is not None and orig_bytes == new_bytes:
                    if legacy_lock_path(mcp_config_path).exists():
                        raise RuntimeError(
                            f"Competing legacy lock appeared ({legacy_lock_path(mcp_config_path)}); aborting fail-closed."
                        )
                    _enforce_existing_private_file_acl(mcp_config_path)
                    print(f"'{SERVER_KEY}' is already up to date in: {mcp_config_path}")
                else:
                    if orig_bytes is not None:
                        backup = _backup_bytes(mcp_config_path, orig_bytes)
                        protected.add(backup.name)
                        print(f"Backed up existing MCP config to: {backup}")
                    _atomic_write_text(
                        mcp_config_path,
                        new_text,
                        expected_orig_bytes=orig_bytes,
                        expect_absent=(orig_bytes is None),
                        check_legacy_lock=legacy_lock_path(mcp_config_path),
                        private_mode=True,
                        verify_post_replace=True,
                    )
                    print(f"Registered '{SERVER_KEY}' in: {mcp_config_path}")
            finally:
                _prune_old_backups(mcp_config_path, protected_names=protected)

    if not args.no_skill:
        skill_src = REPO_ROOT / "skills" / SKILL_NAME / "SKILL.md"
        if not skill_src.is_file():
            raise FileNotFoundError(f"Companion skill not found at {skill_src}")
        if args.dry_run:
            print(f"{prefix}Would install companion skill to: {skill_target}")
        else:
            _atomic_write_text(skill_target, skill_src.read_text(encoding="utf-8"))
            print(f"Installed companion skill to: {skill_target}")

    if not args.dry_run:
        cache_existed = cache_dir.exists()
        cache_dir.mkdir(parents=True, exist_ok=True)
        if not cache_existed:
            _harden_posix_dir(cache_dir, 0o700)
        print(f"Cache directory ready: {cache_dir}")
        if config_path is not None and not config_path.exists():
            print(
                f"Note: RAW_MEMORY_CONFIG points to {config_path} (not created yet; "
                f"copy config.example.json there to customize settings)."
            )
        if sources_spec is None:
            detected = _detect_optional_local_sources()
            if detected:
                opt_list = ",".join(["copilot-cli", *detected])
                print(
                    f"Info: detected additional local stores ({', '.join(detected)}); "
                    f"left disabled by default. To opt in, re-run with: --sources {opt_list}"
                )
        print("\nNext steps:")
        print("  1. Restart GitHub Copilot / open a new Copilot session.")
        print("  2. Verify with the `raw_memory_stats` MCP tool.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return run_install(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
