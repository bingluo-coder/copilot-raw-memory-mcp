#!/usr/bin/env python3
"""
Single-machine read-only source adapters for copilot-raw-memory-mcp (v1.1).

Built-in adapters (pure Python 3.10+ stdlib):
  - copilot-cli     (~/.copilot/session-store.db, plus copilot-extra:<alias>)
  - opencode        (~/.local/share/opencode/opencode.db; strict table allowlist)
  - vscode-copilot  (VS Code & Insiders chatSessions/*.{json,jsonl} + emptyWindowChatSessions)
  - codex           (~/.codex/sessions/**/rollout-*.jsonl)
  - claude-code     (~/.claude/projects/**/*.jsonl)

Security & consistency invariants:
  - SQLite sources open via percent-encoded `file:...?mode=ro` + `PRAGMA query_only = ON`
    inside a single brief `BEGIN DEFERRED` snapshot (closed in finally).
  - File sources enforce no-symlink root containment (`lstat` + `O_NOFOLLOW` + `fstat`
    identity match) on one open regular-file handle, bounded by `max_session_file_mb`,
    and replay changed JSONL files from byte 0.
  - Both private-domain discovery and turn extraction for a source come from the exact
    same snapshot.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlparse

from config import SourceSpec, root_id_for_path
from sanitizer import RedactionPolicy, discover_personal_domains

MAX_PATCH_LIST_LEN = 25000


class SourceError(RuntimeError):
    """Base error for source adapter read/validation failures (always fail closed)."""


class SourceUnavailableError(SourceError):
    """Raised when an enabled/explicit or previously observed source root is missing."""


class SourceBusyError(SourceError):
    """Raised when a source DB is locked or a file is actively mutating across retries."""


class SourceReadError(SourceError):
    """Raised on unreadable files, symlink escapes, oversized files, or malformed records."""


@dataclass(frozen=True)
class SourceSession:
    source: str
    session_id: str
    item_key: str
    repository: str
    branch: str
    session_name: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class SourceTurn:
    source: str
    session_id: str
    turn_index: int
    source_turn_key: str
    user_message: str
    assistant_response: str
    timestamp: str
    timestamp_epoch: float
    timestamp_quality: str = "event"  # "event" | "file_mtime_fallback"


@dataclass(frozen=True)
class SourceItemRecord:
    source: str
    item_key: str
    root_id: str
    file_identity: str
    last_complete_offset: int
    watermark: str
    content_sha256: str
    claimed_session_id: str
    priority_key: str
    is_authoritative: bool = True


@dataclass
class SourceSnapshot:
    source: str
    available: bool
    stat_fingerprint: str
    root_availability: dict[str, bool] = field(default_factory=dict)
    sessions: list[SourceSession] = field(default_factory=list)
    turns: list[SourceTurn] = field(default_factory=list)
    items: list[SourceItemRecord] = field(default_factory=list)
    live_session_ids: set[str] = field(default_factory=set)
    live_turn_keys: set[tuple[str, int]] = field(default_factory=set)
    updated_session_ids: set[str] = field(default_factory=set)
    discovered_domains: list[str] = field(default_factory=list)
    carrier_item_keys: set[str] = field(default_factory=set)
    fetched_all: bool = False


def clean_resolved_path(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if os.name == "nt":
        s = str(resolved)
        if s.startswith("\\\\?\\"):
            resolved = Path(s[4:])
    return resolved


def sqlite_ro_uri(path: Path) -> str:
    """RFC 3986 percent-encoded SQLite read-only URI safe for '#', '?', '%', and spaces."""
    return clean_resolved_path(path).as_uri() + "?mode=ro"


def parse_timestamp_epoch(ts: str | None) -> float:
    if not ts:
        return 0.0
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(s[:19], fmt).replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return 0.0


def epoch_to_iso_utc(epoch_sec: float) -> str:
    if epoch_sec <= 0.0:
        return ""
    dt = datetime.datetime.fromtimestamp(epoch_sec, tz=datetime.timezone.utc)
    ms = dt.microsecond // 1000
    if ms:
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_ms_to_iso_and_epoch(ms_val: Any) -> tuple[str, float]:
    if isinstance(ms_val, (int, float)) and not isinstance(ms_val, bool) and ms_val > 0:
        sec = float(ms_val) / 1000.0 if ms_val > 1e11 else float(ms_val)
        return epoch_to_iso_utc(sec), sec
    if isinstance(ms_val, str) and ms_val.strip():
        ep = parse_timestamp_epoch(ms_val)
        return (ms_val.strip(), ep)
    return "", 0.0


def safe_path_basename(raw_path: str | None) -> str:
    """Extract only the sanitized final directory/workspace basename (never a full OS path)."""
    if not raw_path or not isinstance(raw_path, str):
        return ""
    s = raw_path.strip()
    if s.lower().startswith("file://"):
        parsed = urlparse(s)
        s = unquote(parsed.path or "")
    s = s.replace("\\", "/").rstrip("/")
    if not s:
        return ""
    name = s.rsplit("/", 1)[-1]
    if name.endswith(".code-workspace"):
        name = name[: -len(".code-workspace")]
    return name


def _sqlite_stat_fingerprint(db_path: Path) -> str:
    """
    O(1) SQLite change signature combining:
      - DB file (mtime_ns, size) + SQLite header bytes 24..32 (file change counter,
        page count) and 40..44 (schema cookie)
      - When -wal is non-empty: WAL (mtime_ns, size) + SHA-256 prefix over WAL
        header (bytes 0..32: checkpoint_seq, salt1, salt2), last WAL frame 24-byte
        header (cumulative checksums), and last 64 bytes of -wal.
    Catches committed in-place same-length UPDATEs even if file size & mtime are restored.
    """
    try:
        st = db_path.stat()
        db_m, db_s = st.st_mtime_ns, st.st_size
    except OSError:
        db_m, db_s = -1, -1

    db_hdr_hex = ""
    if db_s >= 44:
        try:
            with open(db_path, "rb") as fh:
                hdr = fh.read(44)
            if len(hdr) >= 44:
                db_hdr_hex = (hdr[24:32] + hdr[40:44]).hex()
        except OSError:
            db_hdr_hex = "err"

    wal = Path(str(db_path) + "-wal")
    try:
        wst = wal.stat()
        w_m, w_s = wst.st_mtime_ns, wst.st_size
    except OSError:
        w_m, w_s = -1, -1

    wal_sig = ""
    if w_s > 0:
        try:
            with open(wal, "rb") as wfh:
                wal_hdr = wfh.read(32)
                last_frame_hdr = b""
                if len(wal_hdr) >= 32:
                    page_size = int.from_bytes(wal_hdr[8:12], "big")
                    if page_size >= 512 and (page_size & (page_size - 1)) == 0:
                        frame_size = 24 + page_size
                        num_frames = (w_s - 32) // frame_size
                        if num_frames >= 1:
                            last_frame_off = 32 + (num_frames - 1) * frame_size
                            wfh.seek(last_frame_off)
                            last_frame_hdr = wfh.read(24)
                wfh.seek(max(0, w_s - 64))
                wal_tail = wfh.read(64)
            wal_sig = hashlib.sha256(wal_hdr + last_frame_hdr + wal_tail).hexdigest()[:24]
        except OSError:
            wal_sig = "err"

    return f"{db_m}:{db_s}:{db_hdr_hex}:{w_m}:{w_s}:{wal_sig}"


def _is_empty_wal_sidecar_only_change(before_fp: str, after_fp: str) -> bool:
    b_parts = before_fp.split(":")
    a_parts = after_fp.split(":")
    return (
        len(b_parts) == 6
        and len(a_parts) == 6
        and b_parts[0] == a_parts[0]
        and b_parts[1] == a_parts[1]
        and b_parts[2] == a_parts[2]
        and b_parts[4] == "-1"
        and a_parts[4] == "0"
        and a_parts[5] == ""
    )


def _post_ro_stat_fingerprint(db_path: Path, before_fp: str) -> str:
    """
    After read_snapshot() closes a read-only SQLite connection, adopt the post-close
    fingerprint ONLY when opening a WAL DB created a 0-byte empty -wal sidecar while
    DB stats and header bytes stayed identical. Never mask concurrent writes.
    """
    after_fp = _sqlite_stat_fingerprint(db_path)
    if _is_empty_wal_sidecar_only_change(before_fp, after_fp):
        return after_fp
    return before_fp


def _open_sqlite_ro(db_path: Path, busy_timeout_ms: int) -> sqlite3.Connection:
    if not db_path.exists():
        raise SourceUnavailableError("Source SQLite database does not exist")
    uri = sqlite_ro_uri(db_path)
    try:
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=max(0.05, busy_timeout_ms / 1000.0),
            isolation_level=None,
        )
    except sqlite3.OperationalError as exc:
        raise SourceBusyError(f"Unable to open read-only SQLite source ({type(exc).__name__})") from exc
    except sqlite3.DatabaseError as exc:
        raise SourceReadError(f"Source SQLite database corrupt on open ({type(exc).__name__})") from exc
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    except sqlite3.OperationalError as exc:
        conn.close()
        raise SourceBusyError(f"Source SQLite database busy ({type(exc).__name__})") from exc
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise SourceReadError(f"Source SQLite database corrupt ({type(exc).__name__})") from exc
    return conn


def _probe_sqlite_ro_accessible(db_path: Path, busy_timeout_ms: int) -> str:
    """
    Fast (<1 ms) read-only accessibility, lock, and change-counter probe for SQLite sources.
    Executes SELECT COUNT(*) FROM sqlite_master inside BEGIN DEFERRED to acquire a genuine
    SHARED lock on page 1. Compares before/after header+WAL change signatures; if any
    material change occurred mid-probe (other than 0-byte empty -wal creation), returns a
    non-matching sentinel so stat_noop is rejected and sync falls back to read_snapshot().
    """
    before_fp = _sqlite_stat_fingerprint(db_path)
    src = _open_sqlite_ro(db_path, busy_timeout_ms)
    try:
        src.execute("BEGIN DEFERRED")
        try:
            src.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            src.execute("COMMIT")
        except Exception:
            try:
                src.execute("ROLLBACK")
            except Exception:
                pass
            raise
    except sqlite3.OperationalError as exc:
        raise SourceBusyError(f"Source SQLite DB busy/unreadable on probe ({type(exc).__name__})") from exc
    except sqlite3.DatabaseError as exc:
        raise SourceReadError(f"Source SQLite DB corrupt on probe ({type(exc).__name__})") from exc
    finally:
        src.close()

    after_fp = _sqlite_stat_fingerprint(db_path)
    if after_fp == before_fp or _is_empty_wal_sidecar_only_change(before_fp, after_fp):
        return after_fp
    # Material DB/WAL mutation occurred mid-probe: reject stat_noop and force full/delta snapshot
    return f"mutated:{after_fp}"


def _probe_verified_file_accessible(
    root_real: Path,
    rel_parts: Sequence[str],
    expected_lstat: os.stat_result,
    max_bytes: int,
) -> bool:
    """
    Fast (<0.1 ms) open-handle accessibility, byte-range read-lock, and no-symlink
    containment check without reading full file contents:
      - Verifies no symlink components + O_NOFOLLOW open + S_ISREG + size <= max_bytes.
      - Verifies opened fstat(fd) matches enumerated (st_dev, st_ino, st_size, st_mtime_ns).
      - Reads 1 byte (when st_size > 0) to detect Windows byte-range / read locks.
    Returns True if handle matched and remained stable, False if file mutated mid-probe
    (caller rejects stat_noop and falls back to read_snapshot).
    """
    candidate, lst = _verify_no_symlink_components(root_real, rel_parts)
    if not stat.S_ISREG(lst.st_mode):
        raise SourceReadError("Allowlisted source entry is not a regular file")
    if lst.st_size > max_bytes:
        raise SourceReadError("Session file exceeds max_session_file_mb limit")
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(candidate), flags)
    except OSError as exc:
        raise SourceReadError(f"Failed to open source file on probe ({type(exc).__name__})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SourceReadError("Opened source handle is not a regular file")
        if st.st_size > max_bytes:
            raise SourceReadError("Session file exceeds max_session_file_mb limit")
        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != (
            expected_lstat.st_dev,
            expected_lstat.st_ino,
            expected_lstat.st_size,
            expected_lstat.st_mtime_ns,
        ):
            return False
        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != (
            lst.st_dev,
            lst.st_ino,
            lst.st_size,
            lst.st_mtime_ns,
        ):
            return False
        if st.st_size > 0:
            try:
                sample = os.read(fd, 1)
            except OSError as exc:
                raise SourceReadError(f"Source file read-locked on probe ({type(exc).__name__})") from exc
            if len(sample) != 1:
                return False
        st2 = os.fstat(fd)
        if (st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns) != (
            st.st_dev,
            st.st_ino,
            st.st_size,
            st.st_mtime_ns,
        ):
            return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return True


def _verify_no_symlink_components(root_real: Path, rel_parts: Sequence[str]) -> tuple[Path, os.stat_result]:
    """
    Verify no component beneath root_real is a symlink and target remains inside root_real.
    Returns (candidate_path, leaf_lstat).
    """
    cur = root_real
    leaf_lstat: os.stat_result | None = None
    for part in rel_parts:
        if part in ("", ".", ".."):
            raise SourceReadError("Invalid relative path component under source root")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise SourceReadError(f"Failed to stat path under source root ({type(exc).__name__})") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SourceReadError("Symlink component rejected under allowlisted source root")
        leaf_lstat = st
    assert leaf_lstat is not None
    try:
        resolved = clean_resolved_path(cur)
    except OSError as exc:
        raise SourceReadError(f"Failed to resolve path under source root ({type(exc).__name__})") from exc
    if not resolved.is_relative_to(root_real):
        raise SourceReadError("Resolved file escapes allowlisted source root")
    return cur, leaf_lstat


def _read_verified_file(
    root_real: Path,
    rel_parts: Sequence[str],
    max_bytes: int,
) -> tuple[bytes, str, float]:
    """
    Open one verified regular-file handle beneath root_real (rejecting symlinks via
    lstat + O_NOFOLLOW + fstat identity check), read bounded bytes, and confirm
    file stability before/after read. Returns (raw_bytes, file_identity, mtime_epoch).
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    for _attempt in range(3):
        candidate, lst_before = _verify_no_symlink_components(root_real, rel_parts)
        if not stat.S_ISREG(lst_before.st_mode):
            raise SourceReadError("Allowlisted source entry is not a regular file")
        if lst_before.st_size > max_bytes:
            raise SourceReadError("Session file exceeds max_session_file_mb limit")

        try:
            fd = os.open(str(candidate), flags)
        except OSError as exc:
            raise SourceReadError(f"Failed to open source file ({type(exc).__name__})") from exc

        try:
            st1 = os.fstat(fd)
            if not stat.S_ISREG(st1.st_mode):
                raise SourceReadError("Opened source handle is not a regular file")
            if (st1.st_dev, st1.st_ino) != (lst_before.st_dev, lst_before.st_ino):
                continue
            if st1.st_size > max_bytes:
                raise SourceReadError("Session file exceeds max_session_file_mb limit")

            chunks: list[bytes] = []
            total = 0
            with os.fdopen(fd, "rb", closefd=False) as fh:
                while True:
                    block = fh.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        raise SourceReadError("Session file grew beyond max_session_file_mb during read")
                    chunks.append(block)

            st2 = os.fstat(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        try:
            lst_after = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISLNK(lst_after.st_mode):
            raise SourceReadError("Path became symlink during read")
        if (
            (st1.st_dev, st1.st_ino) == (st2.st_dev, st2.st_ino) == (lst_after.st_dev, lst_after.st_ino)
            and (st1.st_mtime_ns, st1.st_size) == (st2.st_mtime_ns, st2.st_size) == (lst_after.st_mtime_ns, lst_after.st_size)
        ):
            raw = b"".join(chunks)
            file_id = f"{st2.st_dev}:{st2.st_ino}:{st2.st_mtime_ns}:{st2.st_size}"
            return raw, file_id, st2.st_mtime_ns / 1e9

    raise SourceBusyError("Source file mutated concurrently across read retries")


def _file_item_key(root_id: str, rel_parts: Sequence[str]) -> str:
    rel_posix = "/".join(rel_parts)
    return hashlib.sha256(f"{root_id}:{rel_posix}".encode("utf-8")).hexdigest()


def _dir_entries_safe(dir_path: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(dir_path) as it:
            return sorted(list(it), key=lambda e: e.name)
    except OSError as exc:
        raise SourceReadError(f"Directory enumeration failed ({type(exc).__name__})") from exc


def _check_root_directory_access(
    root: Path,
    *,
    spec: SourceSpec,
    observed_ever: bool,
) -> tuple[bool, Path | None]:
    """
    Validate directory root existence against mode/path_origin/observed_ever rules:
      - Absent never-observed default 'auto' root -> (False, None)
      - Missing 'enabled' or explicit root -> raise SourceUnavailableError
      - Missing previously observed root -> raise SourceUnavailableError
      - Non-directory or unreadable root -> raise SourceReadError
    """
    try:
        exists = root.exists()
    except OSError as exc:
        raise SourceReadError(f"Unable to stat source root ({type(exc).__name__})") from exc
    if not exists:
        if spec.mode == "auto" and spec.path_origin == "default" and not observed_ever:
            return False, None
        raise SourceUnavailableError(f"Required source root for '{spec.name}' does not exist")
    if not root.is_dir():
        raise SourceReadError(f"Source root for '{spec.name}' is not a directory")
    try:
        root_real = clean_resolved_path(root)
    except OSError as exc:
        raise SourceReadError(f"Unable to resolve source root ({type(exc).__name__})") from exc
    return True, root_real


def _check_root_file_access(
    root: Path,
    *,
    spec: SourceSpec,
    observed_ever: bool,
) -> bool:
    try:
        exists = root.exists()
    except OSError as exc:
        raise SourceReadError(f"Unable to stat source DB ({type(exc).__name__})") from exc
    if not exists:
        if spec.mode == "auto" and spec.path_origin == "default" and not observed_ever:
            return False
        raise SourceUnavailableError(f"Required source DB for '{spec.name}' does not exist")
    if not root.is_file():
        raise SourceReadError(f"Source DB path for '{spec.name}' is not a regular file")
    return True


def _session_domains(
    session: SourceSession,
    turns: Sequence[SourceTurn],
    policy: RedactionPolicy,
) -> list[str]:
    if not policy.lab_domain_marker:
        return []
    texts: list[str] = [session.repository, session.branch, session.session_name]
    for t in turns:
        if t.user_message:
            texts.append(t.user_message)
        if t.assistant_response:
            texts.append(t.assistant_response)
    return discover_personal_domains(texts, policy=policy)


# =====================================================================
# Adapter 1: Copilot CLI / App (session-store.db)
# =====================================================================


class CopilotCliAdapter:
    def __init__(self, spec: SourceSpec, *, busy_timeout_ms: int = 2000) -> None:
        self.spec = spec
        self.name = spec.name
        self.db_path = spec.configured_roots[0]
        self.busy_timeout_ms = int(busy_timeout_ms)

    def stat_fingerprint(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.db_path)
        avail = _check_root_file_access(self.db_path, spec=self.spec, observed_ever=bool(observed_roots.get(rid, False)))
        if not avail:
            return False, "not_present", {rid: False}
        return True, _sqlite_stat_fingerprint(self.db_path), {rid: True}

    def probe_accessible(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.db_path)
        avail = _check_root_file_access(self.db_path, spec=self.spec, observed_ever=bool(observed_roots.get(rid, False)))
        if not avail:
            return False, "not_present", {rid: False}
        fp = _probe_sqlite_ro_accessible(self.db_path, self.busy_timeout_ms)
        return True, fp, {rid: True}

    def _discover_domains_on_conn(
        self,
        src: sqlite3.Connection,
        policy: RedactionPolicy,
        item_keys: Sequence[str] | None = None,
    ) -> tuple[list[str], set[str]]:
        marker = policy.lab_domain_marker
        if not marker:
            return [], set()
        like_pat = f"%{marker}%"
        by_sess: dict[str, list[str]] = {}
        if item_keys is not None:
            keys = list(dict.fromkeys(item_keys))
            if not keys:
                return [], set()
            for i in range(0, len(keys), 500):
                batch = keys[i : i + 500]
                ph = ",".join("?" for _ in batch)
                for r in src.execute(
                    f"SELECT id, repository, branch, summary FROM sessions WHERE id IN ({ph})",
                    batch,
                ).fetchall():
                    buf = by_sess.setdefault(r["id"], [])
                    for col in ("repository", "branch", "summary"):
                        if r[col]:
                            buf.append(r[col])
                for r in src.execute(
                    f"SELECT session_id, user_message, assistant_response FROM turns WHERE session_id IN ({ph})",
                    batch,
                ).fetchall():
                    buf = by_sess.setdefault(r["session_id"], [])
                    if r["user_message"]:
                        buf.append(r["user_message"])
                    if r["assistant_response"]:
                        buf.append(r["assistant_response"])
        else:
            for r in src.execute(
                "SELECT id, repository, branch, summary FROM sessions "
                "WHERE (repository IS NOT NULL AND repository LIKE ?) "
                "   OR (branch IS NOT NULL AND branch LIKE ?) "
                "   OR (summary IS NOT NULL AND summary LIKE ?)",
                (like_pat, like_pat, like_pat),
            ).fetchall():
                buf = by_sess.setdefault(r["id"], [])
                for col in ("repository", "branch", "summary"):
                    if r[col]:
                        buf.append(r[col])
            for r in src.execute(
                "SELECT session_id, user_message, assistant_response FROM turns "
                "WHERE (user_message IS NOT NULL AND user_message LIKE ?) "
                "   OR (assistant_response IS NOT NULL AND assistant_response LIKE ?)",
                (like_pat, like_pat),
            ).fetchall():
                buf = by_sess.setdefault(r["session_id"], [])
                if r["user_message"]:
                    buf.append(r["user_message"])
                if r["assistant_response"]:
                    buf.append(r["assistant_response"])

        all_doms: set[str] = set()
        carriers: set[str] = set()
        for sid, texts in by_sess.items():
            found = discover_personal_domains(texts, policy=policy)
            if found:
                all_doms.update(found)
                carriers.add(sid)
        return sorted(all_doms, key=lambda d: (-len(d), d)), carriers

    def discover_domains_for_items(
        self,
        policy: RedactionPolicy,
        item_keys: Sequence[str],
    ) -> list[str]:
        if not item_keys or not policy.lab_domain_marker:
            return []
        src = _open_sqlite_ro(self.db_path, self.busy_timeout_ms)
        try:
            src.execute("BEGIN DEFERRED")
            try:
                doms, _ = self._discover_domains_on_conn(src, policy, item_keys=item_keys)
                src.execute("COMMIT")
                return doms
            except Exception:
                try:
                    src.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        except sqlite3.OperationalError as exc:
            raise SourceBusyError(f"Source DB busy during domain hydration ({type(exc).__name__})") from exc
        except sqlite3.DatabaseError as exc:
            raise SourceReadError(f"Source DB corrupt during domain hydration ({type(exc).__name__})") from exc
        finally:
            src.close()

    def read_snapshot(
        self,
        *,
        existing_sessions: Mapping[str, str],
        existing_turns: Mapping[tuple[str, int], tuple[str, int, int, int, str]],
        existing_items: Mapping[str, tuple[str, str, int, str, str]],
        observed_roots: Mapping[str, bool],
        force_full: bool,
        policy: RedactionPolicy,
    ) -> SourceSnapshot:
        del existing_items
        rid = root_id_for_path(self.db_path)
        avail, fp, root_av = self.stat_fingerprint(observed_roots)
        if not avail:
            return SourceSnapshot(source=self.name, available=False, stat_fingerprint=fp, root_availability=root_av)

        src = _open_sqlite_ro(self.db_path, self.busy_timeout_ms)
        try:
            src.execute("BEGIN DEFERRED")
            try:
                doms, carriers = self._discover_domains_on_conn(src, policy, item_keys=None)
                sess_rows = src.execute(
                    "SELECT id, repository, branch, summary, created_at, updated_at FROM sessions"
                ).fetchall()
                sessions: list[SourceSession] = []
                live_sids: set[str] = set()
                changed_sids: set[str] = set()
                items: list[SourceItemRecord] = []

                for r in sess_rows:
                    sid = str(r["id"])
                    upd = r["updated_at"] or ""
                    live_sids.add(sid)
                    if existing_sessions.get(sid) != upd:
                        changed_sids.add(sid)
                    sessions.append(
                        SourceSession(
                            source=self.name,
                            session_id=sid,
                            item_key=sid,
                            repository=r["repository"] or "",
                            branch=r["branch"] or "",
                            session_name=r["summary"] or "",
                            created_at=r["created_at"] or "",
                            updated_at=upd,
                        )
                    )
                    items.append(
                        SourceItemRecord(
                            source=self.name,
                            item_key=sid,
                            root_id=rid,
                            file_identity=fp,
                            last_complete_offset=0,
                            watermark=upd,
                            content_sha256="",
                            claimed_session_id=sid,
                            priority_key=sid,
                            is_authoritative=True,
                        )
                    )

                manifest_rows = src.execute(
                    """
                    SELECT session_id, turn_index, id, COALESCE(timestamp, '') AS ts,
                           length(COALESCE(user_message, '')) AS u_len,
                           length(COALESCE(assistant_response, '')) AS a_len
                    FROM turns
                    """
                ).fetchall()
                live_turn_keys: set[tuple[str, int]] = set()
                delta_turn_ids: list[int] = []
                for mr in manifest_rows:
                    key = (str(mr["session_id"]), int(mr["turn_index"]))
                    live_turn_keys.add(key)
                    if force_full:
                        continue
                    prev = existing_turns.get(key)
                    if prev is None:
                        delta_turn_ids.append(int(mr["id"]))
                    else:
                        _sha, prev_ulen, prev_alen, prev_has_a, prev_ts = prev
                        if (
                            key[0] in changed_sids
                            or prev_has_a == 0
                            or int(mr["u_len"]) != prev_ulen
                            or int(mr["a_len"]) != prev_alen
                            or (mr["ts"] or "") != prev_ts
                        ):
                            delta_turn_ids.append(int(mr["id"]))

                turns: list[SourceTurn] = []
                if force_full:
                    raw_turns = src.execute(
                        "SELECT id, session_id, turn_index, COALESCE(user_message, '') AS user_message, "
                        "COALESCE(assistant_response, '') AS assistant_response, COALESCE(timestamp, '') AS timestamp "
                        "FROM turns ORDER BY id ASC"
                    ).fetchall()
                else:
                    raw_turns = []
                    for i in range(0, len(delta_turn_ids), 500):
                        batch = delta_turn_ids[i : i + 500]
                        ph = ",".join("?" for _ in batch)
                        raw_turns.extend(
                            src.execute(
                                f"SELECT id, session_id, turn_index, COALESCE(user_message, '') AS user_message, "
                                f"COALESCE(assistant_response, '') AS assistant_response, COALESCE(timestamp, '') AS timestamp "
                                f"FROM turns WHERE id IN ({ph}) ORDER BY id ASC",
                                batch,
                            ).fetchall()
                        )

                updated_sids = set(changed_sids)
                for tr in raw_turns:
                    ts = tr["timestamp"] or ""
                    sid = str(tr["session_id"])
                    updated_sids.add(sid)
                    turns.append(
                        SourceTurn(
                            source=self.name,
                            session_id=sid,
                            turn_index=int(tr["turn_index"]),
                            source_turn_key=str(tr["id"]),
                            user_message=tr["user_message"] or "",
                            assistant_response=tr["assistant_response"] or "",
                            timestamp=ts,
                            timestamp_epoch=parse_timestamp_epoch(ts),
                            timestamp_quality="event" if ts else "file_mtime_fallback",
                        )
                    )

                src.execute("COMMIT")
            except Exception:
                try:
                    src.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        except sqlite3.OperationalError as exc:
            raise SourceBusyError(f"Copilot source DB read error ({type(exc).__name__})") from exc
        except sqlite3.DatabaseError as exc:
            raise SourceReadError(f"Copilot source DB corrupt ({type(exc).__name__})") from exc
        finally:
            src.close()

        fp = _post_ro_stat_fingerprint(self.db_path, fp)
        return SourceSnapshot(
            source=self.name,
            available=True,
            stat_fingerprint=fp,
            root_availability=root_av,
            sessions=sessions,
            turns=turns,
            items=items,
            live_session_ids=live_sids,
            live_turn_keys=live_turn_keys,
            updated_session_ids=updated_sids,
            discovered_domains=doms,
            carrier_item_keys=carriers,
            fetched_all=force_full,
        )


# =====================================================================
# Adapter 2: OpenCode (opencode.db — strict table allowlist)
# =====================================================================


class OpenCodeAdapter:
    """
    Strictly allowlisted read-only adapter for OpenCode SQLite DB:
      Reads ONLY: session, project, workspace, message, part.
      NEVER queries: account, control_account, credential, session_share, event, session_message.
    """

    IGNORED_PART_TYPES = frozenset({
        "tool", "step-start", "step-finish", "file", "patch", "agent",
        "subtask", "snapshot", "compaction", "retry", "tool-invocation",
        "tool-result", "source-url",
    })

    def __init__(self, spec: SourceSpec, *, busy_timeout_ms: int = 2000) -> None:
        self.spec = spec
        self.name = spec.name
        self.db_path = spec.configured_roots[0]
        self.busy_timeout_ms = int(busy_timeout_ms)
        self.include_reasoning = bool(spec.include_reasoning)
        self.include_synthetic = bool(spec.include_synthetic)

    def _retained_part_types(self) -> frozenset[str]:
        return frozenset({"text", "reasoning"}) if self.include_reasoning else frozenset({"text"})

    def _parse_part_text(self, raw_json: str) -> tuple[str | None, str | None]:
        """
        Variant-first JSON validation for OpenCode part.data.
        Returns (part_type, text) if retained, or (None, None) if valid non-conversational / excluded.
        Raises SourceReadError on malformed JSON or malformed retained text/reasoning variant.
        """
        try:
            obj = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise SourceReadError(f"Malformed OpenCode part JSON ({type(exc).__name__})") from exc
        if not isinstance(obj, dict):
            raise SourceReadError("OpenCode part JSON must be an object")
        ptype = obj.get("type")
        if not isinstance(ptype, str) or not ptype:
            raise SourceReadError("OpenCode part missing valid 'type'")

        retained = self._retained_part_types()
        if ptype not in retained:
            # Valid non-conversational variant (tool, step-start, reasoning when disabled, etc.)
            return None, None

        if obj.get("ignored") is True:
            return None, None
        if obj.get("synthetic") is True and not self.include_synthetic:
            return None, None
        txt = obj.get("text")
        if not isinstance(txt, str):
            raise SourceReadError(f"Retained OpenCode part '{ptype}' missing string 'text'")
        return ptype, txt

    @staticmethod
    def _parse_message_meta(raw_json: str) -> tuple[str | None, str | None]:
        """Variant-first JSON validation for OpenCode message.data. Returns (role, parent_id)."""
        try:
            obj = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise SourceReadError(f"Malformed OpenCode message JSON ({type(exc).__name__})") from exc
        if not isinstance(obj, dict):
            raise SourceReadError("OpenCode message JSON must be an object")
        role = obj.get("role")
        if not isinstance(role, str) or not role:
            raise SourceReadError("OpenCode message missing string 'role'")
        if role not in ("user", "assistant"):
            return None, None
        parent_id = obj.get("parentID")
        if parent_id is not None and not isinstance(parent_id, str):
            raise SourceReadError("OpenCode message 'parentID' must be string or null")
        return role, parent_id

    def stat_fingerprint(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.db_path)
        avail = _check_root_file_access(self.db_path, spec=self.spec, observed_ever=bool(observed_roots.get(rid, False)))
        if not avail:
            return False, "not_present", {rid: False}
        return True, _sqlite_stat_fingerprint(self.db_path), {rid: True}

    def probe_accessible(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.db_path)
        avail = _check_root_file_access(self.db_path, spec=self.spec, observed_ever=bool(observed_roots.get(rid, False)))
        if not avail:
            return False, "not_present", {rid: False}
        fp = _probe_sqlite_ro_accessible(self.db_path, self.busy_timeout_ms)
        return True, fp, {rid: True}

    def _discover_domains_on_conn(
        self,
        src: sqlite3.Connection,
        policy: RedactionPolicy,
        item_keys: Sequence[str] | None = None,
    ) -> tuple[list[str], set[str]]:
        """
        Full-snapshot marker discovery across ALL eligible OpenCode fields inside the
        active BEGIN DEFERRED snapshot (catches in-place part.data edits even without
        time_updated changes).
        """
        marker = policy.lab_domain_marker
        if not marker:
            return [], set()
        like_pat = f"%{marker}%"
        by_sess: dict[str, list[str]] = {}

        if item_keys is not None:
            keys = list(dict.fromkeys(item_keys))
            if not keys:
                return [], set()
            for i in range(0, len(keys), 500):
                batch = keys[i : i + 500]
                ph = ",".join("?" for _ in batch)
                for r in src.execute(
                    f"""
                    SELECT s.id, s.title, s.directory, p.name AS proj_name, p.worktree, w.branch, w.name AS ws_name
                    FROM session s
                    LEFT JOIN project p ON p.id = s.project_id
                    LEFT JOIN workspace w ON w.id = s.workspace_id
                    WHERE s.id IN ({ph})
                    """,
                    batch,
                ).fetchall():
                    buf = by_sess.setdefault(str(r["id"]), [])
                    for col in ("title", "directory", "proj_name", "worktree", "branch", "ws_name"):
                        if r[col]:
                            buf.append(str(r[col]))
                for r in src.execute(
                    f"SELECT session_id, data FROM part WHERE session_id IN ({ph}) AND data LIKE ?",
                    [*batch, like_pat],
                ).fetchall():
                    ptype, txt = self._parse_part_text(r["data"])
                    if ptype is not None and txt:
                        by_sess.setdefault(str(r["session_id"]), []).append(txt)
        else:
            for r in src.execute(
                """
                SELECT s.id, s.title, s.directory, p.name AS proj_name, p.worktree, w.branch, w.name AS ws_name
                FROM session s
                LEFT JOIN project p ON p.id = s.project_id
                LEFT JOIN workspace w ON w.id = s.workspace_id
                WHERE (s.title IS NOT NULL AND s.title LIKE ?)
                   OR (s.directory IS NOT NULL AND s.directory LIKE ?)
                   OR (p.name IS NOT NULL AND p.name LIKE ?)
                   OR (p.worktree IS NOT NULL AND p.worktree LIKE ?)
                   OR (w.branch IS NOT NULL AND w.branch LIKE ?)
                   OR (w.name IS NOT NULL AND w.name LIKE ?)
                """,
                (like_pat, like_pat, like_pat, like_pat, like_pat, like_pat),
            ).fetchall():
                buf = by_sess.setdefault(str(r["id"]), [])
                for col in ("title", "directory", "proj_name", "worktree", "branch", "ws_name"):
                    if r[col]:
                        buf.append(str(r[col]))
            for r in src.execute(
                "SELECT session_id, data FROM part WHERE data LIKE ?",
                (like_pat,),
            ).fetchall():
                ptype, txt = self._parse_part_text(r["data"])
                if ptype is not None and txt:
                    by_sess.setdefault(str(r["session_id"]), []).append(txt)

        all_doms: set[str] = set()
        carriers: set[str] = set()
        for sid, texts in by_sess.items():
            found = discover_personal_domains(texts, policy=policy)
            if found:
                all_doms.update(found)
                carriers.add(sid)
        return sorted(all_doms, key=lambda d: (-len(d), d)), carriers

    def discover_domains_for_items(
        self,
        policy: RedactionPolicy,
        item_keys: Sequence[str],
    ) -> list[str]:
        if not item_keys or not policy.lab_domain_marker:
            return []
        src = _open_sqlite_ro(self.db_path, self.busy_timeout_ms)
        try:
            src.execute("BEGIN DEFERRED")
            try:
                doms, _ = self._discover_domains_on_conn(src, policy, item_keys=item_keys)
                src.execute("COMMIT")
                return doms
            except Exception:
                try:
                    src.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        except sqlite3.OperationalError as exc:
            raise SourceBusyError(f"OpenCode DB busy during domain hydration ({type(exc).__name__})") from exc
        except sqlite3.DatabaseError as exc:
            raise SourceReadError(f"OpenCode DB corrupt during domain hydration ({type(exc).__name__})") from exc
        finally:
            src.close()

    def _group_session_turns(
        self,
        session_id: str,
        msg_rows: Sequence[sqlite3.Row],
        parts_by_msg: Mapping[str, list[tuple[str, str]]],
    ) -> list[SourceTurn]:
        """
        Build cycle-safe parentID graph:
          - Each 'user' message opens a turn (user-only / aborted turns preserved).
          - Each 'assistant' message resolves parentID upward with cycle guard to a 'user' ancestor.
          - Dangling, missing, or cyclic assistant messages become standalone orphan turns
            (never falsely attributed onto an unrelated preceding user turn).
        """
        parsed_msgs: list[dict[str, Any]] = []
        msg_by_id: dict[str, dict[str, Any]] = {}
        for r in msg_rows:
            mid = str(r["id"])
            role, parent_id = self._parse_message_meta(r["data"])
            if role is None:
                continue
            ts_iso, ts_ep = epoch_ms_to_iso_and_epoch(r["time_created"])
            p_items = parts_by_msg.get(mid, [])
            chunks: list[str] = []
            for ptype, txt in p_items:
                s = txt.strip()
                if not s:
                    continue
                if ptype == "reasoning":
                    chunks.append(f"[reasoning]\n{s}")
                else:
                    chunks.append(s)
            entry = {
                "id": mid,
                "role": role,
                "parent_id": parent_id,
                "ts_iso": ts_iso,
                "ts_ep": ts_ep,
                "text": "\n\n".join(chunks),
            }
            parsed_msgs.append(entry)
            msg_by_id[mid] = entry

        # Resolve user ancestors with cycle detection
        user_turns: dict[str, dict[str, Any]] = {}
        ordered_turn_records: list[dict[str, Any]] = []

        for m in parsed_msgs:
            if m["role"] == "user":
                rec = {
                    "key": m["id"],
                    "ts_iso": m["ts_iso"],
                    "ts_ep": m["ts_ep"],
                    "user_text": m["text"],
                    "asst_parts": [],
                }
                user_turns[m["id"]] = rec
                ordered_turn_records.append(rec)

        for m in parsed_msgs:
            if m["role"] != "assistant":
                continue
            if not m["text"]:
                continue
            # Follow parentID chain with cycle detection
            cur_pid = m["parent_id"]
            visited: set[str] = {m["id"]}
            user_ancestor: str | None = None
            while cur_pid and cur_pid not in visited:
                visited.add(cur_pid)
                parent_msg = msg_by_id.get(cur_pid)
                if parent_msg is None:
                    break
                if parent_msg["role"] == "user":
                    user_ancestor = parent_msg["id"]
                    break
                cur_pid = parent_msg["parent_id"]

            if user_ancestor is not None and user_ancestor in user_turns:
                user_turns[user_ancestor]["asst_parts"].append(m["text"])
            else:
                # Dangling / cyclic / missing parentID -> standalone orphan turn (honest provenance)
                ordered_turn_records.append({
                    "key": m["id"],
                    "ts_iso": m["ts_iso"],
                    "ts_ep": m["ts_ep"],
                    "user_text": "",
                    "asst_parts": [m["text"]],
                })

        ordered_turn_records.sort(key=lambda r: (r["ts_ep"], r["key"]))

        turns: list[SourceTurn] = []
        tidx = 0
        for rec in ordered_turn_records:
            u_txt = rec["user_text"]
            a_txt = "\n\n".join(rec["asst_parts"])
            if not u_txt and not a_txt:
                continue
            turns.append(
                SourceTurn(
                    source=self.name,
                    session_id=session_id,
                    turn_index=tidx,
                    source_turn_key=rec["key"],
                    user_message=u_txt,
                    assistant_response=a_txt,
                    timestamp=rec["ts_iso"],
                    timestamp_epoch=rec["ts_ep"],
                    timestamp_quality="event" if rec["ts_iso"] else "file_mtime_fallback",
                )
            )
            tidx += 1
        return turns

    def read_snapshot(
        self,
        *,
        existing_sessions: Mapping[str, str],
        existing_turns: Mapping[tuple[str, int], tuple[str, int, int, int, str]],
        existing_items: Mapping[str, tuple[str, str, int, str, str]],
        observed_roots: Mapping[str, bool],
        force_full: bool,
        policy: RedactionPolicy,
    ) -> SourceSnapshot:
        del existing_sessions
        rid = root_id_for_path(self.db_path)
        avail, fp, root_av = self.stat_fingerprint(observed_roots)
        if not avail:
            return SourceSnapshot(source=self.name, available=False, stat_fingerprint=fp, root_availability=root_av)

        src = _open_sqlite_ro(self.db_path, self.busy_timeout_ms)
        try:
            src.execute("BEGIN DEFERRED")
            try:
                # 1. Full-snapshot marker discovery (independent of delta watermark!)
                doms, carriers = self._discover_domains_on_conn(src, policy, item_keys=None)

                # 2. Session metadata (ONLY allowlisted tables: session, project, workspace)
                sess_rows = src.execute(
                    """
                    SELECT s.id, s.title, s.directory, s.time_created, s.time_updated,
                           p.name AS proj_name, p.worktree AS proj_worktree,
                           w.branch AS ws_branch
                    FROM session s
                    LEFT JOIN project p ON p.id = s.project_id
                    LEFT JOIN workspace w ON w.id = s.workspace_id
                    """
                ).fetchall()

                # 3. Complete (session_id, id, time_updated) manifests for message & part
                msg_manifest: dict[str, list[str]] = {}
                for mr in src.execute(
                    "SELECT session_id, id, time_updated FROM message ORDER BY session_id, time_created, id"
                ).fetchall():
                    msg_manifest.setdefault(str(mr["session_id"]), []).append(f"{mr['id']}:{mr['time_updated']}")

                part_manifest: dict[str, list[str]] = {}
                for pr in src.execute(
                    "SELECT session_id, id, time_updated FROM part ORDER BY session_id, id"
                ).fetchall():
                    part_manifest.setdefault(str(pr["session_id"]), []).append(f"{pr['id']}:{pr['time_updated']}")

                sessions: list[SourceSession] = []
                items: list[SourceItemRecord] = []
                live_sids: set[str] = set()
                changed_sids: list[str] = []

                for r in sess_rows:
                    sid = str(r["id"])
                    live_sids.add(sid)
                    created_iso, _ = epoch_ms_to_iso_and_epoch(r["time_created"])
                    updated_iso, _ = epoch_ms_to_iso_and_epoch(r["time_updated"])
                    repo_name = (r["proj_name"] or "").strip() or safe_path_basename(r["proj_worktree"]) or safe_path_basename(r["directory"])
                    branch = (r["ws_branch"] or "").strip()
                    title = r["title"] or ""

                    wm_h = hashlib.sha256()
                    wm_h.update(f"{title}\x00{repo_name}\x00{branch}\x00{r['time_updated']}\x00".encode("utf-8", errors="replace"))
                    wm_h.update("\n".join(msg_manifest.get(sid, ())).encode("utf-8"))
                    wm_h.update(b"\x01")
                    wm_h.update("\n".join(part_manifest.get(sid, ())).encode("utf-8"))
                    watermark = wm_h.hexdigest()

                    prev_item = existing_items.get(sid)
                    if force_full or prev_item is None or prev_item[3] != watermark:
                        changed_sids.append(sid)

                    sessions.append(
                        SourceSession(
                            source=self.name,
                            session_id=sid,
                            item_key=sid,
                            repository=repo_name,
                            branch=branch,
                            session_name=title,
                            created_at=created_iso,
                            updated_at=updated_iso,
                        )
                    )
                    items.append(
                        SourceItemRecord(
                            source=self.name,
                            item_key=sid,
                            root_id=rid,
                            file_identity=fp,
                            last_complete_offset=0,
                            watermark=watermark,
                            content_sha256="",
                            claimed_session_id=sid,
                            priority_key=sid,
                            is_authoritative=True,
                        )
                    )

                # 4. Fetch message & part data ONLY for changed sessions (or all on force_full)
                turns: list[SourceTurn] = []
                changed_set = set(changed_sids)
                if changed_sids:
                    msgs_by_sess: dict[str, list[sqlite3.Row]] = {}
                    parts_by_msg: dict[str, list[tuple[str, str]]] = {}
                    for i in range(0, len(changed_sids), 400):
                        batch = changed_sids[i : i + 400]
                        ph = ",".join("?" for _ in batch)
                        for mr in src.execute(
                            f"SELECT id, session_id, time_created, data FROM message "
                            f"WHERE session_id IN ({ph}) ORDER BY session_id, time_created ASC, id ASC",
                            batch,
                        ).fetchall():
                            msgs_by_sess.setdefault(str(mr["session_id"]), []).append(mr)
                        for pr in src.execute(
                            f"SELECT id, message_id, time_created, data FROM part "
                            f"WHERE session_id IN ({ph}) ORDER BY message_id, time_created ASC, id ASC",
                            batch,
                        ).fetchall():
                            ptype, txt = self._parse_part_text(pr["data"])
                            if ptype is not None and txt is not None:
                                parts_by_msg.setdefault(str(pr["message_id"]), []).append((ptype, txt))

                    for sid in changed_sids:
                        turns.extend(self._group_session_turns(sid, msgs_by_sess.get(sid, ()), parts_by_msg))

                # Build live_turn_keys: unchanged sessions keep existing keys; changed sessions use newly extracted keys
                live_turn_keys: set[tuple[str, int]] = set()
                for key in existing_turns:
                    if key[0] in live_sids and key[0] not in changed_set:
                        live_turn_keys.add(key)
                for t in turns:
                    live_turn_keys.add((t.session_id, t.turn_index))

                src.execute("COMMIT")
            except Exception:
                try:
                    src.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        except SourceError:
            raise
        except sqlite3.OperationalError as exc:
            raise SourceBusyError(f"OpenCode DB read error ({type(exc).__name__})") from exc
        except sqlite3.DatabaseError as exc:
            raise SourceReadError(f"OpenCode DB corrupt ({type(exc).__name__})") from exc
        finally:
            src.close()

        fp = _post_ro_stat_fingerprint(self.db_path, fp)
        return SourceSnapshot(
            source=self.name,
            available=True,
            stat_fingerprint=fp,
            root_availability=root_av,
            sessions=sessions,
            turns=turns,
            items=items,
            live_session_ids=live_sids,
            live_turn_keys=live_turn_keys,
            updated_session_ids=changed_set,
            discovered_domains=doms,
            carrier_item_keys=carriers,
            fetched_all=force_full,
        )


# =====================================================================
# Adapter 3: VS Code & Insiders Copilot Chat (.json + .jsonl mutation log)
# =====================================================================


def _apply_vscode_patch(state: dict[str, Any], rec: dict[str, Any]) -> None:
    """Apply VS Code objectMutationLog kind=1 (set), kind=2 (array splice/truncate/append), kind=3 (delete)."""
    kind = rec.get("kind")
    k_path = rec.get("k")
    if not isinstance(k_path, list) or not k_path:
        raise SourceReadError("VS Code JSONL patch missing non-empty 'k' path")

    # Traverse strictly along existing intermediate containers (never silently invent dicts!)
    cur: Any = state
    for seg in k_path[:-1]:
        if isinstance(cur, dict):
            if not isinstance(seg, str) or seg not in cur:
                raise SourceReadError("VS Code JSONL patch references missing intermediate dict key")
            cur = cur[seg]
        elif isinstance(cur, list):
            if not isinstance(seg, int) or isinstance(seg, bool) or seg < 0 or seg >= len(cur):
                raise SourceReadError("VS Code JSONL patch references invalid intermediate list index")
            cur = cur[seg]
        else:
            raise SourceReadError("VS Code JSONL patch traverses non-container intermediate node")

    leaf = k_path[-1]

    if kind == 1:
        val = rec.get("v")
        if isinstance(cur, dict):
            if not isinstance(leaf, str):
                raise SourceReadError("VS Code kind=1 dict key must be string")
            cur[leaf] = val
        elif isinstance(cur, list):
            if not isinstance(leaf, int) or isinstance(leaf, bool) or leaf < 0 or leaf > MAX_PATCH_LIST_LEN:
                raise SourceReadError("VS Code kind=1 list index out of bounds")
            if leaf == len(cur):
                cur.append(val)
            elif leaf < len(cur):
                cur[leaf] = val
            else:
                raise SourceReadError("VS Code kind=1 sparse list index jump rejected")
        else:
            raise SourceReadError("VS Code kind=1 target is not a dict or list")
        return

    if kind == 2:
        if isinstance(cur, dict):
            if not isinstance(leaf, str) or leaf not in cur or not isinstance(cur[leaf], list):
                raise SourceReadError("VS Code kind=2 target is not an existing list")
            arr = cur[leaf]
        elif isinstance(cur, list):
            if not isinstance(leaf, int) or isinstance(leaf, bool) or leaf < 0 or leaf >= len(cur) or not isinstance(cur[leaf], list):
                raise SourceReadError("VS Code kind=2 list target out of bounds")
            arr = cur[leaf]
        else:
            raise SourceReadError("VS Code kind=2 parent is not a container")

        has_i = "i" in rec and rec["i"] is not None
        has_v = "v" in rec and rec["v"] is not None
        if has_i:
            idx = rec["i"]
            if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0 or idx > len(arr):
                raise SourceReadError("VS Code kind=2 splice index out of bounds")
            if not has_v:
                # Truncation without 'v': remove elements from idx onward
                del arr[idx:]
                return
            vals = rec["v"]
            if not isinstance(vals, list):
                raise SourceReadError("VS Code kind=2 'v' must be a list")
            if idx + len(vals) > MAX_PATCH_LIST_LEN:
                raise SourceReadError("VS Code kind=2 exceeds list cap")
            arr[idx:] = vals
            return

        if not has_v or not isinstance(rec["v"], list):
            raise SourceReadError("VS Code kind=2 without 'i' requires list 'v'")
        if len(arr) + len(rec["v"]) > MAX_PATCH_LIST_LEN:
            raise SourceReadError("VS Code kind=2 append exceeds list cap")
        arr.extend(rec["v"])
        return

    if kind == 3:
        if isinstance(cur, dict):
            if not isinstance(leaf, str):
                raise SourceReadError("VS Code kind=3 dict key must be string")
            cur.pop(leaf, None)
        elif isinstance(cur, list):
            if not isinstance(leaf, int) or isinstance(leaf, bool) or leaf < 0 or leaf >= len(cur):
                raise SourceReadError("VS Code kind=3 list index out of bounds")
            del cur[leaf]
        else:
            raise SourceReadError("VS Code kind=3 parent is not a container")
        return

    raise SourceReadError(f"Unsupported VS Code JSONL patch kind: {kind!r}")


def _extract_vscode_user_text(req: Mapping[str, Any]) -> str:
    msg = req.get("message")
    if isinstance(msg, str):
        return msg.strip()
    if isinstance(msg, Mapping):
        txt = msg.get("text")
        if isinstance(txt, str) and txt.strip():
            return txt.strip()
        parts = msg.get("parts")
        if isinstance(parts, list):
            pieces = [p.get("text", "") for p in parts if isinstance(p, Mapping) and isinstance(p.get("text"), str)]
            joined = "".join(pieces).strip()
            if joined:
                return joined
    return ""


def _extract_vscode_assistant_text(req: Mapping[str, Any]) -> str:
    resp = req.get("response")
    if isinstance(resp, str):
        return resp.strip()
    if isinstance(resp, Mapping):
        val = resp.get("value")
        return val.strip() if isinstance(val, str) else ""
    if not isinstance(resp, list):
        return ""
    pieces: list[str] = []
    for item in resp:
        if isinstance(item, str):
            if item.strip():
                pieces.append(item)
        elif isinstance(item, Mapping):
            kind = item.get("kind")
            if kind in (None, "markdownContent", "markdownVuln"):
                val = item.get("value")
                if isinstance(val, str) and val.strip():
                    pieces.append(val)
    return "\n".join(pieces).strip()


class VSCodeCopilotAdapter:
    def __init__(self, spec: SourceSpec, *, max_file_mb: int = 50) -> None:
        self.spec = spec
        self.name = spec.name
        self.roots = spec.configured_roots
        self.max_bytes = int(max_file_mb) * 1024 * 1024

    def _enumerate_root_files(
        self,
        root_real: Path,
        root_id: str,
    ) -> list[tuple[str, tuple[str, ...], tuple[str, ...] | None, os.stat_result]]:
        """
        Enumerate allowlisted chat session files under one verified VS Code User root:
          - workspaceStorage/<ws_hash>/chatSessions/*.{json,jsonl} (+ sibling workspace.json)
          - globalStorage/emptyWindowChatSessions/*.{json,jsonl}
        Returns list of (item_key, rel_parts, sibling_workspace_json_parts_or_None, leaf_lstat).
        """
        found: list[tuple[str, tuple[str, ...], tuple[str, ...] | None, os.stat_result]] = []

        # 1. workspaceStorage/*/chatSessions/*.{json,jsonl}
        ws_root = root_real / "workspaceStorage"
        if ws_root.exists():
            _, ws_lst = _verify_no_symlink_components(root_real, ("workspaceStorage",))
            if stat.S_ISDIR(ws_lst.st_mode):
                for ws_entry in _dir_entries_safe(ws_root):
                    ws_rel = ("workspaceStorage", ws_entry.name)
                    ws_path, ws_dir_st = _verify_no_symlink_components(root_real, ws_rel)
                    if not stat.S_ISDIR(ws_dir_st.st_mode):
                        continue
                    cs_path = ws_path / "chatSessions"
                    if not cs_path.exists():
                        continue
                    _, cs_st = _verify_no_symlink_components(root_real, (*ws_rel, "chatSessions"))
                    if not stat.S_ISDIR(cs_st.st_mode):
                        continue
                    ws_json_rel: tuple[str, ...] | None = None
                    if (ws_path / "workspace.json").exists():
                        ws_json_rel = (*ws_rel, "workspace.json")
                    for f_entry in _dir_entries_safe(cs_path):
                        ext = Path(f_entry.name).suffix.lower()
                        if ext not in (".json", ".jsonl"):
                            continue
                        rel_parts = (*ws_rel, "chatSessions", f_entry.name)
                        _, f_st = _verify_no_symlink_components(root_real, rel_parts)
                        if not stat.S_ISREG(f_st.st_mode):
                            raise SourceReadError("Non-regular entry inside chatSessions")
                        found.append((_file_item_key(root_id, rel_parts), rel_parts, ws_json_rel, f_st))

        # 2. globalStorage/emptyWindowChatSessions/*.{json,jsonl}
        gs_empty = root_real / "globalStorage" / "emptyWindowChatSessions"
        if gs_empty.exists():
            _, ge_st = _verify_no_symlink_components(root_real, ("globalStorage", "emptyWindowChatSessions"))
            if stat.S_ISDIR(ge_st.st_mode):
                for f_entry in _dir_entries_safe(gs_empty):
                    ext = Path(f_entry.name).suffix.lower()
                    if ext not in (".json", ".jsonl"):
                        continue
                    rel_parts = ("globalStorage", "emptyWindowChatSessions", f_entry.name)
                    _, f_st = _verify_no_symlink_components(root_real, rel_parts)
                    if not stat.S_ISREG(f_st.st_mode):
                        raise SourceReadError("Non-regular entry inside emptyWindowChatSessions")
                    found.append((_file_item_key(root_id, rel_parts), rel_parts, None, f_st))

        return found

    def stat_fingerprint(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        root_av: dict[str, bool] = {}
        h = hashlib.sha256()
        any_avail = False
        for root in self.roots:
            rid = root_id_for_path(root)
            avail, root_real = _check_root_directory_access(
                root,
                spec=self.spec,
                observed_ever=bool(observed_roots.get(rid, False)),
            )
            root_av[rid] = avail
            if not avail or root_real is None:
                h.update(f"{rid}:absent\n".encode("utf-8"))
                continue
            any_avail = True
            entries = self._enumerate_root_files(root_real, rid)
            seen_wsj: set[tuple[str, ...]] = set()
            for item_key, _rel, wsj_rel, st in entries:
                h.update(f"{rid}:{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
                if wsj_rel is not None and wsj_rel not in seen_wsj:
                    seen_wsj.add(wsj_rel)
                    _, wst = _verify_no_symlink_components(root_real, wsj_rel)
                    h.update(f"{rid}:wsj:{'/'.join(wsj_rel)}:{wst.st_dev}:{wst.st_ino}:{wst.st_mtime_ns}:{wst.st_size}\n".encode("utf-8"))
        if not any_avail:
            return False, "not_present", root_av
        return True, h.hexdigest(), root_av

    def probe_accessible(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        root_av: dict[str, bool] = {}
        h = hashlib.sha256()
        any_avail = False
        mutated = False
        for root in self.roots:
            rid = root_id_for_path(root)
            avail, root_real = _check_root_directory_access(
                root,
                spec=self.spec,
                observed_ever=bool(observed_roots.get(rid, False)),
            )
            root_av[rid] = avail
            if not avail or root_real is None:
                h.update(f"{rid}:absent\n".encode("utf-8"))
                continue
            any_avail = True
            entries = self._enumerate_root_files(root_real, rid)
            seen_wsj: set[tuple[str, ...]] = set()
            for item_key, rel_parts, wsj_rel, st in entries:
                if not _probe_verified_file_accessible(root_real, rel_parts, st, self.max_bytes):
                    mutated = True
                h.update(f"{rid}:{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
                if wsj_rel is not None and wsj_rel not in seen_wsj:
                    seen_wsj.add(wsj_rel)
                    _, wst = _verify_no_symlink_components(root_real, wsj_rel)
                    if not _probe_verified_file_accessible(root_real, wsj_rel, wst, min(self.max_bytes, 2 * 1024 * 1024)):
                        mutated = True
                    h.update(f"{rid}:wsj:{'/'.join(wsj_rel)}:{wst.st_dev}:{wst.st_ino}:{wst.st_mtime_ns}:{wst.st_size}\n".encode("utf-8"))
        if not any_avail:
            return False, "not_present", root_av
        digest = f"mutated:{h.hexdigest()}" if mutated else h.hexdigest()
        return True, digest, root_av

    def _read_workspace_repo(
        self,
        root_real: Path,
        ws_json_rel: tuple[str, ...] | None,
        cache: dict[tuple[Path, tuple[str, ...]], str],
    ) -> str:
        if ws_json_rel is None:
            return ""
        ck = (root_real, ws_json_rel)
        if ck in cache:
            return cache[ck]
        raw, _, _ = _read_verified_file(root_real, ws_json_rel, min(self.max_bytes, 2 * 1024 * 1024))
        try:
            obj = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SourceReadError(f"Malformed workspace.json ({type(exc).__name__})") from exc
        if not isinstance(obj, dict):
            raise SourceReadError("workspace.json root must be a JSON object")
        repo = safe_path_basename(obj.get("folder")) or safe_path_basename(obj.get("workspace"))
        cache[ck] = repo
        return repo

    def _parse_chat_file(
        self,
        root_real: Path,
        rel_parts: Sequence[str],
        item_key: str,
        repo: str,
    ) -> tuple[SourceSession, list[SourceTurn], str, int, str, int, float]:
        """
        Read and parse one VS Code .json or .jsonl chat session from byte 0.
        Returns (session, turns, file_identity, last_complete_offset, content_sha256, format_rank, latest_ep).
        """
        raw, file_id, mtime_ep = _read_verified_file(root_real, rel_parts, self.max_bytes)
        ext = Path(rel_parts[-1]).suffix.lower()
        stem = Path(rel_parts[-1]).stem

        if ext == ".json":
            last_offset = len(raw)
            try:
                state = json.loads(raw.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SourceReadError(f"Malformed VS Code .json chat session ({type(exc).__name__})") from exc
            if not isinstance(state, dict):
                raise SourceReadError("VS Code .json chat session root must be an object")
            format_rank = 0
            effective_bytes = raw
        else:
            # Slice strictly to the last complete newline so at most 1 actively flushing line is deferred
            nl_pos = raw.rfind(b"\n")
            if nl_pos >= 0:
                effective_bytes = raw[: nl_pos + 1]
                last_offset = nl_pos + 1
            else:
                # Single-line file with no trailing newline: accept ONLY if complete valid JSON
                effective_bytes = raw
                last_offset = len(raw)

            state_opt: dict[str, Any] | None = None
            for raw_line in effective_bytes.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line.decode("utf-8-sig"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise SourceReadError(f"Malformed complete VS Code .jsonl line ({type(exc).__name__})") from exc
                if not isinstance(rec, dict):
                    raise SourceReadError("VS Code .jsonl record must be a JSON object")
                kind = rec.get("kind")
                if kind == 0:
                    v = rec.get("v")
                    if not isinstance(v, dict):
                        raise SourceReadError("VS Code .jsonl kind=0 base must be a JSON object")
                    state_opt = v
                else:
                    if state_opt is None:
                        raise SourceReadError("VS Code .jsonl patch arrived before valid kind=0 base")
                    _apply_vscode_patch(state_opt, rec)

            if state_opt is None:
                raise SourceReadError("VS Code .jsonl missing valid kind=0 base record")
            state = state_opt
            format_rank = 1

        content_sha = hashlib.sha256(effective_bytes).hexdigest()
        sid_raw = state.get("sessionId")
        sid = sid_raw.strip() if isinstance(sid_raw, str) and sid_raw.strip() else stem

        created_iso, created_ep = epoch_ms_to_iso_and_epoch(state.get("creationDate"))
        if not created_iso:
            created_iso = epoch_to_iso_utc(mtime_ep)
            created_ep = mtime_ep

        reqs = state.get("requests")
        if reqs is None:
            reqs = []
        if not isinstance(reqs, list):
            raise SourceReadError("VS Code chat session 'requests' must be a list")

        turns: list[SourceTurn] = []
        first_user_msg = ""
        latest_ep = created_ep
        latest_iso = created_iso

        tidx = 0
        for idx, req in enumerate(reqs):
            if not isinstance(req, Mapping):
                continue
            u_txt = _extract_vscode_user_text(req)
            a_txt = _extract_vscode_assistant_text(req)
            if not u_txt and not a_txt:
                continue
            if not first_user_msg and u_txt:
                first_user_msg = u_txt
            r_iso, r_ep = epoch_ms_to_iso_and_epoch(req.get("timestamp"))
            if r_iso:
                ts_iso, ts_ep, ts_qual = r_iso, r_ep, "event"
            elif created_iso and state.get("creationDate"):
                ts_iso, ts_ep, ts_qual = created_iso, created_ep, "event"
            else:
                ts_iso, ts_ep, ts_qual = epoch_to_iso_utc(mtime_ep), mtime_ep, "file_mtime_fallback"
            if ts_ep > latest_ep:
                latest_ep = ts_ep
                latest_iso = ts_iso

            turns.append(
                SourceTurn(
                    source=self.name,
                    session_id=sid,
                    turn_index=tidx,
                    source_turn_key=str(req.get("requestId") or idx),
                    user_message=u_txt,
                    assistant_response=a_txt,
                    timestamp=ts_iso,
                    timestamp_epoch=ts_ep,
                    timestamp_quality=ts_qual,
                )
            )
            tidx += 1

        # Pass FULL unsliced title/fallback to SourceSession so Gate 1 sanitizes full text BEFORE 200-char slicing!
        custom_title = state.get("customTitle")
        session_name = custom_title.strip() if isinstance(custom_title, str) and custom_title.strip() else first_user_msg

        session = SourceSession(
            source=self.name,
            session_id=sid,
            item_key=item_key,
            repository=repo,
            branch="",
            session_name=session_name,
            created_at=created_iso,
            updated_at=latest_iso,
        )
        return session, turns, file_id, last_offset, content_sha, format_rank, latest_ep

    def discover_domains_for_items(
        self,
        policy: RedactionPolicy,
        item_keys: Sequence[str],
    ) -> list[str]:
        if not item_keys or not policy.lab_domain_marker:
            return []
        target_keys = set(item_keys)
        found_keys: set[str] = set()
        doms: set[str] = set()
        ws_cache: dict[tuple[Path, tuple[str, ...]], str] = {}

        for root in self.roots:
            if not root.exists() or not root.is_dir():
                continue
            rid = root_id_for_path(root)
            root_real = clean_resolved_path(root)
            for item_key, rel_parts, ws_json_rel, _st in self._enumerate_root_files(root_real, rid):
                if item_key not in target_keys:
                    continue
                found_keys.add(item_key)
                repo = self._read_workspace_repo(root_real, ws_json_rel, ws_cache)
                sess, turns, *_ = self._parse_chat_file(root_real, rel_parts, item_key, repo)
                doms.update(_session_domains(sess, turns, policy))

        if found_keys != target_keys:
            raise SourceUnavailableError("One or more VS Code domain carrier files are missing")
        return sorted(doms, key=lambda d: (-len(d), d))

    def read_snapshot(
        self,
        *,
        existing_sessions: Mapping[str, str],
        existing_turns: Mapping[tuple[str, int], tuple[str, int, int, int, str]],
        existing_items: Mapping[str, tuple[str, str, int, str, str]],
        observed_roots: Mapping[str, bool],
        force_full: bool,
        policy: RedactionPolicy,
    ) -> SourceSnapshot:
        del existing_sessions, existing_turns, existing_items, force_full
        avail, fp, root_av = self.stat_fingerprint(observed_roots)
        if not avail:
            return SourceSnapshot(source=self.name, available=False, stat_fingerprint=fp, root_availability=root_av)

        ws_cache: dict[tuple[Path, tuple[str, ...]], str] = {}
        parsed_by_item: dict[str, tuple[SourceSession, list[SourceTurn], SourceItemRecord, tuple[int, float, int, str]]] = {}

        for root in self.roots:
            rid = root_id_for_path(root)
            if not root_av.get(rid):
                continue
            root_real = clean_resolved_path(root)
            for item_key, rel_parts, ws_json_rel, _st in self._enumerate_root_files(root_real, rid):
                repo = self._read_workspace_repo(root_real, ws_json_rel, ws_cache)
                sess, turns, file_id, last_offset, content_sha, fmt_rank, latest_ep = self._parse_chat_file(
                    root_real, rel_parts, item_key, repo
                )
                prio_tuple = (fmt_rank, latest_ep, len(turns), item_key)
                prio_str = f"{fmt_rank}:{latest_ep:016.3f}:{len(turns):06d}:{item_key}"
                item_rec = SourceItemRecord(
                    source=self.name,
                    item_key=item_key,
                    root_id=rid,
                    file_identity=file_id,
                    last_complete_offset=last_offset,
                    watermark=file_id,
                    content_sha256=content_sha,
                    claimed_session_id=sess.session_id,
                    priority_key=prio_str,
                    is_authoritative=False,
                )
                parsed_by_item[item_key] = (sess, turns, item_rec, prio_tuple)

        # Deterministic physical-vs-logical ownership resolution per session_id
        by_sid: dict[str, list[str]] = {}
        for ik, (sess, _turns, _ir, _prio) in parsed_by_item.items():
            by_sid.setdefault(sess.session_id, []).append(ik)

        sessions: list[SourceSession] = []
        turns_all: list[SourceTurn] = []
        items_all: list[SourceItemRecord] = []
        live_sids: set[str] = set()
        live_turn_keys: set[tuple[str, int]] = set()
        doms: set[str] = set()
        carriers: set[str] = set()

        for sid, iks in sorted(by_sid.items()):
            winner_ik = max(iks, key=lambda k: parsed_by_item[k][3])
            live_sids.add(sid)
            for ik in iks:
                sess, turns, ir, _prio = parsed_by_item[ik]
                is_win = ik == winner_ik
                items_all.append(
                    SourceItemRecord(
                        source=ir.source,
                        item_key=ir.item_key,
                        root_id=ir.root_id,
                        file_identity=ir.file_identity,
                        last_complete_offset=ir.last_complete_offset,
                        watermark=ir.watermark,
                        content_sha256=ir.content_sha256,
                        claimed_session_id=ir.claimed_session_id,
                        priority_key=ir.priority_key,
                        is_authoritative=is_win,
                    )
                )
                if is_win:
                    sessions.append(sess)
                    turns_all.extend(turns)
                    for t in turns:
                        live_turn_keys.add((t.session_id, t.turn_index))
                    item_doms = _session_domains(sess, turns, policy)
                    if item_doms:
                        doms.update(item_doms)
                        carriers.add(ik)

        return SourceSnapshot(
            source=self.name,
            available=True,
            stat_fingerprint=fp,
            root_availability=root_av,
            sessions=sessions,
            turns=turns_all,
            items=items_all,
            live_session_ids=live_sids,
            live_turn_keys=live_turn_keys,
            updated_session_ids=set(live_sids),
            discovered_domains=sorted(doms, key=lambda d: (-len(d), d)),
            carrier_item_keys=carriers,
            fetched_all=True,
        )


# =====================================================================
# Adapter 4: OpenAI Codex CLI (rollout-*.jsonl)
# =====================================================================

_RE_CODEX_INJECTED_BLOCK = re.compile(
    r"<(?:user_instructions|environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions)\b[^>]*>[\s\S]*?</(?:user_instructions|environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions)>",
    re.I,
)
_RE_CODEX_AGENTS_PREFIX = re.compile(r"^#\s*AGENTS\.md instructions for\b[\s\S]*$", re.I)


def _strip_codex_injected_user_text(text: str) -> str:
    """Strip Codex CLI harness-injected instruction wrappers from role='user' content."""
    s = _RE_CODEX_INJECTED_BLOCK.sub("", text or "").strip()
    if not s:
        return ""
    if _RE_CODEX_AGENTS_PREFIX.match(s):
        return ""
    return s


class CodexAdapter:
    IGNORED_TOP_TYPES = frozenset({"event_msg", "turn_context", "compacted", "item_delta", "token_count"})
    IGNORED_RESPONSE_TYPES = frozenset({
        "reasoning", "function_call", "function_call_output", "web_search_call",
        "custom_tool_call", "custom_tool_call_output", "local_shell_call",
        "local_shell_call_output", "image_generation_call",
    })

    def __init__(self, spec: SourceSpec, *, max_file_mb: int = 50) -> None:
        self.spec = spec
        self.name = spec.name
        self.root = spec.configured_roots[0]
        self.max_bytes = int(max_file_mb) * 1024 * 1024

    def _enumerate_rollouts(self, root_real: Path, root_id: str) -> list[tuple[str, tuple[str, ...], os.stat_result]]:
        found: list[tuple[str, tuple[str, ...], os.stat_result]] = []

        def _walk(cur_dir: Path, rel_prefix: tuple[str, ...]) -> None:
            for entry in _dir_entries_safe(cur_dir):
                rel = (*rel_prefix, entry.name)
                target, st = _verify_no_symlink_components(root_real, rel)
                if stat.S_ISDIR(st.st_mode):
                    _walk(target, rel)
                elif stat.S_ISREG(st.st_mode):
                    if entry.name.startswith("rollout-") and entry.name.endswith(".jsonl"):
                        found.append((_file_item_key(root_id, rel), rel, st))

        _walk(root_real, ())
        return found

    def stat_fingerprint(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.root)
        avail, root_real = _check_root_directory_access(
            self.root,
            spec=self.spec,
            observed_ever=bool(observed_roots.get(rid, False)),
        )
        if not avail or root_real is None:
            return False, "not_present", {rid: False}
        h = hashlib.sha256()
        for item_key, _rel, st in self._enumerate_rollouts(root_real, rid):
            h.update(f"{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        return True, h.hexdigest(), {rid: True}

    def probe_accessible(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.root)
        avail, root_real = _check_root_directory_access(
            self.root,
            spec=self.spec,
            observed_ever=bool(observed_roots.get(rid, False)),
        )
        if not avail or root_real is None:
            return False, "not_present", {rid: False}
        h = hashlib.sha256()
        mutated = False
        for item_key, rel_parts, st in self._enumerate_rollouts(root_real, rid):
            if not _probe_verified_file_accessible(root_real, rel_parts, st, self.max_bytes):
                mutated = True
            h.update(f"{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        digest = f"mutated:{h.hexdigest()}" if mutated else h.hexdigest()
        return True, digest, {rid: True}

    def _parse_rollout(
        self,
        root_real: Path,
        rel_parts: Sequence[str],
        item_key: str,
    ) -> tuple[SourceSession, list[SourceTurn], str, int, str, float, int]:
        raw, file_id, mtime_ep = _read_verified_file(root_real, rel_parts, self.max_bytes)
        nl_pos = raw.rfind(b"\n")
        if nl_pos >= 0:
            effective = raw[: nl_pos + 1]
            last_offset = nl_pos + 1
        else:
            effective = raw
            last_offset = len(raw)

        content_sha = hashlib.sha256(effective).hexdigest()
        stem = Path(rel_parts[-1]).stem

        session_id = ""
        repo = ""
        created_iso = ""
        created_ep = 0.0
        latest_iso = ""
        latest_ep = 0.0
        messages: list[tuple[str, str, str, float]] = []

        for raw_line in effective.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SourceReadError(f"Malformed complete Codex rollout JSONL line ({type(exc).__name__})") from exc
            if not isinstance(rec, dict):
                raise SourceReadError("Codex rollout record must be a JSON object")
            rtype = rec.get("type")
            if not isinstance(rtype, str) or not rtype:
                raise SourceReadError("Codex rollout record missing 'type'")

            if rtype in self.IGNORED_TOP_TYPES:
                continue

            rec_ts = rec.get("timestamp") if isinstance(rec.get("timestamp"), str) else ""
            rec_ep = parse_timestamp_epoch(rec_ts) if rec_ts else 0.0

            if rtype == "session_meta":
                pl = rec.get("payload")
                if not isinstance(pl, dict):
                    raise SourceReadError("Codex session_meta missing object 'payload'")
                raw_id = pl.get("id") or pl.get("session_id")
                if isinstance(raw_id, str) and raw_id.strip():
                    session_id = raw_id.strip()
                if isinstance(pl.get("cwd"), str) and pl["cwd"].strip():
                    repo = safe_path_basename(pl["cwd"])
                meta_ts = pl.get("timestamp") if isinstance(pl.get("timestamp"), str) else rec_ts
                if meta_ts:
                    created_iso = meta_ts
                    created_ep = parse_timestamp_epoch(meta_ts)
                continue

            if rtype == "response_item":
                pl = rec.get("payload")
                if not isinstance(pl, dict):
                    raise SourceReadError("Codex response_item missing object 'payload'")
                ptype = pl.get("type")
                if not isinstance(ptype, str) or not ptype:
                    raise SourceReadError("Codex response_item payload missing 'type'")
                if ptype in self.IGNORED_RESPONSE_TYPES or ptype != "message":
                    continue
                role = pl.get("role")
                if not isinstance(role, str) or not role:
                    raise SourceReadError("Codex message payload missing 'role'")
                if role in ("developer", "system"):
                    continue
                if role not in ("user", "assistant"):
                    continue
                content = pl.get("content")
                if not isinstance(content, list):
                    raise SourceReadError("Codex message payload 'content' must be a list")
                pieces: list[str] = []
                for item in content:
                    if not isinstance(item, dict):
                        raise SourceReadError("Codex message content entry must be an object")
                    ctype = item.get("type")
                    if ctype in ("input_text", "output_text", "text"):
                        txt = item.get("text")
                        if not isinstance(txt, str):
                            raise SourceReadError("Codex text content item missing string 'text'")
                        if role == "user":
                            cleaned = _strip_codex_injected_user_text(txt)
                            if cleaned:
                                pieces.append(cleaned)
                        else:
                            if txt.strip():
                                pieces.append(txt.strip())
                joined = "\n\n".join(pieces).strip()
                if not joined:
                    continue
                if rec_ep > latest_ep:
                    latest_ep = rec_ep
                    latest_iso = rec_ts
                messages.append((role, joined, rec_ts, rec_ep))

        if not session_id:
            session_id = stem
        if not created_iso:
            created_iso = epoch_to_iso_utc(mtime_ep)
            created_ep = mtime_ep
        if not latest_iso:
            latest_iso = created_iso
            latest_ep = created_ep

        # Pair sequential (user -> assistant*) turns cleanly
        turns: list[SourceTurn] = []
        first_user = ""
        cur_user: str | None = None
        cur_asst: list[str] = []
        cur_ts = created_iso
        cur_ep = created_ep
        cur_qual = "event" if created_iso else "file_mtime_fallback"
        tidx = 0

        def _flush() -> None:
            nonlocal tidx, cur_user, cur_asst
            if cur_user is None and not cur_asst:
                return
            turns.append(
                SourceTurn(
                    source=self.name,
                    session_id=session_id,
                    turn_index=tidx,
                    source_turn_key=str(tidx),
                    user_message=cur_user or "",
                    assistant_response="\n\n".join(cur_asst),
                    timestamp=cur_ts,
                    timestamp_epoch=cur_ep,
                    timestamp_quality=cur_qual,
                )
            )
            tidx += 1
            cur_user = None
            cur_asst = []

        for role, text, ts_s, ts_e in messages:
            if role == "user":
                _flush()
                cur_user = text
                if not first_user:
                    first_user = text
                cur_ts = ts_s or created_iso
                cur_ep = ts_e or created_ep
                cur_qual = "event" if ts_s else "file_mtime_fallback"
            else:
                if cur_user is None and not cur_asst:
                    cur_ts = ts_s or created_iso
                    cur_ep = ts_e or created_ep
                    cur_qual = "event" if ts_s else "file_mtime_fallback"
                cur_asst.append(text)
        _flush()

        sess = SourceSession(
            source=self.name,
            session_id=session_id,
            item_key=item_key,
            repository=repo,
            branch="",
            session_name=first_user,
            created_at=created_iso,
            updated_at=latest_iso,
        )
        return sess, turns, file_id, last_offset, content_sha, latest_ep, int(mtime_ep * 1e9)

    def discover_domains_for_items(
        self,
        policy: RedactionPolicy,
        item_keys: Sequence[str],
    ) -> list[str]:
        if not item_keys or not policy.lab_domain_marker:
            return []
        if not self.root.exists() or not self.root.is_dir():
            raise SourceUnavailableError("Codex sessions root missing during domain hydration")
        rid = root_id_for_path(self.root)
        root_real = clean_resolved_path(self.root)
        target_keys = set(item_keys)
        found_keys: set[str] = set()
        doms: set[str] = set()
        for item_key, rel_parts, _st in self._enumerate_rollouts(root_real, rid):
            if item_key not in target_keys:
                continue
            found_keys.add(item_key)
            sess, turns, *_ = self._parse_rollout(root_real, rel_parts, item_key)
            doms.update(_session_domains(sess, turns, policy))
        if found_keys != target_keys:
            raise SourceUnavailableError("One or more Codex domain carrier files are missing")
        return sorted(doms, key=lambda d: (-len(d), d))

    def read_snapshot(
        self,
        *,
        existing_sessions: Mapping[str, str],
        existing_turns: Mapping[tuple[str, int], tuple[str, int, int, int, str]],
        existing_items: Mapping[str, tuple[str, str, int, str, str]],
        observed_roots: Mapping[str, bool],
        force_full: bool,
        policy: RedactionPolicy,
    ) -> SourceSnapshot:
        del existing_sessions, existing_turns, existing_items, force_full
        rid = root_id_for_path(self.root)
        avail, fp, root_av = self.stat_fingerprint(observed_roots)
        if not avail:
            return SourceSnapshot(source=self.name, available=False, stat_fingerprint=fp, root_availability=root_av)

        root_real = clean_resolved_path(self.root)
        parsed: dict[str, tuple[SourceSession, list[SourceTurn], SourceItemRecord, tuple[float, int, int, str]]] = {}

        for item_key, rel_parts, _st in self._enumerate_rollouts(root_real, rid):
            sess, turns, file_id, last_offset, content_sha, latest_ep, mtime_ns = self._parse_rollout(
                root_real, rel_parts, item_key
            )
            prio_tuple = (latest_ep, len(turns), mtime_ns, item_key)
            prio_str = f"{latest_ep:016.3f}:{len(turns):06d}:{mtime_ns}:{item_key}"
            ir = SourceItemRecord(
                source=self.name,
                item_key=item_key,
                root_id=rid,
                file_identity=file_id,
                last_complete_offset=last_offset,
                watermark=file_id,
                content_sha256=content_sha,
                claimed_session_id=sess.session_id,
                priority_key=prio_str,
                is_authoritative=False,
            )
            parsed[item_key] = (sess, turns, ir, prio_tuple)

        by_sid: dict[str, list[str]] = {}
        for ik, (sess, _turns, _ir, _prio) in parsed.items():
            by_sid.setdefault(sess.session_id, []).append(ik)

        sessions: list[SourceSession] = []
        turns_all: list[SourceTurn] = []
        items_all: list[SourceItemRecord] = []
        live_sids: set[str] = set()
        live_turn_keys: set[tuple[str, int]] = set()
        doms: set[str] = set()
        carriers: set[str] = set()

        for sid, iks in sorted(by_sid.items()):
            winner_ik = max(iks, key=lambda k: parsed[k][3])
            live_sids.add(sid)
            for ik in iks:
                sess, turns, ir, _prio = parsed[ik]
                is_win = ik == winner_ik
                items_all.append(
                    SourceItemRecord(
                        source=ir.source,
                        item_key=ir.item_key,
                        root_id=ir.root_id,
                        file_identity=ir.file_identity,
                        last_complete_offset=ir.last_complete_offset,
                        watermark=ir.watermark,
                        content_sha256=ir.content_sha256,
                        claimed_session_id=ir.claimed_session_id,
                        priority_key=ir.priority_key,
                        is_authoritative=is_win,
                    )
                )
                if is_win:
                    sessions.append(sess)
                    turns_all.extend(turns)
                    for t in turns:
                        live_turn_keys.add((t.session_id, t.turn_index))
                    item_doms = _session_domains(sess, turns, policy)
                    if item_doms:
                        doms.update(item_doms)
                        carriers.add(ik)

        return SourceSnapshot(
            source=self.name,
            available=True,
            stat_fingerprint=fp,
            root_availability=root_av,
            sessions=sessions,
            turns=turns_all,
            items=items_all,
            live_session_ids=live_sids,
            live_turn_keys=live_turn_keys,
            updated_session_ids=set(live_sids),
            discovered_domains=sorted(doms, key=lambda d: (-len(d), d)),
            carrier_item_keys=carriers,
            fetched_all=True,
        )


# =====================================================================
# Adapter 5: Claude Code (~/.claude/projects/**/*.jsonl)
# =====================================================================


class ClaudeCodeAdapter:
    IGNORED_TYPES = frozenset({"system", "summary", "progress", "file-history-snapshot", "queue-operation"})

    def __init__(self, spec: SourceSpec, *, max_file_mb: int = 50) -> None:
        self.spec = spec
        self.name = spec.name
        self.root = spec.configured_roots[0]
        self.max_bytes = int(max_file_mb) * 1024 * 1024

    def _enumerate_files(self, root_real: Path, root_id: str) -> list[tuple[str, tuple[str, ...], os.stat_result]]:
        found: list[tuple[str, tuple[str, ...], os.stat_result]] = []

        def _walk(cur_dir: Path, rel_prefix: tuple[str, ...]) -> None:
            for entry in _dir_entries_safe(cur_dir):
                rel = (*rel_prefix, entry.name)
                target, st = _verify_no_symlink_components(root_real, rel)
                if stat.S_ISDIR(st.st_mode):
                    _walk(target, rel)
                elif stat.S_ISREG(st.st_mode) and entry.name.endswith(".jsonl"):
                    found.append((_file_item_key(root_id, rel), rel, st))

        _walk(root_real, ())
        return found

    def stat_fingerprint(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.root)
        avail, root_real = _check_root_directory_access(
            self.root,
            spec=self.spec,
            observed_ever=bool(observed_roots.get(rid, False)),
        )
        if not avail or root_real is None:
            return False, "not_present", {rid: False}
        h = hashlib.sha256()
        for item_key, _rel, st in self._enumerate_files(root_real, rid):
            h.update(f"{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        return True, h.hexdigest(), {rid: True}

    def probe_accessible(self, observed_roots: Mapping[str, bool]) -> tuple[bool, str, dict[str, bool]]:
        rid = root_id_for_path(self.root)
        avail, root_real = _check_root_directory_access(
            self.root,
            spec=self.spec,
            observed_ever=bool(observed_roots.get(rid, False)),
        )
        if not avail or root_real is None:
            return False, "not_present", {rid: False}
        h = hashlib.sha256()
        mutated = False
        for item_key, rel_parts, st in self._enumerate_files(root_real, rid):
            if not _probe_verified_file_accessible(root_real, rel_parts, st, self.max_bytes):
                mutated = True
            h.update(f"{item_key}:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        digest = f"mutated:{h.hexdigest()}" if mutated else h.hexdigest()
        return True, digest, {rid: True}

    def _parse_file(
        self,
        root_real: Path,
        rel_parts: Sequence[str],
        item_key: str,
    ) -> tuple[SourceSession, list[SourceTurn], str, int, str, float, int]:
        raw, file_id, mtime_ep = _read_verified_file(root_real, rel_parts, self.max_bytes)
        nl_pos = raw.rfind(b"\n")
        effective = raw[: nl_pos + 1] if nl_pos >= 0 else raw
        last_offset = nl_pos + 1 if nl_pos >= 0 else len(raw)
        content_sha = hashlib.sha256(effective).hexdigest()
        stem = Path(rel_parts[-1]).stem

        sid = ""
        repo = ""
        branch = ""
        created_iso = ""
        created_ep = 0.0
        latest_iso = ""
        latest_ep = 0.0
        msgs: list[tuple[str, str, str, float]] = []

        for raw_line in effective.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SourceReadError(f"Malformed Claude Code JSONL line ({type(exc).__name__})") from exc
            if not isinstance(rec, dict):
                raise SourceReadError("Claude Code record must be an object")
            rtype = rec.get("type")
            if not isinstance(rtype, str) or rtype in self.IGNORED_TYPES or rec.get("isMeta") is True:
                continue
            if rtype not in ("user", "assistant"):
                continue

            if not sid and isinstance(rec.get("sessionId"), str) and rec["sessionId"].strip():
                sid = rec["sessionId"].strip()
            if not repo and isinstance(rec.get("cwd"), str) and rec["cwd"].strip():
                repo = safe_path_basename(rec["cwd"])
            if not branch and isinstance(rec.get("gitBranch"), str) and rec["gitBranch"].strip():
                branch = rec["gitBranch"].strip()

            msg = rec.get("message")
            if not isinstance(msg, dict):
                raise SourceReadError("Claude Code conversational record missing object 'message'")
            content = msg.get("content")
            if isinstance(content, str):
                txt = content.strip()
            elif isinstance(content, list):
                pieces = []
                for blk in content:
                    if isinstance(blk, dict) and blk.get("type") == "text":
                        btxt = blk.get("text")
                        if not isinstance(btxt, str):
                            raise SourceReadError("Claude Code text block missing string 'text'")
                        if btxt.strip():
                            pieces.append(btxt.strip())
                txt = "\n\n".join(pieces).strip()
            else:
                raise SourceReadError("Claude Code message 'content' must be string or list")

            if not txt:
                continue
            ts_s = rec.get("timestamp") if isinstance(rec.get("timestamp"), str) else ""
            ts_e = parse_timestamp_epoch(ts_s) if ts_s else 0.0
            if not created_iso and ts_s:
                created_iso, created_ep = ts_s, ts_e
            if ts_e > latest_ep:
                latest_iso, latest_ep = ts_s, ts_e
            msgs.append((rtype, txt, ts_s, ts_e))

        if not sid:
            sid = stem
        if not created_iso:
            created_iso, created_ep = epoch_to_iso_utc(mtime_ep), mtime_ep
        if not latest_iso:
            latest_iso, latest_ep = created_iso, created_ep

        turns: list[SourceTurn] = []
        first_user = ""
        cur_u: str | None = None
        cur_a: list[str] = []
        cur_ts, cur_ep = created_iso, created_ep
        cur_qual = "event" if created_iso else "file_mtime_fallback"
        tidx = 0

        def _flush() -> None:
            nonlocal tidx, cur_u, cur_a
            if cur_u is None and not cur_a:
                return
            turns.append(
                SourceTurn(
                    source=self.name,
                    session_id=sid,
                    turn_index=tidx,
                    source_turn_key=str(tidx),
                    user_message=cur_u or "",
                    assistant_response="\n\n".join(cur_a),
                    timestamp=cur_ts,
                    timestamp_epoch=cur_ep,
                    timestamp_quality=cur_qual,
                )
            )
            tidx += 1
            cur_u = None
            cur_a = []

        for role, txt, ts_s, ts_e in msgs:
            if role == "user":
                _flush()
                cur_u = txt
                if not first_user:
                    first_user = txt
                cur_ts = ts_s or created_iso
                cur_ep = ts_e or created_ep
                cur_qual = "event" if ts_s else "file_mtime_fallback"
            else:
                if cur_u is None and not cur_a:
                    cur_ts = ts_s or created_iso
                    cur_ep = ts_e or created_ep
                    cur_qual = "event" if ts_s else "file_mtime_fallback"
                cur_a.append(txt)
        _flush()

        sess = SourceSession(
            source=self.name,
            session_id=sid,
            item_key=item_key,
            repository=repo,
            branch=branch,
            session_name=first_user,
            created_at=created_iso,
            updated_at=latest_iso,
        )
        return sess, turns, file_id, last_offset, content_sha, latest_ep, int(mtime_ep * 1e9)

    def discover_domains_for_items(self, policy: RedactionPolicy, item_keys: Sequence[str]) -> list[str]:
        if not item_keys or not policy.lab_domain_marker:
            return []
        if not self.root.exists() or not self.root.is_dir():
            raise SourceUnavailableError("Claude Code root missing during domain hydration")
        rid = root_id_for_path(self.root)
        root_real = clean_resolved_path(self.root)
        target_keys = set(item_keys)
        found_keys: set[str] = set()
        doms: set[str] = set()
        for item_key, rel_parts, _st in self._enumerate_files(root_real, rid):
            if item_key not in target_keys:
                continue
            found_keys.add(item_key)
            sess, turns, *_ = self._parse_file(root_real, rel_parts, item_key)
            doms.update(_session_domains(sess, turns, policy))
        if found_keys != target_keys:
            raise SourceUnavailableError("One or more Claude Code domain carrier files are missing")
        return sorted(doms, key=lambda d: (-len(d), d))

    def read_snapshot(
        self,
        *,
        existing_sessions: Mapping[str, str],
        existing_turns: Mapping[tuple[str, int], tuple[str, int, int, int, str]],
        existing_items: Mapping[str, tuple[str, str, int, str, str]],
        observed_roots: Mapping[str, bool],
        force_full: bool,
        policy: RedactionPolicy,
    ) -> SourceSnapshot:
        del existing_sessions, existing_turns, existing_items, force_full
        rid = root_id_for_path(self.root)
        avail, fp, root_av = self.stat_fingerprint(observed_roots)
        if not avail:
            return SourceSnapshot(source=self.name, available=False, stat_fingerprint=fp, root_availability=root_av)
        root_real = clean_resolved_path(self.root)
        parsed: dict[str, tuple[SourceSession, list[SourceTurn], SourceItemRecord, tuple[float, int, int, str]]] = {}
        for item_key, rel_parts, _st in self._enumerate_files(root_real, rid):
            sess, turns, file_id, last_offset, content_sha, latest_ep, mtime_ns = self._parse_file(
                root_real, rel_parts, item_key
            )
            prio = (latest_ep, len(turns), mtime_ns, item_key)
            ir = SourceItemRecord(
                source=self.name,
                item_key=item_key,
                root_id=rid,
                file_identity=file_id,
                last_complete_offset=last_offset,
                watermark=file_id,
                content_sha256=content_sha,
                claimed_session_id=sess.session_id,
                priority_key=f"{latest_ep:016.3f}:{len(turns):06d}:{mtime_ns}:{item_key}",
                is_authoritative=False,
            )
            parsed[item_key] = (sess, turns, ir, prio)

        by_sid: dict[str, list[str]] = {}
        for ik, (sess, *_rest) in parsed.items():
            by_sid.setdefault(sess.session_id, []).append(ik)

        sessions: list[SourceSession] = []
        turns_all: list[SourceTurn] = []
        items_all: list[SourceItemRecord] = []
        live_sids: set[str] = set()
        live_turn_keys: set[tuple[str, int]] = set()
        doms: set[str] = set()
        carriers: set[str] = set()
        for sid, iks in sorted(by_sid.items()):
            winner_ik = max(iks, key=lambda k: parsed[k][3])
            live_sids.add(sid)
            for ik in iks:
                sess, turns, ir, _prio = parsed[ik]
                is_win = ik == winner_ik
                items_all.append(
                    SourceItemRecord(
                        source=ir.source,
                        item_key=ir.item_key,
                        root_id=ir.root_id,
                        file_identity=ir.file_identity,
                        last_complete_offset=ir.last_complete_offset,
                        watermark=ir.watermark,
                        content_sha256=ir.content_sha256,
                        claimed_session_id=ir.claimed_session_id,
                        priority_key=ir.priority_key,
                        is_authoritative=is_win,
                    )
                )
                if is_win:
                    sessions.append(sess)
                    turns_all.extend(turns)
                    for t in turns:
                        live_turn_keys.add((t.session_id, t.turn_index))
                    item_doms = _session_domains(sess, turns, policy)
                    if item_doms:
                        doms.update(item_doms)
                        carriers.add(ik)

        return SourceSnapshot(
            source=self.name,
            available=True,
            stat_fingerprint=fp,
            root_availability=root_av,
            sessions=sessions,
            turns=turns_all,
            items=items_all,
            live_session_ids=live_sids,
            live_turn_keys=live_turn_keys,
            updated_session_ids=set(live_sids),
            discovered_domains=sorted(doms, key=lambda d: (-len(d), d)),
            carrier_item_keys=carriers,
            fetched_all=True,
        )


def build_adapter(
    spec: SourceSpec,
    *,
    busy_timeout_ms: int = 2000,
    max_file_mb: int = 50,
) -> CopilotCliAdapter | OpenCodeAdapter | VSCodeCopilotAdapter | CodexAdapter | ClaudeCodeAdapter:
    if spec.name == "copilot-cli" or spec.name.startswith("copilot-extra:"):
        return CopilotCliAdapter(spec, busy_timeout_ms=busy_timeout_ms)
    if spec.name == "opencode":
        return OpenCodeAdapter(spec, busy_timeout_ms=busy_timeout_ms)
    if spec.name == "vscode-copilot":
        return VSCodeCopilotAdapter(spec, max_file_mb=max_file_mb)
    if spec.name == "codex":
        return CodexAdapter(spec, max_file_mb=max_file_mb)
    if spec.name == "claude-code":
        return ClaudeCodeAdapter(spec, max_file_mb=max_file_mb)
    raise SourceReadError(f"Unsupported source adapter: {spec.name}")
