#!/usr/bin/env python3
"""
Validated, clamped configuration loader for copilot-raw-memory-mcp.

Precedence (highest to lowest):
  1. Explicit constructor/function overrides (used in tests or programmatic callers)
  2. Environment variables (RAW_MEMORY_*)
  3. Optional JSON config file (RAW_MEMORY_CONFIG or ~/.copilot/raw-memory/config.json)
  4. Built-in defaults

Zero external dependencies; pure Python 3.10+ stdlib.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

DEFAULT_RECONCILE_TTL_SEC = 60.0
DEFAULT_FULL_HASH_RECONCILE_SEC = 300.0
DEFAULT_CACHE_BUSY_TIMEOUT_MS = 5000
DEFAULT_SOURCE_BUSY_TIMEOUT_MS = 2000

DEFAULT_MAX_CHUNK_UNITS = 230
DEFAULT_CHUNK_OVERLAP_UNITS = 40
DEFAULT_MAX_CHUNK_CHARS = 1250
DEFAULT_CHUNK_OVERLAP_CHARS = 220
DEFAULT_CJK_UNIT_CHARS = 6
DEFAULT_MAX_TURN_FIELD_CHARS = 6000

DEFAULT_MODE_WEIGHTS: dict[str, tuple[float, float, float, float]] = {
    # (bm25_w, lex_w, tech_w, recency_w)
    "balanced": (0.44, 0.24, 0.22, 0.10),
    "forensic": (0.42, 0.26, 0.32, 0.00),
    "current_state": (0.34, 0.18, 0.20, 0.28),
}
DEFAULT_RECENCY_HALF_LIFE_DAYS = 14.0
DEFAULT_CANDIDATE_POOL_SIZE = 128
DEFAULT_CURRENT_STATE_RECENT_POOL = 32
DEFAULT_MAX_FTS_QUERY_TOKENS = 32
DEFAULT_MAX_RESPONSE_BUDGET_BYTES = 28000

DEFAULT_LAB_DOMAIN_MARKER = "lab"

_RE_DOMAIN_MARKER = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")


class ConfigError(ValueError):
    """Raised when an explicit or existing configuration file is missing, unreadable, or malformed."""


def default_source_db_path() -> Path:
    return Path.home() / ".copilot" / "session-store.db"


def default_cache_dir_path() -> Path:
    return Path.home() / ".copilot" / "raw-memory" / "cache"


def default_config_file_path() -> Path:
    return Path.home() / ".copilot" / "raw-memory" / "config.json"


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        n = int(float(val)) if isinstance(val, str) else int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _clamp_float(val: Any, default: float, lo: float, hi: float) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if f != f or f == float("inf") or f == float("-inf"):
        return default
    return max(lo, min(hi, f))


def _parse_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
    return default


def _parse_str_list(val: Any, *, min_len: int = 1, max_items: int = 256, lower: bool = False) -> tuple[str, ...]:
    items: list[str] = []
    if isinstance(val, str):
        raw_items: Sequence[Any] = val.split(",")
    elif isinstance(val, (list, tuple, set, frozenset)):
        raw_items = list(val)
    else:
        return ()
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            continue
        s = item.strip()
        if lower:
            s = s.lower().strip(".")
        if len(s) < min_len:
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        items.append(s)
        if len(items) >= max_items:
            break
    return tuple(items)


def _normalize_mode_weights(raw: Any) -> dict[str, tuple[float, float, float, float]]:
    out = dict(DEFAULT_MODE_WEIGHTS)
    if not isinstance(raw, Mapping):
        return out
    for mode, default_w in DEFAULT_MODE_WEIGHTS.items():
        val = raw.get(mode)
        if val is None:
            continue
        parsed: list[float] | None = None
        if isinstance(val, (list, tuple)) and len(val) == 4:
            parsed = [_clamp_float(x, -1.0, 0.0, 10.0) for x in val]
        elif isinstance(val, Mapping):
            keys = ("bm25", "lex", "tech", "recency")
            if all(k in val for k in keys):
                parsed = [_clamp_float(val[k], -1.0, 0.0, 10.0) for k in keys]
        if parsed is None or any(x < 0.0 for x in parsed):
            continue
        total = sum(parsed)
        if total <= 0.0:
            out[mode] = default_w
        else:
            out[mode] = tuple(round(x / total, 6) for x in parsed)  # type: ignore[assignment]
    return out


def _parse_aliases(raw: Any) -> dict[str, tuple[str, ...]]:
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}
        try:
            raw = json.loads(s)
        except json.JSONDecodeError:
            print("[raw-memory] Ignoring invalid JSON in extra_bilingual_aliases", file=sys.stderr)
            return {}
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, tuple[str, ...]] = {}
    for k, v in raw.items():
        if not isinstance(k, str):
            continue
        key = k.strip()
        if not key:
            continue
        vals = _parse_str_list(v, min_len=2, max_items=16, lower=True)
        if vals:
            out[key] = vals
        if len(out) >= 200:
            break
    return out


def _parse_lab_marker(raw: Any, default: str = DEFAULT_LAB_DOMAIN_MARKER) -> str:
    if raw is None:
        return default
    if not isinstance(raw, str):
        return default
    s = raw.strip().lower().strip(".")
    if s == "":
        return ""
    if _RE_DOMAIN_MARKER.match(s):
        return s
    print("[raw-memory] Ignoring invalid lab_domain_marker; keeping default", file=sys.stderr)
    return default


def _env_active_usernames(
    env: Mapping[str, str],
    extra_redact_users: Sequence[str],
) -> tuple[str, ...]:
    names: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str, min_len: int) -> None:
        s = candidate.strip()
        if len(s) < min_len:
            return
        low = s.lower()
        if low in seen:
            return
        seen.add(low)
        names.append(s)

    env_user = (env.get("USERNAME") or env.get("USER") or "").strip()
    if env_user.lower() not in ("root", "user", "admin", "runner", "system"):
        _add(env_user, 4)
    for item in extra_redact_users:
        _add(item, 3)
    for item in env.get("RAW_MEMORY_REDACT_USERS", "").split(","):
        _add(item, 3)
    return tuple(names)


@dataclass(frozen=True)
class RawMemoryConfig:
    """Immutable validated configuration snapshot for raw-memory."""

    # Paths
    source_db: Path = field(default_factory=default_source_db_path)
    cache_dir: Path = field(default_factory=default_cache_dir_path)
    config_path: Path | None = None

    # Sync & lock timings
    reconcile_ttl_sec: float = DEFAULT_RECONCILE_TTL_SEC
    full_hash_reconcile_sec: float = DEFAULT_FULL_HASH_RECONCILE_SEC
    cache_busy_timeout_ms: int = DEFAULT_CACHE_BUSY_TIMEOUT_MS
    source_busy_timeout_ms: int = DEFAULT_SOURCE_BUSY_TIMEOUT_MS

    # Chunking & indexing (changes trigger cache auto-rebuild via config_fingerprint)
    max_chunk_units: int = DEFAULT_MAX_CHUNK_UNITS
    chunk_overlap_units: int = DEFAULT_CHUNK_OVERLAP_UNITS
    max_chunk_chars: int = DEFAULT_MAX_CHUNK_CHARS
    chunk_overlap_chars: int = DEFAULT_CHUNK_OVERLAP_CHARS
    cjk_unit_chars: int = DEFAULT_CJK_UNIT_CHARS
    max_turn_field_chars: int = DEFAULT_MAX_TURN_FIELD_CHARS
    extra_tech_keywords: tuple[str, ...] = ()

    # Retrieval, ranking & budgeting (read-time only; no rebuild needed)
    mode_weights: dict[str, tuple[float, float, float, float]] = field(
        default_factory=lambda: dict(DEFAULT_MODE_WEIGHTS)
    )
    recency_half_life_days: float = DEFAULT_RECENCY_HALF_LIFE_DAYS
    candidate_pool_size: int = DEFAULT_CANDIDATE_POOL_SIZE
    current_state_recent_pool: int = DEFAULT_CURRENT_STATE_RECENT_POOL
    max_fts_query_tokens: int = DEFAULT_MAX_FTS_QUERY_TOKENS
    max_response_budget_bytes: int = DEFAULT_MAX_RESPONSE_BUDGET_BYTES
    extra_bilingual_aliases: dict[str, tuple[str, ...]] = field(default_factory=dict)
    disable_default_bilingual_aliases: bool = False

    # Redaction boundary (changes trigger cache auto-rebuild via config_fingerprint)
    extra_redact_users: tuple[str, ...] = ()
    extra_personal_domains: tuple[str, ...] = ()
    extra_allowed_domains: tuple[str, ...] = ()
    lab_domain_marker: str = DEFAULT_LAB_DOMAIN_MARKER

    # Effective active OS + configured redact usernames (computed on load)
    effective_redact_users: tuple[str, ...] = ()

    @property
    def config_fingerprint(self) -> str:
        """
        Deterministic SHA-256 fingerprint of all knobs that affect persisted
        sanitized text, chunks, FTS tokens, or tech tokens.
        Raw usernames/domains are hashed one-way and never written plaintext to index_meta.
        """
        payload = {
            "max_chunk_units": self.max_chunk_units,
            "chunk_overlap_units": self.chunk_overlap_units,
            "max_chunk_chars": self.max_chunk_chars,
            "chunk_overlap_chars": self.chunk_overlap_chars,
            "cjk_unit_chars": self.cjk_unit_chars,
            "extra_tech_keywords": sorted(set(k.lower() for k in self.extra_tech_keywords)),
            "effective_redact_users": sorted(set(u.lower() for u in self.effective_redact_users)),
            "extra_personal_domains": sorted(set(d.lower().strip(".") for d in self.extra_personal_domains)),
            "extra_allowed_domains": sorted(set(d.lower().strip(".") for d in self.extra_allowed_domains)),
            "lab_domain_marker": self.lab_domain_marker,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_json_file(path: Path, *, required: bool) -> dict[str, Any]:
    if not path.exists():
        if required:
            raise ConfigError("Explicit configuration file does not exist")
        return {}
    if not path.is_file():
        raise ConfigError("Configuration path is not a regular file")
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError(f"Failed to read configuration file ({type(exc).__name__})") from exc
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in configuration file (line {exc.lineno}, col {exc.colno})") from exc
    if not isinstance(raw, dict):
        raise ConfigError("Configuration file root must be a JSON object")
    return raw


def load_config(
    *,
    config_path: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
    require_default_if_active: bool = False,
) -> RawMemoryConfig:
    """
    Load and validate configuration with precedence:
      overrides > environment variables > config JSON file > built-in defaults.

    Fail-closed rules:
      - Absent optional default (~/.copilot/raw-memory/config.json): uses built-in defaults
        unless `require_default_if_active=True` (previously active default config disappeared).
      - Missing explicit config_path / RAW_MEMORY_CONFIG: raises ConfigError.
      - Existing config file with invalid JSON, wrong root type, or read error: raises ConfigError.
    """
    environ = os.environ if env is None else env
    ov = dict(overrides) if overrides else {}

    # Resolve config file path
    cfg_file_spec = ov.get("config_path") or config_path or environ.get("RAW_MEMORY_CONFIG")
    if cfg_file_spec:
        resolved_cfg_path: Path | None = Path(str(cfg_file_spec)).expanduser()
        file_data = _load_json_file(resolved_cfg_path, required=True)
    else:
        default_cfg = default_config_file_path()
        if default_cfg.exists():
            resolved_cfg_path = default_cfg
            file_data = _load_json_file(default_cfg, required=True)
        elif require_default_if_active:
            raise ConfigError(
                "Previously active default config file is missing; refusing to revert to weaker defaults"
            )
        else:
            resolved_cfg_path = None
            file_data = {}

    def _pick(key: str, env_key: str | None = None, default: Any = None) -> Any:
        if key in ov and ov[key] is not None:
            return ov[key]
        if env_key and env_key in environ and environ[env_key] != "":
            return environ[env_key]
        if key in file_data and file_data[key] is not None:
            return file_data[key]
        return default

    # Paths
    src_raw = _pick("source_db", "RAW_MEMORY_SOURCE_DB", None)
    source_db = Path(str(src_raw)).expanduser() if src_raw else default_source_db_path()

    cache_raw = _pick("cache_dir", "RAW_MEMORY_CACHE_DIR", None)
    cache_dir = Path(str(cache_raw)).expanduser() if cache_raw else default_cache_dir_path()

    # Sync & lock timings
    reconcile_ttl_sec = _clamp_float(
        _pick("reconcile_ttl_sec", "RAW_MEMORY_RECONCILE_TTL_SEC"),
        DEFAULT_RECONCILE_TTL_SEC,
        0.0,
        3600.0,
    )
    full_hash_reconcile_sec = _clamp_float(
        _pick("full_hash_reconcile_sec", "RAW_MEMORY_FULL_HASH_RECONCILE_SEC"),
        DEFAULT_FULL_HASH_RECONCILE_SEC,
        0.0,
        86400.0,
    )
    cache_busy_timeout_ms = _clamp_int(
        _pick("cache_busy_timeout_ms", "RAW_MEMORY_CACHE_BUSY_TIMEOUT_MS"),
        DEFAULT_CACHE_BUSY_TIMEOUT_MS,
        50,
        60000,
    )
    source_busy_timeout_ms = _clamp_int(
        _pick("source_busy_timeout_ms", "RAW_MEMORY_SOURCE_BUSY_TIMEOUT_MS"),
        DEFAULT_SOURCE_BUSY_TIMEOUT_MS,
        50,
        30000,
    )

    # Chunking & indexing
    max_chunk_units = _clamp_int(
        _pick("max_chunk_units", "RAW_MEMORY_MAX_CHUNK_UNITS"),
        DEFAULT_MAX_CHUNK_UNITS,
        40,
        1000,
    )
    chunk_overlap_units = _clamp_int(
        _pick("chunk_overlap_units", "RAW_MEMORY_CHUNK_OVERLAP_UNITS"),
        DEFAULT_CHUNK_OVERLAP_UNITS,
        0,
        max(0, max_chunk_units // 2),
    )
    max_chunk_chars = _clamp_int(
        _pick("max_chunk_chars", "RAW_MEMORY_MAX_CHUNK_CHARS"),
        DEFAULT_MAX_CHUNK_CHARS,
        300,
        8000,
    )
    chunk_overlap_chars = _clamp_int(
        _pick("chunk_overlap_chars", "RAW_MEMORY_CHUNK_OVERLAP_CHARS"),
        DEFAULT_CHUNK_OVERLAP_CHARS,
        0,
        max(0, max_chunk_chars // 2),
    )
    cjk_unit_chars = _clamp_int(
        _pick("cjk_unit_chars", "RAW_MEMORY_CJK_UNIT_CHARS"),
        DEFAULT_CJK_UNIT_CHARS,
        2,
        24,
    )
    max_turn_field_chars = _clamp_int(
        _pick("max_turn_field_chars", "RAW_MEMORY_MAX_TURN_FIELD_CHARS"),
        DEFAULT_MAX_TURN_FIELD_CHARS,
        500,
        50000,
    )
    extra_tech_keywords = _parse_str_list(
        _pick("extra_tech_keywords", "RAW_MEMORY_EXTRA_TECH_KEYWORDS", ()),
        min_len=2,
        max_items=200,
        lower=True,
    )

    # Retrieval, ranking & budgeting
    raw_weights = ov.get("mode_weights")
    if raw_weights is None and "RAW_MEMORY_MODE_WEIGHTS" in environ and environ["RAW_MEMORY_MODE_WEIGHTS"].strip():
        try:
            raw_weights = json.loads(environ["RAW_MEMORY_MODE_WEIGHTS"])
        except json.JSONDecodeError:
            print("[raw-memory] Ignoring invalid JSON in RAW_MEMORY_MODE_WEIGHTS", file=sys.stderr)
            raw_weights = None
    if raw_weights is None:
        raw_weights = file_data.get("mode_weights")
    mode_weights = _normalize_mode_weights(raw_weights)

    recency_half_life_days = _clamp_float(
        _pick("recency_half_life_days", "RAW_MEMORY_RECENCY_HALF_LIFE_DAYS"),
        DEFAULT_RECENCY_HALF_LIFE_DAYS,
        0.0,
        3650.0,
    )
    candidate_pool_size = _clamp_int(
        _pick("candidate_pool_size", "RAW_MEMORY_CANDIDATE_POOL_SIZE"),
        DEFAULT_CANDIDATE_POOL_SIZE,
        16,
        1024,
    )
    current_state_recent_pool = _clamp_int(
        _pick("current_state_recent_pool", "RAW_MEMORY_CURRENT_STATE_RECENT_POOL"),
        DEFAULT_CURRENT_STATE_RECENT_POOL,
        8,
        256,
    )
    max_fts_query_tokens = _clamp_int(
        _pick("max_fts_query_tokens", "RAW_MEMORY_MAX_FTS_QUERY_TOKENS"),
        DEFAULT_MAX_FTS_QUERY_TOKENS,
        4,
        128,
    )
    max_response_budget_bytes = _clamp_int(
        _pick("max_response_budget_bytes", "RAW_MEMORY_MAX_RESPONSE_BUDGET_BYTES"),
        DEFAULT_MAX_RESPONSE_BUDGET_BYTES,
        2048,
        200000,
    )
    extra_bilingual_aliases = _parse_aliases(
        _pick("extra_bilingual_aliases", "RAW_MEMORY_EXTRA_BILINGUAL_ALIASES", {})
    )
    disable_default_bilingual_aliases = _parse_bool(
        _pick("disable_default_bilingual_aliases", "RAW_MEMORY_DISABLE_DEFAULT_BILINGUAL_ALIASES", False),
        False,
    )

    # Redaction boundary (merge file + env for list-style extra_redact_users if env RAW_MEMORY_REDACT_USERS is set)
    file_redact_users = _parse_str_list(file_data.get("extra_redact_users", ()), min_len=3, max_items=64)
    ov_redact_users = (
        _parse_str_list(ov["extra_redact_users"], min_len=3, max_items=64)
        if "extra_redact_users" in ov and ov["extra_redact_users"] is not None
        else None
    )
    extra_redact_users = ov_redact_users if ov_redact_users is not None else file_redact_users
    effective_redact_users = _env_active_usernames(environ, extra_redact_users)

    extra_personal_domains = _parse_str_list(
        _pick("extra_personal_domains", "RAW_MEMORY_EXTRA_PERSONAL_DOMAINS", ()),
        min_len=3,
        max_items=128,
        lower=True,
    )
    extra_allowed_domains = _parse_str_list(
        _pick("extra_allowed_domains", "RAW_MEMORY_EXTRA_ALLOWED_DOMAINS", ()),
        min_len=3,
        max_items=256,
        lower=True,
    )

    # Note: allow explicit empty string "" in env/file/overrides to disable marker discovery
    if "lab_domain_marker" in ov and ov["lab_domain_marker"] is not None:
        raw_marker: Any = ov["lab_domain_marker"]
    elif "RAW_MEMORY_LAB_DOMAIN_MARKER" in environ:
        raw_marker = environ["RAW_MEMORY_LAB_DOMAIN_MARKER"]
    elif "lab_domain_marker" in file_data and file_data["lab_domain_marker"] is not None:
        raw_marker = file_data["lab_domain_marker"]
    else:
        raw_marker = DEFAULT_LAB_DOMAIN_MARKER
    lab_domain_marker = _parse_lab_marker(raw_marker, DEFAULT_LAB_DOMAIN_MARKER)

    return RawMemoryConfig(
        source_db=source_db,
        cache_dir=cache_dir,
        config_path=resolved_cfg_path,
        reconcile_ttl_sec=reconcile_ttl_sec,
        full_hash_reconcile_sec=full_hash_reconcile_sec,
        cache_busy_timeout_ms=cache_busy_timeout_ms,
        source_busy_timeout_ms=source_busy_timeout_ms,
        max_chunk_units=max_chunk_units,
        chunk_overlap_units=chunk_overlap_units,
        max_chunk_chars=max_chunk_chars,
        chunk_overlap_chars=chunk_overlap_chars,
        cjk_unit_chars=cjk_unit_chars,
        max_turn_field_chars=max_turn_field_chars,
        extra_tech_keywords=extra_tech_keywords,
        mode_weights=mode_weights,
        recency_half_life_days=recency_half_life_days,
        candidate_pool_size=candidate_pool_size,
        current_state_recent_pool=current_state_recent_pool,
        max_fts_query_tokens=max_fts_query_tokens,
        max_response_budget_bytes=max_response_budget_bytes,
        extra_bilingual_aliases=extra_bilingual_aliases,
        disable_default_bilingual_aliases=disable_default_bilingual_aliases,
        extra_redact_users=extra_redact_users,
        extra_personal_domains=extra_personal_domains,
        extra_allowed_domains=extra_allowed_domains,
        lab_domain_marker=lab_domain_marker,
        effective_redact_users=effective_redact_users,
    )
