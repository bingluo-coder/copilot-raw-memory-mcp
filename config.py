#!/usr/bin/env python3
"""
Validated, clamped configuration loader for copilot-raw-memory-mcp (v1.1 multi-source).

Precedence (highest to lowest):
  1. Explicit constructor/function overrides (used in tests or programmatic callers)
  2. Environment variables (RAW_MEMORY_*)
  3. Optional JSON config file (RAW_MEMORY_CONFIG or ~/.copilot/raw-memory/config.json)
  4. Built-in defaults (copilot-cli enabled; additional local adapters opt-in disabled)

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
DEFAULT_MAX_SESSION_FILE_MB = 50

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

BUILTIN_SOURCE_NAMES: tuple[str, ...] = (
    "copilot-cli",
    "opencode",
    "vscode-copilot",
    "codex",
    "claude-code",
)
VALID_SOURCE_MODES = frozenset({"enabled", "auto", "disabled"})
_RE_DOMAIN_MARKER = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_RE_EXTRA_ALIAS = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")


class ConfigError(ValueError):
    """Raised when an explicit or existing configuration file is missing, unreadable, or malformed."""


def default_source_db_path() -> Path:
    return Path.home() / ".copilot" / "session-store.db"


def default_opencode_db_path() -> Path:
    return Path.home() / ".local" / "share" / "opencode" / "opencode.db"


def default_vscode_user_dirs(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    environ = os.environ if env is None else env
    if os.name == "nt":
        appdata = environ.get("APPDATA")
        base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
        return (base / "Code" / "User", base / "Code - Insiders" / "User")
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
        return (base / "Code" / "User", base / "Code - Insiders" / "User")
    base = Path.home() / ".config"
    return (base / "Code" / "User", base / "Code - Insiders" / "User")


def default_codex_sessions_dir() -> Path:
    return Path.home() / ".codex" / "sessions"


def default_claude_projects_dir() -> Path:
    return Path.home() / ".claude" / "projects"


def default_cache_dir_path() -> Path:
    return Path.home() / ".copilot" / "raw-memory" / "cache"


def default_config_file_path() -> Path:
    return Path.home() / ".copilot" / "raw-memory" / "config.json"


def default_policy_latch_path() -> Path:
    """Independent active-policy latch stored beside the default config.json."""
    return default_config_file_path().with_name(".policy_latch")


def write_policy_latch(latch_path: Path | None = None) -> None:
    """Record active default-config latch (mode 0600 on POSIX; zero secrets or paths)."""
    target = default_policy_latch_path() if latch_path is None else latch_path
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(target), flags, 0o600)
        try:
            if os.name != "nt" and hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, b"active=1\n")
        finally:
            os.close(fd)
    except FileExistsError:
        pass
    except OSError:
        pass


def normalize_canonical_path_str(path: Path) -> str:
    """Resolve symlinks when possible and normalize OS casing for canonical identity hashing."""
    expanded = path.expanduser()
    try:
        resolved = expanded.resolve()
    except OSError:
        resolved = expanded
    s = str(resolved)
    if os.name == "nt":
        if s.startswith("\\\\?\\"):
            s = s[4:]
        s = os.path.normcase(s)
    return s


def root_id_for_path(path: Path) -> str:
    """Deterministic opaque 16-hex identifier for a configured source root."""
    return hashlib.sha256(normalize_canonical_path_str(path).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class SourceSpec:
    """Normalized configuration for one single-machine local session source."""

    name: str
    mode: str = "disabled"  # "enabled" | "auto" | "disabled"
    path_origin: str = "default"  # "default" | "explicit"
    configured_roots: tuple[Path, ...] = ()
    include_reasoning: bool = False
    include_synthetic: bool = False

    def canonical_roots(self) -> tuple[str, ...]:
        return tuple(normalize_canonical_path_str(p) for p in self.configured_roots)

    def identity_descriptor(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "mode": self.mode,
            "path_origin": self.path_origin,
            "configured_roots": list(self.canonical_roots()),
        }

    def identity_sha256(self) -> str:
        canonical = json.dumps(self.identity_descriptor(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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


def _parse_mode(raw: Any, default: str, source_name: str) -> str:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ConfigError(f"Invalid mode for source '{source_name}'; must be enabled, auto, or disabled")
    val = raw.strip().lower()
    if val not in VALID_SOURCE_MODES:
        raise ConfigError(f"Invalid mode '{val}' for source '{source_name}'; must be enabled, auto, or disabled")
    return val


def _parse_paths_list(raw: Any, source_name: str) -> tuple[Path, ...]:
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.split(os.pathsep) if p.strip()]
    elif isinstance(raw, (list, tuple)):
        parts = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise ConfigError(f"Invalid path entry for source '{source_name}'")
            parts.append(item.strip())
    else:
        raise ConfigError(f"Paths for source '{source_name}' must be a string or list of strings")
    if not parts:
        raise ConfigError(f"Explicit paths for source '{source_name}' cannot be empty")
    return tuple(Path(p).expanduser() for p in parts)


def _parse_sources_env_modes(raw_env: str) -> dict[str, str]:
    """
    Parse RAW_MEMORY_SOURCES env var (e.g. 'copilot-cli,opencode,vscode-copilot:auto').
    Built-in sources omitted from a non-empty RAW_MEMORY_SOURCES default to 'disabled'.
    """
    modes = {name: "disabled" for name in BUILTIN_SOURCE_NAMES}
    tokens = [t.strip() for t in raw_env.split(",") if t.strip()]
    if not tokens:
        raise ConfigError("RAW_MEMORY_SOURCES cannot be empty when specified")
    for tok in tokens:
        if ":" in tok:
            name_part, mode_part = tok.split(":", 1)
            name = name_part.strip().lower()
            mode = mode_part.strip().lower()
        else:
            name = tok.strip().lower()
            mode = "enabled"
        if name not in BUILTIN_SOURCE_NAMES:
            raise ConfigError(f"Unknown source '{name}' in RAW_MEMORY_SOURCES")
        if mode not in VALID_SOURCE_MODES:
            raise ConfigError(f"Invalid mode '{mode}' for source '{name}' in RAW_MEMORY_SOURCES")
        modes[name] = mode
    return modes


def _build_sources(
    file_data: Mapping[str, Any],
    environ: Mapping[str, str],
    ov: Mapping[str, Any],
) -> tuple[SourceSpec, ...]:
    raw_file_sources = file_data.get("sources")
    if raw_file_sources is not None and not isinstance(raw_file_sources, Mapping):
        raise ConfigError("'sources' in configuration file must be a JSON object")
    file_sources: Mapping[str, Any] = raw_file_sources or {}
    for k in file_sources:
        if k not in BUILTIN_SOURCE_NAMES:
            raise ConfigError(f"Unknown built-in source '{k}' in config 'sources'")

    ov_sources_raw = ov.get("sources")
    ov_sources: Mapping[str, Any] = ov_sources_raw if isinstance(ov_sources_raw, Mapping) else {}

    # Check conflict between legacy top-level source_db and nested sources["copilot-cli"].path in config.json
    file_top_src_db = file_data.get("source_db")
    file_cop_cfg = file_sources.get("copilot-cli")
    if file_cop_cfg is not None and not isinstance(file_cop_cfg, Mapping):
        raise ConfigError("'sources.copilot-cli' must be a JSON object")
    file_nested_cop_path = file_cop_cfg.get("path") if isinstance(file_cop_cfg, Mapping) else None
    if file_top_src_db and file_nested_cop_path:
        norm_top = normalize_canonical_path_str(Path(str(file_top_src_db)))
        norm_nest = normalize_canonical_path_str(Path(str(file_nested_cop_path)))
        if norm_top != norm_nest:
            raise ConfigError(
                "Conflicting 'source_db' and 'sources.copilot-cli.path' in config file; specify only one"
            )

    # Env RAW_MEMORY_SOURCES overrides file modes for built-in sources
    env_modes: dict[str, str] | None = None
    if "RAW_MEMORY_SOURCES" in environ and environ["RAW_MEMORY_SOURCES"].strip():
        env_modes = _parse_sources_env_modes(environ["RAW_MEMORY_SOURCES"])

    specs: list[SourceSpec] = []

    def _entry_dict(name: str) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
        fc = file_sources.get(name)
        if fc is not None and not isinstance(fc, Mapping):
            raise ConfigError(f"'sources.{name}' must be a JSON object")
        oc = ov_sources.get(name)
        if oc is not None and not isinstance(oc, Mapping):
            raise ConfigError(f"override 'sources.{name}' must be a mapping")
        return (fc or {}), (oc or {})

    # 1. copilot-cli (default: enabled)
    fc, oc = _entry_dict("copilot-cli")
    cop_default_mode = "enabled"
    cop_mode = _parse_mode(
        oc.get("mode") if "mode" in oc else (env_modes["copilot-cli"] if env_modes is not None else fc.get("mode")),
        cop_default_mode,
        "copilot-cli",
    )
    if ov.get("source_db") is not None:
        cop_roots = (Path(str(ov["source_db"])).expanduser(),)
        cop_origin = "explicit"
    elif oc.get("path") is not None:
        cop_roots = (Path(str(oc["path"])).expanduser(),)
        cop_origin = "explicit"
    elif environ.get("RAW_MEMORY_SOURCE_DB"):
        cop_roots = (Path(environ["RAW_MEMORY_SOURCE_DB"]).expanduser(),)
        cop_origin = "explicit"
    elif file_nested_cop_path is not None:
        cop_roots = (Path(str(file_nested_cop_path)).expanduser(),)
        cop_origin = "explicit"
    elif file_top_src_db is not None:
        cop_roots = (Path(str(file_top_src_db)).expanduser(),)
        cop_origin = "explicit"
    else:
        cop_roots = (default_source_db_path(),)
        cop_origin = "default"
    specs.append(SourceSpec(name="copilot-cli", mode=cop_mode, path_origin=cop_origin, configured_roots=cop_roots))

    # 2. opencode (default: disabled — opt-in!)
    fc, oc = _entry_dict("opencode")
    oc_mode = _parse_mode(
        oc.get("mode") if "mode" in oc else (env_modes["opencode"] if env_modes is not None else fc.get("mode")),
        "disabled",
        "opencode",
    )
    if oc.get("path") is not None:
        oc_roots = (Path(str(oc["path"])).expanduser(),)
        oc_origin = "explicit"
    elif environ.get("RAW_MEMORY_OPENCODE_DB"):
        oc_roots = (Path(environ["RAW_MEMORY_OPENCODE_DB"]).expanduser(),)
        oc_origin = "explicit"
    elif fc.get("path") is not None:
        oc_roots = (Path(str(fc["path"])).expanduser(),)
        oc_origin = "explicit"
    else:
        oc_roots = (default_opencode_db_path(),)
        oc_origin = "default"
    oc_reasoning = _parse_bool(
        oc.get("include_reasoning")
        if "include_reasoning" in oc
        else (
            environ.get("RAW_MEMORY_OPENCODE_INCLUDE_REASONING")
            if environ.get("RAW_MEMORY_OPENCODE_INCLUDE_REASONING") not in (None, "")
            else fc.get("include_reasoning", False)
        ),
        False,
    )
    oc_synthetic = _parse_bool(
        oc.get("include_synthetic")
        if "include_synthetic" in oc
        else (
            environ.get("RAW_MEMORY_OPENCODE_INCLUDE_SYNTHETIC")
            if environ.get("RAW_MEMORY_OPENCODE_INCLUDE_SYNTHETIC") not in (None, "")
            else fc.get("include_synthetic", False)
        ),
        False,
    )
    specs.append(
        SourceSpec(
            name="opencode",
            mode=oc_mode,
            path_origin=oc_origin,
            configured_roots=oc_roots,
            include_reasoning=oc_reasoning,
            include_synthetic=oc_synthetic,
        )
    )

    # 3. vscode-copilot (default: disabled — opt-in!)
    fc, oc = _entry_dict("vscode-copilot")
    vs_mode = _parse_mode(
        oc.get("mode") if "mode" in oc else (env_modes["vscode-copilot"] if env_modes is not None else fc.get("mode")),
        "disabled",
        "vscode-copilot",
    )
    if oc.get("paths") is not None:
        vs_roots = _parse_paths_list(oc["paths"], "vscode-copilot")
        vs_origin = "explicit"
    elif oc.get("path") is not None:
        vs_roots = _parse_paths_list([str(oc["path"])], "vscode-copilot")
        vs_origin = "explicit"
    elif environ.get("RAW_MEMORY_VSCODE_DIRS"):
        vs_roots = _parse_paths_list(environ["RAW_MEMORY_VSCODE_DIRS"], "vscode-copilot")
        vs_origin = "explicit"
    elif fc.get("paths") is not None:
        vs_roots = _parse_paths_list(fc["paths"], "vscode-copilot")
        vs_origin = "explicit"
    elif fc.get("path") is not None:
        vs_roots = _parse_paths_list([str(fc["path"])], "vscode-copilot")
        vs_origin = "explicit"
    else:
        vs_roots = default_vscode_user_dirs(environ)
        vs_origin = "default"
    specs.append(SourceSpec(name="vscode-copilot", mode=vs_mode, path_origin=vs_origin, configured_roots=vs_roots))

    # 4. codex (default: disabled — opt-in!)
    fc, oc = _entry_dict("codex")
    cx_mode = _parse_mode(
        oc.get("mode") if "mode" in oc else (env_modes["codex"] if env_modes is not None else fc.get("mode")),
        "disabled",
        "codex",
    )
    if oc.get("path") is not None:
        cx_roots = (Path(str(oc["path"])).expanduser(),)
        cx_origin = "explicit"
    elif environ.get("RAW_MEMORY_CODEX_DIR"):
        cx_roots = (Path(environ["RAW_MEMORY_CODEX_DIR"]).expanduser(),)
        cx_origin = "explicit"
    elif fc.get("path") is not None:
        cx_roots = (Path(str(fc["path"])).expanduser(),)
        cx_origin = "explicit"
    else:
        cx_roots = (default_codex_sessions_dir(),)
        cx_origin = "default"
    specs.append(SourceSpec(name="codex", mode=cx_mode, path_origin=cx_origin, configured_roots=cx_roots))

    # 5. claude-code (default: disabled — opt-in!)
    fc, oc = _entry_dict("claude-code")
    cl_mode = _parse_mode(
        oc.get("mode") if "mode" in oc else (env_modes["claude-code"] if env_modes is not None else fc.get("mode")),
        "disabled",
        "claude-code",
    )
    if oc.get("path") is not None:
        cl_roots = (Path(str(oc["path"])).expanduser(),)
        cl_origin = "explicit"
    elif environ.get("RAW_MEMORY_CLAUDE_DIR"):
        cl_roots = (Path(environ["RAW_MEMORY_CLAUDE_DIR"]).expanduser(),)
        cl_origin = "explicit"
    elif fc.get("path") is not None:
        cl_roots = (Path(str(fc["path"])).expanduser(),)
        cl_origin = "explicit"
    else:
        cl_roots = (default_claude_projects_dir(),)
        cl_origin = "default"
    specs.append(SourceSpec(name="claude-code", mode=cl_mode, path_origin=cl_origin, configured_roots=cl_roots))

    # 6. Optional local extra_copilot_dbs -> copilot-extra:<alias>
    extra_dbs_raw = ov.get("extra_copilot_dbs") if "extra_copilot_dbs" in ov else file_data.get("extra_copilot_dbs")
    if extra_dbs_raw is not None:
        if not isinstance(extra_dbs_raw, Mapping):
            raise ConfigError("'extra_copilot_dbs' must be a JSON object mapping alias -> local file path")
        for alias_raw, db_path_raw in sorted(extra_dbs_raw.items()):
            if not isinstance(alias_raw, str) or not _RE_EXTRA_ALIAS.match(alias_raw.strip().lower()):
                raise ConfigError(f"Invalid extra_copilot_dbs alias '{alias_raw}'")
            if not isinstance(db_path_raw, str) or not db_path_raw.strip():
                raise ConfigError(f"Invalid path for extra_copilot_dbs alias '{alias_raw}'")
            alias = alias_raw.strip().lower()
            specs.append(
                SourceSpec(
                    name=f"copilot-extra:{alias}",
                    mode="enabled",
                    path_origin="explicit",
                    configured_roots=(Path(db_path_raw.strip()).expanduser(),),
                )
            )

    return tuple(specs)


def _default_sources() -> tuple[SourceSpec, ...]:
    return (
        SourceSpec(name="copilot-cli", mode="enabled", path_origin="default", configured_roots=(default_source_db_path(),)),
        SourceSpec(name="opencode", mode="disabled", path_origin="default", configured_roots=(default_opencode_db_path(),)),
        SourceSpec(name="vscode-copilot", mode="disabled", path_origin="default", configured_roots=default_vscode_user_dirs()),
        SourceSpec(name="codex", mode="disabled", path_origin="default", configured_roots=(default_codex_sessions_dir(),)),
        SourceSpec(name="claude-code", mode="disabled", path_origin="default", configured_roots=(default_claude_projects_dir(),)),
    )


@dataclass(frozen=True)
class RawMemoryConfig:
    """Immutable validated configuration snapshot for copilot-raw-memory-mcp."""

    # Paths (source_db mirrors copilot-cli root for v1.0 backward compatibility)
    source_db: Path = field(default_factory=default_source_db_path)
    cache_dir: Path = field(default_factory=default_cache_dir_path)
    config_path: Path | None = None
    used_default_config: bool = False

    # Multi-source definitions
    sources: tuple[SourceSpec, ...] = field(default_factory=_default_sources)
    max_session_file_mb: int = DEFAULT_MAX_SESSION_FILE_MB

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

    def active_source_specs(self) -> tuple[SourceSpec, ...]:
        return tuple(s for s in self.sources if s.mode != "disabled")

    def active_source_names(self) -> tuple[str, ...]:
        return tuple(s.name for s in self.sources if s.mode != "disabled")

    def source_spec(self, name: str) -> SourceSpec | None:
        for s in self.sources:
            if s.name == name:
                return s
        return None

    def compute_sources_identity_sha256(self) -> str:
        """
        Compute complete canonical SHA-256 over ALL configured sources (including disabled
        and currently absent roots), resolving symlinks fresh on every call.
        """
        descriptors = [s.identity_descriptor() for s in sorted(self.sources, key=lambda x: x.name)]
        canonical = json.dumps(descriptors, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @property
    def sources_identity_sha256(self) -> str:
        return self.compute_sources_identity_sha256()

    @property
    def config_fingerprint(self) -> str:
        """
        Deterministic SHA-256 fingerprint of all knobs that affect persisted
        sanitized text, chunks, FTS tokens, tech tokens, or adapter inclusion.
        Raw usernames/domains/paths are hashed one-way and never stored plaintext in index_meta.
        """
        payload = {
            "max_chunk_units": self.max_chunk_units,
            "chunk_overlap_units": self.chunk_overlap_units,
            "max_chunk_chars": self.max_chunk_chars,
            "chunk_overlap_chars": self.chunk_overlap_chars,
            "cjk_unit_chars": self.cjk_unit_chars,
            "max_session_file_mb": self.max_session_file_mb,
            "extra_tech_keywords": sorted(set(k.lower() for k in self.extra_tech_keywords)),
            "effective_redact_users": sorted(set(u.lower() for u in self.effective_redact_users)),
            "extra_personal_domains": sorted(set(d.lower().strip(".") for d in self.extra_personal_domains)),
            "extra_allowed_domains": sorted(set(d.lower().strip(".") for d in self.extra_allowed_domains)),
            "lab_domain_marker": self.lab_domain_marker,
            "sources_policy": [
                {
                    "name": s.name,
                    "mode": s.mode,
                    "include_reasoning": s.include_reasoning,
                    "include_synthetic": s.include_synthetic,
                }
                for s in sorted(self.sources, key=lambda x: x.name)
            ],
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
        unless `require_default_if_active=True` OR the independent `.policy_latch` exists.
      - Missing explicit config_path / RAW_MEMORY_CONFIG: raises ConfigError.
      - Existing config file with invalid JSON, wrong root type, or read error: raises ConfigError.
    """
    environ = os.environ if env is None else env
    ov = dict(overrides) if overrides else {}

    used_default_config = False
    cfg_file_spec = ov.get("config_path") or config_path or environ.get("RAW_MEMORY_CONFIG")
    if cfg_file_spec:
        resolved_cfg_path: Path | None = Path(str(cfg_file_spec)).expanduser()
        file_data = _load_json_file(resolved_cfg_path, required=True)
    else:
        default_cfg = default_config_file_path()
        latch_path = default_policy_latch_path()
        if default_cfg.exists():
            resolved_cfg_path = default_cfg
            used_default_config = True
            file_data = _load_json_file(default_cfg, required=True)
        elif require_default_if_active or latch_path.exists():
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

    # Multi-source definitions + legacy source_db mirror
    sources = _build_sources(file_data, environ, ov)
    cop_spec = next(s for s in sources if s.name == "copilot-cli")
    source_db = cop_spec.configured_roots[0]

    cache_raw = _pick("cache_dir", "RAW_MEMORY_CACHE_DIR", None)
    cache_dir = Path(str(cache_raw)).expanduser() if cache_raw else default_cache_dir_path()

    max_session_file_mb = _clamp_int(
        _pick("max_session_file_mb", "RAW_MEMORY_MAX_SESSION_FILE_MB"),
        DEFAULT_MAX_SESSION_FILE_MB,
        1,
        500,
    )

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

    # Redaction boundary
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
        used_default_config=used_default_config,
        sources=sources,
        max_session_file_mb=max_session_file_mb,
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
