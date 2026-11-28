#!/usr/bin/env python3
"""
Cross-platform zero-dependency installer for copilot-raw-memory-mcp
(Windows, macOS, Linux; Python 3.10+ stdlib only).

Default mode (`python install.py`):
  - Registers this cloned repo's `server.py` in `~/.copilot/mcp-config.json`
    while preserving ALL existing MCP servers (writing a timestamped backup
    before atomic replacement).
  - Sets `RAW_MEMORY_CACHE_DIR` to `~/.copilot/raw-memory/cache` so the git
    working tree remains clean.
  - Installs `skills/raw-memory-recall/SKILL.md` to
    `~/.copilot/skills/raw-memory-recall/SKILL.md` (unless `--no-skill`).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator, Sequence

REPO_ROOT = Path(__file__).resolve().parent
SERVER_KEY = "raw-memory"
SKILL_NAME = "raw-memory-recall"
RUNTIME_FILES = (
    "server.py",
    "indexer.py",
    "sources.py",
    "retriever.py",
    "sanitizer.py",
    "config.py",
    "config.example.json",
)


def _harden_posix_dir(path: Path, mode: int = 0o700) -> None:
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _validate_python_executable(python_exe: str) -> None:
    """Verify the target Python interpreter executes, is >= 3.10, and has SQLite FTS5."""
    probe = (
        "import sqlite3, sys; "
        "assert sys.version_info >= (3, 10), f'Python 3.10+ required (found {sys.version.split()[0]})'; "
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
        raise RuntimeError(f"Cannot execute Python interpreter '{python_exe}': {exc}") from exc
    if proc.returncode != 0 or "RAW_MEMORY_PY_OK" not in proc.stdout:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(
            f"Python interpreter '{python_exe}' failed Python 3.10+ / SQLite FTS5 validation: {detail}"
        )


@contextlib.contextmanager
def _advisory_file_lock(target: Path, *, timeout_sec: float = 5.0) -> Iterator[None]:
    """Cross-platform exclusive lockfile guarding concurrent mcp-config.json mutations."""
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_name(f"{target.name}.lock")
    deadline = time.monotonic() + timeout_sec
    fd: int | None = None
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            os.close(fd)
            fd = None
            break
        except FileExistsError:
            try:
                if (time.time() - lock_path.stat().st_mtime) > 60.0:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for config lock: {lock_path}")
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _atomic_write_text(
    target: Path,
    content: str,
    *,
    expected_orig_bytes: bytes | None = None,
    private_mode: bool = False,
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        if private_mode and os.name != "nt" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if expected_orig_bytes is not None:
            current = target.read_bytes() if target.exists() else None
            if current != expected_orig_bytes:
                raise RuntimeError(
                    f"Concurrent modification detected on {target}; aborting to preserve sibling entries."
                )
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _backup_bytes(path: Path, raw_bytes: bytes) -> Path:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.bak.{stamp}")
    backup.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(backup), flags, 0o600)
    try:
        if os.name != "nt" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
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
        raise ValueError(f"Existing MCP config is not valid JSON ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Existing MCP config root must be a JSON object ({path})")
    servers = data.get("mcpServers")
    if servers is None:
        data["mcpServers"] = {}
    elif not isinstance(servers, dict):
        raise ValueError(f"Existing MCP config 'mcpServers' must be a JSON object ({path})")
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
    # Preserve existing custom RAW_MEMORY_* env vars when upgrading an existing registration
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
    return {
        "type": "local",
        "command": python_exe,
        "args": ["-u", str(server_script)],
        "env": env,
        "tools": ["*"],
    }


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
        help="Print planned actions without writing or deleting any files.",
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
    return parser.parse_args(argv)


def run_install(args: argparse.Namespace) -> int:
    mcp_config_path = args.mcp_config.expanduser().resolve()
    skill_base = args.skill_dir.expanduser().resolve()
    skill_target = skill_base / SKILL_NAME / "SKILL.md"
    cache_dir = args.cache_dir.expanduser().resolve()
    install_dir = args.install_dir.expanduser().resolve()
    config_path = args.config_path.expanduser().resolve() if args.config_path is not None else None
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
                with _advisory_file_lock(mcp_config_path):
                    data, orig_bytes = _load_mcp_config_bytes(mcp_config_path)
                    servers = data["mcpServers"]
                    if SERVER_KEY in servers:
                        assert orig_bytes is not None
                        backup = _backup_bytes(mcp_config_path, orig_bytes)
                        del servers[SERVER_KEY]
                        _atomic_write_text(
                            mcp_config_path,
                            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                            expected_orig_bytes=orig_bytes,
                            private_mode=True,
                        )
                        print(f"Backed up MCP config to: {backup}")
                        print(f"Removed '{SERVER_KEY}' from: {mcp_config_path}")
                    else:
                        print(f"{prefix}'{SERVER_KEY}' not present in {mcp_config_path}; nothing to remove.")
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

        cfg_mod._parse_sources_env_modes(args.sources)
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
        print(f"{prefix}Would register '{SERVER_KEY}' in {mcp_config_path}:")
        print(json.dumps({SERVER_KEY: entry}, indent=2, ensure_ascii=False))
    else:
        with _advisory_file_lock(mcp_config_path):
            data, orig_bytes = _load_mcp_config_bytes(mcp_config_path)
            entry = _build_server_entry(
                python_exe=str(args.python_exe),
                server_script=server_script,
                cache_dir=cache_dir,
                config_path=config_path,
                sources_spec=sources_spec,
                existing_entry=data["mcpServers"].get(SERVER_KEY),
            )
            if orig_bytes is not None:
                backup = _backup_bytes(mcp_config_path, orig_bytes)
                print(f"Backed up existing MCP config to: {backup}")
            data["mcpServers"][SERVER_KEY] = entry
            _atomic_write_text(
                mcp_config_path,
                json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                expected_orig_bytes=orig_bytes,
                private_mode=True,
            )
            print(f"Registered '{SERVER_KEY}' in: {mcp_config_path}")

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
