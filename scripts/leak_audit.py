#!/usr/bin/env python3
"""
Repository leak, hygiene, and cross-file consistency audit for copilot-raw-memory-mcp.
Pure Python 3.10+ stdlib; runnable locally and in CI (`python scripts/leak_audit.py`).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import config as cfg_mod
import retriever
import server

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv"}
SKIP_BINARY_BYTECODE = {".pyc", ".pyo"}

RE_FORBIDDEN_DB = re.compile(r"\.(?:db|sqlite\d*)(?:-(?:wal|shm|journal))?$", re.I)
FORBIDDEN_NAMES = frozenset({"config.json", ".env"})

# Synthetic fixture allowances strictly limited to tests/
TEST_SAFE_USERS = {"<user>", "Public", "Default", "Shared", "secretalice"}
DOC_SAFE_USERS = {"<user>", "Public", "Default", "Shared"}

RE_WIN_PATH = re.compile(r"[A-Za-z]:\\Users\\([A-Za-z0-9._<>-]+)", re.I)
RE_UNIX_PATH = re.compile(r"/(?:home|Users)/([A-Za-z0-9._<>-]+)", re.I)
RE_SECRET_LITERALS = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("age_secret_key", re.compile(r"AGE-SECRET-KEY-1[0-9A-Za-z]{20,}")),
    ("github_token", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("wxid_literal", re.compile(r"\bwxid_[A-Za-z0-9_-]{4,}\b", re.I)),
]
RE_REAL_DDNS = re.compile(r"([A-Za-z0-9_<>.-]+)\.sn\.mynetname\.net", re.I)
RE_FORBIDDEN_INTERNAL = re.compile(
    r"(?:session-state[/\\][0-9a-f-]{36})",
    re.I,
)
RE_NON_EXAMPLE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_NON_DOC_MAC = re.compile(r"\b[0-9a-fA-F]{2}(?:(?::[0-9a-fA-F]{2}){5}|(?:-[0-9a-fA-F]{2}){5})\b")
RE_DOC_MAC = re.compile(r"^00:00:5E:00:53:[0-9A-F]{2}$")
RE_STALE_16KB = re.compile(r"\b16\s*KB\b", re.I)


def _is_forbidden_artifact(path: Path) -> str | None:
    name_low = path.name.lower()
    if name_low in FORBIDDEN_NAMES:
        return f"forbidden local config/secret file '{path.name}'"
    if name_low.startswith(".env.") and name_low != ".env.example":
        return f"forbidden env file '{path.name}'"
    if name_low.startswith("session-store.db"):
        return f"forbidden session-store database file '{path.name}'"
    if RE_FORBIDDEN_DB.search(name_low):
        return f"forbidden database/cache artifact '{path.name}'"
    return None


def iter_repo_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """
    Enumerate BOTH all tracked/staged git index entries (even if matched by .gitignore)
    AND all untracked non-ignored files, falling back to recursive scan outside git.
    Never skips .db/.sqlite*/sidecar/.env/config.json files so leaks fail the audit.
    """
    repo_root = repo_root.resolve()
    if (repo_root / ".git").exists():
        try:
            proc_tracked = subprocess.run(
                ["git", "ls-files", "-z"],
                cwd=str(repo_root),
                capture_output=True,
                timeout=15,
            )
            proc_untracked = subprocess.run(
                ["git", "ls-files", "-z", "--others", "--exclude-standard"],
                cwd=str(repo_root),
                capture_output=True,
                timeout=15,
            )
            if proc_tracked.returncode == 0 and proc_untracked.returncode == 0:
                files: list[Path] = []
                seen: set[Path] = set()
                for blob in (proc_tracked.stdout, proc_untracked.stdout):
                    for raw in blob.split(b"\x00"):
                        if not raw:
                            continue
                        rel_str = raw.decode("utf-8", errors="replace")
                        p = (repo_root / rel_str).resolve()
                        if p in seen:
                            continue
                        if p.suffix.lower() in SKIP_BINARY_BYTECODE:
                            continue
                        # Include tracked/staged forbidden artifacts even if deleted from working tree
                        if not p.is_file() and _is_forbidden_artifact(p) is None:
                            continue
                        seen.add(p)
                        files.append(p)
                return sorted(files)
        except OSError:
            pass

    files = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo_root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.suffix.lower() in SKIP_BINARY_BYTECODE:
            continue
        files.append(path)
    return files


def audit(repo_root: Path = REPO_ROOT, *, check_consistency: bool = True) -> list[str]:
    repo_root = repo_root.resolve()
    issues: list[str] = []

    for path in iter_repo_files(repo_root):
        rel = path.relative_to(repo_root).as_posix()
        is_test = rel.startswith("tests/")
        is_self = rel == "scripts/leak_audit.py"
        is_sanitizer = rel == "sanitizer.py"

        # 0. Reject any tracked or stageable database, cache, config.json, or .env artifact
        forbidden_reason = _is_forbidden_artifact(path)
        if forbidden_reason is not None:
            issues.append(f"{rel}: {forbidden_reason}")
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            issues.append(f"{rel}: non-UTF-8 binary/encoded file tracked in repo")
            continue

        # 1. Concrete OS user path checks
        safe_users = TEST_SAFE_USERS if is_test else DOC_SAFE_USERS
        for m in RE_WIN_PATH.finditer(text):
            if m.group(1) not in safe_users:
                issues.append(f"{rel}: concrete Windows user path '{m.group(0)}'")
        for m in RE_UNIX_PATH.finditer(text):
            if m.group(1) not in safe_users:
                issues.append(f"{rel}: concrete Unix user path '{m.group(0)}'")

        # 2. Secret literal checks (skip regex definitions in sanitizer.py / self / synthetic tests)
        if not (is_test or is_sanitizer or is_self):
            for name, pat in RE_SECRET_LITERALS:
                if pat.search(text):
                    issues.append(f"{rel}: unexpected secret pattern match ({name})")

        # 3. Real DDNS host checks
        if not (is_test or is_self):
            for m in RE_REAL_DDNS.finditer(text):
                host_part = m.group(1)
                if host_part not in ("<ddns-host>", "*"):
                    issues.append(f"{rel}: non-placeholder DDNS host '{m.group(0)}'")

        # 4. Forbidden hardcoded session-state UUID paths, non-example emails, non-doc MACs
        if not is_self and RE_FORBIDDEN_INTERNAL.search(text):
            issues.append(f"{rel}: hardcoded session-state UUID path ({RE_FORBIDDEN_INTERNAL.search(text).group(0)})")  # type: ignore[union-attr]
        if not (is_test or is_self):
            for m in RE_NON_EXAMPLE_EMAIL.finditer(text):
                if not m.group(0).lower().endswith((".example", "@example.com", "@example.org", "@example.net")):
                    issues.append(f"{rel}: unexpected email address '{m.group(0)}'")
            for m in RE_NON_DOC_MAC.finditer(text):
                if not RE_DOC_MAC.match(m.group(0).replace("-", ":").upper()):
                    issues.append(f"{rel}: unexpected MAC address '{m.group(0)}'")

        # 5. Zero stale "16KB" budget documentation drift
        if not is_self and RE_STALE_16KB.search(text):
            issues.append(f"{rel}: stale '16KB' budget claim (should align with 28000 bytes)")

    if not check_consistency:
        return issues

    # 5b. CI workflow basic hygiene
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    if not ci_path.is_file():
        issues.append(".github/workflows/ci.yml is missing")
    else:
        ci_text = ci_path.read_text(encoding="utf-8")
        if "\t" in ci_text:
            issues.append(".github/workflows/ci.yml contains tab characters")

    # 6. Cross-file configuration & budget consistency checks
    example_path = repo_root / "config.example.json"
    if not example_path.is_file():
        issues.append("config.example.json is missing")
    else:
        try:
            example_data = json.loads(example_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            issues.append(f"config.example.json invalid JSON: {exc}")
            example_data = {}

        budget = cfg_mod.DEFAULT_MAX_RESPONSE_BUDGET_BYTES
        if example_data.get("max_response_budget_bytes") != budget:
            issues.append(
                f"config.example.json max_response_budget_bytes={example_data.get('max_response_budget_bytes')} "
                f"!= config.py default {budget}"
            )
        if retriever.MAX_RESPONSE_BUDGET_BYTES != budget:
            issues.append(f"retriever.MAX_RESPONSE_BUDGET_BYTES != {budget}")
        schema_desc = server.TOOLS_MANIFEST[0]["inputSchema"]["properties"]["top_k"]["description"]
        if f"{budget}-byte" not in schema_desc:
            issues.append(f"server.TOOLS_MANIFEST top_k description does not mention '{budget}-byte'")
        for doc_rel in ("README.md", "docs/TUNING.md", "docs/DESIGN.md"):
            doc_text = (repo_root / doc_rel).read_text(encoding="utf-8")
            if str(budget) not in doc_text:
                issues.append(f"{doc_rel} does not reference default budget {budget}")

    return issues


def main() -> int:
    issues = audit()
    if issues:
        print("Leak & hygiene audit FAILED:", file=sys.stderr)
        for item in issues:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print(f"Leak & hygiene audit PASSED ({len(iter_repo_files())} files checked, 0 issues).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
