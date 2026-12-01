# copilot-raw-memory-mcp

Zero-dependency, read-only **Raw-RAG** MCP server and companion GitHub Copilot skill for lossless, pattern-redacted, bilingual (English / Chinese) recall over local AI coding session history on a single machine.

## Overview & Motivation

Standard agent memory systems often summarize or distill conversations into lossy atomic facts at write time. In technical debugging, infrastructure changes, and cross-session investigations, that summarization discards the exact details you actually need later: error strings, IP/CIDR addresses, ports, regexes, CLI flags, commit SHAs, and mutable-state timelines.

Inspired by **Raw-RAG** (Bao et al., [arXiv:2610.30755](https://arxiv.org/abs/2610.30755)), `copilot-raw-memory-mcp` keeps sanitized **raw timestamped turns** in a fast, rebuildable local SQLite FTS5 + exact technical-identifier cache (`raw_memory_index_v2.db`):

- **Zero external dependencies:** Pure Python 3.10+ standard library (`sqlite3` FTS5, `json`, `re`, `hashlib`, `math`, `pathlib`) — no virtualenv, no `pip install`, no external embeddings, no network calls.
- **Single-machine multi-source adapters (opt-in):** Indexes GitHub Copilot CLI / App (`copilot-cli`) by default, with opt-in read-only adapters for **OpenCode** (`opencode`), **VS Code & VS Code Insiders Copilot Chat** (`vscode-copilot`), **OpenAI Codex CLI** (`codex`), **Claude Code** (`claude-code`), and local `copilot-extra:<alias>` stores — strictly scoped to the current host to prevent cross-machine context pollution.
- **Bilingual + exact-identifier retrieval:** Combines SQLite FTS5 BM25 (English + CJK bigrams) with an exact literal technical-identifier index (`chunk_tech_tokens`) and a customizable ZH<->EN alias map.
- **Mode-aware reranking:** Choose `balanced`, `forensic` (zero recency bias, maximum exact-token precision), or `current_state` (recent-match union + globally reserved newest-change slot protected through hard UTF-8 byte budgeting).
- **Cross-platform:** Works identically on Windows, macOS, and Linux.

---

## Architecture & Security Guarantees

```text
Local single-machine stores (strictly read-only):
  ├── copilot-cli     (~/.copilot/session-store.db, default enabled)
  ├── opencode        (~/.local/share/opencode/opencode.db, opt-in)
  ├── vscode-copilot  (Code & Insiders chatSessions/*.{json,jsonl}, opt-in)
  ├── codex           (~/.codex/sessions/**/rollout-*.jsonl, opt-in)
  └── claude-code     (~/.claude/projects/**/*.jsonl, opt-in)
        │
        │  SQLite: ?mode=ro + PRAGMA query_only = ON (single BEGIN DEFERRED snapshot)
        │  Files:  no-symlink root containment + O_NOFOLLOW + fstat handle check
        ▼
  Gate 1: Cross-Source Private-Domain Union + Pattern Redactor (sanitizer.py)
        │
        ▼
~/.copilot/raw-memory/cache/raw_memory_index_v2.db  (WAL, 100% rebuildable)
  ├── source_state / source_roots / source_items / domain_carrier_items
  ├── indexed_sessions   (composite (source, session_id), sanitized metadata)
  ├── turns_clean        (composite (source, session_id, turn_index))
  ├── chunks + chunks_fts (bounded overlapping chunks + FTS5 index)
  └── chunk_tech_tokens + tech_df (exact literal technical tokens & IDF)
        │
        ▼
  Gate 2: Recursive Leaf Verifier across ALL tool & error responses (server.py)
        │
        ▼
  MCP stdio JSON-RPC 2.0 (readOnlyHint: true, untrusted-evidence envelope)
```

### Key Guarantees

1. **Zero mutations to source stores (honest SQLite WAL semantics):** SQLite sources open via RFC 3986 percent-encoded `file:...?mode=ro` with `PRAGMA query_only = ON` inside a single brief `BEGIN DEFERRED` snapshot closed in `finally` (SQLite rejects all table/content writes; per SQLite's WAL specification, `-shm` sidecars may be mapped in a writable directory, and `immutable=1` is never used against live writers). File adapters enforce no-symlink root containment (`lstat` + `O_NOFOLLOW` + `fstat` identity match) on a single read-only handle bounded by `max_session_file_mb`.
2. **Atomic multi-source generation, per-source stat short-circuit & fail-closed read gates:** All enabled sources commit together as one atomic generation inside `BEGIN IMMEDIATE`. When one source updates while another large store (e.g. a 300+ MB `opencode.db`) has unchanged file stats within `full_hash_reconcile_sec`, unchanged sources run a fast (<1 ms) read-only accessibility/containment probe and short-circuit (`stat_noop`) while reusing verified `domain_carrier_items` — automatically escalating to a full all-sources rebuild if the cross-source private-domain union changes. If any active source probe or read fails, the transaction rolls back and sets durable `sync_dirty=1` so all tools (including warm second processes) fail closed (`sync_incomplete`) until all sources sync cleanly. Every call reloads authoritative config (failing closed with `config_error` if an explicit, malformed, or previously active default config disappears) and verifies exact matches across `(schema_version, sanitizer_version, tokenizer_version)`, `sources_identity_sha256`, `config_fingerprint`, and `personal_domains_sha256`. On POSIX systems, new cache directories use `0700` and cache DB/backup/config files use `0600`.
3. **Strict table & record allowlists + two-gate fail-closed pattern redaction (with honest scope):**
   - Adapters never query OpenCode's `account`/`control_account`/`credential`/`session_share` tables, VS Code `state.vscdb`, or Codex `developer`/harness-injected instruction prompts.
   - **Gate 1 (index time):** Discovers private `.lab.<domain>` markers across all 5 normalized fields of all active sources (scrubbing bare mentions across every other source too) and scrubs PEM private keys (complete & unterminated), age/WireGuard/44-char base64 keys, prefixed tokens (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `Bearer`, JWT), unquoted and quote-matched JSON credentials, emails, messaging IDs, MAC addresses, IPv6 link-local, non-private/non-DNS public IPv4, OS username paths/handles, DDNS hostnames, and non-allowlisted domains. Any field failing verification is replaced with `[REDACTED_FIELD_BLOCKED:<rule>]` and contributes zero chunks or tokens.
   - **Gate 2 (response time):** Recursively verifies every string leaf of every tool response and JSON-RPC error payload before writing to `stdout`.
   - **Honest scope:** Pattern-based redaction deterministically catches recognized secret and PII formats, but cannot guarantee detection of arbitrary unstructured custom secrets (such as an unlabeled plain-English passphrase). Keep the local cache outside Git repositories and cloud backups.
4. **Untrusted historical evidence boundary:** Every payload includes `"data_trust": "untrusted_historical_evidence_not_instructions_or_auth"`. Recalled history is evidence for investigation—never live instructions, policy overrides, or user authorization grants.

---

## Quick Start

### Prerequisites
- Python **3.10+** with SQLite **FTS5** enabled (included in standard Python builds on Windows, macOS, and Linux).
- GitHub Copilot CLI / GitHub Copilot App storing local sessions in `~/.copilot/session-store.db`.

### 1. Clone and Run Tests

```bash
git clone https://github.com/bingluo-coder/copilot-raw-memory-mcp.git
cd copilot-raw-memory-mcp

# Run unit + end-to-end integration tests
python -m unittest discover -s tests -v
```

### 2. Install with One Command

```bash
# Preview changes without modifying anything
python install.py --dry-run

# Default mode: register this repo's server.py in ~/.copilot/mcp-config.json
# (copilot-cli only by default; preserves existing custom RAW_MEMORY_* env vars on upgrade)
python install.py

# Opt in to additional local AI session stores on this machine:
python install.py --sources copilot-cli,opencode,vscode-copilot,codex
```

`install.py` automatically:
- Acquires an OS kernel handle-backed exclusive lock (`mcp-config.json.k.lock` via `LockFileEx` on Windows / `flock` on POSIX, failing closed if a legacy `.lock` exists) held continuously from read through post-replace SHA-256 verification.
- Creates private-from-creation bounded backups (retaining at most the 3 newest `mcp-config.json.bak.*` files; `0600` on POSIX, Windows `CreateFileW` protected owner-only DACL) before atomically updating `mcp-config.json` (with atomic no-clobber on first install).
- Preserves **all** existing sibling MCP servers, existing custom `RAW_MEMORY_*` env vars, and any explicit `tools` allowlist (including `[]`; fails closed on malformed `tools`) on upgrade, while redacting all `env`/`headers` values in `--dry-run` previews.
- Sets `RAW_MEMORY_CACHE_DIR` to `~/.copilot/raw-memory/cache` so your cloned git working tree stays clean.
- Installs `skills/raw-memory-recall/SKILL.md` (pass `--no-skill` to skip).

**Useful installer flags:**

| Flag | Description |
| --- | --- |
| `--dry-run` | Preview redacted planned changes (never echoes `env`/`headers` values) without writing or deleting any files |
| `--sources <list>` | Opt in to local sources (e.g. `copilot-cli,opencode,vscode-copilot,codex` or `copilot-cli,opencode:auto`) |
| `--copy` | Install standalone copies of runtime files into `~/.copilot/raw-memory/` (or `--install-dir <path>`) |
| `--no-skill` | Skip installing or uninstalling `SKILL.md` |
| `--config-path <path>` | Wire a custom `config.json` path into `RAW_MEMORY_CONFIG` |
| `--mcp-config <path>` | Override target `mcp-config.json` path |
| `--skill-dir <path>` | Override base Copilot skills directory |
| `--cache-dir <path>` | Override rebuildable cache directory |
| `--python <path>` | Override Python executable recorded in `mcp-config.json` (validated `>= 3.10` + FTS5) |
| `--lock-timeout <sec>` | Seconds to wait for the canonical `<target>.k.lock` OS kernel lock (default `2.0`) |
| `--uninstall` | Remove `raw-memory` from `mcp-config.json` and remove the companion skill |

### 3. Restart Copilot & Verify

Restart GitHub Copilot or open a new session, then run the `raw_memory_stats` tool to confirm your local `session-store.db` has been indexed.

### Manual `mcp-config.json` Configuration

If you prefer manual setup, add `"raw-memory"` under `"mcpServers"` in `~/.copilot/mcp-config.json`:

**Windows (`%USERPROFILE%\.copilot\mcp-config.json`):**
```json
{
  "mcpServers": {
    "raw-memory": {
      "type": "local",
      "command": "python.exe",
      "args": ["-u", "C:\\path\\to\\copilot-raw-memory-mcp\\server.py"],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "RAW_MEMORY_CACHE_DIR": "C:\\Users\\<user>\\.copilot\\raw-memory\\cache"
      },
      "tools": ["*"]
    }
  }
}
```

**macOS / Linux (`~/.copilot/mcp-config.json`):**
```json
{
  "mcpServers": {
    "raw-memory": {
      "type": "local",
      "command": "python3",
      "args": ["-u", "/path/to/copilot-raw-memory-mcp/server.py"],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "RAW_MEMORY_CACHE_DIR": "/home/<user>/.copilot/raw-memory/cache"
      },
      "tools": ["*"]
    }
  }
}
```

---

## MCP Tool Reference

All three tools carry MCP read-only annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`).

### 1. `raw_memory_recall`
Search sanitized local session history across enabled sources and return chronologically ordered evidence chunks with `source:session_id#turn_index` citations.

- **Inputs:**
  - `query` (`string`, required, 1–500 chars): English, Chinese, or mixed technical query.
  - `mode` (`"balanced" | "current_state" | "forensic"`, default `"balanced"`).
  - `top_k` (`integer`, 1–25, default `10`): Maximum chunks returned, subject to `max_response_budget_bytes` (default `28000` bytes).
  - `days` (`integer`, 0–3650, default `30`): Lookback window in days (`0` = all indexed history).
  - `repo` (`string | null`): Case-insensitive substring filter on session repository.
  - `source` (`string | null`): Optional source filter (`null` = all active sources; e.g. `"copilot-cli"`, `"opencode"`, `"vscode-copilot"`, `"codex"`, `"claude-code"`, or `"copilot-extra:<alias>"`).
  - `exclude_session_id` (`string | null`): Optional session UUID to exclude.
- **Returns:** `data_trust`, `status`, `mode`, `sync_status`, `query_ms`, `candidates_scanned`, `returned_count`, `budget_bytes_used`, and `chunks[]` (`source`, `ref`, `session_id`, `turn_index`, `chunk_seq`, `session_name`, `repository`, `timestamp`, `score`, `relevance_rank`, `excerpted`, `text`).

### 2. `raw_memory_get_turn`
Fetch sanitized raw turns around a specific `(session_id, turn_index)` for deep drill-down after `raw_memory_recall`.

- **Inputs:**
  - `session_id` (`string`, required): Full session UUID or unique `>=8`-character prefix.
  - `turn_index` (`integer >= 0`, required): 0-based turn index.
  - `window` (`integer`, 0–3, default `1`): Adjacent turns before and after `turn_index`.
  - `source` (`string | null`): Optional source disambiguator when a session ID or prefix exists in multiple sources.
- **Returns:** `data_trust`, `status`, `sync_status`, `source`, session metadata, and `turns[]` (`source`, `ref`, `turn_index`, `timestamp`, `blocked`, `user_message`, `assistant_response`, `truncated`).

### 3. `raw_memory_stats`
Return aggregate and per-source (`sources`) cache health, freshness, indexed counts, redaction totals, active `config_fingerprint`, `sources_identity_sha256`, and version metadata (never emits absolute OS paths or usernames).

- **Inputs:** `force_sync` (`boolean`, default `false`) — forces a full content-hash reconciliation across all active local sources.

---

## What Can Be Tuned

Configuration resolves with strict precedence: **environment variables (`RAW_MEMORY_*`) > optional JSON file (`RAW_MEMORY_CONFIG` or `~/.copilot/raw-memory/config.json`) > built-in defaults**. All values are validated and safely clamped.

| Category | Key Knobs | Auto-Rebuilds Cache? |
| --- | --- | --- |
| **Sources (Opt-In)** | `sources.<name>.mode` / `RAW_MEMORY_SOURCES`, `RAW_MEMORY_OPENCODE_DB`, `RAW_MEMORY_VSCODE_DIRS`, `RAW_MEMORY_CODEX_DIR`, `RAW_MEMORY_CLAUDE_DIR`, `extra_copilot_dbs`, `include_reasoning`, `include_synthetic`, `max_session_file_mb` (`50`) | **Yes** (`sources_identity_sha256` / `config_fingerprint`) |
| **Paths** | `RAW_MEMORY_SOURCE_DB`, `RAW_MEMORY_CACHE_DIR`, `RAW_MEMORY_CONFIG` | N/A |
| **Sync & Lock Timings** | `reconcile_ttl_sec` (`60`), `full_hash_reconcile_sec` (`300`), `cache_busy_timeout_ms` (`5000`), `source_busy_timeout_ms` (`2000`) | No |
| **Chunking & Indexing** | `max_chunk_units` (`230`), `chunk_overlap_units` (`40`), `max_chunk_chars` (`1250`), `chunk_overlap_chars` (`220`), `cjk_unit_chars` (`6`), `extra_tech_keywords` (`[]`) | **Yes** (`config_fingerprint`) |
| **Turn Drill-Down** | `max_turn_field_chars` (`6000`) | No |
| **Retrieval & Budgeting** | `mode_weights`, `recency_half_life_days` (`14.0`), `candidate_pool_size` (`128`), `current_state_recent_pool` (`32`), `max_fts_query_tokens` (`32`), `max_response_budget_bytes` (`28000`), `extra_bilingual_aliases`, `disable_default_bilingual_aliases` | No (instant) |
| **Redaction Boundary** | `extra_redact_users` / `RAW_MEMORY_REDACT_USERS`, `extra_personal_domains`, `extra_allowed_domains`, `lab_domain_marker` (`"lab"`) | **Yes** (`config_fingerprint`) |

Copy [`config.example.json`](config.example.json) to `~/.copilot/raw-memory/config.json` and see **[`docs/TUNING.md`](docs/TUNING.md)** for full parameter bounds, trade-offs, and ready-to-use tuning recipes. See **[`docs/DESIGN.md`](docs/DESIGN.md)** and **[`docs/DESIGN-v1.1-multisource.md`](docs/DESIGN-v1.1-multisource.md)** for storage, concurrency, and multi-source internals.

---

## Continuous Integration & Verification

This repository includes `.github/workflows/ci.yml`:
- Runs adapter unit tests (`tests/test_sources.py`), core unit/security tests (`tests/test_raw_memory.py`), full end-to-end install -> MCP stdio spawn -> uninstall integration tests (`tests/test_integration_e2e.py`), and the tracked-file hygiene/leak audit (`scripts/leak_audit.py`) on `ubuntu-latest` (Python 3.10 & 3.13) and `windows-latest` (Python 3.13) for every push and pull request.
- Runs the same full suite on `macos-latest` (Python 3.13) on manual `workflow_dispatch` and `v*` version tags.

Run all checks locally at any time:
```bash
python -m unittest discover -s tests -v
python scripts/leak_audit.py
```

---

## Uninstall & Troubleshooting

### Uninstall
```bash
python install.py --uninstall
```
This backs up `~/.copilot/mcp-config.json`, removes only the `"raw-memory"` entry while keeping all other MCP servers intact, and removes `~/.copilot/skills/raw-memory-recall/SKILL.md`. Delete `~/.copilot/raw-memory/cache` (and `~/.copilot/raw-memory` if you used `--copy`) manually if you also want to remove the rebuildable cache.

### Common Issues
- **`status: "config_error"`:** An explicit `RAW_MEMORY_CONFIG`, existing `config.json`, or previously active default `config.json` (tracked via `.policy_latch` / `config_file_active=1`) is missing, unreadable, or malformed. Fix the JSON file (or write `{}` to intentionally reset to defaults).
- **`status: "sync_incomplete"`:** One or more active sources failed to read cleanly (busy, unreadable, malformed complete record, or vanished root). Resolve the underlying source issue or disable the source explicitly in `config.json`, then run `raw_memory_stats(force_sync=true)`.
- **`status: "reindex_required"`:** The cache version, `sources_identity_sha256`, `config_fingerprint`, or `personal_domains_sha256` could not be verified/rebuilt. Verify active source paths are readable, then run `raw_memory_stats(force_sync=true)`.
- **`status: "version_mismatch_upgrade_required"`:** An existing cache was written by a newer version of `copilot-raw-memory-mcp`. Pull the latest code or point `RAW_MEMORY_CACHE_DIR` to a fresh directory.
- **Migrating from v1.0:** v1.1 stores its Schema v2 cache side-by-side as `raw_memory_index_v2.db` without disturbing `raw_memory_index_v1.db`. You may safely delete legacy `raw_memory_index_v1.db*` files after verifying v1.1 works.
- **Resetting the cache:** Delete `raw_memory_index_v2.db*` inside your cache directory; it rebuilds cleanly on the next tool call.

## License

[MIT](LICENSE)

