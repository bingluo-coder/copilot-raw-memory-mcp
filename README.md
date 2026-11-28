# copilot-raw-memory-mcp

Zero-dependency, strictly read-only **Raw-RAG** MCP server and companion GitHub Copilot skill for lossless, pattern-redacted, bilingual (English / Chinese) recall over GitHub Copilot's local `session-store.db`.

## Overview & Motivation

Standard agent memory systems often summarize or distill conversations into lossy atomic facts at write time. In technical debugging, infrastructure changes, and cross-session investigations, that summarization discards the exact details you actually need later: error strings, IP/CIDR addresses, ports, regexes, CLI flags, commit SHAs, and mutable-state timelines.

Inspired by **Raw-RAG** (Bao et al., [arXiv:2610.30755](https://arxiv.org/abs/2610.30755)), `copilot-raw-memory-mcp` keeps sanitized **raw timestamped turns** in a fast, rebuildable local SQLite FTS5 + exact technical-identifier cache:

- **Zero external dependencies:** Pure Python 3.10+ standard library (`sqlite3` FTS5, `json`, `re`, `hashlib`, `math`, `pathlib`) — no virtualenv, no `pip install`, no external embeddings, no network calls.
- **Bilingual + exact-identifier retrieval:** Combines SQLite FTS5 BM25 (English + CJK bigrams) with an exact literal technical-identifier index (`chunk_tech_tokens`) and a customizable ZH<->EN alias map.
- **Mode-aware reranking:** Choose `balanced`, `forensic` (zero recency bias, maximum exact-token precision), or `current_state` (recent-match union + reserved newest-change slot for tracing configuration changes over time).
- **Cross-platform:** Works identically on Windows, macOS, and Linux.

---

## Architecture & Security Guarantees

```text
~/.copilot/session-store.db  (Copilot's local SQLite WAL store)
        │
        │  strictly read-only (?mode=ro + PRAGMA query_only = ON)
        │  short BEGIN DEFERRED snapshot, closed immediately
        ▼
  Gate 1: Pattern Redactor + Fail-Closed Field Verifier (sanitizer.py)
        │
        ▼
~/.copilot/raw-memory/cache/raw_memory_index_v1.db  (WAL, 100% rebuildable)
  ├── indexed_sessions   (sanitized repo / branch / session_name)
  ├── turns_clean        (sanitized turns + content SHA-256 manifest)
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

1. **Strictly read-only on `session-store.db`:** Always opened via SQLite URI `file:...?mode=ro` with `PRAGMA query_only = ON` (never `immutable=1`). Snapshots run inside a brief `BEGIN DEFERRED` transaction and close immediately so Copilot writers and `PRAGMA wal_checkpoint` are never blocked.
2. **Serialized WAL-safe incremental sync + exact-version/source/config fail-closed gates:** Cache writes serialize via `BEGIN IMMEDIATE` before opening the source snapshot (using percent-encoded SQLite read-only URIs safe for `#`, `?`, `%`, and spaces). Every call reloads authoritative config (failing closed with `config_error` if an explicit or existing config file becomes missing/malformed) and every read transaction verifies exact matches on `(schema_version, sanitizer_version, tokenizer_version)`, canonical `source_db_sha256`, and `config_fingerprint`. On POSIX systems, new cache directories use `0700` and cache DB files use `0600`.
3. **Two-gate fail-closed pattern redaction (with honest scope):**
   - **Gate 1 (index time):** Scrubs known private key blocks/headers (PEM, age, WireGuard, 44-char base64), prefixed tokens (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `Bearer`, JWT), inline secret assignments, emails, messaging handle IDs, MAC addresses, IPv6 link-local addresses, non-private/non-DNS public IPv4 addresses, OS username paths/handles, DDNS hostnames, non-allowlisted domains, and auto-discovered `.<marker>.<domain>` private domains. Any field failing verification is replaced with `[REDACTED_FIELD_BLOCKED:<rule>]` and contributes zero chunks or tokens.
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
git clone <your-repo-url> copilot-raw-memory-mcp
cd copilot-raw-memory-mcp

# Run unit + end-to-end integration tests
python -m unittest discover -s tests -v
```

### 2. Install with One Command

```bash
# Preview changes without modifying anything
python install.py --dry-run

# Default mode: register this repo's server.py in ~/.copilot/mcp-config.json
# and install the companion skill to ~/.copilot/skills/raw-memory-recall/SKILL.md
python install.py
```

`install.py` automatically:
- Creates a timestamped backup of `~/.copilot/mcp-config.json` before atomically updating it.
- Preserves **all** existing MCP server entries.
- Sets `RAW_MEMORY_CACHE_DIR` to `~/.copilot/raw-memory/cache` so your cloned git working tree stays clean.
- Installs `skills/raw-memory-recall/SKILL.md` (pass `--no-skill` to skip).

**Useful installer flags:**

| Flag | Description |
| --- | --- |
| `--dry-run` | Preview planned changes without writing or deleting any files |
| `--copy` | Install standalone copies of runtime files into `~/.copilot/raw-memory/` (or `--install-dir <path>`) |
| `--no-skill` | Skip installing or uninstalling `SKILL.md` |
| `--config-path <path>` | Wire a custom `config.json` path into `RAW_MEMORY_CONFIG` |
| `--mcp-config <path>` | Override target `mcp-config.json` path |
| `--skill-dir <path>` | Override base Copilot skills directory |
| `--cache-dir <path>` | Override rebuildable cache directory |
| `--python <path>` | Override Python executable recorded in `mcp-config.json` |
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
Search sanitized local session history and return chronologically ordered evidence chunks with `session_id#turn_index` citations.

- **Inputs:**
  - `query` (`string`, required, 1–500 chars): English, Chinese, or mixed technical query.
  - `mode` (`"balanced" | "current_state" | "forensic"`, default `"balanced"`).
  - `top_k` (`integer`, 1–25, default `10`): Maximum chunks returned, subject to `max_response_budget_bytes` (default `28000` bytes).
  - `days` (`integer`, 0–3650, default `30`): Lookback window in days (`0` = all indexed history).
  - `repo` (`string | null`): Case-insensitive substring filter on session repository.
  - `exclude_session_id` (`string | null`): Optional session UUID to exclude.
- **Returns:** `data_trust`, `status`, `mode`, `sync_status`, `query_ms`, `candidates_scanned`, `returned_count`, `budget_bytes_used`, and `chunks[]` (`ref`, `session_id`, `turn_index`, `chunk_seq`, `session_name`, `repository`, `timestamp`, `score`, `relevance_rank`, `excerpted`, `text`).

### 2. `raw_memory_get_turn`
Fetch sanitized raw turns around a specific `(session_id, turn_index)` for deep drill-down after `raw_memory_recall`.

- **Inputs:**
  - `session_id` (`string`, required): Full session UUID or unique `>=8`-character prefix.
  - `turn_index` (`integer >= 0`, required): 0-based turn index.
  - `window` (`integer`, 0–3, default `1`): Adjacent turns before and after `turn_index`.
- **Returns:** `data_trust`, `status`, `sync_status`, session metadata, and `turns[]` (`ref`, `turn_index`, `timestamp`, `blocked`, `user_message`, `assistant_response`, `truncated`).

### 3. `raw_memory_stats`
Return cache health, freshness, indexed counts, redaction totals, active `config_fingerprint`, and version metadata (never emits absolute OS paths or usernames).

- **Inputs:** `force_sync` (`boolean`, default `false`) — forces full content-hash reconciliation against `session-store.db`.

---

## What Can Be Tuned

Configuration resolves with strict precedence: **environment variables (`RAW_MEMORY_*`) > optional JSON file (`RAW_MEMORY_CONFIG` or `~/.copilot/raw-memory/config.json`) > built-in defaults**. All values are validated and safely clamped.

| Category | Key Knobs | Auto-Rebuilds Cache? |
| --- | --- | --- |
| **Paths** | `RAW_MEMORY_SOURCE_DB`, `RAW_MEMORY_CACHE_DIR`, `RAW_MEMORY_CONFIG` | N/A |
| **Sync & Lock Timings** | `reconcile_ttl_sec` (`60`), `full_hash_reconcile_sec` (`300`), `cache_busy_timeout_ms` (`5000`), `source_busy_timeout_ms` (`2000`) | No |
| **Chunking & Indexing** | `max_chunk_units` (`230`), `chunk_overlap_units` (`40`), `max_chunk_chars` (`1250`), `chunk_overlap_chars` (`220`), `cjk_unit_chars` (`6`), `extra_tech_keywords` (`[]`) | **Yes** (`config_fingerprint`) |
| **Turn Drill-Down** | `max_turn_field_chars` (`6000`) | No |
| **Retrieval & Budgeting** | `mode_weights`, `recency_half_life_days` (`14.0`), `candidate_pool_size` (`128`), `current_state_recent_pool` (`32`), `max_fts_query_tokens` (`32`), `max_response_budget_bytes` (`28000`), `extra_bilingual_aliases`, `disable_default_bilingual_aliases` | No (instant) |
| **Redaction Boundary** | `extra_redact_users` / `RAW_MEMORY_REDACT_USERS`, `extra_personal_domains`, `extra_allowed_domains`, `lab_domain_marker` (`"lab"`) | **Yes** (`config_fingerprint`) |

Copy [`config.example.json`](config.example.json) to `~/.copilot/raw-memory/config.json` and see **[`docs/TUNING.md`](docs/TUNING.md)** for full parameter bounds, trade-offs, and ready-to-use tuning recipes. See **[`docs/DESIGN.md`](docs/DESIGN.md)** for storage, concurrency, and retrieval internals.

---

## Continuous Integration & Verification

This repository includes `.github/workflows/ci.yml`:
- Runs unit tests (`tests/test_raw_memory.py`), full end-to-end install -> MCP stdio spawn -> uninstall integration tests (`tests/test_integration_e2e.py`), and the tracked-file hygiene/leak audit (`scripts/leak_audit.py`) on `ubuntu-latest` (Python 3.10 & 3.13) and `windows-latest` (Python 3.13) for every push and pull request.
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
- **`status: "reindex_required"`:** The cache schema/sanitizer/tokenizer version or `config_fingerprint` changed and `session-store.db` could not be read. Verify `RAW_MEMORY_SOURCE_DB` exists and is readable, then run `raw_memory_stats(force_sync=true)`.
- **`status: "version_mismatch_upgrade_required"`:** An existing cache was written by a newer version of `copilot-raw-memory-mcp`. Pull the latest code or point `RAW_MEMORY_CACHE_DIR` to a fresh directory.
- **SQLite FTS5 error:** Verify your Python build supports FTS5 with `python -c "import sqlite3; sqlite3.connect(':memory:').execute('CREATE VIRTUAL TABLE t USING fts5(x)')"`.
- **Resetting the cache:** Delete `raw_memory_index_v1.db*` inside your cache directory; it rebuilds cleanly on the next tool call.

## License

[MIT](LICENSE)

