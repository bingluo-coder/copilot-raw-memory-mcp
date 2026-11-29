# Tuning & Configuration Guide

`copilot-raw-memory-mcp` works out of the box with zero configuration, while exposing clean, validated knobs for sync cadence, chunk sizing, retrieval ranking, response token budgets, domain jargon, and redaction boundaries.

---

## 1. Configuration Precedence & Auto-Rebuild Semantics

Settings are resolved in strict precedence order (highest to lowest):

1. **Environment variables** (`RAW_MEMORY_*`) — typically set in `~/.copilot/mcp-config.json` under `mcpServers["raw-memory"].env` or in your shell.
2. **Optional JSON config file** — loaded from `RAW_MEMORY_CONFIG` if set, otherwise `~/.copilot/raw-memory/config.json` if it exists.
3. **Built-in defaults** — defined in `config.py` and mirrored in [`config.example.json`](../config.example.json).

All numeric values are safely clamped to valid bounds and mode weights are automatically normalized to sum to `1.0`.

### Reloading & Fail-Closed Config Behavior

- **Live reload on every call:** Running server processes re-read `~/.copilot/raw-memory/config.json` (or `RAW_MEMORY_CONFIG`) before syncing and serving, so editing `config.json` takes effect immediately without restarting the MCP server and prevents stale processes from downgrading a stricter privacy policy.
- **Environment variables** (`RAW_MEMORY_*`) are read from the server process environment; changing env vars in `~/.copilot/mcp-config.json` requires restarting or opening a new Copilot session.
- **Fail-closed error handling:**
  - If the optional default `~/.copilot/raw-memory/config.json` does not exist, built-in defaults are used.
  - If an explicit `RAW_MEMORY_CONFIG` / `--config-path` is missing, OR if an existing config file cannot be read, contains invalid JSON, has a non-object root, or a previously active default `config.json` disappears, the server **fails closed** (`status: "config_error"`, `isError: true`, zero historical data) instead of silently falling back to weaker redaction defaults. (To intentionally reset back to built-in defaults, write `{}` to `config.json` or delete the rebuildable cache DB.) UTF-8 files with a BOM (`utf-8-sig`) are supported cleanly.

### Automatic Rebuild via `config_fingerprint`

`indexer.py` computes a one-way SHA-256 `config_fingerprint` over every knob that changes persisted sanitized text, chunks, FTS tokens, or exact technical tokens:

- **Triggers automatic transactional rebuild (`full_rebuild_config_change`):**
  `max_chunk_units`, `chunk_overlap_units`, `max_chunk_chars`, `chunk_overlap_chars`, `cjk_unit_chars`, `extra_tech_keywords`, `extra_redact_users` / `RAW_MEMORY_REDACT_USERS`, `extra_personal_domains`, `extra_allowed_domains`, `lab_domain_marker`.
- **Takes effect immediately on next query (no rebuild required):**
  `reconcile_ttl_sec`, `full_hash_reconcile_sec`, `cache_busy_timeout_ms`, `source_busy_timeout_ms`, `max_turn_field_chars`, `mode_weights`, `recency_half_life_days`, `candidate_pool_size`, `current_state_recent_pool`, `max_fts_query_tokens`, `max_response_budget_bytes`, `extra_bilingual_aliases`, `disable_default_bilingual_aliases`.

> **Fail-closed safety:** If a knob included in `config_fingerprint` changes while `session-store.db` is missing or locked, all read tools fail closed with `status: "reindex_required"` and return zero historical data until the rebuild completes.

---

## 2. Per-Query Tool Parameters

These knobs require no config edits and can be varied per call:

| Tool | Parameter | Default | Range / Values | Guidance |
| --- | --- | --- | --- | --- |
| `raw_memory_recall` | `mode` | `"balanced"` | `"balanced"`, `"forensic"`, `"current_state"` | Use `forensic` for exact errors/flags/ports regardless of age; `current_state` for mutable IPs/configs/toggles; `balanced` for general recall. |
| `raw_memory_recall` | `top_k` | `10` | `1..25` | Lower (`5..8`) for tight context windows; higher (`15..20`) for multi-hop investigations across sessions. |
| `raw_memory_recall` | `days` | `30` | `0..3650` | Set `0` to search all indexed history; `7` or `14` to focus on recent sprints. |
| `raw_memory_recall` | `repo` | `null` | substring | Case-insensitive substring filter on session repository (e.g. `"my-service"`). |
| `raw_memory_recall` | `source` | `null` | active source name | Restrict search to one enabled local source (`"copilot-cli"`, `"opencode"`, `"vscode-copilot"`, `"codex"`, `"claude-code"`, or `"copilot-extra:<alias>"`). Unknown/disabled names fail with `invalid_argument`. |
| `raw_memory_recall` | `exclude_session_id` | `null` | UUID string | Exclude the current session when checking prior decisions. |
| `raw_memory_get_turn` | `window` | `1` | `0..3` | Number of adjacent turns before and after `turn_index` to include. |
| `raw_memory_get_turn` | `source` | `null` | active source name | Disambiguate when a session ID or prefix matches sessions in multiple sources. |
| `raw_memory_stats` | `force_sync` | `false` | boolean | Force an immediate full content-hash reconciliation across all active sources. |

---

## 3. Single-Machine Multi-Source & Path Configuration

To preserve privacy on upgrades, only **`copilot-cli`** is enabled by default. Additional single-machine adapters default to `"disabled"` and are opted into via `config.json`, `RAW_MEMORY_SOURCES`, or `python install.py --sources ...`.

| JSON Key | Environment Variable | Default | Auto-Rebuilds? | Purpose |
| --- | --- | --- | --- | --- |
| `sources.<name>.mode` | `RAW_MEMORY_SOURCES` (e.g. `copilot-cli,opencode,vscode-copilot:auto,codex`) | `copilot-cli`: `"enabled"`; others: `"disabled"` | **Yes** | Per-source mode (`"enabled"`, `"auto"`, or `"disabled"`). Disabling a source prunes its cached rows cleanly. |
| `sources.copilot-cli.path` | `RAW_MEMORY_SOURCE_DB` | `~/.copilot/session-store.db` | **Yes** | Read-only Copilot CLI/App SQLite store. (Specifying conflicting top-level `source_db` and `sources.copilot-cli.path` raises `config_error`.) |
| `sources.opencode.path` | `RAW_MEMORY_OPENCODE_DB` | `~/.local/share/opencode/opencode.db` | **Yes** | Read-only OpenCode SQLite DB (queries only `session`, `project`, `workspace`, `message`, `part`; never credential/account tables). |
| `sources.opencode.include_reasoning` | `RAW_MEMORY_OPENCODE_INCLUDE_REASONING` | `false` | **Yes** | Include OpenCode `reasoning` parts alongside `text` parts. |
| `sources.opencode.include_synthetic` | `RAW_MEMORY_OPENCODE_INCLUDE_SYNTHETIC` | `false` | **Yes** | Include OpenCode `synthetic: true` injected parts (excluded by default). |
| `sources.vscode-copilot.paths` | `RAW_MEMORY_VSCODE_DIRS` (OS path-sep list) | Platform VS Code & Insiders `User` dirs | **Yes** | Read-only VS Code Copilot Chat directories (`workspaceStorage/*/chatSessions/*.{json,jsonl}` + `emptyWindowChatSessions`). |
| `sources.codex.path` | `RAW_MEMORY_CODEX_DIR` | `~/.codex/sessions` | **Yes** | Read-only OpenAI Codex CLI rollout JSONL directory (`**/rollout-*.jsonl`). |
| `sources.claude-code.path` | `RAW_MEMORY_CLAUDE_DIR` | `~/.claude/projects` | **Yes** | Read-only Claude Code JSONL directory (`**/*.jsonl`). |
| `extra_copilot_dbs` | *(JSON object only)* | `{}` | **Yes** | Map `{"alias": "/local/path/to/store.db"}` exposing extra local Copilot DBs as `copilot-extra:<alias>`. |
| `max_session_file_mb` | `RAW_MEMORY_MAX_SESSION_FILE_MB` | `50` (`1..500`) | **Yes** | Hard byte ceiling for any single JSON/JSONL session file read by file adapters. |
| *(cache dir)* | `RAW_MEMORY_CACHE_DIR` | `~/.copilot/raw-memory/cache` | N/A | Directory holding rebuildable `raw_memory_index_v2.db` + WAL/SHM sidecars. |
| *(config file)* | `RAW_MEMORY_CONFIG` | `~/.copilot/raw-memory/config.json` | N/A | Optional JSON file supplying persistent configuration overrides (tracked via `.policy_latch` when default config is active). |

---

## 4. Sync & Lock Timings

| JSON Key | Environment Variable | Default | Clamped Range | Auto-Rebuild | Trade-Offs |
| --- | --- | --- | --- | --- | --- |
| `reconcile_ttl_sec` | `RAW_MEMORY_RECONCILE_TTL_SEC` | `60.0` | `0.0 .. 3600.0` | No | Advisory fast-path freshness window when all active sources' change signatures are unchanged (`fresh_noop`). When one source changes (e.g. a new `copilot-cli` turn), unmodified sources short-circuit per source (`stat_noop`) using O(1) SQLite header/WAL change-counter signatures + lock/1-byte read probes until their `full_hash_reconcile_sec` window expires. |
| `full_hash_reconcile_sec` | `RAW_MEMORY_FULL_HASH_RECONCILE_SEC` | `300.0` | `0.0 .. 86400.0` | No | Per-source interval for full content-hash verification (bypasses per-source `stat_noop` short-circuiting). Set to `0` to disable `stat_noop` entirely when strict full-scan-every-sync is preferred; raise (e.g. `900..3600`) when indexing large unmodified stores such as a 300+ MB `opencode.db` to reduce periodic full scans. |
| `cache_busy_timeout_ms` | `RAW_MEMORY_CACHE_BUSY_TIMEOUT_MS` | `5000` | `50 .. 60000` | No | Wait budget when another MCP server instance holds the cache write lock. |
| `source_busy_timeout_ms` | `RAW_MEMORY_SOURCE_BUSY_TIMEOUT_MS` | `2000` | `50 .. 30000` | No | Wait budget when reading `session-store.db`; keep modest so queries degrade quickly rather than hanging on busy writers. |

---

## 5. Chunking & Indexing

| JSON Key | Environment Variable | Default | Clamped Range | Auto-Rebuild | Trade-Offs |
| --- | --- | --- | --- | --- | --- |
| `max_chunk_units` | `RAW_MEMORY_MAX_CHUNK_UNITS` | `230` | `40 .. 1000` | **Yes** | Logical word/CJK-segment ceiling per chunk. Smaller chunks improve exact hit focus; larger chunks keep more surrounding context together. |
| `chunk_overlap_units` | `RAW_MEMORY_CHUNK_OVERLAP_UNITS` | `40` | `0 .. max_chunk_units // 2` | **Yes** | Overlapping units carried into the next chunk so boundary facts are not split apart. |
| `max_chunk_chars` | `RAW_MEMORY_MAX_CHUNK_CHARS` | `1250` | `300 .. 8000` | **Yes** | Hard character ceiling per chunk (guards dense CJK turns against oversized chunks). |
| `chunk_overlap_chars` | `RAW_MEMORY_CHUNK_OVERLAP_CHARS` | `220` | `0 .. max_chunk_chars // 2` | **Yes** | Hard character cap on chunk overlap. |
| `cjk_unit_chars` | `RAW_MEMORY_CJK_UNIT_CHARS` | `6` | `2 .. 24` | **Yes** | Character length per CJK piece during sliding-window splitting (never inserts artificial spaces into CJK text). |
| `max_turn_field_chars` | `RAW_MEMORY_MAX_TURN_FIELD_CHARS` | `6000` | `500 .. 50000` | No | Per-field truncation limit for `user_message` and `assistant_response` in `raw_memory_get_turn`. |
| `extra_tech_keywords` | `RAW_MEMORY_EXTRA_TECH_KEYWORDS` (comma-separated) | `[]` | up to 200 strings (`len >= 2`) | **Yes** | Custom single-word domain identifiers (service names, device codenames, daemon binaries) indexed in `chunk_tech_tokens` for exact Stage-1 matching and IDF boosting. |

---

## 6. Retrieval, Ranking & Budgeting

| JSON Key | Environment Variable | Default | Clamped Range | Auto-Rebuild | Trade-Offs |
| --- | --- | --- | --- | --- | --- |
| `mode_weights` | `RAW_MEMORY_MODE_WEIGHTS` (JSON string) | `balanced: (0.44, 0.24, 0.22, 0.10)`<br>`forensic: (0.42, 0.26, 0.32, 0.00)`<br>`current_state: (0.34, 0.18, 0.20, 0.28)` | 4 non-negative weights `(bm25, lex, tech, recency)` per mode (auto-normalized to sum to `1.0`) | No | Accepts either `{"bm25": ..., "lex": ..., "tech": ..., "recency": ...}` or a 4-element array `[bm25, lex, tech, recency]`. Increase `tech` for exact symbol-heavy logs; increase `recency` for fast-moving environments. |
| `recency_half_life_days` | `RAW_MEMORY_RECENCY_HALF_LIFE_DAYS` | `14.0` | `0.0 .. 3650.0` | No | Exponential recency decay relative to the newest candidate in the pool: `0.5 ** (age_days / half_life_days)`. Lower (`2..7`) decays old turns aggressively; set `0.0` to use linear min-max scaling across the candidate pool. |
| `candidate_pool_size` | `RAW_MEMORY_CANDIDATE_POOL_SIZE` | `128` | `16 .. 1024` | No | Stage-1 candidate limit for both Pool A (FTS5 BM25) and Pool B (`chunk_tech_tokens`). Increase (`256..512`) on massive corpora if subtle matches are missed; lower (`64`) for ultra-low latency. |
| `current_state_recent_pool` | `RAW_MEMORY_CURRENT_STATE_RECENT_POOL` | `32` | `8 .. 256` | No | Stage-1 Pool C limit fetching the newest matching turns in `mode="current_state"` so recent state transitions are never crowded out by old high-BM25 turns. |
| `max_fts_query_tokens` | `RAW_MEMORY_MAX_FTS_QUERY_TOKENS` | `32` | `4 .. 128` | No | Cap on FTS5 `OR` query terms (core query tokens always precede expanded bilingual aliases). |
| `max_response_budget_bytes` | `RAW_MEMORY_MAX_RESPONSE_BUDGET_BYTES` | `28000` | `2048 .. 200000` | No | Hard UTF-8 serialized byte ceiling for `raw_memory_recall` responses (aligned across `retriever.py`, `server.py` tool schema, and docs). Relevance-first selection runs before chronological sorting; chunks near the boundary are hit-centered excerpted. |
| `extra_bilingual_aliases` | `RAW_MEMORY_EXTRA_BILINGUAL_ALIASES` (JSON object) | `{}` | up to 200 keys, up to 16 aliases/key | No | Adds custom trigger-to-alias mappings (applied at `0.5x` secondary lexical weight; dotted/hyphenated/underscored/numeric aliases also join exact tech lookup). |
| `disable_default_bilingual_aliases` | `RAW_MEMORY_DISABLE_DEFAULT_BILINGUAL_ALIASES` (`true/false`) | `false` | boolean | No | Set `true` for English-only workflows or when you want only your own `extra_bilingual_aliases`. |

---

## 7. Redaction Boundary

| JSON Key | Environment Variable | Default | Valid Values | Auto-Rebuild | Trade-Offs |
| --- | --- | --- | --- | --- | --- |
| `extra_redact_users` | `RAW_MEMORY_REDACT_USERS` (comma-separated, merged with file list & OS username) | `[]` | strings `len >= 3` (up to 64) | **Yes** | Additional usernames/handles scrubbed as `<user>` / `<gh-user>` across all indexed fields and Gate-2 outputs. |
| `extra_personal_domains` | `RAW_MEMORY_EXTRA_PERSONAL_DOMAINS` (comma-separated) | `[]` | domain strings `len >= 3` (up to 128) | **Yes** | Explicit private domains always redacted to `<domain>` (plain and regex-escaped) without waiting for marker auto-discovery. |
| `extra_allowed_domains` | `RAW_MEMORY_EXTRA_ALLOWED_DOMAINS` (comma-separated) | `[]` | domain strings `len >= 3` (up to 256) | **Yes** | Additional safe public or documentation domains (and their subdomains) preserved unredacted instead of becoming `[REDACTED_DOMAIN]` / `https://<host>`. |
| `lab_domain_marker` | `RAW_MEMORY_LAB_DOMAIN_MARKER` | `"lab"` | DNS label `[a-z0-9-]{1,32}` or `""` to disable | **Yes** | Subdomain marker used to auto-discover private domains (`*.<marker>.<domain>` -> `.<marker>.<domain>` and scrubs bare `<domain>` everywhere). Change to `"corp"`, `"internal"`, or `"home"` to match your naming scheme, or `""` to rely solely on `extra_personal_domains`. |

---

## 8. Concrete Tuning Recipes

Copy any recipe into `~/.copilot/raw-memory/config.json` (or a file referenced by `RAW_MEMORY_CONFIG`).

### Recipe 1: Forensic Debugging & Deep Log Inspection
Maximizes exact technical-token weight, keeps larger turn drill-downs, and casts a wider Stage-1 net for rare errors or stack traces:

```json
{
  "candidate_pool_size": 256,
  "max_turn_field_chars": 12000,
  "max_response_budget_bytes": 36000,
  "mode_weights": {
    "forensic": { "bm25": 0.35, "lex": 0.20, "tech": 0.45, "recency": 0.00 }
  }
}
```

### Recipe 2: Fast-Changing Infrastructure & Config Tracking
Shortens sync TTL, sharpens exponential recency decay to 3 days, and expands the `current_state` recent-match union:

```json
{
  "reconcile_ttl_sec": 10.0,
  "recency_half_life_days": 3.0,
  "current_state_recent_pool": 64,
  "mode_weights": {
    "current_state": { "bm25": 0.28, "lex": 0.14, "tech": 0.20, "recency": 0.38 }
  }
}
```

### Recipe 3: Tight Context / Token Budgets
Keeps returned payloads compact (~12 KB UTF-8, ~3K tokens) with tighter chunks so recalled snippets consume minimal prompt budget:

```json
{
  "max_chunk_units": 160,
  "chunk_overlap_units": 24,
  "max_chunk_chars": 850,
  "chunk_overlap_chars": 140,
  "max_response_budget_bytes": 12000,
  "max_turn_field_chars": 3000
}
```

### Recipe 4: Custom Bilingual & Domain Jargon
Add team-specific acronyms, internal services, or Chinese-to-English mappings without editing Python source code:

```json
{
  "extra_tech_keywords": [
    "envoyproxy",
    "velero",
    "clickhouse",
    "pgbouncer"
  ],
  "extra_bilingual_aliases": {
    "网关服务": ["envoyproxy", "ingress", "gateway"],
    "灾备": ["velero", "backup", "restore"],
    "连接池": ["pgbouncer", "pool", "postgres"]
  }
}
```

### Recipe 5: Custom Redaction Allowlists, Private Domains & Internal Marker
Preserve your favorite public documentation domains while scrubbing internal `.corp.<domain>` zones, extra private domains, and secondary usernames:

```json
{
  "lab_domain_marker": "corp",
  "extra_personal_domains": [
    "internal-example.invalid",
    "staging-net.invalid"
  ],
  "extra_allowed_domains": [
    "kubernetes.io",
    "rust-lang.org",
    "go.dev"
  ],
  "extra_redact_users": [
    "devhandle",
    "opsadmin"
  ]
}
```

### Recipe 6: Single-Machine Multi-Source Recall (Copilot + OpenCode + VS Code + Codex)
Enable all local AI coding stores on your workstation with `"auto"` (or `"enabled"` for stores you always expect to exist) while keeping OpenCode reasoning/synthetic noise excluded:

```json
{
  "sources": {
    "copilot-cli":    { "mode": "enabled" },
    "opencode":       { "mode": "auto", "include_reasoning": false, "include_synthetic": false },
    "vscode-copilot": { "mode": "auto" },
    "codex":          { "mode": "auto" },
    "claude-code":    { "mode": "disabled" }
  },
  "max_session_file_mb": 50
}
```
