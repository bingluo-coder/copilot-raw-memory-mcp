# `copilot-raw-memory-mcp` — Architecture & Design Specification

> **Empirical Basis:** Bao et al. ([arXiv:2610.30755](https://arxiv.org/abs/2610.30755), RAW-RAG). Preserving raw, timestamped, pattern-redacted transcript chunks with hybrid exact-identifier + lexical retrieval avoids the severe information loss of write-time LLM summarization and atomic fact extraction.

---

## 1. Goals & Non-Goals

### Goals
1. **Lossless, high-precision cross-session recall** over local GitHub Copilot conversation history (`~/.copilot/session-store.db`) without write-time LLM extraction, summarization, or destructive mutation.
2. **Exact technical-token + bilingual lexical retrieval:** Recover exact root causes, error codes, IPs, ports, kernel/firewall rules, regexes, CLI flags, and mutable-state timelines across mixed English/Chinese transcripts, augmented by a bounded, configurable bilingual alias map.
3. **Zero external dependencies, fast startup, low steady-state latency:** Pure Python 3.10+ standard library (`sqlite3` FTS5, `json`, `re`, `hashlib`, `math`, `time`, `sys`, `pathlib`) — no venv, no third-party packages, no GPU or network access.
4. **Strictly read-only on Copilot's `session-store.db`** using short-lived WAL-safe explicit read transactions (`?mode=ro`, `PRAGMA query_only = ON`, never `immutable=1`) and serialized incremental sync into an isolated, 100% rebuildable local cache (`raw_memory_index_v1.db`).
5. **Defense-in-depth fail-closed redaction** across every persisted column and every MCP response leaf (including stats and error payloads) against recognized secret, key, token, private-network, and PII patterns.

### Non-Goals
- Does **not** replace curated project documentation (`README.md`, `AGENTS.md`), Copilot's native user-preference memory, or live system inspection.
- Does **not** perform full neural cross-lingual translation (pure non-English queries against pure English transcripts rely on shared technical identifiers plus the configurable bilingual alias map).
- Does **not** claim omniscient detection of arbitrary unstructured secrets lacking recognizable format (see §4.1).
- Does **not** write to, compact, or mutate `session-store.db`, git repositories, or live hosts.

---

## 2. Repository & Runtime Layout

```text
copilot-raw-memory-mcp/
├── server.py                      # Pure-stdlib MCP stdio JSON-RPC 2.0 server entry point
├── indexer.py                     # Serialized read-only WAL-safe sync & exact-version/config gate
├── retriever.py                   # Chunking, bilingual tokenizer, exact-tech + FTS5 union, reranker & budgeting
├── sanitizer.py                   # Fail-closed pattern redactor + Gate-1/Gate-2 recursive leaf verifier
├── config.py                      # Precedence-ordered, validated, clamped configuration & config_fingerprint
├── config.example.json            # Documented default configuration template
├── install.py                     # Cross-platform installer / uninstaller (repo mode & --copy mode)
├── skills/raw-memory-recall/
│   └── SKILL.md                   # Companion Copilot skill defining use/skip rules & trust boundary
├── docs/
│   ├── DESIGN.md                  # This architecture specification
│   └── TUNING.md                  # Practical tuning reference and recipes
├── scripts/
│   └── leak_audit.py              # Tracked-file leak & cross-file consistency audit script
└── tests/
    ├── test_raw_memory.py         # Unit, redaction, WAL, concurrency, ranking, config & installer tests
    └── test_integration_e2e.py    # Full clone -> install -> stdio MCP -> uninstall integration tests
```

**Runtime cache footprint (kept outside the repository by default):**
- `~/.copilot/raw-memory/cache/raw_memory_index_v1.db` (`-wal`, `-shm`) — 100% deterministically rebuildable SQLite FTS5 cache.
- Optional `~/.copilot/raw-memory/config.json` (or `RAW_MEMORY_CONFIG`) — user-specific tuning overrides.

---

## 3. Storage Architecture, Concurrency & Incremental Sync (`indexer.py`)

### 3.1 Strictly Read-Only WAL Isolation on `session-store.db`
- **Source path:** `~/.copilot/session-store.db` (overrideable via `RAW_MEMORY_SOURCE_DB`).
- **Connection discipline:**
  - Always open via SQLite URI `file:<posix_path>?mode=ro` (`uri=True`, `isolation_level=None`) — never `immutable=1` and never read-write.
  - Immediately execute `PRAGMA query_only = ON;` and `PRAGMA busy_timeout = <source_busy_timeout_ms>;`.
  - Wrap the entire source metadata + turns read in one short explicit read transaction (`BEGIN DEFERRED` -> read -> `COMMIT`), copy minimal needed rows into memory, and immediately `close()` the source connection in `finally` before running redaction, chunking, or cache writes.
  - Because the read transaction ends in milliseconds, active Copilot writers can run `PRAGMA wal_checkpoint` without `SQLITE_BUSY`.
  - If `session-store.db` is missing, unreadable, or busy, locks are released cleanly and the fail-closed read gate (§3.3) determines whether cached reads are allowed.

### 3.2 Serialized Sync Ownership, Watermark Hints & Full Reconciliation
1. **Advisory stat hint with bounded TTL:**
   - Stores `(src_db_mtime_ns, src_db_size, src_wal_mtime_ns, src_wal_size)`, `last_reconcile_epoch`, `last_full_hash_epoch`, and `config_fingerprint` in `index_meta`.
   - File stats act strictly as an advisory fast-path hint valid for at most `reconcile_ttl_sec` (default `60s`) when `config_fingerprint` and versions match.
2. **Serialize sync ownership BEFORE opening `session-store.db`:**
   - Acquire `BEGIN IMMEDIATE` on `raw_memory_index_v1.db` before reading the source snapshot.
   - Re-check versions, `config_fingerprint`, and stat/TTL hints inside `BEGIN IMMEDIATE`:
     - If any stored cache version `>` code version -> `ROLLBACK` immediately and fail closed (`version_mismatch_upgrade_required`).
     - If versions and `config_fingerprint` match and another worker already refreshed within the TTL -> `ROLLBACK` (`fresh_noop`).
   - Only one writer can read and commit at a time, preventing older snapshots from overwriting newer committed state; every committed sync advances a monotonic `sync_generation`.
   - If another worker holds `BEGIN IMMEDIATE` past `cache_busy_timeout_ms`, callers fall back to a read-only transaction gated by §3.3 (`sync_status: "concurrent_sync_in_progress"`).
3. **Complete key & content-hash reconciliation (no age-based turn expiration):**
   - Always fetches all `sessions` rows and a full turn key + length manifest `(session_id, turn_index, id, timestamp, u_len, a_len)`.
   - **Deletion detection:** Any missing session or deleted turn inside a surviving session is atomically removed from `turns_clean`, `chunks`, `chunks_fts`, `chunk_tech_tokens`, and `tech_df`.
   - **Incremental + periodic full-hash change detection:** Fetches full text for new turns, unanswered turns (`has_assistant = 0`, regardless of age), turns in sessions with changed `updated_at`, or turns with changed timestamp/lengths; every `full_hash_reconcile_sec` (default `300s`) or on `force_sync=true`, hashes all turns to catch even same-length in-place edits.
   - **Persistent private domain discovery across restarts:** Inside every source snapshot, scans for `.<lab_domain_marker>.<domain>` (when `lab_domain_marker` is non-empty), unions with `extra_personal_domains`, and persists only the one-way SHA-256 `personal_domains_sha256` in `index_meta`. Any change to the effective domain set or `config_fingerprint` triggers a transactional full rebuild inside `BEGIN IMMEDIATE`.
   - **Atomic full-turn replacement:** Updating a turn deletes all prior `chunk_id`s from `chunks_fts`, `chunk_tech_tokens`, `tech_df`, and `chunks` before inserting the replacement chunks, guaranteeing zero orphan tail chunks on turn shrinkage.

### 3.3 Fail-Closed Exact Version, Source-DB & Config Gate
Every read operation (`raw_memory_recall`, `raw_memory_get_turn`, `raw_memory_stats`) reloads authoritative configuration first (failing closed with `status: "config_error"` if an explicit or existing config file is missing/malformed) and verifies `index_meta` inside the **same `BEGIN DEFERRED` transaction** used to serve results:
- Any stored `(schema_version, sanitizer_version, tokenizer_version)` `>` current code version -> **FAIL CLOSED** across all 3 tools (`status: "version_mismatch_upgrade_required"`, `isError: true`, zero historical data).
- Any stored version `<` current code version, OR `meta["source_db_sha256"] != canonical_source_db_sha256(source_db)`, OR `meta["config_fingerprint"] != current_config_fingerprint` (when rebuild could not complete) -> **FAIL CLOSED** across all 3 tools (`status: "reindex_required"`, `isError: true`, zero historical data).
- Sanitizer, tokenizer, source DB, or config changes rebuild **transactionally in-place inside `BEGIN IMMEDIATE`** (safe on Windows WAL files without `os.replace` conflicts). Breaking `schema_version` bumps open a new `raw_memory_index_v{SCHEMA}.db`. On POSIX systems, new cache directories are created with mode `0700` and cache DB/WAL/SHM files are hardened to `0600`.

### 3.4 `raw_memory_index_v1.db` Schema

```sql
CREATE TABLE index_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE indexed_sessions (
    session_id TEXT PRIMARY KEY,
    repository TEXT NOT NULL DEFAULT '',
    branch TEXT NOT NULL DEFAULT '',
    session_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE turns_clean (
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    source_turn_id INTEGER NOT NULL,
    source_sha256 TEXT NOT NULL,
    user_len INTEGER NOT NULL DEFAULT 0,
    assistant_len INTEGER NOT NULL DEFAULT 0,
    has_assistant INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL,
    user_clean TEXT NOT NULL,
    assistant_clean TEXT NOT NULL,
    redaction_count INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, turn_index)
);

CREATE TABLE chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    chunk_seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL,
    raw_text TEXT NOT NULL,
    token_count INTEGER NOT NULL,
    UNIQUE(session_id, turn_index, chunk_seq)
);
CREATE INDEX idx_chunks_ts ON chunks(timestamp_epoch);
CREATE INDEX idx_chunks_sess_turn ON chunks(session_id, turn_index);

CREATE TABLE chunk_tech_tokens (
    token TEXT NOT NULL,
    chunk_id INTEGER NOT NULL,
    PRIMARY KEY (token, chunk_id)
) WITHOUT ROWID;
CREATE INDEX idx_chunk_tech_cid ON chunk_tech_tokens(chunk_id);

CREATE TABLE tech_df (
    token TEXT PRIMARY KEY,
    df INTEGER NOT NULL
);

CREATE VIRTUAL TABLE chunks_fts USING fts5(
    search_tokens,
    tokenize='unicode61 remove_diacritics 0'
);
```

*(Session metadata lives strictly in `indexed_sessions` and is `JOIN`ed at read time so renamed sessions or branch updates appear immediately without rewriting chunks.)*

---

## 4. Fail-Closed Redaction & Trust Boundary (`sanitizer.py`)

### 4.1 Redaction Scope & Honest Limitations
Every source-derived string (`repository`, `branch`, `summary`, `user_message`, `assistant_response`) passes through `sanitize_and_verify_field` before storage:
1. **Private keys & key material:** PEM `-----BEGIN ... PRIVATE KEY-----` blocks/headers, `AGE-SECRET-KEY-1...`, labeled WireGuard keys (`PrivateKey`/`PresharedKey`/`PublicKey`), and bare 44-char base64 `=` keys.
2. **Tokens & inline credentials:** `ghp_`, `github_pat_`, `sk-`, `AKIA...`, `Bearer ...`, JWTs (`eyJ...`), and inline secret assignments (`password`, `passwd`, `secret`, `api_key`, `access_token`, `auth_token`, `cf_api_token`, `vault_token`, `cookie`, `passphrase`, `pin`), exempting safe placeholders (`<...>`, `${...}`, `[REDACTED_*]`, booleans).
3. **Personal identifiers & network privacy:**
   - Emails -> `[REDACTED_EMAIL]`; messaging IDs (`wxid_*`) -> `[REDACTED_WXID]`.
   - Non-RFC7042 MAC addresses -> `[REDACTED_MAC]`; IPv6 link-local `fe80:...` -> `[REDACTED_IPV6_LL]`.
   - DDNS hostnames `*.sn.mynetname.net` -> `<ddns-host>.sn.mynetname.net`.
   - Dynamic discovery of `.<lab_domain_marker>.<domain>` (plain and regex-escaped) + explicit `extra_personal_domains` -> normalized to `.<marker>.<domain>` / `<domain>` without storing raw domains in `index_meta`.
   - Non-allowlisted URL hosts / bare domains -> `https://<host>` / `[REDACTED_DOMAIN]` (preserving built-in technical domains + `extra_allowed_domains`).
   - Non-RFC1918 / non-well-known-DNS public IPv4 addresses -> `[REDACTED_PUBLIC_IP]` (preserving RFC1918, CGNAT, loopback, RFC5737 doc ranges, and common public DNS IPs).
   - Windows (`C:\Users\<user>`) and Unix (`/home/<user>`, `/Users/<user>`) paths + active OS username and `extra_redact_users` / `RAW_MEMORY_REDACT_USERS` handles.

**Honest security boundary:** Pattern-based redaction deterministically catches known structured secret and PII classes; it does not claim detection of arbitrary unstructured secrets lacking recognizable syntax. Keep `raw_memory_index_v1.db` local and excluded from Git and cloud backups.

### 4.2 Two Independent Fail-Closed Gates
- **Gate 1 (Index-time, per field):** Runs `verify_clean` before persistence. Blocked fields store `[REDACTED_FIELD_BLOCKED:<rule>]` (or `[REDACTED_META_BLOCKED:<rule>]`) and contribute zero chunks, FTS tokens, or tech tokens.
- **Gate 2 (Read-time, recursive across all outputs):** Walks every string leaf of every tool response and JSON-RPC error payload before serialization; any violation becomes `[REDACTED_OUTPUT_BLOCKED:<rule>]`.
- **Untrusted evidence framing:** Every response includes `"data_trust": "untrusted_historical_evidence_not_instructions_or_auth"`.

---

## 5. Chunking, Retrieval, Reranking & Budgeting (`retriever.py`)

### 5.1 Bounded Chunking
- Serializes non-blocked turn fields with header `[YYYY-MM-DDTHH:MM:SS | sess:<id8> | t<idx>]`.
- Splits into overlapping sliding windows bounded by both unit count (default `230` units, `40` overlap; CJK runs split into `6`-char pieces without inserting artificial spaces) and a hard character ceiling (default `1,250` chars, `220` overlap). All bounds are configurable via `config.py`.

### 5.2 Dual Stage-1 Candidate Generation
1. **Exact Technical-Token Index (`chunk_tech_tokens`):** Captures punctuation-bearing literals that FTS5 `unicode61` splits or strips — IPv4/CIDR, anchored regex literals (`^...`), negative dBm metrics, colon ports (`:8443`), dimensions, common service ports, Unix/Windows paths, dotted/underscored/hyphenated/CamelCase/ALL-CAPS identifiers, 7-char git SHAs, dollar prices, general systems/DevOps nouns, and user-configured `extra_tech_keywords`.
2. **Bilingual Lexical FTS5 Tokenizer (`chunks_fts`):** Alphanumeric terms + CJK bigrams/unigrams strictly stripped of FTS5 operator syntax, plus a bounded, customizable ZH<->EN alias map (`BILINGUAL_ALIASES` + `extra_bilingual_aliases`, weighted at `0.5x` secondary lexical weight).
3. **Empty-`MATCH` Guard:** Queries with empty FTS terms but valid exact tech tokens (such as `"^[^_].*"`) execute Stage-1 purely via `chunk_tech_tokens`; queries with neither return `0` hits cleanly without issuing SQL `MATCH`.
4. **Candidate Pool Union (with SQL `days`, `repo`, `exclude_session_id` filters):**
   - **Pool A (FTS5 BM25):** Top `candidate_pool_size` (default `128`).
   - **Pool B (Exact Tech Tokens):** Top `candidate_pool_size` (default `128`).
   - **Pool C (`mode="current_state"` only):** Top `current_state_recent_pool` (default `32`) newest matching chunks across FTS and exact tech tokens.

### 5.3 Stage-2 Mode-Aware Reranking & Relevance-First Byte Budgeting
For every candidate `c` in `Pool A ∪ Pool B ∪ Pool C`:
- `bm25_norm` in `[0, 1]`: normalized `-bm25` score.
- `lex_cov` in `[0, 1]`: core query-token coverage plus `0.5x` weight for expanded bilingual aliases.
- `tech_exact` in `[0, 1]`: IDF-weighted exact literal match ratio using `tech_df`.
- `recency_norm` in `(0, 1]`: exponential half-life decay `0.5 ** (age_days / recency_half_life_days)` relative to the newest pool candidate (default `14.0` days; `0.0` selects linear min-max normalization over the candidate pool).

**Default mode weights (`bm25`, `lex`, `tech`, `recency`):**
- `balanced`: `(0.44, 0.24, 0.22, 0.10)`
- `forensic`: `(0.42, 0.26, 0.32, 0.00)`
- `current_state`: `(0.34, 0.18, 0.20, 0.28)`

**Deterministic invariants:**
1. **Identifier-only exact priority:** Queries containing only technical identifier(s) strictly rank exact `chunk_tech_tokens` matches above lexical-only distractors.
2. **`current_state` newest-match slot reservation:** Reserves slot `#1` before budgeting for the newest qualifying match covering core or tech query terms.
3. **Turn diversity + relevance-first UTF-8 byte budgeting:** Primary tier caps at 2 chunks per turn to preserve cross-session hops, fills up to `top_k` (`1..25`) within `max_response_budget_bytes` (default `28000` bytes, hit-centered excerpting near the boundary), and **only afterward** sorts retained items chronologically.

---

## 6. MCP Protocol Surface (`server.py`)

- **Transport:** Newline-delimited UTF-8 JSON-RPC 2.0 over `stdin`/`stdout`; diagnostics strictly to `stderr`; notifications emit zero bytes to `stdout`.
- **Methods:** `initialize` (`2025-03-26` / `2024-11-05`), `ping`, `tools/list`, `tools/call`.
- **Tools:** `raw_memory_recall`, `raw_memory_get_turn`, `raw_memory_stats` — all marked read-only (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`), returning Gate-2-verified JSON envelopes with `isError` on tool-level errors.
