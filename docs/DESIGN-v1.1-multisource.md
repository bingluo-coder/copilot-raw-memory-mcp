# `copilot-raw-memory-mcp` v1.1 — Single-Machine Multi-Source Read-Only Adapters Design (v2)

> **Status:** Design Revision **v2.1 (Approved for Implementation)** — incorporates all 7 Round-2 verification refinements  
> **Scope:** Single-machine, read-only local session indexing across multiple AI coding tools (`copilot-cli`, plus opt-in `opencode`, `vscode-copilot`, `codex`, `claude-code`, and local `copilot-extra:<alias>` stores).  
> **Non-Goal:** Cross-machine sync or remote aggregation (intentionally excluded to prevent cross-host context pollution and credential sprawl).

---

## 1. Motivation & Core Guarantees

Developers using multiple local AI coding assistants on the same workstation accumulate troubleshooting history across separate local stores (`copilot-cli`, `opencode`, `vscode-copilot`, `codex`, `claude-code`). v1.1 unifies recall over opt-in local sources on the **current host** while strictly preserving every v1.0 security and reliability invariant:

1. **Zero external dependencies:** Pure Python 3.10+ stdlib (`sqlite3` FTS5, `json`, `re`, `hashlib`, `pathlib`, `urllib.parse`, `stat`).
2. **Zero source-content mutations (honest SQLite WAL semantics):**
   - SQLite sources open via RFC 3986 percent-encoded `Path.resolve().as_uri() + "?mode=ro"` with `PRAGMA query_only = ON` inside a single brief `BEGIN DEFERRED` snapshot closed in `finally`. This guarantees **zero mutations to source database tables or content** (SQLite rejects all writes with `SQLITE_READONLY`). Per SQLite's documented WAL behavior, opening a WAL-mode DB in a writable directory may map/create `-shm` sidecars if absent; we intentionally never pass `immutable=1` against live writers because `immutable=1` ignores active WAL frames and risks corrupt reads.
   - JSON/JSONL sources open strictly read-only (`"rb"`) via one verified regular-file descriptor.
3. **Privacy-preserving opt-in upgrades:** Upgrading from v1.0 to v1.1 keeps **`copilot-cli` as the only enabled default source**. Additional local adapters (`opencode`, `vscode-copilot`, `codex`, `claude-code`) default to `"disabled"` and are activated explicitly via `config.json`, env vars, or `install.py --sources ...`, preventing silent collection expansion behind a user's back.
4. **Atomic multi-source generation & fail-closed guarantees:** All enabled sources commit together as one atomic generation; partial/unverified syncs fail closed across all 3 MCP tools with zero newly exposed or under-redacted data.
5. **Strict table, file, and record allowlists:** Never reads credential/account/token tables, VS Code `state.vscdb`, or harness-injected developer/system prompt boilerplate.

---

## 2. Atomic Multi-Source Generation & Consistency Model

### 2.1 Single Atomic Generation Invariant
A single cache generation committed inside one `BEGIN IMMEDIATE ... COMMIT` transaction on `raw_memory_index_v2.db` binds together:
- `sync_generation` (monotonically increasing integer)
- `schema_version = 2`, `sanitizer_version = 2`, `tokenizer_version = 2`
- `config_fingerprint` (SHA-256 of chunking, tech keywords, redaction policy, adapter inclusion toggles, `max_session_file_mb`)
- `config_file_active` (`"1"` if a config file is active, `"0"` otherwise; carried over from v1 on first v2 boot)
- `sources_identity_sha256` (complete SHA-256 of ALL configured source descriptors — see §2.2)
- `personal_domains_sha256` (SHA-256 of the cross-source private-domain union + `extra_personal_domains`)
- `domain_carrier_items` (opaque `(source, item_key)` pointers carrying discovered markers; refreshed unconditionally on every sync)
- All `source_state`, `source_items`, `indexed_sessions`, `turns_clean`, `chunks`, `chunks_fts`, `chunk_tech_tokens`, and `tech_df` rows.

**Single-snapshot invariant per source:** Within a sync pass, both private-domain marker discovery AND session/turn content extraction for any source MUST derive from the **exact same per-source snapshot** (one SQLite `BEGIN DEFERRED` transaction or one verified bounded file read per file), including during full-rebuild retries triggered by a domain-set change. The indexer never discovers domains in snapshot $S_1$ and extracts content from a later snapshot $S_2$.

### 2.2 Complete Source-Identity Binding (`sources_identity_sha256`) & Availability Matrix
`sources_identity_sha256` hashes a canonical sorted JSON array covering **every** configured source (including disabled and currently absent roots):

```json
[
  {
    "name": "copilot-cli",
    "mode": "enabled",
    "path_origin": "default",
    "configured_roots": ["/resolved/or/normalized/path/to/session-store.db"]
  }
]
```

`sources_identity_sha256` is recomputed dynamically from `Path.resolve()` at the start of every operation (catching symlink retargeting immediately) and verified inside **every** serving `BEGIN DEFERRED` read gate (including under writer contention) alongside `schema_version`, `sanitizer_version`, `tokenizer_version`, `config_file_active`, `config_fingerprint`, and `personal_domains_sha256`.

**Availability & failure semantics (zero silent drops, zero partial commits):**

| Condition | Behavior |
| --- | --- |
| `mode == "disabled"` | Source is never opened. If cached rows previously existed for it, they are atomically pruned inside `BEGIN IMMEDIATE` (and remaining sources rebuild if `personal_domains_sha256` changes). |
| `mode == "auto"`, `path_origin == "default"`, specific root never previously observed (`source_roots.observed_ever == 0`), root absent | Safely inactive for that root (`available = false`, `last_sync_status = "not_present"`). Tracked **per individual root** (`root_id`, e.g., VS Code Stable vs VS Code Insiders separately). |
| `mode == "enabled"` OR `path_origin == "explicit"`, root missing/unreadable | **Fail closed** (`status = "source_unavailable"`, `isError = true`, zero historical data). Never silently skipped. |
| Previously observed root (`source_roots.observed_ever == 1` for that `root_id`) vanished or became unreadable | **Fail closed** (`status = "sync_incomplete"`, `isError = true`, rollback, set `sync_dirty = 1`, zero partial commit). Never treated as empty/deleted. User must explicitly set `mode = "disabled"` (or update explicit roots) to prune a removed store. |
| ANY active source encounters SQLite busy/locked/corrupt, unreadable/oversized file, failed directory enumeration, or malformed complete JSON/JSONL record during sync | **ROLLBACK** main transaction immediately — never advance `sync_generation`, never commit healthy source `A` while source `B` failed, never shrink `personal_domains`. Record durable `sync_dirty = 1` + `last_sync_error` in `index_meta` (in a dedicated tiny transaction) cleared **only** when a complete atomic all-sources generation commits. Any process (including a warm second process whose advisory file stats appear unchanged!) seeing `sync_dirty == 1` **fails closed** across all 3 tools (including `raw_memory_recall(source="A")`) with `status = "sync_incomplete"` / `"reindex_required"` and zero newly exposed rows. |
| Source's `identity_sha256` changed or a previously disabled source is re-enabled | Invalidate all `source_items`, `domain_carrier_items`, and derived rows for that source and rebuild cleanly; if the new target is locked/unavailable while older cached data exists, **fail closed `reindex_required`**. |
| Individual session/file deleted inside an existing, cleanly enumerated root | Pruned atomically (subject to physical-vs-logical ownership rules in §3.2). |
| Warm-cache fast path (no sync needed) | Allowed **only** when ALL active sources' advisory stats are unchanged within `reconcile_ttl_sec` AND every read-gate invariant (`versions`, `config_file_active`, `config_fingerprint`, `sources_identity_sha256`, and verified `personal_domains_sha256` digest via `domain_carrier_items`) succeeds inside the serving `BEGIN DEFERRED` read transaction. |

### 2.3 Symlink Containment, Handle Verification & Live-File Read Boundary
For all directory-scanned file adapters (`vscode-copilot`, `codex`, `claude-code`):
1. **Strict root containment & no-symlink verification on the opened handle:**
   - Resolve each configured root once (`root_real = root.resolve(strict=True)`).
   - Reject any symlink along ANY path component beneath `root_real` (`lstat` check on each intermediate directory and leaf component) AND verify the resolved target remains strictly inside `root_real` (`is_relative_to(root_real)`) and matches the adapter's allowlisted filename/layout before reading any bytes.
   - Open `fd = os.open(candidate_path, O_RDONLY | O_NOFOLLOW [| O_BINARY])`, take `st_before = os.fstat(fd)`, and verify `stat.S_ISREG(st_before.st_mode)` AND `(st_before.st_dev, st_before.st_ino) == (lstat_res.st_dev, lstat_res.st_ino)` on the opened handle before reading a single byte; fail closed on any mismatch.
2. **Single-handle bounded read:**
   - Enforce `st_before.st_size <= max_session_file_mb * 1024 * 1024` (default `50` MB). Oversized files are a **hard sync error** (fail closed; never silently skipped or treated as deleted).
   - Read bounded bytes from that single open descriptor, then take `st_after = os.fstat(fd)` and confirm `os.lstat(candidate_path)` still matches `(st_dev, st_ino)` and `(st_mtime_ns, st_size)` did not change mid-read. On mismatch, retry up to 2 times; if still changing -> fail closed (`sync_incomplete`).
3. **Full replay from byte 0 on change (no blind offset resume):**
   - Whenever a JSONL file's `(st_mtime_ns, st_size)` or `(st_dev, st_ino)` changes, **always replay it cleanly from byte 0** using the verified single handle (so an in-place rewrite that ends larger than the original always replaces old turns and captures any newly added prefix markers!).
   - **`.jsonl`:** Slice strictly to `last_complete_byte_offset = raw.rfind(b"\n") + 1` so at most one actively-flushing trailing line without `\n` is deferred. Every **complete** line (terminated by `\n`) MUST parse as valid JSON matching the adapter's variant-first schema; any malformed complete line is a **hard sync error** (never silently skipped, never advances watermarks, never promotes a broken `.jsonl` over a verified `.json`).
   - **`.json`:** Must parse completely as valid JSON; a truncated `.json` retries up to 2 times and then fails closed (`sync_incomplete`).
   - **Enumeration errors:** Any `OSError` / `PermissionError` during directory walk or file open is a hard source error — **never** treated as file deletion.

---

## 3. Pluggable Read-Only `SourceAdapter` Design (`sources.py`)

### 3.1 Normalized Types & Privacy-Safe Item Locators

```python
@dataclass(frozen=True)
class SourceSession:
    source: str               # e.g. "copilot-cli", "opencode", "vscode-copilot", "codex"
    session_id: str           # native session/thread ID (unique within source)
    item_key: str             # opaque key: session_id (DBs) or sha256(f"{root_id}:{rel_posix}") (files)
    repository: str           # sanitized repo/project/workspace basename (never raw OS path)
    branch: str               # git branch if available, else ""
    session_name: str         # FULL unsliced title/summary (sanitized BEFORE 200-char truncation)
    created_at: str           # ISO-8601 UTC (millisecond precision when available)
    updated_at: str           # ISO-8601 UTC

@dataclass(frozen=True)
class SourceTurn:
    source: str
    session_id: str
    turn_index: int           # 0-based sequential turn index within (source, session_id)
    source_turn_key: str      # stable string key (row id, message id, or request index)
    user_message: str
    assistant_response: str
    timestamp: str            # ISO-8601 UTC
    timestamp_epoch: float    # sub-second REAL epoch seconds (preserves native ms ordering)
    timestamp_quality: str    # "event" | "file_mtime_fallback"
```

**Honest, concrete locator resolution for `domain_carrier_items` (zero raw paths persisted):**
- **SQLite adapters (`copilot-cli`, `opencode`):** `item_key == session_id`, resolved directly via indexed SQLite `WHERE session_id IN (...)` lookups.
- **File adapters (`vscode-copilot`, `codex`, `claude-code`):** `item_key == sha256(f"{root_id}:{rel_posix_path}")`, where `root_id = sha256(canonical_root_str)[:16]`. Raw relative paths and filenames are never stored in `raw_memory_index_v2.db`. On cold-start warm-cache hydration when `domain_carrier_items` lists carrier keys for a file adapter, the adapter performs a stat-only directory enumeration of allowlisted globs under each configured root (`O(num_files)` directory entries, zero content reads), hashes each `(root_id, rel_posix_path)` to match the target carrier key(s), and reads **only** the matching carrier file(s) (`O(num_carriers)` file reads).

### 3.2 Physical `source_items` vs Logical `indexed_sessions` Ownership
Multiple physical files can legitimately claim the same logical `(source, session_id)` (e.g., VS Code having both `<id>.json` and `<id>.jsonl`, or Codex creating a second rollout for the same thread ID after a revert).

To guarantee deterministic behavior independent of filesystem enumeration order:
1. Every enumerated physical file/source-session is recorded in `source_items(source, item_key, root_id, file_identity, last_complete_offset, watermark, content_sha256, claimed_session_id, priority_key, is_authoritative)`.
2. Before any pruning or upsert, group all live `source_items` by `(source, claimed_session_id)` and pick **one** deterministic authoritative winner using adapter-defined `priority_key`:
   - **`vscode-copilot`:** `(1 if valid_jsonl else 0, latest_event_epoch, complete_turn_count, item_key)` — a valid, completely parsed `.jsonl` wins over `.json`; a malformed/unreadable `.jsonl` fails the sync rather than displacing a verified `.json`.
   - **`codex`:** `(latest_event_epoch, complete_turn_count, file_mtime_ns, item_key)` — deterministically picks the newest/most-complete rollout sharing a thread ID (`session_meta.payload.id`) without merging diverging branches.
3. **Shadow-deletion safety:** Deleting a non-authoritative shadow file (`is_authoritative == 0`) deletes only its `source_items` row and **never** deletes the surviving logical `(source, session_id)` session or turns. Deleting the authoritative file automatically re-elects the next highest-priority surviving `source_items` row on the same sync pass.

### 3.3 Built-In Source Adapters

#### 1. `copilot-cli` (Default: `"enabled"`)
- **Path precedence:** programmatic override > `RAW_MEMORY_SOURCE_DB` > `sources["copilot-cli"].path` > legacy top-level `source_db` in `config.json` (if BOTH `source_db` and `sources["copilot-cli"].path` exist in `config.json` with different values -> raise `ConfigError`) > `~/.copilot/session-store.db`.
- **Allowlisted tables:** `sessions(id, repository, branch, summary, created_at, updated_at)` and `turns(id, session_id, turn_index, user_message, assistant_response, timestamp)`.
- **Sync:** Identical to v1.0 (stat+TTL fast path, single `BEGIN DEFERRED` snapshot, complete turn key+length manifest, periodic full content-hash reconciliation).

#### 2. `opencode` (Default: `"disabled"`; opt-in via `config.json` or `install.py --sources`)
- **Default path:** `~/.local/share/opencode/opencode.db` (override: `RAW_MEMORY_OPENCODE_DB` or `sources.opencode.path`).
- **Strict table allowlist:** Reads **ONLY** `session`, `project`, `workspace`, `message`, `part`. Explicitly **NEVER** queries `account`, `control_account`, `credential`, `session_share`, `event`, `session_message`, `permission`, `todo`.
- **Real fast-path + complete change detection:**
  1. **Zero-SQL fast path:** Check `(opencode.db mtime_ns/size, opencode.db-wal mtime_ns/size)` against `source_state.stat_fingerprint` within `reconcile_ttl_sec` — zero queries on `opencode.db` during steady-state recall!
  2. **Full-snapshot marker discovery + incremental delta snapshot (single `BEGIN DEFERRED` transaction; no cross-connection `PRAGMA data_version`):**
     - **Separate full-snapshot marker discovery from delta fetching:** Inside the same `BEGIN DEFERRED` snapshot used to build the generation, ALWAYS run targeted `LIKE '%<marker>%'` SQL scans across ALL eligible OpenCode fields (`session.title`, `session.directory`, `project.name`, `project.worktree`, `workspace.branch`, `workspace.name`, and `part.data` for retained text/reasoning parts excluding `synthetic`/`ignored`), so an in-place edit to `part.data` that did not bump `time_updated` can NEVER miss a new private-domain marker!
     - Compute per-session metadata digest `sha256(title | directory | project.name | project.worktree | workspace.branch | session.time_updated)` plus `(session_id, id, time_updated)` manifests for `message` and `part` (capturing delete+insert with equal count, timestamp bumps, parent changes, and project/branch/title renames).
     - Fetch full `message.data` and `part.data` ONLY for sessions whose metadata digest or message/part manifest changed (or all sessions on `force_sync=true` / `full_hash_reconcile_sec` periodic full content-hash pass).
  3. **Variant-first JSON validation:** Parse JSON envelope and inspect `type` first; silently skip valid non-conversational part variants (`tool`, `step-start`, `step-finish`, `file`, `patch`, `agent`, `subtask`, `snapshot`, `compaction`, `retry`, and `reasoning` when disabled); strictly validate retained conversational fields (`text` string, `role`, `synthetic`, `ignored`) ONLY for retained variants — malformed JSON or malformed retained variants fail the sync cleanly!
  4. **Upstream part filtering:** Include `part.type == "text"` (and `"reasoning"` only if `sources.opencode.include_reasoning == true`). **Exclude** parts with `synthetic == true` (injected system/MCP resource prompts) or `ignored == true` by default (tunable via `sources.opencode.include_synthetic: false`).
  5. **Cycle-safe `parentID` turn graph:**
     - Build session-local `msg_by_id` ordered by `(time_created ASC, id ASC)`.
     - Each `role == "user"` message opens a logical turn (preserving user-only and aborted turns with `assistant_response = ""`).
     - Each `role == "assistant"` message resolves its `parentID` upward with a `visited: set[str]` cycle guard until reaching a `role == "user"` ancestor; attached assistant text parts concatenate chronologically into that turn's `assistant_response`.
     - Assistant messages with missing, dangling, or cyclic `parentID` become their **own standalone orphan turn** (`user_message = ""`, `assistant_response = <text>`) rather than fabricating provenance onto an unrelated preceding user turn.
  6. **Performance verification plan:** Validate query plans via `EXPLAIN QUERY PLAN` and benchmark steady-state fast-path + incremental delta sync against a realistic large synthetic OpenCode fixture (50 sessions, 15,000 mixed parts) in the test/benchmark suite rather than assuming unmeasured latency.

#### 3. `vscode-copilot` (Default: `"disabled"`; opt-in)
- **Default roots:** Stable & Insiders User directories across Windows (`%APPDATA%\Code\User`, `%APPDATA%\Code - Insiders\User`), macOS (`~/Library/Application Support/Code*/User`), Linux (`~/.config/Code*/User`); overrideable via `RAW_MEMORY_VSCODE_DIRS` / `sources.vscode-copilot.paths`.
- **Allowlisted files:** `workspaceStorage/*/chatSessions/*.{json,jsonl}`, `globalStorage/emptyWindowChatSessions/*.{json,jsonl}`, and sibling `workspaceStorage/<hash>/workspace.json` (`folder`/`workspace` URI basename only). Never reads `state.vscdb`, auth storage, or extension secrets.
- **Fidelity with upstream `objectMutationLog` & `chatSessionStore`:**
  - `.jsonl` replay supports ALL 4 patch kinds:
    - `kind == 0`: Required dict base state `v` (must be first valid record; reject missing/non-dict base!).
    - `kind == 1`: Set key path `k` to `v`; validate that every intermediate segment traverses an existing `dict` key or valid `list` index (reject invalid intermediate paths instead of silently inventing nested dicts!).
    - `kind == 2`: Array mutation at key path `k`:
      - `i` present and `v` omitted/`None` -> **truncate** (`del arr[i:]`).
      - `i` present and `v` list -> **splice** (`arr[i:] = v`).
      - `i` omitted and `v` list -> **append** (`arr.extend(v)`).
      - Reject negative/invalid `i` or non-list targets.
    - `kind == 3`: **Delete** key/index at path `k` (ensures reverted/deleted messages never remain indexed).
  - **Assistant response shapes:** Supports both legacy plain-string responses / string array items AND structured dict items (`kind in (None, "markdownContent", "markdownVuln")` with string `value`); skips tool invocation, diff, progress, and thinking blocks.
  - **Full fallback title sanitization:** Passes full `customTitle` (or full unsliced `first_request_text` when `customTitle` is absent) into `SourceSession.session_name` so `indexer.py` runs Gate-1 `sanitize_and_verify_field` on the **entire** string BEFORE truncating to 200 characters.

#### 4. `codex` (Default: `"disabled"`; opt-in)
- **Default root:** `~/.codex/sessions` (`**/rollout-*.jsonl`; override: `RAW_MEMORY_CODEX_DIR` / `sources.codex.path`).
- **Variant-first JSON validation:** Parse JSON line and inspect `type` first: silently skip valid non-conversational top-level record types (`event_msg`, `turn_context`, `compacted`, etc.) and non-message `response_item` payload types (`reasoning`, `function_call`, `function_call_output`, `web_search_call`, `custom_tool_call`, `custom_tool_call_output`); strictly validate `session_meta.payload` (`id`, `timestamp`, `cwd`) and retained `response_item` (`type == "message"`, `role`, `content[]`). Malformed JSON or malformed retained messages fail the sync cleanly.
- **Strict human/assistant filtering:**
  - Skips `role in ("developer", "system")` and non-message items (`reasoning`, `function_call`, `function_call_output`, `web_search_call`, `input_image`).
  - Strips/excludes Codex harness-injected `role: "user"` instruction wrappers (`<user_instructions>...</user_instructions>`, `<environment_context>...</environment_context>`, `<INSTRUCTIONS>...</INSTRUCTIONS>`, and `# AGENTS.md instructions for ...` prelude blocks) before turn assignment so only genuine human turns and assistant replies are indexed with unshifted `turn_index`.
- **Thread ownership:** Uses `session_meta.payload.id` as `session_id` and resolves multi-rollout thread collisions deterministically via `source_items` (§3.2).

#### 5. Extensibility: `claude-code` & Local `copilot-extra:<alias>`
- **`claude-code`** (default `"disabled"`): `~/.claude/projects/**/*.jsonl`, extracting `user`/`assistant` text blocks (skipping `tool_use`, `tool_result`, `thinking`, and `isMeta == true`).
- **`extra_copilot_dbs`**: Optional map `{ "<alias>": "<local_sqlite_path>" }` registered as read-only sources named `copilot-extra:<alias>` (validated `[a-z0-9_-]{1,24}`, strictly local host paths).

---

## 4. Schema v2 (`SCHEMA_VERSION = 2` -> `raw_memory_index_v2.db`)

```sql
CREATE TABLE IF NOT EXISTS index_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_state (
    source TEXT PRIMARY KEY,
    identity_sha256 TEXT NOT NULL,
    mode TEXT NOT NULL,
    available INTEGER NOT NULL DEFAULT 0,
    stat_fingerprint TEXT NOT NULL DEFAULT '',
    last_sync_status TEXT NOT NULL DEFAULT '',
    last_sync_epoch REAL NOT NULL DEFAULT 0,
    last_full_hash_epoch REAL NOT NULL DEFAULT 0,
    last_sync_ms REAL NOT NULL DEFAULT 0
);

-- Per-root observed_ever tracking (e.g., VS Code Stable vs Insiders independently!)
CREATE TABLE IF NOT EXISTS source_roots (
    source TEXT NOT NULL,
    root_id TEXT NOT NULL,
    observed_ever INTEGER NOT NULL DEFAULT 0,
    available INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, root_id)
);

CREATE TABLE IF NOT EXISTS source_items (
    source TEXT NOT NULL,
    item_key TEXT NOT NULL,
    root_id TEXT NOT NULL DEFAULT '',
    file_identity TEXT NOT NULL DEFAULT '',
    last_complete_offset INTEGER NOT NULL DEFAULT 0,
    watermark TEXT NOT NULL DEFAULT '',
    content_sha256 TEXT NOT NULL DEFAULT '',
    claimed_session_id TEXT NOT NULL DEFAULT '',
    priority_key TEXT NOT NULL DEFAULT '',
    is_authoritative INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (source, item_key)
);
CREATE INDEX IF NOT EXISTS idx_source_items_sess ON source_items(source, claimed_session_id);

CREATE TABLE IF NOT EXISTS domain_carrier_items (
    source TEXT NOT NULL,
    item_key TEXT NOT NULL,
    PRIMARY KEY (source, item_key)
);

CREATE TABLE IF NOT EXISTS indexed_sessions (
    source TEXT NOT NULL,
    session_id TEXT NOT NULL,
    item_key TEXT NOT NULL DEFAULT '',
    repository TEXT NOT NULL DEFAULT '',
    branch TEXT NOT NULL DEFAULT '',
    session_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, session_id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_sid ON indexed_sessions(session_id);

CREATE TABLE IF NOT EXISTS turns_clean (
    source TEXT NOT NULL,
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    source_turn_key TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    user_len INTEGER NOT NULL DEFAULT 0,
    assistant_len INTEGER NOT NULL DEFAULT 0,
    has_assistant INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL,
    timestamp_quality TEXT NOT NULL DEFAULT 'event',
    user_clean TEXT NOT NULL,
    assistant_clean TEXT NOT NULL,
    redaction_count INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, session_id, turn_index)
);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    chunk_seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL,
    timestamp_quality TEXT NOT NULL DEFAULT 'event',
    raw_text TEXT NOT NULL,
    token_count INTEGER NOT NULL,
    UNIQUE(source, session_id, turn_index, chunk_seq)
);
CREATE INDEX IF NOT EXISTS idx_chunks_ts ON chunks(timestamp_epoch);
CREATE INDEX IF NOT EXISTS idx_chunks_source_ts ON chunks(source, timestamp_epoch);
CREATE INDEX IF NOT EXISTS idx_chunks_src_sess_turn ON chunks(source, session_id, turn_index);

CREATE TABLE IF NOT EXISTS chunk_tech_tokens (
    token TEXT NOT NULL,
    chunk_id INTEGER NOT NULL,
    PRIMARY KEY (token, chunk_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_chunk_tech_cid ON chunk_tech_tokens(chunk_id);

CREATE TABLE IF NOT EXISTS tech_df (
    token TEXT PRIMARY KEY,
    df INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    search_tokens,
    tokenize='unicode61 remove_diacritics 0'
);
```

### 4.1 Composite Joins, `current_state` End-to-End Reservation & MCP Surface
- **Composite joins everywhere:** ALL SQL joins in `retriever.py` and `indexer.py` enforce `JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id`, and all per-turn deletes/upserts scope strictly by `(source, session_id, turn_index)`.
- **Dynamic `source` parameter validation:** Both `raw_memory_recall` and `raw_memory_get_turn` validate `source` against the active registered source names (including any configured `copilot-extra:<alias>`). Unknown or disabled source names return `status = "invalid_argument"`, `isError = true` (listing valid active sources) instead of silently returning 0 hits.
- **Chunk header (`TOKENIZER_VERSION = 2`) & citations:**
  - Chunk header: `[YYYY-MM-DDTHH:MM:SS | <source> | sess:<id8> | t<idx>] `
  - Return fields add `"source": "<source>"` and `"ref": "<source>:<id8>#t<idx>"`.
- **`raw_memory_get_turn` resolution:**
  1. Exact match (`session_id = ?`, plus `source = ?` when provided).
  2. Escaped literal prefix match (`session_id LIKE ? ESCAPE '\'`, escaping `%` and `_`).
  3. If `>1` matches exist (cross-source OR within-source prefix collision), return `status = "ambiguous_prefix"`, `isError = true` with `candidates: [{"source": ..., "session_prefix": ...}]`.
- **End-to-end `current_state` reservation & ms precision:**
  - `timestamp_epoch` preserves native sub-second millisecond precision (`REAL`), paired with `timestamp_quality` (`"event"` vs `"file_mtime_fallback"`).
  - In `mode = "current_state"`, the newest qualifying chunk globally within the requested filter (`source`, `repo`, `days`, `exclude_session_id`) is selected by `(timestamp_epoch DESC, source, session_id, turn_index, chunk_seq)` and marked with an internal `_reserved_current_state` flag carried **all the way through `_enforce_hard_serialized_budget`** so hard byte-budget trimming trims/drops lower-priority non-reserved chunks first and never evicts the reserved newest state change!
- **`raw_memory_stats`:** Keeps all v1.0 aggregate fields + adds `"sources"` per-source map `{mode, available, session_count, turn_count, chunk_count, last_sync_status, last_sync_ms}` (strictly zero OS paths or usernames).

---

## 5. Cross-Source Redaction, Domain Hydration & v1 -> v2 Migration

### 5.1 Cross-Source Private-Domain Union & Unconditional Carrier Refresh
- Every active source scans all 5 normalized fields (`repository`, `branch`, `summary`, `user_message`, `assistant_response`) inside the same per-source read snapshot used for turn extraction.
- The effective personal-domain set is the union across ALL active sources + `extra_personal_domains`.
- Any change in `personal_domains_sha256` triggers an atomic full rebuild across ALL active sources inside `BEGIN IMMEDIATE` (reusing the already-captured snapshots when full, or re-taking a single full snapshot per source if incremental).
- `domain_carrier_items` membership is refreshed atomically on **every** sync pass even when `personal_domains_sha256` is unchanged (so a marker migrating from file X to file Y immediately updates carriers from `{X}` to `{Y}`).
- On every serving read transaction (`recall`, `get_turn`, `stats`), if `personal_domains_fingerprint(self._effective_personal_domains) != meta["personal_domains_sha256"]`, hydrate ONLY the `(source, item_key)` rows listed in `domain_carrier_items`, recompute the union, and verify exact digest equality — failing closed (`reindex_required`, zero data) if the digest cannot be established!

### 5.2 Configuration, `install.py` Upgrade & v1 `config_file_active` Carry-Over
- **Side-by-side v1 -> v2 cache:** `SCHEMA_VERSION = 2` writes `raw_memory_index_v2.db` without touching `raw_memory_index_v1.db`.
- **Independent active-policy latch + v1 carry-over:**
  - Whenever an active default `config.json` is loaded, write an independent lightweight latch file beside it (`~/.copilot/raw-memory/.policy_latch`, mode `0600` on POSIX, containing only `active=1` — zero secrets or paths).
  - On v2 startup / config reload when `config.config_path is None`, check BOTH `~/.copilot/raw-memory/.policy_latch` AND (on v2 initial boot) sibling `raw_memory_index_v1.db`'s `index_meta['config_file_active'] == '1'` read-only (`?mode=ro`). If either indicates a previously active default config file disappeared (even if that config had pointed `cache_dir` elsewhere!), **fail closed with `status = "config_error"`**! (To intentionally return to built-in defaults, place `{}` in `config.json` or remove `.policy_latch` + cache DB.)
- **`install.py` upgrade preservation:**
  - When updating an existing `"raw-memory"` entry in `mcp-config.json`, preserve existing custom `RAW_MEMORY_*` env vars (`RAW_MEMORY_SOURCE_DB`, `RAW_MEMORY_CONFIG`, `RAW_MEMORY_REDACT_USERS`, etc.) unless explicitly overridden via CLI flags.
  - Add `sources.py` to `RUNTIME_FILES` for `--copy` mode.
  - Add explicit opt-in `--sources <comma-list>` (e.g., `--sources copilot-cli,opencode,vscode-copilot,codex`, defaulting to `copilot-cli` only; detects available local stores and prints an informational hint without auto-enabling them!).
- **Config knobs (`config.json` & env vars):**
  - `sources.<name>.mode` (`"enabled" | "auto" | "disabled"`, default: `copilot-cli="enabled"`, others `"disabled"`) / `RAW_MEMORY_SOURCES`
  - Per-source paths: `RAW_MEMORY_SOURCE_DB`, `RAW_MEMORY_OPENCODE_DB`, `RAW_MEMORY_VSCODE_DIRS`, `RAW_MEMORY_CODEX_DIR`, `RAW_MEMORY_CLAUDE_DIR`, plus `extra_copilot_dbs`
  - `sources.opencode.include_reasoning` (`false`), `sources.opencode.include_synthetic` (`false`)
  - `max_session_file_mb` (`50`, clamped `1..500`, `RAW_MEMORY_MAX_SESSION_FILE_MB`)

---

## 6. Verification & Synthetic CI Test Plan

All CI jobs (`ubuntu-latest` Py 3.10/3.13, `windows-latest` Py 3.13, `macos-latest` on dispatch/tags) remain 100% synthetic with zero reliance on host databases:

1. **Critical Two-Process Partial-Sync, `sync_dirty=1` Visibility & OpenCode Unchanged-Manifest Marker Tests:**
   - Generation 1 commits cleanly with `source A` and `source B` (`B` has no markers, so `B` is not in `domain_carrier_items`).
   - `B` then gains `.lab.secretdom.invalid` and becomes locked/unreadable, while `A` gains bare `secretdom.invalid`.
   - Reader queries `raw_memory_recall(query="secretdom", source="A")` under lock contention -> MUST fail closed (`sync_incomplete` / `reindex_required`), persist `sync_dirty=1`, commit ZERO partial updates for `A`, and emit ZERO bare `secretdom.invalid` leakage.
   - A warm second process (even when advisory file stats look unchanged!) sees `sync_dirty=1` and fails closed across ALL 3 tools until a full clean sync commits.
   - OpenCode unchanged-manifest marker injection test: mutate `part.data` in-place WITHOUT bumping `time_updated` to inject `.lab.inplace.invalid` -> full-snapshot marker scan discovers it immediately and scrubs bare mentions across all sources.
2. **Source Identity, Per-Root `observed_ever`, Symlink Handle Check & Independent Policy Latch Tests:**
   - Verify `sources_identity_sha256` changes on mode/root/symlink switch and fails closed under writer lock.
   - Verify per-root `observed_ever`: VS Code Stable-only succeeds with Insiders absent; previously observed Insiders disappearing fails closed.
   - Verify symlink components inside allowlisted roots are rejected before reading (`lstat`/`O_NOFOLLOW`/`fstat` check).
   - Verify `.policy_latch` + v1 `config_file_active=1` carry-over fails closed even when the disappeared default config had pointed `cache_dir` to a different directory.
   - Verify conflicting top-level `source_db` vs `sources["copilot-cli"].path` raises `ConfigError`.
3. **Physical vs Logical Ownership, Carrier Migration & Byte-0 JSONL Rewrite Tests:**
   - Deleting a shadow `.json` when `.jsonl` is authoritative preserves the session; deleting `.jsonl` promotes surviving `.json`.
   - Marker migrating from file X to file Y refreshes `domain_carrier_items` even when `personal_domains_sha256` is unchanged.
   - In-place rewrite of a JSONL file ending **larger** than the original replays from byte 0, replacing old turns and capturing newly added prefix markers.
   - Trailing incomplete JSONL line deferred cleanly, malformed *complete* JSONL line fails closed, oversized file (`>max_session_file_mb`) fails closed, and directory enumeration error never prunes existing sessions.
4. **Adapter Fidelity Tests (`tests/test_sources.py`):**
   - **`opencode`:** Decoy `account`/`credential`/`session_share` tables never touched; `synthetic:true` and `ignored:true` excluded; `parentID` cycles handled without infinite loops; dangling assistant replies become standalone orphan turns (never misattributed); delete+insert with equal count & project/branch rename detected; `EXPLAIN QUERY PLAN` + large synthetic fixture benchmark verified.
   - **`vscode-copilot`:** `.jsonl` `kind=0/1/2` (append, splice, **truncation without `v`**) and `kind=3` deletion; invalid intermediate patch path rejected; legacy plain-string assistant responses supported; full fallback title sanitized BEFORE 200-char truncation.
   - **`codex`:** `<user_instructions>` / `<environment_context>` / `<INSTRUCTIONS>` / `# AGENTS.md` wrappers excluded without shifting turn indices; `developer` prompts excluded; multi-rollout thread ownership deterministic independent of directory order.
   - **`claude-code`:** `user`/`assistant` text extracted; `tool_use`/`thinking`/`isMeta` excluded.
5. **Cross-Source Retrieval, Composite Joins & E2E Tests:**
   - Composite `(source, session_id)` joins when two sources share identical `session_id`; unknown/disabled `source` filter returns `invalid_argument`; `get_turn` exact > escaped prefix > `ambiguous_prefix`.
   - Cross-source `current_state` reservation survives `_enforce_hard_serialized_budget` under tight 2,048-byte CJK/mixed budgets with millisecond tie-breaking.
   - Full isolated-HOME E2E (`install.py --sources ...` -> upgrade preserving custom env vars -> stdio MCP -> `--uninstall`) + `scripts/leak_audit.py`.
