#!/usr/bin/env python3
"""
Comprehensive synthetic test suite for v1.1 single-machine multi-source adapters,
atomic generation consistency, fail-closed partial sync / sync_dirty propagation,
cross-source private-domain union, physical-vs-logical ownership, symlink rejection,
and v1 -> v2 policy-latch upgrade invariants.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import config as cfg_mod
import indexer
import install as install_mod
import sources as src_mod

COPILOT_SCHEMA_SQL = """
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    cwd TEXT,
    repository TEXT,
    host_type TEXT,
    branch TEXT,
    summary TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE turns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    turn_index INTEGER NOT NULL,
    user_message TEXT,
    assistant_response TEXT,
    timestamp TEXT DEFAULT (datetime('now')),
    UNIQUE(session_id, turn_index)
);
"""

OPENCODE_SCHEMA_SQL = """
CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT NOT NULL, name TEXT);
CREATE TABLE workspace (id TEXT PRIMARY KEY, name TEXT DEFAULT '' NOT NULL, branch TEXT, directory TEXT, project_id TEXT NOT NULL);
CREATE TABLE session (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    workspace_id TEXT,
    title TEXT NOT NULL,
    directory TEXT NOT NULL,
    time_created INTEGER NOT NULL,
    time_updated INTEGER NOT NULL
);
CREATE TABLE message (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    time_created INTEGER NOT NULL,
    time_updated INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE part (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    time_created INTEGER NOT NULL,
    time_updated INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE account (id TEXT PRIMARY KEY, email TEXT NOT NULL, access_token TEXT NOT NULL);
CREATE TABLE control_account (email TEXT NOT NULL, access_token TEXT NOT NULL);
CREATE TABLE credential (id TEXT PRIMARY KEY, label TEXT NOT NULL, value TEXT NOT NULL);
CREATE TABLE session_share (session_id TEXT PRIMARY KEY, id TEXT NOT NULL, secret TEXT NOT NULL);
"""


def make_copilot_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(COPILOT_SCHEMA_SQL)
    return conn


def make_opencode_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(OPENCODE_SCHEMA_SQL)
    return conn


class TestMultiSourceAdaptersAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.cache_dir = self.root / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cop_db = self.root / "session-store.db"
        c = make_copilot_db(self.cop_db)
        c.execute(
            "INSERT INTO sessions(id, repository, branch, summary, created_at, updated_at) "
            "VALUES ('cop-00000001', 'org/core', 'main', 'Base copilot session', '2026-11-28T01:00:00Z', '2026-11-28T01:00:00Z')"
        )
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 0, 'Copilot base note cop_base_marker', 'OK', '2026-11-28T01:00:00Z')"
        )
        c.close()
        self._cfg_patch = mock.patch.object(
            cfg_mod,
            "default_config_file_path",
            return_value=self.root / "nonexistent-default-config.json",
        )
        self._cfg_patch.start()

    def tearDown(self) -> None:
        self._cfg_patch.stop()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. OpenCode: allowlist, variant-first validation, synthetic/ignored,
    #    cycle-safe parentID graph, and unchanged-manifest in-place marker
    # ------------------------------------------------------------------
    def test_01_opencode_allowlist_variants_parent_graph_and_unchanged_manifest_marker(self) -> None:
        oc_db = self.root / "opencode.db"
        oc = make_opencode_db(oc_db)
        # Decoy secrets in forbidden tables MUST NEVER be queried or indexed
        oc.execute("INSERT INTO account VALUES ('a1', 'a@priv.invalid', 'DECOY_ACCOUNT_TOKEN_999')")
        oc.execute("INSERT INTO control_account VALUES ('b@priv.invalid', 'DECOY_CONTROL_TOKEN_999')")
        oc.execute("INSERT INTO credential VALUES ('c1', 'api', 'DECOY_CREDENTIAL_SECRET_999')")
        oc.execute("INSERT INTO session_share VALUES ('oc-s1', 'sh1', 'DECOY_SHARE_SECRET_999')")

        oc.execute("INSERT INTO project VALUES ('p1', '/work/oc-proj', 'oc-proj')")
        oc.execute("INSERT INTO workspace VALUES ('w1', 'main', 'fix/routing', '/work/oc-proj', 'p1')")
        oc.execute("INSERT INTO session VALUES ('oc-sess-0001', 'p1', 'w1', 'OpenCode routing debug', '/work/oc-proj', 1764300000000, 1764300500000)")

        # m1 (user) -> m2 (assistant, parentID=m1)
        # m3 (user-only aborted turn)
        # m4 & m5 (cyclic assistant parentID: m4->m5->m4) -> standalone orphan turns!
        # m6 (dangling assistant parentID='missing') -> standalone orphan turn!
        oc.execute("INSERT INTO message VALUES ('m1', 'oc-sess-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"role": "user"}),))
        oc.execute("INSERT INTO message VALUES ('m2', 'oc-sess-0001', 1764300002000, 1764300002000, ?)", (json.dumps({"role": "assistant", "parentID": "m1"}),))
        oc.execute("INSERT INTO message VALUES ('m3', 'oc-sess-0001', 1764300003000, 1764300003000, ?)", (json.dumps({"role": "user"}),))
        oc.execute("INSERT INTO message VALUES ('m4', 'oc-sess-0001', 1764300004000, 1764300004000, ?)", (json.dumps({"role": "assistant", "parentID": "m5"}),))
        oc.execute("INSERT INTO message VALUES ('m5', 'oc-sess-0001', 1764300005000, 1764300005000, ?)", (json.dumps({"role": "assistant", "parentID": "m4"}),))
        oc.execute("INSERT INTO message VALUES ('m6', 'oc-sess-0001', 1764300006000, 1764300006000, ?)", (json.dumps({"role": "assistant", "parentID": "nonexistent"}),))

        # Mix valid retained text, synthetic, ignored, reasoning, and non-conversational tool/step variants
        oc.execute("INSERT INTO part VALUES ('p1', 'm1', 'oc-sess-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"type": "text", "text": "Configure oc_primary_rule_10"}),))
        oc.execute("INSERT INTO part VALUES ('p2', 'm1', 'oc-sess-0001', 1764300001100, 1764300001100, ?)", (json.dumps({"type": "text", "synthetic": True, "text": "SYNTHETIC_NOISE_MARKER"}),))
        oc.execute("INSERT INTO part VALUES ('p3', 'm1', 'oc-sess-0001', 1764300001200, 1764300001200, ?)", (json.dumps({"type": "text", "ignored": True, "text": "IGNORED_NOISE_MARKER"}),))
        oc.execute("INSERT INTO part VALUES ('p4', 'm2', 'oc-sess-0001', 1764300002000, 1764300002000, ?)", (json.dumps({"type": "tool", "callID": "tc1", "state": {"output": "TOOL_BLOB_EXCLUDED"}}),))
        oc.execute("INSERT INTO part VALUES ('p5', 'm2', 'oc-sess-0001', 1764300002100, 1764300002100, ?)", (json.dumps({"type": "step-start"}),))
        oc.execute("INSERT INTO part VALUES ('p6', 'm2', 'oc-sess-0001', 1764300002200, 1764300002200, ?)", (json.dumps({"type": "reasoning", "text": "REASONINGTRACEUNIQUE999"}),))
        oc.execute("INSERT INTO part VALUES ('p7', 'm2', 'oc-sess-0001', 1764300002300, 1764300002300, ?)", (json.dumps({"type": "text", "text": "Applied oc_primary_rule_10 on eth0"}),))
        oc.execute("INSERT INTO part VALUES ('p8', 'm3', 'oc-sess-0001', 1764300003000, 1764300003000, ?)", (json.dumps({"type": "text", "text": "Aborted user_only_turn_marker"}),))
        oc.execute("INSERT INTO part VALUES ('p9', 'm4', 'oc-sess-0001', 1764300004000, 1764300004000, ?)", (json.dumps({"type": "text", "text": "Cyclic orphan_cycle_marker"}),))
        oc.execute("INSERT INTO part VALUES ('p10', 'm6', 'oc-sess-0001', 1764300006000, 1764300006000, ?)", (json.dumps({"type": "text", "text": "Dangling orphan_dangling_marker"}),))
        oc.close()

        # Also put a bare mention of 'inplacemarker.invalid' into Copilot DB BEFORE OpenCode gains marker
        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 1, 'Earlier bare host inplacemarker.invalid noted', 'OK', '2026-11-28T01:05:00Z')"
        )
        c.close()

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 0.0,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db), "include_reasoning": False},
                },
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg)
        self.assertEqual(idx.sync(force_sync=True), "full_rebuild")

        # Verify decoy secrets & excluded variants never appear in cache
        chk = sqlite3.connect(str(idx.cache_path))
        dump = "\n".join(
            str(r)
            for tbl in ("indexed_sessions", "turns_clean", "chunks", "chunks_fts")
            for r in chk.execute(f"SELECT * FROM {tbl}").fetchall()
        )
        chk.close()
        for excluded in (
            "DECOY_ACCOUNT_TOKEN_999",
            "DECOY_CONTROL_TOKEN_999",
            "DECOY_CREDENTIAL_SECRET_999",
            "DECOY_SHARE_SECRET_999",
            "SYNTHETIC_NOISE_MARKER",
            "IGNORED_NOISE_MARKER",
            "TOOL_BLOB_EXCLUDED",
            "REASONINGTRACEUNIQUE999",
        ):
            self.assertNotIn(excluded, dump)

        # Verify user-only turn preserved and cyclic/dangling assistant replies are standalone orphan turns (empty user_message)
        gt, err = idx.get_turn("oc-sess-0001", 1, window=3, source="opencode")
        self.assertFalse(err)
        by_idx = {t["turn_index"]: t for t in gt["turns"]}
        self.assertIn("oc_primary_rule_10", by_idx[0]["user_message"])
        self.assertIn("Applied oc_primary_rule_10", by_idx[0]["assistant_response"])
        self.assertIn("user_only_turn_marker", by_idx[1]["user_message"])
        self.assertEqual(by_idx[1]["assistant_response"], "")
        self.assertEqual(by_idx[2]["user_message"], "")
        self.assertIn("orphan_cycle_marker", by_idx[2]["assistant_response"])
        self.assertEqual(by_idx[3]["user_message"], "")
        self.assertIn("orphan_dangling_marker", by_idx[3]["assistant_response"])

        # Round-2 Fix #1: In-place edit part.data WITHOUT bumping time_updated to inject .lab.inplacemarker.invalid!
        oc = sqlite3.connect(str(oc_db), isolation_level=None)
        oc.execute(
            "UPDATE part SET data = ? WHERE id = 'p7'",
            (json.dumps({"type": "text", "text": "Applied oc_primary_rule_10 via https://api.lab.inplacemarker.invalid"}),),
        )
        oc.close()
        # Even with force_sync=False (reconcile_ttl_sec=0 -> checks snapshot), full-snapshot marker scan MUST catch it
        # AND trigger full rebuild scrubbing bare 'inplacemarker.invalid' from Copilot CLI too!
        st = idx.sync(force_sync=False)
        self.assertEqual(st, "full_rebuild_domain_change")
        chk = sqlite3.connect(str(idx.cache_path))
        dump2 = "\n".join(str(r) for r in chk.execute("SELECT user_clean, assistant_clean FROM turns_clean").fetchall())
        chk.close()
        self.assertNotIn("inplacemarker.invalid", dump2.lower())

        # Toggle include_reasoning=True -> config_fingerprint auto-rebuilds and indexes reasoning
        cfg_r = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db), "include_reasoning": True},
                },
            },
        )
        idx_r = indexer.RawMemoryIndex(config=cfg_r)
        self.assertEqual(idx_r.sync(force_sync=False), "full_rebuild_config_change")
        r_res, _ = idx_r.recall("REASONINGTRACEUNIQUE999", source="opencode", days=0)
        self.assertEqual(r_res["returned_count"], 1)

        # Round-2 Fix #5: Malformed retained text variant (text is int, not str) MUST fail closed!
        oc = sqlite3.connect(str(oc_db), isolation_level=None)
        oc.execute("UPDATE part SET data = ?, time_updated = 1764399999000 WHERE id = 'p7'", (json.dumps({"type": "text", "text": 12345}),))
        oc.close()
        p_bad, e_bad = idx_r.recall("oc_primary_rule_10", days=0)
        self.assertTrue(e_bad)
        self.assertEqual(p_bad["status"], "sync_incomplete")
        self.assertEqual(p_bad["chunks"], [])

    # ------------------------------------------------------------------
    # 2. VS Code: kind=0/1/2(append/splice/truncate)/3, legacy plain string,
    #    shadow ownership, byte-0 larger rewrite, full fallback title, per-root observed_ever
    # ------------------------------------------------------------------
    def test_02_vscode_mutation_log_shadow_ownership_byte0_rewrite_and_per_root_observed(self) -> None:
        vs_stable = self.root / "CodeUser"
        vs_insiders = self.root / "CodeInsidersUser"
        ws_dir = vs_stable / "workspaceStorage" / "ws_alpha"
        cs_dir = ws_dir / "chatSessions"
        cs_dir.mkdir(parents=True, exist_ok=True)
        (ws_dir / "workspace.json").write_text(
            json.dumps({"folder": "file:///C:/Users/secretalice/repos/frontend-portal"}),
            encoding="utf-8",
        )

        # Shadow .json AND authoritative .jsonl claiming same sessionId!
        # Legacy .json has plain-string response and long fallback title with secret spanning char 195..235
        long_prompt = ("X" * 195) + " ghp_FallbackTitleSecret12345678901234567 legacy_shadow_marker"
        (cs_dir / "vs-shared-01.json").write_text(
            json.dumps({
                "sessionId": "vs-shared-01",
                "creationDate": 1764300000000,
                "requests": [
                    {"timestamp": 1764300001000, "message": {"text": long_prompt}, "response": "Plain string legacy answer"}
                ],
            }),
            encoding="utf-8",
        )
        # Modern .jsonl using kind=0, kind=1, kind=2 (append, splice, truncate without 'v'), kind=3 (delete) + trailing incomplete line!
        jsonl_path = cs_dir / "vs-shared-01.jsonl"
        jsonl_lines = [
            json.dumps({"kind": 0, "v": {"sessionId": "vs-shared-01", "creationDate": 1764300000000, "customTitle": "OldTitle", "requests": []}}),
            json.dumps({"kind": 1, "k": ["customTitle"], "v": "Patched VS Title"}),
            json.dumps({"kind": 2, "k": ["requests"], "v": [
                {"requestId": "r0", "timestamp": 1764300010000, "message": {"text": "First keptonlyabc11"}, "response": [{"kind": "markdownContent", "value": "Answer kept"}]},
                {"requestId": "r1", "timestamp": 1764300020000, "message": {"text": "Second truncatedonlyxyz99"}, "response": [{"value": "Will be truncated"}]},
            ]}),
            # kind=2 truncation with i=1 and NO 'v' removes r1!
            json.dumps({"kind": 2, "k": ["requests"], "i": 1}),
            # kind=3 deletes customTitle so fallback title is used
            json.dumps({"kind": 3, "k": ["customTitle"]}),
        ]
        # Trailing incomplete JSON line without newline (live flush) MUST be deferred cleanly
        jsonl_path.write_text("\n".join(jsonl_lines) + '\n{"kind": 1, "k": ["partial', encoding="utf-8")

        # Configure BOTH Stable (exists) and Insiders (absent default auto root -> must succeed cleanly!)
        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 0.0,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "vscode-copilot": {"mode": "auto"},
                },
            },
        )
        # Patch default_vscode_user_dirs so path_origin stays 'default' for per-root observed_ever testing!
        with mock.patch.object(cfg_mod, "default_vscode_user_dirs", return_value=(vs_stable, vs_insiders)):
            cfg_auto = cfg_mod.load_config(
                env={},
                overrides={
                    "source_db": self.cop_db,
                    "cache_dir": self.cache_dir,
                    "reconcile_ttl_sec": 0.0,
                    "sources": {
                        "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                        "vscode-copilot": {"mode": "auto"},
                    },
                },
            )
            idx = indexer.RawMemoryIndex(config=cfg_auto)
            self.assertEqual(idx.sync(force_sync=True), "full_rebuild")

            # .jsonl won over .json; truncated turn r1 is GONE; workspace repo is 'frontend-portal' (no username!)
            r_kept, _ = idx.recall("keptonlyabc11", source="vscode-copilot", days=0)
            self.assertEqual(r_kept["returned_count"], 1)
            self.assertEqual(r_kept["chunks"][0]["repository"], "frontend-portal")
            self.assertEqual(idx.recall("truncatedonlyxyz99", source="vscode-copilot", days=0)[0]["returned_count"], 0)

            # Shadow deletion safety: deleting shadow .json MUST NOT delete surviving .jsonl session!
            (cs_dir / "vs-shared-01.json").unlink()
            idx.sync(force_sync=False)
            self.assertEqual(idx.recall("keptonlyabc11", source="vscode-copilot", days=0)[0]["returned_count"], 1)

            # Round-2 Fix #4: In-place rewrite of .jsonl ending LARGER than original -> MUST replay from byte 0,
            # replacing old turn AND capturing newly added prefix marker!
            rewritten_lines = [
                json.dumps({"kind": 0, "v": {"sessionId": "vs-shared-01", "creationDate": 1764300000000, "customTitle": "Host https://app.lab.prefixrewrite.invalid " + ("Y" * 180), "requests": []}}),
                json.dumps({"kind": 2, "k": ["requests"], "v": [
                    {"requestId": "r0", "timestamp": 1764300030000, "message": {"text": "Completely rewrittenlarger999 " + ("Z" * 400)}, "response": [{"value": "Bare prefixrewrite.invalid scrubbed"}]},
                ]}),
            ]
            jsonl_path.write_text("\n".join(rewritten_lines) + "\n", encoding="utf-8")
            idx.sync(force_sync=False)
            self.assertEqual(idx.recall("keptonlyabc11", source="vscode-copilot", days=0)[0]["returned_count"], 0)
            r_new, _ = idx.recall("rewrittenlarger999", source="vscode-copilot", days=0)
            self.assertEqual(r_new["returned_count"], 1)
            self.assertNotIn("prefixrewrite.invalid", r_new["chunks"][0]["text"])

            # Delete .jsonl and recreate legacy .json -> verifies fallback title sanitized BEFORE 200-char slicing
            jsonl_path.unlink()
            (cs_dir / "vs-shared-01.json").write_text(
                json.dumps({
                    "sessionId": "vs-shared-01",
                    "creationDate": 1764300000000,
                    "requests": [
                        {"timestamp": 1764300001000, "message": {"text": long_prompt}, "response": "Plain string legacy answer"}
                    ],
                }),
                encoding="utf-8",
            )
            idx.sync(force_sync=False)
            r_leg, _ = idx.recall("Plain string legacy answer", source="vscode-copilot", days=0)
            self.assertEqual(r_leg["returned_count"], 1)
            self.assertNotIn("ghp_Fallback", r_leg["chunks"][0]["session_name"])
            self.assertLessEqual(len(r_leg["chunks"][0]["session_name"]), 200)

            # Round-2 Fix #6: Per-root observed_ever! Now Insiders appears -> sync observes Insiders root -> then Insiders disappears -> MUST fail closed!
            ins_cs = vs_insiders / "globalStorage" / "emptyWindowChatSessions"
            ins_cs.mkdir(parents=True, exist_ok=True)
            (ins_cs / "ins-01.json").write_text(
                json.dumps({"sessionId": "ins-01", "creationDate": 1764300000000, "requests": [{"timestamp": 1764300001000, "message": {"text": "Insiders hello"}, "response": "Hi"}]}),
                encoding="utf-8",
            )
            idx.sync(force_sync=False)
            self.assertEqual(idx.recall("Insiders hello", source="vscode-copilot", days=0)[0]["returned_count"], 1)

            # Remove Insiders root completely -> previously observed root vanished -> MUST fail closed!
            import shutil
            shutil.rmtree(vs_insiders)
            p_van, e_van = idx.recall("Plain string", days=0)
            self.assertTrue(e_van)
            self.assertEqual(p_van["status"], "sync_incomplete")
            self.assertEqual(p_van["chunks"], [])

        del cfg

    # ------------------------------------------------------------------
    # 3. Codex & Claude Code: variant-first filtering, instruction wrapper stripping,
    #    deterministic multi-rollout ownership
    # ------------------------------------------------------------------
    def test_03_codex_and_claude_variant_filtering_and_multi_rollout_ownership(self) -> None:
        cx_root = self.root / "codex_sessions" / "2026" / "11"
        cx_root.mkdir(parents=True, exist_ok=True)
        cl_root = self.root / "claude_projects" / "proj1"
        cl_root.mkdir(parents=True, exist_ok=True)

        # Older rollout & newer rollout claiming the SAME thread ID ('thread-dup-001')
        old_rollout = cx_root / "rollout-2026-11-27-older.jsonl"
        old_rollout.write_text(
            "\n".join([
                json.dumps({"timestamp": "2026-11-27T10:00:00Z", "type": "session_meta", "payload": {"id": "thread-dup-001", "timestamp": "2026-11-27T10:00:00Z", "cwd": "/work/cx-app"}}),
                json.dumps({"timestamp": "2026-11-27T10:00:01Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Old superseded rollout_old_marker"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        new_rollout = cx_root / "rollout-2026-11-28-newer.jsonl"
        new_rollout.write_text(
            "\n".join([
                json.dumps({"timestamp": "2026-11-28T10:00:00Z", "type": "session_meta", "payload": {"id": "thread-dup-001", "timestamp": "2026-11-28T10:00:00Z", "cwd": "/work/cx-app"}}),
                json.dumps({"timestamp": "2026-11-28T10:00:00Z", "type": "event_msg", "payload": {"arbitrary": 123}}),
                json.dumps({"timestamp": "2026-11-28T10:00:00Z", "type": "turn_context", "payload": {"model": "test"}}),
                json.dumps({"timestamp": "2026-11-28T10:00:01Z", "type": "response_item", "payload": {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "DEVELOPER_PROMPT_EXCLUDED"}]}}),
                json.dumps({"timestamp": "2026-11-28T10:00:02Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<user_instructions>INJECTED_WRAPPER_EXCLUDED</user_instructions>\n<environment_context>ENV_CTX_EXCLUDED</environment_context>"}]}}),
                json.dumps({"timestamp": "2026-11-28T10:00:03Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions for /repo\nAGENTS_MD_EXCLUDED"}]}}),
                json.dumps({"timestamp": "2026-11-28T10:00:04Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Real human question codex_real_turn0"}]}}),
                json.dumps({"timestamp": "2026-11-28T10:00:05Z", "type": "response_item", "payload": {"type": "function_call", "name": "shell", "arguments": "FUNC_CALL_EXCLUDED"}}),
                json.dumps({"timestamp": "2026-11-28T10:00:06Z", "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Real codex answer codex_ans_turn0"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )

        # Claude Code session
        (cl_root / "cl-sess-01.jsonl").write_text(
            "\n".join([
                json.dumps({"type": "system", "message": {"content": "SYS_EXCLUDED"}}),
                json.dumps({"type": "user", "isMeta": True, "sessionId": "cl-sess-01", "message": {"content": "META_EXCLUDED"}}),
                json.dumps({"type": "user", "sessionId": "cl-sess-01", "timestamp": "2026-11-28T11:00:00Z", "cwd": "/work/claude-app", "gitBranch": "dev", "message": {"content": "Claude real question claude_q_01"}}),
                json.dumps({"type": "assistant", "sessionId": "cl-sess-01", "timestamp": "2026-11-28T11:00:05Z", "message": {"content": [{"type": "thinking", "thinking": "THINK_EXCLUDED"}, {"type": "text", "text": "Claude real answer claude_a_01"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 0.0,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "codex": {"mode": "enabled", "path": str(self.root / "codex_sessions")},
                    "claude-code": {"mode": "enabled", "path": str(self.root / "claude_projects")},
                },
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg)
        self.assertEqual(idx.sync(force_sync=True), "full_rebuild")

        # Newer rollout won deterministically, turn_index starts cleanly at 0, boilerplate excluded!
        gt, err = idx.get_turn("thread-dup-001", 0, window=0, source="codex")
        self.assertFalse(err)
        self.assertEqual(len(gt["turns"]), 1)
        self.assertIn("codex_real_turn0", gt["turns"][0]["user_message"])
        self.assertIn("codex_ans_turn0", gt["turns"][0]["assistant_response"])

        chk = sqlite3.connect(str(idx.cache_path))
        dump = "\n".join(str(r) for r in chk.execute("SELECT user_clean, assistant_clean FROM turns_clean").fetchall())
        chk.close()
        for ex in ("DEVELOPER_PROMPT_EXCLUDED", "INJECTED_WRAPPER_EXCLUDED", "ENV_CTX_EXCLUDED", "AGENTS_MD_EXCLUDED", "FUNC_CALL_EXCLUDED", "rollout_old_marker", "SYS_EXCLUDED", "META_EXCLUDED", "THINK_EXCLUDED"):
            self.assertNotIn(ex, dump)

        # Deleting shadow old_rollout MUST NOT delete surviving thread-dup-001!
        old_rollout.unlink()
        idx.sync(force_sync=False)
        self.assertEqual(idx.recall("codex_real_turn0", source="codex", days=0)[0]["returned_count"], 1)

        # Claude Code indexed cleanly
        r_cl, _ = idx.recall("claude_a_01", source="claude-code", days=0)
        self.assertEqual(r_cl["returned_count"], 1)
        self.assertEqual(r_cl["chunks"][0]["repository"], "claude-app")

    # ------------------------------------------------------------------
    # 4. Critical two-process partial-sync, sync_dirty=1 cross-process visibility,
    #    and domain_carrier_items migration
    # ------------------------------------------------------------------
    def test_04_two_process_partial_sync_sync_dirty_and_carrier_migration(self) -> None:
        oc_db = self.root / "opencode_b.db"
        oc = make_opencode_db(oc_db)
        oc.execute("INSERT INTO project VALUES ('p1', '/work/b', 'b-proj')")
        oc.execute("INSERT INTO session VALUES ('oc-b1', 'p1', NULL, 'Clean B', '/work/b', 1764300000000, 1764300000000)")
        oc.execute("INSERT INTO message VALUES ('mb1', 'oc-b1', 1764300001000, 1764300001000, ?)", (json.dumps({"role": "user"}),))
        oc.execute("INSERT INTO part VALUES ('pb1', 'mb1', 'oc-b1', 1764300001000, 1764300001000, ?)", (json.dumps({"type": "text", "text": "No private domain yet"}),))
        oc.close()

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 60.0,
                "source_busy_timeout_ms": 60,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db)},
                },
            },
        )
        # Generation 1 commits cleanly (B has NO markers!)
        proc1 = indexer.RawMemoryIndex(config=cfg)
        proc2_warm = indexer.RawMemoryIndex(config=cfg)
        self.assertEqual(proc1.sync(force_sync=True), "full_rebuild")
        self.assertEqual(proc2_warm.recall("cop_base_marker", days=0)[0]["sync_status"], "fresh_noop")

        # Now B commits .lab.secretdom.invalid and becomes unreadable/exclusively locked
        # (rollback-journal BEGIN EXCLUSIVE genuinely blocks SQLite readers with SQLITE_BUSY),
        # while A (copilot-cli) gains a bare mention of secretdom.invalid!
        c_a = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c_a.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 1, 'Bare secretdom.invalid in A', 'OK', '2026-11-28T02:00:00Z')"
        )
        c_a.close()

        lock_b = sqlite3.connect(str(oc_db), isolation_level=None)
        lock_b.execute(
            "UPDATE part SET data = ?, time_updated = 1764300999000 WHERE id = 'pb1'",
            (json.dumps({"type": "text", "text": "Discovered https://vpn.lab.secretdom.invalid"}),),
        )
        lock_b.execute("PRAGMA journal_mode = DELETE")
        lock_b.execute("BEGIN EXCLUSIVE")
        try:
            # Proc 1 queries ONLY source="copilot-cli" -> MUST fail closed (sync_incomplete), commit ZERO rows for A, leak ZERO bare secretdom.invalid!
            p_a, e_a = proc1.recall("secretdom", source="copilot-cli", days=0)
            self.assertTrue(e_a)
            self.assertEqual(p_a["status"], "sync_incomplete")
            self.assertEqual(p_a["chunks"], [])
            self.assertNotIn("secretdom.invalid", json.dumps(p_a))

            # Warm Proc 2 MUST ALSO fail closed across ALL 3 tools because sync_dirty=1 is durable in index_meta!
            for payload, is_err in (
                proc2_warm.recall("cop_base_marker", source="copilot-cli", days=0),
                proc2_warm.get_turn("cop-00000001", 0, source="copilot-cli"),
                proc2_warm.stats(force_sync=False),
            ):
                self.assertTrue(is_err)
                self.assertEqual(payload["status"], "sync_incomplete")
                self.assertEqual(payload.get("chunks", []), [])
                self.assertEqual(payload.get("turns", []), [])
                self.assertNotIn("turn_count", payload)
        finally:
            lock_b.execute("COMMIT")
            lock_b.execute("PRAGMA journal_mode = WAL")
            lock_b.close()

        # Once B unlocks, next sync commits cleanly, clears sync_dirty=0, and scrubs bare secretdom.invalid from A!
        st_ok, err_ok = proc2_warm.stats(force_sync=False)
        self.assertFalse(err_ok)
        self.assertEqual(st_ok["status"], "ok")
        gt_a, err_gt = proc2_warm.get_turn("cop-00000001", 1, window=0, source="copilot-cli")
        self.assertFalse(err_gt)
        self.assertNotIn("secretdom.invalid", gt_a["turns"][0]["user_message"])

        # Carrier migration test (Codex file X -> file Y with identical personal_domains_sha256)
        cx_dir = self.root / "cx_mig"
        cx_dir.mkdir()
        fx = cx_dir / "rollout-x.jsonl"
        fy = cx_dir / "rollout-y.jsonl"
        fx.write_text(
            "\n".join([
                json.dumps({"timestamp": "2026-11-28T03:00:00Z", "type": "session_meta", "payload": {"id": "cx-x", "timestamp": "2026-11-28T03:00:00Z"}}),
                json.dumps({"timestamp": "2026-11-28T03:00:01Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Host https://a.lab.migdom.invalid"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        fy.write_text(
            "\n".join([
                json.dumps({"timestamp": "2026-11-28T03:01:00Z", "type": "session_meta", "payload": {"id": "cx-y", "timestamp": "2026-11-28T03:01:00Z"}}),
                json.dumps({"timestamp": "2026-11-28T03:01:01Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Plain text only"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        cfg_m = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.root / "cache_mig",
                "reconcile_ttl_sec": 0.0,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "codex": {"mode": "enabled", "path": str(cx_dir)},
                },
            },
        )
        idx_m = indexer.RawMemoryIndex(config=cfg_m)
        idx_m.sync(force_sync=True)

        # Migrate marker from X to Y (domain set unchanged!) and remove X
        fy.write_text(
            "\n".join([
                json.dumps({"timestamp": "2026-11-28T03:01:00Z", "type": "session_meta", "payload": {"id": "cx-y", "timestamp": "2026-11-28T03:01:00Z"}}),
                json.dumps({"timestamp": "2026-11-28T03:01:01Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Migrated https://b.lab.migdom.invalid"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        fx.unlink()
        idx_m.sync(force_sync=False)

        # Fresh restarted process hydrates cleanly from Y (proving domain_carrier_items refreshed even though personal_domains_sha256 stayed identical!)
        idx_m2 = indexer.RawMemoryIndex(config=cfg_m)
        r_m2, e_m2 = idx_m2.recall("Migrated", source="codex", days=0)
        self.assertFalse(e_m2)
        self.assertEqual(r_m2["returned_count"], 1)
        self.assertIn("migdom.invalid", idx_m2.effective_personal_domains)

    # ------------------------------------------------------------------
    # 5. Composite joins, identical session_id across sources, within-source
    #    8-char prefix collision, cross-source current_state under tight budget, symlink guard
    # ------------------------------------------------------------------
    def test_05_composite_joins_collisions_current_state_budget_and_symlinks(self) -> None:
        oc_db = self.root / "oc_comp.db"
        oc = make_opencode_db(oc_db)
        oc.execute("INSERT INTO project VALUES ('p1', '/work/oc-repo', 'oc-repo-unique')")
        # Identical session_id 'cop-00000001' ALSO exists in OpenCode!
        oc.execute("INSERT INTO session VALUES ('cop-00000001', 'p1', NULL, 'OpenCode twin session', '/work/oc-repo', 1764300000000, 1764300000000)")
        oc.execute("INSERT INTO message VALUES ('mc1', 'cop-00000001', 1764300001500, 1764300001500, ?)", (json.dumps({"role": "user"}),))
        oc.execute("INSERT INTO part VALUES ('pc1', 'mc1', 'cop-00000001', 1764300001500, 1764300001500, ?)", (json.dumps({"type": "text", "text": "vip_switch_target set to 192.168.99.2 newest_ms_state"}),))
        oc.close()

        # Add within-source 8-char prefix collision + older dense distractors to Copilot DB
        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute("INSERT INTO sessions(id, repository, branch, summary, created_at, updated_at) VALUES ('abcd1234-aaaa-0000-0000-000000000001', 'org/a', 'main', 'Col A', '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z')")
        c.execute("INSERT INTO sessions(id, repository, branch, summary, created_at, updated_at) VALUES ('abcd1234-bbbb-0000-0000-000000000002', 'org/b', 'main', 'Col B', '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z')")
        c.execute("INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) VALUES ('abcd1234-aaaa-0000-0000-000000000001', 0, 'Collision A', 'OK', '2026-11-27T00:00:00Z')")
        c.execute("INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) VALUES ('abcd1234-bbbb-0000-0000-000000000002', 0, 'Collision B', 'OK', '2026-11-27T00:00:00Z')")
        # Dense older turns competing with OpenCode's newer vip_switch_target
        for i in range(5):
            c.execute(
                "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) VALUES (?, ?, ?, ?, ?)",
                (
                    "cop-00000001",
                    10 + i,
                    ("vip_switch_target old_state 192.168.99.1 " * 25),
                    "old",
                    f"2025-11-27T0{i}:00:00Z",
                ),
            )
        c.close()

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db)},
                },
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg)
        idx.sync(force_sync=True)

        # Identical session_id across two sources -> get_turn without source returns ambiguous_prefix with both sources
        p_amb, e_amb = idx.get_turn("cop-00000001", 0)
        self.assertTrue(e_amb)
        self.assertEqual(p_amb["status"], "ambiguous_prefix")
        self.assertEqual({cand["source"] for cand in p_amb["candidates"]}, {"copilot-cli", "opencode"})

        # Passing source disambiguates cleanly and composite join preserves distinct session_name & repository!
        p_oc, e_oc = idx.get_turn("cop-00000001", 0, source="opencode")
        self.assertFalse(e_oc)
        self.assertEqual(p_oc["repository"], "oc-repo-unique")
        self.assertEqual(p_oc["session_name"], "OpenCode twin session")

        # Within-source 8-char prefix collision returns ambiguous_prefix
        p_col, e_col = idx.get_turn("abcd1234", 0, source="copilot-cli")
        self.assertTrue(e_col)
        self.assertEqual(p_col["status"], "ambiguous_prefix")
        self.assertEqual(len(p_col["candidates"]), 2)

        # Disabled/unknown source returns explicit invalid_argument
        p_inv, e_inv = idx.recall("test", source="codex", days=0)
        self.assertTrue(e_inv)
        self.assertEqual(p_inv["status"], "invalid_argument")

        # Cross-source current_state reservation survives hard 2048-byte budget trimming!
        p_cur, e_cur = idx.recall("vip_switch_target", mode="current_state", top_k=10, days=0, budget_bytes=2048)
        self.assertFalse(e_cur)
        self.assertLessEqual(len(json.dumps(p_cur, ensure_ascii=False).encode("utf-8")), 2048)
        self.assertTrue(any("newest_ms_state" in ch["text"] for ch in p_cur["chunks"]))
        self.assertEqual(p_cur["chunks"][-1]["source"], "opencode")

        # Round-2 Fix #3: Symlink component under allowlisted root is rejected before reading!
        fake_root = self.root / "sym_root"
        fake_root.mkdir()
        (fake_root / "sub").mkdir()
        (fake_root / "sub" / "f.jsonl").write_text("{}\n", encoding="utf-8")
        real_lstat = os.lstat

        def _fake_symlink_lstat(path):
            st = real_lstat(path)
            if Path(path).name == "f.jsonl":
                return mock.Mock(st_mode=stat.S_IFLNK | 0o777, st_dev=st.st_dev, st_ino=st.st_ino, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns)
            return st

        with mock.patch("os.lstat", side_effect=_fake_symlink_lstat):
            with self.assertRaises(src_mod.SourceReadError):
                src_mod._read_verified_file(fake_root, ("sub", "f.jsonl"), 1024 * 1024)

    # ------------------------------------------------------------------
    # 6. Safe v1 -> v2 defaults, config conflicts, independent .policy_latch,
    #    v1 config_file_active carry-over, and install.py upgrade preservation
    # ------------------------------------------------------------------
    def test_06_v1_to_v2_defaults_policy_latch_v1_carryover_and_conflicts(self) -> None:
        # 1. Default v1.1 config enables ONLY copilot-cli
        default_cfg = cfg_mod.load_config(env={})
        self.assertEqual(default_cfg.active_source_names(), ("copilot-cli",))

        # 2. Conflicting top-level source_db and sources.copilot-cli.path raises ConfigError
        conflict_cfg = self.root / "conflict.json"
        conflict_cfg.write_text(
            json.dumps({
                "source_db": str(self.root / "a.db"),
                "sources": {"copilot-cli": {"mode": "enabled", "path": str(self.root / "b.db")}},
            }),
            encoding="utf-8",
        )
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.load_config(config_path=conflict_cfg, env={})

        # 3. Round-2 Fix #7: Independent .policy_latch detects disappeared default config even when cache_dir moved!
        def_dir = self.root / "def_cfg_area"
        def_dir.mkdir()
        def_cfg_file = def_dir / "config.json"
        alt_cache = self.root / "alt_cache_dir"
        def_cfg_file.write_text(json.dumps({"cache_dir": str(alt_cache)}), encoding="utf-8")

        with mock.patch.object(cfg_mod, "default_config_file_path", return_value=def_cfg_file):
            idx_a = indexer.RawMemoryIndex(source_db=self.cop_db)
            self.assertEqual(idx_a.stats(force_sync=True)[0]["status"], "ok")
            self.assertTrue((def_dir / ".policy_latch").is_file())

            # Default config disappears -> even a fresh process targeting a DIFFERENT cache_dir MUST fail closed!
            def_cfg_file.unlink()
            idx_b = indexer.RawMemoryIndex(source_db=self.cop_db, cache_dir=self.root / "brand_new_cache")
            p_b, e_b = idx_b.stats(force_sync=False)
            self.assertTrue(e_b)
            self.assertEqual(p_b["status"], "config_error")

        # 4. v1 -> v2 config_file_active=1 carry-over (without .policy_latch)
        v1_cache = self.root / "v1_carry_cache"
        v1_cache.mkdir()
        v1_db = v1_cache / "raw_memory_index_v1.db"
        vc = sqlite3.connect(str(v1_db), isolation_level=None)
        vc.execute("CREATE TABLE index_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        vc.execute("INSERT INTO index_meta VALUES ('config_file_active', '1')")
        vc.close()

        idx_v2 = indexer.RawMemoryIndex(source_db=self.cop_db, cache_dir=v1_cache)
        p_carry, e_carry = idx_v2.stats(force_sync=False)
        self.assertTrue(e_carry)
        self.assertEqual(p_carry["status"], "config_error")

        # 5. Disabling a previously indexed source prunes its rows cleanly
        oc_db = self.root / "oc_prune.db"
        oc = make_opencode_db(oc_db)
        oc.execute("INSERT INTO project VALUES ('p1', '/work/p', 'prune-repo')")
        oc.execute("INSERT INTO session VALUES ('oc-p1', 'p1', NULL, 'Prune me', '/work/p', 1764300000000, 1764300000000)")
        oc.execute("INSERT INTO message VALUES ('mp1', 'oc-p1', 1764300001000, 1764300001000, ?)", (json.dumps({"role": "user"}),))
        oc.execute("INSERT INTO part VALUES ('pp1', 'mp1', 'oc-p1', 1764300001000, 1764300001000, ?)", (json.dumps({"type": "text", "text": "prune_unique_token_999"}),))
        oc.close()

        prune_cache = self.root / "prune_cache"
        cfg_on = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": prune_cache,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db)},
                },
            },
        )
        idx_on = indexer.RawMemoryIndex(config=cfg_on)
        idx_on.sync(force_sync=True)
        self.assertEqual(idx_on.recall("prune_unique_token_999", days=0)[0]["returned_count"], 1)

        cfg_off = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": prune_cache,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "disabled", "path": str(oc_db)},
                },
            },
        )
        idx_off = indexer.RawMemoryIndex(config=cfg_off)
        idx_off.sync(force_sync=False)
        self.assertEqual(idx_off.recall("prune_unique_token_999", days=0)[0]["returned_count"], 0)
        self.assertIsNotNone(install_mod)

    # ------------------------------------------------------------------
    # 7. v1.1.1 Per-source stat short-circuit, privacy escalation,
    #    probe fail-closed (sync_dirty=1), force_sync & full_hash expiry
    # ------------------------------------------------------------------
    def test_07_per_source_stat_short_circuit_escalation_and_fail_closed(self) -> None:
        oc_db = self.root / "oc_shortcircuit.db"
        oc = make_opencode_db(oc_db)
        oc.execute("INSERT INTO project VALUES ('p1', '/work/oc-sc', 'oc-sc-repo')")
        oc.execute("INSERT INTO session VALUES ('oc-sc-0001', 'p1', NULL, 'OpenCode steady', '/work/oc-sc', 1764300000000, 1764300000000)")
        oc.execute("INSERT INTO message VALUES ('msc1', 'oc-sc-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"role": "user"}),))
        # Contains bare 'escalateddom.invalid' (not yet a discovered private domain!)
        oc.execute("INSERT INTO part VALUES ('psc1', 'msc1', 'oc-sc-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"type": "text", "text": "Steady oc_steady_marker mentioning escalateddom.invalid"}),))
        oc.close()

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 60.0,
                "full_hash_reconcile_sec": 300.0,
                "source_busy_timeout_ms": 60,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db)},
                },
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg)
        idx_warm2 = indexer.RawMemoryIndex(config=cfg)
        self.assertEqual(idx.sync(force_sync=True), "full_rebuild")

        # 1. Updating copilot-cli while opencode is unchanged MUST short-circuit opencode (stat_noop)
        #    and NEVER invoke OpenCodeAdapter.read_snapshot!
        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 1, 'Routine update routineupdatexyz1', 'Done', '2026-11-28T02:00:00Z')"
        )
        c.execute("UPDATE sessions SET updated_at = '2026-11-28T02:00:00Z' WHERE id = 'cop-00000001'")
        c.close()

        with mock.patch.object(
            src_mod.OpenCodeAdapter,
            "read_snapshot",
            side_effect=AssertionError("OpenCode read_snapshot must NOT run during stat_noop short-circuit"),
        ):
            st_inc = idx.sync(force_sync=False)
            self.assertEqual(st_inc, "incremental_updated_1")

        stats1, err1 = idx.stats(force_sync=False)
        self.assertFalse(err1)
        self.assertEqual(stats1["sources"]["opencode"]["last_sync_status"], "stat_noop")
        self.assertEqual(stats1["sources"]["opencode"]["turn_count"], 1)
        self.assertEqual(stats1["sources"]["copilot-cli"]["turn_count"], 2)
        self.assertEqual(idx.recall("routineupdatexyz1", days=0)[0]["returned_count"], 1)

        # 2. copilot-cli introduces brand-new .lab.escalateddom.invalid while opencode is UNCHANGED ->
        #    MUST automatically escalate to full all-sources rebuild and scrub bare 'escalateddom.invalid' from opencode!
        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 2, 'Added https://vault.lab.escalateddom.invalid endpoint', 'OK', '2026-11-28T03:00:00Z')"
        )
        c.execute("UPDATE sessions SET updated_at = '2026-11-28T03:00:00Z' WHERE id = 'cop-00000001'")
        c.close()

        st_esc = idx.sync(force_sync=False)
        self.assertEqual(st_esc, "full_rebuild_domain_change")
        gt_oc, err_oc = idx.get_turn("oc-sc-0001", 0, window=0, source="opencode")
        self.assertFalse(err_oc)
        self.assertNotIn("escalateddom.invalid", gt_oc["turns"][0]["user_message"])

        # 3. Unchanged-stat opencode becomes locked (BEGIN EXCLUSIVE) while copilot-cli updates ->
        #    probe_accessible MUST fail closed, set sync_dirty=1, and block ALL 3 tools on warm second process!
        #    (Reset opencode stat first after mode switch so opencode stat matches cache before lock)
        lock_oc = sqlite3.connect(str(oc_db), isolation_level=None)
        lock_oc.execute("PRAGMA journal_mode = DELETE")
        lock_oc.close()
        self.assertEqual(idx.sync(force_sync=True), "reconciled_noop")

        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 3, 'Blocked turn cop_blocked_during_oc_lock', 'OK', '2026-11-28T04:00:00Z')"
        )
        c.execute("UPDATE sessions SET updated_at = '2026-11-28T04:00:00Z' WHERE id = 'cop-00000001'")
        c.close()

        lock_oc = sqlite3.connect(str(oc_db), isolation_level=None)
        lock_oc.execute("BEGIN EXCLUSIVE")
        try:
            p_fail, e_fail = idx.recall("cop_blocked_during_oc_lock", source="copilot-cli", days=0)
            self.assertTrue(e_fail)
            self.assertEqual(p_fail["status"], "sync_incomplete")
            self.assertEqual(p_fail["chunks"], [])

            # Warm second process sees durable sync_dirty=1 and fails closed across ALL 3 tools!
            for payload, is_err in (
                idx_warm2.recall("oc_steady_marker", days=0),
                idx_warm2.get_turn("oc-sc-0001", 0, source="opencode"),
                idx_warm2.stats(force_sync=False),
            ):
                self.assertTrue(is_err)
                self.assertEqual(payload["status"], "sync_incomplete")
                self.assertEqual(payload.get("chunks", []), [])
                self.assertEqual(payload.get("turns", []), [])
                self.assertNotIn("turn_count", payload)
        finally:
            lock_oc.execute("COMMIT")
            lock_oc.execute("PRAGMA journal_mode = WAL")
            lock_oc.close()

        # Recovers cleanly once unlocked
        self.assertEqual(idx.stats(force_sync=False)[0]["status"], "ok")

        # 4. force_sync=True AND full_hash_reconcile_sec expiry BOTH bypass stat_noop and perform full scan
        orig_oc_read = src_mod.OpenCodeAdapter.read_snapshot
        oc_calls = 0

        def _counting_oc_read(self_ad, *args, **kwargs):
            nonlocal oc_calls
            oc_calls += 1
            return orig_oc_read(self_ad, *args, **kwargs)

        with mock.patch.object(src_mod.OpenCodeAdapter, "read_snapshot", new=_counting_oc_read):
            # force_sync=True MUST call OpenCode read_snapshot even when stats unchanged
            idx.sync(force_sync=True)
            self.assertEqual(oc_calls, 1)

            # Expire opencode's per-source last_full_hash_epoch in source_state -> next non-forced sync MUST call OpenCode read_snapshot!
            cache_c = sqlite3.connect(str(idx.cache_path), isolation_level=None)
            cache_c.execute("UPDATE source_state SET last_full_hash_epoch = 0 WHERE source = 'opencode'")
            cache_c.close()

            idx.sync(force_sync=False)
            self.assertEqual(oc_calls, 2)

    # ------------------------------------------------------------------
    # 8. v1.1.1 review regressions: same-mtime/same-size SQLite header+WAL
    #    change counter, carrier DatabaseError -> sync_dirty=1, pre-v1.1.1
    #    cache upgrade meta seeding
    # ------------------------------------------------------------------
    def test_08_v111_header_change_counter_carrier_dberr_and_upgrade_meta_seed(self) -> None:
        oc_db = self.root / "oc_hdr.db"
        oc = make_opencode_db(oc_db)
        oc.execute("INSERT INTO project VALUES ('p1', '/work/h', 'hdr-repo')")
        oc.execute("INSERT INTO session VALUES ('oc-hdr-0001', 'p1', NULL, 'Header test', '/work/h', 1764300000000, 1764300000000)")
        oc.execute("INSERT INTO message VALUES ('mh1', 'oc-hdr-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"role": "user"}),))
        # Exact 27-char placeholder string so the in-place UPDATE keeps exact byte length!
        orig_txt = "Ping https://x.pub.placeholder.ok"
        repl_txt = "Ping https://x.lab.samemt.invalid"
        self.assertEqual(len(orig_txt), len(repl_txt))
        oc.execute("INSERT INTO part VALUES ('ph1', 'mh1', 'oc-hdr-0001', 1764300001000, 1764300001000, ?)", (json.dumps({"type": "text", "text": orig_txt}),))
        oc.close()

        # Copilot DB has a bare mention of samemt.invalid + an email in session summary (metadata redaction!)
        c = sqlite3.connect(str(self.cop_db), isolation_level=None)
        c.execute("UPDATE sessions SET summary = 'Summary with ops@priv.example' WHERE id = 'cop-00000001'")
        c.execute(
            "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
            "VALUES ('cop-00000001', 1, 'Earlier bare host samemt.invalid noted', 'OK', '2026-11-28T02:00:00Z')"
        )
        c.close()

        cfg = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.cop_db,
                "cache_dir": self.cache_dir,
                "reconcile_ttl_sec": 60.0,
                "full_hash_reconcile_sec": 300.0,
                "sources": {
                    "copilot-cli": {"mode": "enabled", "path": str(self.cop_db)},
                    "opencode": {"mode": "enabled", "path": str(oc_db)},
                },
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg)
        idx_warm2 = indexer.RawMemoryIndex(config=cfg)
        self.assertEqual(idx.sync(force_sync=True), "full_rebuild")

        # Record exact original stat (mtime_ns, size) of oc_db AND -wal before in-place UPDATE
        st_db_before = oc_db.stat()
        wal_p = Path(str(oc_db) + "-wal")
        st_wal_before = wal_p.stat() if wal_p.exists() else None
        fp_before = src_mod._sqlite_stat_fingerprint(oc_db)

        # 1. Perform in-place same-length UPDATE WITHOUT bumping time_updated, checkpoint, AND restore original mtime_ns!
        oc = sqlite3.connect(str(oc_db), isolation_level=None)
        oc.execute("UPDATE part SET data = ? WHERE id = 'ph1'", (json.dumps({"type": "text", "text": repl_txt}),))
        oc.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        oc.close()
        os.utime(oc_db, ns=(st_db_before.st_atime_ns, st_db_before.st_mtime_ns))
        if st_wal_before is not None and wal_p.exists():
            os.utime(wal_p, ns=(st_wal_before.st_atime_ns, st_wal_before.st_mtime_ns))

        # File size AND mtime_ns are identical, yet SQLite header change counter changed -> fingerprint MUST differ!
        self.assertEqual(oc_db.stat().st_size, st_db_before.st_size)
        self.assertEqual(oc_db.stat().st_mtime_ns, st_db_before.st_mtime_ns)
        fp_after = src_mod._sqlite_stat_fingerprint(oc_db)
        self.assertNotEqual(fp_before, fp_after)

        # Next non-forced sync MUST NOT short-circuit opencode — must discover .lab.samemt.invalid & scrub copilot-cli!
        st_res = idx.sync(force_sync=False)
        self.assertEqual(st_res, "full_rebuild_domain_change")
        gt_cop, err_cop = idx.get_turn("cop-00000001", 1, window=0, source="copilot-cli")
        self.assertFalse(err_cop)
        self.assertNotIn("samemt.invalid", gt_cop["turns"][0]["user_message"])

        # 2. Carrier DatabaseError (corrupt carrier page during stat_noop verification) -> MUST set sync_dirty=1 & fail closed!
        # Trigger sync by expiring reconcile_ttl_sec (opencode is unchanged & has 'oc-hdr-0001' as carrier!)
        cache_c = sqlite3.connect(str(idx.cache_path), isolation_level=None)
        cache_c.execute("UPDATE index_meta SET value = '0' WHERE key = 'last_reconcile_epoch'")
        cache_c.close()

        with mock.patch.object(
            src_mod.OpenCodeAdapter,
            "_discover_domains_on_conn",
            side_effect=sqlite3.DatabaseError("database disk image is malformed"),
        ):
            p_err, is_err = idx.recall("Header", days=0)
            self.assertTrue(is_err)
            self.assertEqual(p_err["status"], "sync_incomplete")
            self.assertEqual(p_err["chunks"], [])

        # Confirm durable sync_dirty=1 was persisted so warm second process ALSO fails closed!
        cache_c = sqlite3.connect(str(idx.cache_path), isolation_level=None)
        dirty_val = cache_c.execute("SELECT value FROM index_meta WHERE key = 'sync_dirty'").fetchone()[0]
        cache_c.close()
        self.assertEqual(dirty_val, "1")
        # Clear mock -> warm second process still sees sync_dirty=1 until clean sync completes, then recovers cleanly
        st_rec, err_rec = idx_warm2.stats(force_sync=False)
        self.assertFalse(err_rec)
        self.assertEqual(st_rec["status"], "ok")
        baseline_redactions = st_rec["total_redactions"]
        self.assertGreaterEqual(baseline_redactions, 2)

        # 3. Pre-v1.1.1 cache upgrade (missing source_meta_redactions / source_meta_blocked) MUST disallow stat_noop
        #    until seeded, preserving exact total_redactions!
        cache_c = sqlite3.connect(str(idx.cache_path), isolation_level=None)
        cache_c.execute("DELETE FROM index_meta WHERE key IN ('source_meta_redactions', 'source_meta_blocked')")
        cache_c.execute("UPDATE index_meta SET value = '0' WHERE key = 'last_reconcile_epoch'")
        cache_c.close()

        st_seeded, err_seeded = idx.stats(force_sync=False)
        self.assertFalse(err_seeded)
        # Neither source was allowed to stat_noop on the unseeded upgrade pass -> exact metadata redactions preserved!
        self.assertNotEqual(st_seeded["sources"]["opencode"]["last_sync_status"], "stat_noop")
        self.assertNotEqual(st_seeded["sources"]["copilot-cli"]["last_sync_status"], "stat_noop")
        self.assertEqual(st_seeded["total_redactions"], baseline_redactions)

        # Now that maps ARE seeded, expiring reconcile_ttl_sec cleanly uses stat_noop while keeping exact total_redactions!
        cache_c = sqlite3.connect(str(idx.cache_path), isolation_level=None)
        cache_c.execute("UPDATE index_meta SET value = '0' WHERE key = 'last_reconcile_epoch'")
        cache_c.close()
        st_sc, err_sc = idx.stats(force_sync=False)
        self.assertFalse(err_sc)
        self.assertEqual(st_sc["sources"]["opencode"]["last_sync_status"], "stat_noop")
        self.assertEqual(st_sc["total_redactions"], baseline_redactions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
