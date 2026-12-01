#!/usr/bin/env python3
"""
Comprehensive unit & feature test suite for copilot-raw-memory-mcp:
  1. Gate-1 & Gate-2 fail-closed redaction across ALL 5 source fields, ALL 3 tools & error payloads.
  2. Persistent effective personal-domain discovery across simulated restarts (BOTH arrival orders),
     verifying stored text, chunks_fts, and chunk_tech_tokens.
  3. Exact-version fail-closed read gate across ALL 3 tools (older cache + unavailable source;
     newer committed cache + held writer lock).
  4. Active-writer WAL source isolation fixture (committed visibility, uncommitted isolation,
     writer wal_checkpoint(TRUNCATE) progress, zero mutation of source DB).
  5. Serialized sync concurrency ordering race (older worker cannot overwrite newer state).
  6. Reconciliation: >48h late assistant_response, same-length in-place edit, 5->1 chunk shrinkage
     (0 orphan chunks/FTS/tech tokens + accurate tech_df), single-turn deletion inside surviving session,
     live session rename propagation.
  7. Deterministic ranking invariants:
       - Identifier-only query ('192.168.50.1') strictly beats higher-BM25 spaced distractor ('192 168 50 1') at top_k=1.
       - Literal regex query ('^[^_].*') matches via chunk_tech_tokens with zero FTS errors.
       - Empty / punctuation / FTS-operator queries return 0 hits cleanly without issuing MATCH.
       - mode='current_state' at top_k=1 reserves newest qualifying match against 140 older higher-BM25 distractors.
       - Relevance-first UTF-8 byte budgeting retains top-ranked chunk before chronological sorting.
  8. Real MCP stdio subprocess pipe E2E test (initialize, notification 0-byte reply,
     tools/list, tools/call envelope decoding, CJK + embedded newlines round-trip, isError handling).
  9. Optional external eval corpus regression check via RAW_MEMORY_EVAL_DIR env var.
 10. Configuration loader tests (precedence env > file > defaults, clamping, mode_weights normalization,
     config_fingerprint auto-rebuild & fail-closed behavior, custom aliases/keywords/redaction/half-life/budget).
 11. Installer tests (--dry-run, repo mode, --copy, --no-skill, --uninstall, sibling preservation,
     backup creation, corrupted config safety — strictly inside temporary directories).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import config as cfg_mod
import indexer
import install as install_mod
import retriever
import sanitizer
import server


SOURCE_SCHEMA_SQL = """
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


def make_source_db(path: Path, *, wal: bool = True) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), isolation_level=None)
    if wal:
        conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SOURCE_SCHEMA_SQL)
    return conn


def add_session(
    conn: sqlite3.Connection,
    sid: str,
    *,
    repo: str = "",
    branch: str = "main",
    summary: str = "Test session",
    created: str = "2026-11-28T01:00:00Z",
    updated: str = "2026-11-28T01:00:00Z",
) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO sessions(id, cwd, repository, host_type, branch, summary, created_at, updated_at) "
        "VALUES (?, '', ?, 'local', ?, ?, ?, ?)",
        (sid, repo, branch, summary, created, updated),
    )


def add_turn(
    conn: sqlite3.Connection,
    sid: str,
    tidx: int,
    user_msg: str,
    asst_msg: str | None = "",
    ts: str = "2026-11-28T01:00:00Z",
) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) "
        "VALUES (?, ?, ?, ?, ?)",
        (sid, tidx, user_msg, asst_msg, ts),
    )


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestRawMemorySuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.src_db = self.root / "session-store.db"
        self.cache_dir = self.root / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        # Ensure user's real ~/.copilot/raw-memory/config.json never affects isolated unit tests
        self._cfg_patch = mock.patch.object(
            cfg_mod,
            "default_config_file_path",
            return_value=self.root / "nonexistent-config.json",
        )
        self._cfg_patch.start()

    def tearDown(self) -> None:
        self._cfg_patch.stop()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. Redaction coverage across ALL 5 source fields + Gate 1 + Gate 2
    # ------------------------------------------------------------------
    def test_01_redaction_all_fields_and_gates(self) -> None:
        conn = make_source_db(self.src_db)
        fake_wg = "A" * 43 + "="
        fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----"
        fake_age = "AGE-SECRET-KEY-1" + "Q" * 58
        fake_ghp = "ghp_" + "9aBcDeFgHiJkLmNoPqRsTuVwXyZ1234"
        fake_mac = "02:00:00:11:22:33"
        fake_ocr_mac = "02:aO:00:aO:11:22"
        fake_ddns = "synthetic-test-01.sn.mynetname.net"
        fake_email = "alice.ops@privatecorp.example"
        fake_wxid = "wxid_9988776655"
        fake_pub_ip = "198.18.42.99"  # RFC 2544 non-routable benchmark IPv4 exercising public-IP redaction
        fake_pw = "password=SuperSecretValue99!"
        fake_path = r"C:\Users\secretalice\project"

        add_session(
            conn,
            "11111111-1111-1111-1111-111111111111",
            repo=f"org/{fake_email}",
            branch=f"fix/{fake_wxid}",
            summary=f"Setup https://vault.lab.mypriv.invalid {fake_ddns} {fake_path}",
            updated="2026-11-28T10:00:00Z",
        )
        add_turn(
            conn,
            "11111111-1111-1111-1111-111111111111",
            0,
            f"Keys: {fake_pem}\n{fake_age}\nWG={fake_wg}\n{fake_ghp}\n{fake_pw}\nMAC {fake_mac} {fake_ocr_mac}\nIP {fake_pub_ip} keep 192.168.50.23 and 223.5.5.5",
            "Verified https://app.lab.mypriv.invalid and fe80:106d:8ff:fe85:f568 with router 192.168.10.1",
            "2026-11-28T10:00:00Z",
        )
        conn.close()

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
        mcp = server.RawMemoryMCPServer(idx)

        idx.sync(force_sync=True)
        c = sqlite3.connect(str(idx.cache_path))
        dump = "\n".join(
            str(r)
            for tbl in ("indexed_sessions", "turns_clean", "chunks", "chunks_fts", "chunk_tech_tokens", "tech_df")
            for r in c.execute(f"SELECT * FROM {tbl}").fetchall()
        )
        c.close()
        for secret in (
            "MIIEvQIBADANBgkqhkiG9w0", fake_age, fake_wg, fake_ghp, fake_mac, fake_ocr_mac,
            "synthetic-test-01", fake_email, fake_wxid, fake_pub_ip, "SuperSecretValue99",
            "secretalice", "mypriv.invalid", "fe80:106d",
        ):
            self.assertNotIn(secret, dump, f"Leaked secret in cache DB: {secret}")
        self.assertIn("192.168.50.23", dump)
        self.assertIn("223.5.5.5", dump)

        # Stats never leaks absolute OS path or username
        st_resp = mcp.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "raw_memory_stats", "arguments": {}},
        })
        st_payload = json.loads(st_resp["result"]["content"][0]["text"])
        self.assertNotIn("index_path", st_payload)
        self.assertEqual(st_payload["index_filename"], "raw_memory_index_v2.db")
        self.assertEqual(len(st_payload["config_fingerprint"]), 16)
        self.assertIn("sources", st_payload)
        self.assertNotIn(str(self.cache_dir), json.dumps(st_payload))

        # Gate 1 forced block: simulate verify_clean rejecting user_message while assistant_response is clean
        with mock.patch.object(
            indexer,
            "sanitize_and_verify_field",
            side_effect=lambda txt, personal_domains=(), meta=False, policy=None: (
                ("[REDACTED_FIELD_BLOCKED:forced_rule]", 0, "forced_rule")
                if "BLOCK_THIS_USER" in txt
                else sanitizer.sanitize_and_verify_field(txt, personal_domains, meta=meta, policy=policy)
            ),
        ):
            src = sqlite3.connect(str(self.src_db), isolation_level=None)
            add_turn(
                src,
                "11111111-1111-1111-1111-111111111111",
                1,
                "BLOCK_THIS_USER secret999 10.99.99.99",
                "Clean assistant answer about 192.168.50.1",
                "2026-11-28T11:00:00Z",
            )
            src.close()
            idx.sync(force_sync=True)

        c = sqlite3.connect(str(idx.cache_path))
        row = c.execute("SELECT user_clean, assistant_clean, blocked FROM turns_clean WHERE turn_index = 1").fetchone()
        self.assertEqual(row[0], "[REDACTED_FIELD_BLOCKED:forced_rule]")
        self.assertIn("192.168.50.1", row[1])
        self.assertEqual(row[2], 1)
        ch_rows = c.execute("SELECT raw_text FROM chunks WHERE turn_index = 1").fetchall()
        tok_rows = c.execute(
            "SELECT token FROM chunk_tech_tokens WHERE chunk_id IN (SELECT chunk_id FROM chunks WHERE turn_index = 1)"
        ).fetchall()
        c.close()
        self.assertTrue(all("BLOCK_THIS_USER" not in r[0] and "10.99.99.99" not in r[0] for r in ch_rows))
        self.assertNotIn("10.99.99.99", {r[0] for r in tok_rows})

        # Gate 2 forced leak directly injected into cache + error payloads across ALL 3 tools
        c = sqlite3.connect(str(idx.cache_path))
        c.execute("UPDATE chunks SET raw_text = ? WHERE turn_index = 1", (f"Injected leak {fake_ghp}",))
        c.execute("UPDATE turns_clean SET assistant_clean = ? WHERE turn_index = 1", (f"Injected turn leak {fake_ghp}",))
        c.commit()
        c.close()

        r1 = mcp.handle_message({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "raw_memory_recall", "arguments": {"query": "192.168.50.1", "days": 0}},
        })
        r2 = mcp.handle_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "raw_memory_get_turn", "arguments": {"session_id": "11111111", "turn_index": 1, "window": 0}},
        })
        r3 = mcp.handle_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": f"bad_{fake_ghp}", "arguments": {}},
        })
        for resp in (r1, r2, r3):
            raw_out = json.dumps(resp)
            self.assertNotIn(fake_ghp, raw_out)
            self.assertIn("[REDACTED_OUTPUT_BLOCKED:prefixed_token]", raw_out)

    # ------------------------------------------------------------------
    # 2. Persistent effective personal-domain set across restarts (BOTH arrival orders)
    # ------------------------------------------------------------------
    def test_02_personal_domain_both_arrival_orders_across_restart(self) -> None:
        dom = "myhomelab.homecustom"
        src_a = self.root / "src_a.db"
        cache_a = self.root / "cache_a"
        c = make_source_db(src_a)
        add_session(c, "aaaaaaaa-0000-0000-0000-000000000001", summary="Order A", updated="2026-11-28T01:00:00Z")
        add_turn(c, "aaaaaaaa-0000-0000-0000-000000000001", 0, f"Earlier bare host {dom} configured", "Done", "2026-11-28T01:00:00Z")
        c.close()

        idx1 = indexer.RawMemoryIndex(src_a, cache_a)
        idx1.sync(force_sync=True)
        del idx1

        c = sqlite3.connect(str(src_a), isolation_level=None)
        add_turn(c, "aaaaaaaa-0000-0000-0000-000000000001", 1, f"Now added https://vault.lab.{dom} TLS", "OK", "2026-11-28T02:00:00Z")
        c.execute("UPDATE sessions SET updated_at = '2026-11-28T02:00:00Z' WHERE id = 'aaaaaaaa-0000-0000-0000-000000000001'")
        c.close()

        idx2 = indexer.RawMemoryIndex(src_a, cache_a, reconcile_ttl_sec=0.0)
        st = idx2.sync(force_sync=False)
        self.assertEqual(st, "full_rebuild_domain_change")
        chk = sqlite3.connect(str(idx2.cache_path))
        dump_a = "\n".join(
            str(r)
            for tbl in ("indexed_sessions", "turns_clean", "chunks", "chunks_fts", "chunk_tech_tokens", "tech_df")
            for r in chk.execute(f"SELECT * FROM {tbl}").fetchall()
        )
        chk.close()
        self.assertNotIn(dom, dump_a.lower())

        # Order B: .lab.<dom> FIRST -> sync -> restart -> bare mention SECOND
        src_b = self.root / "src_b.db"
        cache_b = self.root / "cache_b"
        c = make_source_db(src_b)
        add_session(c, "bbbbbbbb-0000-0000-0000-000000000001", summary="Order B", updated="2026-11-28T01:00:00Z")
        add_turn(c, "bbbbbbbb-0000-0000-0000-000000000001", 0, f"Primary https://vault.lab.{dom}", "OK", "2026-11-28T01:00:00Z")
        c.close()

        idx_b1 = indexer.RawMemoryIndex(src_b, cache_b)
        idx_b1.sync(force_sync=True)
        del idx_b1

        c = sqlite3.connect(str(src_b), isolation_level=None)
        add_turn(c, "bbbbbbbb-0000-0000-0000-000000000001", 1, f"Later bare mention {dom} without prefix", "Noted", "2026-11-28T03:00:00Z")
        c.execute("UPDATE sessions SET updated_at = '2026-11-28T03:00:00Z' WHERE id = 'bbbbbbbb-0000-0000-0000-000000000001'")
        c.close()

        idx_b2 = indexer.RawMemoryIndex(src_b, cache_b, reconcile_ttl_sec=0.0)
        idx_b2.sync(force_sync=False)
        chk = sqlite3.connect(str(idx_b2.cache_path))
        dump_b = "\n".join(
            str(r)
            for tbl in ("indexed_sessions", "turns_clean", "chunks", "chunks_fts", "chunk_tech_tokens", "tech_df")
            for r in chk.execute(f"SELECT * FROM {tbl}").fetchall()
        )
        chk.close()
        self.assertNotIn(dom, dump_b.lower())

    # ------------------------------------------------------------------
    # 3. Exact version match fail-closed across ALL 3 tools (incl. held writer lock!)
    # ------------------------------------------------------------------
    def test_03_exact_version_fail_closed_with_held_writer_lock(self) -> None:
        c = make_source_db(self.src_db)
        add_session(c, "cccccccc-0000-0000-0000-000000000001", summary="Version test", updated="2026-11-28T01:00:00Z")
        add_turn(c, "cccccccc-0000-0000-0000-000000000001", 0, "Critical token 192.168.50.1", "Answer", "2026-11-28T01:00:00Z")
        c.close()

        idx_new = indexer.RawMemoryIndex(self.src_db, self.cache_dir, sanitizer_version=sanitizer.SANITIZER_VERSION + 1)
        idx_new.sync(force_sync=True)

        lock_conn = sqlite3.connect(str(idx_new.cache_path), isolation_level=None)
        lock_conn.execute("BEGIN IMMEDIATE")
        try:
            idx_old = indexer.RawMemoryIndex(
                self.src_db,
                self.cache_dir,
                sanitizer_version=sanitizer.SANITIZER_VERSION,
                cache_busy_timeout_ms=60,
            )
            p_rec, e_rec = idx_old.recall("192.168.50.1", days=0)
            p_trn, e_trn = idx_old.get_turn("cccccccc", 0)
            p_sta, e_sta = idx_old.stats(force_sync=True)

            self.assertTrue(e_rec)
            self.assertEqual(p_rec["status"], "version_mismatch_upgrade_required")
            self.assertEqual(p_rec["chunks"], [])

            self.assertTrue(e_trn)
            self.assertEqual(p_trn["status"], "version_mismatch_upgrade_required")
            self.assertEqual(p_trn["turns"], [])

            self.assertTrue(e_sta)
            self.assertEqual(p_sta["status"], "version_mismatch_upgrade_required")
            self.assertNotIn("turn_count", p_sta)
        finally:
            lock_conn.execute("ROLLBACK")
            lock_conn.close()

        self.src_db.unlink()
        idx_upgraded = indexer.RawMemoryIndex(
            self.src_db,
            self.cache_dir,
            sanitizer_version=sanitizer.SANITIZER_VERSION + 2,
            cache_busy_timeout_ms=100,
        )
        for res_payload, is_err in (
            idx_upgraded.recall("192.168.50.1", days=0),
            idx_upgraded.get_turn("cccccccc", 0),
            idx_upgraded.stats(force_sync=True),
        ):
            self.assertTrue(is_err)
            self.assertEqual(res_payload["status"], "reindex_required")
            self.assertEqual(res_payload.get("chunks", []), [])
            self.assertEqual(res_payload.get("turns", []), [])
            self.assertNotIn("turn_count", res_payload)

    # ------------------------------------------------------------------
    # 4. Disposable WAL source isolation with active concurrent writer
    # ------------------------------------------------------------------
    def test_04_wal_isolation_active_writer(self) -> None:
        writer = make_source_db(self.src_db, wal=True)
        add_session(writer, "dddddddd-0000-0000-0000-000000000001", summary="WAL test", updated="2026-11-28T01:00:00Z")
        add_turn(writer, "dddddddd-0000-0000-0000-000000000001", 0, "Committed signal -83 dBm threshold", "OK", "2026-11-28T01:00:00Z")

        writer.execute("BEGIN IMMEDIATE")
        add_turn(writer, "dddddddd-0000-0000-0000-000000000001", 1, "Uncommitted secret_uncommitted_marker", "Pending", "2026-11-28T02:00:00Z")

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir, reconcile_ttl_sec=0.0)
        res1, err1 = idx.recall("-83 dBm", days=0)
        self.assertFalse(err1)
        self.assertEqual(len(res1["chunks"]), 1)
        res_un, _ = idx.recall("secret_uncommitted_marker", days=0)
        self.assertEqual(res_un["returned_count"], 0)

        writer.execute("COMMIT")
        ckpt = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        self.assertEqual(ckpt[0], 0, f"Writer WAL checkpoint was blocked: {ckpt}")

        res2, err2 = idx.recall("secret_uncommitted_marker", days=0)
        self.assertFalse(err2)
        self.assertEqual(res2["returned_count"], 1)

        writer.close()
        before_hash = file_sha256(self.src_db)
        idx.sync(force_sync=True)
        after_hash = file_sha256(self.src_db)
        self.assertEqual(before_hash, after_hash)

    # ------------------------------------------------------------------
    # 5. Serialized concurrency ordering race
    # ------------------------------------------------------------------
    def test_05_concurrent_sync_monotonic_ordering(self) -> None:
        c = make_source_db(self.src_db)
        add_session(c, "eeeeeeee-0000-0000-0000-000000000001", summary="Race", updated="2026-11-28T01:00:00Z")
        add_turn(c, "eeeeeeee-0000-0000-0000-000000000001", 0, "State V1 oldmarker_alpha", "OK", "2026-11-28T01:00:00Z")
        c.close()

        idx_a = indexer.RawMemoryIndex(self.src_db, self.cache_dir, reconcile_ttl_sec=0.0)
        idx_b = indexer.RawMemoryIndex(self.src_db, self.cache_dir, reconcile_ttl_sec=0.0)
        idx_a.sync(force_sync=True)

        b_started = threading.Event()
        release_b = threading.Event()
        import sources as src_mod

        orig_read = src_mod.CopilotCliAdapter.read_snapshot

        def slow_b_read(self_adapter, *args, **kwargs):
            b_started.set()
            release_b.wait(timeout=5.0)
            return orig_read(self_adapter, *args, **kwargs)

        def run_b():
            with mock.patch.object(src_mod.CopilotCliAdapter, "read_snapshot", new=slow_b_read):
                idx_b.sync(force_sync=True)

        def run_a():
            b_started.wait(timeout=5.0)
            idx_a.sync(force_sync=True)

        tb = threading.Thread(target=run_b)
        ta = threading.Thread(target=run_a)
        tb.start()
        b_started.wait(timeout=5.0)

        src_u = sqlite3.connect(str(self.src_db), isolation_level=None)
        add_turn(src_u, "eeeeeeee-0000-0000-0000-000000000001", 0, "State V2 newmarker_beta", "OK", "2026-11-28T02:00:00Z")
        src_u.execute("UPDATE sessions SET updated_at = '2026-11-28T02:00:00Z' WHERE id = 'eeeeeeee-0000-0000-0000-000000000001'")
        src_u.close()

        ta.start()
        time.sleep(0.08)
        release_b.set()
        tb.join(timeout=5.0)
        ta.join(timeout=5.0)

        res_v2, _ = idx_a.recall("newmarker_beta", days=0)
        res_v1, _ = idx_a.recall("oldmarker_alpha", days=0)
        self.assertEqual(res_v2["returned_count"], 1)
        self.assertEqual(res_v1["returned_count"], 0)

    # ------------------------------------------------------------------
    # 6. Reconciliation: late reply, same-len edit, 5->1 shrinkage, deletion, rename
    # ------------------------------------------------------------------
    def test_06_reconciliation_shrinkage_deletion_rename(self) -> None:
        sid = "ffffffff-0000-0000-0000-000000000001"
        c = make_source_db(self.src_db)
        add_session(c, sid, summary="Original Title Alpha", updated="2026-11-20T01:00:00Z")
        long_text = " ".join(f"word{i} fillerdata" for i in range(450)) + " tail_marker_xyz 192.168.77.77"
        add_turn(c, sid, 0, long_text, "", "2026-11-20T01:00:00Z")
        add_turn(c, sid, 1, "Ephemeral zxq_deleted_marker99 192.168.88.88", "Yes", "2026-11-20T02:00:00Z")
        add_turn(c, sid, 2, "Config token AAAA1111", "OK", "2026-11-20T03:00:00Z")
        c.close()

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir, reconcile_ttl_sec=0.0, full_hash_reconcile_sec=0.0)
        idx.sync(force_sync=True)

        chk = sqlite3.connect(str(idx.cache_path))
        t0_chunks_before = chk.execute("SELECT COUNT(*) FROM chunks WHERE turn_index = 0").fetchone()[0]
        chk.close()
        self.assertGreaterEqual(t0_chunks_before, 5)

        c = sqlite3.connect(str(self.src_db), isolation_level=None)
        c.execute(
            "UPDATE turns SET user_message = 'Shortened turn zero', assistant_response = 'Late reply after 8 days ExecStopPost' "
            "WHERE session_id = ? AND turn_index = 0",
            (sid,),
        )
        c.execute("DELETE FROM turns WHERE session_id = ? AND turn_index = 1", (sid,))
        c.execute("UPDATE turns SET user_message = 'Config token BBBB2222' WHERE session_id = ? AND turn_index = 2", (sid,))
        c.execute("UPDATE sessions SET summary = 'Renamed Title Omega', updated_at = '2026-11-28T12:00:00Z' WHERE id = ?", (sid,))
        c.close()

        idx.sync(force_sync=False)

        chk = sqlite3.connect(str(idx.cache_path))
        t0_chunks_after = chk.execute("SELECT COUNT(*) FROM chunks WHERE turn_index = 0").fetchone()[0]
        fts_cnt = chk.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0]
        chunk_cnt = chk.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
        orphan_tech = chk.execute("SELECT COUNT(*) FROM chunk_tech_tokens WHERE token IN ('192.168.77.77', '192.168.88.88')").fetchone()[0]
        orphan_df = chk.execute("SELECT COUNT(*) FROM tech_df WHERE token IN ('192.168.77.77', '192.168.88.88')").fetchone()[0]
        t1_exists = chk.execute("SELECT COUNT(*) FROM turns_clean WHERE turn_index = 1").fetchone()[0]
        chk.close()

        self.assertEqual(t0_chunks_after, 1)
        self.assertEqual(fts_cnt, chunk_cnt)
        self.assertEqual(orphan_tech, 0)
        self.assertEqual(orphan_df, 0)
        self.assertEqual(t1_exists, 0)

        r_late, _ = idx.recall("ExecStopPost", days=0)
        self.assertEqual(r_late["returned_count"], 1)
        self.assertEqual(r_late["chunks"][0]["session_name"], "Renamed Title Omega")

        self.assertEqual(idx.recall("tail_marker_xyz", days=0)[0]["returned_count"], 0)
        self.assertEqual(idx.recall("zxq_deleted_marker99", days=0)[0]["returned_count"], 0)
        self.assertEqual(idx.recall("BBBB2222", days=0)[0]["returned_count"], 1)
        self.assertEqual(idx.recall("AAAA1111", days=0)[0]["returned_count"], 0)

    # ------------------------------------------------------------------
    # 7. Deterministic ranking invariants + FTS safety + byte budgeting
    # ------------------------------------------------------------------
    def test_07_ranking_invariants_exact_tech_current_state_and_budget(self) -> None:
        c = make_source_db(self.src_db)
        sid = "77777777-0000-0000-0000-000000000001"
        add_session(c, sid, summary="Ranking invariants", updated="2026-11-28T15:00:00Z")

        add_turn(c, sid, 0, " ".join(["192 168 50 1"] * 12), "spaced numbers only", "2026-11-28T05:00:00Z")
        add_turn(c, sid, 1, "Gateway is 192.168.50.1 on VLAN 50", "verified", "2026-11-28T01:00:00Z")
        add_turn(c, sid, 2, 'Split-DNS regexp="^[^_].*\\.lab\\.<domain>$" excludes acme', "OK", "2026-11-28T02:00:00Z")

        for i in range(140):
            ts = f"2026-11-27T{i // 60:02d}:{i % 60:02d}:00Z"
            add_turn(
                c,
                sid,
                10 + i,
                f"EdgeNode DHCP IP ingress-clients 192.168.20.246 EdgeNode IP DHCP status check #{i}",
                "EdgeNode DHCP IP still 192.168.20.246",
                ts,
            )
        add_turn(
            c,
            sid,
            200,
            "Updated EdgeNode DHCP IP to 192.168.20.38",
            "Confirmed 192.168.20.38 active",
            "2026-11-28T14:59:00Z",
        )
        c.close()

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
        idx.sync(force_sync=True)

        r_ip, err = idx.recall("192.168.50.1", mode="balanced", top_k=1, days=0)
        self.assertFalse(err)
        self.assertEqual(r_ip["returned_count"], 1)
        self.assertIn("192.168.50.1", r_ip["chunks"][0]["text"])
        self.assertEqual(r_ip["chunks"][0]["turn_index"], 1)

        r_re, err = idx.recall("^[^_].*", mode="forensic", top_k=1, days=0)
        self.assertFalse(err)
        self.assertEqual(r_re["returned_count"], 1)
        self.assertEqual(r_re["chunks"][0]["turn_index"], 2)

        for bad_q in ("???", "---", "AND OR NOT", '"""'):
            rq, err = idx.recall(bad_q, days=0)
            self.assertFalse(err)
            self.assertEqual(rq["returned_count"], 0)

        r_cur, err = idx.recall("EdgeNode DHCP IP", mode="current_state", top_k=1, days=0)
        self.assertFalse(err)
        self.assertEqual(r_cur["returned_count"], 1)
        self.assertEqual(r_cur["chunks"][0]["turn_index"], 200)
        self.assertIn("192.168.20.38", r_cur["chunks"][0]["text"])

        r_bud, err = idx.recall("EdgeNode DHCP IP", mode="current_state", top_k=10, days=0, budget_bytes=1200)
        self.assertFalse(err)
        self.assertGreaterEqual(r_bud["returned_count"], 1)
        self.assertLessEqual(r_bud["budget_bytes_used"], 1200)
        self.assertEqual(r_bud["chunks"][-1]["turn_index"], 200)
        timestamps = [ch["timestamp"] for ch in r_bud["chunks"]]
        self.assertEqual(timestamps, sorted(timestamps))

    # ------------------------------------------------------------------
    # 8. Real MCP stdio pipe E2E test (envelope, CJK, newlines, 0-byte notify)
    # ------------------------------------------------------------------
    def test_08_mcp_stdio_pipe_e2e(self) -> None:
        c = make_source_db(self.src_db)
        sid = "88888888-0000-0000-0000-000000000001"
        add_session(c, sid, repo="org/service", summary="中文会话测试", updated="2026-11-28T10:00:00Z")
        add_turn(
            c,
            sid,
            0,
            "第一行：路由网关信号 -83 dBm\n第二行：测试嵌入换行符和引号 \"ok\"",
            "已修复 192.168.10.1\n验证通过",
            "2026-11-28T10:00:00Z",
        )
        c.close()

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["RAW_MEMORY_SOURCE_DB"] = str(self.src_db)
        env["RAW_MEMORY_CACHE_DIR"] = str(self.cache_dir)
        # Write an explicit empty JSON object config so test stays isolated from any host ~/.copilot config
        empty_cfg = self.root / "empty-config.json"
        empty_cfg.write_text("{}\n", encoding="utf-8")
        env["RAW_MEMORY_CONFIG"] = str(empty_cfg)

        proc = subprocess.Popen(
            [sys.executable, "-u", str(REPO_ROOT / "server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None

        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "raw_memory_stats", "arguments": {"force_sync": True}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "路由 网关 -83 dBm", "mode": "forensic", "top_k": 5, "days": 0}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "raw_memory_get_turn", "arguments": {"session_id": "88888888", "turn_index": 0, "window": 1}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "", "days": 0}}},
        ]
        stdin_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in requests).encode("utf-8")
        out_bytes, err_bytes = proc.communicate(input=stdin_bytes, timeout=20)
        self.assertEqual(proc.returncode, 0, f"stderr={err_bytes.decode('utf-8', errors='replace')}")

        lines = [ln for ln in out_bytes.decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 6, f"Expected 6 responses (0 for notification), got {len(lines)}")
        resps = {json.loads(ln)["id"]: json.loads(ln) for ln in lines}

        self.assertEqual(resps[1]["result"]["protocolVersion"], "2025-03-26")
        tools = resps[2]["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["raw_memory_recall", "raw_memory_get_turn", "raw_memory_stats"])
        self.assertIn("28000-byte", tools[0]["inputSchema"]["properties"]["top_k"]["description"])

        self.assertFalse(resps[3]["result"]["isError"])
        st = json.loads(resps[3]["result"]["content"][0]["text"])
        self.assertEqual(st["turn_count"], 1)

        self.assertFalse(resps[4]["result"]["isError"])
        rec = json.loads(resps[4]["result"]["content"][0]["text"])
        self.assertEqual(rec["returned_count"], 1)
        self.assertIn("路由网关", rec["chunks"][0]["text"])
        self.assertIn("-83 dBm", rec["chunks"][0]["text"])

        self.assertFalse(resps[5]["result"]["isError"])
        gt = json.loads(resps[5]["result"]["content"][0]["text"])
        self.assertIn("第一行：路由网关", gt["turns"][0]["user_message"])
        self.assertIn("\n第二行：", gt["turns"][0]["user_message"])

        self.assertTrue(resps[6]["result"]["isError"])

    # ------------------------------------------------------------------
    # 9. Optional external eval corpus regression check (RAW_MEMORY_EVAL_DIR)
    # ------------------------------------------------------------------
    def test_09_optional_eval_corpus_regression(self) -> None:
        eval_dir_str = os.environ.get("RAW_MEMORY_EVAL_DIR", "").strip()
        if not eval_dir_str:
            self.skipTest("RAW_MEMORY_EVAL_DIR is not set")
        eval_dir = Path(eval_dir_str)
        corpus_p = eval_dir / "corpus_sanitized.json"
        eval_p = eval_dir / "eval_questions.json"
        if not (corpus_p.exists() and eval_p.exists()):
            self.skipTest("Eval corpus files not present under RAW_MEMORY_EVAL_DIR")

        corpus = json.loads(corpus_p.read_text(encoding="utf-8"))
        evals = json.loads(eval_p.read_text(encoding="utf-8"))

        c = make_source_db(self.src_db)
        for s in corpus["sessions"]:
            add_session(c, s["id"], repo=s["repository"], branch=s["branch"], summary=s["summary"], created=s["created_at"], updated=s["updated_at"])
        for t in corpus["turns"]:
            add_turn(c, t["session_id"], t["turn_index"], t["user_message"], t["assistant_response"], t["timestamp"])
        c.close()

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
        idx.sync(force_sync=True)

        def score_at_k(k_val: int) -> tuple[float, float]:
            passes = 0
            total = 0
            lats = []
            for q in evals["questions"]:
                mode = "forensic" if q["category"] == "forensic" else ("current_state" if q["category"] == "mutable" else "balanced")
                for field in ("question", "paraphrased_question"):
                    total += 1
                    tq = time.perf_counter()
                    res, err = idx.recall(q[field], mode=mode, top_k=k_val, days=0)
                    lats.append((time.perf_counter() - tq) * 1000.0)
                    self.assertFalse(err)
                    ok = True
                    for g in q["required_groups"]:
                        if not any(
                            any(re.search(pat, ch["text"], re.I) for pat in g["any_regex"])
                            for ch in res["chunks"]
                        ):
                            ok = False
                            break
                    if ok:
                        passes += 1
            lats.sort()
            return 100.0 * passes / total, lats[len(lats) // 2]

        acc15, p50_15 = score_at_k(15)
        self.assertGreaterEqual(acc15, 75.0)
        self.assertLess(p50_15, 40.0)

    # ------------------------------------------------------------------
    # 10. Configuration precedence, clamping, fingerprint auto-rebuild,
    #     custom aliases, tech keywords, redaction, half-life & budget
    # ------------------------------------------------------------------
    def test_10_config_precedence_clamping_and_validation(self) -> None:
        cfg_file = self.root / "custom_config.json"
        cfg_file.write_text(
            json.dumps({
                "reconcile_ttl_sec": 12.5,
                "max_chunk_units": 5000,            # clamps to 1000
                "chunk_overlap_units": 999,         # clamps to 1000 // 2 = 500
                "max_chunk_chars": 100,             # clamps to 300
                "chunk_overlap_chars": 299,         # clamps to 300 // 2 = 150
                "max_response_budget_bytes": 500,   # clamps to 2048
                "mode_weights": {
                    "balanced": {"bm25": 2.0, "lex": 1.0, "tech": 1.0, "recency": 0.0},
                    "forensic": [0.0, 0.0, 0.0, 0.0],  # falls back to default
                },
                "extra_tech_keywords": ["envoyproxy", "a", "velero"],
                "extra_bilingual_aliases": {"灾备": ["velero", "snapshot"]},
                "extra_personal_domains": ["corp-priv.invalid"],
                "extra_allowed_domains": ["kubernetes.io"],
                "lab_domain_marker": "corp",
            }),
            encoding="utf-8",
        )

        # Env var MUST override config file; config file MUST override defaults
        fake_env = {
            "RAW_MEMORY_CONFIG": str(cfg_file),
            "RAW_MEMORY_RECONCILE_TTL_SEC": "5.0",
            "RAW_MEMORY_MAX_RESPONSE_BUDGET_BYTES": "16384",
            "RAW_MEMORY_REDACT_USERS": "opsbot",
        }
        loaded = cfg_mod.load_config(env=fake_env)
        self.assertEqual(loaded.reconcile_ttl_sec, 5.0)
        self.assertEqual(loaded.max_chunk_units, 1000)
        self.assertEqual(loaded.chunk_overlap_units, 500)
        self.assertEqual(loaded.max_chunk_chars, 300)
        self.assertEqual(loaded.chunk_overlap_chars, 150)
        self.assertEqual(loaded.max_response_budget_bytes, 16384)
        self.assertEqual(loaded.mode_weights["balanced"], (0.5, 0.25, 0.25, 0.0))
        self.assertEqual(loaded.mode_weights["forensic"], cfg_mod.DEFAULT_MODE_WEIGHTS["forensic"])
        self.assertEqual(loaded.extra_tech_keywords, ("envoyproxy", "velero"))
        self.assertEqual(loaded.extra_bilingual_aliases, {"灾备": ("velero", "snapshot")})
        self.assertEqual(loaded.extra_personal_domains, ("corp-priv.invalid",))
        self.assertEqual(loaded.extra_allowed_domains, ("kubernetes.io",))
        self.assertEqual(loaded.lab_domain_marker, "corp")
        self.assertIn("opsbot", loaded.effective_redact_users)

        # Malformed JSON config MUST fail closed with ConfigError (never silently fall back!)
        bad_cfg = self.root / "broken.json"
        bad_cfg.write_text("{invalid json", encoding="utf-8")
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.load_config(config_path=bad_cfg, env={})

        # Non-object JSON root MUST fail closed with ConfigError
        list_cfg = self.root / "list.json"
        list_cfg.write_text("[1, 2, 3]", encoding="utf-8")
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.load_config(config_path=list_cfg, env={})

        # Missing explicit RAW_MEMORY_CONFIG MUST fail closed with ConfigError
        with self.assertRaises(cfg_mod.ConfigError):
            cfg_mod.load_config(env={"RAW_MEMORY_CONFIG": str(self.root / "missing-explicit.json")})

        # UTF-8 BOM config file (common on Windows editors) MUST load cleanly
        bom_cfg = self.root / "bom_config.json"
        bom_cfg.write_bytes(b"\xef\xbb\xbf" + json.dumps({"max_response_budget_bytes": 19000}).encode("utf-8"))
        bom_loaded = cfg_mod.load_config(config_path=bom_cfg, env={})
        self.assertEqual(bom_loaded.max_response_budget_bytes, 19000)

        # Explicit empty string in RAW_MEMORY_LAB_DOMAIN_MARKER disables marker auto-discovery
        disabled_marker = cfg_mod.load_config(env={"RAW_MEMORY_LAB_DOMAIN_MARKER": ""})
        self.assertEqual(disabled_marker.lab_domain_marker, "")
        self.assertEqual(
            sanitizer.discover_personal_domains(
                ["https://vault.lab.private-site.invalid"],
                policy=sanitizer.RedactionPolicy(lab_domain_marker=disabled_marker.lab_domain_marker),
            ),
            [],
        )

    def test_11_config_fingerprint_auto_rebuild_and_fail_closed(self) -> None:
        c = make_source_db(self.src_db)
        sid = "99999999-0000-0000-0000-000000000001"
        add_session(c, sid, summary="Config rebuild test", updated="2026-11-28T01:00:00Z")
        add_turn(
            c,
            sid,
            0,
            "Deployed envoyproxy on https://portal.corp.secretcorp.invalid and docs https://kubernetes.io/docs with customuser123",
            "Verified backup via velero",
            "2026-11-28T01:00:00Z",
        )
        c.close()

        # Initial build with default config
        cfg1 = cfg_mod.load_config(
            env={},
            overrides={"source_db": self.src_db, "cache_dir": self.cache_dir},
        )
        idx1 = indexer.RawMemoryIndex(config=cfg1)
        self.assertEqual(idx1.sync(force_sync=True), "full_rebuild")

        # envoyproxy is NOT in default tech tokens; kubernetes.io was redacted; secretcorp.invalid wasn't discovered under marker="lab"
        chk = sqlite3.connect(str(idx1.cache_path))
        toks1 = {r[0] for r in chk.execute("SELECT token FROM tech_df").fetchall()}
        text1 = chk.execute("SELECT user_clean FROM turns_clean").fetchone()[0]
        chk.close()
        self.assertNotIn("envoyproxy", toks1)
        self.assertNotIn("kubernetes.io", text1)
        self.assertIn("customuser123", text1)

        # Now change indexing/redaction config: add extra_tech_keywords, lab_domain_marker="corp",
        # extra_allowed_domains=["kubernetes.io"], extra_redact_users=["customuser123"]
        cfg2 = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.src_db,
                "cache_dir": self.cache_dir,
                "extra_tech_keywords": ["envoyproxy", "velero"],
                "lab_domain_marker": "corp",
                "extra_allowed_domains": ["kubernetes.io"],
                "extra_redact_users": ["customuser123"],
            },
        )
        self.assertNotEqual(cfg1.config_fingerprint, cfg2.config_fingerprint)
        idx2 = indexer.RawMemoryIndex(config=cfg2)
        # Even with force_sync=False and fresh TTL, config_fingerprint change MUST trigger full_rebuild_config_change!
        self.assertEqual(idx2.sync(force_sync=False), "full_rebuild_config_change")

        chk = sqlite3.connect(str(idx2.cache_path))
        toks2 = {r[0] for r in chk.execute("SELECT token FROM tech_df").fetchall()}
        text2 = chk.execute("SELECT user_clean FROM turns_clean").fetchone()[0]
        chk.close()
        self.assertIn("envoyproxy", toks2)
        self.assertIn("velero", toks2)
        self.assertIn("kubernetes.io", text2)
        self.assertNotIn("secretcorp.invalid", text2)
        self.assertIn(".corp.<domain>", text2)
        self.assertNotIn("customuser123", text2)

        # If source DB is missing AND config_fingerprint changes again, ALL 3 tools MUST fail closed (reindex_required)!
        self.src_db.unlink()
        cfg3 = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.src_db,
                "cache_dir": self.cache_dir,
                "extra_personal_domains": ["new-secret-domain.invalid"],
            },
        )
        idx3 = indexer.RawMemoryIndex(config=cfg3)
        for payload, is_err in (
            idx3.recall("envoyproxy", days=0),
            idx3.get_turn(sid, 0),
            idx3.stats(force_sync=False),
        ):
            self.assertTrue(is_err)
            self.assertEqual(payload["status"], "reindex_required")
            self.assertEqual(payload.get("chunks", []), [])
            self.assertEqual(payload.get("turns", []), [])

    def test_12_custom_bilingual_aliases_half_life_and_budget_schema(self) -> None:
        c = make_source_db(self.src_db)
        sid = "12121212-0000-0000-0000-000000000001"
        add_session(c, sid, summary="Aliases & half-life", updated="2026-11-28T10:00:00Z")
        add_turn(c, sid, 0, "Configured velero schedule for cluster snapshot", "OK", "2026-11-01T00:00:00Z")
        add_turn(c, sid, 1, "Updated firewall iptables rule", "OK", "2026-11-02T00:00:00Z")
        # Two equally relevant turns 20 days apart to verify recency_half_life_days impact
        add_turn(c, sid, 2, "alpha_signal calibration notes", "done", "2026-11-01T00:00:00Z")
        add_turn(c, sid, 3, "alpha_signal calibration notes", "done", "2026-11-21T00:00:00Z")
        c.close()

        # Custom alias bridges 灾备 -> velero, while disabling default 防火墙 -> firewall alias
        cfg_custom = cfg_mod.load_config(
            env={},
            overrides={
                "source_db": self.src_db,
                "cache_dir": self.cache_dir,
                "extra_bilingual_aliases": {"灾备": ["velero"]},
                "disable_default_bilingual_aliases": True,
                "max_response_budget_bytes": 12345,
                "recency_half_life_days": 2.0,
            },
        )
        idx = indexer.RawMemoryIndex(config=cfg_custom)
        idx.sync(force_sync=True)

        r_custom, err = idx.recall("灾备", days=0)
        self.assertFalse(err)
        self.assertEqual(r_custom["returned_count"], 1)
        self.assertIn("velero", r_custom["chunks"][0]["text"])

        # Default alias disabled -> pure ZH "防火墙" returns 0 against English-only turn
        r_disabled, err = idx.recall("防火墙", days=0)
        self.assertFalse(err)
        self.assertEqual(r_disabled["returned_count"], 0)

        # Short half-life (2 days) gives turn 3 a clearly higher score than 20-day-older turn 2
        r_hl, err = idx.recall("alpha_signal", mode="current_state", days=0)
        self.assertFalse(err)
        scores = {ch["turn_index"]: ch["score"] for ch in r_hl["chunks"]}
        self.assertGreater(scores[3], scores[2])

        # MCP server tools/list reflects configured max_response_budget_bytes
        mcp = server.RawMemoryMCPServer(idx)
        listed = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        desc = listed["result"]["tools"][0]["inputSchema"]["properties"]["top_k"]["description"]
        self.assertIn("12345-byte", desc)

    # ------------------------------------------------------------------
    # 11. Installer tests (strictly inside temporary directories!)
    # ------------------------------------------------------------------
    def test_13_installer_dry_run_repo_copy_and_uninstall(self) -> None:
        mcp_cfg = self.root / "mcp-config.json"
        skill_dir = self.root / "skills"
        cache_dir = self.root / "raw-cache"
        copy_dir = self.root / "copied-raw-memory"
        custom_cfg = self.root / "my-config.json"

        # Pre-seed sibling MCP server to verify preservation
        mcp_cfg.write_text(
            json.dumps({
                "mcpServers": {
                    "sibling-tool": {"type": "local", "command": "node", "args": ["sibling.js"]},
                },
                "extraTopLevelKey": True,
            }),
            encoding="utf-8",
        )
        orig_cfg_text = mcp_cfg.read_text(encoding="utf-8")

        # 1. --dry-run must NOT modify anything on disk
        rc = install_mod.main([
            "--dry-run",
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(mcp_cfg.read_text(encoding="utf-8"), orig_cfg_text)
        self.assertFalse((skill_dir / "raw-memory-recall" / "SKILL.md").exists())
        self.assertEqual(list(self.root.glob("mcp-config.json.bak.*")), [])

        # 2. Default repo mode + --config-path
        rc = install_mod.main([
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
            "--config-path", str(custom_cfg),
            "--python", sys.executable,
        ])
        self.assertEqual(rc, 0)
        backups = list(self.root.glob("mcp-config.json.bak.*"))
        self.assertEqual(len(backups), 1)
        data = json.loads(mcp_cfg.read_text(encoding="utf-8"))
        self.assertIn("sibling-tool", data["mcpServers"])
        self.assertTrue(data["extraTopLevelKey"])
        entry = data["mcpServers"]["raw-memory"]
        self.assertEqual(Path(entry["args"][1]).resolve(), (REPO_ROOT / "server.py").resolve())
        self.assertEqual(Path(entry["env"]["RAW_MEMORY_CACHE_DIR"]).resolve(), cache_dir.resolve())
        self.assertEqual(Path(entry["env"]["RAW_MEMORY_CONFIG"]).resolve(), custom_cfg.resolve())
        self.assertTrue((skill_dir / "raw-memory-recall" / "SKILL.md").is_file())

        # 3. --copy mode with --no-skill
        rc = install_mod.main([
            "--copy",
            "--no-skill",
            "--install-dir", str(copy_dir),
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
        ])
        self.assertEqual(rc, 0)
        for fname in install_mod.RUNTIME_FILES:
            self.assertTrue((copy_dir / fname).is_file(), f"Missing copied file: {fname}")
        data_copy = json.loads(mcp_cfg.read_text(encoding="utf-8"))
        self.assertEqual(Path(data_copy["mcpServers"]["raw-memory"]["args"][1]).resolve(), (copy_dir / "server.py").resolve())
        self.assertIn("sibling-tool", data_copy["mcpServers"])

        # 4. --uninstall preserves sibling-tool, removes raw-memory & SKILL.md, creates backup
        rc = install_mod.main([
            "--uninstall",
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
        ])
        self.assertEqual(rc, 0)
        data_after = json.loads(mcp_cfg.read_text(encoding="utf-8"))
        self.assertNotIn("raw-memory", data_after["mcpServers"])
        self.assertIn("sibling-tool", data_after["mcpServers"])
        self.assertFalse((skill_dir / "raw-memory-recall" / "SKILL.md").exists())

        # 5. Corrupted mcp-config.json fails cleanly without overwriting
        bad_mcp = self.root / "corrupt-mcp.json"
        bad_mcp.write_text("{not valid json", encoding="utf-8")
        rc_bad = install_mod.main(["--mcp-config", str(bad_mcp), "--skill-dir", str(skill_dir), "--cache-dir", str(cache_dir)])
        self.assertNotEqual(rc_bad, 0)
        self.assertEqual(bad_mcp.read_text(encoding="utf-8"), "{not valid json")

    # ------------------------------------------------------------------
    # 12. Security & reliability regression tests (review fixes 1-11)
    # ------------------------------------------------------------------
    def test_14_live_config_reload_and_fail_closed_corruption(self) -> None:
        c = make_source_db(self.src_db)
        sid = "14141414-0000-0000-0000-000000000001"
        add_session(c, sid, summary="Live reload", updated="2026-11-28T01:00:00Z")
        add_turn(c, sid, 0, "Service hosted on strictpriv.invalid for user hiddenops", "OK", "2026-11-28T01:00:00Z")
        c.close()

        live_cfg = self.root / "live_config.json"
        live_cfg.write_text(json.dumps({"reconcile_ttl_sec": 60.0}), encoding="utf-8")

        with mock.patch.dict(os.environ, {"RAW_MEMORY_CONFIG": str(live_cfg)}):
            idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
            r1, err1 = idx.recall("strictpriv", days=0)
            self.assertFalse(err1)
            self.assertEqual(r1["returned_count"], 1)
            self.assertIn("hiddenops", r1["chunks"][0]["text"])

            # Tighten privacy policy on disk WITHOUT restarting the running RawMemoryIndex
            live_cfg.write_text(
                json.dumps({
                    "reconcile_ttl_sec": 60.0,
                    "extra_personal_domains": ["strictpriv.invalid"],
                    "extra_redact_users": ["hiddenops"],
                }),
                encoding="utf-8",
            )
            st, err_st = idx.stats(force_sync=False)
            self.assertFalse(err_st)
            self.assertEqual(st["sync_status"], "full_rebuild_config_change")
            gt, err_gt = idx.get_turn(sid, 0, window=0)
            self.assertFalse(err_gt)
            self.assertNotIn("strictpriv.invalid", gt["turns"][0]["user_message"])
            self.assertNotIn("hiddenops", gt["turns"][0]["user_message"])

            # Corrupt config.json -> ALL 3 tools MUST fail closed with status="config_error" and zero data
            live_cfg.write_text("{broken json", encoding="utf-8")
            for payload, is_err in (
                idx.recall("Service", days=0),
                idx.get_turn(sid, 0),
                idx.stats(force_sync=False),
            ):
                self.assertTrue(is_err)
                self.assertEqual(payload["status"], "config_error")
                self.assertEqual(payload.get("chunks", []), [])
                self.assertEqual(payload.get("turns", []), [])
                self.assertNotIn("turn_count", payload)

            # Fix config.json -> recovers automatically on next call
            live_cfg.write_text(
                json.dumps({"extra_personal_domains": ["strictpriv.invalid"], "extra_redact_users": ["hiddenops"]}),
                encoding="utf-8",
            )
            st_ok, err_ok = idx.stats(force_sync=False)
            self.assertFalse(err_ok)
            self.assertEqual(st_ok["status"], "ok")

        # Missing explicit RAW_MEMORY_CONFIG fails closed from startup
        with mock.patch.dict(os.environ, {"RAW_MEMORY_CONFIG": str(self.root / "never-existed.json")}):
            broken_idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
            p_rec, e_rec = broken_idx.recall("Service", days=0)
            self.assertTrue(e_rec)
            self.assertEqual(p_rec["status"], "config_error")
            self.assertEqual(p_rec["chunks"], [])

    def test_15_source_db_binding_rebuild_and_fail_closed(self) -> None:
        src1 = self.root / "src_one.db"
        src2 = self.root / "src_two.db"
        c1 = make_source_db(src1)
        add_session(c1, "15151515-0000-0000-0000-000000000001", summary="Alpha DB", updated="2026-11-28T01:00:00Z")
        add_turn(c1, "15151515-0000-0000-0000-000000000001", 0, "Unique payload alphaonlymarker111", "OK", "2026-11-28T01:00:00Z")
        c1.close()

        c2 = make_source_db(src2)
        add_session(c2, "15151515-0000-0000-0000-000000000002", summary="Beta DB", updated="2026-11-28T02:00:00Z")
        add_turn(c2, "15151515-0000-0000-0000-000000000002", 0, "Unique payload betaonlymarker222", "OK", "2026-11-28T02:00:00Z")
        c2.close()

        idx1 = indexer.RawMemoryIndex(src1, self.cache_dir)
        idx1.sync(force_sync=True)
        self.assertEqual(idx1.recall("alphaonlymarker111", days=0)[0]["returned_count"], 1)

        # Switch source_db to src2 sharing the exact same cache_dir -> must trigger full_rebuild_source_change
        idx2 = indexer.RawMemoryIndex(src2, self.cache_dir)
        self.assertEqual(idx2.sync(force_sync=False), "full_rebuild_source_change")
        self.assertEqual(idx2.recall("betaonlymarker222", days=0)[0]["returned_count"], 1)
        self.assertEqual(idx2.recall("alphaonlymarker111", days=0)[0]["returned_count"], 0)

        # Switching source_db back to src1 while a writer lock is held on cache MUST fail closed with zero src2 data!
        lock_conn = sqlite3.connect(str(idx2.cache_path), isolation_level=None)
        lock_conn.execute("BEGIN IMMEDIATE")
        try:
            idx_locked = indexer.RawMemoryIndex(src1, self.cache_dir, cache_busy_timeout_ms=60)
            p_rec, e_rec = idx_locked.recall("betaonlymarker222", days=0)
            self.assertTrue(e_rec)
            self.assertEqual(p_rec["status"], "reindex_required")
            self.assertEqual(p_rec["chunks"], [])
        finally:
            lock_conn.execute("ROLLBACK")
            lock_conn.close()

        # Switch source_db to missing src3 sharing same cache_dir -> ALL 3 tools fail closed with zero src2 data!
        src3 = self.root / "src_three_missing.db"
        idx3 = indexer.RawMemoryIndex(src3, self.cache_dir)
        for payload, is_err in (
            idx3.recall("betaonlymarker222", days=0),
            idx3.get_turn("15151515-0000-0000-0000-000000000002", 0),
            idx3.stats(force_sync=False),
        ):
            self.assertTrue(is_err)
            self.assertEqual(payload["status"], "reindex_required")
            self.assertEqual(payload.get("chunks", []), [])
            self.assertEqual(payload.get("turns", []), [])
            self.assertNotIn("turn_count", payload)

    def test_16_uri_hash_escaped_markers_json_creds_unterminated_pem_and_summary(self) -> None:
        # 1. Source DB path containing '#' and '%20' spaces opens strictly read-only via percent-encoded URI
        special_dir = self.root / "dir#1" / "sub%20folder"
        special_dir.mkdir(parents=True, exist_ok=True)
        special_src = special_dir / "session-store.db"
        c = make_source_db(special_src)
        sid = "16161616-0000-0000-0000-000000000001"
        long_summary = ("A" * 195) + " ghp_BoundarySecretToken123456789012345 trailing"
        add_session(
            c,
            sid,
            repo="org/app.lab.repopriv.invalid",
            branch="feat/svc.lab.branchpriv.invalid",
            summary=long_summary,
            updated="2026-11-28T01:00:00Z",
        )
        add_turn(
            c,
            sid,
            0,
            (
                'Config {"password": "can\'t_guess_123", "api_key": "live_json_key_987654", "token": "tok_secret_abcdef"}\n'
                r"Regex rule \.lab\.escapedpriv\.invalid and lab\.barepriv\.invalid"
                "\nSafe note on 192.168.50.42 before key"
                "\n-----BEGIN RSA PRIVATE KEY-----\n"
                "Proc-Type: 4,ENCRYPTED\n"
                "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"
                "AgEAAoIBAQC7BodyAfterBlankLineMustNotSurvive"
            ),
            "Bare mentions escapedpriv.invalid barepriv.invalid repopriv.invalid branchpriv.invalid",
            "2026-11-28T01:00:00Z",
        )
        c.close()

        # Verify URI itself enforces read-only even with '#' in path
        ro_uri = indexer._sqlite_ro_uri(special_src)
        self.assertIn("%23", ro_uri)
        self.assertTrue(ro_uri.endswith("?mode=ro"))
        ro_conn = sqlite3.connect(ro_uri, uri=True)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("DELETE FROM turns")
        finally:
            ro_conn.close()

        idx = indexer.RawMemoryIndex(special_src, self.cache_dir)
        idx.sync(force_sync=True)

        chk = sqlite3.connect(str(idx.cache_path))
        sess_name = chk.execute("SELECT session_name FROM indexed_sessions WHERE session_id = ?", (sid,)).fetchone()[0]
        row = chk.execute("SELECT user_clean, assistant_clean FROM turns_clean WHERE session_id = ?", (sid,)).fetchone()
        chk.close()

        # Summary sanitized BEFORE truncation (no split token fragment!)
        self.assertLessEqual(len(sess_name), 200)
        self.assertNotIn("ghp_Boundary", sess_name)
        self.assertNotIn("BoundarySecret", sess_name)

        # Quote-matched JSON creds (with apostrophe), all-5-field discovered domains, and full-field encrypted unterminated PEM scrubbed
        combined = row[0] + "\n" + row[1]
        for leaked in (
            "can't_guess_123",
            "live_json_key_987654",
            "tok_secret_abcdef",
            "escapedpriv",
            "barepriv",
            "repopriv",
            "branchpriv",
            "Proc-Type: 4,ENCRYPTED",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
            "BodyAfterBlankLineMustNotSurvive",
        ):
            self.assertNotIn(leaked, combined, f"Leaked into turns_clean: {leaked}")
        self.assertIn("192.168.50.42", combined)

        # 2. Fresh process on warm cache verifies/hydrates personal_domains_sha256 inside read tx & enforces Gate 2
        del idx
        fresh_idx = indexer.RawMemoryIndex(special_src, self.cache_dir)
        rec_warm, err_warm = fresh_idx.recall("192.168.50.42", days=0)
        self.assertFalse(err_warm)
        self.assertEqual(rec_warm["sync_status"], "fresh_noop")
        for dom in ("escapedpriv.invalid", "repopriv.invalid", "branchpriv.invalid"):
            self.assertIn(dom, fresh_idx.effective_personal_domains)

        for injected, expected_rule in (
            ("Visit https://unapproved-host.invalid/panel", "url_host"),
            ("Exposed public IP 198.18.42.99", "public_ip"),
            (r"Escaped domain escapedpriv\.invalid", "personal_domain_bare"),
            ('{"password": "can\'t_guess_injected_99"}', "inline_secret"),
        ):
            verified, blk = sanitizer.gate2_verify_payload(
                {"text": injected},
                personal_domains=fresh_idx.effective_personal_domains,
                policy=fresh_idx.redaction_policy,
            )
            self.assertEqual(blk, 1, f"Gate 2 failed to block {expected_rule}: {injected}")
            self.assertIn(f"[REDACTED_OUTPUT_BLOCKED:{expected_rule}]", verified["text"])

        # 3. If source_db is removed so a fresh process cannot sync or verify personal_domains_sha256, ALL 3 tools fail closed!
        special_src.unlink()
        unverified_idx = indexer.RawMemoryIndex(special_src, self.cache_dir)
        for payload, is_err in (
            unverified_idx.recall("192.168.50.42", days=0),
            unverified_idx.get_turn(sid, 0),
            unverified_idx.stats(force_sync=False),
        ):
            self.assertTrue(is_err)
            self.assertIn(payload["status"], ("sync_incomplete", "reindex_required"))
            self.assertEqual(payload.get("chunks", []), [])
            self.assertEqual(payload.get("turns", []), [])
            self.assertNotIn("turn_count", payload)

    def test_17_tight_cjk_budget_installer_guards_and_leak_audit_db_rejection(self) -> None:
        # 1. Dense CJK turn under minimum tight 2048-byte budget MUST return >=1 excerpted chunk AND obey hard UTF-8 cap
        c = make_source_db(self.src_db)
        sid = "17171717-0000-0000-0000-000000000001"
        add_session(c, sid, summary="中文紧密字节预算测试会话", updated="2026-11-28T01:00:00Z")
        dense_cjk = "网关路由配置调试日志记录关键指标" * 70 + "核心故障原因端口冲突排查完成"
        add_turn(c, sid, 0, dense_cjk, dense_cjk, "2026-11-28T01:00:00Z")
        c.close()

        idx = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
        idx.sync(force_sync=True)
        payload, is_err = idx.recall("核心故障原因", days=0, budget_bytes=2048)
        self.assertFalse(is_err)
        self.assertGreaterEqual(payload["returned_count"], 1, "Tight CJK budget must not return 0 chunks when match exists")
        serialized_bytes = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        self.assertLessEqual(serialized_bytes, 2048)
        self.assertEqual(payload["budget_bytes_used"], serialized_bytes)

        # 2. install.py --python validation rejects invalid interpreter without modifying mcp-config.json
        mcp_cfg = self.root / "guard-mcp.json"
        mcp_cfg.write_text('{"mcpServers": {"keep": {"command": "node"}}}', encoding="utf-8")
        orig = mcp_cfg.read_text(encoding="utf-8")
        rc_py = install_mod.main([
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(self.root / "sk"),
            "--cache-dir", str(self.root / "ca"),
            "--python", str(self.root / "definitely-nonexistent-python"),
        ])
        self.assertNotEqual(rc_py, 0)
        self.assertEqual(mcp_cfg.read_text(encoding="utf-8"), orig)

        # 3. install.py concurrent modification guard aborts when file bytes change before os.replace
        with self.assertRaises(RuntimeError):
            install_mod._atomic_write_text(
                mcp_cfg,
                '{"mcpServers": {}}',
                expected_orig_bytes=b"stale-different-bytes",
            )
        self.assertEqual(mcp_cfg.read_text(encoding="utf-8"), orig)

        # 4. scripts/leak_audit.py MUST FAIL (never skip!) when .db / .db-wal / config.json / .env exist
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import leak_audit

        fake_repo = self.root / "audit_repo"
        fake_repo.mkdir()
        (fake_repo / "session-store.db").write_bytes(b"SQLite format 3\x00")
        (fake_repo / "raw_memory_index_v1.db-wal").write_bytes(b"wal")
        (fake_repo / "config.json").write_text("{}", encoding="utf-8")
        (fake_repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
        issues = leak_audit.audit(fake_repo, check_consistency=False)
        joined = "\n".join(issues)
        self.assertIn("session-store.db", joined)
        self.assertIn("raw_memory_index_v1.db-wal", joined)
        self.assertIn("config.json", joined)
        self.assertIn(".env", joined)

    def test_18_disappearing_default_config_inlock_cache_switch_and_real_git_audit(self) -> None:
        # 1. Disappearing active default config fails closed BOTH in-memory AND after process restart
        c = make_source_db(self.src_db)
        sid = "18181818-0000-0000-0000-000000000001"
        add_session(c, sid, summary="Default config test", updated="2026-11-28T01:00:00Z")
        add_turn(c, sid, 0, "Private endpoint on defpriv.invalid configured", "Done", "2026-11-28T01:00:00Z")
        c.close()

        def_cfg = self.root / "default_active_config.json"
        def_cfg.write_text(json.dumps({"extra_personal_domains": ["defpriv.invalid"]}), encoding="utf-8")

        with mock.patch.object(cfg_mod, "default_config_file_path", return_value=def_cfg):
            idx_running = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
            st, err = idx_running.stats(force_sync=True)
            self.assertFalse(err)
            self.assertEqual(st["status"], "ok")

            # Default config file disappears from disk
            def_cfg.unlink()

            # Running process MUST fail closed with status="config_error"
            for payload, is_err in (
                idx_running.recall("endpoint", days=0),
                idx_running.get_turn(sid, 0),
                idx_running.stats(force_sync=False),
            ):
                self.assertTrue(is_err)
                self.assertEqual(payload["status"], "config_error")
                self.assertEqual(payload.get("chunks", []), [])
                self.assertEqual(payload.get("turns", []), [])

            # Fresh restarted process MUST ALSO fail closed (persisted config_file_active=1 in index_meta!)
            idx_restarted = indexer.RawMemoryIndex(self.src_db, self.cache_dir)
            for payload, is_err in (
                idx_restarted.recall("endpoint", days=0),
                idx_restarted.get_turn(sid, 0),
                idx_restarted.stats(force_sync=False),
            ):
                self.assertTrue(is_err)
                self.assertEqual(payload["status"], "config_error")
                self.assertEqual(payload.get("chunks", []), [])
                self.assertEqual(payload.get("turns", []), [])

        # 2. In-lock cache_dir change rolls back old handle and retries cleanly on updated cache_path
        cache_old = self.root / "cache_old"
        cache_new = self.root / "cache_new"
        cfg_switch = self.root / "switch_cfg.json"
        cfg_switch.write_text(json.dumps({"cache_dir": str(cache_old)}), encoding="utf-8")

        with mock.patch.dict(os.environ, {"RAW_MEMORY_CONFIG": str(cfg_switch)}):
            idx_sw = indexer.RawMemoryIndex(source_db=self.src_db)
            orig_refresh = idx_sw.refresh_config
            switched = False

            def _flip_in_lock(*, initialize_cache: bool = True):
                nonlocal switched
                if not initialize_cache and not switched:
                    switched = True
                    cfg_switch.write_text(json.dumps({"cache_dir": str(cache_new)}), encoding="utf-8")
                return orig_refresh(initialize_cache=initialize_cache)

            with mock.patch.object(idx_sw, "refresh_config", side_effect=_flip_in_lock):
                st_sw = idx_sw.sync(force_sync=True)
            self.assertEqual(st_sw, "full_rebuild")
            self.assertEqual(idx_sw.cache_dir.resolve(), cache_new.resolve())
            self.assertTrue((cache_new / "raw_memory_index_v2.db").is_file())

        # 3. Real git repo audit catches `git add -f foo.sqlite3-wal` while allowing untracked gitignored local DB
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import leak_audit

        git_repo = self.root / "real_git_repo"
        git_repo.mkdir()
        subprocess.run(["git", "init"], cwd=str(git_repo), check=True, capture_output=True)
        (git_repo / ".gitignore").write_text("*.db\n*.sqlite*\n", encoding="utf-8")
        (git_repo / "foo.sqlite3-wal").write_bytes(b"wal-bytes")
        (git_repo / "ignored_local.db").write_bytes(b"local-db")
        subprocess.run(["git", "add", "-f", "foo.sqlite3-wal"], cwd=str(git_repo), check=True, capture_output=True)

        issues = leak_audit.audit(git_repo, check_consistency=False)
        joined = "\n".join(issues)
        self.assertIn("foo.sqlite3-wal", joined)
        self.assertNotIn("ignored_local.db", joined)

    def test_19_installer_v112_kernel_lock_dry_run_tools_and_bounded_backups(self) -> None:
        inst_dir = self.root / "v112_inst"
        inst_dir.mkdir()
        mcp_cfg = inst_dir / "mcp-config.json"
        skill_dir = inst_dir / "skills"
        cache_base = inst_dir / "cache"
        narrowed_tools = ["raw_memory_recall", "raw_memory_get_turn", "raw_memory_stats"]
        secret_val = "SyntheticDryRunSecret_987654321"
        secret_user = "synthsecretuser99"

        mcp_cfg.write_text(
            json.dumps({
                "mcpServers": {
                    "sibling-a": {"type": "http", "url": "https://example.com/mcp", "headers": {"Authorization": "Bearer SiblingSecret_111"}},
                    "raw-memory": {
                        "type": "local",
                        "command": "old-python",
                        "args": ["-u", "old-server.py"],
                        "env": {
                            "RAW_MEMORY_TEST_SECRET": secret_val,
                            "RAW_MEMORY_REDACT_USERS": secret_user,
                        },
                        "tools": narrowed_tools,
                    },
                }
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        orig_bytes = mcp_cfg.read_bytes()

        # 1. --dry-run MUST NOT echo secret env values or touch disk / create lock or backups
        proc_dry = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "install.py"),
                "--dry-run",
                "--no-skill",
                "--mcp-config", str(mcp_cfg),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_base / "c0"),
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc_dry.returncode, 0, f"stderr={proc_dry.stderr}")
        combined_dry = proc_dry.stdout + "\n" + proc_dry.stderr
        self.assertNotIn(secret_val, combined_dry)
        self.assertNotIn(secret_user, combined_dry)
        self.assertNotIn("SiblingSecret_111", combined_dry)
        self.assertIn("<redacted>", proc_dry.stdout)
        self.assertEqual(mcp_cfg.read_bytes(), orig_bytes)
        self.assertFalse(install_mod.canonical_kernel_lock_path(mcp_cfg).exists())
        self.assertEqual(list(inst_dir.glob("mcp-config.json.bak.*")), [])

        # 2. Live paused subprocess holding <target>.k.lock blocks install.py cleanly;
        #    proc.kill() auto-releases kernel lock immediately (zero 60s TTL wait)!
        lock_holder_code = (
            "import sys, time; from pathlib import Path; "
            f"sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "import install; "
            f"lk = install.OsFileLock(install.canonical_kernel_lock_path(Path({str(mcp_cfg)!r}))); "
            "lk.acquire(owner='test-holder', timeout_sec=1.0); "
            "print('LOCKED', flush=True); "
            "time.sleep(60)"
        )
        holder = subprocess.Popen(
            [sys.executable, "-c", lock_holder_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert holder.stdout is not None
            ready_line = holder.stdout.readline().strip()
            self.assertEqual(ready_line, "LOCKED")

            # While live holder holds .k.lock, install.py MUST fail closed and leave mcp_cfg untouched
            proc_blocked = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "install.py"),
                    "--no-skill",
                    "--lock-timeout", "0.2",
                    "--mcp-config", str(mcp_cfg),
                    "--skill-dir", str(skill_dir),
                    "--cache-dir", str(cache_base / "c0"),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc_blocked.returncode, 0)
            self.assertIn("kernel lock", proc_blocked.stderr.lower())
            self.assertEqual(mcp_cfg.read_bytes(), orig_bytes)
        finally:
            holder.kill()
            holder.wait(timeout=10)
            if holder.stdout is not None:
                holder.stdout.close()
            if holder.stderr is not None:
                holder.stderr.close()

        # Immediately after proc.kill(), install.py acquires .k.lock cleanly with ZERO 60s wait
        # AND preserves narrowed tools allowlist, sibling server, and custom env vars!
        t0 = time.perf_counter()
        rc_ok = install_mod.main([
            "--no-skill",
            "--lock-timeout", "1.0",
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_base / "c1"),
            "--sources", "copilot-cli,opencode:auto",
        ])
        elapsed_after_kill = time.perf_counter() - t0
        self.assertEqual(rc_ok, 0)
        self.assertLess(elapsed_after_kill, 10.0)

        upgraded = json.loads(mcp_cfg.read_text(encoding="utf-8"))
        self.assertIn("sibling-a", upgraded["mcpServers"])
        self.assertEqual(upgraded["mcpServers"]["sibling-a"]["headers"]["Authorization"], "Bearer SiblingSecret_111")
        rm_entry = upgraded["mcpServers"]["raw-memory"]
        self.assertEqual(rm_entry["tools"], narrowed_tools)
        self.assertEqual(rm_entry["env"]["RAW_MEMORY_TEST_SECRET"], secret_val)
        self.assertEqual(rm_entry["env"]["RAW_MEMORY_REDACT_USERS"], secret_user)
        self.assertEqual(rm_entry["env"]["RAW_MEMORY_SOURCES"], "copilot-cli,opencode:auto")

        # 3. Legacy mcp-config.json.lock fails closed WITHOUT deleting the legacy lock file
        legacy_lock = install_mod.legacy_lock_path(mcp_cfg)
        legacy_lock.write_text("99999\n", encoding="utf-8")
        before_legacy = mcp_cfg.read_bytes()
        rc_leg = install_mod.main([
            "--no-skill",
            "--lock-timeout", "0.5",
            "--mcp-config", str(mcp_cfg),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_base / "c_leg"),
        ])
        self.assertNotEqual(rc_leg, 0)
        self.assertTrue(legacy_lock.exists(), "Legacy lock file must never be deleted by install.py")
        self.assertEqual(mcp_cfg.read_bytes(), before_legacy)
        legacy_lock.unlink()

        # 4. Bounded backup retention (<= 3), abandoned .tmp cleanup, and owner-only ACL verification
        orphan_tmp = inst_dir / ".mcp-config.json.99999.deadbeef.tmp"
        orphan_tmp.write_text("abandoned", encoding="utf-8")
        for step in range(2, 6):
            rc_step = install_mod.main([
                "--no-skill",
                "--mcp-config", str(mcp_cfg),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_base / f"c{step}"),
            ])
            self.assertEqual(rc_step, 0)

        self.assertFalse(orphan_tmp.exists(), "Abandoned .tmp staging file should be cleaned under kernel lock")
        baks = sorted(inst_dir.glob("mcp-config.json.bak.*"))
        self.assertEqual(len(baks), install_mod.MAX_RETAINED_BACKUPS)

        # Verify owner-only permissions on replaced mcp-config.json and every retained backup
        for target_file in [mcp_cfg, *baks]:
            if os.name != "nt":
                mode = target_file.stat().st_mode & 0o777
                self.assertEqual(mode & 0o077, 0, f"Non-owner POSIX bits on {target_file.name}: {oct(mode)}")
            else:
                sid = install_mod._current_windows_user_sid()
                self.assertIsNotNone(sid)
                sddl_file = inst_dir / f".sddl_{target_file.name}.txt"
                p_acl = subprocess.run(
                    ["icacls", str(target_file), "/save", str(sddl_file)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p_acl.returncode, 0)
                sddl_lines = [ln.strip() for ln in sddl_file.read_bytes().decode("utf-16").splitlines() if ln.strip()]
                sddl_file.unlink(missing_ok=True)
                sddl = sddl_lines[-1]
                self.assertIn("D:P", sddl)
                aces = re.findall(r"\([^)]*\)", sddl)
                self.assertEqual(len(aces), 1, f"Expected strictly 1 owner-only ACE, got {aces} in {sddl}")
                # Windows SDDL canonicalizes RID-500 (built-in local admin, e.g. GitHub windows-latest runneradmin) as 'LA'
                allowed_trustees = {sid, "LA"} if sid.endswith("-500") else {sid}
                for ace in aces:
                    self.assertIn(ace.strip("()").split(";")[-1], allowed_trustees)

    def test_20_installer_v112_r2_tools_noclobber_symlink_brackets_and_errors(self) -> None:
        base = self.root / "v112_r2"
        base.mkdir()
        skill_dir = base / "skills"
        cache_dir = base / "cache"

        # 1a. Explicit empty tools: [] MUST be preserved verbatim (NEVER widened to ["*"])
        mcp_empty = base / "mcp-empty-tools.json"
        mcp_empty.write_text(
            json.dumps({
                "mcpServers": {
                    "raw-memory": {
                        "type": "local",
                        "command": "old-py",
                        "args": ["-u", "old.py"],
                        "env": {},
                        "tools": [],
                    }
                }
            }),
            encoding="utf-8",
        )
        rc_empty = install_mod.main([
            "--no-skill",
            "--mcp-config", str(mcp_empty),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
        ])
        self.assertEqual(rc_empty, 0)
        self.assertEqual(json.loads(mcp_empty.read_text(encoding="utf-8"))["mcpServers"]["raw-memory"]["tools"], [])

        # 1b. Malformed tools (non-list OR list with None/empty string) MUST fail closed leaving file untouched
        for bad_tools in ("not-a-list", ["raw_memory_stats", None], ["raw_memory_stats", ""]):
            mcp_bad = base / "mcp-bad-tools.json"
            mcp_bad.write_text(
                json.dumps({
                    "mcpServers": {
                        "raw-memory": {
                            "type": "local",
                            "command": "old-py",
                            "args": ["-u", "old.py"],
                            "tools": bad_tools,
                        }
                    }
                }),
                encoding="utf-8",
            )
            orig_bad = mcp_bad.read_bytes()
            rc_bad = install_mod.main([
                "--no-skill",
                "--mcp-config", str(mcp_bad),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir),
            ])
            self.assertNotEqual(rc_bad, 0)
            self.assertEqual(mcp_bad.read_bytes(), orig_bad)

        # 2. First-install no-clobber (expect_absent=True) & pre-commit legacy lock recheck
        mcp_first = base / "mcp-first.json"
        mcp_first.write_text('{"mcpServers": {"raced-sibling": {"command": "echo"}}}\n', encoding="utf-8")
        raced_orig = mcp_first.read_bytes()
        with self.assertRaises(RuntimeError):
            install_mod._atomic_write_text(
                mcp_first,
                '{"mcpServers": {"clobbered": {}}}\n',
                expect_absent=True,
                private_mode=True,
            )
        self.assertEqual(mcp_first.read_bytes(), raced_orig)

        leg_recheck = install_mod.legacy_lock_path(mcp_first)
        leg_recheck.write_text("12345\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            install_mod._atomic_write_text(
                mcp_first,
                '{"mcpServers": {"clobbered": {}}}\n',
                expected_orig_bytes=raced_orig,
                check_legacy_lock=leg_recheck,
                private_mode=True,
            )
        self.assertEqual(mcp_first.read_bytes(), raced_orig)
        leg_recheck.unlink()

        # 3a. Hard-linked .k.lock MUST be rejected BEFORE truncating or modifying victim file!
        hl_dir = base / "hardlink_test"
        hl_dir.mkdir()
        victim = hl_dir / "victim.txt"
        victim.write_text("DO_NOT_TRUNCATE_VICTIM_CONTENT\n", encoding="utf-8")
        mcp_hl = hl_dir / "mcp-config.json"
        mcp_hl.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        k_lock_hl = install_mod.canonical_kernel_lock_path(mcp_hl)
        os.link(str(victim), str(k_lock_hl))
        rc_hl = install_mod.main([
            "--no-skill",
            "--lock-timeout", "0.2",
            "--mcp-config", str(mcp_hl),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir),
        ])
        self.assertNotEqual(rc_hl, 0)
        self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_TRUNCATE_VICTIM_CONTENT\n")

        # 3b. Symlink / reparse-point .k.lock MUST be rejected before opening/writing!
        sym_dir = base / "symlink_test"
        sym_dir.mkdir()
        sym_victim = sym_dir / "sym_victim.txt"
        sym_victim.write_text("SYM_VICTIM_INTACT\n", encoding="utf-8")
        mcp_sym = sym_dir / "mcp-config.json"
        mcp_sym.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        k_lock_sym = install_mod.canonical_kernel_lock_path(mcp_sym)
        if os.name != "nt":
            os.symlink(str(sym_victim), str(k_lock_sym))
            rc_sym = install_mod.main([
                "--no-skill",
                "--lock-timeout", "0.2",
                "--mcp-config", str(mcp_sym),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir),
            ])
            self.assertNotEqual(rc_sym, 0)
            self.assertEqual(sym_victim.read_text(encoding="utf-8"), "SYM_VICTIM_INTACT\n")
        else:
            # Verify Windows reparse-point guard directly via GetFileAttributesW mock (works without SeCreateSymbolicLinkPrivilege)
            with mock.patch.object(
                install_mod._kernel32,
                "GetFileAttributesW",
                return_value=install_mod._FILE_ATTRIBUTE_REPARSE_POINT,
            ):
                with self.assertRaises(RuntimeError):
                    install_mod.OsFileLock(k_lock_sym).try_acquire("test")

        # 4. Bracketed filename `mcp-config[1].json` literal backup pruning + prune on failed replace + no-op ACL enforcement
        br_dir = base / "brackets_test"
        br_dir.mkdir()
        mcp_br = br_dir / "mcp-config[1].json"
        mcp_br.write_text('{"mcpServers": {"sib": {"command": "echo"}}}\n', encoding="utf-8")
        non_bak = br_dir / "mcp-config[1].json.bak.keepmanual"
        non_bak.write_text("manual-note", encoding="utf-8")
        for i in range(5):
            rc_i = install_mod.main([
                "--no-skill",
                "--mcp-config", str(mcp_br),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir / f"b{i}"),
            ])
            self.assertEqual(rc_i, 0)
        baks_br = install_mod._iter_install_backups(mcp_br)
        self.assertEqual(len(baks_br), install_mod.MAX_RETAINED_BACKUPS)
        self.assertTrue(non_bak.exists(), "Non-timestamp backup file must not be touched")

        # Failed replace after backup creation still prunes excess backups in finally while keeping new backup
        with mock.patch.object(install_mod, "_atomic_write_text", side_effect=RuntimeError("simulated replace crash")):
            rc_fail = install_mod.main([
                "--no-skill",
                "--mcp-config", str(mcp_br),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir / "b_crash"),
            ])
        self.assertNotEqual(rc_fail, 0)
        self.assertEqual(len(install_mod._iter_install_backups(mcp_br)), install_mod.MAX_RETAINED_BACKUPS)

        # Unchanged no-op upgrade still enforces owner-only ACL on existing target
        rc_noop = install_mod.main([
            "--no-skill",
            "--mcp-config", str(mcp_br),
            "--skill-dir", str(skill_dir),
            "--cache-dir", str(cache_dir / "b4"),
        ])
        self.assertEqual(rc_noop, 0)

        # 5. Sanitized --sources and --python failure errors MUST NOT echo raw rejected values!
        secret_src_canary = "SecretBadSourceToken_XYZ_4242"
        proc_bad_src = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "install.py"),
                "--no-skill",
                "--sources", secret_src_canary,
                "--mcp-config", str(mcp_br),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(proc_bad_src.returncode, 0)
        self.assertNotIn(secret_src_canary, proc_bad_src.stdout + proc_bad_src.stderr)

        secret_py_canary = str(base / "SecretPythonPath_XYZ_9191")
        proc_bad_py = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "install.py"),
                "--no-skill",
                "--python", secret_py_canary,
                "--mcp-config", str(mcp_br),
                "--skill-dir", str(skill_dir),
                "--cache-dir", str(cache_dir),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(proc_bad_py.returncode, 0)
        self.assertNotIn("SecretPythonPath_XYZ_9191", proc_bad_py.stdout + proc_bad_py.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
