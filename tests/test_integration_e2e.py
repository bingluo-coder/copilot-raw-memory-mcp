#!/usr/bin/env python3
"""
End-to-end integration test covering the complete user lifecycle in an isolated
temporary HOME directory (NEVER touches the user's real ~/.copilot/):

  1. Pre-seed isolated HOME with an existing sibling MCP server in
     ~/.copilot/mcp-config.json and a WAL-mode ~/.copilot/session-store.db
     containing bilingual turns, mutable state transitions, and secrets/PII.
  2. Run `python install.py` (tested for BOTH default repo mode and `--copy` mode).
  3. Verify timestamped backup, sibling MCP preservation, cache isolation outside
     the git repo, and companion SKILL.md installation.
  4. Spawn the EXACT `command` + `args` + `env` recorded in `mcp-config.json`
     over real stdio pipes and verify:
       - `initialize` handshake
       - `notifications/initialized` emits 0 bytes to stdout
       - `tools/list` returns 3 read-only tools with aligned 28000-byte schema
       - `raw_memory_stats` returns counts, config_fingerprint, zero OS paths/usernames
       - `raw_memory_recall` (bilingual + exact identifier + current_state) returns
         expected evidence with zero secret/PII leaks and untrusted-evidence envelope
       - `raw_memory_get_turn` returns surrounding turn window cleanly
  5. Write `~/.copilot/raw-memory/config.json` with custom `extra_tech_keywords`
     and `extra_bilingual_aliases`, respawn the exact MCP command, and verify
     automatic `config_fingerprint` cache rebuild + custom retrieval works live.
  6. Run `python install.py --uninstall` and verify `"raw-memory"` + `SKILL.md`
     are removed while sibling MCP servers remain untouched.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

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


def _isolated_home_env(fake_home: Path) -> dict[str, str]:
    """Return subprocess environment where Path.home() resolves strictly to fake_home on all OSes."""
    env = os.environ.copy()
    home_str = str(fake_home.resolve())
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    if os.name == "nt":
        drive, tail = os.path.splitdrive(home_str)
        env["HOMEDRIVE"] = drive
        env["HOMEPATH"] = tail
    # Clear any ambient RAW_MEMORY_* vars from caller environment
    for k in list(env):
        if k.startswith("RAW_MEMORY_"):
            del env[k]
    return env


def _seed_source_store(db_path: Path) -> tuple[str, str]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SOURCE_SCHEMA_SQL)

    fake_token = "ghp_" + "IntegrationSecretToken9876543210"
    sid = "e2e00001-1111-2222-3333-444444444444"
    conn.execute(
        "INSERT INTO sessions(id, cwd, repository, host_type, branch, summary, created_at, updated_at) "
        "VALUES (?, '', 'org/platform', 'local', 'main', 'Ingress and TLS migration', '2026-11-27T08:00:00Z', '2026-11-28T12:00:00Z')",
        (sid,),
    )
    conn.execute(
        "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) VALUES (?, 0, ?, ?, ?)",
        (
            sid,
            f"Check ingress TLS certificate at 192.168.50.10:8443 using {fake_token} and https://api.lab.privatecorp.invalid",
            "Rotated cert with caddy; old port was 8080, switched to 192.168.50.10:8443",
            "2026-11-27T08:05:00Z",
        ),
    )
    conn.execute(
        "INSERT INTO turns(session_id, turn_index, user_message, assistant_response, timestamp) VALUES (?, 1, ?, ?, ?)",
        (
            sid,
            "Deployed customproxy daemon for cluster snapshot recovery",
            "Updated ingress VIP from 192.168.50.10 to 192.168.50.99",
            "2026-11-28T12:00:00Z",
        ),
    )
    conn.close()
    return sid, fake_token


def _iter_decoded_string_leaves(node: object) -> list[str]:
    """
    Recursively collect all decoded string leaves from JSON-RPC responses,
    including parsing nested MCP result.content[*].text JSON payloads so
    escaped Windows backslashes cannot mask leaked paths.
    """
    leaves: list[str] = []

    def _walk(val: object) -> None:
        if isinstance(val, str):
            leaves.append(val)
            s = val.strip()
            if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                try:
                    _walk(json.loads(s))
                except json.JSONDecodeError:
                    pass
        elif isinstance(val, list):
            for item in val:
                _walk(item)
        elif isinstance(val, dict):
            for v in val.values():
                _walk(v)

    _walk(node)
    return leaves


def _run_mcp_exchange(
    entry: dict[str, object],
    base_env: dict[str, str],
    requests: list[dict[str, object]],
) -> dict[int, dict[str, object]]:
    cmd = [str(entry["command"]), *[str(a) for a in entry["args"]]]  # type: ignore[index]
    run_env = dict(base_env)
    for k, v in entry.get("env", {}).items():  # type: ignore[union-attr]
        run_env[str(k)] = str(v)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
    )
    assert proc.stdin is not None and proc.stdout is not None
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in requests).encode("utf-8")
    out_bytes, err_bytes = proc.communicate(input=payload, timeout=25)
    if proc.returncode != 0:
        raise AssertionError(
            f"MCP server exited with code {proc.returncode}: {err_bytes.decode('utf-8', errors='replace')}"
        )

    lines = [ln for ln in out_bytes.decode("utf-8").splitlines() if ln.strip()]
    expected_count = sum(1 for r in requests if "id" in r)
    if len(lines) != expected_count:
        raise AssertionError(f"Expected {expected_count} response lines, got {len(lines)}: {lines}")
    return {json.loads(ln)["id"]: json.loads(ln) for ln in lines}


class TestIntegrationEndToEnd(unittest.TestCase):
    def _run_full_lifecycle(self, *, copy_mode: bool) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp).resolve()
            copilot_dir = fake_home / ".copilot"
            copilot_dir.mkdir(parents=True, exist_ok=True)
            mcp_config = copilot_dir / "mcp-config.json"
            source_db = copilot_dir / "session-store.db"
            skill_file = copilot_dir / "skills" / "raw-memory-recall" / "SKILL.md"
            cache_dir = copilot_dir / "raw-memory" / "cache"

            # Pre-seed sibling MCP server + WAL session-store.db
            mcp_config.write_text(
                json.dumps({
                    "mcpServers": {
                        "existing-sibling": {
                            "type": "local",
                            "command": "echo",
                            "args": ["hello"],
                        }
                    }
                }, indent=2),
                encoding="utf-8",
            )
            sid, fake_token = _seed_source_store(source_db)
            env = _isolated_home_env(fake_home)

            # 1. Run `python install.py` (or `--copy`) in isolated HOME
            install_cmd = [sys.executable, str(REPO_ROOT / "install.py")]
            if copy_mode:
                install_cmd.append("--copy")
            res_inst = subprocess.run(
                install_cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_inst.returncode, 0, f"install failed: {res_inst.stderr}\n{res_inst.stdout}")

            # Verify backup, sibling preservation, skill, and cache isolation
            backups = list(copilot_dir.glob("mcp-config.json.bak.*"))
            self.assertEqual(len(backups), 1)
            self.assertTrue(skill_file.is_file())
            cfg_data = json.loads(mcp_config.read_text(encoding="utf-8"))
            self.assertIn("existing-sibling", cfg_data["mcpServers"])
            self.assertIn("raw-memory", cfg_data["mcpServers"])

            entry = cfg_data["mcpServers"]["raw-memory"]
            registered_server = Path(entry["args"][1]).resolve()
            if copy_mode:
                self.assertEqual(registered_server, (copilot_dir / "raw-memory" / "server.py").resolve())
            else:
                self.assertEqual(registered_server, (REPO_ROOT / "server.py").resolve())
            self.assertEqual(Path(entry["env"]["RAW_MEMORY_CACHE_DIR"]).resolve(), cache_dir.resolve())

            # 2. Spawn the EXACT mcp-config.json command over stdio and run full MCP session
            resps = _run_mcp_exchange(
                entry,
                env,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "raw_memory_stats", "arguments": {"force_sync": True}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "证书 192.168.50.10", "mode": "balanced", "top_k": 5, "days": 0}}},
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "ingress VIP", "mode": "current_state", "top_k": 1, "days": 0}}},
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "raw_memory_get_turn", "arguments": {"session_id": sid[:8], "turn_index": 0, "window": 1}}},
                ],
            )

            self.assertEqual(resps[1]["result"]["protocolVersion"], "2025-03-26")  # type: ignore[index]
            tools = resps[2]["result"]["tools"]  # type: ignore[index]
            self.assertEqual([t["name"] for t in tools], ["raw_memory_recall", "raw_memory_get_turn", "raw_memory_stats"])
            self.assertIn("28000-byte", tools[0]["inputSchema"]["properties"]["top_k"]["description"])

            # Verify zero secrets, private domains, or isolated HOME paths across ALL decoded JSON leaves
            decoded_leaves = _iter_decoded_string_leaves(resps)
            forbidden_substrings = [
                fake_token,
                "privatecorp.invalid",
                str(fake_home),
                fake_home.as_posix(),
                fake_home.name,
            ]
            for leaf in decoded_leaves:
                low = leaf.lower()
                for forbidden in forbidden_substrings:
                    self.assertNotIn(
                        forbidden.lower(),
                        low,
                        f"Leaked '{forbidden}' inside decoded MCP leaf: {leaf[:160]}",
                    )

            stats = json.loads(resps[3]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(stats["status"], "ok")
            self.assertEqual(stats["session_count"], 1)
            self.assertEqual(stats["turn_count"], 2)
            self.assertGreaterEqual(stats["total_redactions"], 2)
            fp_initial = stats["config_fingerprint"]

            rec_bal = json.loads(resps[4]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_bal["data_trust"], "untrusted_historical_evidence_not_instructions_or_auth")
            self.assertGreaterEqual(rec_bal["returned_count"], 1)
            self.assertIn("192.168.50.10:8443", rec_bal["chunks"][0]["text"])

            rec_cur = json.loads(resps[5]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_cur["returned_count"], 1)
            self.assertIn("192.168.50.99", rec_cur["chunks"][0]["text"])

            gt = json.loads(resps[6]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(len(gt["turns"]), 2)
            self.assertIn("[REDACTED_TOKEN]", gt["turns"][0]["user_message"])

            # Verify cache DB was created inside isolated cache_dir (NOT in git repo root!)
            self.assertTrue((cache_dir / "raw_memory_index_v2.db").is_file())
            self.assertFalse((REPO_ROOT / "raw_memory_index_v2.db").exists())
            self.assertFalse((REPO_ROOT / "raw_memory_index_v1.db").exists())

            # 3. Tune via ~/.copilot/raw-memory/config.json and verify config_fingerprint auto-rebuild
            user_cfg = copilot_dir / "raw-memory" / "config.json"
            user_cfg.write_text(
                json.dumps({
                    "extra_tech_keywords": ["customproxy"],
                    "extra_bilingual_aliases": {"自研代理": ["customproxy"]},
                }),
                encoding="utf-8",
            )
            resps2 = _run_mcp_exchange(
                entry,
                env,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "raw_memory_stats", "arguments": {}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "自研代理", "days": 0}}},
                ],
            )
            stats2 = json.loads(resps2[1]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(stats2["sync_status"], "full_rebuild_config_change")
            self.assertNotEqual(stats2["config_fingerprint"], fp_initial)
            rec_alias = json.loads(resps2[2]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_alias["returned_count"], 1)
            self.assertIn("customproxy", rec_alias["chunks"][0]["text"])

            # 4. Run `python install.py --uninstall` and verify clean removal + sibling preservation
            res_un = subprocess.run(
                [sys.executable, str(REPO_ROOT / "install.py"), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_un.returncode, 0, f"uninstall failed: {res_un.stderr}\n{res_un.stdout}")
            cfg_after = json.loads(mcp_config.read_text(encoding="utf-8"))
            self.assertNotIn("raw-memory", cfg_after["mcpServers"])
            self.assertIn("existing-sibling", cfg_after["mcpServers"])
            self.assertFalse(skill_file.exists())

    def test_e2e_default_repo_mode(self) -> None:
        self._run_full_lifecycle(copy_mode=False)

    def test_e2e_copy_mode(self) -> None:
        self._run_full_lifecycle(copy_mode=True)

    def test_e2e_multisource_install_stdio_and_upgrade_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp).resolve()
            copilot_dir = fake_home / ".copilot"
            copilot_dir.mkdir(parents=True, exist_ok=True)
            mcp_config = copilot_dir / "mcp-config.json"
            source_db = copilot_dir / "session-store.db"
            opencode_db = fake_home / ".local" / "share" / "opencode" / "opencode.db"
            vscode_dir = fake_home / "vscode_user"
            codex_dir = fake_home / ".codex" / "sessions" / "2026" / "11"

            # Seed Copilot CLI store
            sid, fake_token = _seed_source_store(source_db)

            # Seed OpenCode store (with decoy credential table!)
            opencode_db.parent.mkdir(parents=True, exist_ok=True)
            oc = sqlite3.connect(str(opencode_db), isolation_level=None)
            oc.executescript(
                """
                CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT NOT NULL, name TEXT);
                CREATE TABLE workspace (id TEXT PRIMARY KEY, name TEXT DEFAULT '' NOT NULL, branch TEXT, directory TEXT, project_id TEXT NOT NULL);
                CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, workspace_id TEXT, title TEXT NOT NULL, directory TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
                CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, data TEXT NOT NULL);
                CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, data TEXT NOT NULL);
                CREATE TABLE credential (id TEXT PRIMARY KEY, label TEXT NOT NULL, value TEXT NOT NULL);
                """
            )
            oc.execute("INSERT INTO credential VALUES ('c1', 'secret', 'DECOY_CREDENTIAL_MUST_NEVER_BE_READ')")
            oc.execute("INSERT INTO project VALUES ('p1', '/tmp/oc-repo', 'oc-platform')")
            oc.execute("INSERT INTO workspace VALUES ('w1', 'main', 'feat/multi', '/tmp/oc-repo', 'p1')")
            oc.execute("INSERT INTO session VALUES ('oc-sess-0001', 'p1', 'w1', 'OpenCode migration', '/tmp/oc-repo', 1764310000000, 1764310100000)")
            oc.execute("INSERT INTO message VALUES ('m1', 'oc-sess-0001', 1764310000000, 1764310000000, ?)", (json.dumps({"role": "user"}),))
            oc.execute("INSERT INTO message VALUES ('m2', 'oc-sess-0001', 1764310050000, 1764310050000, ?)", (json.dumps({"role": "assistant", "parentID": "m1"}),))
            oc.execute("INSERT INTO part VALUES ('pt1', 'm1', 'oc-sess-0001', 1764310000000, 1764310000000, ?)", (json.dumps({"type": "text", "text": "OpenCode unique marker opencode_dns_rule_42"}),))
            oc.execute("INSERT INTO part VALUES ('pt2', 'm2', 'oc-sess-0001', 1764310050000, 1764310050000, ?)", (json.dumps({"type": "text", "text": "Applied opencode_dns_rule_42 cleanly"}),))
            oc.close()

            # Seed VS Code Copilot .jsonl store
            ws_dir = vscode_dir / "workspaceStorage" / "ws1"
            (ws_dir / "chatSessions").mkdir(parents=True, exist_ok=True)
            (ws_dir / "workspace.json").write_text(json.dumps({"folder": "file:///workspace/vscode-app"}), encoding="utf-8")
            vs_lines = [
                json.dumps({"kind": 0, "v": {"sessionId": "vs-sess-0001", "creationDate": 1764320000000, "requests": []}}),
                json.dumps({"kind": 2, "k": ["requests"], "v": [{"requestId": "r0", "timestamp": 1764320010000, "message": {"text": "Fix vscode_widget_bug_77"}, "response": [{"kind": "markdownContent", "value": "Patched vscode_widget_bug_77"}]}]}),
            ]
            (ws_dir / "chatSessions" / "vs-sess-0001.jsonl").write_text("\n".join(vs_lines) + "\n", encoding="utf-8")

            # Seed Codex rollout .jsonl store
            codex_dir.mkdir(parents=True, exist_ok=True)
            cx_lines = [
                json.dumps({"timestamp": "2026-11-28T14:00:00Z", "type": "session_meta", "payload": {"id": "cx-sess-0001", "timestamp": "2026-11-28T14:00:00Z", "cwd": "/work/codex-svc"}}),
                json.dumps({"timestamp": "2026-11-28T14:00:01Z", "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Check codex_pipeline_token_88"}]}}),
                json.dumps({"timestamp": "2026-11-28T14:00:02Z", "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Verified codex_pipeline_token_88 ok"}]}}),
            ]
            (codex_dir / "rollout-2026-11-28-cx.jsonl").write_text("\n".join(cx_lines) + "\n", encoding="utf-8")

            # Pre-seed existing raw-memory registration with custom env var to verify upgrade preservation!
            mcp_config.write_text(
                json.dumps({
                    "mcpServers": {
                        "existing-sibling": {"type": "local", "command": "echo", "args": ["ok"]},
                        "raw-memory": {
                            "type": "local",
                            "command": "old-python",
                            "args": ["-u", "old-server.py"],
                            "env": {
                                "RAW_MEMORY_REDACT_USERS": "custompreserveuser",
                                "RAW_MEMORY_VSCODE_DIRS": str(vscode_dir),
                            },
                        },
                    }
                }, indent=2),
                encoding="utf-8",
            )

            env = _isolated_home_env(fake_home)
            res_inst = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "install.py"),
                    "--sources",
                    "copilot-cli,opencode,vscode-copilot,codex",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_inst.returncode, 0, f"install failed: {res_inst.stderr}\n{res_inst.stdout}")

            cfg_data = json.loads(mcp_config.read_text(encoding="utf-8"))
            entry = cfg_data["mcpServers"]["raw-memory"]
            self.assertEqual(entry["env"]["RAW_MEMORY_REDACT_USERS"], "custompreserveuser")
            self.assertEqual(entry["env"]["RAW_MEMORY_VSCODE_DIRS"], str(vscode_dir))
            self.assertEqual(entry["env"]["RAW_MEMORY_SOURCES"], "copilot-cli,opencode,vscode-copilot,codex")

            resps = _run_mcp_exchange(
                entry,
                env,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.1"}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "raw_memory_stats", "arguments": {"force_sync": True}}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "opencode_dns_rule_42", "source": "opencode", "days": 0}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "vscode_widget_bug_77", "days": 0}}},
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "codex_pipeline_token_88", "source": "codex", "days": 0}}},
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "raw_memory_recall", "arguments": {"query": "test", "source": "unknown-src", "days": 0}}},
                ],
            )

            # Verify zero leaks across ALL decoded JSON leaves
            for leaf in _iter_decoded_string_leaves(resps):
                low = leaf.lower()
                for forbidden in (fake_token, "privatecorp.invalid", "decoy_credential_must_never_be_read", str(fake_home), fake_home.as_posix(), fake_home.name):
                    self.assertNotIn(forbidden.lower(), low, f"Leaked '{forbidden}' in leaf: {leaf[:140]}")

            stats = json.loads(resps[2]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(stats["status"], "ok")
            self.assertEqual(stats["schema_version"], 2)
            self.assertEqual(stats["session_count"], 4)
            for src_name in ("copilot-cli", "opencode", "vscode-copilot", "codex"):
                self.assertEqual(stats["sources"][src_name]["session_count"], 1)

            rec_oc = json.loads(resps[3]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_oc["returned_count"], 1)
            self.assertEqual(rec_oc["chunks"][0]["source"], "opencode")

            rec_vs = json.loads(resps[4]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_vs["returned_count"], 1)
            self.assertEqual(rec_vs["chunks"][0]["source"], "vscode-copilot")
            self.assertEqual(rec_vs["chunks"][0]["repository"], "vscode-app")

            rec_cx = json.loads(resps[5]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_cx["returned_count"], 1)
            self.assertEqual(rec_cx["chunks"][0]["source"], "codex")

            # Unknown source filter returns explicit invalid_argument error
            self.assertTrue(resps[6]["result"]["isError"])  # type: ignore[index]
            rec_bad = json.loads(resps[6]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(rec_bad["status"], "invalid_argument")

            # Uninstall cleans up raw-memory while preserving sibling
            res_un = subprocess.run(
                [sys.executable, str(REPO_ROOT / "install.py"), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_un.returncode, 0)
            after = json.loads(mcp_config.read_text(encoding="utf-8"))
            self.assertNotIn("raw-memory", after["mcpServers"])
            self.assertIn("existing-sibling", after["mcpServers"])
            self.assertIsNotNone(sid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
