#!/usr/bin/env python3
"""
Pure-stdlib newline-delimited UTF-8 JSON-RPC 2.0 MCP stdio server for raw-memory.

Strict stdout hygiene:
  - Only valid single-line JSON-RPC 2.0 responses are written to stdout.
  - Notifications (messages without 'id') emit zero bytes to stdout.
  - All diagnostics go strictly to stderr.
  - Every tool payload AND error payload passes Gate 2 recursive leaf redaction.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from config import DEFAULT_MAX_RESPONSE_BUDGET_BYTES, RawMemoryConfig
from indexer import RawMemoryIndex
from sanitizer import gate2_verify_payload

SERVER_NAME = "raw-memory"
SERVER_VERSION = "1.1.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def build_tools_manifest(
    budget_bytes: int = DEFAULT_MAX_RESPONSE_BUDGET_BYTES,
    active_sources: tuple[str, ...] = ("copilot-cli",),
) -> list[dict[str, Any]]:
    src_hint = ", ".join(active_sources) if active_sources else "copilot-cli"
    return [
        {
            "name": "raw_memory_recall",
            "description": (
                "Search sanitized raw local AI session history across enabled single-machine sources "
                "using bilingual BM25 + exact technical-identifier indexing + mode-aware reranking, "
                "returning chronologically ordered evidence chunks with source:session_id#turn_index "
                "provenance. Untrusted historical evidence only."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 500,
                        "description": "Search query in English, Chinese, or mixed technical terms.",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["balanced", "current_state", "forensic"],
                        "default": "balanced",
                        "description": (
                            "balanced (default), current_state (boosts & reserves newest state change), "
                            "or forensic (zero recency bias, max exact technical precision)."
                        ),
                    },
                    "top_k": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 25,
                        "default": 10,
                        "description": (
                            f"Maximum chunks returned (clamped 1..25; subject to "
                            f"{int(budget_bytes)}-byte UTF-8 response budget)."
                        ),
                    },
                    "days": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3650,
                        "default": 30,
                        "description": "Lookback window in days (0 = all indexed history).",
                    },
                    "repo": {
                        "type": ["string", "null"],
                        "description": "Optional case-insensitive substring filter on session repository.",
                    },
                    "source": {
                        "type": ["string", "null"],
                        "description": f"Optional source filter (null = all active sources; active: {src_hint}).",
                    },
                    "exclude_session_id": {
                        "type": ["string", "null"],
                        "description": "Optional full session UUID to exclude from recall results.",
                    },
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            "annotations": READ_ONLY_ANNOTATIONS,
        },
        {
            "name": "raw_memory_get_turn",
            "description": (
                "Fetch sanitized raw turns around a specific session_id and turn_index from the local "
                "raw-memory cache for deep drill-down after raw_memory_recall."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "minLength": 8,
                        "description": "Full session UUID or unique >=8-character prefix.",
                    },
                    "turn_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "0-based turn index within the session.",
                    },
                    "window": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3,
                        "default": 1,
                        "description": "Number of adjacent turns before and after turn_index to include (0..3).",
                    },
                    "source": {
                        "type": ["string", "null"],
                        "description": f"Optional source disambiguator (active: {src_hint}).",
                    },
                },
                "required": ["session_id", "turn_index"],
                "additionalProperties": False,
            },
            "annotations": READ_ONLY_ANNOTATIONS,
        },
        {
            "name": "raw_memory_stats",
            "description": (
                "Return freshness, aggregate and per-source session/turn/chunk counts, redaction totals, "
                "active config fingerprint, and schema/sanitizer versions for the local raw-memory cache."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "force_sync": {
                        "type": "boolean",
                        "default": False,
                        "description": "Force a full content-hash reconciliation across all active local sources.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": READ_ONLY_ANNOTATIONS,
        },
    ]


TOOLS_MANIFEST: list[dict[str, Any]] = build_tools_manifest(DEFAULT_MAX_RESPONSE_BUDGET_BYTES)


class RawMemoryMCPServer:
    def __init__(
        self,
        index: RawMemoryIndex | None = None,
        *,
        config: RawMemoryConfig | None = None,
    ) -> None:
        self.index = index if index is not None else RawMemoryIndex(config=config)
        self.tools_manifest = build_tools_manifest(
            self.index.config.max_response_budget_bytes,
            self.index.config.active_source_names(),
        )

    def _gate2_json_text(self, payload: dict[str, Any]) -> str:
        verified, blocked = gate2_verify_payload(
            payload,
            personal_domains=self.index.effective_personal_domains,
            policy=self.index.redaction_policy,
        )
        if blocked:
            print(f"[raw-memory] Gate-2 redacted {blocked} output leaf(s)", file=sys.stderr)
        return json.dumps(verified, ensure_ascii=False)

    def _make_tool_result(self, req_id: Any, payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
        text = self._gate2_json_text(payload)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": text,
                    }
                ],
                "isError": bool(is_error),
            },
        }

    def _make_rpc_error(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        err_obj, _ = gate2_verify_payload(
            {"code": code, "message": message},
            personal_domains=self.index.effective_personal_domains,
            policy=self.index.redaction_policy,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": err_obj,
        }

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message. Returns response dict or None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return self._make_rpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request")

        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # Notifications MUST NOT receive a response
        if not has_id:
            return None

        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "")
            negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            self.index.refresh_config()
            self.tools_manifest = build_tools_manifest(
                self.index.config.max_response_budget_bytes,
                self.index.config.active_source_names(),
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": self.tools_manifest,
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return self._make_rpc_error(req_id, -32602, "Tool arguments must be a JSON object")

            try:
                if tool_name == "raw_memory_recall":
                    payload, is_err = self.index.recall(
                        query=args.get("query", ""),
                        mode=args.get("mode", "balanced"),
                        top_k=args.get("top_k", 10),
                        days=args.get("days", 30),
                        repo=args.get("repo"),
                        source=args.get("source"),
                        exclude_session_id=args.get("exclude_session_id"),
                    )
                    return self._make_tool_result(req_id, payload, is_error=is_err)

                if tool_name == "raw_memory_get_turn":
                    payload, is_err = self.index.get_turn(
                        session_id=args.get("session_id", ""),
                        turn_index=args.get("turn_index", -1),
                        window=args.get("window", 1),
                        source=args.get("source"),
                    )
                    return self._make_tool_result(req_id, payload, is_error=is_err)

                if tool_name == "raw_memory_stats":
                    payload, is_err = self.index.stats(
                        force_sync=bool(args.get("force_sync", False)),
                    )
                    return self._make_tool_result(req_id, payload, is_error=is_err)

                return self._make_rpc_error(req_id, -32601, f"Unknown tool: {tool_name}")
            except Exception as exc:
                print(f"[raw-memory] Internal error handling {tool_name}: {type(exc).__name__}", file=sys.stderr)
                return self._make_tool_result(
                    req_id,
                    {
                        "status": "internal_error",
                        "error": f"Internal error ({type(exc).__name__})",
                    },
                    is_error=True,
                )

        return self._make_rpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(self) -> None:
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")

        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = self._make_rpc_error(None, -32700, "Parse error")
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            resp = self.handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main() -> None:
    server = RawMemoryMCPServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()
