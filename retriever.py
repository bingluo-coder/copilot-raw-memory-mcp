#!/usr/bin/env python3
"""
Chunking, bilingual tokenization, exact technical-identifier extraction,
dual Stage-1 candidate generation, mode-aware Stage-2 reranking, and
relevance-first UTF-8 byte budgeting for raw-memory.
Pure Python 3.10+ stdlib + SQLite FTS5.
"""
from __future__ import annotations

import functools
import json
import math
import re
import sqlite3
import time as _time
from typing import Any, Mapping, Sequence

from config import (
    DEFAULT_CANDIDATE_POOL_SIZE,
    DEFAULT_CHUNK_OVERLAP_CHARS,
    DEFAULT_CHUNK_OVERLAP_UNITS,
    DEFAULT_CJK_UNIT_CHARS,
    DEFAULT_CURRENT_STATE_RECENT_POOL,
    DEFAULT_MAX_CHUNK_CHARS,
    DEFAULT_MAX_CHUNK_UNITS,
    DEFAULT_MAX_FTS_QUERY_TOKENS,
    DEFAULT_MAX_RESPONSE_BUDGET_BYTES,
    DEFAULT_MODE_WEIGHTS,
    DEFAULT_RECENCY_HALF_LIFE_DAYS,
    RawMemoryConfig,
)

TOKENIZER_VERSION = 2

MAX_CHUNK_UNITS = DEFAULT_MAX_CHUNK_UNITS
CHUNK_OVERLAP_UNITS = DEFAULT_CHUNK_OVERLAP_UNITS
MAX_CHUNK_CHARS = DEFAULT_MAX_CHUNK_CHARS
CHUNK_OVERLAP_CHARS = DEFAULT_CHUNK_OVERLAP_CHARS
CJK_UNIT_CHARS = DEFAULT_CJK_UNIT_CHARS
MAX_FTS_QUERY_TOKENS = DEFAULT_MAX_FTS_QUERY_TOKENS
MAX_RESPONSE_BUDGET_BYTES = DEFAULT_MAX_RESPONSE_BUDGET_BYTES

# General-purpose bounded ZH<->EN software engineering, DevOps, and networking alias map
# (applied at 0.5x secondary weight; extendable or disableable via config.json)
BILINGUAL_ALIASES: dict[str, tuple[str, ...]] = {
    "防火墙": ("firewall", "iptables", "nftables"),
    "代理": ("proxy", "socks5", "http_proxy"),
    "透明代理": ("tproxy", "transparent", "proxy"),
    "容器": ("docker", "container", "podman"),
    "证书": ("tls", "ssl", "certificate", "acme"),
    "通配符": ("wildcard", "dns"),
    "备份": ("backup", "snapshot", "restore"),
    "密钥": ("key", "secret", "vault", "ssh"),
    "通行密钥": ("passkey", "webauthn"),
    "回环": ("loopback", "127.0.0.1", "localhost"),
    "路由": ("route", "router", "routing"),
    "网关": ("gateway", "ingress"),
    "守护": ("daemon", "systemd", "watchdog"),
    "镜像": ("image", "dockerfile", "registry"),
    "存储卷": ("volume", "mount", "filesystem"),
    "热修复": ("hotfix", "patch", "rollback"),
    "文件系统": ("filesystem", "ext4", "ntfs"),
    "数据库": ("database", "sqlite", "postgres", "sql"),
    "开关": ("flag", "toggle", "feature"),
    "评审": ("review", "audit"),
    "审查": ("review", "audit"),
    "定时": ("cron", "schedule", "timer"),
    "认证": ("auth", "oauth", "token", "sso"),
    "权限": ("permission", "rbac", "acl"),
    "日志": ("log", "logging", "trace"),
    "缓存": ("cache", "redis", "ttl"),
    "端口": ("port", "listen", "bind"),
    "超时": ("timeout", "deadline", "retry"),
    "编译": ("build", "compile", "bundle"),
    "测试": ("test", "unittest", "pytest"),
}

STOPWORDS = frozenset({
    "the", "and", "for", "that", "with", "this", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "what", "which", "when", "where", "why",
    "how", "did", "does", "into", "onto", "over", "under", "about", "after",
    "before", "between", "their", "there", "they", "them", "then", "than",
    "only", "still", "also", "been", "being", "its", "can", "could", "would",
    "should", "will", "just", "all", "any", "both", "each", "more", "most",
    "other", "some", "such", "use", "used", "using", "our", "your", "you",
    "的", "了", "在", "是", "和", "与", "吗", "呢", "啊", "把", "被", "个",
    "这", "那", "什么", "怎么", "为什么", "哪些", "哪个", "现在", "之前", "后来",
})

RE_LEX_UNIT = re.compile(r"[a-zA-Z0-9_]+|[\u4e00-\u9fff]+")

# Exact literal technical identifier patterns (stored in chunk_tech_tokens)
TECH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # IPv4 / CIDR
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b"),
    # Anchored regex literals containing metacharacters (e.g., ^[^_].*, ^[a-z]+$)
    re.compile(r"\^[^\s`\"']{3,}"),
    # Negative dBm / signal metrics (e.g., -83 dBm)
    re.compile(r"-\d{2,3}\s*dbm", re.I),
    # Colon-prefixed explicit ports (:443, :8443, :853, :8080)
    re.compile(r"(?<![A-Za-z0-9]):\d{2,5}\b"),
    # Dimension / resolution specs (e.g., 1920x1080, 640x480)
    re.compile(r"\b\d{3,4}x\d{3,4}\b"),
    # Common standalone service ports
    re.compile(r"\b(?:22|53|80|443|853|3000|3306|5432|6379|8000|8080|8443|9000|9090|51820)\b"),
    # Unix file / API paths (/etc/nginx/nginx.conf, /api/v1/status)
    re.compile(r"(?<![A-Za-z0-9:])/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+"),
    # Windows paths (C:\data\backups\sync, C:\Users\<user>\...)
    re.compile(r"\b[A-Za-z]:\\[A-Za-z0-9_.<>\\-]+"),
    # Dotted or underscored technical identifiers (app.config, user_id, deploy-script.sh)
    re.compile(r"\b[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z0-9_.-]+\b"),
    re.compile(r"\b[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+\b"),
    # ALL-CAPS env vars / error constants (EOPNOTSUPP, MAX_RETRY_COUNT)
    re.compile(r"\b[A-Z][A-Z0-9_]{4,}\b"),
    # CamelCase hooks / API names (ExecStartPre, ExecStopPost, GetBatch, WebAuthn)
    re.compile(r"\b(?:[A-Z][a-z0-9]+){2,}\b"),
    # Hyphenated technical names (docker-compose, feature-flag, dns-01, __Host-session_id)
    re.compile(r"(?:__[A-Za-z]+-[A-Za-z0-9_-]+|\b[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9.-]+\b)"),
    # 7-char hex git SHAs containing both letters and digits (e.g., a1b2c3d)
    re.compile(r"\b(?=[0-9a-f]{7}\b)(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{7}\b", re.I),
    # Dollar prices ($0.001, $200)
    re.compile(r"\$\d+(?:\.\d+)?"),
    # Common general-purpose systems / DevOps / networking single-word nouns
    re.compile(
        r"\b(?:tmpfs|fallocate|dnsmasq|passkey|webauthn|caddy|nginx|envoy|traefik|"
        r"wireguard|iptables|nftables|systemd|kubectl|terraform|sqlite|postgres|redis|"
        r"graphql|grpc|oauth|jwt|pkcs12|openssl|hairpin|cgroup|seccomp|ebpf|wsl2|"
        r"drvfs|ext4|btrfs|zfs|rsync|rclone)\b",
        re.I,
    ),
)

MODE_WEIGHTS: dict[str, tuple[float, float, float, float]] = dict(DEFAULT_MODE_WEIGHTS)


@functools.lru_cache(maxsize=32)
def _compile_extra_tech_pattern(keywords: tuple[str, ...]) -> re.Pattern[str] | None:
    cleaned = [k.strip() for k in keywords if isinstance(k, str) and len(k.strip()) >= 2]
    if not cleaned:
        return None
    alts = "|".join(re.escape(k) for k in sorted(set(cleaned), key=lambda s: (-len(s), s)))
    return re.compile(rf"(?<![A-Za-z0-9_])(?:{alts})(?![A-Za-z0-9_])", re.I)


def _all_tech_patterns(extra_tech_keywords: Sequence[str] = ()) -> tuple[re.Pattern[str], ...]:
    if not extra_tech_keywords:
        return TECH_PATTERNS
    extra_pat = _compile_extra_tech_pattern(tuple(extra_tech_keywords))
    if extra_pat is None:
        return TECH_PATTERNS
    return (*TECH_PATTERNS, extra_pat)


def extract_tech_identifiers(
    text: str,
    *,
    extra_tech_keywords: Sequence[str] = (),
) -> set[str]:
    """Extract exact lowercased technical identifier literals for chunk_tech_tokens."""
    if not text:
        return set()
    found: set[str] = set()
    for pat in _all_tech_patterns(extra_tech_keywords):
        for m in pat.finditer(text):
            raw = m.group(0).strip().lower()
            if not raw or raw.startswith("[redacted"):
                continue
            tok = re.sub(r"\s+", " ", raw)
            if not tok.startswith("^"):
                tok = tok.rstrip(".,;:!?)]}")
            if len(tok) >= 2:
                found.add(tok)
                if tok.startswith("^"):
                    # Also index the leading quantified anchored prefix (e.g., '^[^_].*' from '^[^_].*\.example$')
                    pref = re.match(r"^\^[^\s`\"'\\]+?[*+]", tok)
                    if pref and len(pref.group(0)) >= 3:
                        found.add(pref.group(0))
                elif tok.startswith(":") and tok[1:].isdigit() and len(tok) >= 4:
                    found.add(tok[1:])
                elif "/" in tok and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$", tok):
                    found.add(tok.split("/", 1)[0])
    return found


def tokenize_fts(text: str, *, include_unigrams: bool = True) -> list[str]:
    """Bilingual lexical tokenizer emitting safe alphanumeric + CJK bigram/unigram tokens."""
    if not text:
        return []
    tokens: list[str] = []
    for m in RE_LEX_UNIT.finditer(text.lower()):
        tok = m.group(0)
        if "\u4e00" <= tok[0] <= "\u9fff":
            if len(tok) == 1:
                if include_unigrams:
                    tokens.append(tok)
            else:
                for i in range(len(tok) - 1):
                    tokens.append(tok[i : i + 2])
                if include_unigrams:
                    for ch in tok:
                        tokens.append(ch)
        else:
            if len(tok) >= 2:
                tokens.append(tok)
                if "_" in tok:
                    for sub in tok.split("_"):
                        if len(sub) >= 2:
                            tokens.append(sub)
    return tokens


def chunk_sanitized_turn(
    session_id: str,
    turn_index: int,
    timestamp: str,
    user_clean: str,
    assistant_clean: str,
    *,
    source: str = "copilot-cli",
    user_blocked: bool = False,
    assistant_blocked: bool = False,
    config: RawMemoryConfig | None = None,
) -> list[dict[str, Any]]:
    """
    Chunk sanitized non-blocked turn fields into overlapping sliding windows bounded
    by BOTH unit count and hard character ceiling, preserving original whitespace/CJK
    continuity without inserting artificial spaces. Blocked fields contribute zero text/chunks.
    """
    parts: list[str] = []
    if not user_blocked and user_clean.strip():
        parts.append(f"USER: {user_clean.strip()}")
    if not assistant_blocked and assistant_clean.strip():
        parts.append(f"ASSISTANT: {assistant_clean.strip()}")
    if not parts:
        return []

    max_units = config.max_chunk_units if config is not None else MAX_CHUNK_UNITS
    overlap_units = config.chunk_overlap_units if config is not None else CHUNK_OVERLAP_UNITS
    max_chars = config.max_chunk_chars if config is not None else MAX_CHUNK_CHARS
    overlap_chars = config.chunk_overlap_chars if config is not None else CHUNK_OVERLAP_CHARS
    cjk_unit = config.cjk_unit_chars if config is not None else CJK_UNIT_CHARS
    extra_kw = config.extra_tech_keywords if config is not None else ()

    full = "\n".join(parts)
    ts_short = (timestamp or "")[:19]
    header = f"[{ts_short} | {source} | sess:{session_id[:8]} | t{turn_index}] "
    max_body_chars = max(200, max_chars - len(header))

    pieces: list[str] = []
    for m in re.finditer(r"\s+|\S+", full):
        seg = m.group(0)
        if seg.isspace():
            pieces.append(seg)
        elif any("\u4e00" <= ch <= "\u9fff" for ch in seg) and len(seg) > cjk_unit:
            for j in range(0, len(seg), cjk_unit):
                pieces.append(seg[j : j + cjk_unit])
        elif len(seg) > 80:
            for j in range(0, len(seg), 64):
                pieces.append(seg[j : j + 64])
        else:
            pieces.append(seg)

    if not pieces:
        return []

    chunks: list[dict[str, Any]] = []
    pos = 0
    seq = 0
    n = len(pieces)
    while pos < n:
        while pos < n and pieces[pos].isspace():
            pos += 1
        if pos >= n:
            break

        end = pos
        cur_chars = 0
        non_ws_units = 0
        while end < n and non_ws_units < max_units:
            p = pieces[end]
            if cur_chars + len(p) > max_body_chars and end > pos:
                break
            cur_chars += len(p)
            if not p.isspace():
                non_ws_units += 1
            end += 1
        if end == pos:
            end = pos + 1

        body = "".join(pieces[pos:end]).strip()
        if not body:
            pos = end
            continue
        raw_text = header + body
        fts_toks = tokenize_fts(body, include_unigrams=False)
        tech_toks = extract_tech_identifiers(body, extra_tech_keywords=extra_kw)
        chunks.append({
            "chunk_seq": seq,
            "raw_text": raw_text,
            "search_tokens": " ".join(fts_toks),
            "tech_tokens": sorted(tech_toks),
            "token_count": max(1, non_ws_units),
        })
        seq += 1
        if end >= n:
            break

        back_units = 0
        back_chars = 0
        next_pos = end
        while next_pos > pos + 1 and back_units < overlap_units:
            cand = pieces[next_pos - 1]
            if back_chars + len(cand) > overlap_chars and back_units > 0:
                break
            next_pos -= 1
            back_chars += len(cand)
            if not cand.isspace():
                back_units += 1
        pos = next_pos if next_pos > pos else end

    return chunks


def _effective_bilingual_aliases(config: RawMemoryConfig | None) -> Mapping[str, tuple[str, ...]]:
    if config is None:
        return BILINGUAL_ALIASES
    merged: dict[str, tuple[str, ...]] = {}
    if not config.disable_default_bilingual_aliases:
        merged.update(BILINGUAL_ALIASES)
    if config.extra_bilingual_aliases:
        merged.update(config.extra_bilingual_aliases)
    return merged


def parse_query(
    query: str,
    *,
    config: RawMemoryConfig | None = None,
) -> dict[str, Any]:
    """
    Extract exact tech tokens, core lexical tokens, bounded bilingual expansions,
    and determine whether the query is strictly identifier-only.
    """
    extra_kw = config.extra_tech_keywords if config is not None else ()
    max_fts = config.max_fts_query_tokens if config is not None else MAX_FTS_QUERY_TOKENS

    q = (query or "").strip()
    exact_tech = extract_tech_identifiers(q, extra_tech_keywords=extra_kw)

    rem = q
    for pat in _all_tech_patterns(extra_kw):
        rem = pat.sub(" ", rem)
    rem_lex = [t for t in tokenize_fts(rem, include_unigrams=True) if t not in STOPWORDS]
    is_identifier_only = bool(exact_tech) and len(rem_lex) == 0

    raw_lex = tokenize_fts(q, include_unigrams=False)
    if not raw_lex:
        raw_lex = tokenize_fts(q, include_unigrams=True)
    core_lex: list[str] = []
    seen: set[str] = set()
    for tok in raw_lex:
        if tok in STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        core_lex.append(tok)

    expanded_lex: list[str] = []
    aliases = _effective_bilingual_aliases(config)
    for trigger_key, mapped_aliases in aliases.items():
        if trigger_key in q:
            for alias in mapped_aliases:
                for sub_tok in tokenize_fts(alias, include_unigrams=False):
                    if sub_tok not in seen and sub_tok not in STOPWORDS:
                        seen.add(sub_tok)
                        expanded_lex.append(sub_tok)
                if "." in alias or "-" in alias or "_" in alias or alias.isdigit():
                    exact_tech.add(alias.lower())

    fts_terms = (core_lex + expanded_lex)[:max_fts]
    return {
        "raw": q,
        "exact_tech": sorted(exact_tech),
        "core_lex": core_lex,
        "expanded_lex": expanded_lex,
        "fts_terms": fts_terms,
        "is_identifier_only": is_identifier_only,
    }


def _build_fts_match_expr(fts_terms: list[str]) -> str | None:
    """Build a strictly safe FTS5 OR expression; returns None if empty."""
    safe: list[str] = []
    for t in fts_terms:
        cleaned = re.sub(r"[^a-z0-9_\u4e00-\u9fff]", "", t.lower())
        if cleaned:
            safe.append(f'"{cleaned}"')
    if not safe:
        return None
    return " OR ".join(safe)


def _make_hit_centered_excerpt(text: str, match_terms: list[str], max_chars: int) -> str:
    """Create a hit-centered excerpt preserving header + surrounding match window."""
    if len(text) <= max_chars:
        return text
    header_end = text.find("] ")
    header = text[: header_end + 2] if 0 < header_end < 80 else ""
    body = text[len(header) :]
    avail = max(16, max_chars - len(header) - 6)

    low_body = body.lower()
    hit_pos = -1
    for term in match_terms:
        idx = low_body.find(term.lower())
        if idx >= 0:
            hit_pos = idx
            break
    if hit_pos < 0:
        return header + body[:avail].rstrip() + "..."

    start = max(0, hit_pos - avail // 3)
    end = min(len(body), start + avail)
    if end - start < avail and start > 0:
        start = max(0, end - avail)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(body) else ""
    return header + prefix + body[start:end].strip() + suffix


def _fit_item_excerpt_to_budget(
    item_base: dict[str, Any],
    raw_text: str,
    match_terms: list[str],
    remaining_bytes: int,
    *,
    force_min_fit: bool = False,
) -> tuple[bool, int]:
    """
    Iteratively shrink a hit-centered excerpt until its serialized UTF-8 byte size
    (plus JSON array comma overhead) strictly fits within remaining_bytes.
    Handles 3-byte CJK UTF-8 sequences cleanly without returning 0 chunks on tight budgets.
    """
    empty_item = dict(item_base)
    empty_item["text"] = ""
    empty_item["excerpted"] = True
    meta_bytes = len(json.dumps(empty_item, ensure_ascii=False).encode("utf-8")) + 2
    text_budget = remaining_bytes - meta_bytes
    if text_budget < 24:
        return False, 0

    # Conservative initial char guess (3.0 bytes/char covers dense CJK UTF-8)
    max_chars = max(24, int(text_budget / 3.0))
    min_chars = 16 if force_min_fit else 40
    while max_chars >= min_chars:
        excerpt = _make_hit_centered_excerpt(raw_text, match_terms, max_chars)
        cand = dict(item_base)
        cand["text"] = excerpt
        cand["excerpted"] = True
        est = len(json.dumps(cand, ensure_ascii=False).encode("utf-8")) + 2
        if est <= remaining_bytes:
            item_base["text"] = excerpt
            item_base["excerpted"] = True
            return True, est
        next_chars = int(max_chars * 0.72)
        max_chars = next_chars if next_chars < max_chars else max_chars - 8

    if force_min_fit:
        # Final binary-shrink fallback directly on raw_text prefix so at least 1 hit fits
        lo, hi = 1, min(len(raw_text), text_budget)
        best_text: str | None = None
        best_est = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            cand_txt = raw_text[:mid].rstrip() + "..."
            cand = dict(item_base)
            cand["text"] = cand_txt
            cand["excerpted"] = True
            est = len(json.dumps(cand, ensure_ascii=False).encode("utf-8")) + 2
            if est <= remaining_bytes:
                best_text = cand_txt
                best_est = est
                lo = mid + 1
            else:
                hi = mid - 1
        if best_text is not None:
            item_base["text"] = best_text
            item_base["excerpted"] = True
            return True, best_est

    return False, 0


def _compute_recency(ts_epoch: float, min_ep: float, max_ep: float, half_life_days: float) -> float:
    if max_ep <= min_ep:
        return 1.0
    if half_life_days > 0.0:
        age_days = max(0.0, (max_ep - ts_epoch) / 86400.0)
        return math.pow(0.5, age_days / half_life_days)
    return (ts_epoch - min_ep) / max(1.0, max_ep - min_ep)


def recall_from_connection(
    conn: sqlite3.Connection,
    query: str,
    *,
    mode: str = "balanced",
    top_k: int = 10,
    days: int = 30,
    repo: str | None = None,
    source: str | None = None,
    exclude_session_id: str | None = None,
    now_epoch: float | None = None,
    budget_bytes: int | None = None,
    config: RawMemoryConfig | None = None,
) -> dict[str, Any]:
    """
    Execute dual Stage-1 candidate generation + Stage-2 reranking + deterministic
    invariants + relevance-first UTF-8 budgeting + chronological output sorting.
    All joins use composite (source, session_id) keys.
    Must be called inside an active read transaction after exact-version verification.
    """
    weights_map = config.mode_weights if config is not None else MODE_WEIGHTS
    if mode not in weights_map:
        mode = "balanced"
    top_k = max(1, min(25, int(top_k)))
    days = max(0, min(3650, int(days)))
    eff_budget = (
        int(budget_bytes)
        if budget_bytes is not None
        else (config.max_response_budget_bytes if config is not None else MAX_RESPONSE_BUDGET_BYTES)
    )
    pool_limit = config.candidate_pool_size if config is not None else DEFAULT_CANDIDATE_POOL_SIZE
    recent_limit = config.current_state_recent_pool if config is not None else DEFAULT_CURRENT_STATE_RECENT_POOL
    half_life_days = config.recency_half_life_days if config is not None else DEFAULT_RECENCY_HALF_LIFE_DAYS

    now_ts = now_epoch if now_epoch is not None else _time.time()
    cutoff_epoch = (now_ts - days * 86400.0) if days > 0 else 0.0

    pq = parse_query(query, config=config)
    fts_expr = _build_fts_match_expr(pq["fts_terms"])
    exact_tech = pq["exact_tech"]

    if fts_expr is None and not exact_tech:
        return {
            "candidates_scanned": 0,
            "returned_count": 0,
            "budget_bytes_used": 0,
            "chunks": [],
        }

    filter_sql = []
    filter_params: list[Any] = []
    if cutoff_epoch > 0:
        filter_sql.append("c.timestamp_epoch >= ?")
        filter_params.append(cutoff_epoch)
    if source and source.strip():
        filter_sql.append("c.source = ?")
        filter_params.append(source.strip())
    if repo and repo.strip():
        filter_sql.append("LOWER(s.repository) LIKE ?")
        filter_params.append(f"%{repo.strip().lower()}%")
    if exclude_session_id and exclude_session_id.strip():
        filter_sql.append("c.session_id != ?")
        filter_params.append(exclude_session_id.strip())
    where_extra = (" AND " + " AND ".join(filter_sql)) if filter_sql else ""

    cand_bm25: dict[int, float] = {}

    # Pool A: Lexical FTS5 BM25
    if fts_expr is not None:
        if not filter_sql:
            rows_a = conn.execute(
                "SELECT rowid AS chunk_id, bm25(chunks_fts) AS bm "
                "FROM chunks_fts WHERE chunks_fts MATCH ? ORDER BY bm ASC LIMIT ?",
                [fts_expr, pool_limit],
            ).fetchall()
        else:
            rows_a = conn.execute(
                f"""
                SELECT c.chunk_id, bm25(chunks_fts) AS bm
                FROM chunks_fts
                JOIN chunks c ON c.chunk_id = chunks_fts.rowid
                JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id
                WHERE chunks_fts MATCH ? {where_extra}
                ORDER BY bm ASC
                LIMIT ?
                """,
                [fts_expr, *filter_params, pool_limit],
            ).fetchall()
        for r in rows_a:
            cid = int(r["chunk_id"])
            cand_bm25[cid] = max(cand_bm25.get(cid, 0.0), max(0.0, -float(r["bm"])))

    # Pool B: Exact Technical Token Index (participates directly in Stage-1)
    if exact_tech:
        ph = ",".join("?" for _ in exact_tech)
        rows_b = conn.execute(
            f"""
            SELECT c.chunk_id, COUNT(DISTINCT t.token) AS hit_cnt
            FROM chunk_tech_tokens t
            JOIN chunks c ON c.chunk_id = t.chunk_id
            JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id
            WHERE t.token IN ({ph}) {where_extra}
            GROUP BY c.chunk_id
            ORDER BY hit_cnt DESC, c.timestamp_epoch DESC
            LIMIT ?
            """,
            [*exact_tech, *filter_params, pool_limit],
        ).fetchall()
        for r in rows_b:
            cand_bm25.setdefault(int(r["chunk_id"]), 0.0)

    # Pool C (mode="current_state"): Recent matching union
    if mode == "current_state":
        if fts_expr is not None:
            rows_c1 = conn.execute(
                f"""
                SELECT c.chunk_id, bm25(chunks_fts) AS bm
                FROM chunks_fts
                JOIN chunks c ON c.chunk_id = chunks_fts.rowid
                JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id
                WHERE chunks_fts MATCH ? {where_extra}
                ORDER BY c.timestamp_epoch DESC, c.source DESC, c.session_id DESC, c.turn_index DESC, c.chunk_seq DESC
                LIMIT ?
                """,
                [fts_expr, *filter_params, recent_limit],
            ).fetchall()
            for r in rows_c1:
                cid = int(r["chunk_id"])
                cand_bm25[cid] = max(cand_bm25.get(cid, 0.0), max(0.0, -float(r["bm"])))
        if exact_tech:
            ph = ",".join("?" for _ in exact_tech)
            rows_c2 = conn.execute(
                f"""
                SELECT DISTINCT c.chunk_id
                FROM chunk_tech_tokens t
                JOIN chunks c ON c.chunk_id = t.chunk_id
                JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id
                WHERE t.token IN ({ph}) {where_extra}
                ORDER BY c.timestamp_epoch DESC, c.source DESC, c.session_id DESC, c.turn_index DESC, c.chunk_seq DESC
                LIMIT ?
                """,
                [*exact_tech, *filter_params, recent_limit],
            ).fetchall()
            for r in rows_c2:
                cand_bm25.setdefault(int(r["chunk_id"]), 0.0)

    if not cand_bm25:
        return {
            "candidates_scanned": 0,
            "returned_count": 0,
            "budget_bytes_used": 0,
            "chunks": [],
        }

    # Materialize candidate chunk text + live session metadata using composite (source, session_id) join
    cand_ids = list(cand_bm25.keys())
    candidates: dict[int, dict[str, Any]] = {}
    for i in range(0, len(cand_ids), 500):
        batch = cand_ids[i : i + 500]
        cid_ph = ",".join("?" for _ in batch)
        for row in conn.execute(
            f"""
            SELECT c.chunk_id, c.source, c.session_id, c.turn_index, c.chunk_seq,
                   c.timestamp, c.timestamp_epoch, c.raw_text,
                   s.repository, s.session_name, f.search_tokens
            FROM chunks c
            JOIN indexed_sessions s ON s.source = c.source AND s.session_id = c.session_id
            JOIN chunks_fts f ON f.rowid = c.chunk_id
            WHERE c.chunk_id IN ({cid_ph})
            """,
            batch,
        ).fetchall():
            cid = int(row["chunk_id"])
            candidates[cid] = {
                "chunk_id": cid,
                "source": row["source"],
                "session_id": row["session_id"],
                "turn_index": int(row["turn_index"]),
                "chunk_seq": int(row["chunk_seq"]),
                "timestamp": row["timestamp"],
                "timestamp_epoch": float(row["timestamp_epoch"]),
                "repository": row["repository"],
                "session_name": row["session_name"],
                "raw_text": row["raw_text"],
                "search_tokens": row["search_tokens"] or "",
                "bm25_pos": cand_bm25[cid],
            }

    cand_tech_map: dict[int, set[str]] = {cid: set() for cid in candidates}
    if exact_tech:
        t_ph = ",".join("?" for _ in exact_tech)
        for i in range(0, len(cand_ids), 400):
            batch = cand_ids[i : i + 400]
            cid_ph = ",".join("?" for _ in batch)
            for row in conn.execute(
                f"SELECT chunk_id, token FROM chunk_tech_tokens WHERE chunk_id IN ({cid_ph}) AND token IN ({t_ph})",
                [*batch, *exact_tech],
            ).fetchall():
                cid = int(row["chunk_id"])
                if cid in cand_tech_map:
                    cand_tech_map[cid].add(row["token"])

    total_chunks = max(1, int(conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]))
    tech_idf: dict[str, float] = {}
    if exact_tech:
        t_ph = ",".join("?" for _ in exact_tech)
        df_map = {
            r["token"]: int(r["df"])
            for r in conn.execute(f"SELECT token, df FROM tech_df WHERE token IN ({t_ph})", exact_tech).fetchall()
        }
        for tok in exact_tech:
            df = df_map.get(tok, 0)
            tech_idf[tok] = math.log((total_chunks + 1.0) / (df + 0.5)) + 1.0
    total_tech_idf = sum(tech_idf.values()) or 1.0

    max_bm25 = max((c["bm25_pos"] for c in candidates.values()), default=0.0) or 1.0
    epochs = [c["timestamp_epoch"] for c in candidates.values()]
    min_ep, max_ep = min(epochs), max(epochs)

    core_set = set(pq["core_lex"])
    exp_set = set(pq["expanded_lex"])
    core_denom = max(1.0, float(len(core_set)) + 0.5 * float(len(exp_set)))
    bm25_w, lex_w, tech_w, rec_w = weights_map[mode]

    scored: list[dict[str, Any]] = []
    for cid, c in candidates.items():
        bm25_norm = c["bm25_pos"] / max_bm25 if c["bm25_pos"] > 0 else 0.0
        st = c["search_tokens"]
        doc_lex = set(st.split()) if st else set(tokenize_fts(c["raw_text"], include_unigrams=True))
        core_hits = len(core_set & doc_lex)
        exp_hits = len(exp_set & doc_lex)
        lex_cov = (core_hits + 0.5 * exp_hits) / core_denom if (core_set or exp_set) else 0.0
        core_ratio = (core_hits / len(core_set)) if core_set else 0.0

        matched_tech = cand_tech_map[cid]
        if exact_tech:
            tech_exact = sum(tech_idf[t] for t in matched_tech) / total_tech_idf
        else:
            tech_exact = 0.0

        rec_norm = _compute_recency(c["timestamp_epoch"], min_ep, max_ep, half_life_days)
        score = bm25_w * bm25_norm + lex_w * lex_cov + tech_w * tech_exact + rec_w * rec_norm

        c["score"] = round(score, 4)
        c["exact_tech_hits"] = len(matched_tech)
        c["core_ratio"] = core_ratio
        c["core_hits"] = core_hits
        c["matched_terms"] = sorted(matched_tech) + sorted(core_set & doc_lex)
        scored.append(c)

    # Deterministic Invariant 1: Identifier-only queries strictly prioritize exact literal matches
    if pq["is_identifier_only"]:
        scored.sort(
            key=lambda c: (
                1 if c["exact_tech_hits"] > 0 else 0,
                c["exact_tech_hits"],
                c["score"],
                c["timestamp_epoch"],
            ),
            reverse=True,
        )
    else:
        scored.sort(key=lambda c: (c["score"], c["exact_tech_hits"], c["timestamp_epoch"]), reverse=True)

    for rank_i, c in enumerate(scored, start=1):
        c["relevance_rank"] = rank_i

    # Cap at 2 chunks per (source, session_id, turn_index) in primary tier
    turn_seen_counts: dict[tuple[str, str, int], int] = {}
    primary_diverse: list[dict[str, Any]] = []
    overflow_same_turn: list[dict[str, Any]] = []
    for c in scored:
        tk = (c["source"], c["session_id"], c["turn_index"])
        cnt = turn_seen_counts.get(tk, 0)
        turn_seen_counts[tk] = cnt + 1
        if cnt < 2:
            primary_diverse.append(c)
        else:
            overflow_same_turn.append(c)
    diversified = primary_diverse + overflow_same_turn

    # Deterministic Invariant 2: mode="current_state" reserves slot #1 globally for newest qualifying match
    ordered_for_budget = list(diversified)
    reserved_cid: int | None = None
    if mode == "current_state" and diversified:
        top_score = diversified[0]["score"]
        score_floor = 0.50 * top_score
        qualifying = [
            c
            for c in diversified
            if c["score"] >= score_floor
            and (c["exact_tech_hits"] > 0 or c["core_ratio"] >= 0.35 or c["core_hits"] >= 2)
        ]
        if not qualifying:
            qualifying = [c for c in diversified if c["score"] >= score_floor] or diversified
        newest_q = max(
            qualifying,
            key=lambda c: (c["timestamp_epoch"], c["source"], c["session_id"], c["turn_index"], c["chunk_seq"]),
        )
        reserved_cid = newest_q["chunk_id"]
        ordered_for_budget = [newest_q] + [c for c in diversified if c["chunk_id"] != newest_q["chunk_id"]]

    # Relevance-first UTF-8 byte budgeting BEFORE chronological sorting
    wrapper_reserve = 340
    retained: list[dict[str, Any]] = []
    used_bytes = wrapper_reserve
    for c in ordered_for_budget:
        if len(retained) >= top_k:
            break
        item_base: dict[str, Any] = {
            "source": c["source"],
            "ref": f"{c['source']}:{c['session_id'][:8]}#t{c['turn_index']}",
            "session_id": c["session_id"],
            "turn_index": c["turn_index"],
            "chunk_seq": c["chunk_seq"],
            "session_name": c["session_name"],
            "repository": c["repository"],
            "timestamp": c["timestamp"],
            "score": c["score"],
            "relevance_rank": c["relevance_rank"],
            "excerpted": False,
            "text": c["raw_text"],
        }
        est = len(json.dumps(item_base, ensure_ascii=False).encode("utf-8")) + 2
        if used_bytes + est <= eff_budget:
            item_base["_timestamp_epoch"] = c["timestamp_epoch"]
            item_base["_reserved_current_state"] = c["chunk_id"] == reserved_cid
            retained.append(item_base)
            used_bytes += est
        else:
            remaining = eff_budget - used_bytes
            min_rem = 180 if len(retained) == 0 else 320
            if remaining >= min_rem:
                fitted, est2 = _fit_item_excerpt_to_budget(
                    item_base,
                    c["raw_text"],
                    c["matched_terms"],
                    remaining,
                    force_min_fit=(len(retained) == 0),
                )
                if fitted:
                    item_base["_timestamp_epoch"] = c["timestamp_epoch"]
                    item_base["_reserved_current_state"] = c["chunk_id"] == reserved_cid
                    retained.append(item_base)
                    used_bytes += est2
            if eff_budget - used_bytes < 320:
                break

    # Sort retained items chronologically (using sub-second epoch precision) AFTER budgeting
    retained.sort(
        key=lambda item: (
            item["_timestamp_epoch"],
            item["timestamp"],
            item["source"],
            item["session_id"],
            item["turn_index"],
            item["chunk_seq"],
        )
    )

    return {
        "candidates_scanned": len(candidates),
        "returned_count": len(retained),
        "budget_bytes_used": used_bytes,
        "chunks": retained,
    }
