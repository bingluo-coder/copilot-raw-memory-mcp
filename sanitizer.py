#!/usr/bin/env python3
"""
Fail-closed pattern-based secret & PII redactor and verifier for raw-memory.
Pure Python 3.10+ stdlib.

Security boundary:
  Deterministically scrubs and verifies known secret, private-key, token,
  private-network-identifier, and PII patterns. Does not claim detection of
  arbitrary unstructured secrets lacking recognizable format.
"""
from __future__ import annotations

import functools
import hashlib
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

SANITIZER_VERSION = 2

ALLOWED_PUBLIC_DOMAINS = frozenset({
    "github.com", "raw.githubusercontent.com", "ghcr.io", "lscr.io",
    "pypi.org", "npmjs.org", "crates.io", "code.visualstudio.com",
    "example.com", "example.net", "example.org", "mynetname.net",
    "sn.mynetname.net", "age-encryption.org", "arxiv.org", "x.com",
    "twitter.com", "cloudflare.com", "api.cloudflare.com", "www.cloudflare.com",
    "dash.cloudflare.com", "letsencrypt.org", "google.com", "accounts.google.com",
    "googleapis.com", "microsoft.com", "learn.microsoft.com",
    "caddyserver.com", "docker.com", "hub.docker.com", "python.org",
    "docs.python.org", "sqlite.org", "mikrotik.com", "nginx.org",
    "openai.com", "anthropic.com", "cohere.com", "huggingface.co", "t.co",
    "system.io", "system.net", "io.path", "io.file", "io.directory",
    "text.utf8encoding", "security.cryptography", "diagnostics.stopwatch",
    "collections.generic", "text.regularexpressions", "net.http",
    "management.automation", "runtime.interopservices",
})

ALLOWED_PUBLIC_SUFFIXES = (
    ".github.com",
    ".cloudflare.com",
    ".google.com",
    ".microsoft.com",
    ".sn.mynetname.net",
)

ALLOWED_PUBLIC_DNS_IPS = frozenset({
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "223.5.5.5", "223.6.6.6", "114.114.114.114", "119.29.29.29",
    "0.0.0.0", "255.255.255.255", "255.255.255.0", "255.255.255.252",
})

# Regexes compiled once
RE_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
# Unterminated PEM block: redact through the end of the field so legacy encrypted PEMs
# (Proc-Type / DEK-Info followed by a blank line before key body) can never leak material.
RE_PEM_UNTERMINATED = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
    re.S,
)
RE_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
RE_AGE_KEY = re.compile(r"AGE-SECRET-KEY-1[0-9A-Za-z]{40,}", re.I)
RE_WG_LABELED = re.compile(
    r"(\b(?:PrivateKey|PresharedKey|PublicKey)\s*[:=]\s*[\"']?)[A-Za-z0-9+/]{42,43}=([\"']?)",
    re.I,
)
RE_BARE_B64_44 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=_-])")
RE_PREFIXED_TOKEN = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]{16,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_CRED_KEY_NAMES = (
    r"password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|session[_-]?token|token|"
    r"preshared[_-]?key|private[_-]?key|cf[_-]?api[_-]?token|vault[_-]?token|"
    r"cookie|passphrase|pin"
)
# Quote-matched credential values (allows apostrophes in double-quoted JSON strings & vice versa)
RE_INLINE_ASSIGN_DQUOTED = re.compile(
    rf"([\"']?\b(?:{_CRED_KEY_NAMES})[\"']?\s*[:=]\s*)(\")((?:\\.|[^\"\\\r\n]){{6,}})\"",
    re.I,
)
RE_INLINE_ASSIGN_SQUOTED = re.compile(
    rf"([\"']?\b(?:{_CRED_KEY_NAMES})[\"']?\s*[:=]\s*)(')((?:\\.|[^'\\\r\n]){{6,}})'",
    re.I,
)
RE_INLINE_ASSIGN_QUOTED_PATTERNS = (RE_INLINE_ASSIGN_DQUOTED, RE_INLINE_ASSIGN_SQUOTED)
# Unquoted credential assignments (e.g., password=SuperSecretValue99!)
RE_INLINE_ASSIGN = re.compile(
    rf"([\"']?\b(?:{_CRED_KEY_NAMES})[\"']?\s*[:=]\s*)(\[REDACTED_[A-Z0-9_:]+\]|[^\s\"',;}}\]`]{{6,}})",
    re.I,
)
RE_SAFE_ASSIGN_VAL = re.compile(
    r"^(?:<[^>]+>|\$\{[^}]+\}|%[^%]+%|\[REDACTED_[A-Z0-9_:]+\])$"
)
RE_SAFE_ASSIGN_WORD = re.compile(
    r"^(?:true|false|null|none|empty|required|redacted|placeholder|configured|"
    r"present|set|enabled|disabled|unknown|missing)$",
    re.I,
)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_WXID = re.compile(r"\bwxid_[A-Za-z0-9_-]{4,}\b", re.I)
RE_DDNS = re.compile(r"([A-Za-z0-9_<>.-]+)\.sn\.mynetname\.net", re.I)
RE_URL_HOST = re.compile(r"(https?://)([A-Za-z0-9<>._-]+)", re.I)
RE_BARE_DOMAIN = re.compile(
    r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:com|net|org|io|dev|me|xyz|top|cn|co|"
    r"app|cloud|site|online|info|biz|cc|uk|de|jp))\b",
    re.I,
)
RE_CODE_PREFIX = re.compile(r"^(?:os|sys|io|json|re|db|app|self|this|res|req|ctx|file|path|dir)\.", re.I)
RE_MAC = re.compile(r"\b[0-9a-fA-FO]{2}(?:(?::[0-9a-fA-FO]{2}){5}|(?:-[0-9a-fA-FO]{2}){5})\b")
RE_DOC_MAC = re.compile(r"^00:00:5E:00:53:[0-9A-F]{2}$")
RE_IPV6_LL = re.compile(r"\bfe8[0oO]:[0-9a-fA-FoO:]{4,}\b", re.I)
RE_WIN_USER_PATH = re.compile(r"([A-Za-z]:\\Users\\)(?!<user>|Public|Default)[A-Za-z0-9._-]+", re.I)
RE_UNIX_USER_PATH = re.compile(r"(/(?:home|Users)/)(?!<user>|Shared)[A-Za-z0-9._-]+", re.I)
RE_IPV4 = re.compile(r"(?<![A-Za-z0-9._-])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9._-])")


@dataclass(frozen=True)
class RedactionPolicy:
    """Configurable redaction boundary passed consistently to Gate 1 and Gate 2."""

    redact_users: tuple[str, ...] = ()
    extra_allowed_domains: frozenset[str] = frozenset()
    lab_domain_marker: str = "lab"

    @property
    def allowed_domains(self) -> frozenset[str]:
        if not self.extra_allowed_domains:
            return ALLOWED_PUBLIC_DOMAINS
        return ALLOWED_PUBLIC_DOMAINS | self.extra_allowed_domains


@functools.lru_cache(maxsize=32)
def _marker_regexes(marker: str) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    esc = re.escape(marker)
    # Match both '.<marker>.<domain>' (plain or regex-escaped '\.<marker>\.') AND
    # bare '<marker>.<domain>' / '<marker>\.<domain>' at word boundaries.
    domain_multi = r"[A-Za-z0-9-]+(?:\\*\.[A-Za-z0-9-]+)+"
    discover = re.compile(
        rf"(?:\\*\.|\b){esc}\\*\.({domain_multi})",
        re.I,
    )
    redact = re.compile(
        rf"(\\*\.|\b){esc}\\*\.((?:<domain>|<your-domain>|{domain_multi}))",
        re.I,
    )
    verify = re.compile(
        rf"(?:\\*\.|\b){esc}\\*\.((?:<domain>|<your-domain>|{domain_multi}))",
        re.I,
    )
    return discover, redact, verify


def _active_usernames(policy: RedactionPolicy | None = None) -> list[str]:
    if policy is not None:
        return list(policy.redact_users)
    names: list[str] = []
    env_user = (os.environ.get("USERNAME") or os.environ.get("USER") or "").strip()
    if len(env_user) >= 4 and env_user.lower() not in ("root", "user", "admin", "runner", "system"):
        names.append(env_user)
    extra = os.environ.get("RAW_MEMORY_REDACT_USERS", "")
    for item in extra.split(","):
        s = item.strip()
        if len(s) >= 3 and s not in names:
            names.append(s)
    return names


def is_safe_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return True
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return True
    if any(n < 0 or n > 255 for n in nums):
        return True
    if ip in ALLOWED_PUBLIC_DNS_IPS:
        return True
    a, b, c, _d = nums
    if a in (0, 10, 127):
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 169 and b == 254:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
        return True
    return False


def discover_personal_domains(
    texts: Iterable[str],
    *,
    policy: RedactionPolicy | None = None,
) -> list[str]:
    """Discover private domains following '.<marker>.' (plain or regex-escaped)."""
    marker = policy.lab_domain_marker if policy is not None else "lab"
    if not marker:
        return []
    allowed = policy.allowed_domains if policy is not None else ALLOWED_PUBLIC_DOMAINS
    re_discover, _, _ = _marker_regexes(marker)
    found: set[str] = set()
    for t in texts:
        if not t:
            continue
        for m in re_discover.finditer(t):
            dom = re.sub(r"\\+\.", ".", m.group(1)).lower().strip(".")
            if not dom or dom in ("<domain>", "<your-domain>") or dom.startswith("<"):
                continue
            if dom in allowed:
                continue
            found.add(dom)
    return sorted(found, key=lambda d: (-len(d), d))


def personal_domains_fingerprint(domains: Sequence[str]) -> str:
    canonical = "\n".join(sorted(set(d.lower().strip(".") for d in domains if d)))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_domain_allowed(
    host: str,
    allowed: frozenset[str],
    extra_allowed: frozenset[str] = frozenset(),
) -> bool:
    if host in allowed:
        return True
    if any(host.endswith(suf) for suf in ALLOWED_PUBLIC_SUFFIXES):
        return True
    for dom in extra_allowed:
        if host.endswith("." + dom):
            return True
    return False


def _is_safe_url_host(
    host_raw: str,
    allowed: frozenset[str],
    extra_allowed: frozenset[str] = frozenset(),
) -> bool:
    host = host_raw.lower()
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) or host == "localhost":
        return True
    if any(p in host for p in ("<domain>", "<your-domain>", "<ddns-host>", "<host>")):
        return True
    return _is_domain_allowed(host, allowed, extra_allowed)


def _personal_domain_patterns(pdom: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    bare_pat = re.compile(re.escape(pdom), re.I)
    esc_pat = re.compile(re.escape(pdom).replace(r"\.", r"\\+\."), re.I)
    return bare_pat, esc_pat


def sanitize_text(
    text: str,
    personal_domains: Sequence[str] = (),
    counts: Counter | None = None,
    *,
    policy: RedactionPolicy | None = None,
) -> str:
    """Deterministically scrub known secret, key, token, private-network, and PII patterns."""
    if not text:
        return ""
    if counts is None:
        counts = Counter()
    allowed = policy.allowed_domains if policy is not None else ALLOWED_PUBLIC_DOMAINS
    extra_allowed = policy.extra_allowed_domains if policy is not None else frozenset()
    marker = policy.lab_domain_marker if policy is not None else "lab"
    out = text

    def sub(pattern: re.Pattern[str], repl: Any, key: str) -> None:
        nonlocal out
        new_out, n = pattern.subn(repl, out)
        if n:
            counts[key] += n
        out = new_out

    # 1. Private keys & key material (complete and unterminated PEM blocks)
    sub(RE_PEM_BLOCK, "[REDACTED_PRIVATE_KEY]", "pem_key")
    sub(RE_PEM_UNTERMINATED, "[REDACTED_PRIVATE_KEY]", "pem_unterminated")
    sub(RE_PEM_HEADER, "[REDACTED_PRIVATE_KEY]", "pem_header")
    sub(RE_AGE_KEY, "[REDACTED_AGE_KEY]", "age_key")
    sub(RE_WG_LABELED, r"\1[REDACTED_WG_KEY]\2", "wg_labeled_key")
    sub(RE_BARE_B64_44, "[REDACTED_BARE_KEY]", "bare_base64_44")

    # 2. Prefixed tokens, JWTs & inline/JSON-quoted secret assignments
    sub(RE_PREFIXED_TOKEN, "[REDACTED_TOKEN]", "prefixed_token")

    def _redact_assign_quoted(m: re.Match[str]) -> str:
        val = m.group(3)
        if RE_SAFE_ASSIGN_VAL.match(val) or RE_SAFE_ASSIGN_WORD.match(val):
            return m.group(0)
        counts["inline_secret"] += 1
        return f"{m.group(1)}{m.group(2)}[REDACTED_SECRET]{m.group(2)}"

    for qpat in RE_INLINE_ASSIGN_QUOTED_PATTERNS:
        out = qpat.sub(_redact_assign_quoted, out)

    def _redact_assign(m: re.Match[str]) -> str:
        val = m.group(2)
        if RE_SAFE_ASSIGN_VAL.match(val) or RE_SAFE_ASSIGN_WORD.match(val):
            return m.group(0)
        counts["inline_secret"] += 1
        return m.group(1) + "[REDACTED_SECRET]"

    out = RE_INLINE_ASSIGN.sub(_redact_assign, out)

    # 3. Emails & messaging handle IDs
    sub(RE_EMAIL, "[REDACTED_EMAIL]", "email")
    sub(RE_WXID, "[REDACTED_WXID]", "wxid")

    # 4. DDNS hostnames (*.sn.mynetname.net)
    def _redact_ddns(m: re.Match[str]) -> str:
        if m.group(1) == "<ddns-host>":
            return m.group(0)
        counts["ddns_host"] += 1
        return "<ddns-host>.sn.mynetname.net"

    out = RE_DDNS.sub(_redact_ddns, out)

    # 5. Private .<marker>.<domain> / <marker>.<domain> (plain or regex-escaped) + bare/escaped personal domains
    if marker:
        _, re_marker_redact, _ = _marker_regexes(marker)

        def _redact_marker(m: re.Match[str]) -> str:
            val = re.sub(r"\\+\.", ".", m.group(2)).lower()
            if val in ("<domain>", "<your-domain>"):
                return m.group(0)
            if _is_domain_allowed(val, allowed, extra_allowed):
                return m.group(0)
            counts["lab_domain"] += 1
            lead = "." if m.group(1).endswith(".") else ""
            return f"{lead}{marker}.<domain>"

        out = re_marker_redact.sub(_redact_marker, out)

    for pdom in personal_domains:
        if not pdom:
            continue
        bare_pat, esc_pat = _personal_domain_patterns(pdom)
        sub(bare_pat, "<domain>", "personal_domain_bare")
        sub(esc_pat, "<domain>", "personal_domain_escaped")

    # 6. Non-allowlisted URL hosts & bare public domains
    def _redact_url_host(m: re.Match[str]) -> str:
        if _is_safe_url_host(m.group(2), allowed, extra_allowed):
            return m.group(0)
        counts["url_host"] += 1
        return m.group(1) + "<host>"

    out = RE_URL_HOST.sub(_redact_url_host, out)

    def _redact_bare_dom(m: re.Match[str]) -> str:
        cand = m.group(1).lower()
        if _is_domain_allowed(cand, allowed, extra_allowed):
            return m.group(0)
        if RE_CODE_PREFIX.match(cand):
            return m.group(0)
        counts["bare_domain"] += 1
        return "[REDACTED_DOMAIN]"

    out = RE_BARE_DOMAIN.sub(_redact_bare_dom, out)

    # 7. MAC addresses (non-RFC7042, including OCR 'O' typo) & link-local IPv6
    def _redact_mac(m: re.Match[str]) -> str:
        norm = m.group(0).replace("-", ":").upper()
        if RE_DOC_MAC.match(norm):
            return m.group(0)
        counts["mac_addr"] += 1
        return "[REDACTED_MAC]"

    out = RE_MAC.sub(_redact_mac, out)
    sub(RE_IPV6_LL, "[REDACTED_IPV6_LL]", "ipv6_link_local")

    # 8. Usernames in paths and standalone OS/GitHub user handles
    sub(RE_WIN_USER_PATH, r"\1<user>", "win_user_path")
    sub(RE_UNIX_USER_PATH, r"\1<user>", "unix_user_path")
    for uname in _active_usernames(policy):
        gh_pat = re.compile(rf"\b{re.escape(uname)}-[A-Za-z0-9_]+\b", re.I)
        sub(gh_pat, "<gh-user>", "gh_username")
        u_pat = re.compile(rf"\b{re.escape(uname)}\b", re.I)
        sub(u_pat, "<user>", "os_username")

    # 9. Non-private / non-public-DNS IPv4 addresses
    def _redact_ip(m: re.Match[str]) -> str:
        ip = m.group(0)
        if is_safe_ip(ip):
            return ip
        counts["public_ip"] += 1
        return "[REDACTED_PUBLIC_IP]"

    out = RE_IPV4.sub(_redact_ip, out)
    return out


def verify_clean(
    text: str,
    personal_domains: Sequence[str] = (),
    *,
    policy: RedactionPolicy | None = None,
) -> list[str]:
    """Fail-closed verifier shared by Gate 1 & Gate 2 (empty list == clean)."""
    if not text:
        return []
    allowed = policy.allowed_domains if policy is not None else ALLOWED_PUBLIC_DOMAINS
    extra_allowed = policy.extra_allowed_domains if policy is not None else frozenset()
    marker = policy.lab_domain_marker if policy is not None else "lab"
    violations: list[str] = []

    if RE_PEM_HEADER.search(text):
        violations.append("pem_key")
    if RE_AGE_KEY.search(text):
        violations.append("age_key")
    if RE_BARE_B64_44.search(text):
        violations.append("bare_b64_44")
    if RE_PREFIXED_TOKEN.search(text):
        violations.append("prefixed_token")
    for qpat in RE_INLINE_ASSIGN_QUOTED_PATTERNS:
        for m in qpat.finditer(text):
            val = m.group(3)
            if not (RE_SAFE_ASSIGN_VAL.match(val) or RE_SAFE_ASSIGN_WORD.match(val)):
                violations.append("inline_secret")
                break
        if "inline_secret" in violations:
            break
    if "inline_secret" not in violations:
        for m in RE_INLINE_ASSIGN.finditer(text):
            val = m.group(2)
            if not (RE_SAFE_ASSIGN_VAL.match(val) or RE_SAFE_ASSIGN_WORD.match(val)):
                violations.append("inline_secret")
                break
    if RE_WXID.search(text):
        violations.append("wxid")
    if RE_EMAIL.search(text):
        violations.append("email")
    if RE_IPV6_LL.search(text):
        violations.append("ipv6_link_local")
    for m in RE_MAC.finditer(text):
        if not RE_DOC_MAC.match(m.group(0).replace("-", ":").upper()):
            violations.append("non_doc_mac")
            break
    for m in RE_DDNS.finditer(text):
        if m.group(1) != "<ddns-host>":
            violations.append("non_placeholder_ddns")
            break
    if marker:
        _, _, re_marker_verify = _marker_regexes(marker)
        for m in re_marker_verify.finditer(text):
            val = re.sub(r"\\+\.", ".", m.group(1)).lower()
            if val not in ("<domain>", "<your-domain>") and not _is_domain_allowed(val, allowed, extra_allowed):
                violations.append("non_placeholder_lab_domain")
                break
    for pdom in personal_domains:
        if not pdom:
            continue
        bare_pat, esc_pat = _personal_domain_patterns(pdom)
        if bare_pat.search(text) or esc_pat.search(text):
            violations.append("personal_domain_bare")
            break
    for m in RE_URL_HOST.finditer(text):
        if not _is_safe_url_host(m.group(2), allowed, extra_allowed):
            violations.append("url_host")
            break
    for m in RE_IPV4.finditer(text):
        if not is_safe_ip(m.group(0)):
            violations.append("public_ip")
            break
    if RE_WIN_USER_PATH.search(text) or RE_UNIX_USER_PATH.search(text):
        violations.append("username_path")
    for uname in _active_usernames(policy):
        if re.search(rf"\b{re.escape(uname)}\b", text, re.I):
            violations.append("os_username")
            break

    return sorted(set(violations))


def sanitize_and_verify_field(
    text: str,
    personal_domains: Sequence[str] = (),
    *,
    meta: bool = False,
    policy: RedactionPolicy | None = None,
) -> tuple[str, int, str | None]:
    """
    Gate 1 helper: sanitize a single field and verify clean.
    Returns (clean_text, redaction_count, blocked_rule_or_None).
    If blocked_rule is not None, clean_text is replaced with a fail-closed marker.
    """
    counts: Counter = Counter()
    cleaned = sanitize_text(text or "", personal_domains=personal_domains, counts=counts, policy=policy)
    violations = verify_clean(cleaned, personal_domains=personal_domains, policy=policy)
    if violations:
        rule = violations[0]
        marker = f"[REDACTED_META_BLOCKED:{rule}]" if meta else f"[REDACTED_FIELD_BLOCKED:{rule}]"
        return marker, sum(counts.values()), rule
    return cleaned, sum(counts.values()), None


def gate2_verify_payload(
    obj: Any,
    personal_domains: Sequence[str] = (),
    *,
    policy: RedactionPolicy | None = None,
) -> tuple[Any, int]:
    """
    Gate 2 recursive leaf verifier across ALL MCP tool outputs and error payloads.
    Replaces any leaf string failing verify_clean() with [REDACTED_OUTPUT_BLOCKED:<rule>].
    """
    blocked = 0

    def _walk(node: Any) -> Any:
        nonlocal blocked
        if isinstance(node, str):
            v = verify_clean(node, personal_domains=personal_domains, policy=policy)
            if v:
                blocked += 1
                return f"[REDACTED_OUTPUT_BLOCKED:{v[0]}]"
            return node
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {k: _walk(val) for k, val in node.items()}
        return node

    return _walk(obj), blocked
