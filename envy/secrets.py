"""Literal secret scanner with SHA-256 redaction (raw values never emitted)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .languages import line_at

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("aws_temp_key", re.compile(r"\b(ASIA[0-9A-Z]{16})\b")),
    ("stripe_live_key", re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b")),
    ("stripe_restricted_key", re.compile(r"\b(rk_live_[0-9A-Za-z]{20,})\b")),
    ("openai_api_key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b")),
    ("github_pat", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("private_key_block", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("sendgrid_key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b")),
    ("twilio_key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b")),
    ("jwt_token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
]

_PLACEHOLDER_RE = re.compile(
    r"(?:example|sample|dummy|test|fake|placeholder|changeme|your[_-]|xxx{2,}|000000|123456|abcdef)",
    re.IGNORECASE,
)


def _hash_secret(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def scan_literal_secrets(content: str, file: str, allowlist: list[str] | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    allow_res: list[re.Pattern[str]] = []
    for pat in allowlist or []:
        try:
            allow_res.append(re.compile(pat))
        except re.error:
            pass

    for kind, regex in SECRET_PATTERNS:
        for m in regex.finditer(content):
            val = m.group(1)
            if not val:
                continue
            if kind != "private_key_block" and _PLACEHOLDER_RE.search(val):
                continue
            if any(ar.search(file) or ar.search(val) for ar in allow_res):
                continue

            line = line_at(content, m.start())
            digest = _hash_secret(val)
            dedup = f"{file}:{line}:{kind}:{digest}"
            if dedup in seen:
                continue
            seen.add(dedup)
            findings.append({"file": file, "line": line, "kind": kind, "hash": digest})

    return findings
