# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Secret and PII redaction for diagnostic logs and AI-shared troubleshooting context."""

from __future__ import annotations

import re

_REDACTED_KV = r"\1[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Bearer / JWT tokens
    (
        re.compile(r"(?i)(Bearer\s+)[a-z0-9._~+/=-]{16,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    # Common cloud / provider token prefixes
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_\w{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "[REDACTED_GOOGLE_KEY]",
    ),
    (
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    # Connection strings with embedded credentials (scheme://user:pass@host)
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^/\s:@]{1,64}:)([^/\s@]{3,128})(@)"),
        r"\1[REDACTED_SECRET]\3",
    ),
    # Key=value or JSON-style secrets (split to keep regex complexity low)
    (
        re.compile(r'(?i)("?(?:password|passwd|pwd|secret)"?\s*[:=]\s*"?)([^\s",;}\]]{4,256})'),
        _REDACTED_KV,
    ),
    (
        re.compile(
            r'(?i)("?(?:api[_-]?key|private[_-]?key|client[_-]?secret)"?\s*[:=]\s*"?)([^\s",;}\]]{4,256})'
        ),
        _REDACTED_KV,
    ),
    (
        re.compile(
            r'(?i)("?(?:access[_-]?token|refresh[_-]?token|auth[_-]?token)"?\s*[:=]\s*"?)([^\s",;}\]]{4,256})'
        ),
        _REDACTED_KV,
    ),
    # User home paths (Windows and POSIX)
    (
        re.compile(r"(?:[a-z]:)?[\\/](?:Users|home)[\\/][^\\/:*?\"<>|\s]+", re.IGNORECASE),
        "~",
    ),
)


def redact_text(text: str, *, redact_paths: bool = True) -> str:
    """Redact credentials, tokens, private keys, and optionally home directory usernames."""
    if not text:
        return text
    result = text
    patterns = _PATTERNS if redact_paths else _PATTERNS[:-1]
    for pattern, replacement in patterns:
        result = pattern.sub(replacement, result)
    return result
