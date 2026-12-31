# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for secret redaction and diagnostic logging / AI-dev error reporting."""

from __future__ import annotations

from tarcac import log
from tarcac.core.redaction import redact_text


def test_redact_text_strips_secrets_and_home_paths() -> None:
    jwt = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0In0", "sig" + "nature123456"))
    api_key = "sk-" + "proj-" + "1234567890abcdefghijklmnop"
    db_url = "postgres://" + "admin:" + "DemoPass98765" + "@db.internal:5432/prod"
    raw = (
        f"Bearer {jwt} "
        f"{db_url} "
        f"api_key={api_key} "
        r"C:\Users\alice\AppData\Local\app.log "
        "/home/bob/.config/app.conf"
    )
    cleaned = redact_text(raw)
    assert "hbGciOi" not in cleaned
    assert "DemoPass98765" not in cleaned
    assert "1234567890" not in cleaned
    assert "alice" not in cleaned
    assert "bob" not in cleaned
    assert "[REDACTED" in cleaned


def test_diagnostic_log_and_ai_bug_report() -> None:
    log.clear()
    log.hide("MyCustomRuntimeSecret99")
    log.note("test", "Starting check with MyCustomRuntimeSecret99")
    try:
        raise log.Explained("Could not parse file", "Parse error (sanitized)")
    except log.Explained as exc:
        log.failed("test", "Parsing log", exc)
        report = log.format_ai_bug_report("Parser Failure", "Log file failed to load.", exc)

    assert "MyCustomRuntimeSecret99" not in log.written()
    assert "[hidden]" in log.written()
    assert "## TARCAC Error Report: Parser Failure" in report
    assert "Parse error (sanitized)" in report
    assert "Recent Diagnostic Log" in report
