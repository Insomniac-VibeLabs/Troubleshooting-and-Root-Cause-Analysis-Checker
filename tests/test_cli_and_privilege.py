# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for CLI commands, privilege checks, portable bundle collection, and release notes."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from tarcac.cli import run_cli
from tarcac.core import privilege


def test_cli_selftest_passes() -> None:
    assert run_cli(["selftest"]) == 0


def test_cli_analyze_and_diagnostic_log(tmp_path: Path) -> None:
    sample = tmp_path / "crash.log"
    sample.write_text(
        "2026-12-31T10:00:00Z ERROR kernel: No space left on device\n"
        "2026-12-31T10:00:02Z ERROR nginx: 502 Bad Gateway\n",
        "utf-8",
    )
    out_json = tmp_path / "report.json"
    diag = tmp_path / "diag.txt"
    rc = run_cli(["--diagnostic-log", str(diag), "analyze", str(sample), "--json", "--out", str(out_json)])
    assert rc == 0
    payload = json.loads(out_json.read_text("utf-8"))
    assert payload["counts"]["critical"] >= 1
    assert diag.is_file()
    assert "TARCAC Diagnostic Log" in diag.read_text("utf-8")


def test_privilege_inspection_and_scoped_collect_cmd(tmp_path: Path) -> None:
    status = privilege.inspect_privileges()
    assert status.level in ("elevated", "log-reader", "standard")
    cmd = privilege.build_scoped_collect_command(tmp_path / "bundle.zip", hours=12)
    assert "collect" in cmd
    assert "--read-only" in cmd
    assert "12" in cmd


def test_release_notes_reads_changelog() -> None:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "release_notes.py"
    spec = importlib.util.spec_from_file_location("release_notes", script_path)
    assert spec
    assert spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    changelog = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text("utf-8")
    rendered = mod.notes("0.1.0", changelog, "winhash", "linuxhash")
    assert "TARCAC.exe" in rendered
    assert "winhash" in rendered


def test_credits_and_notice_attribution() -> None:
    from tarcac import credits

    assert "Stephan Busch" in credits.COPYRIGHT
    assert "Insomniac-VibeLabs" in credits.COPYRIGHT
    notice = (Path(__file__).resolve().parents[1] / "NOTICE").read_text("utf-8")
    assert "Stephan Busch and Insomniac-VibeLabs" in notice
    for entry in credits.CREDITS:
        assert entry.name.split()[0].rstrip(",") in notice


def test_sanitize_cli_path_and_hours_guard(tmp_path: Path) -> None:
    import sys

    import pytest

    from tarcac.core.discovery import _sanitize_hours
    from tarcac.paths import sanitize_cli_path

    good = tmp_path / "sample.log"
    good.write_text("ok\n", "utf-8")
    assert sanitize_cli_path(good) == good.resolve()

    with pytest.raises(ValueError, match="traversal"):
        sanitize_cli_path(tmp_path / ".." / "escape.log", allow_missing=True)

    with pytest.raises(ValueError, match="null byte"):
        sanitize_cli_path(Path("bad\x00path.log"), allow_missing=True)

    if sys.platform != "win32":
        with pytest.raises(ValueError, match="protected system directory"):
            sanitize_cli_path(Path("/etc/tarcac-test.out"), allow_missing=True, for_write=True)

    assert _sanitize_hours(-5) == 1
    assert _sanitize_hours(999999) == 8760
    assert _sanitize_hours(24) == 24
