# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Command-line interface for TARCAC (headless scan, offline analyze, read-only collect, MCP, selftest)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tarcac import __version__, log
from tarcac.agent import server as mcp_server
from tarcac.core import privilege, redaction
from tarcac.core.intake import ingest_raw_text
from tarcac.core.session import Session, create_collection_bundle
from tarcac.paths import sanitize_cli_path


def _safe_cli_path(raw: Path, *, allow_missing: bool = False, for_write: bool = False) -> Path:
    try:
        return sanitize_cli_path(raw, allow_missing=allow_missing, for_write=for_write)
    except (OSError, ValueError) as exc:
        raise log.Explained(str(exc)) from exc


def _safe_hours(raw_hours: int) -> int:
    return max(1, min(int(raw_hours), 8760))


def _build_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--diagnostic-log",
        type=Path,
        default=argparse.SUPPRESS,
        help="Write a redacted diagnostic log file on exit for AI or developer troubleshooting.",
    )
    parser = argparse.ArgumentParser(
        prog="tarcac",
        parents=[parent],
        description="TARCAC: Troubleshooting and Root Cause Analysis Checker (least-privilege, read-only).",
    )
    parser.add_argument("--version", action="version", version=f"TARCAC {__version__}")
    sub = parser.add_subparsers(dest="command")

    time_opts = argparse.ArgumentParser(add_help=False)
    time_opts.add_argument("--start", default="", help="Incident start timestamp (e.g. '2026-12-31 15:30').")
    time_opts.add_argument("--end", default="", help="Incident resolved timestamp (blank = ongoing).")
    time_opts.add_argument("--padding", type=int, default=15, help="Context buffer in minutes (default: 15).")
    time_opts.add_argument(
        "--source-tz",
        default="local",
        help="Timezone for naive local logs ('local', 'UTC', or '+HH:MM'/'-HH:MM').",
    )

    scan_p = sub.add_parser(
        "scan",
        parents=[parent, time_opts],
        help="Scan this system (read-only, least privilege) and report findings.",
    )
    scan_p.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24).")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON instead of Markdown.")
    scan_p.add_argument("--out", type=Path, default=None, help="Write report to file instead of stdout.")
    scan_p.add_argument("--no-redact", action="store_true", help="Disable secret/path redaction in output.")

    analyze_p = sub.add_parser(
        "analyze",
        parents=[parent, time_opts],
        help="Analyze uploaded log files, folders, or ZIP/tar archives offline.",
    )
    analyze_p.add_argument("paths", nargs="+", type=Path, help="Files, folders, or archives to analyze.")
    analyze_p.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON instead of Markdown."
    )
    analyze_p.add_argument("--out", type=Path, default=None, help="Write report to file instead of stdout.")
    analyze_p.add_argument(
        "--no-redact", action="store_true", help="Disable secret/path redaction in output."
    )

    collect_p = sub.add_parser(
        "collect",
        parents=[parent],
        help="Read-only collector that bundles system & app logs into a ZIP for unprivileged offline review.",
    )
    collect_p.add_argument("--out", type=Path, required=True, help="Output ZIP bundle path.")
    collect_p.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24).")
    collect_p.add_argument("--read-only", action="store_true", help="Explicit read-only marker flag.")

    sub.add_parser("agent", parents=[parent], help="Start the MCP stdio server for external AI agents.")
    sub.add_parser(
        "selftest",
        parents=[parent],
        help="Verify redaction, rule engine, timeline correlation, and privilege posture.",
    )
    return parser


def _emit_report(session: Session, *, as_json: bool, out: Path | None, redact: bool) -> int:
    text = (
        json.dumps(session.to_dict(redact=redact), indent=2, ensure_ascii=False) + "\n"
        if as_json
        else session.export_markdown(redact=redact)
    )
    if out:
        safe_out = _safe_cli_path(out, allow_missing=True, for_write=True)
        safe_out.parent.mkdir(parents=True, exist_ok=True)
        safe_out.write_text(text, "utf-8")
        print(f"Wrote TARCAC report to {safe_out}")
    else:
        print(text, end="")
    return 0


def _run_selftest() -> int:
    """Verify core safety invariants: redaction, deterministic detection, timeline correlation, privilege check."""
    synthetic_jwt = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiJ0ZXN0In0", "sig" + "1234567890"))
    sample_header = f"Authorization: Bearer {synthetic_jwt}"
    redacted = redaction.redact_text(sample_header)
    if "hbGciOi" in redacted:
        raise log.Explained("Selftest failed: JWT token was not redacted.")

    session = Session()
    synthetic = (
        "2026-12-31T10:00:01Z ERROR kernel: Out of memory: Killed process 4242 (postgres)\n"
        "2026-12-31T10:00:03Z ERROR systemd: postgresql.service: Main process exited, code=killed\n"
        "2026-12-31T10:00:05Z ERROR nginx: 502 Bad Gateway upstream timed out\n"
    )
    item = ingest_raw_text(
        synthetic, name="selftest.log", origin="selftest", kind="uploaded", software="selftest"
    )
    session.ingested[item.source.source_id] = item
    session.recompute()
    rule_ids = {f.rule_id for f in session.findings}
    if "SYS-OOM" not in rule_ids or not session.timeline:
        raise log.Explained("Selftest failed: synthetic OOM / cascade timeline was not detected.")

    priv = privilege.inspect_privileges()
    print(f"TARCAC {__version__} selftest: OK")
    print("- Redaction check: PASS")
    print(
        f"- Rules & correlation check: PASS ({len(session.findings)} findings, {len(session.timeline)} cluster)"
    )
    print(f"- Privilege posture: {priv.level} ({priv.summary})")
    return 0


def _apply_time_args(session: Session, args: argparse.Namespace) -> None:
    from tarcac.core.time_utils import IncidentWindow, parse_timezone_spec, parse_user_timestamp

    tz = parse_timezone_spec(getattr(args, "source_tz", "local"))
    if getattr(args, "source_tz", "local") != "local":
        session.set_source_timezone(tz)
    start_dt = parse_user_timestamp(getattr(args, "start", ""), default_tz=tz, end_of_period=False)
    end_dt = parse_user_timestamp(getattr(args, "end", ""), default_tz=tz, end_of_period=True)
    if start_dt or end_dt:
        session.set_incident_window(
            IncidentWindow(start_utc=start_dt, end_utc=end_dt, padding_minutes=getattr(args, "padding", 15))
        )


def _dispatch_command(args: argparse.Namespace) -> int:
    if args.command is None:
        from tarcac.gui.app import launch

        return launch()
    if args.command == "agent":
        return mcp_server.main()
    if args.command == "selftest":
        return _run_selftest()
    if args.command == "collect":
        safe_out = _safe_cli_path(args.out, allow_missing=True, for_write=True)
        out = create_collection_bundle(safe_out, hours=_safe_hours(args.hours))
        print(f"Collected read-only log bundle: {out}")
        return 0
    session = Session()
    if args.command == "scan":
        session.scan_live(hours=_safe_hours(args.hours))
    else:
        safe_paths = [_safe_cli_path(p, allow_missing=True) for p in args.paths]
        session.add_paths(safe_paths)
    _apply_time_args(session, args)
    return _emit_report(session, as_json=args.as_json, out=args.out, redact=not args.no_redact)


def run_cli(argv: list[str] | None = None) -> int:
    log.catch_everything()
    parser = _build_parser()
    args = parser.parse_args(argv)
    exit_code = 0
    try:
        exit_code = _dispatch_command(args)
    except Exception as exc:  # noqa: BLE001
        log.failed("cli", f"Command '{args.command or 'gui'}' failed", exc)
        report = log.format_ai_bug_report(f"CLI {args.command or 'gui'} failure", str(exc), exc)
        print(report, file=sys.stderr)
        exit_code = 1
    finally:
        diag_path = getattr(args, "diagnostic_log", None)
        if diag_path:
            safe_diag = _safe_cli_path(diag_path, allow_missing=True, for_write=True)
            safe_diag.parent.mkdir(parents=True, exist_ok=True)
            safe_diag.write_text(log.written(), "utf-8")
    return exit_code
