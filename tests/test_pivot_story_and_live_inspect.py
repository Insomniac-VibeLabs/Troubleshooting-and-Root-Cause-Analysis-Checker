# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for provider-scoped rules, BugCheck decoding, cross-log pivoting, Story Graph, timezones, and live inspection."""

from __future__ import annotations

import json
from pathlib import Path

from tarcac.agent import live_inspect
from tarcac.agent.tools import RcaTools
from tarcac.cli import run_cli
from tarcac.core.intake import ingest_raw_text
from tarcac.core.parsers import parse_windows_xml
from tarcac.core.rules import decode_event_insight, evaluate_rules
from tarcac.core.session import Session
from tarcac.core.time_utils import IncidentWindow, parse_timezone_spec, parse_user_timestamp


def test_processor_power_event_55_does_not_trigger_storage_io() -> None:
    """Regression test: Windows Kernel-Processor-Power Event 55 must NOT fire SYS-DISK-IO."""
    xml = """
    <Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Microsoft-Windows-Kernel-Processor-Power" />
          <EventID>55</EventID>
          <Level>4</Level>
          <TimeCreated SystemTime="2026-12-31T01:41:52.860Z" />
        </System>
        <EventData>
          <Data Name="Group">0</Data>
          <Data Name="Number">15</Data>
          <Data Name="NominalFrequency">4700</Data>
        </EventData>
      </Event>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Ntfs" />
          <EventID>55</EventID>
          <Level>2</Level>
          <TimeCreated SystemTime="2026-12-31T01:45:00.000Z" />
        </System>
        <EventData>
          <Data Name="DriveName">\\Device\\HarddiskVolume3</Data>
          <Data Name="Error">File system structure on disk is corrupt</Data>
        </EventData>
      </Event>
    </Events>
    """
    events = parse_windows_xml(xml, "sys1", "EventLog-System.xml")
    findings = evaluate_rules(events)
    disk_findings = [f for f in findings if f.rule_id == "SYS-DISK-IO"]
    assert len(disk_findings) == 1
    assert disk_findings[0].occurrences == 1
    assert "HarddiskVolume3" in disk_findings[0].likely_cause


def test_bugcheck_code_decoding_and_pivot_story_graph() -> None:
    sys_xml = """
    <Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Microsoft-Windows-WHEA-Logger" />
          <EventID>18</EventID>
          <Level>2</Level>
          <TimeCreated SystemTime="2026-12-31T10:00:00.000Z" />
        </System>
        <EventData>
          <Data Name="ErrorSource">Machine Check Exception in nvlddmkm.sys</Data>
        </EventData>
      </Event>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Microsoft-Windows-Kernel-Power" />
          <EventID>41</EventID>
          <Level>1</Level>
          <TimeCreated SystemTime="2026-12-31T10:00:15.000Z" />
        </System>
        <EventData>
          <Data Name="BugcheckCode">0x116</Data>
          <Data Name="PowerButtonTimestamp">0</Data>
          <Data Name="Driver">nvlddmkm.sys</Data>
        </EventData>
      </Event>
    </Events>
    """
    app_log = "2026-12-31T10:00:10Z ERROR display: GPU driver nvlddmkm.sys stopped responding\n"
    session = Session()
    s1 = ingest_raw_text(sys_xml, name="EventLog-System.xml", origin="wevtutil:System", kind="eventlog")
    s2 = ingest_raw_text(app_log, name="gpu.log", origin="gpu.log", kind="application")
    session.ingested[s1.source.source_id] = s1
    session.ingested[s2.source.source_id] = s2
    session.recompute()

    crash = next((f for f in session.findings if f.rule_id == "SYS-KERNEL-CRASH"), None)
    assert crash is not None
    assert "VIDEO_TDR_FAILURE" in crash.likely_cause

    pivot = session.pivot_finding(crash.finding_id)
    assert pivot is not None
    assert len(pivot.preceding_events) >= 1
    assert any(e.source_name == "gpu.log" for e in pivot.preceding_events)
    assert len(pivot.nodes) >= 2
    assert len(pivot.edges) >= 1
    assert "flowchart LR" in pivot.to_mermaid()
    assert "VIDEO_TDR_FAILURE" in decode_event_insight(pivot.pivot_event)


def test_utc_and_machine_local_timestamp_correlation() -> None:
    """UTC/Zulu log at 23:00:05Z must align with machine-local (UTC-08:00) log at 15:00:00."""
    utc_log = "2026-12-31T23:00:05Z ERROR postgres: database is locked\n"
    local_log = "2026-12-31 15:00:00 ERROR kernel: No space left on device\n"

    session = Session()
    a = ingest_raw_text(utc_log, name="db.log", origin="db.log", kind="application")
    b = ingest_raw_text(local_log, name="local.log", origin="local.log", kind="system")
    session.ingested[a.source.source_id] = a
    session.ingested[b.source.source_id] = b
    session.set_source_timezone(parse_timezone_spec("UTC-08:00"))

    tz_info = session.timezone_summary()
    assert tz_info["mixed_timezones"] is True
    assert tz_info["source_tz_offset"] == "UTC-08:00"
    assert len(session.timeline) == 1
    assert session.timeline[0].event_count == 2
    assert "No space left on device" in session.timeline[0].trigger_event.excerpt


def test_incident_window_filters_unrelated_events(tmp_path: Path) -> None:
    sample = tmp_path / "mixed.log"
    sample.write_text(
        "2026-12-30T08:00:00Z ERROR kernel: Out of memory: Killed process 10 (old)\n"
        "2026-12-31T15:05:00Z ERROR nginx: 502 Bad Gateway\n",
        "utf-8",
    )
    out_json = tmp_path / "windowed.json"
    rc = run_cli(
        [
            "analyze",
            str(sample),
            "--start",
            "2026-12-31 15:00",
            "--end",
            "2026-12-31 15:10",
            "--source-tz",
            "UTC",
            "--json",
            "--out",
            str(out_json),
        ]
    )
    assert rc == 0
    data = json.loads(out_json.read_text("utf-8"))
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert "APP-HTTP-5XX" in rule_ids
    assert "SYS-OOM" not in rule_ids

    win = IncidentWindow(
        start_utc=parse_user_timestamp("2026-12-31 15:00", default_tz=parse_timezone_spec("UTC")),
        end_utc=parse_user_timestamp("2026-12-31 15:10", default_tz=parse_timezone_spec("UTC")),
        padding_minutes=5,
    )
    assert win.active is True


def test_live_inspection_tools_security_and_opt_in(tmp_path: Path, monkeypatch: object) -> None:
    session = Session()
    # Disabled by default
    tools_off = RcaTools(session, allow_live_inspection=False)
    assert "disabled" in json.loads(tools_off.inspect_crash_dumps())["error"].lower()
    assert (
        "unknown or disabled" in json.loads(tools_off.dispatch("inspect_storage_health", {}))["error"].lower()
    )

    # Enabled read-only checks
    tools_on = RcaTools(session, allow_live_inspection=True)
    assert "crash_dumps" in json.loads(tools_on.dispatch("inspect_crash_dumps", {}))
    assert isinstance(json.loads(tools_on.dispatch("inspect_storage_health", {})), dict)
    assert isinstance(json.loads(tools_on.dispatch("inspect_recent_changes", {})), dict)
    assert isinstance(json.loads(tools_on.dispatch("inspect_drivers_or_service", {})), dict)
    assert isinstance(json.loads(tools_on.dispatch("inspect_network_state", {})), dict)
    # Invalid service name with shell metacharacters must be rejected
    bad_svc = json.loads(tools_on.dispatch("inspect_drivers_or_service", {"name": "nginx; id"}))
    assert "invalid" in bad_svc["error"].lower()
    # Reading sensitive or non-allowlisted files must be rejected on both Windows & Linux
    allowed_dir = tmp_path / "allowed_logs"
    allowed_dir.mkdir()
    monkeypatch.setattr(live_inspect, "allowed_log_roots", lambda: (allowed_dir.resolve(),))  # type: ignore[attr-defined]

    good_log = allowed_dir / "app.log"
    good_log.write_text("2026-12-31T10:00:00Z ERROR ok\n", "utf-8")
    good_res = live_inspect.read_allowed_log_file(str(good_log))
    assert good_res["lines_returned"] == 1

    secret_file = allowed_dir / ".env"
    secret_file.write_text("KEY=1234", "utf-8")
    blocked = live_inspect.read_allowed_log_file(str(secret_file))
    assert "error" in blocked

    outside = tmp_path / "outside.log"
    outside.write_text("hello", "utf-8")
    blocked_root = live_inspect.read_allowed_log_file(str(outside))
    assert "allowlisted" in blocked_root["error"].lower()
