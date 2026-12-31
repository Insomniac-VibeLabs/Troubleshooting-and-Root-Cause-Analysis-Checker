# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for multi-format log parsers and text sanitization."""

from __future__ import annotations

from tarcac.core.models import Severity, clean_text
from tarcac.core.parsers import parse_json_array, parse_log_text, parse_windows_xml


def test_clean_text_strips_ansi_and_control_chars() -> None:
    raw = "\x1b[31mERROR\x1b[0m\x00 line1\nline2"
    assert clean_text(raw) == "ERROR line1 line2"
    assert clean_text(raw, keep_newlines=True) == "ERROR line1\nline2"
    assert clean_text("abcdefgh", limit=5) == "abcd…"


def test_parse_iso_and_multiline_traceback() -> None:
    sample = (
        "2026-12-31T10:15:00Z ERROR worker: Unhandled exception in job\n"
        "Traceback (most recent call last):\n"
        '  File "/app/worker.py", line 42, in run\n'
        "    raise ValueError('bad payload')\n"
    )
    events = parse_log_text(sample, "src1", "worker.log")
    assert len(events) == 1
    assert events[0].severity == Severity.ERROR
    assert events[0].program == "worker"
    assert "Traceback" in events[0].message
    assert "worker.py" in events[0].message


def test_parse_syslog_and_jsonl() -> None:
    syslog = "Dec 31 09:00:01 web01 sshd[1234]: Failed password for admin from 10.0.0.5\n"
    sys_events = parse_log_text(syslog, "s1", "auth.log")
    assert len(sys_events) == 1
    assert sys_events[0].program == "sshd"
    assert sys_events[0].severity == Severity.ERROR

    jsonl = (
        '{"__REALTIME_TIMESTAMP": "1735640000000000", "PRIORITY": "3", '
        '"SYSLOG_IDENTIFIER": "postgres", "MESSAGE": "FATAL: too many connections"}\n'
    )
    j_events = parse_log_text(jsonl, "s2", "journal.jsonl")
    assert len(j_events) == 1
    assert j_events[0].program == "postgres"
    assert j_events[0].severity == Severity.ERROR
    assert j_events[0].timestamp is not None


def test_parse_windows_event_xml() -> None:
    xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Service Control Manager" />
        <EventID>7031</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-31T12:00:00.000Z" />
      </System>
      <EventData>
        <Data Name="param1">MyAppService</Data>
        <Data Name="param2">terminated unexpectedly</Data>
      </EventData>
    </Event>
    """
    events = parse_windows_xml(xml, "win1", "EventLog-System.xml")
    assert len(events) == 1
    assert events[0].event_id == "7031"
    assert events[0].severity == Severity.ERROR
    assert "MyAppService" in events[0].message


def test_parse_json_array() -> None:
    events = parse_json_array(
        [{"timestamp": "2026-12-31T11:00:00Z", "level": "WARNING", "message": "Disk nearly full"}],
        "arr1",
        "events.json",
    )
    assert len(events) == 1
    assert events[0].severity == Severity.WARNING
