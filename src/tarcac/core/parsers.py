# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Multi-format log parser and event normalizer for OS and application logs."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from tarcac.core.models import LogEvent, Severity, clean_text
from tarcac.core.time_utils import local_timezone

MAX_MESSAGE_LEN = 1200
MAX_EVENTS_PER_SOURCE = 25_000

_ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?:[\[\(]?(?P<lvl>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|ALERT|EMERG)[\]\)]?\s+)?"
    r"(?:(?P<prog>[A-Za-z0-9_.\-/]{1,48})(?:\[\d+\])?:\s+)?(?P<msg>.*)$",
    re.IGNORECASE,
)
_PREFIXED_ISO_LINE = re.compile(
    r"^(?:(?P<slvl>[EWICDFTV])\s+)?\[?"
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?)"
    r"\]?\s+"
    r"(?:(?P<lvl>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|ALERT|EMERG)\s+)?"
    r"(?:\[(?P<bprog>[A-Za-z0-9_.\-]{2,48})\]:?\s+)?(?P<msg>.*)$",
    re.IGNORECASE,
)
_SHORT_LEVEL_MAP: dict[str, str] = {
    "c": "critical",
    "f": "fatal",
    "e": "error",
    "w": "warning",
    "i": "info",
    "d": "debug",
    "t": "trace",
    "v": "debug",
}
_SPACE_OFFSET_RE = re.compile(r"\s+([+-]\d{2}:?\d{2}|Z)$")
_SYSLOG_3164 = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[A-Za-z0-9_.\-/]{1,48})(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
_BRACKET_LEVEL = re.compile(
    r"\b(?P<lvl>CRITICAL|FATAL|PANIC|EMERG|ALERT|ERROR|ERR|FAIL(?:ED|URE)?|WARNING|WARN|NOTICE|INFO|DEBUG|TRACE)\b",
    re.IGNORECASE,
)
_EVENT_ID_HINT = re.compile(r"\bEvent\s?ID(?:[:=#]\s*|\s+)(\d{1,6})\b", re.IGNORECASE)
_INDENT_CONTINUATION = re.compile(r"^(?:\t+\S| {2,}\S)")
_MARKER_CONTINUATION = re.compile(
    r"^ ?(?:Caused by:|Traceback \(most recent call last\):|\.\.\.\s+\d+\s+more|--- End of)"
)


def _is_continuation(line: str) -> bool:
    return bool(_INDENT_CONTINUATION.match(line) or _MARKER_CONTINUATION.match(line))


_LEVEL_MAP: dict[str, Severity] = {
    "emerg": Severity.CRITICAL,
    "emergency": Severity.CRITICAL,
    "alert": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "critical": Severity.CRITICAL,
    "fatal": Severity.CRITICAL,
    "panic": Severity.CRITICAL,
    "0": Severity.CRITICAL,
    "1": Severity.CRITICAL,
    "2": Severity.CRITICAL,
    "err": Severity.ERROR,
    "error": Severity.ERROR,
    "fail": Severity.ERROR,
    "failed": Severity.ERROR,
    "failure": Severity.ERROR,
    "3": Severity.ERROR,
    "warn": Severity.WARNING,
    "warning": Severity.WARNING,
    "4": Severity.WARNING,
    "notice": Severity.INFO,
    "info": Severity.INFO,
    "information": Severity.INFO,
    "5": Severity.INFO,
    "6": Severity.INFO,
    "debug": Severity.DEBUG,
    "trace": Severity.DEBUG,
    "7": Severity.DEBUG,
}


def map_severity(token: str | int | None, fallback_text: str = "") -> Severity:
    """Normalize a level name or numeric syslog/Windows Event level to Severity."""
    if token is not None:
        key = str(token).strip().lower()
        if key in _LEVEL_MAP:
            return _LEVEL_MAP[key]
    if fallback_text:
        match = _BRACKET_LEVEL.search(fallback_text[:240])
        if match:
            return _LEVEL_MAP.get(match.group("lvl").lower(), Severity.INFO)
    return Severity.INFO


def parse_timestamp_with_origin(
    raw: str | int | float | None,
    *,
    naive_tz: tzinfo | None = None,
) -> tuple[datetime | None, str]:
    """Parse ISO-8601, epoch (s/ms/us), or RFC-3164 timestamps into UTC plus tz_origin."""
    if raw is None or raw == "":
        return None, "none"
    if isinstance(raw, (int, float)):
        return _from_epoch(float(raw)), "utc"
    text = str(raw).strip()
    if text.isdigit():
        return _from_epoch(float(text)), "utc"
    tz = naive_tz or local_timezone()
    normalized = _SPACE_OFFSET_RE.sub(r"\1", text.replace(",", ".")).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is not None:
            origin = "utc" if dt.utcoffset() == timedelta(0) else "offset"
            return dt.astimezone(UTC), origin
        return dt.replace(tzinfo=tz).astimezone(UTC), "assumed_local"
    except ValueError:
        parsed = _parse_syslog_date(text, tz)
        return (parsed, "assumed_local") if parsed else (None, "none")


def parse_timestamp(raw: str | int | float | None, *, naive_tz: tzinfo | None = None) -> datetime | None:
    """Parse ISO-8601, epoch (s/ms/us), or RFC-3164 syslog timestamps into UTC datetime."""
    dt, _ = parse_timestamp_with_origin(raw, naive_tz=naive_tz)
    return dt


def _from_epoch(value: float) -> datetime | None:
    if value > 1e14:  # microseconds (journald __REALTIME_TIMESTAMP)
        value /= 1_000_000.0
    elif value > 1e11:  # milliseconds
        value /= 1_000.0
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OSError, OverflowError, ValueError):
        return None


def _parse_syslog_date(text: str, tz: tzinfo) -> datetime | None:
    year = datetime.now(tz=tz).year
    for fmt in ("%b %d %H:%M:%S %Y", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
        candidate = f"{text} {year}" if fmt.startswith("%b") else text
        try:
            return datetime.strptime(candidate, fmt).replace(tzinfo=tz).astimezone(UTC)
        except ValueError:
            continue
    return None


def _extract_event_id(text: str) -> str:
    match = _EVENT_ID_HINT.search(text[:300])
    return match.group(1) if match else ""


def _first_present(obj: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if obj.get(key) not in (None, ""):
            return obj[key]
    return None


def _parse_json_line(
    line: str,
    source_id: str,
    source_name: str,
    line_number: int,
    default_program: str,
    *,
    naive_tz: tzinfo | None = None,
) -> LogEvent | None:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    ts_val = _first_present(
        obj, ("timestamp", "@timestamp", "time", "ts", "__REALTIME_TIMESTAMP", "TimeCreated")
    )
    msg_val = _first_present(obj, ("message", "MESSAGE", "msg", "error", "RenderedDescription"))
    msg_str = clean_text(
        str(msg_val if msg_val is not None else json.dumps(obj, ensure_ascii=False)), MAX_MESSAGE_LEN
    )
    lvl_val = _first_present(obj, ("level", "severity", "PRIORITY", "Level"))
    prog_val = (
        _first_present(
            obj, ("SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT", "service", "logger", "ProviderName", "program")
        )
        or default_program
    )
    raw_id = _first_present(obj, ("EventID", "event_id", "Id"))
    event_id = str(raw_id) if raw_id is not None else _extract_event_id(msg_str)
    ts, tz_origin = parse_timestamp_with_origin(ts_val, naive_tz=naive_tz)
    return LogEvent(
        source_id=source_id,
        source_name=source_name,
        line_number=line_number,
        timestamp=ts,
        severity=map_severity(lvl_val, msg_str),
        program=clean_text(str(prog_val), 80),
        message=msg_str,
        event_id=clean_text(event_id, 24),
        raw_excerpt=clean_text(line, 400),
        tz_origin=tz_origin,
    )


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _win_level_to_severity(level_text: str) -> Severity:
    mapping = {
        "1": Severity.CRITICAL,
        "2": Severity.ERROR,
        "3": Severity.WARNING,
        "4": Severity.INFO,
        "5": Severity.DEBUG,
    }
    return mapping.get(level_text.strip(), Severity.INFO)


def parse_windows_xml(
    text: str,
    source_id: str,
    source_name: str,
    default_program: str = "windows-event",
    *,
    naive_tz: tzinfo | None = None,
) -> list[LogEvent]:
    """Parse Windows Event Log XML output (e.g. from wevtutil qe /f:xml)."""
    wrapped = text.strip()
    if not wrapped:
        return []
    if not wrapped.startswith("<Events"):
        wrapped = f"<Events>{wrapped}</Events>"
    try:
        root = ET.fromstring(wrapped)  # noqa: S314
    except ET.ParseError:
        return []
    events: list[LogEvent] = []
    for idx, elem in enumerate(root.iter(), start=1):
        if _strip_ns(elem.tag) != "Event":
            continue
        event = _xml_event_to_log_event(elem, source_id, source_name, idx, default_program, naive_tz=naive_tz)
        if event is not None:
            events.append(event)
        if len(events) >= MAX_EVENTS_PER_SOURCE:
            break
    return events


def _apply_xml_child(child: ET.Element, fields: dict[str, str], data_parts: list[str]) -> None:
    tag = _strip_ns(child.tag)
    if tag == "Provider" and (name := child.attrib.get("Name")):
        fields["provider"] = name
        return
    if tag == "TimeCreated" and (sys_time := child.attrib.get("SystemTime")):
        fields["ts_raw"] = sys_time
        return
    text = child.text.strip() if child.text else ""
    if not text:
        return
    if tag in ("EventID", "Level"):
        fields[tag] = text
    elif tag in ("Data", "Message"):
        key = child.attrib.get("Name", "")
        data_parts.append(f"{key}={text}" if key else text)


def _extract_xml_fields(
    elem: ET.Element, default_program: str
) -> tuple[str, str, str, str | None, list[str]]:
    fields: dict[str, str] = {"provider": default_program, "EventID": "", "Level": "4", "ts_raw": ""}
    data_parts: list[str] = []
    for child in elem.iter():
        _apply_xml_child(child, fields, data_parts)
    return fields["provider"], fields["EventID"], fields["Level"], fields["ts_raw"] or None, data_parts


def _xml_event_to_log_event(
    elem: ET.Element,
    source_id: str,
    source_name: str,
    index: int,
    default_program: str,
    *,
    naive_tz: tzinfo | None = None,
) -> LogEvent | None:
    provider, event_id, level, ts_raw, data_parts = _extract_xml_fields(elem, default_program)
    message = "; ".join(data_parts) or f"Event {event_id} from {provider}"
    ts, tz_origin = parse_timestamp_with_origin(ts_raw, naive_tz=naive_tz)
    return LogEvent(
        source_id=source_id,
        source_name=source_name,
        line_number=index,
        timestamp=ts,
        severity=_win_level_to_severity(level),
        program=clean_text(provider, 80),
        message=clean_text(message, MAX_MESSAGE_LEN),
        event_id=clean_text(event_id, 24),
        raw_excerpt=clean_text(message, 400),
        tz_origin=tz_origin,
    )


def _parse_text_line(
    line: str,
    source_id: str,
    source_name: str,
    line_number: int,
    default_program: str,
    *,
    naive_tz: tzinfo | None = None,
) -> LogEvent:
    iso = _ISO_LINE.match(line)
    if iso:
        msg = clean_text(iso.group("msg"), MAX_MESSAGE_LEN)
        prog = clean_text(iso.group("prog") or default_program, 80)
        ts, tz_origin = parse_timestamp_with_origin(iso.group("ts"), naive_tz=naive_tz)
        return LogEvent(
            source_id=source_id,
            source_name=source_name,
            line_number=line_number,
            timestamp=ts,
            severity=map_severity(iso.group("lvl"), msg),
            program=prog,
            message=msg,
            event_id=_extract_event_id(msg),
            raw_excerpt=clean_text(line, 400),
            tz_origin=tz_origin,
        )
    prefixed = _PREFIXED_ISO_LINE.match(line)
    if prefixed:
        msg = clean_text(prefixed.group("msg"), MAX_MESSAGE_LEN)
        raw_lvl = prefixed.group("lvl") or _SHORT_LEVEL_MAP.get((prefixed.group("slvl") or "").lower())
        prog = clean_text(prefixed.group("bprog") or default_program, 80)
        ts, tz_origin = parse_timestamp_with_origin(prefixed.group("ts"), naive_tz=naive_tz)
        return LogEvent(
            source_id=source_id,
            source_name=source_name,
            line_number=line_number,
            timestamp=ts,
            severity=map_severity(raw_lvl, msg),
            program=prog,
            message=msg,
            event_id=_extract_event_id(msg),
            raw_excerpt=clean_text(line, 400),
            tz_origin=tz_origin,
        )
    sys_match = _SYSLOG_3164.match(line)
    if sys_match:
        ts_str = f"{sys_match.group('mon')} {sys_match.group('day')} {sys_match.group('time')}"
        msg = clean_text(sys_match.group("msg"), MAX_MESSAGE_LEN)
        ts, tz_origin = parse_timestamp_with_origin(ts_str, naive_tz=naive_tz)
        return LogEvent(
            source_id=source_id,
            source_name=source_name,
            line_number=line_number,
            timestamp=ts,
            severity=map_severity(None, msg),
            program=clean_text(sys_match.group("prog"), 80),
            message=msg,
            event_id=_extract_event_id(msg),
            raw_excerpt=clean_text(line, 400),
            tz_origin=tz_origin,
        )
    msg = clean_text(line, MAX_MESSAGE_LEN)
    return LogEvent(
        source_id=source_id,
        source_name=source_name,
        line_number=line_number,
        timestamp=None,
        severity=map_severity(None, msg),
        program=clean_text(default_program, 80),
        message=msg,
        event_id=_extract_event_id(msg),
        raw_excerpt=clean_text(line, 400),
        tz_origin="none",
    )


def _merge_continuation(previous: LogEvent, extra_line: str) -> LogEvent:
    merged_msg = clean_text(f"{previous.message} | {extra_line.strip()}", MAX_MESSAGE_LEN)
    return LogEvent(
        source_id=previous.source_id,
        source_name=previous.source_name,
        line_number=previous.line_number,
        timestamp=previous.timestamp,
        severity=previous.severity,
        program=previous.program,
        message=merged_msg,
        event_id=previous.event_id,
        raw_excerpt=previous.raw_excerpt,
        tz_origin=previous.tz_origin,
    )


def _ingest_line_into(
    events: list[LogEvent],
    raw_line: str,
    line_no: int,
    *,
    source_id: str,
    source_name: str,
    program: str,
    naive_tz: tzinfo | None,
) -> None:
    if raw_line.lstrip().startswith("{"):
        parsed_json = _parse_json_line(raw_line, source_id, source_name, line_no, program, naive_tz=naive_tz)
        if parsed_json is not None:
            events.append(parsed_json)
            return
    if events and _is_continuation(raw_line):
        events[-1] = _merge_continuation(events[-1], raw_line)
        return
    events.append(_parse_text_line(raw_line, source_id, source_name, line_no, program, naive_tz=naive_tz))


def parse_log_text(
    text: str,
    source_id: str,
    source_name: str,
    default_program: str = "",
    *,
    naive_tz: tzinfo | None = None,
) -> list[LogEvent]:
    """Auto-detect and parse XML, JSONL, syslog, ISO-timestamped, or plain-text log content."""
    program = default_program or source_name
    stripped = text.lstrip()
    if stripped.startswith(("<Event", "<Events", "<?xml")):
        xml_events = parse_windows_xml(stripped, source_id, source_name, program, naive_tz=naive_tz)
        if xml_events:
            return xml_events

    events: list[LogEvent] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        _ingest_line_into(
            events,
            raw_line,
            line_no,
            source_id=source_id,
            source_name=source_name,
            program=program,
            naive_tz=naive_tz,
        )
        if len(events) >= MAX_EVENTS_PER_SOURCE:
            break
    return events


def parse_json_array(
    data: Any,
    source_id: str,
    source_name: str,
    default_program: str = "",
    *,
    naive_tz: tzinfo | None = None,
) -> list[LogEvent]:
    """Parse a JSON list of event objects."""
    if not isinstance(data, list):
        return []
    events: list[LogEvent] = []
    for idx, item in enumerate(data[:MAX_EVENTS_PER_SOURCE], start=1):
        if isinstance(item, dict):
            ev = _parse_json_line(
                json.dumps(item, ensure_ascii=False),
                source_id,
                source_name,
                idx,
                default_program or source_name,
                naive_tz=naive_tz,
            )
            if ev is not None:
                events.append(ev)
    return events
