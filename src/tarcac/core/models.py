# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Typed data models and text sanitization for TARCAC troubleshooting sessions."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class Severity(StrEnum):
    """Normalized severity levels across OS and application logs."""

    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    DEBUG = "debug"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.ERROR: 3,
            Severity.WARNING: 2,
            Severity.INFO: 1,
            Severity.DEBUG: 0,
        }[self]


def clean_text(text: str, limit: int = 2000, *, keep_newlines: bool = False) -> str:
    """Strip ANSI escapes and unsafe control characters and enforce a length bound."""
    cleaned = _ANSI_ESCAPE.sub("", text)
    cleaned = _CTRL_CHARS.sub("", cleaned)
    if not keep_newlines:
        cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    else:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if len(cleaned) > limit:
        return f"{cleaned[: max(limit - 1, 0)]}…"
    return cleaned


@dataclass(frozen=True)
class LogEvent:
    """One normalized event extracted from a system or application log."""

    source_id: str
    source_name: str
    line_number: int
    timestamp: datetime | None
    severity: Severity
    program: str
    message: str
    event_id: str = ""
    raw_excerpt: str = ""
    tz_origin: str = "explicit"  # "utc", "offset", "assumed_local", or "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_name": self.source_name,
            "line_number": self.line_number,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "tz_origin": self.tz_origin,
            "severity": self.severity.value,
            "program": self.program,
            "event_id": self.event_id,
            "message": self.message,
        }


@dataclass(frozen=True)
class LogSource:
    """Metadata for a single collected or uploaded log source."""

    source_id: str
    name: str
    kind: str  # "system", "application", "uploaded", "journal", "eventlog"
    origin: str  # sanitized path or origin label
    software: str = ""
    bytes_read: int = 0
    total_bytes: int = 0
    truncated: bool = False
    event_count: int = 0
    error_count: int = 0
    warning_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SoftwareItem:
    """An installed application, package, or service discovered on the host."""

    name: str
    version: str = ""
    kind: str = "application"  # "application", "service", "package"
    status: str = ""  # e.g. "running", "failed", "stopped", "installed"
    log_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "kind": self.kind,
            "status": self.status,
            "log_paths": list(self.log_paths),
        }


@dataclass(frozen=True)
class AccessGap:
    """A log or diagnostic source skipped due to least-privilege permissions."""

    target: str
    reason: str
    least_privilege_hint: str
    category: str = "system"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiskUsageInfo:
    """Free/total disk capacity for a mounted filesystem or drive."""

    mount: str
    total_gb: float
    free_gb: float
    percent_used: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SystemSnapshot:
    """Lightweight, read-only health snapshot of the problem host (when scanning live)."""

    hostname: str = ""
    os_name: str = ""
    os_version: str = ""
    kernel: str = ""
    architecture: str = ""
    cpu_count: int = 0
    memory_total_gb: float | None = None
    memory_available_gb: float | None = None
    uptime_seconds: float | None = None
    privilege_level: str = "standard"
    privilege_groups: tuple[str, ...] = ()
    disks: tuple[DiskUsageInfo, ...] = ()
    failed_services: tuple[str, ...] = ()
    collected_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "kernel": self.kernel,
            "architecture": self.architecture,
            "cpu_count": self.cpu_count,
            "memory_total_gb": self.memory_total_gb,
            "memory_available_gb": self.memory_available_gb,
            "uptime_seconds": self.uptime_seconds,
            "privilege_level": self.privilege_level,
            "privilege_groups": list(self.privilege_groups),
            "disks": [d.to_dict() for d in self.disks],
            "failed_services": list(self.failed_services),
            "collected_at": self.collected_at,
        }


@dataclass(frozen=True)
class EvidenceRef:
    """Pointer to a specific log line supporting a finding or RCA hypothesis."""

    source_id: str
    source_name: str
    line_number: int
    timestamp: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """A deterministic 'low-hanging fruit' issue detected by TARCAC's built-in rules."""

    finding_id: str
    rule_id: str
    category: str
    title: str
    severity: Severity
    summary: str
    likely_cause: str
    next_steps: tuple[str, ...]
    occurrences: int
    first_seen: str
    last_seen: str
    affected_sources: tuple[str, ...]
    evidence: tuple[EvidenceRef, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity.value,
            "summary": self.summary,
            "likely_cause": self.likely_cause,
            "next_steps": list(self.next_steps),
            "occurrences": self.occurrences,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "affected_sources": list(self.affected_sources),
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass(frozen=True)
class TimelineCluster:
    """Correlated burst of events across logs showing earliest trigger vs cascade."""

    cluster_id: str
    start_time: str
    end_time: str
    severity: Severity
    trigger_event: EvidenceRef
    cascade_summary: str
    event_count: int
    sources: tuple[str, ...]
    programs: tuple[str, ...]
    sample_events: tuple[EvidenceRef, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "severity": self.severity.value,
            "trigger_event": self.trigger_event.to_dict(),
            "cascade_summary": self.cascade_summary,
            "event_count": self.event_count,
            "sources": list(self.sources),
            "programs": list(self.programs),
            "sample_events": [e.to_dict() for e in self.sample_events],
        }


@dataclass
class RcaHypothesis:
    """Root cause analysis conclusion saved by an AI agent for user review."""

    author: str
    created_at: str
    root_cause: str
    confidence: str  # "high", "medium", "low"
    evidence_chain: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    uncertainties: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
