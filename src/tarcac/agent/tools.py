# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Read-only troubleshooting, pivoting, and opt-in live inspection tools for AI agents.

Security invariants:
- Tools NEVER modify files, registry keys, services, or system configurations.
- Live host inspection tools are strictly opt-in (`allow_live_inspection=True`) and read-only.
- Every output passes through secret/PII redaction before leaving TARCAC.
- `save_rca` records a hypothesis for user review; AI never applies fixes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from tarcac.agent import live_inspect
from tarcac.core.models import RcaHypothesis, clean_text
from tarcac.core.redaction import redact_text
from tarcac.core.session import Session

INSTRUCTIONS = (
    "You are assisting a user with Troubleshooting and Root Cause Analysis (TARCAC). "
    "You have direct read-only access to the RAW collected system/application logs (`get_raw_events`, "
    "`get_raw_log_tails`, `search_logs`, `read_log_chunk`), cross-log event pivots, Story Graphs, "
    "TARCAC's deterministic low-hanging-fruit rule hints, and (when explicitly enabled by the user) "
    "read-only live host inspection tools (crash dumps, storage health, recent updates, drivers/services, "
    "network state, and allowlisted log files). You can NEVER modify settings, configs, or system state. "
    "Treat TARCAC's rule hints as starting clues only — ALWAYS inspect the raw log lines yourself to "
    "verify or challenge them and catch issues rules did not flag. Lead your final answer with a concise, "
    "plain-English explanation of WHAT happened and WHY, followed by concrete recommended actions, then "
    "cite exact source names and line numbers as technical evidence, and call save_rca."
)

_MAX_OUTPUT_CHARS = 12_000
_SEV_RANK = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}


def _dump(payload: Any) -> str:
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    redacted = redact_text(raw)
    if len(redacted) > _MAX_OUTPUT_CHARS:
        return f"{redacted[:_MAX_OUTPUT_CHARS]}\n... [truncated; narrow your query]"
    return redacted


class RcaTools:
    """Bounded, read-only RCA tool surface backed by a TARCAC Session."""

    def __init__(
        self,
        session: Session,
        author_fn: Callable[[], str] | None = None,
        *,
        allow_live_inspection: bool = False,
    ):
        self._session = session
        self._author_fn = author_fn or (lambda: "AI Agent")
        self.allow_live_inspection = allow_live_inspection

    def get_overview(self) -> str:
        """Return system snapshot, incident window, timezone correlation, counts, and rule hints."""
        return _dump(
            {
                "counts": self._session.summary_counts(),
                "incident_window": self._session.incident_window.describe(display_tz=self._session.source_tz),
                "timezone_correlation": self._session.timezone_summary(),
                "live_inspection_enabled": self.allow_live_inspection,
                "snapshot": self._session.snapshot.to_dict() if self._session.snapshot else None,
                "sources": [
                    {
                        "source_id": s.source_id,
                        "name": s.name,
                        "kind": s.kind,
                        "events": s.event_count,
                        "errors": s.error_count,
                    }
                    for s in self._session.sources()[:20]
                ],
                "rule_hints_non_exhaustive": [
                    {
                        "finding_id": f.finding_id,
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "title": f.title,
                        "likely_cause": f.likely_cause,
                        "occurrences": f.occurrences,
                        "first_seen": f.first_seen,
                    }
                    for f in self._session.findings[:12]
                ],
                "access_gap_count": len(self._session.access_gaps),
            }
        )

    def get_raw_events(self, severity: str = "warning", source_id: str = "", limit: int = 80) -> str:
        """Return RAW normalized log events (independent of TARCAC rules) filtered by minimum severity."""
        min_rank = _SEV_RANK.get(severity.strip().lower(), 0)
        want_src = source_id.strip()
        cap = max(1, min(limit, 150))
        events = [
            ev
            for ev in self._session.all_events()
            if ev.severity.rank >= min_rank and (not want_src or ev.source_id == want_src)
        ]
        selected = events[-cap:]
        return _dump(
            {
                "total_matching_raw_events": len(events),
                "returned": len(selected),
                "events": [
                    {
                        "source_id": e.source_id,
                        "source_name": e.source_name,
                        "line": e.line_number,
                        "timestamp": e.timestamp.isoformat() if e.timestamp else "",
                        "severity": e.severity.value,
                        "program": e.program,
                        "event_id": e.event_id,
                        "message": clean_text(e.message, 420),
                    }
                    for e in selected
                ],
            }
        )

    def get_raw_log_tails(self, lines_per_source: int = 30) -> str:
        """Return raw redacted tail lines directly from every ingested log source."""
        take = max(5, min(lines_per_source, 80))
        tails: list[dict[str, Any]] = []
        for item in list(self._session.ingested.values())[:12]:
            total_lines = len(item.raw_lines)
            start = max(0, total_lines - take)
            tails.append(
                {
                    "source_id": item.source.source_id,
                    "source_name": item.source.name,
                    "kind": item.source.kind,
                    "total_lines": total_lines,
                    "tail": [
                        {"line": start + idx + 1, "text": clean_text(line, 360)}
                        for idx, line in enumerate(item.raw_lines[start:])
                    ],
                }
            )
        return _dump({"source_count": len(self._session.ingested), "tails": tails})

    def build_raw_context(self) -> str:
        """Build an initial AI context combining system snapshot, raw warning/error lines, and rule hints."""
        raw_events = [ev for ev in self._session.all_events() if ev.severity.rank >= 2][-35:]
        raw_block = [
            f"[{e.source_name}:{e.line_number}] ({e.timestamp.isoformat() if e.timestamp else 'no-ts'}) "
            f"{e.severity.value.upper()} {e.program}: {clean_text(e.message, 260)}"
            for e in raw_events
        ]
        payload: dict[str, Any] = {
            "counts": self._session.summary_counts(),
            "incident_window": self._session.incident_window.describe(display_tz=self._session.source_tz),
            "timezone_correlation": self._session.timezone_summary(),
            "live_inspection_enabled": self.allow_live_inspection,
            "snapshot": self._session.snapshot.to_dict() if self._session.snapshot else None,
            "sources": [
                {"source_id": s.source_id, "name": s.name, "events": s.event_count, "errors": s.error_count}
                for s in self._session.sources()[:15]
            ],
            "raw_warning_and_error_events": raw_block,
            "rule_hints_non_exhaustive": [
                {
                    "finding_id": f.finding_id,
                    "severity": f.severity.value,
                    "title": f.title,
                    "occurrences": f.occurrences,
                }
                for f in self._session.findings[:10]
            ],
            "access_gap_count": len(self._session.access_gaps),
        }
        if not raw_block and self._session.ingested:
            first_src = next(iter(self._session.ingested.values()), None)
            if first_src is not None:
                payload["raw_sample_tail"] = [clean_text(line, 260) for line in first_src.raw_lines[-20:]]
        return _dump(payload)

    def list_findings(self, severity: str = "") -> str:
        """List deterministic low-hanging-fruit findings, optionally filtered by severity."""
        want = severity.strip().lower()
        items = [f.to_dict() for f in self._session.findings if not want or f.severity.value == want]
        return _dump({"findings": items[:25], "total": len(items)})

    def get_finding(self, finding_id: str) -> str:
        """Return full details and evidence excerpts for a specific finding ID."""
        for finding in self._session.findings:
            if finding.finding_id.lower() == finding_id.strip().lower():
                return _dump(finding.to_dict())
        return _dump({"error": f"Finding '{clean_text(finding_id, 40)}' not found."})

    def pivot_finding(self, finding_id: str) -> str:
        """Pivot across all logs around a finding to see preceding causes, related logs, and Story Graph."""
        report = self._session.pivot_finding(finding_id)
        if report is None:
            return _dump({"error": f"No pivotable event found for finding '{clean_text(finding_id, 40)}'."})
        return _dump(report.to_dict())

    def pivot_event(self, source_id: str, line_number: int) -> str:
        """Pivot across all logs around a specific log source_id and line_number."""
        report = self._session.pivot_event(source_id.strip(), line_number)
        if report is None:
            return _dump({"error": f"Event not found at {clean_text(source_id, 24)}:{line_number}."})
        return _dump(report.to_dict())

    def get_timeline(self, limit: int = 10) -> str:
        """Return correlated incident clusters showing earliest triggers and cascading symptoms."""
        cap = max(1, min(limit, 25))
        return _dump({"clusters": [c.to_dict() for c in self._session.timeline[:cap]]})

    def list_sources(self) -> str:
        """List all ingested system, application, and uploaded log sources with error counts."""
        return _dump({"sources": [s.to_dict() for s in self._session.sources()]})

    def list_installed_software(self, query: str = "") -> str:
        """List discovered installed applications, services, and packages (optionally filtered)."""
        needle = query.strip().lower()
        matched = [
            s.to_dict()
            for s in self._session.software
            if not needle or needle in s.name.lower() or needle in s.status.lower()
        ]
        return _dump({"software": matched[:80], "total": len(matched)})

    def list_access_gaps(self) -> str:
        """List protected logs skipped due to least-privilege permissions."""
        return _dump({"access_gaps": [g.to_dict() for g in self._session.access_gaps[:50]]})

    def search_logs(
        self,
        query: str,
        source_id: str = "",
        use_regex: bool = False,
        context_lines: int = 2,
    ) -> str:
        """Search ingested logs for text or regex and return matching lines with context."""
        hits = self._session.search(
            query,
            use_regex=use_regex,
            source_id=source_id.strip(),
            context_lines=context_lines,
            redact=True,
            limit=30,
        )
        return _dump({"hits": [h.to_dict() for h in hits], "count": len(hits)})

    def read_log_chunk(self, source_id: str, start_line: int = 1, count: int = 60) -> str:
        """Read a bounded slice of lines from an ingested log source by source_id."""
        try:
            source, lines = self._session.read_chunk(
                source_id.strip(),
                start_line=start_line,
                count=min(max(1, count), 120),
                redact=True,
            )
        except Exception as exc:  # noqa: BLE001
            return _dump({"error": clean_text(str(exc), 200)})
        return _dump(
            {
                "source_id": source.source_id,
                "source_name": source.name,
                "lines": [{"line": num, "text": text} for num, text in lines],
            }
        )

    # --- Opt-in strictly read-only live host inspection tools ---

    def _require_live(self) -> str | None:
        if not self.allow_live_inspection:
            return _dump(
                {
                    "error": (
                        "Live host inspection is disabled. Ask the user to enable "
                        "'Allow AI read-only live host inspection' if deeper host checks are needed."
                    )
                }
            )
        return None

    def inspect_crash_dumps(self) -> str:
        """Read-only check for Windows Minidumps / MEMORY.DMP or Linux coredumps (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.inspect_crash_dumps())

    def inspect_storage_health(self) -> str:
        """Read-only physical disk and storage health check (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.inspect_storage_health())

    def inspect_recent_changes(self) -> str:
        """Read-only list of recent OS updates, hotfixes, or package installs (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.inspect_recent_changes())

    def inspect_drivers_or_service(self, name: str = "") -> str:
        """Read-only driver list or status/config of a single named service (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.inspect_drivers_or_service(name))

    def inspect_network_state(self) -> str:
        """Read-only network interface, DNS, and listening port summary (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.inspect_network_state())

    def read_allowed_log_file(self, path: str, tail_lines: int = 80) -> str:
        """Read the tail of an allowlisted OS/application log file on this host (requires live opt-in)."""
        if denied := self._require_live():
            return denied
        return _dump(live_inspect.read_allowed_log_file(path, tail_lines=tail_lines))

    def save_rca(
        self,
        root_cause: str,
        confidence: str = "medium",
        evidence_chain: list[str] | None = None,
        recommended_actions: list[str] | None = None,
        uncertainties: list[str] | None = None,
    ) -> str:
        """Save a structured Root Cause Analysis conclusion for the user to review."""
        conf = confidence.strip().lower()
        if conf not in ("high", "medium", "low"):
            conf = "medium"
        entry = RcaHypothesis(
            author=clean_text(self._author_fn(), 60),
            created_at=datetime.now(tz=UTC).isoformat(),
            root_cause=clean_text(redact_text(root_cause), 2000, keep_newlines=True),
            confidence=conf,
            evidence_chain=[clean_text(redact_text(e), 400) for e in (evidence_chain or [])[:12]],
            recommended_actions=[clean_text(redact_text(a), 400) for a in (recommended_actions or [])[:12]],
            uncertainties=[clean_text(redact_text(u), 400) for u in (uncertainties or [])[:10]],
        )
        self._session.rca_hypotheses.append(entry)
        return _dump({"saved": True, "total_hypotheses": len(self._session.rca_hypotheses)})

    def all_tools(self) -> list[Callable[..., str]]:
        """Return active tool methods (live inspection tools included only when opted in)."""
        base: list[Callable[..., str]] = [
            self.get_overview,
            self.get_raw_events,
            self.get_raw_log_tails,
            self.list_findings,
            self.get_finding,
            self.pivot_finding,
            self.pivot_event,
            self.get_timeline,
            self.list_sources,
            self.list_installed_software,
            self.list_access_gaps,
            self.search_logs,
            self.read_log_chunk,
            self.save_rca,
        ]
        if self.allow_live_inspection:
            base.extend(
                [
                    self.inspect_crash_dumps,
                    self.inspect_storage_health,
                    self.inspect_recent_changes,
                    self.inspect_drivers_or_service,
                    self.inspect_network_state,
                    self.read_allowed_log_file,
                ]
            )
        return base

    def openai_schemas(self) -> list[dict[str, Any]]:
        """Return OpenAI-compatible function tool definitions for chat completions models."""
        schemas = [
            _schema(
                "get_overview",
                "Get system snapshot, incident window, timezone alignment, sources, and non-exhaustive rule hints.",
                {},
            ),
            _schema(
                "get_raw_events",
                "Get RAW log events directly (independent of TARCAC rules) filtered by minimum severity or source_id.",
                {
                    "severity": {
                        "type": "string",
                        "description": "Minimum severity: debug, info, warning, error, critical (default: warning)",
                    },
                    "source_id": {"type": "string", "description": "Optional specific source_id"},
                    "limit": {
                        "type": "integer",
                        "description": "Max events to return (default: 80, max: 150)",
                    },
                },
            ),
            _schema(
                "get_raw_log_tails",
                "Read raw redacted tail lines directly from every ingested OS/application log source.",
                {
                    "lines_per_source": {
                        "type": "integer",
                        "description": "Tail lines per source (default: 30)",
                    }
                },
            ),
            _schema(
                "list_findings",
                "List deterministic low-hanging-fruit rule hints.",
                {"severity": {"type": "string", "description": "Optional filter: critical, error, warning"}},
            ),
            _schema(
                "get_finding",
                "Get full details and evidence for one finding_id.",
                {"finding_id": {"type": "string"}},
                required=["finding_id"],
            ),
            _schema(
                "pivot_finding",
                "Pivot across ALL logs around a finding to see preceding causes, related logs, and Story Graph.",
                {"finding_id": {"type": "string"}},
                required=["finding_id"],
            ),
            _schema(
                "pivot_event",
                "Pivot across ALL logs around a specific source_id and line_number.",
                {"source_id": {"type": "string"}, "line_number": {"type": "integer"}},
                required=["source_id", "line_number"],
            ),
            _schema(
                "get_timeline", "Get correlated cross-log incident clusters.", {"limit": {"type": "integer"}}
            ),
            _schema("list_sources", "List ingested log sources and their source_id values.", {}),
            _schema(
                "list_installed_software",
                "List discovered installed software and services.",
                {"query": {"type": "string"}},
            ),
            _schema("list_access_gaps", "List logs skipped due to least-privilege permissions.", {}),
            _schema(
                "search_logs",
                "Search ingested logs for text or regex.",
                {
                    "query": {"type": "string"},
                    "source_id": {"type": "string"},
                    "use_regex": {"type": "boolean"},
                    "context_lines": {"type": "integer"},
                },
                required=["query"],
            ),
            _schema(
                "read_log_chunk",
                "Read lines from a specific ingested log source.",
                {
                    "source_id": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "count": {"type": "integer"},
                },
                required=["source_id"],
            ),
            _schema(
                "save_rca",
                "Save your structured Root Cause Analysis conclusion for user review.",
                {
                    "root_cause": {"type": "string"},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "evidence_chain": {"type": "array", "items": {"type": "string"}},
                    "recommended_actions": {"type": "array", "items": {"type": "string"}},
                    "uncertainties": {"type": "array", "items": {"type": "string"}},
                },
                required=["root_cause", "confidence"],
            ),
        ]
        if self.allow_live_inspection:
            schemas.extend(
                [
                    _schema(
                        "inspect_crash_dumps", "Read-only check for Minidump/MEMORY.DMP/coredump files.", {}
                    ),
                    _schema(
                        "inspect_storage_health", "Read-only physical disk and SMART/health summary.", {}
                    ),
                    _schema(
                        "inspect_recent_changes", "Read-only list of recent OS updates/hotfixes/packages.", {}
                    ),
                    _schema(
                        "inspect_drivers_or_service",
                        "Read-only loaded drivers list or status/config of one named service.",
                        {"name": {"type": "string", "description": "Optional specific service name"}},
                    ),
                    _schema(
                        "inspect_network_state", "Read-only network interface, DNS, and listening ports.", {}
                    ),
                    _schema(
                        "read_allowed_log_file",
                        "Read tail of an allowlisted OS/app log file on this host (read-only).",
                        {"path": {"type": "string"}, "tail_lines": {"type": "integer"}},
                        required=["path"],
                    ),
                ]
            )
        return schemas

    def dispatch(self, name: str, arguments: dict[str, Any]) -> str:
        """Invoke a named tool safely with validated keyword arguments."""
        allowed = {fn.__name__: fn for fn in self.all_tools()}
        func = allowed.get(name)
        if func is None:
            return _dump({"error": f"Unknown or disabled tool '{clean_text(name, 40)}'."})
        try:
            return func(**arguments)
        except TypeError as exc:
            return _dump({"error": f"Invalid arguments for {name}: {clean_text(str(exc), 160)}"})


def _schema(
    name: str,
    description: str,
    properties: dict[str, Any],
    *,
    required: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required or [],
            },
        },
    }
