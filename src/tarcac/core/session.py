# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Troubleshooting session orchestrator, log search, bundle collection, and report export."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import Any

from tarcac import __version__, log
from tarcac.core.correlate import correlate_timeline
from tarcac.core.discovery import collect_live_system
from tarcac.core.intake import IngestedLog, build_bundle_bytes, ingest_paths, reparse_ingested
from tarcac.core.models import (
    AccessGap,
    Finding,
    LogEvent,
    LogSource,
    RcaHypothesis,
    Severity,
    SoftwareItem,
    SystemSnapshot,
    TimelineCluster,
    clean_text,
)
from tarcac.core.pivot import PivotReport, pivot_around_event, pivot_for_finding
from tarcac.core.redaction import redact_text
from tarcac.core.rules import evaluate_rules
from tarcac.core.time_utils import IncidentWindow, local_offset_label, local_timezone

MAX_SEARCH_HITS = 200
MAX_CHUNK_LINES = 200


@dataclass
class SearchHit:
    """One matching line from a log search."""

    source_id: str
    source_name: str
    line_number: int
    line: str
    context_before: tuple[str, ...] = ()
    context_after: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_name": self.source_name,
            "line_number": self.line_number,
            "line": self.line,
            "context_before": list(self.context_before),
            "context_after": list(self.context_after),
        }


@dataclass
class Session:
    """Holds all collected/uploaded logs, deterministic findings, timelines, and AI RCA notes."""

    snapshot: SystemSnapshot | None = None
    software: list[SoftwareItem] = field(default_factory=list)
    ingested: dict[str, IngestedLog] = field(default_factory=dict)
    access_gaps: list[AccessGap] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineCluster] = field(default_factory=list)
    rca_hypotheses: list[RcaHypothesis] = field(default_factory=list)
    incident_window: IncidentWindow = field(default_factory=IncidentWindow)
    source_tz: tzinfo = field(default_factory=local_timezone)
    updated_at: str = ""

    def clear(self) -> None:
        self.snapshot = None
        self.software.clear()
        self.ingested.clear()
        self.access_gaps.clear()
        self.findings.clear()
        self.timeline.clear()
        self.rca_hypotheses.clear()
        self.incident_window = IncidentWindow()
        self.updated_at = ""

    def scan_live(self, hours: int = 24) -> None:
        """Scan the local host (read-only, least privilege) and recompute findings & timeline."""
        snapshot, software, logs, gaps = collect_live_system(hours=hours)
        self.snapshot = snapshot
        self.software = software
        self._merge_logs(logs, gaps)
        self.recompute()

    def add_paths(self, paths: list[Path]) -> int:
        """Ingest manually selected log files, folders, or archives and recompute analysis."""
        with log.step("session", f"Ingesting {len(paths)} path(s)"):
            logs, gaps = ingest_paths(paths, kind="uploaded")
            self._merge_logs(logs, gaps)
            self.recompute()
            return len(logs)

    def set_incident_window(self, window: IncidentWindow) -> None:
        """Apply or clear a user-supplied incident start/end window and recompute."""
        self.incident_window = window
        self.recompute()

    def set_source_timezone(self, tz: tzinfo) -> None:
        """Re-interpret naive (local-time) logs with ``tz`` so they align with UTC/Zulu logs."""
        self.source_tz = tz
        self.ingested = {sid: reparse_ingested(item, tz) for sid, item in self.ingested.items()}
        log.note("session", f"Re-correlated naive log timestamps using {local_offset_label(tz)}")
        self.recompute()

    def _merge_logs(self, logs: list[IngestedLog], gaps: list[AccessGap]) -> None:
        for item in logs:
            self.ingested[item.source.source_id] = item
        seen_gaps = {(g.target, g.reason) for g in self.access_gaps}
        for gap in gaps:
            key = (gap.target, gap.reason)
            if key not in seen_gaps:
                seen_gaps.add(key)
                self.access_gaps.append(gap)

    def recompute(self) -> None:
        """Re-run deterministic low-hanging-fruit rules and timeline correlation."""
        events = self.active_events()
        self.findings = evaluate_rules(events, snapshot=self.snapshot)
        self.timeline = correlate_timeline(events)
        self.updated_at = datetime.now(tz=UTC).isoformat()
        log.note(
            "session",
            f"Analyzed {len(self.ingested)} source(s), {len(events)} active event(s), "
            f"{len(self.findings)} finding(s), {len(self.timeline)} cluster(s), {len(self.access_gaps)} access gap(s)",
        )

    def sources(self) -> list[LogSource]:
        return [item.source for item in self.ingested.values()]

    def all_events(self) -> list[LogEvent]:
        events: list[LogEvent] = []
        for item in self.ingested.values():
            events.extend(item.events)
        return events

    def active_events(self) -> list[LogEvent]:
        """Return events filtered by the active IncidentWindow (or all events if none set)."""
        all_ev = self.all_events()
        if not self.incident_window.active:
            return all_ev
        return [ev for ev in all_ev if self.incident_window.contains(ev.timestamp)]

    def timezone_summary(self) -> dict[str, Any]:
        """Report how UTC/Zulu vs machine-local timestamps were correlated across sources."""
        events = self.all_events()
        utc_cnt = sum(1 for e in events if e.tz_origin in ("utc", "offset"))
        local_cnt = sum(1 for e in events if e.tz_origin == "assumed_local")
        none_cnt = sum(1 for e in events if e.tz_origin == "none")
        return {
            "source_tz_offset": local_offset_label(self.source_tz),
            "explicit_utc_or_offset_events": utc_cnt,
            "assumed_local_events": local_cnt,
            "untimestamped_events": none_cnt,
            "mixed_timezones": utc_cnt > 0 and local_cnt > 0,
        }

    def pivot_finding(self, finding_id: str) -> PivotReport | None:
        """Build a cross-log PivotReport & Story Graph centered on a specific finding."""
        events = self.active_events()
        for finding in self.findings:
            if finding.finding_id.lower() == finding_id.strip().lower():
                return pivot_for_finding(events, finding)
        return None

    def pivot_event(self, source_id: str, line_number: int) -> PivotReport | None:
        """Build a cross-log PivotReport & Story Graph centered on any specific log line."""
        # Prefer the incident-window events (same scope as findings); fall back to everything collected
        # so re-centering on an event outside the window still works.
        for events in (self.active_events(), self.all_events()):
            for ev in events:
                if ev.source_id == source_id and ev.line_number == line_number:
                    return pivot_around_event(events, ev)
        return None

    def summary_counts(self) -> dict[str, int]:
        events = self.active_events()
        return {
            "sources": len(self.ingested),
            "events": len(events),
            "total_events": len(self.all_events()),
            "critical": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "errors": sum(1 for f in self.findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in self.findings if f.severity == Severity.WARNING),
            "findings": len(self.findings),
            "clusters": len(self.timeline),
            "access_gaps": len(self.access_gaps),
            "software": len(self.software),
        }

    def search(
        self,
        query: str,
        *,
        use_regex: bool = False,
        source_id: str = "",
        context_lines: int = 2,
        redact: bool = False,
        limit: int = MAX_SEARCH_HITS,
    ) -> list[SearchHit]:
        """Search ingested raw log lines with optional bounded context."""
        if not query or len(query) > 300:
            return []
        pattern = _compile_search(query, use_regex)
        ctx = max(0, min(context_lines, 5))
        cap = max(1, min(limit, MAX_SEARCH_HITS))
        hits: list[SearchHit] = []
        targets = (
            [self.ingested[source_id]]
            if source_id and source_id in self.ingested
            else list(self.ingested.values())
        )
        for item in targets:
            lines = item.raw_lines
            for idx, raw in enumerate(lines):
                if not pattern.search(raw):
                    continue
                before = tuple(_prep_line(lines[j], redact) for j in range(max(0, idx - ctx), idx))
                after = tuple(
                    _prep_line(lines[j], redact) for j in range(idx + 1, min(len(lines), idx + 1 + ctx))
                )
                hits.append(
                    SearchHit(
                        source_id=item.source.source_id,
                        source_name=item.source.name,
                        line_number=idx + 1,
                        line=_prep_line(raw, redact),
                        context_before=before,
                        context_after=after,
                    )
                )
                if len(hits) >= cap:
                    return hits
        return hits

    def read_chunk(
        self,
        source_id: str,
        start_line: int = 1,
        count: int = 80,
        *,
        redact: bool = False,
    ) -> tuple[LogSource, list[tuple[int, str]]]:
        """Read a bounded slice of lines from an ingested log source."""
        if source_id not in self.ingested:
            raise log.Explained(f"Log source '{source_id}' was not found in the active session.")
        item = self.ingested[source_id]
        start = max(1, start_line)
        take = max(1, min(count, MAX_CHUNK_LINES))
        selected = item.raw_lines[start - 1 : start - 1 + take]
        numbered = [(start + i, _prep_line(line, redact)) for i, line in enumerate(selected)]
        return item.source, numbered

    def to_dict(self, *, redact: bool = False) -> dict[str, Any]:
        """Serialize the session summary, findings, timeline, software, and RCA hypotheses."""
        data: dict[str, Any] = {
            "tarcac_version": __version__,
            "updated_at": self.updated_at,
            "counts": self.summary_counts(),
            "incident_window": self.incident_window.describe(display_tz=self.source_tz),
            "timezone_correlation": self.timezone_summary(),
            "snapshot": self.snapshot.to_dict() if self.snapshot else None,
            "sources": [s.to_dict() for s in self.sources()],
            "access_gaps": [g.to_dict() for g in self.access_gaps],
            "findings": [f.to_dict() for f in self.findings],
            "timeline": [t.to_dict() for t in self.timeline],
            "software": [s.to_dict() for s in self.software[:150]],
            "rca_hypotheses": [r.to_dict() for r in self.rca_hypotheses],
        }
        if redact:
            return json.loads(redact_text(json.dumps(data, ensure_ascii=False)))
        return data

    def export_markdown(self, *, redact: bool = True) -> str:
        """Render a human-readable Markdown troubleshooting & RCA report."""
        counts = self.summary_counts()
        tz_info = self.timezone_summary()
        lines = [
            "# TARCAC Troubleshooting & Root Cause Analysis Report",
            "",
            f"- **TARCAC version:** {__version__}",
            f"- **Generated:** {self.updated_at or datetime.now(tz=UTC).isoformat()}",
            f"- **Incident window:** {self.incident_window.describe(display_tz=self.source_tz)}",
            f"- **Timezone correlation:** {tz_info['source_tz_offset']} "
            f"(explicit UTC/offset: {tz_info['explicit_utc_or_offset_events']}, "
            f"machine-local aligned: {tz_info['assumed_local_events']})",
            f"- **Sources analyzed:** {counts['sources']} ({counts['events']} active / {counts['total_events']} total events)",
            f"- **Low-hanging fruit findings:** {counts['findings']} "
            f"({counts['critical']} critical, {counts['errors']} error, {counts['warnings']} warning)",
            f"- **Correlated incident clusters:** {counts['clusters']}",
            f"- **Access gaps (least privilege):** {counts['access_gaps']}",
        ]
        if self.snapshot:
            lines.extend(self._markdown_snapshot())
        lines.extend(self._markdown_findings())
        lines.extend(self._markdown_story_graph())
        lines.extend(self._markdown_timeline())
        lines.extend(self._markdown_rca())
        lines.extend(self._markdown_gaps())
        text = "\n".join(lines) + "\n"
        return redact_text(text) if redact else text

    def _markdown_story_graph(self) -> list[str]:
        if not self.findings:
            return []
        top_pivot = self.pivot_finding(self.findings[0].finding_id)
        if not top_pivot or not top_pivot.nodes:
            return []
        return ["", "## Primary Story Graph", top_pivot.why_summary, "", top_pivot.to_mermaid()]

    def _markdown_timeline(self) -> list[str]:
        if not self.timeline:
            return []
        out = ["", "## Correlated Incident Timeline"]
        for cluster in self.timeline[:10]:
            out.append(
                f"- **{cluster.cluster_id}** [{cluster.severity.value.upper()}] "
                f"({cluster.start_time} -> {cluster.end_time}): {cluster.cascade_summary}"
            )
            out.append(
                f"  - Earliest trigger (`{cluster.trigger_event.source_name}:{cluster.trigger_event.line_number}`): "
                f"`{cluster.trigger_event.excerpt}`"
            )
        return out

    def _markdown_rca(self) -> list[str]:
        if not self.rca_hypotheses:
            return []
        out = ["", "## AI Root Cause Analysis"]
        for rca in self.rca_hypotheses:
            out.extend(
                [
                    f"### {rca.author} (confidence: {rca.confidence})",
                    rca.root_cause,
                    *(f"- Evidence: {e}" for e in rca.evidence_chain),
                    *(f"- Recommended action: {a}" for a in rca.recommended_actions),
                    *(f"- Uncertainty: {u}" for u in rca.uncertainties),
                ]
            )
        return out

    def _markdown_gaps(self) -> list[str]:
        if not self.access_gaps:
            return []
        out = ["", "## Skipped Sources (Least Privilege)"]
        for gap in self.access_gaps[:25]:
            out.append(f"- `{gap.target}`: {gap.reason} — *{gap.least_privilege_hint}*")
        return out

    def _markdown_snapshot(self) -> list[str]:
        assert self.snapshot is not None
        out = [
            "",
            "## System Snapshot",
            f"- **OS:** {self.snapshot.os_version} ({self.snapshot.architecture})",
            f"- **Privilege level:** {self.snapshot.privilege_level}",
            f"- **CPUs:** {self.snapshot.cpu_count}",
        ]
        if self.snapshot.memory_total_gb:
            out.append(
                f"- **Memory:** {self.snapshot.memory_available_gb} GB free / {self.snapshot.memory_total_gb} GB total"
            )
        return out

    def _markdown_findings(self) -> list[str]:
        out = ["", "## Low-Hanging Fruit Findings"]
        if not self.findings:
            out.append("No deterministic rule matches were triggered in the active window.")
            return out
        for f in self.findings:
            out.extend(
                [
                    f"### [{f.severity.value.upper()}] {f.title} (`{f.rule_id}`)",
                    f"- **Category:** {f.category} | **Occurrences:** {f.occurrences} | **Window:** {f.first_seen} -> {f.last_seen}",
                    f"- **Diagnosis / Likely cause:** {f.likely_cause}",
                    *(f"- **Next step:** {step}" for step in f.next_steps),
                ]
            )
            if f.evidence:
                ev = f.evidence[0]
                out.append(f"- **Sample evidence** (`{ev.source_name}:{ev.line_number}`): `{ev.excerpt}`")
        return out


def _compile_search(query: str, use_regex: bool) -> re.Pattern[str]:
    if not use_regex:
        return re.compile(re.escape(query), re.IGNORECASE)
    try:
        return re.compile(query, re.IGNORECASE)
    except re.error as exc:
        raise log.Explained(f"Invalid search regular expression: {exc}") from exc


def _prep_line(line: str, redact: bool) -> str:
    cleaned = clean_text(line, 500)
    return redact_text(cleaned) if redact else cleaned


def create_collection_bundle(output_path: Path, hours: int = 24) -> Path:
    """Collect live system and application logs (read-only) into a portable ZIP bundle."""
    from tarcac.paths import sanitize_cli_path

    try:
        safe_output = sanitize_cli_path(output_path, allow_missing=True, for_write=True)
    except ValueError as exc:
        raise log.Explained(str(exc)) from exc
    session = Session()
    session.scan_live(hours=hours)
    items: list[tuple[str, str]] = [
        ("tarcac-snapshot.json", json.dumps(session.to_dict(redact=False), indent=2)),
    ]
    for source_id, item in session.ingested.items():
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", item.source.name)[:80] or source_id
        folder = item.source.kind or "logs"
        items.append((f"logs/{folder}/{source_id}-{safe_name}", "\n".join(item.raw_lines)))
    safe_output.parent.mkdir(parents=True, exist_ok=True)
    safe_output.write_bytes(build_bundle_bytes(items))
    log.note("collect", f"Wrote read-only log bundle ({len(items)} files)")
    return safe_output
