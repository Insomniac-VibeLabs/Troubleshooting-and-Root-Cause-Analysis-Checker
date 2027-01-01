# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Human-readable plain-English summaries with optional technical drill-down blocks.

Keeps TARCAC's Overview clean and scannable for humans while preserving full technical
evidence (rule IDs, timestamps, entities, raw excerpts) behind an optional reveal toggle.
"""

from __future__ import annotations

from dataclasses import dataclass

from tarcac.core.models import Finding, Severity, clean_text
from tarcac.core.pivot import PivotReport
from tarcac.core.session import Session


@dataclass(frozen=True)
class HumanFindingBrief:
    """Plain-English presentation of one Finding plus collapsible technical details."""

    finding_id: str
    severity: Severity
    headline: str
    where_label: str
    what_happened: str
    why_it_happened: str
    story_preview: tuple[str, ...]
    next_steps: tuple[str, ...]
    technical_details: str
    primary_source_id: str
    primary_line_number: int


def _story_preview_lines(pivot: PivotReport | None) -> tuple[str, ...]:
    if pivot is None:
        return (
            "This warning comes from live system metrics (disk/RAM/service state), not a single log line.",
        )
    lines: list[str] = []
    if pivot.preceding_events:
        first = pivot.preceding_events[0]
        lines.append(
            f"1. Preceding clue ({first.source_name}): {first.program} — {clean_text(first.message, 130)}"
        )
    else:
        lines.append(
            "1. Preceding clue: No warnings appeared in the 5 minutes before this across collected logs."
        )
    ev = pivot.pivot_event
    lines.append(f"2. Problem event ({ev.source_name}): {ev.program} — {clean_text(ev.message, 130)}")
    if pivot.following_events:
        nxt = pivot.following_events[0]
        lines.append(
            f"3. Downstream effect ({len(pivot.following_events)} event(s), first in {nxt.source_name}): "
            f"{nxt.program} — {clean_text(nxt.message, 120)}"
        )
    if pivot.entity_matches:
        other_names = sorted({e.source_name for e in pivot.entity_matches})[:3]
        lines.append(
            f"4. Related cross-log clues: {len(pivot.entity_matches)} matching event(s) in {', '.join(other_names)}."
        )
    return tuple(lines)


def _build_technical_details(finding: Finding, pivot: PivotReport | None) -> str:
    lines = [
        f"Finding ID: {finding.finding_id} | Rule: {finding.rule_id} | Category: {finding.category}",
        f"Occurrences: {finding.occurrences} | First seen (UTC): {finding.first_seen} | Last seen (UTC): {finding.last_seen}",
        f"Affected sources: {', '.join(finding.affected_sources) or 'n/a'}",
    ]
    if pivot and pivot.extracted_entities:
        lines.append(f"Extracted entities: {', '.join(pivot.extracted_entities)}")
    if pivot and pivot.decoded_insight:
        lines.append(f"Decoded insight: {pivot.decoded_insight}")
    lines.append("")
    lines.append("Raw evidence excerpts:")
    for ev in finding.evidence:
        lines.append(f"  [{ev.source_name}:{ev.line_number}] ({ev.timestamp}) {ev.excerpt}")
    return "\n".join(lines)


def build_finding_brief(finding: Finding, pivot: PivotReport | None = None) -> HumanFindingBrief:
    """Translate a Finding and its cross-log PivotReport into a human-first brief."""
    where = finding.affected_sources[0] if finding.affected_sources else "System Snapshot"
    if len(finding.affected_sources) > 1:
        where = f"{where} (+{len(finding.affected_sources) - 1} more)"

    hits_word = "time" if finding.occurrences == 1 else "times"
    what = (
        f"Detected {finding.occurrences} {hits_word} in {where}. "
        f"Severity: {finding.severity.value.upper()} ({finding.category})."
    )
    why = finding.likely_cause
    if pivot and pivot.preceding_events:
        lead = pivot.preceding_events[0]
        why = (
            f"{finding.likely_cause}\n\n"
            f"Strongest preceding clue: {lead.program} in {lead.source_name} reported "
            f'"{clean_text(lead.message, 160)}" right before this occurred.'
        )

    primary_src = finding.evidence[0].source_id if finding.evidence else ""
    primary_line = finding.evidence[0].line_number if finding.evidence else 0

    return HumanFindingBrief(
        finding_id=finding.finding_id,
        severity=finding.severity,
        headline=finding.title,
        where_label=where,
        what_happened=what,
        why_it_happened=why,
        story_preview=_story_preview_lines(pivot),
        next_steps=finding.next_steps,
        technical_details=_build_technical_details(finding, pivot),
        primary_source_id=primary_src,
        primary_line_number=primary_line,
    )


def build_overview_headline(session: Session) -> tuple[str, str]:
    """Return a concise (role, plain-English status line) pair for the Overview banner."""
    counts = session.summary_counts()
    if counts["sources"] == 0 and session.snapshot is None:
        return (
            "muted",
            "No logs loaded yet. Click 'Scan This System' or drop log files / ZIP archives to begin.",
        )
    crit = counts["critical"]
    err = counts["errors"]
    warn = counts["warnings"]
    srcs = counts["sources"]
    if crit > 0:
        return (
            "caution",
            f"Attention: {crit} critical problem(s), {err} error(s), and {warn} warning(s) across {srcs} log source(s). "
            "Pick any problem below to see why it happened, pivot across logs, or ask AI to inspect raw logs.",
        )
    if err > 0 or warn > 0:
        return (
            "caution",
            f"Found {err} error(s) and {warn} warning(s) across {srcs} log source(s). "
            "Select a problem on the left to drill down, pivot, or run AI on the raw logs.",
        )
    return (
        "ok",
        f"No obvious low-hanging-fruit problems detected across {srcs} log source(s) ({counts['events']} events). "
        "You can still search raw logs in Log Explorer or click 'Investigate with AI' to analyze raw logs directly.",
    )
