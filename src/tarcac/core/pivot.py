# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Cross-log event pivoting and causal Story Graph builder.

Given any error or finding (e.g., a Windows BugCheck/Kernel-Power 41, Storage I/O fault,
or service crash), pivots across ALL ingested system and application logs by:
1. Temporal proximity (preceding root-cause candidates & following cascading symptoms)
2. Shared entities (drivers .sys/.dll, executables, services, devices, hostnames)
and builds a directed Story Graph (nodes + edges) explaining *why* the event happened
and exporting cleanly to GUI graphics or Mermaid diagrams.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import Any

from tarcac.core.models import Finding, LogEvent, Severity, clean_text
from tarcac.core.rules import decode_event_insight

_ENTITY_RE = re.compile(
    r"\b([a-z0-9_-]{3,40}\.(?:sys|dll|exe|service|so|conf|yaml|json)|"
    r"nvme\d+n\d+(?:p\d+)?|Harddisk\d+|Volume\d+)\b",
    re.IGNORECASE,
)
_PROC_NAME_RE = re.compile(
    r"(?:Faulting application name|Faulting module name|service|process|unit)(?:[:=]\s*|\s+)['\"]?([a-z0-9_.-]{3,48})['\"]?",
    re.IGNORECASE,
)
_STOP_ENTITIES = frozenset(
    {"system", "service", "process", "error", "warning", "unknown", "windows", "kernel", "application"}
)


@dataclass(frozen=True)
class StoryNode:
    """One node in a causal Story Graph."""

    node_id: str
    role: str  # "trigger", "preceding", "pivot", "cascade", "entity_link"
    timestamp: str
    source_id: str
    source_name: str
    line_number: int
    program: str
    severity: Severity
    label: str
    detail: str
    event_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "severity": self.severity.value}


@dataclass(frozen=True)
class StoryEdge:
    """Directed causal or correlation edge connecting two StoryNodes."""

    from_id: str
    to_id: str
    relation: str  # "preceded_by", "triggered", "cascade", "shared_entity"
    label: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PivotReport:
    """Full cross-log pivot investigation centered on one specific event or finding."""

    pivot_event: LogEvent
    decoded_insight: str
    why_summary: str
    extracted_entities: tuple[str, ...]
    preceding_events: tuple[LogEvent, ...]
    following_events: tuple[LogEvent, ...]
    entity_matches: tuple[LogEvent, ...]
    nodes: tuple[StoryNode, ...]
    edges: tuple[StoryEdge, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "pivot_event": self.pivot_event.to_dict(),
            "decoded_insight": self.decoded_insight,
            "why_summary": self.why_summary,
            "extracted_entities": list(self.extracted_entities),
            "preceding_count": len(self.preceding_events),
            "following_count": len(self.following_events),
            "entity_match_count": len(self.entity_matches),
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
        }

    def to_mermaid(self) -> str:
        """Render the Story Graph as a Mermaid flowchart for Markdown reports."""
        if not self.nodes:
            return ""
        lines = ["```mermaid", "flowchart LR"]
        for node in self.nodes:
            safe_lbl = clean_text(node.label, 64).replace('"', "'")
            lines.append(f'  {node.node_id}["{node.role.upper()}: {safe_lbl}"]')
        for edge in self.edges:
            safe_e = clean_text(edge.label, 36).replace('"', "'")
            lines.append(f'  {edge.from_id} -->|"{safe_e}"| {edge.to_id}')
        lines.append("```")
        return "\n".join(lines)


def extract_entities(event: LogEvent) -> tuple[str, ...]:
    """Extract drivers, executables, services, devices, and module names from an event."""
    found: list[str] = []
    for match in _ENTITY_RE.findall(event.message):
        token = match.strip()
        if token.lower() not in _STOP_ENTITIES and token not in found:
            found.append(token)
    for match in _PROC_NAME_RE.findall(event.message):
        token = match.strip(".,;:")
        if len(token) >= 3 and token.lower() not in _STOP_ENTITIES and token not in found:
            found.append(token)
    prog = event.program.strip()
    if prog and prog.lower() not in _STOP_ENTITIES and len(prog) >= 3 and prog not in found:
        found.append(prog)
    return tuple(found[:8])


def _delta_label(earlier: LogEvent, later: LogEvent) -> str:
    if earlier.timestamp and later.timestamp:
        secs = (later.timestamp - earlier.timestamp).total_seconds()
        if abs(secs) < 60:
            return f"+{secs:.1f}s"
        return f"+{secs / 60:.1f}m"
    return "sequence"


def _make_node(node_id: str, role: str, event: LogEvent) -> StoryNode:
    ts = event.timestamp.strftime("%H:%M:%S UTC") if event.timestamp else "no-ts"
    short_msg = clean_text(event.message, 90)
    return StoryNode(
        node_id=node_id,
        role=role,
        timestamp=ts,
        source_id=event.source_id,
        source_name=event.source_name,
        line_number=event.line_number,
        program=event.program,
        severity=event.severity,
        label=f"{event.program} ({ts})\n{short_msg}",
        detail=event.message,
        event_id=event.event_id,
    )


def _same_event(a: LogEvent, b: LogEvent) -> bool:
    return a.source_id == b.source_id and a.line_number == b.line_number


def _synthesize_why(
    pivot: LogEvent,
    *,
    decoded: str,
    preceding: list[LogEvent],
    following: list[LogEvent],
    entity_hits: list[LogEvent],
    entities: tuple[str, ...],
) -> str:
    parts: list[str] = []
    if decoded:
        parts.append(decoded)
    if preceding:
        earliest = preceding[0]
        delta = _delta_label(earliest, pivot)
        parts.append(
            f"Preceding clue ({delta} earlier in {earliest.source_name}:{earliest.line_number} via {earliest.program}): "
            f"{clean_text(earliest.message, 220)}"
        )
    else:
        parts.append(
            "No warning/error events appeared in the 5 minutes immediately before this event across the currently "
            "collected logs (consider expanding the incident window, checking Access Gaps, or running AI Live Inspection "
            "to inspect minidumps, recent driver/update installs, and storage health)."
        )
    if entity_hits:
        other_sources = sorted({e.source_name for e in entity_hits})
        parts.append(
            f"Cross-log pivot matched {len(entity_hits)} related event(s) sharing entities ({', '.join(entities[:4])}) "
            f"in: {', '.join(other_sources[:4])}."
        )
    if following:
        parts.append(
            f"Followed by {len(following)} cascading warning/error event(s) within 90s "
            f"(first: {following[0].program} in {following[0].source_name})."
        )
    return " ".join(parts)


def _collect_temporal_neighbors(
    all_events: list[LogEvent],
    pivot: LogEvent,
    before_seconds: int,
    after_seconds: int,
) -> tuple[list[LogEvent], list[LogEvent]]:
    if pivot.timestamp is None:
        return [], []
    preceding: list[LogEvent] = []
    following: list[LogEvent] = []
    win_start = pivot.timestamp - timedelta(seconds=before_seconds)
    win_end = pivot.timestamp + timedelta(seconds=after_seconds)
    for ev in all_events:
        if _same_event(ev, pivot) or ev.timestamp is None or ev.severity.rank < Severity.WARNING.rank:
            continue
        if win_start <= ev.timestamp < pivot.timestamp:
            preceding.append(ev)
        elif pivot.timestamp < ev.timestamp <= win_end:
            following.append(ev)
    preceding.sort(key=lambda e: e.timestamp or 0)  # type: ignore[arg-type,return-value]
    following.sort(key=lambda e: e.timestamp or 0)  # type: ignore[arg-type,return-value]
    return preceding, following


def _collect_entity_matches(
    all_events: list[LogEvent],
    pivot: LogEvent,
    entities: tuple[str, ...],
) -> list[LogEvent]:
    lower_entities = [ent.lower() for ent in entities]
    if not lower_entities:
        return []
    matches: list[LogEvent] = []
    for ev in all_events:
        if (
            _same_event(ev, pivot)
            or ev.source_id == pivot.source_id
            or ev.severity.rank < Severity.WARNING.rank
        ):
            continue
        haystack = f"{ev.program} {ev.message}".lower()
        if any(ent in haystack for ent in lower_entities):
            matches.append(ev)
            if len(matches) >= 8:
                break
    return matches


def pivot_around_event(
    all_events: list[LogEvent],
    pivot: LogEvent,
    *,
    before_seconds: int = 300,
    after_seconds: int = 90,
) -> PivotReport:
    """Pivot across all ingested logs around ``pivot`` and construct a causal Story Graph."""
    entities = extract_entities(pivot)
    decoded = decode_event_insight(pivot)
    preceding, following = _collect_temporal_neighbors(all_events, pivot, before_seconds, after_seconds)
    entity_matches = _collect_entity_matches(all_events, pivot, entities)

    nodes, edges = _build_story_graph(pivot, preceding[-4:], following[:4], entity_matches[:3], entities)
    why = _synthesize_why(
        pivot,
        decoded=decoded,
        preceding=preceding[-4:],
        following=following[:4],
        entity_hits=entity_matches,
        entities=entities,
    )
    return PivotReport(
        pivot_event=pivot,
        decoded_insight=decoded,
        why_summary=why,
        extracted_entities=entities,
        preceding_events=tuple(preceding[-12:]),
        following_events=tuple(following[:12]),
        entity_matches=tuple(entity_matches[:10]),
        nodes=tuple(nodes),
        edges=tuple(edges),
    )


@dataclass
class _GraphAcc:
    seen_keys: set[tuple[str, int]]
    nodes: list[StoryNode]
    edges: list[StoryEdge]


def _add_preceding_nodes(preceding: list[LogEvent], acc: _GraphAcc) -> str:
    prev_id = ""
    for idx, ev in enumerate(preceding, start=1):
        key = (ev.source_id, ev.line_number)
        if key in acc.seen_keys:
            continue
        acc.seen_keys.add(key)
        nid = f"P{idx}"
        role = "trigger" if idx == 1 else "preceding"
        acc.nodes.append(_make_node(nid, role, ev))
        if prev_id:
            acc.edges.append(StoryEdge(prev_id, nid, "preceded_by", _delta_label(preceding[idx - 2], ev)))
        prev_id = nid
    return prev_id


def _add_cascade_nodes(pivot: LogEvent, pivot_id: str, following: list[LogEvent], acc: _GraphAcc) -> None:
    last_cascade_id = pivot_id
    for idx, ev in enumerate(following, start=1):
        key = (ev.source_id, ev.line_number)
        if key in acc.seen_keys:
            continue
        acc.seen_keys.add(key)
        nid = f"C{idx}"
        acc.nodes.append(_make_node(nid, "cascade", ev))
        prev_ev = pivot if idx == 1 else following[idx - 2]
        acc.edges.append(StoryEdge(last_cascade_id, nid, "cascade", _delta_label(prev_ev, ev)))
        last_cascade_id = nid


def _add_entity_nodes(
    pivot_id: str,
    entity_matches: list[LogEvent],
    entities: tuple[str, ...],
    acc: _GraphAcc,
) -> None:
    shared_lbl = f"shared: {entities[0]}" if entities else "related log"
    for idx, ev in enumerate(entity_matches, start=1):
        key = (ev.source_id, ev.line_number)
        if key in acc.seen_keys:
            continue
        acc.seen_keys.add(key)
        nid = f"E{idx}"
        acc.nodes.append(_make_node(nid, "entity_link", ev))
        acc.edges.append(StoryEdge(nid, pivot_id, "shared_entity", shared_lbl))


def _build_story_graph(
    pivot: LogEvent,
    preceding: list[LogEvent],
    following: list[LogEvent],
    entity_matches: list[LogEvent],
    entities: tuple[str, ...],
) -> tuple[list[StoryNode], list[StoryEdge]]:
    acc = _GraphAcc(seen_keys={(pivot.source_id, pivot.line_number)}, nodes=[], edges=[])

    prev_id = _add_preceding_nodes(preceding, acc)

    pivot_id = "PIVOT"
    acc.nodes.append(_make_node(pivot_id, "pivot", pivot))
    if prev_id:
        acc.edges.append(StoryEdge(prev_id, pivot_id, "triggered", _delta_label(preceding[-1], pivot)))

    _add_cascade_nodes(pivot, pivot_id, following, acc)
    _add_entity_nodes(pivot_id, entity_matches, entities, acc)
    return acc.nodes, acc.edges


def pivot_for_finding(all_events: list[LogEvent], finding: Finding) -> PivotReport | None:
    """Locate the primary event behind ``finding`` and run a full cross-log pivot around it."""
    if not finding.evidence:
        return None
    ref = finding.evidence[0]
    for ev in all_events:
        if ev.source_id == ref.source_id and ev.line_number == ref.line_number:
            return pivot_around_event(all_events, ev)
    return None
