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
from tarcac.core.rules import decode_event_insight, evaluate_rules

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
    {
        "system",
        "service",
        "process",
        "error",
        "warning",
        "unknown",
        "windows",
        "kernel",
        "application",
        "log",
        "logs",
        "main",
        "info",
        "debug",
        "warn",
        "client",
        "default",
        "eventlog",
    }
)

#: Seconds searched before / after the focus event for temporal neighbours.
BEFORE_WINDOW_SECONDS = 300
AFTER_WINDOW_SECONDS = 90

#: Plain-English badge shown on each Story Graph node role.
ROLE_LABELS: dict[str, str] = {
    "trigger": "EARLIEST CLUE",
    "preceding": "BEFORE",
    "pivot": "FOCUS EVENT",
    "cascade": "AFTER",
    "entity_link": "SAME COMPONENT",
    "recurrence": "SAME EVENT, OTHER TIME",
}

#: One-sentence explanation of what each role means and how TARCAC picked it.
ROLE_HELP: dict[str, str] = {
    "trigger": (
        "The earliest warning/error TARCAC found in the 5 minutes before the focus event. "
        "It is the first place to look for a possible cause (timing alone does not prove cause)."
    ),
    "preceding": (
        "A warning/error logged in the 5 minutes BEFORE the focus event, in any collected log. "
        "Events like this are candidate causes or early symptoms."
    ),
    "pivot": (
        "The FOCUS EVENT: the problem you are investigating right now. Everything else on the graph "
        "is arranged by how it relates to this event."
    ),
    "cascade": (
        "A warning/error logged in the 90 seconds AFTER the focus event. Events like this are usually "
        "knock-on effects (symptoms) rather than causes."
    ),
    "entity_link": (
        "An event at any time that mentions the same driver, device, executable, or service as the "
        "focus event, even if it is in a different log."
    ),
    "recurrence": (
        "The same kind of event (same program and event ID) logged at a different time. Repeats point "
        "to a recurring fault rather than a one-off."
    ),
}


def role_label(role: str) -> str:
    """Return the plain-English badge for a Story Graph ``role``."""
    return ROLE_LABELS.get(role, role.replace("_", " ").upper())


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
    offset_seconds: float | None = None  # seconds relative to the focus event (negative = before)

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
    recurrences: tuple[LogEvent, ...] = ()
    probable_cause: str = ""
    recommended_fixes: tuple[str, ...] = ()
    investigation_steps: tuple[str, ...] = ()

    def related_events(self) -> list[tuple[str, LogEvent]]:
        """Every event linked to the focus event, tagged with its role, for drill-down lists."""
        tagged: list[tuple[str, LogEvent]] = [("preceding", ev) for ev in reversed(self.preceding_events)]
        tagged += [("cascade", ev) for ev in self.following_events]
        tagged += [("entity_link", ev) for ev in self.entity_matches]
        tagged += [("recurrence", ev) for ev in self.recurrences]
        seen: set[tuple[str, int]] = set()
        out: list[tuple[str, LogEvent]] = []
        for role, ev in tagged:  # an event listed under an earlier group is not repeated under a later one
            key = (ev.source_id, ev.line_number)
            if key not in seen:
                seen.add(key)
                out.append((role, ev))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "pivot_event": self.pivot_event.to_dict(),
            "decoded_insight": self.decoded_insight,
            "why_summary": self.why_summary,
            "probable_cause": self.probable_cause,
            "recommended_fixes": list(self.recommended_fixes),
            "investigation_steps": list(self.investigation_steps),
            "extracted_entities": list(self.extracted_entities),
            "preceding_count": len(self.preceding_events),
            "following_count": len(self.following_events),
            "entity_match_count": len(self.entity_matches),
            "recurrence_count": len(self.recurrences),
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
            lines.append(f'  {node.node_id}["{role_label(node.role)}: {safe_lbl}"]')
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


def describe_offset(offset_seconds: float | None) -> str:
    """Plain-English position of an event relative to the focus event (e.g. ``2.0 s before``)."""
    if offset_seconds is None:
        return "time unknown relative to the focus event"
    if offset_seconds == 0:
        return "at the same moment as the focus event"
    secs = abs(offset_seconds)
    if secs < 60:
        amount = f"{secs:.1f} s"
    elif secs < 3600:
        amount = f"{secs / 60:.1f} min"
    elif secs < 172800:
        amount = f"{secs / 3600:.1f} h"
    else:
        amount = f"{secs / 86400:.1f} days"
    return f"{amount} {'before' if offset_seconds < 0 else 'after'} the focus event"


def make_story_node(node_id: str, role: str, event: LogEvent, focus: LogEvent | None = None) -> StoryNode:
    """Build a StoryNode for ``event``; ``focus`` (the pivot event) is used to compute its time offset."""
    ts = event.timestamp.strftime("%H:%M:%S UTC") if event.timestamp else "no-ts"
    short_msg = clean_text(event.message, 90)
    offset: float | None = None
    if focus is not None and focus.timestamp and event.timestamp:
        offset = (event.timestamp - focus.timestamp).total_seconds()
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
        offset_seconds=offset,
    )


def _same_event(a: LogEvent, b: LogEvent) -> bool:
    return a.source_id == b.source_id and a.line_number == b.line_number


@dataclass(frozen=True)
class _PivotContext:
    """Intermediate evidence gathered around one focus event."""

    decoded: str
    preceding: list[LogEvent]
    following: list[LogEvent]
    entity_hits: list[LogEvent]
    entities: tuple[str, ...]
    recurrences: list[LogEvent]


def _ts_label(event: LogEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if event.timestamp else "unknown time"


def _why_preceding(pivot: LogEvent, preceding: list[LogEvent]) -> str:
    if not preceding:
        return (
            "No warning/error events appeared in the 5 minutes immediately before this event across the currently "
            "collected logs (consider expanding the incident window, checking Access Gaps, or running AI Live Inspection "
            "to inspect minidumps, recent driver/update installs, and storage health)."
        )
    earliest = preceding[0]
    delta = _delta_label(earliest, pivot)
    return (
        f"Earliest clue ({delta} earlier in {earliest.source_name}:{earliest.line_number} via {earliest.program}): "
        f"{clean_text(earliest.message, 220)}"
    )


def _why_recurrences(pivot: LogEvent, recurrences: list[LogEvent]) -> str:
    if not recurrences:
        return ""
    kind = f"{pivot.program} event {pivot.event_id}" if pivot.event_id else f"{pivot.program} event"
    return (
        f"The same {kind} appears {len(recurrences)} other time(s) in the collected logs "
        f"(earliest {_ts_label(recurrences[0])}, latest {_ts_label(recurrences[-1])}), so this is a repeating "
        "pattern rather than a one-off."
    )


def _synthesize_why(pivot: LogEvent, ctx: _PivotContext) -> str:
    parts: list[str] = [ctx.decoded] if ctx.decoded else []
    parts.append(_why_preceding(pivot, ctx.preceding))
    if ctx.entity_hits:
        other_sources = sorted({e.source_name for e in ctx.entity_hits})
        parts.append(
            f"{len(ctx.entity_hits)} other event(s) mention the same component ({', '.join(ctx.entities[:4])}) "
            f"in: {', '.join(other_sources[:4])}."
        )
    if ctx.following:
        parts.append(
            f"Followed by {len(ctx.following)} knock-on warning/error event(s) within 90s "
            f"(first: {ctx.following[0].program} in {ctx.following[0].source_name})."
        )
    recur = _why_recurrences(pivot, ctx.recurrences)
    if recur:
        parts.append(recur)
    return " ".join(_as_sentence(part) for part in parts)


def _as_sentence(text: str) -> str:
    text = text.strip()
    return text if text.endswith((".", "!", "?")) else f"{text}."


def _event_key(event: LogEvent) -> tuple[str, int]:
    return (event.source_id, event.line_number)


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


_DIGITS_RE = re.compile(r"\d+")


def _message_signature(message: str) -> str:
    """Shape of a message with numbers masked, so repeats with different counters still match."""
    return _DIGITS_RE.sub("#", message[:80].lower())


def _is_same_kind(event: LogEvent, pivot: LogEvent) -> bool:
    if event.program != pivot.program:
        return False
    if pivot.event_id:
        return event.event_id == pivot.event_id
    return _message_signature(event.message) == _message_signature(pivot.message)


def _collect_recurrences(all_events: list[LogEvent], pivot: LogEvent, limit: int = 12) -> list[LogEvent]:
    """Find other occurrences of the same kind of event (same program + event ID) at any time."""
    hits = [ev for ev in all_events if not _same_event(ev, pivot) and _is_same_kind(ev, pivot)]
    hits.sort(key=lambda e: e.timestamp.timestamp() if e.timestamp else 0.0)
    return hits[:limit]


def _mentions_component(event: LogEvent, pivot: LogEvent, components: list[str], program: str) -> bool:
    haystack = f"{event.program} {event.message}".lower()
    if any(ent in haystack for ent in components):
        return True
    # The focus event's own program name only counts as a link when it shows up in a *different* log.
    return bool(program) and event.source_id != pivot.source_id and program in haystack


def _collect_entity_matches(
    all_events: list[LogEvent],
    pivot: LogEvent,
    entities: tuple[str, ...],
    exclude: set[tuple[str, int]],
) -> list[LogEvent]:
    raw_prog = pivot.program.strip().lower()
    program = "" if raw_prog in _STOP_ENTITIES or len(raw_prog) < 3 else raw_prog
    components = [
        ent.lower() for ent in entities if ent.lower() != program and ent.lower() not in _STOP_ENTITIES
    ]
    if not components and not program:
        return []
    matches: list[LogEvent] = []
    for ev in all_events:
        if _event_key(ev) in exclude or ev.severity.rank < Severity.WARNING.rank:
            continue
        if _mentions_component(ev, pivot, components, program):
            matches.append(ev)
            if len(matches) >= 8:
                break
    return matches


_FALLBACK_FIX_HINTS: tuple[tuple[tuple[str, ...], str, tuple[str, ...]], ...] = (
    (
        ("reqwest", "timeout", "timed out", "dns", "tls", "ssl", "connection", "unreachable", "socket"),
        "A network request or updater connection failed (timeout, DNS, TLS, or blocked endpoint).",
        (
            "Check internet connectivity, DNS resolution, VPN/proxy settings, and firewall rules for this app.",
            "Confirm whether the remote server or updater endpoint was temporarily unreachable.",
            "Retry after verifying network access, or inspect proxy/certificate errors in Log Explorer.",
        ),
    ),
    (
        ("access denied", "permission", "unauthorized", "forbidden", "privilege", "symlink"),
        "The program lacked permission to read/write a file, symlink, or protected system resource.",
        (
            "Check which account or permission group the program runs under.",
            "Review any Access Gaps in Sources & Software or grant the specific folder/group permission needed.",
            "Avoid blanket admin elevation unless the specific operation requires it.",
        ),
    ),
    (
        ("disk", "nvme", "storage", "volume", "ntfs", "i/o", "bad block", "bitlocker"),
        "A storage, volume, or filesystem read/write issue occurred around this event.",
        (
            "Check drive SMART health and free space (you can enable read-only AI Live Inspection to check SMART).",
            "Inspect Event Viewer / dmesg for controller resets, cable issues, or NTFS/BitLocker volume warnings.",
            "Back up important data before running filesystem repair tools (chkdsk / fsck).",
        ),
    ),
)


def _match_fallback_hint(pivot: LogEvent) -> tuple[str, tuple[str, ...]]:
    haystack = f"{pivot.program} {pivot.message}".lower()
    for keywords, hint_cause, hint_fixes in _FALLBACK_FIX_HINTS:
        if any(kw in haystack for kw in keywords):
            return hint_cause, hint_fixes
    return "", ()


def _base_cause_and_fixes(
    pivot: LogEvent,
    decoded: str,
    finding: Finding | None,
) -> tuple[list[str], tuple[str, ...]]:
    matched = finding or next(iter(evaluate_rules([pivot])), None)
    cause_parts: list[str] = []
    if decoded:
        cause_parts.append(_as_sentence(decoded))
    elif matched is not None and matched.likely_cause:
        cause_parts.append(_as_sentence(matched.likely_cause))
    fixes: tuple[str, ...] = matched.next_steps if matched and matched.next_steps else ()
    if not cause_parts or not fixes:
        hint_cause, hint_fixes = _match_fallback_hint(pivot)
        if not cause_parts and hint_cause:
            cause_parts.append(hint_cause)
        if not fixes and hint_fixes:
            fixes = hint_fixes
    return cause_parts, fixes


def _contextual_cause_and_fixes(
    pivot: LogEvent,
    ctx: _PivotContext,
    finding: Finding | None,
) -> tuple[str, tuple[str, ...]]:
    cause_parts, fixes = _base_cause_and_fixes(pivot, ctx.decoded, finding)
    if ctx.preceding:
        first = ctx.preceding[0]
        cause_parts.append(
            f"Possible trigger {_delta_label(first, pivot)} earlier: {first.program} "
            f"({first.source_name}:{first.line_number}) — {clean_text(first.message, 140)}."
        )
    if ctx.recurrences:
        cause_parts.append(
            f"This exact event occurred {len(ctx.recurrences)} other time(s), pointing to a repeating fault."
        )
    cause = " ".join(cause_parts) or (
        "No single built-in rule matched this raw log line. Inspect the surrounding lines in Log Explorer "
        "or run 'Ask AI for Root Cause & Fix' so the AI can read the full raw context."
    )
    default_fixes = (
        "Click 'Open in Log Explorer' to read the 15 lines before and after this event.",
        "Click 'Ask AI for Root Cause & Fix' to let the AI inspect raw logs and suggest a concrete fix.",
    )
    return cause, (fixes or default_fixes)[:4]


def _build_investigation_steps(ctx: _PivotContext) -> tuple[str, ...]:
    steps: list[str] = []
    if ctx.preceding:
        steps.append(
            "Start at the leftmost amber box (EARLIEST CLUE) and work right — earlier warnings are the top root-cause suspects."
        )
    else:
        steps.append(
            "No earlier warnings appeared in the 5-minute window — try widening the date/time filter above or checking Access Gaps."
        )
    if ctx.entity_hits:
        steps.append(
            "Click the purple SAME COMPONENT boxes to see how this same driver, app, or service failed elsewhere."
        )
    if ctx.recurrences:
        steps.append(
            "Expand 'SAME EVENT, OTHER TIMES' in Related Events to compare what happened before each repeat."
        )
    steps.append(
        "Click 'Ask AI for Root Cause & Fix' (with RAW logs enabled) to confirm the exact 'why' and step-by-step fix."
    )
    return tuple(steps)


def pivot_around_event(
    all_events: list[LogEvent],
    pivot: LogEvent,
    *,
    before_seconds: int = BEFORE_WINDOW_SECONDS,
    after_seconds: int = AFTER_WINDOW_SECONDS,
    finding: Finding | None = None,
) -> PivotReport:
    """Pivot across all ingested logs around ``pivot`` and construct a causal Story Graph.

    The Story Graph is derived in four deterministic passes over every collected event:

    1. **Before** - warnings/errors in the ``before_seconds`` preceding the focus event (candidate causes).
    2. **After** - warnings/errors in the ``after_seconds`` following it (knock-on effects).
    3. **Same component** - events at any time naming the same driver/device/executable/service.
    4. **Same event, other time** - repeats of the same program + event ID (recurring fault check).
    """
    entities = extract_entities(pivot)
    preceding, following = _collect_temporal_neighbors(all_events, pivot, before_seconds, after_seconds)
    recurrences = _collect_recurrences(all_events, pivot)
    exclude = {
        _event_key(pivot),
        *map(_event_key, preceding),
        *map(_event_key, following),
        *map(_event_key, recurrences),
    }
    entity_matches = _collect_entity_matches(all_events, pivot, entities, exclude)

    # Graph shows the earliest clue plus the 3 events closest to the focus event.
    shown_before = preceding if len(preceding) <= 4 else [preceding[0], *preceding[-3:]]
    nodes, edges = _build_story_graph(pivot, shown_before, following[:4], entity_matches[:3], entities)
    ctx = _PivotContext(
        decoded=decode_event_insight(pivot),
        preceding=shown_before,
        following=following[:4],
        entity_hits=entity_matches,
        entities=entities,
        recurrences=recurrences,
    )
    probable_cause, recommended_fixes = _contextual_cause_and_fixes(pivot, ctx, finding)
    investigation_steps = _build_investigation_steps(ctx)
    return PivotReport(
        pivot_event=pivot,
        decoded_insight=ctx.decoded,
        why_summary=_synthesize_why(pivot, ctx),
        extracted_entities=entities,
        preceding_events=tuple(preceding[:1] + preceding[1:][-11:]),
        following_events=tuple(following[:12]),
        entity_matches=tuple(entity_matches[:10]),
        nodes=tuple(nodes),
        edges=tuple(edges),
        recurrences=tuple(recurrences),
        probable_cause=probable_cause,
        recommended_fixes=recommended_fixes,
        investigation_steps=investigation_steps,
    )


@dataclass
class _GraphAcc:
    focus: LogEvent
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
        acc.nodes.append(make_story_node(nid, role, ev, acc.focus))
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
        acc.nodes.append(make_story_node(nid, "cascade", ev, acc.focus))
        prev_ev = pivot if idx == 1 else following[idx - 2]
        acc.edges.append(StoryEdge(last_cascade_id, nid, "cascade", _delta_label(prev_ev, ev)))
        last_cascade_id = nid


def _add_entity_nodes(
    pivot_id: str,
    entity_matches: list[LogEvent],
    entities: tuple[str, ...],
    acc: _GraphAcc,
) -> None:
    shared_lbl = f"same: {entities[0]}" if entities else "same component"
    for idx, ev in enumerate(entity_matches, start=1):
        key = (ev.source_id, ev.line_number)
        if key in acc.seen_keys:
            continue
        acc.seen_keys.add(key)
        nid = f"E{idx}"
        acc.nodes.append(make_story_node(nid, "entity_link", ev, acc.focus))
        acc.edges.append(StoryEdge(nid, pivot_id, "shared_entity", shared_lbl))


def _build_story_graph(
    pivot: LogEvent,
    preceding: list[LogEvent],
    following: list[LogEvent],
    entity_matches: list[LogEvent],
    entities: tuple[str, ...],
) -> tuple[list[StoryNode], list[StoryEdge]]:
    acc = _GraphAcc(focus=pivot, seen_keys={(pivot.source_id, pivot.line_number)}, nodes=[], edges=[])

    prev_id = _add_preceding_nodes(preceding, acc)

    pivot_id = "PIVOT"
    acc.nodes.append(make_story_node(pivot_id, "pivot", pivot, pivot))
    if prev_id:
        acc.edges.append(StoryEdge(prev_id, pivot_id, "triggered", _delta_label(preceding[-1], pivot)))

    _add_cascade_nodes(pivot, pivot_id, following, acc)
    _add_entity_nodes(pivot_id, entity_matches, entities, acc)
    return acc.nodes, acc.edges


def pivot_for_finding(all_events: list[LogEvent], finding: Finding) -> PivotReport | None:
    """Locate the event behind ``finding`` and run a full cross-log pivot around it.

    When a finding matched several occurrences, the most severe (then most recent) one becomes the focus
    event - usually the incident being investigated; repeats appear as "Same event, other times".
    """
    if not finding.evidence:
        return None
    refs = {(ref.source_id, ref.line_number) for ref in finding.evidence}
    candidates = [ev for ev in all_events if _event_key(ev) in refs]
    if not candidates:
        return None
    focus = max(
        candidates,
        key=lambda e: (e.severity.rank, e.timestamp.timestamp() if e.timestamp else float("-inf")),
    )
    return pivot_around_event(all_events, focus, finding=finding)
