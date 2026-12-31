# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Cross-log incident timeline builder and trigger-vs-cascade correlation engine."""

from __future__ import annotations

from datetime import timedelta

from tarcac.core.models import EvidenceRef, LogEvent, Severity, TimelineCluster, clean_text

DEFAULT_WINDOW_SECONDS = 120
MAX_CLUSTERS = 40


def _to_evidence(event: LogEvent) -> EvidenceRef:
    return EvidenceRef(
        source_id=event.source_id,
        source_name=event.source_name,
        line_number=event.line_number,
        timestamp=event.timestamp.isoformat() if event.timestamp else "unknown",
        excerpt=clean_text(event.message, 320),
    )


def _select_trigger(bucket: list[LogEvent]) -> LogEvent:
    """Pick the earliest highest-signal event in a burst as the likely trigger."""
    first_ts = bucket[0].timestamp
    if first_ts is None:
        return max(bucket, key=lambda e: e.severity.rank)
    early_cutoff = first_ts + timedelta(seconds=10)
    early = [e for e in bucket if e.timestamp is not None and e.timestamp <= early_cutoff]
    critical_early = [e for e in early if e.severity.rank >= Severity.ERROR.rank]
    return critical_early[0] if critical_early else bucket[0]


def _summarize_cluster(bucket: list[LogEvent], trigger: LogEvent) -> str:
    sources = list(dict.fromkeys(e.source_name for e in bucket))
    programs = list(dict.fromkeys(e.program for e in bucket if e.program))
    err_count = sum(1 for e in bucket if e.severity.rank >= Severity.ERROR.rank)
    warn_count = sum(1 for e in bucket if e.severity == Severity.WARNING)
    if len(sources) > 1:
        return (
            f"Started in {trigger.program} ({trigger.source_name}), followed by "
            f"{err_count} error(s) and {warn_count} warning(s) across {len(sources)} logs "
            f"({', '.join(programs[:4])})."
        )
    return (
        f"{err_count} error(s) and {warn_count} warning(s) in {trigger.source_name} "
        f"(first triggered by {trigger.program})."
    )


def correlate_timeline(
    events: list[LogEvent],
    *,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> list[TimelineCluster]:
    """Group timestamped warning/error/critical events across all logs into incident clusters."""
    significant = [e for e in events if e.severity.rank >= Severity.WARNING.rank and e.timestamp is not None]
    if not significant:
        return []
    significant.sort(key=lambda e: (e.timestamp, e.source_name, e.line_number))  # type: ignore[arg-type,return-value]

    window = timedelta(seconds=max(5, window_seconds))
    buckets: list[list[LogEvent]] = []
    for event in significant:
        if not buckets:
            buckets.append([event])
            continue
        last_ts = buckets[-1][-1].timestamp
        if last_ts is not None and event.timestamp is not None and (event.timestamp - last_ts) <= window:
            buckets[-1].append(event)
        else:
            buckets.append([event])

    clusters: list[TimelineCluster] = []
    for idx, bucket in enumerate(buckets, start=1):
        trigger = _select_trigger(bucket)
        max_sev = max(bucket, key=lambda e: e.severity.rank).severity
        sources = tuple(dict.fromkeys(e.source_name for e in bucket))
        programs = tuple(dict.fromkeys(e.program for e in bucket if e.program))
        samples = tuple(_to_evidence(e) for e in bucket[:8])
        clusters.append(
            TimelineCluster(
                cluster_id=f"T-{idx:03d}",
                start_time=bucket[0].timestamp.isoformat() if bucket[0].timestamp else "unknown",
                end_time=bucket[-1].timestamp.isoformat() if bucket[-1].timestamp else "unknown",
                severity=max_sev,
                trigger_event=_to_evidence(trigger),
                cascade_summary=_summarize_cluster(bucket, trigger),
                event_count=len(bucket),
                sources=sources,
                programs=programs,
                sample_events=samples,
            )
        )

    clusters.sort(key=lambda c: (-c.severity.rank, -len(c.sources), -c.event_count))
    return clusters[:MAX_CLUSTERS]
