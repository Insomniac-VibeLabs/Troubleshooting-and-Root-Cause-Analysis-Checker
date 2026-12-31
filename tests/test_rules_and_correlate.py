# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for deterministic low-hanging-fruit rules and cross-log timeline correlation."""

from __future__ import annotations

from tarcac.core.correlate import correlate_timeline
from tarcac.core.intake import ingest_raw_text
from tarcac.core.models import DiskUsageInfo, Severity, SystemSnapshot
from tarcac.core.rules import evaluate_rules
from tarcac.core.session import Session


def test_rules_detect_low_hanging_fruit_categories() -> None:
    log_text = "\n".join(
        [
            "2026-12-31T10:00:01Z ERROR kernel: Out of memory: Killed process 512 (java)",
            "2026-12-31T10:00:02Z ERROR postgres: could not write file: No space left on device",
            "2026-12-31T10:00:03Z ERROR kernel: EXT4-fs error (device nvme0n1p2): ext4_find_entry",
            "2026-12-31T10:00:04Z ERROR systemd: api.service: Failed with result 'exit-code'",
            "2026-12-31T10:00:05Z ERROR app: Temporary failure in name resolution",
            "2026-12-31T10:00:06Z ERROR nginx: TLS handshake failed: CERTIFICATE_VERIFY_FAILED",
            "2026-12-31T10:00:07Z ERROR app: Permission denied opening /etc/app/secret.conf",
            "2026-12-31T10:00:08Z ERROR db: FATAL: too many connections for role app",
        ]
    )
    ingested = ingest_raw_text(log_text, name="mixed.log", origin="test", kind="uploaded")
    findings = evaluate_rules(ingested.events)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "SYS-OOM",
        "SYS-DISK-FULL",
        "SYS-DISK-IO",
        "SVC-CRASH-LOOP",
        "NET-DNS-FAIL",
        "NET-TLS-CERT",
        "AUTH-PERM-DENIED",
        "APP-DB-ERROR",
    }.issubset(rule_ids)
    # Critical findings sort before errors
    assert findings[0].severity == Severity.CRITICAL


def test_snapshot_rules_detect_low_disk_and_failed_services() -> None:
    snap = SystemSnapshot(
        hostname="prod-box",
        os_name="Linux",
        memory_total_gb=16.0,
        memory_available_gb=0.5,
        disks=(DiskUsageInfo(mount="/var", total_gb=100.0, free_gb=0.8, percent_used=99.2),),
        failed_services=("postgresql.service", "nginx.service"),
        collected_at="2026-12-31T10:00:00+00:00",
    )
    findings = evaluate_rules([], snapshot=snap)
    rule_ids = {f.rule_id for f in findings}
    assert "SNAP-DISK-CRITICAL" in rule_ids
    assert "SNAP-SVC-FAILED" in rule_ids
    assert "SNAP-MEM-PRESSURE" in rule_ids


def test_correlate_timeline_identifies_trigger_and_cascade() -> None:
    sys_log = ingest_raw_text(
        "2026-12-31T10:00:00Z ERROR kernel: No space left on device\n",
        name="syslog",
        origin="syslog",
        kind="system",
    )
    app_log = ingest_raw_text(
        "2026-12-31T10:00:05Z ERROR postgres: database disk image is malformed\n"
        "2026-12-31T10:00:12Z ERROR nginx: 502 Bad Gateway\n"
        "2026-12-31T10:20:00Z WARNING cron: Connection timed out\n",
        name="app.log",
        origin="app.log",
        kind="application",
    )
    clusters = correlate_timeline([*sys_log.events, *app_log.events], window_seconds=60)
    assert len(clusters) == 2
    primary = clusters[0]
    assert primary.event_count == 3
    assert len(primary.sources) == 2
    assert "No space left on device" in primary.trigger_event.excerpt


def test_session_search_chunk_and_export() -> None:
    session = Session()
    item = ingest_raw_text(
        "2026-12-31T10:00:00Z INFO startup\n"
        "2026-12-31T10:00:01Z ERROR Address already in use on port 8080\n"
        "2026-12-31T10:00:02Z INFO shutting down\n",
        name="server.log",
        origin="server.log",
        kind="uploaded",
    )
    session.ingested[item.source.source_id] = item
    session.recompute()

    hits = session.search("port 8080", context_lines=1)
    assert len(hits) == 1
    assert hits[0].line_number == 2
    assert len(hits[0].context_before) == 1

    src, lines = session.read_chunk(item.source.source_id, start_line=1, count=10)
    assert src.name == "server.log"
    assert len(lines) == 3

    md = session.export_markdown()
    assert "RES-PORT-IN-USE" in md
