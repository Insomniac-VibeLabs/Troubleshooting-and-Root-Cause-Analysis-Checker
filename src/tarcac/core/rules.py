# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Built-in deterministic 'low-hanging fruit' troubleshooting rule engine.

Runs completely offline and fast across normalized OS and application log events plus
the optional live SystemSnapshot. Groups repeated occurrences into deduplicated Findings
with concrete evidence references and practical next-step checks.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from tarcac.core.models import EvidenceRef, Finding, LogEvent, Severity, SystemSnapshot, clean_text


@dataclass(frozen=True)
class Rule:
    """One deterministic low-hanging-fruit detection rule."""

    rule_id: str
    category: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    likely_cause: str
    next_steps: tuple[str, ...]
    event_ids: frozenset[str] = frozenset()


RULES: tuple[Rule, ...] = (
    # --- Kernel, Hardware & Storage ---
    Rule(
        rule_id="SYS-OOM",
        category="Resource Exhaustion",
        title="Out-of-Memory (OOM) killer terminated process",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"Out of memory:\s*Killed process|oom-killer|invoked oom-killer|MemoryError|OutOfMemoryError|Commit Limit|STATUS_NO_MEMORY",
            re.IGNORECASE,
        ),
        likely_cause="System or container RAM + swap was exhausted, forcing the OS or runtime to kill a process.",
        next_steps=(
            "Identify which process had the highest RSS/oom_score before the kill.",
            "Check memory limits (cgroup/container limits or Windows pagefile size).",
            "Look for a memory leak or traffic spike preceding the first OOM timestamp.",
        ),
    ),
    Rule(
        rule_id="SYS-DISK-FULL",
        category="Resource Exhaustion",
        title="Disk space or inode exhaustion (ENOSPC)",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"No space left on device|\bENOSPC\b|There is not enough space on the disk|disk is full|out of disk space|cannot write.*space",
            re.IGNORECASE,
        ),
        likely_cause="A target filesystem, temp directory, or log partition ran out of free blocks or inodes.",
        next_steps=(
            "Check free disk space and inode usage (`df -h` and `df -i` on Linux, or Drive Properties on Windows).",
            "Inspect runaway log files, temp folders, crash dumps, or database WAL/transaction logs.",
        ),
    ),
    Rule(
        rule_id="SYS-KERNEL-CRASH",
        category="Kernel & Hardware",
        title="Kernel panic, BSOD/BugCheck, or unexpected power loss",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"Kernel panic|BUG: unable to handle|general protection fault|The computer has rebooted from a bugcheck|The system has rebooted without cleanly shutting down|STOPCODE|IRQL_NOT_LESS_OR_EQUAL|PAGE_FAULT_IN_NONPAGED_AREA",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"41", "1001", "6008"}),
        likely_cause="Faulty kernel driver, hardware/memory instability, power loss, or firmware/OS bug.",
        next_steps=(
            "Check recently installed or updated drivers and OS patches prior to the crash.",
            "Inspect hardware diagnostics (RAM/ECC, power supply, thermal logs, minidump/kdump).",
        ),
    ),
    Rule(
        rule_id="SYS-DISK-IO",
        category="Kernel & Hardware",
        title="Storage I/O, filesystem corruption, or bad sector error",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"I/O error, dev|EXT4-fs error|XFS .*error|BTRFS error|blk_update_request|nvme\d+.*reset|has a bad block|NTFS.*corrupt|The device.*is not ready|Read-only file system|SMART.*fail",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"7", "51", "55", "129", "153"}),
        likely_cause="Failing drive/SSD, loose cable/controller timeout, or filesystem metadata corruption.",
        next_steps=(
            "Back up critical data immediately before running intrusive repairs.",
            "Check SMART health (`smartctl -a`) and storage controller firmware/cabling.",
            "Run filesystem integrity check (`fsck` / `chkdsk /scan`).",
        ),
    ),
    Rule(
        rule_id="SYS-HARDWARE-THERMAL",
        category="Kernel & Hardware",
        title="Hardware MCE or CPU thermal throttling detected",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Machine check events logged|mce: \[Hardware Error\]|cpu clock throttled|Package temperature above threshold|WHEA-Logger|corrected hardware error",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"18", "19"}),
        likely_cause="CPU overheating, failing RAM/ECC module, or unstable power/PCIe hardware.",
        next_steps=(
            "Inspect CPU/GPU temperatures, cooling fans, and BIOS/UEFI hardware event logs.",
            "Run memory diagnostics if WHEA or MCE errors repeat.",
        ),
    ),
    # --- Resource Limits ---
    Rule(
        rule_id="RES-FD-LIMIT",
        category="Resource Exhaustion",
        title="Open file descriptor or handle limit reached",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Too many open files|\bEMFILE\b|\bENFILE\b|handle limit|cannot allocate.*file descriptor",
            re.IGNORECASE,
        ),
        likely_cause="A service leaked file/socket handles or hit its configured `nofile` / `ulimit` cap.",
        next_steps=(
            "Check open descriptors per process (`lsof` / `/proc/<pid>/fd` or Handle/Process Explorer).",
            "Compare current usage against `ulimit -n` / systemd `LimitNOFILE`.",
        ),
    ),
    Rule(
        rule_id="RES-PORT-IN-USE",
        category="Resource Exhaustion",
        title="Network port already in use or socket bind failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Address already in use|\bEADDRINUSE\b|Only one usage of each socket address|bind\(\) to .* failed|failed to bind",
            re.IGNORECASE,
        ),
        likely_cause="Another process or a stale instance is already bound to the requested port/address.",
        next_steps=(
            "Identify the listener owning the port (`ss -tulpn` on Linux or `netstat -ano` on Windows).",
            "Stop duplicate service instances or change the conflicting port configuration.",
        ),
    ),
    # --- Crashes & Services ---
    Rule(
        rule_id="SVC-CRASH-LOOP",
        category="Crashes & Services",
        title="Service crash, unexpected termination, or restart loop",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"terminated unexpectedly|Failed with result '(?:exit-code|signal|core-dump|timeout)'|Start request repeated too quickly|start-limit-hit|Main process exited, code=(?:exited|killed)|service entered failed state",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"7023", "7024", "7031", "7034"}),
        likely_cause="A background service is exiting with a fatal error or crashing on startup.",
        next_steps=(
            "Read the log lines immediately *before* the first exit/termination event in the same service.",
            "Check recent config edits, missing environment variables, or dependency services.",
        ),
    ),
    Rule(
        rule_id="APP-SEGFAULT-CRASH",
        category="Crashes & Services",
        title="Application crash, segmentation fault, or unhandled fatal exception",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Faulting application name:|segfault at|SIGSEGV|SIGABRT|Segmentation fault|core dumped|Application: .*\.exe.*Framework Version|Unhandled exception|FATAL ERROR:.*heap|panic: runtime error",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"1000", "1002", "1026"}),
        likely_cause="Native memory fault, incompatible library/runtime, or unhandled application crash.",
        next_steps=(
            "Check the faulting module/library name and version in the crash event.",
            "Correlate with recent software/driver updates or corrupted user/app data.",
        ),
    ),
    Rule(
        rule_id="APP-MISSING-LIB",
        category="Crashes & Services",
        title="Missing shared library, DLL, or runtime dependency",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"error while loading shared libraries|cannot open shared object file|STATUS_DLL_NOT_FOUND|The specified module could not be found|ModuleNotFoundError|ImportError|ClassNotFoundException|FileNotFoundException|Unable to load DLL",
            re.IGNORECASE,
        ),
        likely_cause="Required shared library, DLL, runtime package, or PATH/LD_LIBRARY_PATH entry is missing.",
        next_steps=(
            "Verify the named library or package is installed and matches CPU architecture (x64 vs x86/ARM).",
            "Reinstall or repair the application's runtime/redistributable package.",
        ),
    ),
    # --- Updates & Packages ---
    Rule(
        rule_id="UPD-PKG-FAIL",
        category="Updates & Packages",
        title="OS update or package manager failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"dpkg was interrupted|Unmet dependencies|E: Sub-process /usr/bin/dpkg returned an error|CBS_E_|0x800f08|0x80070005.*Update|Installation Failure: Windows failed to install|rpm.*transaction failed",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"20", "25"}),
        likely_cause="Interrupted installation, broken package dependencies, corrupted component store, or low disk space.",
        next_steps=(
            "Confirm sufficient free space on system and boot partitions.",
            "On Linux inspect `apt`/`dpkg`/`dnf` state; on Windows review CBS/DISM and Windows Update logs.",
        ),
    ),
    # --- Network, DNS & TLS ---
    Rule(
        rule_id="NET-DNS-FAIL",
        category="Network, DNS & TLS",
        title="DNS name resolution failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Temporary failure in name resolution|Name or service not known|ENOTFOUND|getaddrinfo.*failed|No such host is known|NXDOMAIN|SERVFAIL|DNS.*timed out",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"1014"}),
        likely_cause="DNS server unreachable, misconfigured `/etc/resolv.conf` or DNS settings, VPN split-DNS issue, or typo in hostname.",
        next_steps=(
            "Verify DNS server reachability and resolve the failing hostname manually (`nslookup`/`dig`).",
            "Check VPN, proxy, or local hosts file overrides.",
        ),
    ),
    Rule(
        rule_id="NET-TLS-CERT",
        category="Network, DNS & TLS",
        title="TLS/SSL handshake or certificate verification error",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"CERTIFICATE_VERIFY_FAILED|certificate has expired|x509: certificate|SSL_ERROR_|TLS handshake (?:error|failed|timeout)|Schannel.*fatal alert|unable to get local issuer certificate",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"36871", "36874", "36887", "36888"}),
        likely_cause="Expired/untrusted TLS certificate, missing corporate CA bundle, TLS version mismatch, or skewed system clock.",
        next_steps=(
            "Check system clock/NTP synchronization first (skewed clocks break certificate validity).",
            "Inspect the remote endpoint certificate chain and expiration date.",
        ),
    ),
    Rule(
        rule_id="NET-CONN-FAIL",
        category="Network, DNS & TLS",
        title="Network connection refused, reset, or timed out",
        severity=Severity.WARNING,
        pattern=re.compile(
            r"Connection refused|\bECONNREFUSED\b|Connection timed out|\bETIMEDOUT\b|Connection reset by peer|\bECONNRESET\b|No route to host|Network is unreachable|upstream timed out",
            re.IGNORECASE,
        ),
        likely_cause="Target service is down, blocked by firewall/security group, or network link dropped.",
        next_steps=(
            "Confirm the downstream service is running and listening on the expected IP/port.",
            "Check firewall rules, proxy variables, and NIC link status around the same timestamp.",
        ),
    ),
    # --- Auth & Permissions ---
    Rule(
        rule_id="AUTH-PERM-DENIED",
        category="Auth & Permissions",
        title="File, service, or policy permission denied",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Permission denied|\bEACCES\b|\bEPERM\b|Access is denied|UnauthorizedAccessException|0x80070005|avc:\s*denied|apparmor=\"DENIED\"",
            re.IGNORECASE,
        ),
        likely_cause="Service account lacks required read/write permissions, ACL mismatch, or SELinux/AppArmor policy block.",
        next_steps=(
            "Check the exact file/resource path and the user/service account running the process.",
            "Verify filesystem ownership/ACLs and SELinux/AppArmor audit messages if present.",
        ),
    ),
    Rule(
        rule_id="AUTH-LOGIN-FAIL",
        category="Auth & Permissions",
        title="Authentication or credential failure",
        severity=Severity.WARNING,
        pattern=re.compile(
            r"authentication failure|Failed password for|Invalid credentials|An account failed to log on|HTTP[/\s].*\b40[13]\b|token (?:expired|invalid)|Kerberos.*KRB_AP_ERR",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"4625"}),
        likely_cause="Expired password/API token, locked account, wrong credentials, or clock skew (Kerberos/JWT).",
        next_steps=(
            "Verify whether the failing account/token recently rotated or expired.",
            "Check for repeated failures from a single client IP or automated job.",
        ),
    ),
    # --- Application, Database & Config ---
    Rule(
        rule_id="APP-DB-ERROR",
        category="Application & Database",
        title="Database connection, lock/deadlock, or corruption error",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"deadlock detected|database is locked|sqlite3\.OperationalError|FATAL:\s+too many connections|could not connect to server.*(?:5432|3306)|ORA-\d{5}|SQLSTATE\[|database disk image is malformed",
            re.IGNORECASE,
        ),
        likely_cause="Database pool exhaustion, lock contention, unreachable DB server, or corrupt local DB file.",
        next_steps=(
            "Check database service health, connection pool limits, and disk space on the DB volume.",
            "Inspect long-running transactions or concurrent writers causing locks.",
        ),
    ),
    Rule(
        rule_id="APP-CONFIG-ERROR",
        category="Application & Database",
        title="Configuration syntax or validation error",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"JSONDecodeError|YAMLError|TOMLDecodeError|configuration (?:error|invalid|syntax)|invalid config|failed to parse config|missing required (?:config|setting|env)",
            re.IGNORECASE,
        ),
        likely_cause="Malformed configuration file, missing required environment variable, or schema change after upgrade.",
        next_steps=(
            "Inspect the named configuration file and line number for syntax or missing keys.",
            "Diff against the last known working configuration.",
        ),
    ),
    Rule(
        rule_id="APP-HTTP-5XX",
        category="Application & Database",
        title="HTTP 5xx server error responses",
        severity=Severity.WARNING,
        pattern=re.compile(
            r'"\s+50[0234]\s+\d+|status(?:Code)?[=:\s]+50[0234]\b|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|Internal Server Error',
            re.IGNORECASE,
        ),
        likely_cause="Upstream application crashed, timed out, or failed a downstream dependency call.",
        next_steps=(
            "Correlate the first 5xx timestamp with backend application or database errors in the timeline.",
        ),
    ),
    Rule(
        rule_id="APP-RUNTIME-TRACEBACK",
        category="Application & Database",
        title="Unhandled runtime exception or stack trace",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Traceback \(most recent call last\)|NullPointerException|NullReferenceException|TypeError:|ReferenceError:|KeyError:|ValueError:|AttributeError:|RuntimeException|panic:",
            re.IGNORECASE,
        ),
        likely_cause="Application code encountered an unexpected input, null state, or unhandled error path.",
        next_steps=(
            "Review the top/bottom frame of the stack trace and the triggering request or config value.",
        ),
    ),
)


def _event_matches(rule: Rule, event: LogEvent) -> bool:
    if rule.event_ids and event.event_id in rule.event_ids:
        return True
    return bool(rule.pattern.search(event.message))


def _format_ts(event: LogEvent) -> str:
    return event.timestamp.isoformat() if event.timestamp else "unknown"


def _snapshot_findings(snapshot: SystemSnapshot | None) -> list[Finding]:
    """Generate deterministic findings directly from live SystemSnapshot metrics."""
    if snapshot is None:
        return []
    findings: list[Finding] = []
    now = snapshot.collected_at or "live"
    for disk in snapshot.disks:
        if disk.percent_used >= 95.0 or (disk.total_gb > 0 and disk.free_gb < 1.0):
            findings.append(
                Finding(
                    finding_id=f"SNAP-DISK-{len(findings) + 1}",
                    rule_id="SNAP-DISK-CRITICAL",
                    category="Resource Exhaustion",
                    title=f"Critically low disk space on {disk.mount}",
                    severity=Severity.CRITICAL,
                    summary=f"Mount '{disk.mount}' is {disk.percent_used:.1f}% full ({disk.free_gb:.2f} GB free of {disk.total_gb:.2f} GB).",
                    likely_cause="Filesystem is nearly full, which causes silent write failures, DB corruption, and service crashes.",
                    next_steps=(
                        f"Free space on {disk.mount} immediately (check large logs, caches, temp files, or old packages).",
                    ),
                    occurrences=1,
                    first_seen=now,
                    last_seen=now,
                    affected_sources=("system-snapshot",),
                    evidence=(
                        EvidenceRef(
                            source_id="system-snapshot",
                            source_name="System Snapshot",
                            line_number=0,
                            timestamp=now,
                            excerpt=f"{disk.mount}: {disk.free_gb:.2f} GB free / {disk.total_gb:.2f} GB ({disk.percent_used:.1f}% used)",
                        ),
                    ),
                )
            )
    if snapshot.failed_services:
        joined = ", ".join(snapshot.failed_services[:10])
        findings.append(
            Finding(
                finding_id="SNAP-FAILED-SERVICES",
                rule_id="SNAP-SVC-FAILED",
                category="Crashes & Services",
                title=f"{len(snapshot.failed_services)} system service(s) currently in failed state",
                severity=Severity.ERROR,
                summary=f"Failed services reported by host: {joined}",
                likely_cause="One or more managed background services failed to start or crashed.",
                next_steps=(
                    "Inspect the logs for each failed service listed above in the Log Explorer or Timeline tab.",
                ),
                occurrences=len(snapshot.failed_services),
                first_seen=now,
                last_seen=now,
                affected_sources=("system-snapshot",),
                evidence=(
                    EvidenceRef(
                        source_id="system-snapshot",
                        source_name="System Snapshot",
                        line_number=0,
                        timestamp=now,
                        excerpt=f"Failed units: {joined}",
                    ),
                ),
            )
        )
    if (
        snapshot.memory_total_gb
        and snapshot.memory_available_gb is not None
        and snapshot.memory_available_gb / snapshot.memory_total_gb < 0.08
    ):
        findings.append(
            Finding(
                finding_id="SNAP-LOW-MEM",
                rule_id="SNAP-MEM-PRESSURE",
                category="Resource Exhaustion",
                title="Severe memory pressure (< 8% RAM available)",
                severity=Severity.WARNING,
                summary=f"Only {snapshot.memory_available_gb:.2f} GB available out of {snapshot.memory_total_gb:.2f} GB RAM.",
                likely_cause="High memory consumption or leak risking OOM termination or heavy swap thrashing.",
                next_steps=("Inspect top memory-consuming processes and check for OOM events in the logs.",),
                occurrences=1,
                first_seen=now,
                last_seen=now,
                affected_sources=("system-snapshot",),
                evidence=(
                    EvidenceRef(
                        source_id="system-snapshot",
                        source_name="System Snapshot",
                        line_number=0,
                        timestamp=now,
                        excerpt=f"Available RAM: {snapshot.memory_available_gb:.2f} GB / {snapshot.memory_total_gb:.2f} GB",
                    ),
                ),
            )
        )
    return findings


def evaluate_rules(
    events: list[LogEvent],
    snapshot: SystemSnapshot | None = None,
) -> list[Finding]:
    """Run all built-in low-hanging-fruit rules and return deduplicated, severity-ranked Findings."""
    matches: dict[str, list[LogEvent]] = defaultdict(list)
    rule_by_id = {rule.rule_id: rule for rule in RULES}

    for event in events:
        for rule in RULES:
            if _event_matches(rule, event):
                matches[rule.rule_id].append(event)

    findings = _snapshot_findings(snapshot)
    for idx, (rule_id, matched_events) in enumerate(matches.items(), start=1):
        rule = rule_by_id[rule_id]
        dated = [e for e in matched_events if e.timestamp is not None]
        dated.sort(key=lambda e: e.timestamp or 0)  # type: ignore[arg-type,return-value]
        first_seen = _format_ts(dated[0]) if dated else "unknown"
        last_seen = _format_ts(dated[-1]) if dated else "unknown"
        sources = tuple(dict.fromkeys(e.source_name for e in matched_events))
        evidence = tuple(
            EvidenceRef(
                source_id=e.source_id,
                source_name=e.source_name,
                line_number=e.line_number,
                timestamp=_format_ts(e),
                excerpt=clean_text(e.message, 320),
            )
            for e in matched_events[:6]
        )
        findings.append(
            Finding(
                finding_id=f"F-{idx:03d}",
                rule_id=rule.rule_id,
                category=rule.category,
                title=rule.title,
                severity=rule.severity,
                summary=f"Matched {len(matched_events)} event(s) across {len(sources)} source(s): {', '.join(sources[:4])}.",
                likely_cause=rule.likely_cause,
                next_steps=rule.next_steps,
                occurrences=len(matched_events),
                first_seen=first_seen,
                last_seen=last_seen,
                affected_sources=sources,
                evidence=evidence,
            )
        )

    findings.sort(key=lambda f: (-f.severity.rank, -f.occurrences, f.rule_id))
    return findings
