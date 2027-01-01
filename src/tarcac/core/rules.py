# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Built-in deterministic 'low-hanging fruit' troubleshooting rule engine.

Runs completely offline across normalized OS and application log events plus the live
SystemSnapshot. Scopes Windows Event IDs to their real providers to prevent false positives,
and decodes structured event fields (BugCheck stop codes, faulting modules, devices, services)
so findings point toward *why* an issue happened rather than merely echoing raw text.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from tarcac.core.models import EvidenceRef, Finding, LogEvent, Severity, SystemSnapshot, clean_text

_CAT_RESOURCE = "Resource Exhaustion"
_CAT_KERNEL = "Kernel & Hardware"
_CAT_SERVICES = "Crashes & Services"
_CAT_UPDATES = "Updates & Packages"
_CAT_NETWORK = "Network, DNS & TLS"
_CAT_AUTH = "Auth & Permissions"
_CAT_APP_DB = "Application & Database"
_SRC_SNAPSHOT_ID = "system-snapshot"
_SRC_SNAPSHOT_NAME = "System Snapshot"

# Common Windows BugCheck stop codes -> (symbolic name, specific root-cause meaning)
BUGCHECK_CODES: dict[int, tuple[str, str]] = {
    0x0: (
        "POWER_LOSS_OR_HARD_RESET (BugcheckCode=0)",
        "Windows restarted without writing a BSOD crash dump. Typically caused by PSU/battery power drop, "
        "GPU/VRM transient spike, thermal shutdown, BIOS/UEFI crash, or forced power-button hold.",
    ),
    0xA: (
        "IRQL_NOT_LESS_OR_EQUAL",
        "A kernel-mode driver accessed invalid paged memory at a high IRQL — usually a buggy driver or bad RAM.",
    ),
    0x1A: (
        "MEMORY_MANAGEMENT",
        "Severe virtual/physical memory fault — strongly points to failing RAM, XMP/DOCP instability, or storage pagefile corruption.",
    ),
    0x1E: (
        "KMODE_EXCEPTION_NOT_HANDLED",
        "A kernel-mode driver threw an unhandled exception — inspect recently updated drivers or security/antivirus kernel modules.",
    ),
    0x3B: (
        "SYSTEM_SERVICE_EXCEPTION",
        "Exception while transitioning from user to kernel code — often graphics drivers (GPU), overlay software, or kernel filters.",
    ),
    0x50: (
        "PAGE_FAULT_IN_NONPAGED_AREA",
        "Invalid system memory reference — commonly faulty RAM, corrupt NTFS volume, or incompatible driver.",
    ),
    0x7A: (
        "KERNEL_DATA_INPAGE_ERROR",
        "Requested kernel page could not be read from disk/pagefile — strongly points to SSD/NVMe failure, cable/controller fault, or bad blocks.",
    ),
    0x7E: (
        "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        "A system thread generated an unhandled exception — inspect driver versions and hardware compatibility.",
    ),
    0x9F: (
        "DRIVER_POWER_STATE_FAILURE",
        "A driver failed to complete a sleep/wake/power IRP in time — usually GPU, Wi-Fi/NIC, USB hub, or storage power-management driver.",
    ),
    0xD1: (
        "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        "A specific kernel driver attempted an invalid memory access at elevated IRQL (commonly network, storage, or GPU driver).",
    ),
    0xEF: (
        "CRITICAL_PROCESS_DIED",
        "A critical Windows system process exited unexpectedly — check system file integrity, storage I/O errors, or corrupt drivers.",
    ),
    0x101: (
        "CLOCK_WATCHDOG_TIMEOUT",
        "A secondary CPU core stopped responding to interrupts — points to unstable CPU overclock/undervolt, BIOS microcode, or hardware fault.",
    ),
    0x116: (
        "VIDEO_TDR_FAILURE",
        "Display driver hung and failed to recover during Timeout Detection & Recovery — GPU driver bug, overheating, or GPU power instability.",
    ),
    0x124: (
        "WHEA_UNCORRECTABLE_ERROR",
        "Fatal hardware error reported by CPU/PCIe/memory controller — check WHEA-Logger events, cooling, BIOS, RAM, and PSU.",
    ),
    0x133: (
        "DPC_WATCHDOG_VIOLATION",
        "A driver spent too long in a Deferred Procedure Call — frequently SSD/NVMe firmware, Wi-Fi/NIC driver, or GPU driver.",
    ),
    0x139: (
        "KERNEL_SECURITY_CHECK_FAILURE",
        "Kernel detected critical data structure corruption — buggy driver or failing RAM.",
    ),
}

_BUGCHECK_RE = re.compile(r"BugcheckCode\s*=\s*(0x[0-9a-f]+|\d+)", re.IGNORECASE)
_POWER_BTN_RE = re.compile(r"PowerButtonTimestamp\s*=\s*(\d+)", re.IGNORECASE)
_SLEEP_RE = re.compile(r"SleepInProgress\s*=\s*(\d+|true|false)", re.IGNORECASE)
_FAULT_APP_RE = re.compile(r"Faulting application name:\s*([^,;]+)", re.IGNORECASE)
_FAULT_MOD_RE = re.compile(r"Faulting module name:\s*([^,;]+)", re.IGNORECASE)
_WIN_DEVICE_RE = re.compile(r"(\\Device\\[A-Za-z0-9_\\]+)")
_LINUX_DEVICE_RE = re.compile(r"\b(nvme\d+n\d+(?:p\d+)?|sd[a-z]\d*|dm-\d+)\b")
_OOM_PROC_RE = re.compile(r"Killed process\s+(\d+)\s+\(([^)]+)\)", re.IGNORECASE)


def _decode_bugcheck(msg: str) -> str:
    bc_match = _BUGCHECK_RE.search(msg)
    if not bc_match:
        return ""
    raw_val = bc_match.group(1)
    code = int(raw_val, 16) if raw_val.lower().startswith("0x") else int(raw_val)
    name, meaning = BUGCHECK_CODES.get(
        code,
        (
            f"STOP 0x{code:X}",
            "Inspect the matching minidump or preceding driver/hardware events for this stop code.",
        ),
    )
    extras: list[str] = []
    pwr = _POWER_BTN_RE.search(msg)
    if pwr and pwr.group(1) != "0":
        extras.append("PowerButtonTimestamp is non-zero (user/chassis power button was pressed).")
    slp = _SLEEP_RE.search(msg)
    if slp and slp.group(1).lower() not in ("0", "false"):
        extras.append(f"SleepInProgress={slp.group(1)} (crash occurred during sleep/hibernate transition).")
    suffix = f" {' '.join(extras)}" if extras else ""
    return f"Decoded {name} (0x{code:X}): {meaning}{suffix}"


def _match_device(msg: str) -> str:
    win_m = _WIN_DEVICE_RE.search(msg)
    if win_m:
        return win_m.group(1)
    lin_m = _LINUX_DEVICE_RE.search(msg)
    return lin_m.group(1) if lin_m else ""


def decode_event_insight(event: LogEvent) -> str:
    """Decode structured error fields from an event into a concrete diagnostic explanation."""
    msg = event.message
    if bc := _decode_bugcheck(msg):
        return bc

    if oom := _OOM_PROC_RE.search(msg):
        return f"Linux OOM killer terminated process '{oom.group(2)}' (PID {oom.group(1)}) due to memory exhaustion."

    app_m = _FAULT_APP_RE.search(msg)
    mod_m = _FAULT_MOD_RE.search(msg)
    if app_m or mod_m:
        app = app_m.group(1).strip() if app_m else "unknown app"
        mod = mod_m.group(1).strip() if mod_m else "unknown module"
        return f"Application '{app}' crashed inside module '{mod}' — inspect version/updates for '{mod}'."

    if dev := _match_device(msg):
        return (
            f"Storage/device error specifically targeting '{dev}' — check health and cabling for that device."
        )

    return ""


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
    providers: tuple[str, ...] = ()  # If non-empty, event_ids ONLY match these Event Providers
    min_severity: Severity = Severity.INFO
    extra_patterns: tuple[re.Pattern[str], ...] = ()


RULES: tuple[Rule, ...] = (
    # --- Kernel, Hardware & Storage ---
    Rule(
        rule_id="SYS-OOM",
        category=_CAT_RESOURCE,
        title="Out-of-Memory (OOM) killer terminated process",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"Out of memory:\s*Killed process|oom-killer|invoked oom-killer|MemoryError|OutOfMemoryError|Commit Limit|STATUS_NO_MEMORY",
            re.IGNORECASE,
        ),
        likely_cause="System or container RAM + swap was exhausted, forcing the OS or runtime to kill a process.",
        next_steps=(
            "Pivot on this event to see which service or workload spiked memory right before the kill.",
            "Check memory limits (cgroup/container limits or Windows pagefile size).",
        ),
    ),
    Rule(
        rule_id="SYS-DISK-FULL",
        category=_CAT_RESOURCE,
        title="Disk space or inode exhaustion (ENOSPC)",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"No space left on device|\bENOSPC\b|There is not enough space on the disk|disk is full|out of disk space|cannot write[^;\n]{0,40}space",
            re.IGNORECASE,
        ),
        likely_cause="A target filesystem, temp directory, or log partition ran out of free blocks or inodes.",
        next_steps=(
            "Check free disk space and inode usage (`df -h` / `df -i` or Windows Drive Properties).",
            "Pivot across logs at this timestamp to see which downstream apps failed because they could not write.",
        ),
    ),
    Rule(
        rule_id="SYS-KERNEL-CRASH",
        category=_CAT_KERNEL,
        title="Kernel panic, BSOD/BugCheck, or unexpected power loss",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"Kernel panic|BUG: unable to handle|general protection fault|The computer has rebooted from a bugcheck|The system has rebooted without cleanly shutting down|STOPCODE|IRQL_NOT_LESS_OR_EQUAL|PAGE_FAULT_IN_NONPAGED_AREA|BugcheckCode=",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"41", "1001", "6008"}),
        providers=("kernel-power", "bugcheck", "wer-systemerrorreporting", "eventlog"),
        min_severity=Severity.WARNING,
        likely_cause="Faulty kernel driver, power/PSU/thermal reset (if BugcheckCode=0), RAM instability, or OS bug.",
        next_steps=(
            "Click 'Pivot & Story Graph' to inspect WHEA, driver, service, and storage events in the 5 minutes BEFORE the crash.",
            "Check decoded BugcheckCode above and inspect C:\\Windows\\Minidump (or Linux kdump) via AI Investigation.",
        ),
    ),
    Rule(
        rule_id="SYS-DISK-IO",
        category=_CAT_KERNEL,
        title="Storage I/O, filesystem corruption, or bad sector error",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"I/O error, dev|EXT4-fs error|BTRFS error|blk_update_request|has a bad block|Read-only file system",
            re.IGNORECASE,
        ),
        extra_patterns=(
            re.compile(
                r"XFS [^;\n]{0,40}error|nvme\d+[^;\n]{0,40}reset|NTFS[^;\n]{0,40}corrupt|SMART[^;\n]{0,40}fail",
                re.IGNORECASE,
            ),
            re.compile(
                r"The device[^;\n]{0,60}is not ready|Reset to device[^;\n]{0,60}was issued|logical block address[^;\n]{0,60}was retried",
                re.IGNORECASE,
            ),
        ),
        event_ids=frozenset({"7", "51", "55", "129", "153"}),
        providers=(
            "disk",
            "ntfs",
            "volsnap",
            "stornvme",
            "storahci",
            "partmgr",
            "iastor",
            "nvme",
            "classpnp",
        ),
        min_severity=Severity.WARNING,
        likely_cause="Failing drive/SSD, NVMe/SATA controller timeout, loose cable, or filesystem metadata corruption.",
        next_steps=(
            "Back up critical data immediately before running intrusive repairs.",
            "Use AI Live Inspection (`inspect_storage_health`) or `smartctl -a` to check SMART health and disk model.",
            "Pivot around this timestamp to see which applications or pagefile reads stalled during the I/O reset.",
        ),
    ),
    Rule(
        rule_id="SYS-HARDWARE-THERMAL",
        category=_CAT_KERNEL,
        title="Hardware MCE/WHEA or CPU thermal throttling detected",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Machine check events logged|mce: \[Hardware Error\]|cpu clock throttled|Package temperature above threshold|corrected hardware error|fatal hardware error",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"18", "19"}),
        providers=("whea-logger", "kernel-power", "acpi"),
        min_severity=Severity.WARNING,
        likely_cause="CPU overheating, failing RAM/ECC module, PCIe bus fault, or unstable power delivery.",
        next_steps=(
            "Pivot on this timestamp — WHEA/MCE errors right before a Kernel-Power 41 strongly confirm a hardware root cause.",
            "Inspect CPU/GPU temperatures, BIOS/UEFI logs, and run memory diagnostics.",
        ),
    ),
    # --- Resource Limits ---
    Rule(
        rule_id="RES-FD-LIMIT",
        category=_CAT_RESOURCE,
        title="Open file descriptor or handle limit reached",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Too many open files|\bEMFILE\b|\bENFILE\b|handle limit|cannot allocate[^;\n]{0,40}file descriptor",
            re.IGNORECASE,
        ),
        likely_cause="A service leaked file/socket handles or hit its configured `nofile` / `ulimit` cap.",
        next_steps=(
            "Check open descriptors per process (`lsof` / `/proc/<pid>/fd` or Process Explorer).",
            "Compare usage against `ulimit -n` / systemd `LimitNOFILE`.",
        ),
    ),
    Rule(
        rule_id="RES-PORT-IN-USE",
        category=_CAT_RESOURCE,
        title="Network port already in use or socket bind failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Address already in use|\bEADDRINUSE\b|Only one usage of each socket address|bind\(\) to [^;\n]{0,60} failed|failed to bind",
            re.IGNORECASE,
        ),
        likely_cause="Another process or a stale instance is already bound to the requested port/address.",
        next_steps=(
            "Identify the listener owning the port (`ss -tulpn` or `netstat -ano`, or AI `inspect_network_state`).",
            "Stop duplicate service instances or change the conflicting port configuration.",
        ),
    ),
    # --- Crashes & Services ---
    Rule(
        rule_id="SVC-CRASH-LOOP",
        category=_CAT_SERVICES,
        title="Service crash, unexpected termination, or restart loop",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"terminated unexpectedly|Failed with result '(?:exit-code|signal|core-dump|timeout)'|Start request repeated too quickly|start-limit-hit|Main process exited, code=(?:exited|killed)|service entered failed state",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"7023", "7024", "7031", "7034"}),
        providers=("service control manager",),
        min_severity=Severity.WARNING,
        likely_cause="A background service is exiting with a fatal error or crashing on startup.",
        next_steps=(
            "Click 'Pivot & Story Graph' to inspect the service's own application logs immediately BEFORE exit.",
            "Check recent config edits, missing environment variables, or dependency services.",
        ),
    ),
    Rule(
        rule_id="APP-SEGFAULT-CRASH",
        category=_CAT_SERVICES,
        title="Application crash, segmentation fault, or unhandled fatal exception",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Faulting application name:|segfault at|SIGSEGV|SIGABRT|Segmentation fault|core dumped|Unhandled exception|panic: runtime error",
            re.IGNORECASE,
        ),
        extra_patterns=(
            re.compile(
                r"Application: [^;\n]{1,60}\.exe[^;\n]{0,40}Framework Version|FATAL ERROR:[^;\n]{0,60}heap",
                re.IGNORECASE,
            ),
        ),
        event_ids=frozenset({"1000", "1002", "1026"}),
        providers=("application error", "application hang", ".net runtime"),
        min_severity=Severity.ERROR,
        likely_cause="Native memory fault, incompatible library/runtime, or unhandled application crash.",
        next_steps=(
            "Check the faulting module/library name and pivot across other logs mentioning that application.",
            "Check recent updates (`inspect_recent_changes`) for the faulting app or runtime.",
        ),
    ),
    Rule(
        rule_id="APP-MISSING-LIB",
        category=_CAT_SERVICES,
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
        category=_CAT_UPDATES,
        title="OS update or package manager failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"dpkg was interrupted|Unmet dependencies|E: Sub-process /usr/bin/dpkg returned an error|CBS_E_|0x800f08|Installation Failure: Windows failed to install",
            re.IGNORECASE,
        ),
        extra_patterns=(
            re.compile(r"0x80070005[^;\n]{0,40}Update|rpm[^;\n]{0,40}transaction failed", re.IGNORECASE),
        ),
        event_ids=frozenset({"20", "25"}),
        providers=("windowsupdateclient", "cbs", "servicing"),
        min_severity=Severity.ERROR,
        likely_cause="Interrupted installation, broken package dependencies, corrupted component store, or low disk space.",
        next_steps=(
            "Confirm sufficient free space on system and boot partitions.",
            "On Linux inspect `apt`/`dpkg`/`dnf` state; on Windows review CBS/DISM and Windows Update logs.",
        ),
    ),
    # --- Network, DNS & TLS ---
    Rule(
        rule_id="NET-DNS-FAIL",
        category=_CAT_NETWORK,
        title="DNS name resolution failure",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"Temporary failure in name resolution|Name or service not known|ENOTFOUND|No such host is known|NXDOMAIN|SERVFAIL",
            re.IGNORECASE,
        ),
        extra_patterns=(
            re.compile(r"getaddrinfo[^;\n]{0,40}failed|DNS[^;\n]{0,40}timed out", re.IGNORECASE),
        ),
        event_ids=frozenset({"1014"}),
        providers=("dns client", "dns-client"),
        min_severity=Severity.WARNING,
        likely_cause="DNS server unreachable, misconfigured `/etc/resolv.conf` or DNS settings, VPN split-DNS issue, or typo in hostname.",
        next_steps=(
            "Verify DNS server reachability and resolve the failing hostname manually (`nslookup`/`dig`).",
            "Check VPN, proxy, or local hosts file overrides.",
        ),
    ),
    Rule(
        rule_id="NET-TLS-CERT",
        category=_CAT_NETWORK,
        title="TLS/SSL handshake or certificate verification error",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"CERTIFICATE_VERIFY_FAILED|certificate has expired|x509: certificate|SSL_ERROR_|TLS handshake (?:error|failed|timeout)|Schannel[^;\n]{0,40}fatal alert|unable to get local issuer certificate",
            re.IGNORECASE,
        ),
        event_ids=frozenset({"36871", "36874", "36887", "36888"}),
        providers=("schannel",),
        min_severity=Severity.ERROR,
        likely_cause="Expired/untrusted TLS certificate, missing corporate CA bundle, TLS version mismatch, or skewed system clock.",
        next_steps=(
            "Check system clock/NTP synchronization first (skewed clocks break certificate validity).",
            "Inspect the remote endpoint certificate chain and expiration date.",
        ),
    ),
    Rule(
        rule_id="NET-CONN-FAIL",
        category=_CAT_NETWORK,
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
        category=_CAT_AUTH,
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
        category=_CAT_AUTH,
        title="Authentication or credential failure",
        severity=Severity.WARNING,
        pattern=re.compile(
            r"authentication failure|Failed password for|Invalid credentials|An account failed to log on|token (?:expired|invalid)",
            re.IGNORECASE,
        ),
        extra_patterns=(
            re.compile(r"HTTP[/\s][^;\n]{0,20}\b40[13]\b|Kerberos[^;\n]{0,40}KRB_AP_ERR", re.IGNORECASE),
        ),
        event_ids=frozenset({"4625"}),
        providers=("security-auditing", "security"),
        likely_cause="Expired password/API token, locked account, wrong credentials, or clock skew (Kerberos/JWT).",
        next_steps=(
            "Verify whether the failing account/token recently rotated or expired.",
            "Check for repeated failures from a single client IP or automated job.",
        ),
    ),
    # --- Application, Database & Config ---
    Rule(
        rule_id="APP-DB-ERROR",
        category=_CAT_APP_DB,
        title="Database connection, lock/deadlock, or corruption error",
        severity=Severity.ERROR,
        pattern=re.compile(
            r"deadlock detected|database is locked|sqlite3\.OperationalError|FATAL:\s+too many connections|ORA-\d{5}|SQLSTATE\[|database disk image is malformed",
            re.IGNORECASE,
        ),
        extra_patterns=(re.compile(r"could not connect to server[^;\n]{0,60}(?:5432|3306)", re.IGNORECASE),),
        likely_cause="Database pool exhaustion, lock contention, unreachable DB server, or corrupt local DB file.",
        next_steps=(
            "Check database service health, connection pool limits, and disk space on the DB volume.",
            "Inspect long-running transactions or concurrent writers causing locks.",
        ),
    ),
    Rule(
        rule_id="APP-CONFIG-ERROR",
        category=_CAT_APP_DB,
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
        category=_CAT_APP_DB,
        title="HTTP 5xx server error responses",
        severity=Severity.WARNING,
        pattern=re.compile(
            r'"\s+50[0234]\s+\d+|status(?:Code)?[=:\s]+50[0234]\b|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|Internal Server Error',
            re.IGNORECASE,
        ),
        likely_cause="Upstream application crashed, timed out, or failed a downstream dependency call.",
        next_steps=(
            "Pivot on the first 5xx timestamp to see the backend crash or database error that triggered it.",
        ),
    ),
    Rule(
        rule_id="APP-RUNTIME-TRACEBACK",
        category=_CAT_APP_DB,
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


def _provider_matches(rule: Rule, program: str) -> bool:
    if not rule.providers:
        return True
    prog_low = program.lower()
    return any(p in prog_low for p in rule.providers)


def _event_matches(rule: Rule, event: LogEvent) -> bool:
    if rule.event_ids and event.event_id in rule.event_ids:
        return bool(_provider_matches(rule, event.program) and event.severity.rank >= rule.min_severity.rank)
    if rule.pattern.search(event.message):
        return True
    return any(pat.search(event.message) for pat in rule.extra_patterns)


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
                    category=_CAT_RESOURCE,
                    title=f"Critically low disk space on {disk.mount}",
                    severity=Severity.CRITICAL,
                    summary=f"Mount '{disk.mount}' is {disk.percent_used:.1f}% full ({disk.free_gb:.2f} GB free of {disk.total_gb:.2f} GB).",
                    likely_cause="Filesystem is nearly full, causing silent write failures, DB corruption, and service crashes.",
                    next_steps=(
                        f"Free space on {disk.mount} immediately (check large logs, caches, temp files, or old packages).",
                    ),
                    occurrences=1,
                    first_seen=now,
                    last_seen=now,
                    affected_sources=(_SRC_SNAPSHOT_ID,),
                    evidence=(
                        EvidenceRef(
                            source_id=_SRC_SNAPSHOT_ID,
                            source_name=_SRC_SNAPSHOT_NAME,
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
                category=_CAT_SERVICES,
                title=f"{len(snapshot.failed_services)} system service(s) currently in failed state",
                severity=Severity.ERROR,
                summary=f"Failed services reported by host: {joined}",
                likely_cause="One or more managed background services failed to start or crashed.",
                next_steps=(
                    "Inspect the logs for each failed service listed above in Log Explorer or Story Graph.",
                ),
                occurrences=len(snapshot.failed_services),
                first_seen=now,
                last_seen=now,
                affected_sources=(_SRC_SNAPSHOT_ID,),
                evidence=(
                    EvidenceRef(
                        source_id=_SRC_SNAPSHOT_ID,
                        source_name=_SRC_SNAPSHOT_NAME,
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
                category=_CAT_RESOURCE,
                title="Severe memory pressure (< 8% RAM available)",
                severity=Severity.WARNING,
                summary=f"Only {snapshot.memory_available_gb:.2f} GB available out of {snapshot.memory_total_gb:.2f} GB RAM.",
                likely_cause="High memory consumption or leak risking OOM termination or heavy swap thrashing.",
                next_steps=("Inspect top memory-consuming processes and check for OOM events in the logs.",),
                occurrences=1,
                first_seen=now,
                last_seen=now,
                affected_sources=(_SRC_SNAPSHOT_ID,),
                evidence=(
                    EvidenceRef(
                        source_id=_SRC_SNAPSHOT_ID,
                        source_name=_SRC_SNAPSHOT_NAME,
                        line_number=0,
                        timestamp=now,
                        excerpt=f"Available RAM: {snapshot.memory_available_gb:.2f} GB / {snapshot.memory_total_gb:.2f} GB",
                    ),
                ),
            )
        )
    return findings


def _build_finding(idx: int, rule: Rule, matched_events: list[LogEvent]) -> Finding:
    dated = [e for e in matched_events if e.timestamp is not None]
    dated.sort(key=lambda e: e.timestamp or 0)  # type: ignore[arg-type,return-value]
    first_seen = _format_ts(dated[0]) if dated else "unknown"
    last_seen = _format_ts(dated[-1]) if dated else "unknown"
    sources = tuple(dict.fromkeys(e.source_name for e in matched_events))
    insights = list(dict.fromkeys(i for e in matched_events[:10] if (i := decode_event_insight(e))))
    likely_cause = insights[0] if insights else rule.likely_cause
    summary = (
        f"Matched {len(matched_events)} event(s) across {len(sources)} source(s): {', '.join(sources[:4])}."
    )
    if len(insights) > 1:
        summary += f" Also decoded: {insights[1]}"
    evidence = tuple(
        EvidenceRef(
            source_id=e.source_id,
            source_name=e.source_name,
            line_number=e.line_number,
            timestamp=_format_ts(e),
            excerpt=clean_text(e.message, 320),
        )
        for e in matched_events[:8]
    )
    return Finding(
        finding_id=f"F-{idx:03d}",
        rule_id=rule.rule_id,
        category=rule.category,
        title=rule.title,
        severity=rule.severity,
        summary=summary,
        likely_cause=likely_cause,
        next_steps=rule.next_steps,
        occurrences=len(matched_events),
        first_seen=first_seen,
        last_seen=last_seen,
        affected_sources=sources,
        evidence=evidence,
    )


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
        findings.append(_build_finding(idx, rule_by_id[rule_id], matched_events))

    findings.sort(key=lambda f: (-f.severity.rank, -f.occurrences, f.rule_id))
    return findings
