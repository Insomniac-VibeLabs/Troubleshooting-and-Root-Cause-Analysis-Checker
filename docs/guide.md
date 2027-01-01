# TARCAC User & Operator Guide

## 1. Live System Scan vs Manual Log Upload

- **Live System Scan (`Scan This System` / `tarcac scan`)**:
  - Gathers a lightweight, read-only system health snapshot (OS, kernel, CPU count, RAM, disk mounts, uptime, failed services).
  - Discovers installed software and background services (Windows Uninstall registry keys + `wevtutil` + `%LOCALAPPDATA%`/`%ProgramData%`/`C:\Windows\Logs`; Linux `systemctl`/`dpkg-query` + `journalctl` + `/var/log` + `~/.local/state`/`~/.cache`).
  - Large log files (> 4 MiB) are read from the tail so recent failures are preserved without exhausting memory on an already stressed machine.
- **Manual Log Upload (`Upload Logs / Archive...` / drag & drop / `tarcac analyze`)**:
  - Accepts `.log`, `.txt`, `.json`, `.jsonl`, `.xml`, `.csv`, `.syslog`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, and `.gz`.
  - Archive extraction enforces strict path-traversal (zip-slip), symlink, binary-skip, file-count, and uncompressed-size limits.

## 2. Least-Privilege Access to Protected Logs

TARCAC always starts unprivileged. When a protected log cannot be read, TARCAC records it under **Sources & Software -> Skipped / Access Gaps** instead of failing or demanding permanent administrator/root rights.

Recommended least-privilege options:

1. **Windows (preferred):** Add the troubleshooting account to the built-in `Event Log Readers` group.
2. **Linux (preferred):** Add the troubleshooting user to the `adm` and `systemd-journal` read-only groups.
3. **One-shot elevated read-only capture:** Run `TARCAC.exe collect --read-only --out bundle.zip` (or `sudo ./TARCAC-linux-x86_64 collect --read-only --out bundle.zip`), then open `bundle.zip` in an unprivileged TARCAC session (or copy the ZIP off the problem machine to your workstation).

## 3. Built-In Low-Hanging Fruit, Event Pivoting & Story Graph

TARCAC ships with provider-scoped deterministic offline rules covering:
- **Kernel & Hardware:** BSOD/BugCheck (with Stop Code decoding, including `BugcheckCode=0` unexpected power loss vs driver/hardware stop codes), Linux kernel panics/oops, storage I/O & filesystem corruption (scoped to real storage providers), MCE/WHEA thermal warnings.
- **Resource Exhaustion:** OOM killer (extracting killed process/PID), `ENOSPC` / critically low disk space (< 5% free), RAM pressure, file descriptor limits (`EMFILE`), port bind conflicts (`EADDRINUSE`).
- **Crashes & Services:** Service crash/restart loops (SCM 7031/7034, systemd failed units), segfaults / app crashes (extracting faulting app & module), missing shared libraries/DLLs.
- **Updates, Network, Auth & Apps:** Broken package/OS updates, DNS resolution failures, TLS/certificate errors, connection timeouts/refusals, permission/SELinux/AppArmor denials, DB locks/pool exhaustion, config parse errors, HTTP 5xx bursts, and runtime stack traces.

**Incident Window & Timezone Correlation:** Use the top bar (or CLI `--start`, `--end`, `--padding`, `--source-tz`) to tell TARCAC when an issue started and resolved, and which timezone naive machine-local logs came from so they align accurately with UTC/Zulu logs (Windows Event XML, journald).

**Story Graph & Pivoting:** Click any metric card on **Overview** to jump straight to filtered/sorted results. Double-click any finding or click **Pivot Across Logs & Show Story Graph** to trace preceding causes, cascading symptoms, and shared drivers/services/devices across all logs in an interactive node graph (exportable to Mermaid).

## 4. AI Agent of Choice & Opt-In Read-Only Live Inspection

All AI modes expose bounded, secret-redacted RCA and pivot tools (`get_overview`, `list_findings`, `get_finding`, `pivot_finding`, `pivot_event`, `get_timeline`, `list_sources`, `list_installed_software`, `list_access_gaps`, `search_logs`, `read_log_chunk`, `save_rca`):

- **Opt-In Read-Only Live Host Inspection:** Enable *Allow AI read-only live host inspection* in the **AI Investigation** tab to let the model run strictly read-only, allowlisted checks on your behalf (`inspect_crash_dumps`, `inspect_storage_health`, `inspect_recent_changes`, `inspect_drivers_or_service`, `inspect_network_state`, `read_allowed_log_file`). The AI can **never** modify settings, configs, registry keys, or files, and every check is logged in `Ctrl+L`.
- **Local GGUF model inside TARCAC:** Select *Load local .gguf model (built-in)* in the **AI Investigation** tab. Runs completely offline via `tarcac-llm` with no network socket.
- **Local Model Servers:** Connect to Ollama (`http://127.0.0.1:11434`), LM Studio (`http://127.0.0.1:1234`), or `llama-server` (`http://127.0.0.1:8080`).
- **Remote HTTPS Servers:** Require `https://` and explicit opt-in consent. API keys are saved in the OS credential store (`keyring`), never in plaintext config files.
- **External MCP Agents (`tarcac agent`):** Click **Share Redacted Session to MCP** in the GUI, then configure your MCP client (e.g. Claude Code or Gemini CLI) to launch `tarcac agent` over stdio. Click **Revoke MCP Share** when finished.

## 5. Error Feedback & Diagnostic Logs (For AI & Developers)

- Press **`Ctrl+L`** (or click **Diagnostic Log**) at any time to inspect what TARCAC did, step durations, and any errors.
- When an error occurs, TARCAC displays a plain-language **Error Feedback Dialog** with a pre-formatted, redacted Markdown report and one-click **Copy Error Report for AI / Dev** and **Save Report...** buttons.
- In CLI mode, pass `--diagnostic-log diag.txt` to save the full redacted trace alongside your run.
