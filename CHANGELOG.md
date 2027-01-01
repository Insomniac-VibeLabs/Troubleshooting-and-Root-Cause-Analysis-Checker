# Changelog

All notable changes to **TARCAC (Troubleshooting and Root Cause Analysis Checker)** are documented in this file.

## Unreleased

### Added
- **Redesigned tactical magnifying-glass icon** (`logo.svg`) showing a precision lens locking onto a root-cause causal node graph.
- **Cross-log Event Pivoting & interactive Story Graph** (`core/pivot.py`, `gui/story_graph.py`): click **Pivot Across Logs & Show Story Graph** (or double-click any finding) to trace preceding events, cascading symptoms, and shared drivers/services/devices across all logs, with clickable nodes, re-pivoting, Log Explorer jump, and Mermaid export.
- **Incident Time Window prompt & UTC/Local timezone correlation** (`core/time_utils.py`, `gui/window_bar.py`): prompt for when an issue started and resolved (with ±minute context buffer) and align naive machine-local logs against UTC/Zulu logs in both GUI and CLI (`--start`, `--end`, `--padding`, `--source-tz`).
- **Clickable Metric Bar & sortable tables**: click any Overview metric card (`Critical`, `Errors`, `Warnings`, `Incident Clusters`, `Log Sources`, `Access Gaps`) to jump straight to that filtered/sorted view; click any column header to sort numerically or alphabetically.
- **Prominent AI Investigation & opt-in read-only Live Host Inspection** (`agent/live_inspect.py`): added toolbar and per-finding **Investigate with AI** buttons plus opt-in, strictly read-only host tools (`inspect_crash_dumps`, `inspect_storage_health`, `inspect_recent_changes`, `inspect_drivers_or_service`, `inspect_network_state`, `read_allowed_log_file`) so AI agents can investigate deeper without ever modifying configs or settings.

### Fixed
- **Provider-scoped Windows Event ID rules & field decoders** (`core/rules.py`): scoped Event IDs (such as `55`, `41`, `1001`, `6008`, `18`, `19`) to their real Windows Event Providers so benign `Kernel-Processor-Power` Event 55 no longer triggers `SYS-DISK-IO`, and decoded Windows BugCheck Stop Codes (including `BugcheckCode=0` vs specific driver/hardware stop codes), faulting modules, OOM victims, and storage device paths directly into findings.
- **SonarQube Cloud static analysis cleanup**: eliminated regex backtracking/complexity and case-duplicate character classes in `core/rules.py` and `core/pivot.py`, reduced cognitive complexity in pivoting/story-graph/rule evaluation, added `@functools.total_ordering` with `__eq__`/`__hash__ = None` to `NumericTableItem`, extracted `_DEFAULT_WIN_ROOT` constant in `agent/live_inspect.py`, and simplified `Session.set_source_timezone()` with a dict comprehension.

## 0.1.0 - 2026-12-31

### Added
- Initial portable architecture for Windows (`TARCAC.exe`) and Linux (`TARCAC-linux-x86_64`) matching MASW's build and desktop feel.
- **Least-privilege live system collection**: read-only OS health snapshot (CPU, RAM, disk mounts, uptime, failed services), installed software/service discovery, Windows Event Log & application log collection, Linux `journalctl` / `/var/log` / user app log collection, and explicit `AccessGap` tracking with least-privilege group hints and opt-in scoped `collect` bundling.
- **Manual log intake**: drag-and-drop or CLI ingestion of individual logs, folders, and `.zip` / `.tar.gz` / `.gz` archives with zip-slip, symlink, binary, and size-bound protections.
- **Multi-format log parser**: ISO-8601, RFC-3164 syslog, JSON/JSONL (`journalctl -o json`), Windows Event XML, and automatic multi-line stacktrace merging.
- **Deterministic low-hanging-fruit rule engine**: 20+ offline rules covering OOM kills, disk/inode exhaustion, BSOD/kernel panics, disk I/O corruption, thermal/MCE hardware warnings, FD/port limits, service crash loops, segfaults, missing DLLs/shared libs, package/update failures, DNS/TLS/network errors, auth/permission denials, DB errors, config parse errors, HTTP 5xx bursts, and runtime tracebacks.
- **Cross-log incident timeline correlation**: clusters cascading errors across system and application logs to highlight the earliest trigger event versus downstream symptoms.
- **AI agent of choice**: built-in local `.gguf` model runner (`llm/` C++ `llama.cpp` wrapper), local OpenAI-compatible servers (Ollama, LM Studio, llama.cpp server), consented remote `https://` servers with OS keyring API key storage, and an MCP stdio server (`tarcac agent`) with explicit redacted session sharing.
- **Error feedback & diagnostic logging**: in-memory redacted diagnostic log (`Ctrl+L`), plain-language `ErrorFeedbackDialog` with one-click **Copy Error Report for AI / Dev**, and CLI `--diagnostic-log` export.
- **Licensing & third-party credits**: MIT license and SPDX copyright headers (`Stephan Busch and Insomniac-VibeLabs`), full open-source project attributions in `src/tarcac/credits.py`, `NOTICE`, and the **About > Licenses...** viewer.
- **CI/CD & code quality**: GitHub Actions (`ci.yml`, `security.yml`, `release.yml`), SonarQube Cloud (`.sonarcloud.properties`), DeepSource (`.deepsource.toml`), CodeQL, `pip-audit`, `gitleaks`, `zizmor`, `ruff`, `mypy`, `xenon`, and attested single-file releases.
