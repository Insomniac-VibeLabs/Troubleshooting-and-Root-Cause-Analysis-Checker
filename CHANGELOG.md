# Changelog

All notable changes to **TARCAC (Troubleshooting and Root Cause Analysis Checker)** are documented in this file.

## Unreleased

- Ready for upcoming enhancements.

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
