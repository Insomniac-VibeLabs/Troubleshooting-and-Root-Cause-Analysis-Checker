<p align="center">
  <img src="src/tarcac/data/icons/logo.svg" width="180" alt="TARCAC logo: diagnostic magnifying glass with root-cause pulse">
</p>

# TARCAC: Troubleshooting and Root Cause Analysis Checker

**Drop one portable executable onto a problem Windows or Linux system — or upload logs from it — to uncover low-hanging issues instantly and investigate deeper root causes with your AI agent of choice.**

[![CI](https://img.shields.io/github/actions/workflow/status/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/ci.yml?branch=main&label=tests%20and%20build&logo=github)](https://github.com/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/actions/workflows/ci.yml?query=branch%3Amain)
[![Security and CodeQL](https://img.shields.io/github/actions/workflow/status/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/security.yml?branch=main&label=security%20and%20CodeQL&logo=github)](https://github.com/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/actions/workflows/security.yml?query=branch%3Amain)
[![runs on Windows and Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Linux-blue)](#get-it)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![DeepSource](https://app.deepsource.com/gh/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker.svg/?label=active+issues&show_trend=true)](https://app.deepsource.com/gh/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/)
[![SonarQube Cloud](https://sonarcloud.io/api/project_badges/measure?project=Insomniac-VibeLabs_Troubleshooting-and-Root-Cause-Analysis-Checker&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=Insomniac-VibeLabs_Troubleshooting-and-Root-Cause-Analysis-Checker)

Built in the same portable, security-first spirit as [MASW](https://github.com/Insomniac-VibeLabs/Malware-Analyzer-and-Signature-Writer), **TARCAC** focuses on system and application troubleshooting:

1. **Collect or Upload Logs:** Run TARCAC directly on a struggling Windows or Linux host to discover installed software, services, OS event logs, and application logs — or drag & drop log files, folders, and `.zip`/`.tar.gz` diagnostic bundles offline.
2. **Instant Low-Hanging Fruit Detection:** Built-in deterministic rules run completely offline to flag OOM kills, full disks, BSODs/kernel panics, storage I/O corruption, crash loops, missing DLLs/libraries, broken updates, DNS/TLS/network failures, permission/auth denials, DB deadlocks, config syntax errors, and runtime tracebacks.
3. **Cross-Log Timeline Correlation:** Aligns OS and application events on a unified UTC timeline to separate the **earliest triggering failure** from downstream symptom storms.
4. **AI Agent of Choice:** Hand redacted, read-only tool access to a **local `.gguf` model loaded directly inside TARCAC**, **Ollama / LM Studio / llama.cpp**, a **consented HTTPS API**, or external **MCP agents** (`Claude Code`, `Gemini CLI`) via `tarcac agent`.
5. **Least Privilege & Read-Only Safety:** Always starts unprivileged, never modifies system logs or configuration, explicitly lists any protected logs skipped as **Access Gaps** with exact least-privilege fixes, and offers an opt-in one-shot read-only elevated collector.
6. **Built-In Error Feedback & Diagnostic Logs:** Any error presents plain-language feedback plus a one-click **Copy Error Report for AI / Dev** (and `Ctrl+L` live diagnostic log) with automatic secret and home-path redaction.

## Get it

### Portable Executables (No Installer)

- **Windows:** Download `TARCAC.exe` from the [Releases](https://github.com/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/releases) page and run it from any folder (keeps optional local data beside itself in `TARCAC data`).
- **Linux:** Download `TARCAC-linux-x86_64`, then run:

  ```bash
  chmod +x TARCAC-linux-x86_64
  ./TARCAC-linux-x86_64
  ```

### From Source

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker
cd Troubleshooting-and-Root-Cause-Analysis-Checker
uv sync
uv run tarcac selftest
uv run tarcac              # launch desktop GUI
```

Optional: build the embedded local `.gguf` runner (`tarcac-llm` backed by pinned `llama.cpp`):

```bash
cmake -S llm -B llm/build -DCMAKE_BUILD_TYPE=Release
cmake --build llm/build --target tarcac-llm --parallel 4
```

### Command Line

```bash
tarcac                                       # Desktop GUI
tarcac scan --hours 24 --out report.md       # Least-privilege live system scan
tarcac analyze ./logs/ app.log bundle.zip    # Offline log / archive analysis
tarcac collect --read-only --out bundle.zip  # One-shot read-only log collector
tarcac agent                                 # MCP stdio server for external AI agents
tarcac selftest                              # Verify redaction, rules, and privilege checks
```

Add `--diagnostic-log diag.txt` to any CLI command to capture a redacted diagnostic trace for AI or developer troubleshooting.

## Least-Privilege Design

TARCAC is engineered to inspect problem machines safely:

- **Never auto-elevates:** Windows binaries use `asInvoker` (`uac_admin=False`); Linux never invokes `sudo` automatically.
- **Read-only by construction:** Never clears, rotates, or edits logs, registry keys, or services.
- **Transparent Access Gaps:** Protected channels (such as Windows `Security` or Linux `/var/log/auth.log`) are reported with the narrowest read-only permission fix (`Event Log Readers` on Windows, `adm`/`systemd-journal` on Linux) or a one-shot elevated `tarcac collect --read-only --out bundle.zip` workflow so the GUI and AI stay completely unprivileged.
- **Automatic Secret Redaction:** Bearer/JWT tokens, cloud/API keys, PEM private keys, connection-string passwords, and home-directory usernames are stripped before data leaves TARCAC or enters diagnostic reports.

## Documentation & Contributing

- [User & Operator Guide](docs/guide.md) — detailed walkthrough of collection modes, rules, AI providers, MCP setup, and diagnostic reports.
- [AGENTS.md](AGENTS.md) — rules, commands, and repository map for human contributors and AI agents.
- [CHANGELOG.md](CHANGELOG.md) — running history of changes.
- [SECURITY.md](SECURITY.md) — threat model and private vulnerability reporting.

## License & Credits

MIT License — Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs. Third-party open-source components retain their own licenses: [NOTICE](NOTICE) details them, and **About** (including **Licenses...**) in TARCAC credits their authors and license texts. See [LICENSE](LICENSE) and [src/tarcac/credits.py](src/tarcac/credits.py).
