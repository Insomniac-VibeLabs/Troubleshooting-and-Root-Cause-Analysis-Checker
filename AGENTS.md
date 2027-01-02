# Working on TARCAC

TARCAC (**Troubleshooting and Root Cause Analysis Checker**) is a portable desktop and CLI tool for Windows and Linux that collects system and installed-application logs with least privilege, flags deterministic low-hanging issues offline, correlates cross-log timelines, and supports optional AI root-cause investigation (local GGUF models, Ollama/LM Studio, consented HTTPS endpoints, or external MCP agents).

This file is the single source of project rules for AI agents. Claude Code reads it directly (do not add `CLAUDE.md`); Gemini CLI reads it via `.gemini/settings.json` (do not add `GEMINI.md`).

## Rules that must not be broken

1. **Strictly read-only on target systems.** TARCAC never modifies, deletes, truncates, rotates, or clears any system/application log, registry key, service state, or configuration file.
2. **Least privilege by default.** TARCAC always launches unprivileged (`uac_admin=False` / `asInvoker` on Windows; no automatic `sudo` on Linux). Protected sources that return `PermissionError` or access denied must be recorded as `AccessGap` entries with a concrete least-privilege recommendation — never silently ignored and never auto-escalated. Opt-in elevated collection (`privilege.run_scoped_privileged_collect`) may only execute TARCAC's own fixed-argument `collect --read-only` command.
3. **Never execute untrusted log content or arbitrary shell strings.** Never pass `shell=True` to `subprocess`, never `eval`/`exec` log content, and always defend archive ingestion (`core/intake.py`) against zip-slip (`..`), symlinks, binary files, and decompression bombs.
4. **Always redact secrets before AI or diagnostic export.** Anything sent to an AI tool (`agent/tools.py`), shared to MCP (`agent/server.py`), or exported via the diagnostic log (`log.py`) must pass through `core/redaction.redact_text`. Never log API keys, passwords, or raw tokens; register runtime keys with `log.hide()`.
5. **AI gets bounded read-only results, never execution rights.** Tools in `agent/tools.py` may never accept arbitrary filesystem paths, contact the network, or run remediation commands. Non-loopback model servers must use `https://` and require explicit user consent (`allow_remote=True`), with redirects disabled and keys stored in OS keyring (`keys.py`).
6. **Always give clear user feedback and AI/dev-ready diagnostics on failure.** Operational and unexpected errors must log via `log.failed()` / `log.Explained` and present plain-language feedback (`ErrorFeedbackDialog` in GUI or formatted Markdown report on CLI stderr) with one-click copy/export for feeding back to AI or developers.
7. **Keep UI colours inside `gui/theme.py`.** Never hardcode hex colours in other GUI modules; set semantic `role` properties and check both dark (default) and light themes. Show all log text as plain text, never as rendered HTML.
8. **Respect MIT licensing and credit every third-party component.** Every code/config file must start with the two SPDX/MIT header lines (`Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs` and `SPDX-License-Identifier: MIT`, checked by `python scripts/check_repo.py`). Only add dependencies compatible with MIT (or unmodified dynamic LGPL-3.0 like PySide6-Essentials), credit their authors in `src/tarcac/credits.py` (shown in **About**) and `NOTICE`, and verify their licenses before adding them.

## Every pull request

- Add an entry under `## Unreleased` in `CHANGELOG.md`. CI enforces this via `scripts/check_repo.py --changelog`.
- Update `AGENTS.md`, `README.md`, and `docs/guide.md` whenever architecture, commands, rules, or limits change.
- Run `python scripts/check_repo.py` to verify MIT copyright headers and ensure no stray binaries or archives are committed.
- Add tests that fail without your change; do not lower coverage/complexity limits or skip checks to force a pass.
- Work on a feature branch and open a pull request instead of pushing directly to `main`. **Never merge a pull request automatically** — merging is strictly for a human maintainer.

## Setup and checks

```bash
uv sync
uv run tarcac selftest
uv run pytest -n auto --cov
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run xenon --max-absolute C --max-modules B --max-average A src
python scripts/check_repo.py
```

Optional embedded local GGUF runner (`llm/`):

```bash
cmake -S llm -B llm/build -DCMAKE_BUILD_TYPE=Release
cmake --build llm/build --target tarcac-llm --parallel 4
```

DeepSource (`.deepsource.toml`) and SonarQube Cloud (`.sonarcloud.properties`) analyze pull requests automatically. Do not add duplicate scan steps to GitHub Actions workflows. If marking a genuine DeepSource false positive, use `# skipcq: CODE` on the specific line with a short explanation.

## Releases

1. Bump `__version__` in `src/tarcac/__init__.py`.
2. Move `## Unreleased` items in `CHANGELOG.md` under `## <version> - <YYYY-MM-DD>`.
3. Merge to `main`, then trigger the **Release** workflow (`workflow_dispatch`). It builds, smoke-tests, attests, and publishes `TARCAC.exe` and `TARCAC-linux-x86_64` with SHA-256 checksums.

## Repository layout

| Path | Responsibility |
| :--- | :--- |
| `src/tarcac/core/models.py` | Bounded dataclasses (`LogEvent`, `LogSource`, `SoftwareItem`, `SystemSnapshot`, `AccessGap`, `Finding`, `TimelineCluster`, `RcaHypothesis`) and `clean_text` |
| `src/tarcac/core/time_utils.py` | UTC/Zulu vs machine-local timezone correlation and `IncidentWindow` start/end filtering |
| `src/tarcac/core/redaction.py` | Secret, token, key, credential, and home-path redactor |
| `src/tarcac/core/privilege.py` | Least-privilege inspection, read-only group hints, and opt-in scoped `collect` launcher |
| `src/tarcac/core/parsers.py` | Multi-format parser (ISO-8601, syslog, JSON/JSONL/journald, Windows Event XML, stacktrace merging, timezone origin tracking) |
| `src/tarcac/core/intake.py` | Safe file, folder, and archive (`.zip`, `.tar.gz`, `.gz`) ingestion with zip-slip/bomb caps and timezone re-parsing |
| `src/tarcac/core/discovery.py` | Read-only live host health snapshot, installed software/services discovery, and OS/app log collection |
| `src/tarcac/core/rules.py` | Provider-scoped deterministic offline rules + BugCheck/module/device/OOM field decoders + snapshot health checks |
| `src/tarcac/core/correlate.py` | Cross-log UTC incident timeline clustering (trigger vs cascading symptoms) |
| `src/tarcac/core/pivot.py` | Cross-log event pivoting and causal Story Graph: four passes (BEFORE 5 min, AFTER 90 s, SAME COMPONENT, SAME EVENT OTHER TIMES), plain-English `ROLE_LABELS`/`ROLE_HELP`, focus-relative node offsets, and Mermaid export |
| `src/tarcac/core/summary.py` | Plain-English finding briefs and health headlines separating human-readable guidance from collapsible technical details |
| `src/tarcac/core/session.py` | Session state, incident window & timezone alignment, log search/chunk reading, pivoting, Markdown/JSON export, and portable ZIP bundles |
| `src/tarcac/agent/tools.py` | Bounded, redacted, read-only RAW log (`get_raw_events`, `get_raw_log_tails`), RCA & pivot tools for local LLMs and MCP agents |
| `src/tarcac/agent/live_inspect.py` | Opt-in, strictly read-only, allowlisted live host inspection tools (crash dumps, storage health, recent updates, drivers/services, network, allowlisted logs) |
| `src/tarcac/agent/local.py` | OpenAI-compatible client (Ollama, LM Studio, llama.cpp server, consented HTTPS) + multi-step raw-data-first RCA loop |
| `src/tarcac/agent/runner.py` | Embedded `.gguf` loader using the native `tarcac-llm` library |
| `src/tarcac/agent/server.py` | MCP stdio server (`tarcac agent`) reading only explicitly shared redacted sessions |
| `src/tarcac/log.py` | In-memory diagnostic log, `Explained` error class, and `format_ai_bug_report` Markdown exporter |
| `src/tarcac/credits.py` | Copyright (`Stephan Busch and Insomniac-VibeLabs`) and third-party open-source project credits shown in **About** |
| `src/tarcac/gui/` | PySide6 desktop GUI (`app.py`, `overview_pane.py`, `theme.py`, `feedback.py`, `ai_panel.py`, `datetime_picker.py`, `story_graph.py`, `story_inspector.py`, `window_bar.py`); icons in `src/tarcac/data/icons/` (`logo.svg` full detail for ≥ 64 px, `logo_small.svg` bold variant for ≤ 48 px) |
| `src/tarcac/cli.py` | Headless CLI (`scan`, `analyze`, `collect`, `agent`, `selftest`, `--start`/`--end`/`--source-tz`, `--diagnostic-log`) |
| `llm/` | Pinned C++ `llama.cpp` wrapper (`tarcac_llm.cpp`) with no open network sockets |
| `packaging/` | PyInstaller spec (`tarcac.spec`), icon generator, and Windows/Linux portable smoke tests |
| `scripts/` | Repo guardrails (`check_repo.py`) and release notes builder (`release_notes.py`) |
