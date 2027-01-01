# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""AI Investigation panel supporting Local GGUF, Ollama/LM Studio, Remote HTTPS, and MCP."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tarcac import keys, log
from tarcac.agent import local as agent_local
from tarcac.agent import runner as agent_runner
from tarcac.agent import server as mcp_server
from tarcac.core.session import Session
from tarcac.gui.theme import mono


class _AiWorker(QThread):
    progressed = Signal(str)
    finished_ok = Signal(str)
    failed_err = Signal(str, object)

    def __init__(
        self,
        session: Session,
        question: str,
        config: agent_local.InvestigationConfig,
        gguf_runner: agent_runner.LocalModelRunner | None,
    ):
        super().__init__()
        self._session = session
        self._question = question
        self._config = config
        self._gguf_runner = gguf_runner

    def run(self) -> None:
        try:
            answer = agent_local.investigate_session(
                self._session,
                self._question,
                self._config,
                gguf_runner=self._gguf_runner,
                on_progress=self.progressed.emit,
            )
            self.finished_ok.emit(answer)
        except Exception as exc:  # noqa: BLE001
            log.failed("ai", "AI investigation failed", exc)
            self.failed_err.emit(str(exc), exc)


class AiPanel(QWidget):
    """Interactive AI agent selector and root-cause investigation panel."""

    def __init__(
        self,
        session: Session,
        on_error: Callable[[str, str, BaseException | None, str], None],
        on_updated: Callable[[], None],
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._session = session
        self._on_error = on_error
        self._on_updated = on_updated
        self._gguf_runner = agent_runner.LocalModelRunner()
        self._gguf_settings = agent_runner.LocalModelSettings.load()
        self._worker: _AiWorker | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        note = QLabel(
            "Choose your AI agent of choice: load a local .gguf model inside TARCAC (offline), connect to "
            "Ollama / LM Studio / an HTTPS server, or share a redacted snapshot with external MCP agents "
            "(Claude Code, Gemini CLI). Secrets and passwords are redacted automatically."
        )
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        layout.addWidget(note)
        layout.addWidget(self._build_provider_card())

        ask_row = QHBoxLayout()
        self.prompt_edit = QLineEdit(
            "Investigate the collected logs and timeline. Identify the primary root cause vs downstream symptoms, "
            "cite exact evidence lines, and call save_rca."
        )
        ask_row.addWidget(self.prompt_edit, 1)
        self.ask_btn = QPushButton("Run AI Investigation")
        self.ask_btn.setProperty("role", "primary")
        self.ask_btn.clicked.connect(self._run_investigation)
        ask_row.addWidget(self.ask_btn)
        layout.addLayout(ask_row)

        self.status_lbl = QLabel("Ready.")
        self.status_lbl.setProperty("role", "muted")
        layout.addWidget(self.status_lbl)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(mono(10))
        self.output.setPlaceholderText(
            "AI investigation findings and saved Root Cause Analysis will appear here."
        )
        layout.addWidget(self.output, 1)

    def _build_provider_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("role", "card")
        card_layout = QVBoxLayout(card)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Provider:"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(
            [
                "Ollama (local)",
                "LM Studio (local)",
                "llama.cpp server (local)",
                "Custom HTTPS server",
                "Load local .gguf model (built-in)",
            ]
        )
        self.mode_combo.currentTextChanged.connect(self._on_mode_changed)
        row1.addWidget(self.mode_combo, 1)

        self.address_edit = QLineEdit("http://127.0.0.1:11434")
        self.address_edit.setPlaceholderText("http://127.0.0.1:11434 or https://...")
        row1.addWidget(self.address_edit, 2)

        self.browse_gguf_btn = QPushButton("Choose .gguf...")
        self.browse_gguf_btn.clicked.connect(self._choose_gguf)
        self.browse_gguf_btn.setVisible(False)
        row1.addWidget(self.browse_gguf_btn)
        card_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Model:"))
        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.setPlaceholderText("e.g. qwen2.5:14b or llama3.1")
        row2.addWidget(self.model_combo, 2)

        self.refresh_btn = QPushButton("Refresh Models")
        self.refresh_btn.clicked.connect(self._refresh_models)
        row2.addWidget(self.refresh_btn)

        self.api_key_edit = QLineEdit()
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText("API key (saved in OS keyring)")
        row2.addWidget(self.api_key_edit, 1)

        self.allow_remote = QCheckBox("Allow remote HTTPS server")
        row2.addWidget(self.allow_remote)
        card_layout.addLayout(row2)

        mcp_row = QHBoxLayout()
        self.allow_live_check = QCheckBox(
            "Allow AI read-only live host inspection (crash dumps, disk health, recent updates, drivers, allowlisted logs — NEVER modifies configs)"
        )
        mcp_row.addWidget(self.allow_live_check)
        card_layout.addLayout(mcp_row)

        ext_row = QHBoxLayout()
        mcp_lbl = QLabel("External MCP agent (`tarcac agent`):")
        mcp_lbl.setProperty("role", "muted")
        self.share_mcp_btn = QPushButton("Share Redacted Session to MCP")
        self.share_mcp_btn.clicked.connect(self._share_mcp)
        self.clear_mcp_btn = QPushButton("Revoke MCP Share")
        self.clear_mcp_btn.clicked.connect(self._clear_mcp)
        ext_row.addWidget(mcp_lbl)
        ext_row.addWidget(self.share_mcp_btn)
        ext_row.addWidget(self.clear_mcp_btn)
        ext_row.addStretch(1)
        card_layout.addLayout(ext_row)
        return card

    def focus_with_prompt(self, prompt: str) -> None:
        """Pre-fill a targeted RCA prompt (e.g. from a BugCheck or Storage finding) and focus the input."""
        self.prompt_edit.setText(prompt)
        self.prompt_edit.setFocus()
        self.status_lbl.setText(
            "Prompt loaded for this finding. Choose a model (or enable read-only live inspection) and click Run AI Investigation."
        )

    def _on_mode_changed(self, text: str) -> None:
        is_gguf = text.startswith("Load local")
        self.browse_gguf_btn.setVisible(is_gguf)
        self.refresh_btn.setVisible(not is_gguf)
        self.api_key_edit.setVisible(not is_gguf)
        self.allow_remote.setVisible(not is_gguf)
        if is_gguf:
            self.address_edit.setText(self._gguf_settings.model_file)
            self.address_edit.setPlaceholderText("Path to local .gguf model file")
            avail = "ready" if agent_runner.is_available() else "tarcac-llm native library not built"
            self.status_lbl.setText(f"Built-in GGUF runner status: {avail}")
        elif text in agent_local.PRESET_SERVERS:
            self.address_edit.setText(agent_local.PRESET_SERVERS[text])
            self.status_lbl.setText("Local server selected (stays on this machine).")
        else:
            self.address_edit.setText("https://")
            self.status_lbl.setText("Remote HTTPS server selected (explicit consent required).")

    def _choose_gguf(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose Local GGUF Model", "", "GGUF Models (*.gguf);;All (*)"
        )
        if path:
            self.address_edit.setText(path)
            self._gguf_settings.model_file = path
            self._gguf_settings.save()

    def _refresh_models(self) -> None:
        try:
            models = agent_local.list_models(self.address_edit.text(), self.api_key_edit.text().strip())
        except Exception as exc:  # noqa: BLE001
            log.failed("ai", "Listing models", exc)
            hint = getattr(exc, "hint", "Ensure Ollama / LM Studio is running or verify the URL.")
            self._on_error("Model List Failed", str(exc), exc, hint)
            return
        self.model_combo.clear()
        self.model_combo.addItems(models)
        self.status_lbl.setText(f"Found {len(models)} model(s).")

    def _share_mcp(self) -> None:
        if not self._session.ingested:
            self.status_lbl.setText("Scan the system or upload logs before sharing with MCP.")
            return
        path = mcp_server.export_shared_session(self._session)
        self.status_lbl.setText(f"Shared redacted session for `tarcac agent` ({path.name}).")

    def _clear_mcp(self) -> None:
        mcp_server.clear_shared_session()
        self.status_lbl.setText("Revoked external MCP session share.")

    def _run_investigation(self) -> None:
        if not self._session.ingested and not self._session.snapshot:
            self.status_lbl.setText("Collect system logs or upload logs first.")
            return
        is_gguf = self.mode_combo.currentText().startswith("Load local")
        config: Any
        live_ok = self.allow_live_check.isChecked()
        if is_gguf:
            self._gguf_settings.model_file = self.address_edit.text().strip()
            try:
                self._gguf_runner.load_model(self._gguf_settings)
            except Exception as exc:  # noqa: BLE001
                log.failed("ai", "Loading local GGUF model", exc)
                self._on_error("Local Model Error", str(exc), exc, getattr(exc, "hint", ""))
                return
            config = agent_local.InvestigationConfig(
                mode="gguf",
                model="Local GGUF",
                allow_live_inspection=live_ok,
            )
        else:
            raw_key = self.api_key_edit.text().strip()
            address = self.address_edit.text().strip()
            if raw_key and address:
                try:
                    keys.set_key(agent_local.host_of(agent_local.check_address(address)), raw_key)
                except Exception as exc:  # noqa: BLE001
                    log.failed("keys", "Saving key", exc)
            config = agent_local.InvestigationConfig(
                mode="server",
                address=address,
                model=self.model_combo.currentText().strip(),
                api_key=raw_key,
                allow_remote=self.allow_remote.isChecked(),
                allow_live_inspection=live_ok,
            )

        self.ask_btn.setEnabled(False)
        self.status_lbl.setText("Starting AI investigation...")
        self._worker = _AiWorker(
            self._session,
            self.prompt_edit.text(),
            config,
            self._gguf_runner if is_gguf else None,
        )
        self._worker.progressed.connect(self.status_lbl.setText)
        self._worker.finished_ok.connect(self._on_ai_done)
        self._worker.failed_err.connect(self._on_ai_failed)
        self._worker.start()

    def _on_ai_done(self, answer: str) -> None:
        self.ask_btn.setEnabled(True)
        self.status_lbl.setText("AI investigation completed.")
        self.output.setPlainText(answer)
        self._on_updated()

    def _on_ai_failed(self, msg: str, exc: object) -> None:
        self.ask_btn.setEnabled(True)
        self.status_lbl.setText("AI investigation failed.")
        err = exc if isinstance(exc, BaseException) else None
        hint = getattr(err, "hint", "Check the Diagnostic Log (Ctrl+L) for details.")
        self._on_error("AI Investigation Failed", msg, err, hint)
