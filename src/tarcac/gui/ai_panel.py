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
        gguf_settings: agent_runner.LocalModelSettings | None = None,
    ):
        super().__init__()
        self._session = session
        self._question = question
        self._config = config
        self._gguf_runner = gguf_runner
        self._gguf_settings = gguf_settings

    def run(self) -> None:
        try:
            if (
                self._config.mode == "gguf"
                and self._gguf_runner is not None
                and self._gguf_settings is not None
            ):
                from pathlib import Path

                self.progressed.emit(
                    f"Loading local GGUF model ({Path(self._gguf_settings.model_file).name or 'model'})..."
                )
                self._gguf_runner.load_model(self._gguf_settings)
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
    """Interactive AI agent selector and root-cause investigation side pane."""

    close_requested = Signal()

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

        self.mode_combo = QComboBox()
        self.address_edit = QLineEdit("http://127.0.0.1:11434")
        self.browse_gguf_btn = QPushButton("Choose .gguf...")
        self.model_lbl = QLabel("Model:")
        self.model_combo = QComboBox()
        self.refresh_btn = QPushButton("Refresh")
        self.api_key_edit = QLineEdit()
        self.allow_remote = QCheckBox("Allow HTTPS")
        self.raw_data_check = QCheckBox("Feed RAW log events directly to AI (beyond TARCAC rules)")
        self.allow_live_check = QCheckBox("Allow read-only live host inspection (never modifies configs)")
        self.prompt_edit = QLineEdit(
            "Inspect the RAW logs and system state directly (don't rely only on TARCAC's rule hints). "
            "Explain in plain English what happened, why it happened, what to do next, cite exact lines, and call save_rca."
        )
        self.ask_btn = QPushButton("Run AI")
        self.status_lbl = QLabel("Ready. Pick a model and click Run AI.")
        self.output = QPlainTextEdit()

        self._assemble_layout()

    def _assemble_layout(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        hdr_row = QHBoxLayout()
        title = QLabel("AI Root-Cause Investigator")
        title.setProperty("role", "heading")
        hdr_row.addWidget(title)
        hdr_row.addStretch(1)
        close_btn = QPushButton("Hide Pane")
        close_btn.setProperty("role", "subtle")
        close_btn.clicked.connect(self.close_requested.emit)
        hdr_row.addWidget(close_btn)
        layout.addLayout(hdr_row)

        note = QLabel(
            "Runs directly on your RAW collected logs (secrets redacted automatically) — use a local .gguf model, "
            "Ollama / LM Studio, an HTTPS API, or external MCP (`tarcac agent`)."
        )
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        layout.addWidget(note)
        layout.addWidget(self._build_provider_card())

        ask_row = QHBoxLayout()
        ask_row.addWidget(self.prompt_edit, 1)
        self.ask_btn.setProperty("role", "ai")
        self.ask_btn.clicked.connect(self._run_investigation)
        ask_row.addWidget(self.ask_btn)
        layout.addLayout(ask_row)

        self.status_lbl.setProperty("role", "muted")
        self.status_lbl.setWordWrap(True)
        layout.addWidget(self.status_lbl)

        self.output.setReadOnly(True)
        self.output.setFont(mono(10))
        self.output.setPlaceholderText(
            "Plain-English AI root-cause findings and cited raw log evidence will appear here."
        )
        layout.addWidget(self.output, 1)

    def _build_mcp_row(self) -> QHBoxLayout:
        ext_row = QHBoxLayout()
        mcp_lbl = QLabel("External MCP (`tarcac agent`):")
        mcp_lbl.setProperty("role", "muted")
        share_mcp_btn = QPushButton("Share Redacted Session")
        share_mcp_btn.clicked.connect(self._share_mcp)
        clear_mcp_btn = QPushButton("Revoke")
        clear_mcp_btn.clicked.connect(self._clear_mcp)
        ext_row.addWidget(mcp_lbl)
        ext_row.addWidget(share_mcp_btn)
        ext_row.addWidget(clear_mcp_btn)
        ext_row.addStretch(1)
        return ext_row

    def _build_provider_card(self) -> QFrame:
        card = QFrame()
        card.setProperty("role", "card")
        card_layout = QVBoxLayout(card)
        card_layout.setSpacing(6)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Provider:"))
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

        self.address_edit.setPlaceholderText("http://127.0.0.1:11434 or https://...")
        row1.addWidget(self.address_edit, 2)

        self.browse_gguf_btn.clicked.connect(self._choose_gguf)
        self.browse_gguf_btn.setVisible(False)
        row1.addWidget(self.browse_gguf_btn)
        card_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(self.model_lbl)
        self.model_combo.setEditable(True)
        self.model_combo.setPlaceholderText("e.g. qwen2.5:14b or llama3.1")
        row2.addWidget(self.model_combo, 2)

        self.refresh_btn.clicked.connect(self._refresh_models)
        row2.addWidget(self.refresh_btn)

        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText("API key (OS keyring)")
        row2.addWidget(self.api_key_edit, 1)

        row2.addWidget(self.allow_remote)
        card_layout.addLayout(row2)

        self.raw_data_check.setToolTip(
            "Give the AI direct access to raw collected log events and log tails, not just TARCAC's built-in rule guesses."
        )
        self.raw_data_check.setChecked(True)
        card_layout.addWidget(self.raw_data_check)

        self.allow_live_check.setToolTip(
            "Permits strictly read-only inspection of crash dumps, disk SMART health, recent updates, loaded drivers, network state, and allowlisted log files."
        )
        card_layout.addWidget(self.allow_live_check)
        card_layout.addLayout(self._build_mcp_row())
        return card

    def _is_local_gguf(self) -> bool:
        return self.mode_combo.currentText().startswith("Load local")

    def focus_with_prompt(self, prompt: str) -> None:
        """Pre-fill a targeted raw-data RCA prompt and focus the Run button."""
        self.prompt_edit.setText(prompt)
        self.prompt_edit.setFocus()
        has_model = bool(self.model_combo.currentText().strip()) or (
            self._is_local_gguf() and bool(self.address_edit.text().strip())
        )
        if has_model and (self._session.ingested or self._session.snapshot):
            self._run_investigation()
            return
        self.status_lbl.setText(
            "Prompt loaded with RAW log access. Select or type a model above, then click Run AI."
        )

    def _on_mode_changed(self, text: str) -> None:
        is_gguf = self._is_local_gguf()
        self.browse_gguf_btn.setVisible(is_gguf)
        self.model_lbl.setVisible(not is_gguf)
        self.model_combo.setVisible(not is_gguf)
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
            self.status_lbl.setText("Local GGUF model selected. Click Run AI to load and investigate.")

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
        is_gguf = self._is_local_gguf()
        config: Any
        live_ok = self.allow_live_check.isChecked()
        raw_ok = self.raw_data_check.isChecked()
        gguf_settings: agent_runner.LocalModelSettings | None = None
        if is_gguf:
            self._gguf_settings.model_file = self.address_edit.text().strip()
            self._gguf_settings.save()
            gguf_settings = self._gguf_settings
            config = agent_local.InvestigationConfig(
                mode="gguf",
                model="Local GGUF",
                allow_live_inspection=live_ok,
                include_raw_logs=raw_ok,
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
                include_raw_logs=raw_ok,
            )

        self.ask_btn.setEnabled(False)
        self.status_lbl.setText("Starting AI investigation...")
        self._worker = _AiWorker(
            self._session,
            self.prompt_edit.text(),
            config,
            self._gguf_runner if is_gguf else None,
            gguf_settings=gguf_settings,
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
