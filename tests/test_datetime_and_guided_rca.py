# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for partial timestamps, calendar DateTimePicker, bracketed app log parsing, and guided RCA."""

from __future__ import annotations

import os
from datetime import UTC

import pytest

from tarcac.core.intake import ingest_raw_text
from tarcac.core.parsers import parse_log_text
from tarcac.core.pivot import pivot_around_event
from tarcac.core.time_utils import parse_user_timestamp


def test_partial_timestamps_start_and_end_of_period() -> None:
    y_start = parse_user_timestamp("2026", default_tz=UTC, end_of_period=False)
    y_end = parse_user_timestamp("2026", default_tz=UTC, end_of_period=True)
    assert y_start is not None
    assert y_end is not None
    assert y_start.isoformat() == "2026-01-01T00:00:00+00:00"
    assert y_end.isoformat() == "2026-12-31T23:59:59+00:00"

    ym_start = parse_user_timestamp("2026-02", default_tz=UTC, end_of_period=False)
    ym_end = parse_user_timestamp("2026-02", default_tz=UTC, end_of_period=True)
    assert ym_start is not None
    assert ym_end is not None
    assert ym_start.isoformat() == "2026-02-01T00:00:00+00:00"
    assert ym_end.isoformat() == "2026-02-28T23:59:59+00:00"

    doy = parse_user_timestamp("2026-365", default_tz=UTC, end_of_period=False)
    assert doy is not None
    assert doy.isoformat() == "2026-12-31T00:00:00+00:00"

    day_end = parse_user_timestamp("Dec 31, 2026", default_tz=UTC, end_of_period=True)
    assert day_end is not None
    assert day_end.isoformat() == "2026-12-31T23:59:59+00:00"

    with_12h = parse_user_timestamp("12/31/2026 2:30pm", default_tz=UTC, end_of_period=False)
    assert with_12h is not None
    assert with_12h.isoformat() == "2026-12-31T14:30:00+00:00"

    hour_end = parse_user_timestamp("2026-12-31 14", default_tz=UTC, end_of_period=True)
    assert hour_end is not None
    assert hour_end.isoformat() == "2026-12-31T14:59:59+00:00"

    assert parse_user_timestamp("today", default_tz=UTC) is not None
    assert parse_user_timestamp("yesterday", default_tz=UTC) is not None
    assert parse_user_timestamp("2h ago", default_tz=UTC) is not None


def test_bracketed_and_letter_prefixed_logs_parse_timestamps_and_avoid_bogus_logs_link() -> None:
    discord_line = "[2026-11-01 13:37:09.943408 -07:00] ERROR [updater_client]: Failed 28: Other(Request(reqwest::Error))"
    bnet_line = "E 2026-12-13 00:30:08.390595 [Main] {Main} An error occurred loading frontend_data"

    ev_discord = parse_log_text(discord_line, "s1", "discord.log", default_program="logs")[0]
    ev_bnet = parse_log_text(bnet_line, "s2", "battle.net.log", default_program="Logs")[0]

    assert ev_discord.timestamp is not None
    assert ev_discord.timestamp.isoformat().startswith("2026-11-01T20:37:09")
    assert ev_discord.program == "updater_client"
    assert ev_discord.severity.value == "error"

    assert ev_bnet.timestamp is not None
    assert ev_bnet.timestamp.isoformat().startswith("2026-12-13T00:30:08")
    assert ev_bnet.severity.value == "error"

    # Generic 'logs'/'Main' names must never create bogus cross-app entity links.
    report = pivot_around_event([ev_discord, ev_bnet], ev_discord)
    assert len(report.entity_matches) == 0
    assert "network" in report.probable_cause.lower()
    assert len(report.recommended_fixes) >= 2
    assert len(report.investigation_steps) >= 2


def test_gui_calendar_picker_and_gguf_mode_hides_model_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", os.environ.get("QT_QPA_PLATFORM", "offscreen"))
    qtcore = pytest.importorskip("PySide6.QtCore")
    qtwidgets = pytest.importorskip("PySide6.QtWidgets")
    from tarcac.gui.app import MainWindow
    from tarcac.gui.datetime_picker import DateTimePicker

    app = qtwidgets.QApplication.instance() or qtwidgets.QApplication([])
    picker = DateTimePicker()
    try:
        picker.popup.calendar.setSelectedDate(qtcore.QDate(2026, 12, 31))
        picker.popup.include_time.setChecked(False)
        picker.popup._apply_selection()
        assert picker.text() == "2026-12-31"

        picker.popup.include_time.setChecked(True)
        picker.popup.time_edit.setTime(qtcore.QTime(14, 30))
        picker.popup._apply_selection()
        assert picker.text() == "2026-12-31 14:30"
    finally:
        picker.close()
        picker.deleteLater()

    window = MainWindow(app)
    try:
        window.ai_panel.mode_combo.setCurrentText("Load local .gguf model (built-in)")
        assert window.ai_panel.browse_gguf_btn.isVisibleTo(window.ai_panel)
        assert not window.ai_panel.model_combo.isVisibleTo(window.ai_panel)

        s1 = ingest_raw_text(
            "[2026-11-01 13:37:09.943408 -07:00] ERROR [updater_client]: Failed 28: reqwest timeout\n",
            name="updater.log",
            origin="updater.log",
            kind="application",
        )
        window.session.ingested[s1.source.source_id] = s1
        window.session.recompute()
        report = window.session.pivot_event(s1.source.source_id, 1)
        assert report is not None
        window._display_pivot(report)
        assert "Why:" in window.story_inspector.why_lbl.text()
        assert "How to fix" in window.story_inspector.fix_lbl.text()
    finally:
        window.close()
        window.deleteLater()
