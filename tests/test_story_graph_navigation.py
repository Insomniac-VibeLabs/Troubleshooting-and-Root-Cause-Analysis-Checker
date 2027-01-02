# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for Story Graph derivation: roles, recurrences, related events, offsets, and re-centering."""

from __future__ import annotations

import os

import pytest

from tarcac.core.intake import ingest_raw_text
from tarcac.core.pivot import ROLE_HELP, ROLE_LABELS, describe_offset, role_label
from tarcac.core.session import Session


def _event(provider: str, eid: int, level: int, ts: str, data: dict[str, str]) -> str:
    fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}" /><EventID>{eid}</EventID><Level>{level}</Level>'
        f'<TimeCreated SystemTime="{ts}" /></System><EventData>{fields}</EventData></Event>'
    )


def _crash_session() -> Session:
    power = "Microsoft-Windows-Kernel-Power"
    events = [
        _event(power, 41, 1, "2026-12-29T22:10:04.000Z", {"BugcheckCode": "0"}),
        _event(power, 41, 1, "2026-12-30T18:02:44.000Z", {"BugcheckCode": "0"}),
        _event(
            "Microsoft-Windows-WHEA-Logger",
            17,
            3,
            "2026-12-31T01:38:11.000Z",
            {"ErrorSource": "PCIe nvlddmkm.sys"},
        ),
        _event(
            "Microsoft-Windows-BitLocker-Driver", 24620, 3, "2026-12-31T01:41:53.000Z", {"Message": "vol a"}
        ),
        _event(power, 41, 1, "2026-12-31T01:41:55.000Z", {"BugcheckCode": "0"}),
        _event(
            "EventLog",
            6008,
            2,
            "2026-12-31T01:42:05.000Z",
            {"Message": "The previous shutdown was unexpected."},
        ),
    ]
    xml = "<Events>" + "".join(events) + "</Events>"
    app_log = "2026-12-31T01:40:23Z ERROR main: GPU device removed, driver nvlddmkm.sys reset\n"
    session = Session()
    for ingested in (
        ingest_raw_text(xml, name="EventLog-System.xml", origin="wevtutil:System", kind="eventlog"),
        ingest_raw_text(app_log, name="main.log", origin="main.log", kind="application"),
    ):
        session.ingested[ingested.source.source_id] = ingested
    session.recompute()
    return session


def test_role_labels_and_help_are_plain_english() -> None:
    for role in ("trigger", "preceding", "pivot", "cascade", "entity_link", "recurrence"):
        assert role in ROLE_LABELS
        assert len(ROLE_HELP[role]) > 40
    assert role_label("pivot") == "FOCUS EVENT"
    assert role_label("cascade") == "AFTER"
    assert role_label("some_new_role") == "SOME NEW ROLE"


def test_describe_offset_wording() -> None:
    assert describe_offset(None).startswith("time unknown")
    assert describe_offset(0) == "at the same moment as the focus event"
    assert describe_offset(-1.8) == "1.8 s before the focus event"
    assert describe_offset(90) == "1.5 min after the focus event"
    assert describe_offset(-7200) == "2.0 h before the focus event"
    assert describe_offset(-3 * 86400) == "3.0 days before the focus event"


def test_finding_pivot_uses_most_severe_latest_occurrence_and_finds_repeats() -> None:
    session = _crash_session()
    crash = next((f for f in session.findings if f.rule_id == "SYS-KERNEL-CRASH"), None)
    assert crash is not None
    report = session.pivot_finding(crash.finding_id)
    assert report is not None
    focus = report.pivot_event
    assert focus.program == "Microsoft-Windows-Kernel-Power"
    assert focus.timestamp is not None
    assert focus.timestamp.isoformat().startswith("2026-12-31T01:41:55")

    # Repeats of the same program + event ID at other times are reported and explained.
    assert len(report.recurrences) == 2
    assert "appears 2 other time(s)" in report.why_summary
    # The earliest clue in the 5-minute window (WHEA 3.7 min earlier) is on the graph and in the summary.
    assert any(n.role == "trigger" and "WHEA" in n.program for n in report.nodes)
    assert "Earliest clue" in report.why_summary
    # Nodes carry their signed offset from the focus event.
    offsets = {n.role: n.offset_seconds for n in report.nodes}
    assert offsets["pivot"] == 0
    assert offsets["cascade"] == pytest.approx(10.0)
    assert "FOCUS EVENT" in report.to_mermaid()

    related = report.related_events()
    roles = {role for role, _ev in related}
    assert {"preceding", "cascade", "recurrence"} <= roles
    keys = [(ev.source_id, ev.line_number) for _role, ev in related]
    assert len(keys) == len(set(keys)), "related events must not repeat across groups"


def test_recentering_on_a_before_event_flips_the_focus_event_to_after() -> None:
    session = _crash_session()
    crash = next((f for f in session.findings if f.rule_id == "SYS-KERNEL-CRASH"), None)
    assert crash is not None
    first = session.pivot_finding(crash.finding_id)
    assert first is not None
    bitlocker = next((ev for ev in first.preceding_events if "BitLocker" in ev.program), None)
    assert bitlocker is not None

    second = session.pivot_event(bitlocker.source_id, bitlocker.line_number)
    assert second is not None
    assert second.pivot_event.program == bitlocker.program
    assert any(ev.program == "Microsoft-Windows-Kernel-Power" for ev in second.following_events)


def test_gui_story_tab_recenter_and_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """Offscreen smoke test: build a story, re-center from the Related list, then go Back."""
    monkeypatch.setenv("QT_QPA_PLATFORM", os.environ.get("QT_QPA_PLATFORM", "offscreen"))
    qtwidgets = pytest.importorskip("PySide6.QtWidgets")
    from tarcac.gui.app import MainWindow  # Qt is imported only after the offscreen platform is set

    app = qtwidgets.QApplication.instance() or qtwidgets.QApplication([])
    window = MainWindow(app)
    try:
        window.session.ingested.update(_crash_session().ingested)
        window.session.recompute()
        crash = next((f for f in window.session.findings if f.rule_id == "SYS-KERNEL-CRASH"), None)
        assert crash is not None
        window.open_story_for_finding(crash.finding_id)
        assert not window.story_back_btn.isEnabled()
        assert not window.story_inspector.recenter_btn.isEnabled()  # focus event is already the focus

        tree = window.story_inspector.related_tree
        before_group = tree.topLevelItem(0)
        tree.setCurrentItem(before_group.child(0))
        assert window.story_inspector.recenter_btn.isEnabled()
        window.story_inspector.recenter_btn.click()
        assert window.story_back_btn.isEnabled()
        assert "&rarr;" in window.story_path_lbl.text()

        window.story_back_btn.click()
        assert not window.story_back_btn.isEnabled()
        story = window.current_story
        assert story is not None
        assert story.pivot_event.program == "Microsoft-Windows-Kernel-Power"
    finally:
        window.close()
        window.deleteLater()
