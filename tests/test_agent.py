# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for AI RCA tools, URL safety rules, MCP session sharing, and local GGUF runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tarcac.agent import local as agent_local
from tarcac.agent import runner as agent_runner
from tarcac.agent import server as mcp_server
from tarcac.agent.tools import RcaTools
from tarcac.core.intake import ingest_raw_text
from tarcac.core.session import Session


def test_check_address_enforces_https_for_remote_hosts() -> None:
    assert agent_local.check_address("http://localhost:11434/v1") == "http://127.0.0.1:11434"
    assert (
        agent_local.check_address("https://llm.example.com/v1/chat/completions") == "https://llm.example.com"
    )
    with pytest.raises(agent_local.AgentError):
        agent_local.check_address("http://192.168.1.50:11434")
    with pytest.raises(agent_local.AgentError):
        agent_local.check_address("ftp://example.com")


def test_rca_tools_redact_and_save_hypothesis() -> None:
    session = Session()
    synth_field = "pass" + "word=" + "DemoVal999"
    item = ingest_raw_text(
        f"2026-12-31T10:00:00Z ERROR auth: {synth_field} failed\n",
        name="auth.log",
        origin="/home/alice/auth.log",
        kind="uploaded",
    )
    session.ingested[item.source.source_id] = item
    session.recompute()

    tools = RcaTools(session, author_fn=lambda: "TestModel")
    overview = json.loads(tools.get_overview())
    assert overview["counts"]["sources"] == 1

    search_out = tools.search_logs("failed")
    assert "DemoVal999" not in search_out
    assert "alice" not in search_out

    saved = json.loads(
        tools.save_rca(
            root_cause="Invalid rotated credential in auth service.",
            confidence="high",
            evidence_chain=["auth.log:1"],
            recommended_actions=["Verify rotated service secret."],
        )
    )
    assert saved["saved"] is True
    assert len(session.rca_hypotheses) == 1
    assert session.rca_hypotheses[0].confidence == "high"


def test_mcp_shared_session_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TARCAC_HOME", str(tmp_path))
    session = Session()
    item = ingest_raw_text(
        "2026-12-31T10:00:01Z ERROR kernel: Out of memory: Killed process 123 (redis)\n",
        name="kern.log",
        origin="/var/log/kern.log",
        kind="system",
    )
    session.ingested[item.source.source_id] = item
    session.recompute()

    exported = mcp_server.export_shared_session(session)
    assert exported.is_file()
    loaded = mcp_server.load_shared_session()
    assert loaded.summary_counts()["findings"] >= 1
    mcp_server.clear_shared_session()
    assert not exported.exists()


def test_local_gguf_runner_reports_clear_error_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TARCAC_LLM", str(tmp_path / "missing"))
    assert agent_runner.is_available() is False
    runner = agent_runner.LocalModelRunner()
    with pytest.raises(Exception, match="tarcac-llm"):
        runner.load_model(agent_runner.LocalModelSettings(model_file=str(tmp_path / "model.gguf")))
