# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for live system discovery, AI tool-calling loop, MCP server build, and paths."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from tarcac import paths
from tarcac.agent import local as agent_local
from tarcac.agent import server as mcp_server
from tarcac.agent.tools import RcaTools
from tarcac.core import discovery
from tarcac.core.intake import ingest_raw_text
from tarcac.core.session import Session, create_collection_bundle


def test_discovery_live_snapshot_and_software() -> None:
    snap = discovery.collect_system_snapshot()
    assert snap.os_name
    assert snap.cpu_count >= 1
    assert snap.privilege_level in ("elevated", "log-reader", "standard")
    sw = discovery.discover_installed_software()
    assert isinstance(sw, list)


def test_create_collection_bundle_creates_valid_zip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_live(hours: int = 24) -> tuple[Any, list[Any], list[Any], list[Any]]:
        snap = discovery.collect_system_snapshot()
        item = ingest_raw_text(
            "2026-12-31T10:00:00Z ERROR kernel: Out of memory: Killed process 42 (demo)\n",
            name="syslog",
            origin="/var/log/syslog",
            kind="system",
        )
        return snap, [], [item], []

    monkeypatch.setattr("tarcac.core.session.collect_live_system", _fake_live)
    bundle = create_collection_bundle(tmp_path / "out.zip", hours=6)
    assert bundle.is_file()
    with zipfile.ZipFile(bundle) as zf:
        names = zf.namelist()
        assert "tarcac-snapshot.json" in names
        assert any(n.startswith("logs/system/") for n in names)


def test_investigate_session_tool_calling_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    session = Session()
    item = ingest_raw_text(
        "2026-12-31T10:00:00Z ERROR kernel: No space left on device\n"
        "2026-12-31T10:00:02Z ERROR postgres: database is locked\n",
        name="sys.log",
        origin="sys.log",
        kind="system",
    )
    session.ingested[item.source.source_id] = item
    session.recompute()

    replies = [
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {"id": "c1", "function": {"name": "list_findings", "arguments": "{}"}},
                            {"id": "c2", "function": {"name": "get_timeline", "arguments": '{"limit": 5}'}},
                            {
                                "id": "c3",
                                "function": {
                                    "name": "save_rca",
                                    "arguments": json.dumps(
                                        {
                                            "root_cause": "Disk space exhausted before postgres locked.",
                                            "confidence": "high",
                                            "evidence_chain": ["sys.log:1", "sys.log:2"],
                                        }
                                    ),
                                },
                            },
                        ],
                    }
                }
            ]
        },
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Root cause: disk ran out of space at sys.log:1, causing postgres failure.",
                    }
                }
            ]
        },
    ]

    def _fake_http(url: str, body: dict[str, Any] | None = None, *, key: str = "") -> Any:
        return replies.pop(0)

    monkeypatch.setattr(agent_local, "_http_json", _fake_http)
    cfg = agent_local.InvestigationConfig(mode="server", address="http://127.0.0.1:11434", model="qwen2.5")
    progress: list[str] = []
    answer = agent_local.investigate_session(session, "Find root cause", cfg, on_progress=progress.append)
    assert "disk ran out of space" in answer.lower()
    assert len(session.rca_hypotheses) == 1
    assert progress


def test_remote_https_requires_explicit_consent() -> None:
    session = Session()
    cfg = agent_local.InvestigationConfig(
        mode="server",
        address="https://api.example.com",
        model="gpt-test",
        allow_remote=False,
    )
    with pytest.raises(agent_local.AgentError, match="explicit user confirmation"):
        agent_local.investigate_session(session, "Check logs", cfg)


def test_all_rca_tools_and_mcp_server_registration() -> None:
    session = Session()
    item = ingest_raw_text(
        "2026-12-31T10:00:00Z ERROR app: Connection refused\n",
        name="app.log",
        origin="app.log",
        kind="application",
    )
    session.ingested[item.source.source_id] = item
    session.recompute()

    tools = RcaTools(session)
    assert len(tools.openai_schemas()) == len(tools.all_tools())
    assert "sources" in json.loads(tools.dispatch("list_sources", {}))
    assert "software" in json.loads(tools.dispatch("list_installed_software", {}))
    assert "access_gaps" in json.loads(tools.dispatch("list_access_gaps", {}))
    assert "lines" in json.loads(tools.dispatch("read_log_chunk", {"source_id": item.source.source_id}))
    assert "error" in json.loads(tools.dispatch("unknown_tool", {}))
    fid = session.findings[0].finding_id
    assert json.loads(tools.dispatch("get_finding", {"finding_id": fid}))["finding_id"] == fid

    server = mcp_server.build_mcp_server(session)
    assert server.name == "tarcac"


def test_paths_user_dir_and_licenses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TARCAC_HOME", str(tmp_path / "home_data"))
    folder, why = paths.find_folder()
    assert why == "set"
    assert paths.user_dir() == folder
    assert folder.is_dir()
    assert "MIT License" in paths.licenses_text()
