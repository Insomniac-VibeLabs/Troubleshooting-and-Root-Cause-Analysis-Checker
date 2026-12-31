# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Model Context Protocol (MCP) stdio server for external AI agents (Claude Code, Gemini CLI, etc.).

Nothing listens on the network: the external agent starts `tarcac agent` and communicates
strictly over stdin/stdout. Only the explicitly shared session snapshot is visible.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from tarcac import __version__, log, paths
from tarcac.agent.tools import INSTRUCTIONS, RcaTools
from tarcac.core.intake import ingest_raw_text
from tarcac.core.models import AccessGap, DiskUsageInfo, SoftwareItem, SystemSnapshot
from tarcac.core.redaction import redact_text
from tarcac.core.session import Session

SHARED_FILE = "shared_session.json"


def shared_session_path() -> Path:
    folder = paths.user_dir() / "agents"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / SHARED_FILE


def export_shared_session(session: Session) -> Path:
    """Write a redacted copy of the active session for external MCP agents to read."""
    payload = {
        "session": session.to_dict(redact=True),
        "raw_logs": {
            sid: {
                "name": item.source.name,
                "kind": item.source.kind,
                "origin": item.source.origin,
                "software": item.source.software,
                "text": redact_text("\n".join(item.raw_lines[:10_000])),
            }
            for sid, item in session.ingested.items()
        },
    }
    target = shared_session_path()
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), "utf-8")
    log.note("mcp", f"Shared redacted session ({len(session.ingested)} sources) for external MCP agents")
    return target


def clear_shared_session() -> None:
    target = shared_session_path()
    if target.exists():
        target.unlink()
        log.note("mcp", "Cleared shared MCP session")


def load_shared_session() -> Session:
    """Load the explicitly shared redacted session if present."""
    session = Session()
    target = shared_session_path()
    if not target.is_file():
        return session
    try:
        data = json.loads(target.read_text("utf-8"))
    except (OSError, ValueError):
        return session
    meta = data.get("session", {})
    if isinstance(meta.get("snapshot"), dict):
        snap = meta["snapshot"]
        disks = tuple(DiskUsageInfo(**d) for d in snap.get("disks", []) if isinstance(d, dict))
        session.snapshot = SystemSnapshot(
            hostname=str(snap.get("hostname", "")),
            os_name=str(snap.get("os_name", "")),
            os_version=str(snap.get("os_version", "")),
            kernel=str(snap.get("kernel", "")),
            architecture=str(snap.get("architecture", "")),
            cpu_count=int(snap.get("cpu_count", 0)),
            memory_total_gb=snap.get("memory_total_gb"),
            memory_available_gb=snap.get("memory_available_gb"),
            uptime_seconds=snap.get("uptime_seconds"),
            privilege_level=str(snap.get("privilege_level", "standard")),
            privilege_groups=tuple(snap.get("privilege_groups", ())),
            disks=disks,
            failed_services=tuple(snap.get("failed_services", ())),
            collected_at=str(snap.get("collected_at", "")),
        )
    for gap in meta.get("access_gaps", []):
        if isinstance(gap, dict):
            session.access_gaps.append(AccessGap(**gap))
    for sw in meta.get("software", []):
        if isinstance(sw, dict):
            session.software.append(
                SoftwareItem(
                    name=str(sw.get("name", "")),
                    version=str(sw.get("version", "")),
                    kind=str(sw.get("kind", "application")),
                    status=str(sw.get("status", "")),
                    log_paths=tuple(sw.get("log_paths", ())),
                )
            )
    for _, raw in (data.get("raw_logs") or {}).items():
        if isinstance(raw, dict):
            item = ingest_raw_text(
                str(raw.get("text", "")),
                name=str(raw.get("name", "log")),
                origin=str(raw.get("origin", "shared")),
                kind=str(raw.get("kind", "uploaded")),
                software=str(raw.get("software", "")),
            )
            session.ingested[item.source.source_id] = item
    session.recompute()
    return session


def build_mcp_server(session: Session) -> MCPServer:
    """Create an MCPServer stdio server exposing TARCAC's read-only RCA tools."""
    mcp = MCPServer(
        "tarcac", title="TARCAC", version=__version__, instructions=INSTRUCTIONS, log_level="ERROR"
    )
    tools = RcaTools(session, author_fn=lambda: f"MCP Agent (TARCAC {__version__})")
    for tool_fn in tools.all_tools():
        writes = tool_fn.__name__ == "save_rca"
        hints = ToolAnnotations(read_only_hint=not writes, destructive_hint=False, open_world_hint=False)
        mcp.add_tool(tool_fn, annotations=hints, structured_output=False)
    return mcp


def main() -> int:
    if not sys.stdin or not sys.stdout or sys.stdin.isatty():
        print(
            "This command is started by an external MCP-compatible AI agent (e.g. Claude Code or Gemini CLI). "
            "See 'AI agents' in README.md.",
            file=sys.stderr,
        )
        return 2
    session = load_shared_session()
    build_mcp_server(session).run("stdio")
    return 0
