# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Read-only troubleshooting and RCA tools exposed to local models and external MCP agents.

Security invariants:
- Tools NEVER accept arbitrary filesystem paths or execute shell commands.
- Tools ONLY inspect logs already ingested into the active Session.
- Every output passes through secret/PII redaction before leaving TARCAC.
- `save_rca` records a hypothesis for user review; AI never applies system changes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from tarcac.core.models import RcaHypothesis, clean_text
from tarcac.core.redaction import redact_text
from tarcac.core.session import Session

INSTRUCTIONS = (
    "You are assisting a user with Troubleshooting and Root Cause Analysis (TARCAC). "
    "You have read-only access to collected system/application logs, deterministic low-hanging-fruit "
    "findings, and cross-log incident timelines. All log outputs are redacted for secrets. "
    "Always distinguish confirmed root causes from downstream symptoms, cite exact source names and "
    "line numbers, explicitly state what could not be verified (including any Access Gaps), and "
    "never claim certainty without log evidence. Call save_rca once you have a clear hypothesis."
)

_MAX_OUTPUT_CHARS = 12_000


def _dump(payload: Any) -> str:
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    redacted = redact_text(raw)
    if len(redacted) > _MAX_OUTPUT_CHARS:
        return f"{redacted[:_MAX_OUTPUT_CHARS]}\n... [truncated; narrow your query]"
    return redacted


class RcaTools:
    """Bounded, read-only RCA tool surface backed by a TARCAC Session."""

    def __init__(self, session: Session, author_fn: Callable[[], str] | None = None):
        self._session = session
        self._author_fn = author_fn or (lambda: "AI Agent")

    def get_overview(self) -> str:
        """Return system snapshot, counts of findings/clusters/sources, and access gap count."""
        return _dump(
            {
                "counts": self._session.summary_counts(),
                "snapshot": self._session.snapshot.to_dict() if self._session.snapshot else None,
                "top_findings": [
                    {
                        "finding_id": f.finding_id,
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "title": f.title,
                        "occurrences": f.occurrences,
                        "first_seen": f.first_seen,
                    }
                    for f in self._session.findings[:12]
                ],
                "access_gap_count": len(self._session.access_gaps),
            }
        )

    def list_findings(self, severity: str = "") -> str:
        """List deterministic low-hanging-fruit findings, optionally filtered by severity."""
        want = severity.strip().lower()
        items = [f.to_dict() for f in self._session.findings if not want or f.severity.value == want]
        return _dump({"findings": items[:25], "total": len(items)})

    def get_finding(self, finding_id: str) -> str:
        """Return full details and evidence excerpts for a specific finding ID."""
        for finding in self._session.findings:
            if finding.finding_id.lower() == finding_id.strip().lower():
                return _dump(finding.to_dict())
        return _dump({"error": f"Finding '{clean_text(finding_id, 40)}' not found."})

    def get_timeline(self, limit: int = 10) -> str:
        """Return correlated incident clusters showing earliest triggers and cascading symptoms."""
        cap = max(1, min(limit, 25))
        return _dump({"clusters": [c.to_dict() for c in self._session.timeline[:cap]]})

    def list_sources(self) -> str:
        """List all ingested system, application, and uploaded log sources with error counts."""
        return _dump({"sources": [s.to_dict() for s in self._session.sources()]})

    def list_installed_software(self, query: str = "") -> str:
        """List discovered installed applications, services, and packages (optionally filtered)."""
        needle = query.strip().lower()
        matched = [
            s.to_dict()
            for s in self._session.software
            if not needle or needle in s.name.lower() or needle in s.status.lower()
        ]
        return _dump({"software": matched[:80], "total": len(matched)})

    def list_access_gaps(self) -> str:
        """List protected logs skipped due to least-privilege permissions."""
        return _dump({"access_gaps": [g.to_dict() for g in self._session.access_gaps[:50]]})

    def search_logs(
        self,
        query: str,
        source_id: str = "",
        use_regex: bool = False,
        context_lines: int = 2,
    ) -> str:
        """Search ingested logs for text or regex and return matching lines with context."""
        hits = self._session.search(
            query,
            use_regex=use_regex,
            source_id=source_id.strip(),
            context_lines=context_lines,
            redact=True,
            limit=30,
        )
        return _dump({"hits": [h.to_dict() for h in hits], "count": len(hits)})

    def read_log_chunk(self, source_id: str, start_line: int = 1, count: int = 60) -> str:
        """Read a bounded slice of lines from an ingested log source by source_id."""
        try:
            source, lines = self._session.read_chunk(
                source_id.strip(),
                start_line=start_line,
                count=min(max(1, count), 120),
                redact=True,
            )
        except Exception as exc:  # noqa: BLE001
            return _dump({"error": clean_text(str(exc), 200)})
        return _dump(
            {
                "source_id": source.source_id,
                "source_name": source.name,
                "lines": [{"line": num, "text": text} for num, text in lines],
            }
        )

    def save_rca(
        self,
        root_cause: str,
        confidence: str = "medium",
        evidence_chain: list[str] | None = None,
        recommended_actions: list[str] | None = None,
        uncertainties: list[str] | None = None,
    ) -> str:
        """Save a structured Root Cause Analysis conclusion for the user to review."""
        conf = confidence.strip().lower()
        if conf not in ("high", "medium", "low"):
            conf = "medium"
        entry = RcaHypothesis(
            author=clean_text(self._author_fn(), 60),
            created_at=datetime.now(tz=UTC).isoformat(),
            root_cause=clean_text(redact_text(root_cause), 2000, keep_newlines=True),
            confidence=conf,
            evidence_chain=[clean_text(redact_text(e), 400) for e in (evidence_chain or [])[:12]],
            recommended_actions=[clean_text(redact_text(a), 400) for a in (recommended_actions or [])[:12]],
            uncertainties=[clean_text(redact_text(u), 400) for u in (uncertainties or [])[:10]],
        )
        self._session.rca_hypotheses.append(entry)
        return _dump({"saved": True, "total_hypotheses": len(self._session.rca_hypotheses)})

    def all_tools(self) -> list[Callable[..., str]]:
        """Return all tool methods for registration in MCP or OpenAI tool-calling."""
        return [
            self.get_overview,
            self.list_findings,
            self.get_finding,
            self.get_timeline,
            self.list_sources,
            self.list_installed_software,
            self.list_access_gaps,
            self.search_logs,
            self.read_log_chunk,
            self.save_rca,
        ]

    def openai_schemas(self) -> list[dict[str, Any]]:
        """Return OpenAI-compatible function tool definitions for chat completions models."""
        return [
            _schema("get_overview", "Get system snapshot, counts, top findings, and access gaps.", {}),
            _schema(
                "list_findings",
                "List deterministic low-hanging-fruit findings.",
                {"severity": {"type": "string", "description": "Optional filter: critical, error, warning"}},
            ),
            _schema(
                "get_finding",
                "Get full details and evidence for one finding_id.",
                {"finding_id": {"type": "string"}},
                required=["finding_id"],
            ),
            _schema(
                "get_timeline",
                "Get correlated cross-log incident clusters.",
                {"limit": {"type": "integer"}},
            ),
            _schema("list_sources", "List ingested log sources and their source_id values.", {}),
            _schema(
                "list_installed_software",
                "List discovered installed software and services.",
                {"query": {"type": "string"}},
            ),
            _schema("list_access_gaps", "List logs skipped due to least-privilege permissions.", {}),
            _schema(
                "search_logs",
                "Search ingested logs for text or regex.",
                {
                    "query": {"type": "string"},
                    "source_id": {"type": "string"},
                    "use_regex": {"type": "boolean"},
                    "context_lines": {"type": "integer"},
                },
                required=["query"],
            ),
            _schema(
                "read_log_chunk",
                "Read lines from a specific ingested log source.",
                {
                    "source_id": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "count": {"type": "integer"},
                },
                required=["source_id"],
            ),
            _schema(
                "save_rca",
                "Save your structured Root Cause Analysis conclusion for user review.",
                {
                    "root_cause": {"type": "string"},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "evidence_chain": {"type": "array", "items": {"type": "string"}},
                    "recommended_actions": {"type": "array", "items": {"type": "string"}},
                    "uncertainties": {"type": "array", "items": {"type": "string"}},
                },
                required=["root_cause", "confidence"],
            ),
        ]

    def dispatch(self, name: str, arguments: dict[str, Any]) -> str:
        """Invoke a named tool safely with validated keyword arguments."""
        allowed = {fn.__name__: fn for fn in self.all_tools()}
        func = allowed.get(name)
        if func is None:
            return _dump({"error": f"Unknown tool '{clean_text(name, 40)}'."})
        try:
            return func(**arguments)
        except TypeError as exc:
            return _dump({"error": f"Invalid arguments for {name}: {clean_text(str(exc), 160)}"})


def _schema(
    name: str,
    description: str,
    properties: dict[str, Any],
    *,
    required: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required or [],
            },
        },
    }
