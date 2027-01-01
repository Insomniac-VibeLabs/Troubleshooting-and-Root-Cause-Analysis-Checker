# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""OpenAI-compatible AI investigation client for local servers, HTTPS APIs, and local GGUF.

Security rules:
- Plain HTTP is ONLY permitted for loopback addresses (127.0.0.1 / ::1 / localhost).
- Any non-loopback server MUST use https:// and requires explicit user consent.
- HTTP redirects are blocked so log context can never be bounced to another host.
- API keys are stored in the OS keyring via tarcac.keys and never logged.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from tarcac import __version__, keys, log
from tarcac.agent.runner import LocalModelRunner
from tarcac.agent.tools import INSTRUCTIONS, RcaTools
from tarcac.core.models import clean_text
from tarcac.core.session import Session

PRESET_SERVERS = {
    "Ollama (local)": "http://127.0.0.1:11434",
    "LM Studio (local)": "http://127.0.0.1:1234",
    "llama.cpp server (local)": "http://127.0.0.1:8080",
}
MAX_STEPS = 12
_MAX_REPLY = 16 * 1024 * 1024
_TIMEOUT = 300
_PLAIN = re.compile(r"[A-Za-z0-9._~:/%-]+")


class AgentError(log.Explained):
    """Error raised during AI model communication."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
_REMOTE_OPENER = urllib.request.build_opener(_NoRedirect)


def _is_loopback(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_local_address(address: str) -> bool:
    return _is_loopback(urllib.parse.urlsplit(address).hostname or "")


def host_of(address: str) -> str:
    return urllib.parse.urlsplit(address).hostname or ""


def check_address(text: str) -> str:
    """Validate and normalize a model server base URL."""
    wrong = AgentError("Invalid server address. Example: http://127.0.0.1:11434 or https://api.example.com")
    try:
        parts = urllib.parse.urlsplit(text.strip())
        host, port = parts.hostname or "", parts.port
    except ValueError:
        raise wrong from None
    odd = (
        parts.username is not None or parts.query or parts.fragment or not _PLAIN.fullmatch(host + parts.path)
    )
    if odd or not host or parts.scheme not in ("http", "https"):
        raise wrong
    if parts.scheme == "http":
        if not _is_loopback(host):
            raise AgentError(
                "Remote model servers must use https:// so log data is never sent unencrypted.",
                hint="Use an https:// URL for remote APIs or http://127.0.0.1:<port> for local models.",
            )
        host = "127.0.0.1" if host == "localhost" else host
    shown = f"[{host}]" if ":" in host else host
    place = shown if port is None else f"{shown}:{port}"
    path = parts.path.rstrip("/").removesuffix("/chat/completions").removesuffix("/v1")
    return f"{parts.scheme}://{place}{path}"


def _http_json(url: str, body: dict[str, Any] | None = None, *, key: str = "") -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": f"tarcac/{__version__}", "Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310
    opener = _LOCAL_OPENER if is_local_address(url) else _REMOTE_OPENER
    try:
        with opener.open(request, timeout=_TIMEOUT) as reply:
            raw = reply.read(_MAX_REPLY + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise AgentError("Model server rejected the API key or requires authentication.") from None
        snippet = clean_text(exc.read(1000).decode("utf-8", "replace"), 260)
        raise AgentError(f"Model server returned HTTP {exc.code}: {snippet}", f"HTTP {exc.code}") from None
    except (http.client.HTTPException, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise AgentError(f"Could not reach model server ({clean_text(str(reason), 180)}).") from None
    if len(raw) > _MAX_REPLY:
        raise AgentError("Model server reply exceeded the maximum safe size.")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise AgentError("Model server returned invalid JSON.") from exc


def list_models(address: str, api_key: str = "") -> list[str]:
    """Query `/v1/models` on a local or remote OpenAI-compatible server."""
    base = check_address(address)
    key = api_key or keys.get_key(host_of(base))
    data = _http_json(f"{base}/v1/models", key=key)
    models = data.get("data", []) if isinstance(data, dict) else []
    names = [str(m["id"]) for m in models if isinstance(m, dict) and m.get("id")]
    return sorted(dict.fromkeys(names))


@dataclass
class InvestigationConfig:
    """Configuration for running an AI root-cause investigation."""

    mode: str  # "server" or "gguf"
    address: str = "http://127.0.0.1:11434"
    model: str = ""
    api_key: str = ""
    allow_remote: bool = False
    allow_live_inspection: bool = False
    include_raw_logs: bool = True
    max_steps: int = MAX_STEPS


def _build_request(
    messages: list[dict[str, Any]],
    model: str,
    tool_schemas: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {"messages": messages, "temperature": 0.2}
    if tool_schemas is not None:
        body["tools"] = tool_schemas
        body["tool_choice"] = "auto"
    if model:
        body["model"] = model
    return body


def _execute_tool_calls(
    tool_calls: list[dict[str, Any]],
    tools: RcaTools,
    messages: list[dict[str, Any]],
    on_progress: Callable[[str], None] | None,
) -> None:
    for call in tool_calls[:6]:
        fn = call.get("function", {})
        name = str(fn.get("name", ""))
        args = _parse_args(fn.get("arguments", "{}"))
        if on_progress:
            on_progress(f"AI reading via {name}...")
        output = tools.dispatch(name, args)
        messages.append(
            {
                "role": "tool",
                "tool_call_id": str(call.get("id", name)),
                "name": name,
                "content": output,
            }
        )


def investigate_session(
    session: Session,
    question: str,
    config: InvestigationConfig,
    *,
    gguf_runner: LocalModelRunner | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> str:
    """Run a bounded multi-step tool-calling RCA investigation against ``session``."""
    tools = RcaTools(
        session,
        author_fn=lambda: config.model or "Local GGUF",
        allow_live_inspection=config.allow_live_inspection,
    )
    send = _build_sender(config, gguf_runner)
    initial_context = tools.build_raw_context() if config.include_raw_logs else tools.get_overview()
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": INSTRUCTIONS},
        {
            "role": "user",
            "content": (f"{question.strip()}\n\nCollected session & raw log context:\n{initial_context}"),
        },
    ]
    tool_schemas = tools.openai_schemas()

    for step_num in range(1, max(1, min(config.max_steps, MAX_STEPS)) + 1):
        if on_progress:
            on_progress(f"AI investigation step {step_num}...")
        choice = _extract_choice(send(_build_request(messages, config.model, tool_schemas)))
        tool_calls = choice.get("tool_calls") or []
        if not tool_calls:
            return clean_text(str(choice.get("content") or ""), 8000, keep_newlines=True)
        messages.append(choice)
        _execute_tool_calls(tool_calls, tools, messages, on_progress)

    messages.append(
        {
            "role": "user",
            "content": (
                "Investigation step limit reached. Summarize your root cause conclusion now, "
                "cite exact evidence lines, state any uncertainties or access gaps, and call save_rca if not done."
            ),
        }
    )
    final_choice = _extract_choice(send(_build_request(messages, config.model)))
    return clean_text(str(final_choice.get("content") or ""), 8000, keep_newlines=True)


def _build_sender(
    config: InvestigationConfig,
    gguf_runner: LocalModelRunner | None,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    if config.mode == "gguf":
        if gguf_runner is None:
            raise AgentError("Local GGUF runner is not initialized.")
        return gguf_runner.complete

    base = check_address(config.address)
    if not is_local_address(base) and not config.allow_remote:
        raise AgentError(
            "Sending redacted logs to a remote HTTPS server requires explicit user confirmation.",
            hint="Enable 'Allow remote HTTPS server' after verifying you trust the endpoint.",
        )
    key = config.api_key or keys.get_key(host_of(base))
    return lambda payload: _http_json(f"{base}/v1/chat/completions", payload, key=key)


def _extract_choice(reply: Any) -> dict[str, Any]:
    if not isinstance(reply, dict):
        raise AgentError("Model reply was not a JSON object.")
    choices = reply.get("choices")
    if not isinstance(choices, list) or not choices:
        raise AgentError("Model returned no choices.")
    msg = choices[0].get("message")
    if not isinstance(msg, dict):
        raise AgentError("Model reply is missing the message field.")
    return msg


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw)
            return loaded if isinstance(loaded, dict) else {}
        except ValueError:
            return {}
    return {}
