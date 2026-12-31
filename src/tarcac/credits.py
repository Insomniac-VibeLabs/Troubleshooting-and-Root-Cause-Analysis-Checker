# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Third-party credits and copyright attribution for TARCAC's About dialog and NOTICE."""

from __future__ import annotations

from typing import NamedTuple

COPYRIGHT = "Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs"


class Credit(NamedTuple):
    """Attribution entry for an open-source project used by TARCAC."""

    name: str
    by: str
    use: str
    license: str
    link: str


CREDITS: tuple[Credit, ...] = (
    Credit(
        "MASW",
        "Stephan Busch and Insomniac-VibeLabs",
        "Sibling project that inspired TARCAC's portable build, desktop feel, and local AI/MCP architecture",
        "MIT",
        "https://github.com/Insomniac-VibeLabs/Malware-Analyzer-and-Signature-Writer",
    ),
    Credit(
        "llama.cpp",
        "The ggml authors",
        "Runs local GGUF AI models offline inside TARCAC (built from llm/)",
        "MIT",
        "https://github.com/ggml-org/llama.cpp",
    ),
    Credit(
        "MCP Python SDK",
        "The Model Context Protocol project",
        "Connects external AI agents (Claude Code, Gemini CLI, etc.) over stdio",
        "MIT",
        "https://github.com/modelcontextprotocol/python-sdk",
    ),
    Credit(
        "keyring",
        "Kang Zhang, Jason R. Coombs and contributors",
        "Stores remote model API keys in the operating system credential store",
        "MIT",
        "https://github.com/jaraco/keyring",
    ),
    Credit(
        "Qt and PySide6",
        "The Qt Company Ltd. and contributors",
        "Cross-platform desktop interface (used unmodified as separate dynamic libraries)",
        "LGPL-3.0",
        "https://doc.qt.io/qtforpython-6/",
    ),
    Credit(
        "Python",
        "The Python Software Foundation",
        "Core language and standard library",
        "PSF-2.0",
        "https://www.python.org/",
    ),
    Credit(
        "python-build-standalone",
        "Gregory Szorc, Astral and contributors",
        "Produces the standalone Python runtime inside the portable Linux binary",
        "MPL-2.0",
        "https://github.com/astral-sh/python-build-standalone",
    ),
    Credit(
        "PyInstaller",
        "The PyInstaller Development Team",
        "Packages TARCAC into a single portable executable for Windows and Linux",
        "GPL-2.0 with bootloader exception",
        "https://pyinstaller.org/",
    ),
    Credit(
        "libxcb and libxkbcommon",
        "The X.Org / xkbcommon authors",
        "Desktop window and keyboard integration inside the portable Linux binary",
        "MIT",
        "https://xkbcommon.org/",
    ),
    Credit(
        "ICU",
        "Unicode, Inc.",
        "Unicode and text handling for Qt inside the portable Linux binary",
        "Unicode-3.0",
        "https://icu.unicode.org/",
    ),
    Credit(
        "certifi",
        "Kenneth Reitz and contributors",
        "Root certificate bundle for TLS verification",
        "MPL-2.0",
        "https://github.com/certifi/python-certifi",
    ),
    Credit(
        "Pydantic, Starlette, Uvicorn, AnyIO, and HTTPX",
        "Their respective open-source authors",
        "Supporting libraries used by the MCP Python SDK",
        "MIT / BSD-3-Clause",
        "https://github.com/modelcontextprotocol/python-sdk",
    ),
)
