# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Embedded local GGUF model runner using the native tarcac-llm library (llama.cpp).

Allows TARCAC to load and run a local GGUF model file completely offline with zero
open network sockets, matching MASW's 'Load my own model' capability.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from tarcac import log, paths
from tarcac.core.models import clean_text

_DEFAULT_CTX = 16384


@dataclass
class LocalModelSettings:
    """User-configurable settings for running a local GGUF model inside TARCAC."""

    model_file: str = ""
    context: int = _DEFAULT_CTX
    gpu_layers: int = -1  # -1 auto, 0 CPU only
    threads: int = 0  # 0 auto
    temperature: float = 0.2
    max_tokens: int = 2048

    def save(self) -> None:
        target = paths.user_dir() / "local_model.json"
        target.write_text(json.dumps(asdict(self), indent=2), "utf-8")

    @classmethod
    def load(cls) -> LocalModelSettings:
        target = paths.user_dir() / "local_model.json"
        try:
            raw = json.loads(target.read_text("utf-8"))
        except (OSError, ValueError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        return cls(
            model_file=str(raw.get("model_file", "")),
            context=int(raw.get("context", _DEFAULT_CTX)),
            gpu_layers=int(raw.get("gpu_layers", -1)),
            threads=int(raw.get("threads", 0)),
            temperature=float(raw.get("temperature", 0.2)),
            max_tokens=int(raw.get("max_tokens", 2048)),
        )


def library_path() -> Path:
    """Path to the native tarcac-llm library built from llm/."""
    name = "tarcac-llm.dll" if sys.platform == "win32" else "tarcac-llm.so"
    return paths.llm_dir() / name


def is_available() -> bool:
    """Return True if the native local GGUF runner library is present."""
    return library_path().is_file()


class LocalModelRunner:
    """Loads a local .gguf model through tarcac-llm and executes OpenAI-format chat requests."""

    def __init__(self) -> None:
        self._lib: ctypes.CDLL | None = None
        self._dll_dir_handle: Any = None
        self._loaded_file: str = ""
        self._initialized: bool = False

    @staticmethod
    def _build_load_args(model_path: Path, settings: LocalModelSettings) -> list[str]:
        gpu = "auto" if settings.gpu_layers < 0 else str(settings.gpu_layers)
        args = [
            "tarcac-llm",
            "--model",
            str(model_path),
            "--offline",
            "--parallel",
            "1",
            "--ctx-size",
            str(max(2048, settings.context)),
            "--gpu-layers",
            gpu,
        ]
        if settings.threads > 0:
            args.extend(["--threads", str(settings.threads)])
        return args

    @staticmethod
    def _parse_load_reply(raw: bytes | None) -> dict[str, Any]:
        text = raw.decode("utf-8", "replace") if raw else ""
        try:
            info = json.loads(text)
        except ValueError as exc:
            raise log.Explained(f"Failed to load GGUF model: {clean_text(text, 300)}") from exc
        if isinstance(info, dict) and info.get("error"):
            raise log.Explained(f"Failed to load GGUF model: {clean_text(str(info['error']), 300)}")
        return info if isinstance(info, dict) else {}

    def _ensure_initialized(self, lib_file: Path, use_gpu: bool) -> ctypes.CDLL:
        lib = self._open_library(lib_file)
        if not self._initialized:
            if lib.tarcac_llm_init(str(lib_file.parent).encode("utf-8"), int(use_gpu)) != 0:
                raise log.Explained("Could not initialize the local llama.cpp backend.")
            self._initialized = True
        return lib

    def load_model(self, settings: LocalModelSettings) -> dict[str, Any]:
        """Initialize the native runner and load ``settings.model_file``."""
        lib_file = library_path()
        if not lib_file.is_file():
            raise log.Explained(
                "The built-in local GGUF model runner (tarcac-llm) is not installed in this build.",
                f"Missing {lib_file.name}",
                hint="Use a packaged CI/release build, build llm/ with CMake, or connect Ollama / LM Studio instead.",
            )
        model_path = Path(settings.model_file)
        if not settings.model_file or not model_path.is_file():
            raise log.Explained("Select an existing .gguf model file before loading.")

        resolved = str(model_path.resolve())
        if self._lib is not None and self._loaded_file == resolved:
            return {"status": "already_loaded", "model": model_path.name}

        lib = self._ensure_initialized(lib_file, settings.gpu_layers != 0)
        args = self._build_load_args(model_path, settings)
        c_args = (ctypes.c_char_p * len(args))(*(a.encode("utf-8") for a in args))
        info = self._parse_load_reply(lib.tarcac_llm_load(len(args), c_args))
        self._loaded_file = resolved
        log.note("llm", f"Loaded local GGUF model ({model_path.name})")
        return info

    def complete(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run a chat completions request payload directly against the loaded GGUF model."""
        if self._lib is None or not self._loaded_file:
            raise log.Explained("No local GGUF model is loaded.")
        req_body = {**body, "stream": False}
        payload = json.dumps(req_body, ensure_ascii=False).encode("utf-8")
        raw = self._lib.tarcac_llm_complete(payload)
        text = raw.decode("utf-8", "replace") if raw else ""
        try:
            result = json.loads(text)
        except ValueError as exc:
            raise log.Explained("The local GGUF runner returned an unreadable response.") from exc
        if isinstance(result, dict) and result.get("error"):
            raise log.Explained(f"Local model error: {clean_text(str(result['error']), 300)}")
        return result if isinstance(result, dict) else {}

    def _open_library(self, lib_file: Path) -> ctypes.CDLL:
        if self._lib is not None:
            return self._lib
        add_dll_dir = getattr(os, "add_dll_directory", None)
        if callable(add_dll_dir):
            self._dll_dir_handle = add_dll_dir(str(lib_file.parent))
        lib = ctypes.CDLL(str(lib_file))
        lib.tarcac_llm_init.argtypes = [ctypes.c_char_p, ctypes.c_int]
        lib.tarcac_llm_init.restype = ctypes.c_int
        lib.tarcac_llm_load.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        lib.tarcac_llm_load.restype = ctypes.c_char_p
        lib.tarcac_llm_complete.argtypes = [ctypes.c_char_p]
        lib.tarcac_llm_complete.restype = ctypes.c_char_p
        self._lib = lib
        return lib
