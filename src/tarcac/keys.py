# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""OS credential store wrapper for remote AI model server API keys."""

from __future__ import annotations

import keyring
from keyring.errors import KeyringError

from tarcac import log

_SERVICE = "tarcac-model-keys"


def get_key(host: str) -> str:
    """Retrieve the API key bound to ``host`` from the OS credential store."""
    if not host:
        return ""
    try:
        value = keyring.get_password(_SERVICE, host.lower()) or ""
    except KeyringError as exc:
        log.failed("keys", "Reading API key from credential store", exc)
        return ""
    if value:
        log.hide(value)
    return value


def set_key(host: str, secret: str) -> None:
    """Store or delete an API key bound to ``host`` in the OS credential store."""
    if not host:
        return
    try:
        if secret:
            log.hide(secret)
            keyring.set_password(_SERVICE, host.lower(), secret)
        else:
            keyring.delete_password(_SERVICE, host.lower())
    except KeyringError as exc:
        log.failed("keys", "Updating API key in credential store", exc)
        raise log.Explained(
            "Could not save the API key in the system credential store.",
            f"KeyringError ({type(exc).__name__})",
        ) from exc
