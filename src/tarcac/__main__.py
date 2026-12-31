# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Entry point for `python -m tarcac` and the `tarcac` script."""

from __future__ import annotations

import sys

from tarcac.cli import run_cli


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    sys.exit(main())
