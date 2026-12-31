# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Entry point for the single-file packaged TARCAC executable."""

import os
import sys

if sys.platform == "linux":
    own = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
    os.environ.pop("LD_LIBRARY_PATH", None)
    if own:
        os.environ["LD_LIBRARY_PATH"] = own

from tarcac.__main__ import main

sys.exit(main())
