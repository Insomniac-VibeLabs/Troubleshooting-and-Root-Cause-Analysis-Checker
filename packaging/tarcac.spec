# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""PyInstaller recipe for portable single-file TARCAC.exe and TARCAC-linux-x86_64.

Run: uv run pyinstaller --noconfirm packaging/tarcac.spec
Note: Always builds with least privilege (uac_admin=False / asInvoker on Windows).
"""

import platform
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
sys.path.insert(0, SPECPATH)
import make_icon

WINDOWS = sys.platform == "win32"
LLM = ROOT / "llm/build/bin"

extra_binaries = []
if LLM.is_dir():
    pattern = "**/*.dll" if WINDOWS else "**/*.so*"
    extra_binaries.extend(
        (str(f), str(Path("llm") / f.parent.relative_to(LLM))) for f in LLM.glob(pattern) if f.is_file()
    )


def _wanted(name: str) -> bool:
    skip = (".tests", ".test", ".qt", "mcp.cli")
    return not any(part in name for part in skip)


hidden = [
    name
    for package in ("tarcac", "mcp")
    for name in collect_submodules(package, filter=_wanted, on_error="ignore")
]
hidden += collect_submodules("keyring.backends")

a = Analysis(
    [str(ROOT / "packaging/entry.py")],
    pathex=[str(ROOT / "src")],
    binaries=extra_binaries,
    datas=[
        (str(ROOT / "src/tarcac/data"), "tarcac/data"),
        (str(ROOT / "LICENSE"), "."),
        (str(ROOT / "NOTICE"), "."),
        *copy_metadata("keyring"),
        *copy_metadata("mcp"),
    ],
    hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "IPython", "pytest", "mypy", "PyQt5", "PyQt6", "_dbm", "_gdbm"],
)

FOREIGN = ("api-ms-win-", "ucrtbase.dll", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "qopensslbackend.dll")
if not WINDOWS:
    TAKEN = tuple(
        f"libxcb-{part}."
        for part in (
            "cursor",
            "icccm",
            "image",
            "keysyms",
            "randr",
            "render",
            "render-util",
            "shape",
            "shm",
            "sync",
            "util",
            "xfixes",
            "xkb",
        )
    ) + ("libxkbcommon.", "libxkbcommon-x11.")
    a.binaries = [
        one
        for one in a.binaries
        if not one[1].startswith(("/lib", "/usr/lib")) or Path(one[0]).name.startswith(TAKEN)
    ]
    unused = (
        "platformthemes/libqgtk3",
        "printsupport/",
        "networkinformation/",
        "egldeviceintegrations/",
        "tls/",
        "libQt6Network.",
        "libQt6Pdf.",
        "platforms/libqeglfs",
        "platforms/libqlinuxfb",
        "platforms/libqvnc",
    )
    a.binaries = [one for one in a.binaries if not any(part in one[0] for part in unused)]

a.binaries = [one for one in a.binaries if not Path(one[0]).name.lower().startswith(FOREIGN)]
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    name="TARCAC" if WINDOWS else f"TARCAC-linux-{platform.machine()}",
    console=not WINDOWS,
    uac_admin=False,  # Least privilege: never auto-elevate on launch
    icon=str(make_icon.write(ROOT / "src/tarcac/data/icons/logo.svg", Path(workpath) / "tarcac.ico"))
    if WINDOWS
    else None,
    upx=False,
)
