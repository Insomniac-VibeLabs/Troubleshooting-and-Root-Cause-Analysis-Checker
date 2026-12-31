#!/bin/bash
# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

# Smoke-test the single-file Linux executable in an isolated temporary folder.
set -euo pipefail

PROGRAM="$(realpath "$1")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp "$PROGRAM" "$WORK/TARCAC"
chmod +x "$WORK/TARCAC"

"$WORK/TARCAC" --version
"$WORK/TARCAC" selftest

cat > "$WORK/sample.log" << 'EOF'
2026-12-31T10:00:01Z ERROR kernel: Out of memory: Killed process 999 (app)
2026-12-31T10:00:02Z ERROR nginx: 502 Bad Gateway
EOF

"$WORK/TARCAC" analyze "$WORK/sample.log" --out "$WORK/report.md"
grep -q "SYS-OOM" "$WORK/report.md"
echo "Linux portable smoke test passed."
