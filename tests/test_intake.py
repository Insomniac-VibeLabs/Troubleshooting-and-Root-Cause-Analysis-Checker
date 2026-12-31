# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Tests for safe manual file, folder, and archive ingestion (including zip-slip & symlinks)."""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
from pathlib import Path

from tarcac.core.intake import ingest_file, ingest_paths, read_tail_bytes


def test_read_tail_bytes_truncates_large_file(tmp_path: Path) -> None:
    big = tmp_path / "big.log"
    big.write_text("\n".join(f"line {i:06d}" for i in range(500)) + "\n", "utf-8")
    data, total, truncated = read_tail_bytes(big, max_bytes=200)
    assert truncated is True
    assert total == big.stat().st_size
    assert b"line 000499" in data


def test_zip_ingestion_blocks_zip_slip_and_binary(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../evil.log", "2026-12-31T10:00:00Z ERROR traversal\n")
        zf.writestr("/abs/evil.log", "2026-12-31T10:00:00Z ERROR abs\n")
        zf.writestr("app/bin.dat", b"\x00\x01\x02\x03binary")
        zf.writestr("app/service.log", "2026-12-31T10:00:00Z ERROR Connection refused\n")
    logs, gaps = ingest_file(archive)
    assert not gaps
    assert len(logs) == 1
    assert logs[0].source.name == "service.log"
    assert logs[0].source.error_count == 1


def test_tar_gz_and_gzip_ingestion(tmp_path: Path) -> None:
    gz_file = tmp_path / "app.log.gz"
    with gzip.open(gz_file, "wb") as gz:
        gz.write(b"2026-12-31T10:00:00Z ERROR No space left on device\n")
    logs, gaps = ingest_file(gz_file)
    assert not gaps
    assert len(logs) == 1
    assert logs[0].source.name == "app.log"

    tar_path = tmp_path / "logs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        payload = b"2026-12-31T10:01:00Z ERROR Permission denied\n"
        info = tarfile.TarInfo(name="nginx/error.log")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        bad = tarfile.TarInfo(name="../escape.log")
        bad.size = len(payload)
        tf.addfile(bad, io.BytesIO(payload))
    t_logs, t_gaps = ingest_file(tar_path)
    assert not t_gaps
    assert len(t_logs) == 1
    assert t_logs[0].source.name == "error.log"


def test_symlink_is_skipped_with_access_gap(tmp_path: Path) -> None:
    real = tmp_path / "real.log"
    real.write_text("2026-12-31T10:00:00Z INFO hello\n", "utf-8")
    link = tmp_path / "link.log"
    link.symlink_to(real)
    logs, gaps = ingest_file(link)
    assert not logs
    assert len(gaps) == 1
    assert "symbolic link" in gaps[0].reason.lower()


def test_ingest_folder_and_missing_path(tmp_path: Path) -> None:
    sub = tmp_path / "myservice"
    sub.mkdir()
    (sub / "err.log").write_text("2026-12-31T10:00:00Z ERROR DNS timed out\n", "utf-8")
    logs, gaps = ingest_paths([tmp_path, tmp_path / "does-not-exist.log"])
    assert len(logs) == 1
    assert len(gaps) == 1
