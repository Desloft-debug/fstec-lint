"""Encrypted envelope and key controls that do not require SQLite serialization."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from fstec_lint import history_crypto as crypto


def test_key_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = tmp_path / "snapshot.key"
    monkeypatch.delenv(crypto.KEY_ENV, raising=False)
    assert crypto.key_path() is None
    monkeypatch.setenv(crypto.KEY_ENV, "")
    with pytest.raises(crypto.HistoryError, match="без пути"):
        crypto.key_path()
    monkeypatch.setenv(crypto.KEY_ENV, str(key))
    assert crypto.key_path() == key
    with pytest.raises(crypto.HistoryError, match="обычный файл"):
        crypto.load_key(key)
    crypto.init_key(key)
    original = crypto.load_key(key)
    assert len(original) == crypto.KEY_BYTES
    with pytest.raises(crypto.HistoryError, match="уже существует"):
        crypto.init_key(key)
    assert key.read_bytes() == original
    if os.name == "posix":
        key.chmod(0o644)
        with pytest.raises(crypto.HistoryError, match="доступен"):
            crypto.load_key(key)
        key.chmod(0o600)
    key.write_bytes(b"short")
    with pytest.raises(crypto.HistoryError, match="32 байт"):
        crypto.load_key(key)


def test_envelope_checks_authentication_before_passing_bytes(tmp_path: Path) -> None:
    key = os.urandom(crypto.KEY_BYTES)
    path = tmp_path / "history.fsth"

    class Snapshot:
        def __init__(self):
            self.bytes_written = b"sample database serialization"
            self.result = None

        def execute(self, query):
            return db.execute(query)

        def serialize(self):
            return self.bytes_written

        def deserialize(self, value):
            self.result = value

    db = sqlite3.connect(":memory:")
    try:
        snapshot = Snapshot()
        crypto.save_snapshot(snapshot, path, key)
        assert path.read_bytes().startswith(crypto.MAGIC)
        assert snapshot.bytes_written not in path.read_bytes()
        with pytest.raises(crypto.HistoryError, match="целостность"):
            crypto.open_snapshot(snapshot, path, os.urandom(crypto.KEY_BYTES))
        assert snapshot.result is None
        crypto.open_snapshot(snapshot, path, key)
        assert snapshot.result == snapshot.bytes_written
        path.write_bytes(crypto.MAGIC)
        with pytest.raises(crypto.HistoryError, match="повреждённый файл"):
            crypto.open_snapshot(snapshot, path, key)
        path.write_bytes(b"unsupported format")
        with pytest.raises(crypto.HistoryError, match="формате FSTH"):
            crypto.open_snapshot(snapshot, path, key)
    finally:
        db.close()


def test_writer_lock_releases_after_error(tmp_path: Path) -> None:
    path = tmp_path / "history.fsth"
    with pytest.raises(RuntimeError, match="writer aborted"):
        with crypto.writer_lock(path):
            with pytest.raises(crypto.HistoryError, match="занят"):
                with crypto.writer_lock(path):
                    pytest.fail("second writer acquired lock")
            raise RuntimeError("writer aborted")
    assert not path.with_suffix(".fsth.lock").exists()
