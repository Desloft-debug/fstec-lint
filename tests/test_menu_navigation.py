from __future__ import annotations

import os
from contextlib import nullcontext
from io import StringIO
from pathlib import Path

import pytest

from fstec_lint import menu_keys
from fstec_lint.engine import ScanError, ScanResult
from fstec_lint.menu import run_menu
from fstec_lint.models import Finding, Rule, Severity


class Terminal(StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("keys", "expected"),
    [
        (("up", "enter"), 2),
        (("down", "down", "down", "enter"), 0),
        (("noise", "2", "enter"), 1),
        (("4", "enter"), 0),
        (("back",), -1),
    ],
)
def test_choose_decodes_navigation(
    monkeypatch: pytest.MonkeyPatch, keys: tuple[str, ...], expected: int
) -> None:
    monkeypatch.setattr(menu_keys, "_keyboard", lambda *_: nullcontext(iter(keys).__next__))
    out = Terminal()
    assert menu_keys.choose(Terminal(), out, ("Открыть", "Сохранить", "Выйти")) == expected
    assert "Esc" in out.getvalue()


@pytest.mark.parametrize(
    ("keys", "expected"),
    [(("\xe0", "H"), "up"), (("\x00", "P"), "down"), (("\r",), "enter"), (("\x1b",), "back")],
)
def test_windows_uses_native_extended_keys(keys: tuple[str, ...], expected: str) -> None:
    assert menu_keys._windows_key(iter(keys).__next__) == expected


@pytest.mark.skipif(os.name == "nt", reason="Только POSIX")
@pytest.mark.parametrize(
    ("sequence", "expected"),
    [(b"\x1b[A", "up"), (b"\x1bOB", "down"), (b"\x1b[1;2A", "up"), (b"\x1b[C", "")],
)
def test_posix_key_sequence(sequence: bytes, expected: str) -> None:
    rd, wr = os.pipe()
    try:
        os.write(wr, sequence)
        assert menu_keys._posix_key(rd) == expected
    finally:
        os.close(rd)
        os.close(wr)


def test_summary_details_and_save_share_one_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    highs = Rule("C000", "Подробный заголовок", Severity.HIGH, "УПД.1", "", "", "", "compose")
    lows = Rule("C001", "Примечание", Severity.LOW, "", "", "", "", "compose")
    findings = [
        Finding(lows, str(tmp_path / "low.yaml"), "test", "note"),
        Finding(highs, str(tmp_path / "high.yaml"), "test", "fact", line=5),
    ]
    calls = 0
    errors = [ScanError(str(tmp_path / "bad.yaml"), "no-print-secret")]

    def scan_once(root: Path) -> ScanResult:
        nonlocal calls
        assert root == tmp_path
        calls += 1
        return ScanResult(findings=findings, errors=errors, files_checked=3)

    phases = iter(("enter", "down", "enter"))
    monkeypatch.setattr(menu_keys, "_keyboard", lambda *_: nullcontext(phases.__next__))
    out = Terminal()
    destination = tmp_path / "локальный отчёт.txt"
    assert run_menu(scan_once, stdin=Terminal(f"{tmp_path}\n{destination}\n"), stdout=out) == 1
    assert calls == 1
    printed = out.getvalue()
    assert printed.index("[HIGH] high.yaml: 1") < printed.index("[LOW] low.yaml: 1")
    assert "Проверка неполная" in printed and "bad.yaml" in printed
    assert "no-print-secret" not in printed and str(tmp_path) not in printed
    assert "high.yaml:5" in destination.read_text(encoding="utf-8")


def test_summary_exit_does_not_show_cards_or_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = Rule("C000", "Только в карточке", Severity.HIGH, "УПД.1", "", "", "", "compose")
    result = ScanResult(
        findings=[Finding(rule, str(tmp_path / "compose.yaml"), "test", "fact")], files_checked=1
    )
    monkeypatch.setattr(menu_keys, "_keyboard", lambda *_: nullcontext(lambda: "back"))
    out = Terminal()
    assert run_menu(lambda _: result, stdin=Terminal(f"{tmp_path}\n"), stdout=out) == 1
    assert "[HIGH] compose.yaml: 1" in out.getvalue()
    assert "Только в карточке" not in out.getvalue()
    assert list(tmp_path.iterdir()) == []
