from __future__ import annotations

import os
import re
from contextlib import nullcontext
from io import StringIO
from pathlib import Path

import pytest

from fstec_lint import menu, menu_keys, menu_view
from fstec_lint.engine import ScanError, ScanResult
from fstec_lint.models import Finding, Rule, Severity


class Terminal(StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def terminal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("COLORFGBG", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("LINES", "24")


def test_explicit_and_automatic_palettes(monkeypatch: pytest.MonkeyPatch) -> None:
    light = menu_view.View("light", True).paint("Текст", "text")
    dark = menu_view.View("dark", True).paint("Текст", "text")
    assert light != dark and light.endswith("\x1b[0m") and dark.endswith("\x1b[0m")
    auto = menu_view.View("auto", True)
    monkeypatch.setenv("COLORFGBG", "15;0")
    assert auto.paint("Текст", "text") == dark
    monkeypatch.setenv("COLORFGBG", "0;15")
    assert auto.paint("Текст", "text") == light
    assert menu_view.View("plain", True).paint("Текст", "text") == "Текст"
    monkeypatch.setenv("NO_COLOR", "")
    assert auto.paint("Текст", "text") == "Текст"


def test_wraps_label_and_path_without_breaking_words_unnecessarily(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("COLUMNS", "30")
    view = menu_view.View("plain", True)
    rows = view.row("Директория: " + "目录" * 17 + ".yaml")
    assert all(sum(menu_view._cells(ch) for ch in row) < 30 for row in rows)
    assert rows[0].strip() == "Директория:"
    assert "".join(r.strip() for r in rows[1:]) == "目录" * 17 + ".yaml"


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (ScanResult(files_checked=1), "Проверка завершена · находок нет"),
        (ScanResult(), "Нет файлов для проверки"),
        (ScanResult(errors=[ScanError("bad.yaml", "секрет")]), "Проверка неполная"),
    ],
)
def test_dashboard_distinguishes_scan_states(
    tmp_path: Path, result: ScanResult, expected: str
) -> None:
    dashboard = menu._dashboard(result, tmp_path, menu_view.View("plain", True))
    assert expected in dashboard
    assert "секрет" not in dashboard


def test_theme_and_details_use_one_scan_and_saved_report_is_plain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(menu, "console_mode", lambda _: nullcontext(True))
    keys = iter(("4", "enter", "2", "enter", "enter", "enter", "back", "2", "enter"))
    monkeypatch.setattr(menu_keys, "_keyboard", lambda *_: nullcontext(keys.__next__))
    rule = Rule("D999", "Правило\x1b[31m", Severity.MEDIUM, "Мера", "", "", "", "dockerfile")
    file = tmp_path / "слияние.yaml"
    result = ScanResult(
        findings=[Finding(rule, str(file), "где", "замечание", line=i) for i in range(16)],
        errors=[ScanError(str(file), "не выводить сообщение парсера")],
        files_checked=1,
    )
    scan_calls: list[Path] = []

    def run(root: Path) -> ScanResult:
        scan_calls.append(root)
        return result

    out = Terminal()
    destination = tmp_path.parent / f"{tmp_path.name} отчёт.txt"
    assert (
        menu.run_menu(run, stdin=Terminal(f"{tmp_path}\n{destination}\n"), stdout=out, theme="dark")
        == 3
    )
    assert scan_calls == [tmp_path]
    content = out.getvalue()
    assert "\x1b[38;5;253;48;5;235m" in content
    assert "\x1b[38;5;235;48;5;255m" in content
    assert re.search("Подробности  /  2 из [0-9]+", content)
    saved = destination.read_text(encoding="utf-8")
    assert "\x1b" not in saved
    assert "слияние.yaml:15" in saved
    assert str(tmp_path) not in saved
    assert "не выводить сообщение" not in saved


def test_non_console_has_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TERM", "dumb")
    with menu_view.console_mode(Terminal()) as enabled:
        assert not enabled


def test_terminal_size_follows_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    view = menu_view.View()
    monkeypatch.setenv("COLUMNS", "320")
    monkeypatch.setenv("LINES", "100")
    assert view.width == 92
    assert view.page_height == 20
    assert os.environ["TERM"] == "xterm-256color"


def test_save_retries_without_overwriting(tmp_path: Path) -> None:
    existing = tmp_path / "занято.txt"
    existing.write_text("старый отчёт", encoding="utf-8")
    dest = tmp_path / "новый.txt"
    out = Terminal()
    assert (
        menu._save_report(
            Terminal(f"{tmp_path / 'отчёт.pdf'}\n{existing}\n{dest}\n"),
            out,
            "Находки",
            1,
            retry=True,
        )
        == 1
    )
    assert "расширением .txt" in out.getvalue()
    assert "уже существует" in out.getvalue()
    assert existing.read_text(encoding="utf-8") == "старый отчёт"
    assert dest.read_text(encoding="utf-8") == "Находки\n"
