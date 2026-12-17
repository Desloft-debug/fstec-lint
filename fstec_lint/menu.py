"""Русскоязычный локальный режим: один прогон и необязательное сохранение."""

from __future__ import annotations

import os
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, TextIO

from .menu_keys import choose
from .menu_view import NAMES, THEMES, Theme, Tone, View, console_mode
from .models import Severity
from .output import visible, write_report
from .reporters._common import LIMITATIONS
from .reporters._evidence import notes as evidence_notes

if TYPE_CHECKING:
    from .engine import ScanResult

_LABELS = {
    Severity.CRITICAL: "критических",
    Severity.HIGH: "высоких",
    Severity.MEDIUM: "средних",
    Severity.LOW: "низких",
}


class _PathInputError(ValueError):
    pass


def _prompt(stdin: TextIO, stdout: TextIO, label: str) -> str:
    print(label, end="", file=stdout, flush=True)
    line = stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def _path(value: str) -> Path | None:
    value = value.strip()
    if len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0]:
        value = value[1:-1]
    if not value:
        return None
    windows_path = PureWindowsPath(value)
    if windows_path.drive.startswith("\\\\") or value.startswith(("\\\\", "//")):
        raise _PathInputError(
            "укажите локальный путь, сетевые пути и пути устройств не поддерживаются"
        )
    if os.name != "nt" and windows_path.drive:
        raise _PathInputError("путь с буквой диска Windows нужно открыть на Windows")
    if os.name == "nt" and any(
        ":" in part or PureWindowsPath(part).is_reserved()
        for part in windows_path.parts[int(bool(windows_path.anchor)) :]
    ):
        raise _PathInputError("путь к устройству или потоку файла не поддерживается")
    return Path(value).expanduser().absolute()


def _file_label(filename: str, base: Path) -> str:
    path = Path(filename)
    try:
        relative = path.absolute().relative_to(base)
        if ".." not in relative.parts:
            return visible(relative.as_posix())
    except ValueError:
        pass
    return "(вне выбранного каталога)"


def _summary_lines(result: ScanResult) -> list[str]:
    lines = ["fstec-lint: локальная статическая проверка"]
    if result.files_checked == 0 and not result.errors:
        lines.append("Поддерживаемые файлы конфигурации не найдены; проверить было нечего.")
    elif result.errors:
        lines.append(f"Проверка неполная: пропуски или ошибки обработки ({len(result.errors)}).")
    else:
        lines.append("Проверка завершена без зарегистрированных ошибок.")

    lines.append(f"Файлов передано на проверку: {result.files_checked}.")
    counts = Counter(finding.rule.severity for finding in result.findings)
    summary = ", ".join(f"{label}: {counts[severity]}" for severity, label in _LABELS.items())
    lines.append(f"Находок: {len(result.findings)} ({summary}).")
    if result.suppressed:
        lines.append(f"Подавлено комментариями в конфигурациях: {result.suppressed}.")

    return lines


def _ranked_files(result: ScanResult, base: Path) -> list[tuple[str, Counter[Severity]]]:
    per_file: dict[str, Counter[Severity]] = {}
    for finding in result.findings:
        name = _file_label(finding.file, base)
        per_file.setdefault(name, Counter())[finding.rule.severity] += 1
    return sorted(
        per_file.items(),
        key=lambda item: (-max(item[1]), -item[1].total(), item[0]),
    )


def _summary(result: ScanResult, *, base: Path) -> str:
    lines = _summary_lines(result)
    ranked = _ranked_files(result, base)
    if ranked:
        lines.append("Файлы с находками (сначала самые серьёзные):")
        for name, counts in ranked[:8]:
            lines.append(f"  [{max(counts).name}] {name}: {counts.total()}")
        if len(ranked) > 8:
            lines.append(f"  Ещё файлов: {len(ranked) - 8}. Полный список в подробностях.")
    if result.errors:
        labels = sorted({_file_label(error.file, base) for error in result.errors})
        lines.append(f"Не удалось полностью проверить файлов: {len(labels)}.")
        lines.extend(f"  {name}" for name in labels[:5])
        if len(labels) > 5:
            lines.append("  Полный список в подробностях.")
    lines.append(LIMITATIONS)
    return "\n".join(lines)


def _report(result: ScanResult, *, base: Path) -> str:
    lines = _summary_lines(result)
    for finding in result.findings:
        name = _file_label(finding.file, base)
        loc = name if finding.line is None else f"{name}:{finding.line}"
        lines.extend(
            [
                f"\n[{finding.rule.severity.name}] {visible(finding.rule.id)} "
                f"{visible(finding.rule.title)}",
                f"  Файл: {loc}",
                f"  Где: {visible(finding.location)}",
                f"  Факт: {visible(finding.detail)}",
                f"  Мера ФСТЭК: {visible(finding.rule.measure)}",
                f"  Как исправить: {visible(finding.rule.remediation)}",
            ]
        )

    if result.errors:
        lines.append("\nНе удалось полностью проверить:")
        labels = sorted({_file_label(error.file, base) for error in result.errors})
        lines.extend(f"  {label}" for label in labels)
    lines.extend(["", "Что подтвердить вручную:"])
    lines.extend(map(visible, evidence_notes(finding.rule.id for finding in result.findings)))
    lines.extend(["", LIMITATIONS])
    return "\n".join(lines)


def run_menu(
    run_scan: Callable[[Path], ScanResult],
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    theme: Theme = "auto",
) -> int:
    """Прочитать путь без shell, показать результат и предложить локальный отчёт."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    if not stdin.isatty() or not stdout.isatty():
        print(
            "Интерактивный режим требует терминал. Для автоматизации: fstec-lint <путь>.",
            file=stdout,
        )
        return 2

    with console_mode(stdout) as interactive:
        return _run_menu(run_scan, stdin, stdout, View(theme, interactive))


def _run_menu(
    run_scan: Callable[[Path], ScanResult], stdin: TextIO, stdout: TextIO, view: View
) -> int:
    if view.interactive:
        print(
            view.panel(
                "fstec-lint  /  Проверка конфигураций",
                [
                    ("Файл или каталог проекта. Приложение и контейнеры не запускаются.", "text"),
                ],
            ),
            file=stdout,
        )
    else:
        print("fstec-lint: проверка конфигураций без запуска проекта.", file=stdout)
    try:
        root = _path(_prompt(stdin, stdout, "Путь к файлу или папке (Enter — выход): "))
        if root is None:
            return 0
        if not root.exists():
            print("Путь не найден. Укажите существующий файл или папку.", file=stdout)
            return 2
        if root.is_file():
            base = root.parent
        elif root.is_dir():
            base = root
        else:
            print("Укажите обычный файл или папку.", file=stdout)
            return 2
        # Нормализуем основание без раскрытия симлинков; для отчёта допустимы
        # только имена файлов относительно области проверки.
        root = Path(os.path.abspath(root))
        base = Path(os.path.abspath(base))
    except (EOFError, KeyboardInterrupt):
        print("\nПроверка отменена.", file=stdout)
        return 0
    except _PathInputError as exc:
        print(f"Недопустимый путь: {exc}.", file=stdout)
        return 2
    except (OSError, RuntimeError, ValueError):
        print("Не удалось открыть путь.", file=stdout)
        return 2

    try:
        result = run_scan(root)
    except KeyboardInterrupt:
        print("\nПроверка отменена.", file=stdout)
        return 0
    status = 0
    if any(finding.rule.severity >= Severity.HIGH for finding in result.findings):
        status = 1
    elif result.errors or result.files_checked == 0:
        status = 3

    if view.interactive:
        return _navigate(result, base, status, stdin, stdout, view)
    options = ("Показать подробности", "Сохранить отчёт", "Выйти")
    summary = _summary(result, base=base)
    action = choose(stdin, stdout, options, intro=summary)
    if action is None:
        report = _report(result, base=base)
        print(f"\n{report}\n", file=stdout)
        return _save_report(stdin, stdout, report, status)
    while action == 0:
        print(f"\n{_report(result, base=base)}\n", file=stdout)
        action = choose(stdin, stdout, options)
    if action == 1:
        return _save_report(stdin, stdout, _report(result, base=base), status)
    return status


def _dashboard(result: ScanResult, base: Path, view: View) -> str:
    tone: Tone
    if result.errors:
        status, tone = "Проверка неполная", "warn"
    elif not result.files_checked:
        status, tone = "Нет файлов для проверки", "warn"
    elif result.findings:
        status = "Проверка завершена · есть находки"
        tone = "bad" if any(f.rule.severity >= Severity.HIGH for f in result.findings) else "warn"
    else:
        status, tone = "Проверка завершена · находок нет", "good"
    counts = Counter(finding.rule.severity for finding in result.findings)
    rows: list[tuple[str, Tone]] = [
        (status, tone),
        (f"Файлов: {result.files_checked}   ·   Находок: {len(result.findings)}", "text"),
        (
            f"Критические: {counts[Severity.CRITICAL]}   Высокие: {counts[Severity.HIGH]}",
            "bad" if counts[Severity.CRITICAL] + counts[Severity.HIGH] else "text",
        ),
        (f"Средние: {counts[Severity.MEDIUM]}   Низкие: {counts[Severity.LOW]}", "text"),
    ]
    if result.errors:
        rows.append((f"Ошибок обработки: {len(result.errors)}. Список в подробностях.", "warn"))
    ranked = _ranked_files(result, base)
    if ranked:
        rows.append(("", "text"))
        rows.append(("Файлы с наибольшей серьёзностью", "line"))
        for name, levels in ranked[:5]:
            severity = max(levels)
            file_tone: Tone = "bad" if severity >= Severity.HIGH else "text"
            rows.append((f"[{severity.name}] {name}: {levels.total()}", file_tone))
        if len(ranked) > 5:
            rows.append((f"Ещё файлов: {len(ranked) - 5}. Все находки в подробностях.", "text"))
    return view.panel("Результат проверки", rows)


def _details(report: str, stdin: TextIO, stdout: TextIO, view: View) -> None:
    items: list[tuple[str, Tone]] = []
    for line in report.split("\n")[1:]:
        tone: Tone = "text"
        if line.startswith(("[CRITICAL]", "[HIGH]")):
            tone = "bad"
        elif line.startswith(("[MEDIUM]", "Не удалось", "Проверка неполная")):
            tone = "warn"
        elif line.startswith("[LOW]"):
            tone = "line"
        items.append((line, tone))
    rows = view.page_rows(items)
    height = view.page_height
    pages = (len(rows) + height - 1) // height
    page = 0
    while True:
        chunk = "\n".join(rows[page * height : (page + 1) * height])
        header = view.panel(f"Подробности  /  {page + 1} из {pages}", [])
        moves = [("Следующая страница", 1)] if page + 1 < pages else []
        if page:
            moves.append(("Предыдущая страница", -1))
        moves.append(("К результату", 0))
        choice = choose(
            stdin,
            stdout,
            tuple(name for name, _ in moves),
            intro=f"{header}\n{chunk}",
            view=view,
            back="к результату",
        )
        if choice is None:
            print(report, file=stdout)
            return
        if choice < 0 or moves[choice][1] == 0:
            return
        page += moves[choice][1]


def _navigate(
    result: ScanResult,
    base: Path,
    status: int,
    stdin: TextIO,
    stdout: TextIO,
    view: View,
) -> int:
    options = ("Показать подробности", "Сохранить отчёт (.txt)", "Выйти", "Сменить тему")
    report: str | None = None
    dashboard = _dashboard(result, base, view)
    while True:
        action = choose(
            stdin,
            stdout,
            options,
            intro=dashboard,
            view=view,
        )
        if action in (0, 1, None) and report is None:
            report = _report(result, base=base)
        if action == 0 and report is not None:
            _details(report, stdin, stdout, view)
        elif action == 1 and report is not None:
            return _save_report(stdin, stdout, report, status, retry=True)
        elif action is None and report is not None:
            print(f"\n{dashboard}\n{report}\n", file=stdout)
            return _save_report(stdin, stdout, report, status)
        elif action == 3:
            theme = choose(
                stdin,
                stdout,
                tuple(NAMES[item] for item in THEMES),
                intro=view.panel("Оформление", []),
                view=view,
                back="к результату",
                initial=THEMES.index(view.theme),
            )
            if theme is not None and theme >= 0:
                view = View(THEMES[theme], interactive=True)
                dashboard = _dashboard(result, base, view)
        else:
            return status


def _save_report(
    stdin: TextIO, stdout: TextIO, report: str, status: int, *, retry: bool = False
) -> int:
    if os.name == "nt":
        print("Для отчёта выберите папку, доступную только вам.", file=stdout)
    while True:
        try:
            destination = _path(
                _prompt(stdin, stdout, "Путь к новому .txt-файлу (Enter — не сохранять): ")
            )
            if destination is None:
                return status
            if destination.suffix.lower() != ".txt":
                print("Укажите имя файла с расширением .txt.", file=stdout)
            else:
                write_report(destination, (report + "\n").encode("utf-8"), overwrite=False)
                print("Отчёт сохранён локально.", file=stdout)
                return status
        except (EOFError, KeyboardInterrupt):
            print("\nОтчёт не сохранён.", file=stdout)
            return status
        except _PathInputError as exc:
            print(f"Недопустимый путь: {exc}.", file=stdout)
        except FileExistsError:
            print("Файл уже существует. Укажите другое имя.", file=stdout)
        except (OSError, RuntimeError, ValueError):
            print("Не удалось сохранить отчёт. Проверьте папку и права доступа.", file=stdout)
        if not retry:
            return 2
