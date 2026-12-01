"""Навигация в интерактивном терминале без дополнительных зависимостей."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TextIO

from .menu_view import Tone, View

KeyReader = Callable[[], str]
_ARROW_WAIT = 0.12


def _windows_key(getwch: KeyReader) -> str:
    char = getwch()
    if char in ("\x00", "\xe0"):
        return {"H": "up", "P": "down"}.get(getwch(), "")
    return _plain_key(char)


def _plain_key(char: str) -> str:
    if char == "\x03":
        raise KeyboardInterrupt
    return {"\r": "enter", "\n": "enter", "\x1b": "back", "\x04": "back", "": "back"}.get(
        char, char if char in ("1", "2", "3", "4") else ""
    )


def _posix_key(fd: int) -> str:
    from select import select

    def read() -> bytes:
        return os.read(fd, 1)

    first = read()
    if first != b"\x1b":
        return _plain_key(first.decode("ascii", errors="replace"))
    if not select([fd], [], [], _ARROW_WAIT)[0]:
        return "back"
    if read() not in (b"[", b"O"):
        return ""
    for _ in range(12):
        if not select([fd], [], [], _ARROW_WAIT)[0]:
            return ""
        part = read()
        if not part:
            return "back"
        if 0x40 <= part[0] <= 0x7E:
            return {b"A": "up", b"B": "down"}.get(part, "")
    return ""


@contextmanager
def _keyboard(stdin: TextIO, stdout: TextIO) -> Iterator[KeyReader | None]:
    if (
        stdin is not sys.stdin
        or stdout is not sys.stdout
        or os.environ.get("TERM") == "dumb"
        or shutil.get_terminal_size().columns < 48
    ):
        yield None
        return
    if sys.platform == "win32":
        import msvcrt

        yield lambda: _windows_key(msvcrt.getwch)
        return
    import termios
    import tty

    try:
        fd = stdin.fileno()
        settings = termios.tcgetattr(fd)
    except (OSError, termios.error, ValueError):
        yield None
        return
    try:
        tty.setcbreak(fd, termios.TCSANOW)
    except (OSError, termios.error, ValueError):
        yield None
        return
    try:
        yield lambda: _posix_key(fd)
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, settings)


def choose(
    stdin: TextIO,
    stdout: TextIO,
    options: tuple[str, ...],
    *,
    intro: str = "",
    view: View | None = None,
    back: str = "выход",
    initial: int = 0,
) -> int | None:
    """Возвращает индекс, -1 при выходе и None без поддержки навигации."""
    with _keyboard(stdin, stdout) as read:
        if read is None:
            return None
        if intro:
            print(f"\n{intro}\n", file=stdout)
        legend = f"↑/↓ или цифры: выбор  ·  Enter: открыть  ·  Esc: {back}"
        if view is not None and view.interactive:
            rows: list[tuple[str, Tone]] = [
                (f"{i}   {label}", "text") for i, label in enumerate(options, 1)
            ]
            print(view.panel("Действия", rows), file=stdout)
            print(*view.row(legend, "line"), sep="\n", file=stdout)
        else:
            print(f"Действия (↑/↓, Enter; Esc — {back}):", file=stdout)
            for i, label in enumerate(options, 1):
                print(f"  {i}. {label}", file=stdout)
        selected = initial
        width = max(map(len, options))
        while True:
            label = f"Выбрано: {options[selected]:<{width}}"
            if view is not None and view.interactive:
                label = view.paint(f"  {selected + 1}  {label}  ", "header")
            print(
                f"\r{label}",
                end="",
                file=stdout,
                flush=True,
            )
            try:
                key = read()
            except (EOFError, KeyboardInterrupt):
                key = "back"
            if key in ("enter", "back"):
                print(file=stdout)
                return selected if key == "enter" else -1
            if key.isascii() and key.isdigit() and 1 <= int(key) <= len(options):
                selected = int(key) - 1
            elif key == "up":
                selected = (selected - 1) % len(options)
            elif key == "down":
                selected = (selected + 1) % len(options)
