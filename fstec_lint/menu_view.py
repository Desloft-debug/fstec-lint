"""Оформление интерактивной консоли."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal, TextIO
from unicodedata import combining, east_asian_width

Theme = Literal["auto", "light", "dark", "plain"]
Tone = Literal["header", "line", "good", "warn", "bad", "text"]

THEMES: tuple[Theme, ...] = ("auto", "light", "dark", "plain")
NAMES = {"auto": "Авто", "light": "Светлая", "dark": "Тёмная", "plain": "Без цвета"}

_PALETTES: dict[str, dict[Tone, str]] = {
    "dark": {
        "header": "1;97;44",
        "line": "94;40",
        "good": "92;40",
        "warn": "93;40",
        "bad": "91;40",
        "text": "97;40",
    },
    "light": {
        "header": "1;97;44",
        "line": "34;107",
        "good": "32;107",
        "warn": "30;103",
        "bad": "31;107",
        "text": "30;107",
    },
    "auto": {
        "header": "1;97;44",
        "line": "39;49",
        "good": "1;39;49",
        "warn": "1;39;49",
        "bad": "1;39;49",
        "text": "39;49",
    },
}


_EXTENDED: dict[str, dict[Tone, tuple[int, int]]] = {
    "dark": {
        "header": (231, 24),
        "line": (117, 235),
        "good": (120, 235),
        "warn": (223, 58),
        "bad": (217, 235),
        "text": (253, 235),
    },
    "light": {
        "header": (231, 25),
        "line": (24, 255),
        "good": (22, 255),
        "warn": (58, 230),
        "bad": (88, 255),
        "text": (235, 255),
    },
}


@contextmanager
def console_mode(stdout: TextIO) -> Iterator[bool]:
    if stdout is not sys.stdout or not stdout.isatty():
        yield False
        return
    if os.environ.get("TERM") == "dumb":
        yield False
        return
    if sys.platform != "win32":
        yield bool(os.environ.get("TERM"))
        return

    import ctypes
    import msvcrt
    from ctypes import wintypes

    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_mode = kernel.GetConsoleMode
        get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        get_mode.restype = wintypes.BOOL
        set_mode = kernel.SetConsoleMode
        set_mode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        set_mode.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(stdout.fileno())
        mode = wintypes.DWORD()
        enabled = bool(get_mode(handle, ctypes.byref(mode)) and set_mode(handle, mode.value | 5))
    except (AttributeError, OSError, ValueError):
        yield False
        return
    try:
        yield enabled
    finally:
        if enabled:
            set_mode(handle, mode.value)


def _cells(char: str) -> int:
    if combining(char):
        return 0
    return 2 if east_asian_width(char) in ("W", "F") else 1


def _wrap(line: str, width: int) -> Iterator[tuple[str, int]]:
    if not line:
        yield "", 0
        return
    while line:
        used = 0
        end = 0
        space = 0
        space_width = 0
        for i, char in enumerate(line):
            size = _cells(char)
            if used + size > width:
                break
            if char == " " and used > 0 and line[i - 1] != " ":
                space, space_width = i, used
            used += size
            end = i + 1
        if end == len(line):
            yield line, used
            break
        if space > 0:
            yield line[:space], space_width
            line = line[space + 1 :].lstrip(" ")
        else:
            yield line[:end], used
            line = line[end:]


@dataclass(frozen=True)
class View:
    theme: Theme = "auto"
    interactive: bool = False

    def paint(self, line: str, tone: Tone) -> str:
        if not self.interactive or self.theme == "plain" or "NO_COLOR" in os.environ:
            return line
        theme = self.theme
        if theme == "auto":
            background = os.environ.get("COLORFGBG", "").rsplit(";", 1)[-1]
            if background in {"0", "4", "8"}:
                theme = "dark"
            elif background in {"7", "15"}:
                theme = "light"
        term = os.environ.get("TERM", "")
        if theme in _EXTENDED and (sys.platform == "win32" or "256color" in term):
            fg, bg = _EXTENDED[theme][tone]
            bold = "1;" if tone == "header" else ""
            return f"\x1b[{bold}38;5;{fg};48;5;{bg}m{line}\x1b[0m"
        return f"\x1b[{_PALETTES[theme][tone]}m{line}\x1b[0m"

    @property
    def width(self) -> int:
        return min(92, max(20, shutil.get_terminal_size().columns - 1))

    @property
    def page_height(self) -> int:
        return min(20, max(5, shutil.get_terminal_size().lines - 12))

    def row(self, line: str, tone: Tone = "text") -> list[str]:
        width = self.width
        return [
            self.paint("  " + part + " " * (width - 2 - size), tone)
            for part, size in _wrap(line, width - 4)
        ]

    def panel(self, title: str, rows: list[tuple[str, Tone]]) -> str:
        parts = self.row(title, "header")
        for line, tone in rows:
            parts.extend(self.row(line, tone))
        return "\n".join(parts)

    def page_rows(self, items: list[tuple[str, Tone]]) -> list[str]:
        rows: list[str] = []
        for line, tone in items:
            rows.extend(self.row(line, tone))
        return rows
