from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path

from .base import BoundedReader

# Оператор heredoc, но не here-string '<<<': в 'grep x <<<"payload"'
# начала heredoc нет, а тег там всё равно вычитывался.
_HEREDOC_RE = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")

# Docker принимает heredoc только у этих инструкций.
HEREDOC_INSTRUCTIONS = frozenset({"RUN", "COPY", "ADD"})


class DockerInstructions(list[dict]):
    def __init__(self) -> None:
        super().__init__()
        self.comment_offsets: dict[int, int] = {}


def _heredoc_body(
    lines: list[str], tags: dict[str, list[int]], index: int, buffer: str
) -> tuple[list[str], int]:
    """Locate terminators before copying any body. Failed lookaheads do not rescan."""
    cursor = index
    spans: list[tuple[int, int]] = []
    for match in _HEREDOC_RE.finditer(buffer):
        positions = tags.get(match.group(2), [])
        offset = bisect_left(positions, cursor)
        if offset >= len(positions):
            return [], index
        end = positions[offset]
        spans.append((cursor, end))
        cursor = end + 1
    return [lines[i].strip() for start, end in spans for i in range(start, end)], cursor


def parse_dockerfile(path: Path, scan_root: Path | None = None) -> DockerInstructions:
    """Разбирает Dockerfile в список {instruction, args, line}.

    Тело heredoc приклеивается к args, а не разбирается как отдельные
    инструкции: иначе 'apt-get' из тела станет директивой APT-GET, а USER
    внутри heredoc — несуществующим переключением пользователя.
    """
    instructions = DockerInstructions()
    lines = BoundedReader(scan_root or path.parent).read(path).splitlines()

    tags: dict[str, list[int]] = defaultdict(list)
    tag_pattern = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    for number, line in enumerate(lines):
        candidate = line.strip()
        if tag_pattern.fullmatch(candidate):
            tags[candidate].append(number)

    escape = "\\"
    directives_open = True
    seen_escape = False
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        index += 1
        if not stripped:
            directives_open = False
            continue
        if stripped.startswith("#"):
            instructions.comment_offsets[index] = lines[index - 1].index("#")
            if directives_open:
                directive = re.fullmatch(
                    r"#\s*(syntax|escape|check)\s*=\s*(.*?)\s*", stripped, re.IGNORECASE
                )
                if directive is None:
                    directives_open = False
                elif directive.group(1).lower() == "escape":
                    value = directive.group(2)
                    if seen_escape or value not in ("\\", "`"):
                        raise ValueError("invalid Dockerfile escape directive")
                    escape = value
                    seen_escape = True
            continue
        directives_open = False

        start_line = index
        # BuildKit strips leading whitespace only on the first physical line.
        # Continuation removes the escape and trailing spaces, but never inserts
        # a space or discards the next line's indentation (cu + rl means curl).
        continuation = re.compile(
            r"(?<!" + re.escape(escape) + r")" + re.escape(escape) + r"[ \t]*$"
        )
        buffer = lines[index - 1].lstrip()
        match = continuation.search(buffer)
        continued = match is not None
        if match is not None:
            buffer = buffer[: match.start()]
        chunks = [buffer]
        while continued and index < len(lines):
            following = lines[index]
            index += 1
            if following.lstrip().startswith("#"):
                instructions.comment_offsets[index] = following.index("#")
                continue
            if not following.strip():
                continue
            match = continuation.search(following)
            continued = match is not None
            if match is not None:
                following = following[: match.start()]
            chunks.append(following)

        buffer = "".join(chunks)
        parts = buffer.split(None, 1)
        if not parts:
            raise ValueError("invalid Dockerfile continuation")
        instruction = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""

        if instruction in HEREDOC_INSTRUCTIONS:
            body, index = _heredoc_body(lines, tags, index, buffer)
            if body:
                args = "\n".join([args, *body])

        instructions.append({"instruction": instruction, "args": args, "line": start_line})

    return instructions
