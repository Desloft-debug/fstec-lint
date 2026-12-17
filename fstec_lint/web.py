"""Локальная оболочка для движка проверки и существующих отчётов."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sys
import webbrowser
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path, PureWindowsPath
from threading import Lock
from typing import Any

from . import __version__
from .engine import (
    RulesError,
    ScanResult,
    filter_by_uz,
    filter_rules,
    load_rules,
    scan,
    unknown_patterns,
)
from .menu import _path, _PathInputError
from .models import Rule
from .parsers.compose_merge import MAX_OVERLAY_FILES, local_compose_path
from .reporters import docx, html, json_reporter, passport, rules_catalog, sarif, text
from .reporters._evidence import notes as evidence_notes

_MAX_REQUEST = 32_768
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
_FORMATS = {
    "html": ("html", "text/html"),
    "text": ("txt", "text/plain"),
    "json": ("json", "application/json"),
    "json-context": ("json", "application/json"),
    "sarif": ("sarif", "application/sarif+json"),
    "passport": ("txt", "text/plain"),
    "docx": ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
}


class RequestError(ValueError):
    """Ошибка ввода без отражения локальных данных."""


@dataclass(frozen=True)
class Run:
    id: str
    name: str
    report: ScanResult
    rules: list[Rule]

    def payload(self) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(json_reporter.render(self.report))
        return {
            "id": self.id,
            "name": self.name,
            "rule_count": len(self.rules),
            "evidence_notes": evidence_notes(item.rule.id for item in self.report.findings),
            **result,
        }

    def export(self, format_name: str) -> tuple[bytes, str, str]:
        if format_name not in _FORMATS:
            raise RequestError("Выберите формат отчёта.")
        suffix, content_type = _FORMATS[format_name]
        result = self.report
        rendered: str
        if format_name == "docx":
            return docx.render(result, self.name, len(self.rules)), content_type, "report.docx"
        if format_name == "html":
            rendered = html.render(result, f"fstec-lint report — {self.name}")
        elif format_name == "json":
            rendered = json_reporter.render(result.findings)
        elif format_name == "json-context":
            rendered = json_reporter.render(result, active_rules=self.rules)
        elif format_name == "sarif":
            rendered = sarif.render(result)
        elif format_name == "passport":
            rendered = passport.render(result)
        else:
            rendered = text.render(result)
        name = {"json-context": "report-context", "passport": "passports"}.get(
            format_name, "report"
        )
        charset = "; charset=utf-8" if content_type.startswith("text/") else ""
        return (rendered + "\n").encode(), content_type + charset, f"{name}.{suffix}"


def _label(file: str, scope: Path) -> str:
    try:
        return Path(file).absolute().relative_to(scope).as_posix()
    except ValueError:
        return "(вне выбранного каталога)"


def _value(query: dict[str, Any], key: str, max_chars: int = 4096) -> str:
    value = query.get(key, "")
    if not isinstance(value, str) or len(value) > max_chars or "\0" in value:
        raise RequestError("Некорректное значение параметра проверки.")
    return value.strip()


def _flag(query: dict[str, Any], key: str, default: bool) -> bool:
    value = query.get(key, default)
    if not isinstance(value, bool):
        raise RequestError("Некорректное значение параметра проверки.")
    return value


def _tokens(value: str) -> list[str]:
    return [token.strip() for token in re.split(r"[,\n]", value) if token.strip()]


def _run_scan(query: dict[str, Any], all_rules: list[Rule]) -> Run:
    try:
        path = _path(_value(query, "path"))
        if path is None or not (path.is_file() or path.is_dir()):
            raise RequestError("Укажите существующий локальный файл или каталог.")
        root = path.resolve(strict=True)
    except _PathInputError as exc:
        raise RequestError(str(exc).capitalize() + ".") from None
    except (OSError, RuntimeError):
        raise RequestError("Не удалось открыть путь. Проверьте права доступа.") from None

    select = _tokens(_value(query, "select"))
    ignore = _tokens(_value(query, "ignore"))
    if unknown_patterns(all_rules, select + ignore):
        raise RequestError("Проверьте коды и шаблоны правил в параметрах.")
    uz_raw = _value(query, "uz", 1)
    gis = _value(query, "gis", 1)
    if uz_raw not in ("", "1", "2", "3", "4") or gis not in ("", "1", "2", "3"):
        raise RequestError("Выберите уровень защищённости или класс из списка.")
    uz = int(uz_raw) if uz_raw else None
    active = filter_by_uz(filter_rules(all_rules, select, ignore), uz)
    if not active:
        raise RequestError("С такими фильтрами нет ни одного активного правила.")

    compose: list[Path] = []
    layered = [item.strip() for item in _value(query, "compose").splitlines() if item.strip()]
    if len(layered) > MAX_OVERLAY_FILES:
        raise RequestError(f"Укажите не более {MAX_OVERLAY_FILES} слоёв Compose.")
    for item in layered:
        try:
            raw = item.strip('"')
            windows = PureWindowsPath(raw)
            if not root.is_dir() or (
                os.name == "nt"
                and any(
                    ":" in part or PureWindowsPath(part).is_reserved()
                    for part in windows.parts[int(bool(windows.anchor)) :]
                )
            ):
                raise ValueError
            candidate = local_compose_path(Path(raw), root)
        except (OSError, RuntimeError, ValueError):
            raise RequestError(
                "Укажите существующие Compose-файлы внутри каталога проекта."
            ) from None
        compose.append(candidate)
    if compose and not any(rule.target == "compose" for rule in active):
        raise RequestError("Для проверки слоёв Compose включите правила Compose.")

    result = scan(
        root,
        select=select,
        ignore=ignore,
        uz=uz,
        exclude=_tokens(_value(query, "exclude")),
        production_only=_flag(query, "production", False),
        inline_exceptions=_flag(query, "inline", False),
        strict_scope=_flag(query, "strict", True),
        record_coverage=True,
        compose_files=compose,
    )
    scope = root.parent if root.is_file() else root
    report = replace(
        result,
        findings=[replace(item, file=_label(item.file, scope)) for item in result.findings],
        errors=[replace(item, file=_label(item.file, scope)) for item in result.errors],
        declared_gis_class=f"К{gis}" if gis else None,
    )
    return Run(secrets.token_hex(8), root.name or "Корневой каталог", report, active)


class LocalServer(ThreadingHTTPServer):
    def __init__(self, port: int = 0) -> None:
        self.rules = load_rules()
        self.catalog = rules_catalog.render_json(self.rules).encode()
        self.token = secrets.token_urlsafe(32)
        self.lock = Lock()
        self.run: Run | None = None
        self.assets = {
            key: (
                files("fstec_lint").joinpath("web_assets").joinpath(name).read_bytes(),
                content_type,
            )
            for key, (name, content_type) in _ASSETS.items()
        }
        super().__init__(("127.0.0.1", port), Handler)

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.server_port}"

    @property
    def origin(self) -> str:
        return f"http://{self.host}"

    @property
    def launch_url(self) -> str:
        return f"{self.origin}/#key={self.token}"


class Handler(BaseHTTPRequestHandler):
    server: LocalServer

    def setup(self) -> None:
        self.request.settimeout(12)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, content_type: str, name: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        if name:
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionError, TimeoutError):
            pass

    def _json(self, status: int, data: dict[str, Any]) -> None:
        self._send(status, json.dumps(data, ensure_ascii=True).encode(), "application/json")

    def _host_ok(self) -> bool:
        return self.headers.get_all("Host") == [self.server.host]

    def do_GET(self) -> None:
        if not self._host_ok():
            self._json(403, {"message": "Недопустимый адрес."})
            return
        asset = self.server.assets.get(self.path)
        if asset is None:
            self._json(404, {"message": "Страница не найдена."})
            return
        self._send(200, *asset)

    def _authorized(self) -> bool:
        key = self.headers.get_all("X-Fstec-Key") or []
        origin = self.headers.get_all("Origin") or []
        same_origin = origin == [self.server.origin] or (
            not origin and self.headers.get_all("Sec-Fetch-Site") == ["same-origin"]
        )
        return (
            self._host_ok()
            and same_origin
            and len(key) == 1
            and key[0].isascii()
            and hmac.compare_digest(key[0], self.server.token)
        )

    def _body(self) -> dict[str, Any]:
        lengths = self.headers.get_all("Content-Length") or []
        if (
            self.headers.get_content_type() != "application/json"
            or self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
            or not 0 < int(lengths[0]) <= _MAX_REQUEST
        ):
            raise RequestError("Некорректный размер или тип запроса.")
        try:
            data = json.loads(self.rfile.read(int(lengths[0])))
        except (UnicodeError, ValueError, RecursionError, TimeoutError):
            raise RequestError("Не удалось прочитать запрос.") from None
        if not isinstance(data, dict):
            raise RequestError("Некорректный запрос.")
        return data

    def do_POST(self) -> None:
        if not self._authorized():
            self._json(403, {"message": "Откройте ссылку, выданную командой fstec-lint web."})
            return
        if self.path not in ("/api/scan", "/api/state", "/api/export", "/api/rules"):
            self._json(404, {"message": "Действие не найдено."})
            return
        try:
            self._dispatch(self._body())
        except RequestError as exc:
            self._json(400, {"message": str(exc)})
        except (OSError, RuntimeError, RulesError, UnicodeError):
            self._json(500, {"message": "Операция не завершилась. Проверьте путь и права доступа."})

    def _dispatch(self, query: dict[str, Any]) -> None:
        if self.path == "/api/rules":
            self._send(200, self.server.catalog, "application/json")
        elif self.path == "/api/state":
            run = self.server.run
            self._json(200, {"version": __version__, "run": run.payload() if run else None})
        elif self.path == "/api/export":
            run = self.server.run
            if run is None or query.get("id") != run.id:
                self._json(409, {"message": "Результат изменился. Обновите вкладку."})
                return
            self._send(200, *run.export(_value(query, "format", 20)))
        elif not self.server.lock.acquire(blocking=False):
            self._json(409, {"message": "Проверка уже выполняется."})
        else:
            try:
                run = _run_scan(query, self.server.rules)
                self.server.run = run
                self._json(200, run.payload())
            finally:
                self.server.lock.release()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="fstec-lint web", description="Локальный интерфейс.")
    parser.add_argument("--no-browser", action="store_true", help="только показать ссылку")
    args = parser.parse_args(argv)
    try:
        with LocalServer() as server:
            print(f"Откройте в браузере: {server.launch_url}\nОстановить: Ctrl+C.", flush=True)
            if not args.no_browser:
                try:
                    webbrowser.open(server.launch_url)
                except webbrowser.Error:
                    pass
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError:
        print("fstec-lint: не удалось запустить локальный интерфейс.", file=sys.stderr)
        return 2
    return 0
