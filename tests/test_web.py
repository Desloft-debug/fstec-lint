from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from html.parser import HTMLParser
from http.client import HTTPConnection
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from fstec_lint.web import LocalServer, RequestError, _run_scan


@pytest.fixture
def server() -> Iterator[LocalServer]:
    with LocalServer() as service:
        thread = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield service
        finally:
            service.shutdown()
            thread.join()


def request(
    server: LocalServer, method: str, path: str, data: dict | None = None, **overrides: str
) -> tuple[int, dict[str, str], bytes]:
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
    headers = {
        "Content-Type": "application/json",
        "Origin": server.origin,
        "X-Fstec-Key": server.token,
        **overrides,
    }
    try:
        connection.request(method, path, json.dumps(data or {}), headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_bound_to_loopback_and_serves_fixed_assets(server: LocalServer) -> None:
    assert server.server_address[0] == "127.0.0.1"
    assert "#key=" in server.launch_url
    _, headers, body = request(server, "GET", "/")
    assert b'id="scan-form"' in body
    assert headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert server.token.encode() not in body
    for route in ("/app.css", "/app.js", "/favicon.svg"):
        assert request(server, "GET", route)[0] == 200
    assert request(server, "GET", "/api/state")[0] == 404
    assert request(server, "GET", "/docs/history.md")[0] == 404


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://other.example"},
        {"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        {"Host": "other.example"},
        {"X-Fstec-Key": ""},
    ],
)
def test_requires_own_origin_host_and_session_key(
    server: LocalServer, headers: dict[str, str]
) -> None:
    assert request(server, "POST", "/api/state", **headers)[0] == 403


def test_fetch_metadata_is_only_used_without_origin(server: LocalServer) -> None:
    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
    try:
        conn.request(
            "POST",
            "/api/state",
            "{}",
            {
                "Content-Type": "application/json",
                "X-Fstec-Key": server.token,
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert conn.getresponse().status == 200
    finally:
        conn.close()


@pytest.mark.parametrize(
    "query",
    [
        {"select": "Z999"},
        {"ignore": "*"},
        {"uz": "9"},
        {"path": 7},
        {"path": r"\\server\share"},
        {"strict": "yes"},
        {"compose": "missing.yml"},
    ],
)
def test_invalid_parameters(tmp_path: Path, server: LocalServer, query: dict) -> None:
    with pytest.raises(RequestError):
        _run_scan({"path": str(tmp_path), **query}, server.rules)


def test_successful_empty_incomplete_and_discarded_id(server: LocalServer, tmp_path: Path) -> None:
    assert json.loads(request(server, "POST", "/api/state")[2])["run"] is None
    status, _, body = request(server, "POST", "/api/scan", {"path": str(tmp_path)})
    empty = json.loads(body)
    assert status == 200 and not empty["partial"] and empty["files_checked"] == 0
    broken = tmp_path / "compose.yaml"
    broken.write_text("services: [\n", encoding="utf-8")
    status, _, body = request(server, "POST", "/api/scan", {"path": str(tmp_path)})
    partial = json.loads(body)
    assert status == 200 and partial["partial"]
    assert partial["errors"][0]["file"] == "compose.yaml"
    assert str(tmp_path) not in body.decode()
    assert request(server, "POST", "/api/export", {"format": "html", "id": empty["id"]})[0] == 409
    assert json.loads(request(server, "POST", "/api/state")[2])["run"]["id"] == partial["id"]


class Anchors(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.links: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if key == "id" and value:
                self.ids.add(value)
            if tag == "a" and key == "href" and value and value.startswith("#"):
                self.links.add(value[1:])


def test_project_scope_catalogue_and_all_export_links(server: LocalServer, tmp_path: Path) -> None:
    inside = tmp_path / "Проект с пробелом"
    inside.mkdir()
    rule_file = inside / "Dockerfile"
    rule_file.write_text("FROM alpine:latest\n", encoding="utf-8")
    code, _, body = request(
        server, "POST", "/api/scan", {"path": '"' + str(inside) + '"', "select": "D*"}
    )
    report = json.loads(body)
    assert code == 200 and report["files_checked"] == 1 and report["findings"]
    assert all(f["file"] == "Dockerfile" for f in report["findings"])
    assert str(tmp_path) not in json.dumps(report, ensure_ascii=False)
    catalog = json.loads(request(server, "POST", "/api/rules")[2])
    assert catalog["total"] == len(server.rules)
    assert {f["rule_id"] for f in report["findings"]} <= {r["id"] for r in catalog["rules"]}
    for fmt in ("html", "text", "json", "json-context", "sarif", "passport", "docx"):
        status, headers, data = request(
            server, "POST", "/api/export", {"format": fmt, "id": report["id"]}
        )
        assert status == 200 and headers["Content-Disposition"].startswith("attachment")
        if fmt == "html":
            parsed = Anchors()
            parsed.feed(data.decode())
            assert parsed.links and parsed.links <= parsed.ids
            assert "row-1" in parsed.ids
        if fmt == "docx":
            with ZipFile(BytesIO(data)) as zip_file:
                assert "word/document.xml" in zip_file.namelist()


def test_busy_scan_has_clear_status(server: LocalServer, tmp_path: Path) -> None:
    with server.lock:
        status, _, body = request(server, "POST", "/api/scan", {"path": str(tmp_path)})
    assert status == 409 and "уже выполняется" in json.loads(body)["message"]


def test_compose_scan_accepts_normal_local_layers(server: LocalServer, tmp_path: Path) -> None:
    base = tmp_path / "compose.yaml"
    base.write_text("services: {app: {image: alpine:3.21}}\n", encoding="utf-8")
    layer = tmp_path / "layer.yaml"
    layer.write_text("services: {app: {privileged: true}}\n", encoding="utf-8")
    data = {"path": str(tmp_path), "compose": f"{base.name}\n{layer.name}", "select": "C002"}
    code, _, body = request(server, "POST", "/api/scan", data)
    result = json.loads(body)
    assert code == 200 and not result["partial"]
    assert [item["file"] for item in result["findings"]] == [layer.name]


def test_compose_scan_does_not_follow_layer_aliases(server: LocalServer, tmp_path: Path) -> None:
    base = tmp_path / "compose.yaml"
    base.write_text("services: {app: {image: alpine:3.21}}\n", encoding="utf-8")
    link = tmp_path / "layer.yaml"
    try:
        link.symlink_to(base)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks not available")
    data = {"path": str(tmp_path), "compose": link.name}
    assert request(server, "POST", "/api/scan", data)[0] == 400


@pytest.mark.parametrize("value", ["robots.txt", "/api/unknown"])
def test_web_rejects_unknown_endpoint(server: LocalServer, value: str) -> None:
    route = "/" + value.lstrip("/")
    assert request(server, "POST", route)[0] == 404
    assert request(server, "GET", route, Host="invalid.example")[0] == 403


@pytest.mark.parametrize("raw", [b"[1]", b"{"])
def test_request_body_is_not_a_valid_object(server: LocalServer, raw: bytes) -> None:
    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
    try:
        conn.request(
            "POST",
            "/api/scan",
            raw,
            {
                "Content-Type": "application/json",
                "Origin": server.origin,
                "X-Fstec-Key": server.token,
            },
        )
        response = conn.getresponse()
        assert response.status == 400
        assert "message" in json.loads(response.read())
    finally:
        conn.close()


def test_web_startup_with_and_without_browser(monkeypatch, capsys) -> None:
    from fstec_lint import web
    from fstec_lint.cli import main

    calls = []

    class Server:
        launch_url = "http://127.0.0.1:1234/"

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt

    def open_browser(url):
        calls.append(url)
        raise web.webbrowser.Error("unavailable")

    monkeypatch.setattr(web, "LocalServer", Server)
    monkeypatch.setattr(web.webbrowser, "open", open_browser)
    assert main(["web", "--no-browser"]) == 0
    assert calls == []
    assert main(["web"]) == 0
    assert calls == [Server.launch_url]
    assert Server.launch_url in capsys.readouterr().out


def test_web_startup_reports_bind_error(monkeypatch, capsys) -> None:
    from fstec_lint import web

    def unavailable():
        raise OSError("inaccessible")

    monkeypatch.setattr(web, "LocalServer", unavailable)
    assert web.main(["--no-browser"]) == 2
    assert "не удалось запустить" in capsys.readouterr().err
