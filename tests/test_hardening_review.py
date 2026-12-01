from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from fstec_lint import baseline, engine, history
from fstec_lint.models import Finding, Rule, Severity
from fstec_lint.parsers.compose import SpanIndex, parse_compose
from fstec_lint.parsers.dockerfile import parse_dockerfile


def test_docker_comments_do_not_include_heredoc_body(tmp_path: Path) -> None:
    path = tmp_path / "Dockerfile"
    path.write_text(
        "# config\nFROM alpine:3.21\nRUN <<EOF\n# body text\necho hello\nEOF\n"
        "# ordinary comment\nUSER 1000\n",
        encoding="utf-8",
    )
    instructions = parse_dockerfile(path)
    assert [inst["instruction"] for inst in instructions] == ["FROM", "RUN", "USER"]
    assert set(instructions.comment_offsets) == {1, 7}
    assert instructions[1]["args"].endswith("echo hello")


def test_span_candidates_follow_intersections_and_comment_boundaries() -> None:
    spans = SpanIndex([(10, 15), (21, 24), (23, 29)], [9, 14, 18, 23, 28, 30])
    assert spans.candidate_lines(11) == [10, 14, 15]
    assert spans.candidate_lines(18) == []
    assert spans.candidate_lines(23) == [23, 24, 28, 29]


def test_compose_records_only_actual_comments(tmp_path: Path) -> None:
    path = tmp_path / "compose.yml"
    path.write_text(
        "services:\n  demo:\n    command: | # header\n      # literal\n"
        "      date\n    image: 'image#fragment' # real comment\n",
        encoding="utf-8",
    )
    parsed = parse_compose(path)
    assert set(parsed.comment_offsets) == {3, 6}


@pytest.mark.skipif(os.name != "posix", reason="Backslash is not a filename character on Windows")
def test_baseline_distinguishes_native_posix_path_and_backslash(tmp_path: Path) -> None:
    rule = Rule("C002", "demo", Severity.HIGH, "", "", "", "", "compose")
    first = Finding(rule, r"a\compose.yaml", "service:demo", "")
    second = replace(first, file="a/compose.yaml")
    assert first.fingerprint() != second.fingerprint()
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(baseline.render([first]), encoding="utf-8")
    assert baseline.apply([first, second], baseline.load(baseline_file)) == ([second], 1)


def test_junit_counts_an_explicitly_nonexecuted_test_as_skip(tmp_path: Path) -> None:
    xml = tmp_path / "tests.xml"
    xml.write_text(
        '<testsuite tests="2" skipped="1"><testcase name="compiled" status="run" '
        'result="completed"/><testcase name="queued" status="notrun" result="suppressed"/>'
        "</testsuite>",
        encoding="utf-8",
    )
    assert [row.status for row in history.read_junit(xml)] == ["pass", "skip"]


def test_directory_read_stops_at_entry_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(12):
        (tmp_path / f"entry-{i}.txt").touch()
    original = os.scandir
    seen = 0

    class Meter:
        def __enter__(self):
            self.inner = original(tmp_path)
            return self

        def __exit__(self, *_):
            self.inner.close()

        def __iter__(self):
            nonlocal seen
            for entry in self.inner:
                seen += 1
                yield entry

    monkeypatch.setattr(engine, "MAX_SCAN_ENTRIES", 4)
    with monkeypatch.context() as scope:
        scope.setattr(os, "scandir", lambda _: Meter())
        errors: list[OSError] = []
        assert not engine._candidate_files(tmp_path, (), errors.append)
    assert seen == 5
    assert len(errors) == 1 and "scan entry limit" in str(errors[0])
