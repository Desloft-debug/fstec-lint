import json

from fstec_lint.engine import scan
from fstec_lint.reporters import html, json_reporter, sarif, text


def test_no_findings_does_not_confirm_isolation_or_score(tmp_path):
    result = scan(tmp_path)
    report = json.loads(json_reporter.render(result))
    data = report["evidence_guidance"]
    assert "authentication" not in data
    kzi = data["kzi"]
    assert kzi["internet_interaction"] == "not_determined"
    assert kzi["status"] == "manual_evidence_required"
    assert kzi["indicators"] == ["k31", "k32", "k36", "k42"]
    assert "Кзи не рассчитан" in kzi["limitation"]
    assert "схема сети" in kzi["no_interaction"].lower()
    assert "L3/L4" in kzi["interaction"]
    assert "Кзи не рассчитан" in text.render(result)
    assert "Кзи не рассчитан" in html.render(result)
    assert "evidence_guidance" in json.loads(sarif.render(result))["runs"][0]["properties"]
    assert json.loads(json_reporter.render(result.findings)) == []


def test_authentication_notes_only_describe_observed_rules(tmp_path):
    (tmp_path / "sshd_config").write_text("PasswordAuthentication yes\n", encoding="utf-8")
    result = scan(tmp_path, select=["S002"])
    report = json.loads(json_reporter.render(result))
    auth = report["evidence_guidance"]["authentication"]
    assert auth["status"] == "context_only"
    assert list(auth["rule_prompts"]) == ["S002"]
    assert "ГОСТ Р 70262.3-2026" in text.render(result)
    assert "ГОСТ Р 70262.3-2026" in html.render(result)
    assert json.loads(json_reporter.render(result.findings)) == report["findings"]


def test_menu_saves_same_evidence_as_reports(tmp_path):
    from io import StringIO

    from fstec_lint.menu import run_menu

    class Terminal(StringIO):
        def isatty(self):
            return True

    project = tmp_path / "project"
    project.mkdir()
    (project / "sshd_config").write_text("PasswordAuthentication yes\n", encoding="utf-8")
    result = scan(project, select=["S002"])
    destination = tmp_path / "report.txt"
    output = Terminal()
    assert (
        run_menu(lambda _: result, stdin=Terminal(f"{project}\n{destination}\n"), stdout=output)
        == 0
    )
    saved = destination.read_text(encoding="utf-8")
    assert saved in output.getvalue()
    for fragment in (
        "ГОСТ Р 70262.3-2026",
        "240/92/8441",
        "сервисам, доступным из Интернета",
        "более 30 дней",
        "МЭ типов А и Б",
    ):
        assert fragment in saved


def test_web_payload_and_exports_share_evidence_and_reset(tmp_path):
    from fstec_lint.engine import load_rules
    from fstec_lint.web import Run

    (tmp_path / "sshd_config").write_text("PasswordAuthentication yes\n", encoding="utf-8")
    run = Run("fixture", "fixture", scan(tmp_path, select=["S002"]), load_rules())
    first = run.payload()
    assert any("ГОСТ Р 70262.3-2026" in line for line in first["evidence_notes"])
    for line in first["evidence_notes"]:
        assert line in run.export("text")[0].decode()
    (tmp_path / "sshd_config").unlink()
    empty = Run("empty", "empty", scan(tmp_path, select=["S002"]), load_rules()).payload()
    assert not any("ГОСТ Р 70262.3-2026" in line for line in empty["evidence_notes"])
    assert empty["evidence_guidance"]["kzi"]["internet_interaction"] == "not_determined"


def test_context_keeps_baseline_separate_and_empty_partial_is_not_clean(tmp_path, capsys):
    from fstec_lint.cli import main

    project = tmp_path / "project"
    project.mkdir()
    path = project / "sshd_config"
    path.write_text("PasswordAuthentication yes\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    assert main([str(project), "--select", "S002", "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    args = [str(project), "--select", "S002", "--baseline", str(baseline)]
    assert main([*args, "--format", "json-context"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["baseline_suppressed"] == 1 and data["suppressed"] == 0 and data["findings"] == []
    assert main([*args, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    path.unlink()
    assert main([str(project), "--require-input"]) == 3
    first = capsys.readouterr().out.splitlines()[0]
    assert "проверка неполная" in first
