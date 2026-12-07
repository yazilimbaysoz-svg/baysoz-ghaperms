from __future__ import annotations

import json
from pathlib import Path

from baysoz_ghaperms.cli import main

FIX = Path(__file__).parent / "fixtures"


def test_cli_text_safe(capsys):
    code = main(["scan", str(FIX / "safe.yml")])
    out = capsys.readouterr().out
    assert code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
    assert "PASS" in out


def test_cli_json_output(capsys):
    code = main(["scan", str(FIX / "write_all.yml"), "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["tool"]["email"] == "baysozlabs@proton.me"
    assert payload["summary"]["status"] == "fail"
    assert any(f["rule_id"] == "GHP001" for f in payload["findings"])


def test_cli_sarif_output(capsys):
    code = main(["scan", str(FIX / "write_all.yml"), "--format", "sarif"])
    out = capsys.readouterr().out
    sarif = json.loads(out)
    assert code == 1
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-ghaperms"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["results"][0]["ruleId"].startswith("GHP")


def test_cli_output_file(tmp_path: Path, capsys):
    out_file = tmp_path / "report.json"
    code = main(["scan", str(FIX / "safe.yml"), "--format", "json", "-o", str(out_file)])
    assert code == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["summary"]["status"] == "pass"


def test_cli_fail_on_warning(capsys):
    # missing_perms produces warnings
    code = main(["scan", str(FIX / "missing_perms.yml"), "--fail-on", "warning"])
    assert code == 1
    code2 = main(["scan", str(FIX / "missing_perms.yml"), "--fail-on", "error"])
    # no error-severity findings in missing_perms
    assert code2 == 0


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out
