from __future__ import annotations

from pathlib import Path

from baysoz_ghaperms.analyzer import analyze_path, analyze_workflow
from baysoz_ghaperms.parser import parse_workflow

FIX = Path(__file__).parent / "fixtures"


def rule_ids(findings):
    return [f.rule_id for f in findings]


def test_safe_workflow_has_no_findings():
    wf = parse_workflow(FIX / "safe.yml")
    findings = analyze_workflow(wf)
    assert findings == []


def test_write_all_top_level():
    _, findings, errors = analyze_path(FIX / "write_all.yml")
    assert not errors
    assert "GHP001" in rule_ids(findings)
    assert "GHP004" not in rule_ids(findings)


def test_prt_checkout_detected():
    _, findings, _ = analyze_path(FIX / "prt_checkout.yml")
    ids = rule_ids(findings)
    assert "GHP007" in ids
    assert "GHP008" in ids


def test_missing_permissions_and_inference():
    _, findings, _ = analyze_path(FIX / "missing_perms.yml")
    ids = rule_ids(findings)
    assert "GHP002" in ids
    assert "GHP009" in ids
    msg = " ".join(f.message for f in findings)
    assert "create-pull-request" in " ".join(f.evidence for f in findings) or "permissions" in msg


def test_reusable_secrets_inherit():
    _, findings, _ = analyze_path(FIX / "reusable.yml")
    ids = rule_ids(findings)
    assert "GHP005" in ids
    assert "GHP006" in ids


def test_overbroad_write_and_id_token():
    _, findings, _ = analyze_path(FIX / "overbroad.yml")
    ids = rule_ids(findings)
    assert "GHP010" in ids
    evidence = " ".join(f.evidence for f in findings if f.rule_id == "GHP010")
    assert "contents: write" in evidence
    assert "id-token: write" in evidence


def test_invalid_scope_and_level():
    _, findings, _ = analyze_path(FIX / "invalid_scope.yml")
    ids = rule_ids(findings)
    assert ids.count("GHP003") >= 2


def test_pages_action_needs_permissions():
    _, findings, _ = analyze_path(FIX / "needs_pages.yml")
    ids = rule_ids(findings)
    assert "GHP009" in ids
    evidence = " ".join(f.evidence for f in findings if f.rule_id == "GHP009")
    assert "pages" in evidence


def test_scan_directory_collects_files(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "a.yml").write_text((FIX / "safe.yml").read_text(), encoding="utf-8")
    (wf_dir / "b.yaml").write_text((FIX / "write_all.yml").read_text(), encoding="utf-8")
    workflows, findings, errors = analyze_path(tmp_path)
    assert not errors
    assert len(workflows) == 2
    assert "GHP001" in rule_ids(findings)


def test_deterministic_order(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "z.yml").write_text((FIX / "overbroad.yml").read_text(), encoding="utf-8")
    (wf_dir / "a.yml").write_text((FIX / "write_all.yml").read_text(), encoding="utf-8")
    _, f1, _ = analyze_path(tmp_path)
    _, f2, _ = analyze_path(tmp_path)
    assert [f.to_dict() for f in f1] == [f.to_dict() for f in f2]
