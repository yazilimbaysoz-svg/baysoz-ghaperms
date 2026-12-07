from __future__ import annotations

from pathlib import Path

from baysoz_ghaperms.analyzer import analyze_path
from baysoz_ghaperms.sarif import to_sarif

FIX = Path(__file__).parent / "fixtures"


def test_sarif_shape():
    _, findings, _ = analyze_path(FIX / "prt_checkout.yml")
    sarif = to_sarif(findings, target=str(FIX / "prt_checkout.yml"))
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "baysoz-ghaperms"
    assert driver["informationUri"] == "https://github.com/yazilimbaysoz-svg/baysoz-ghaperms"
    assert driver["properties"]["email"] == "baysozlabs@proton.me"
    assert len(run["results"]) == len(findings)
    for res in run["results"]:
        assert "ruleId" in res
        assert "locations" in res
        assert "message" in res


def test_sarif_contains_rule_metadata():
    _, findings, _ = analyze_path(FIX / "write_all.yml")
    sarif = to_sarif(findings, target="x")
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert any(r["id"] == "GHP001" for r in rules)
    rule = next(r for r in rules if r["id"] == "GHP001")
    assert "help" in rule
    assert "security-severity" in rule["properties"]
