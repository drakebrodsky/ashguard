"""OASIS SARIF v2.1.0 schema-conformance and CLI integration tests for sarif_reporter.py."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from ashguard.cli import app
from ashguard.crosswalk import get_crosswalk
from ashguard.models import AcceptedFinding, AuditReport, Finding, NistFunction, Severity
from ashguard.reporters.sarif_reporter import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_sarif_dict,
    render_sarif_report,
    severity_to_sarif_level,
    write_sarif_report,
)
from ashguard.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_FIXTURE = FIXTURES_DIR / "vulnerable_agent.py"
CLEAN_FIXTURE = FIXTURES_DIR / "clean_app.py"

VALID_SARIF_LEVELS = {"none", "note", "warning", "error"}
VALID_SUPPRESSION_KINDS = {"inSource", "external"}
VALID_SUPPRESSION_STATUSES = {"accepted", "underReview"}
ALNUM_NAME_RE = re.compile(r"^[A-Za-z0-9]+$")

runner = CliRunner()


def assert_valid_sarif_v210(sarif: dict[str, Any]) -> None:
    """Validate an emitted SARIF payload against OASIS SARIF v2.1.0 normative constraints."""
    assert sarif.get("$schema") == SARIF_SCHEMA_URI
    assert sarif.get("version") == SARIF_VERSION
    assert isinstance(sarif.get("runs"), list) and len(sarif["runs"]) >= 1

    for run in sarif["runs"]:
        assert isinstance(run, dict)

        # Tool & driver validation
        driver = run["tool"]["driver"]
        assert isinstance(driver["name"], str) and driver["name"]
        assert isinstance(driver["version"], str) and driver["version"]
        assert driver["informationUri"].startswith("https://")
        rules = driver["rules"]
        assert isinstance(rules, list)

        seen_rule_ids: set[str] = set()
        for rule in rules:
            rule_id = rule["id"]
            assert isinstance(rule_id, str) and rule_id
            assert rule_id not in seen_rule_ids, f"Duplicate rule descriptor: {rule_id}"
            seen_rule_ids.add(rule_id)

            assert ALNUM_NAME_RE.match(rule["name"])
            assert isinstance(rule["shortDescription"]["text"], str) and rule["shortDescription"]["text"]
            assert isinstance(rule["fullDescription"]["text"], str) and rule["fullDescription"]["text"]
            assert rule["defaultConfiguration"]["level"] in VALID_SARIF_LEVELS

            props = rule["properties"]
            score = float(props["security-severity"])
            assert 0.0 <= score <= 10.0
            assert isinstance(props["tags"], list) and "security" in props["tags"]
            assert isinstance(props["controls"], dict)

        # Invocations validation
        invocations = run.get("invocations", [])
        assert isinstance(invocations, list) and len(invocations) == 1
        assert isinstance(invocations[0]["executionSuccessful"], bool)
        datetime.fromisoformat(invocations[0]["endTimeUtc"].replace("Z", "+00:00"))

        # Results validation
        results = run["results"]
        assert isinstance(results, list)
        for res in results:
            rule_id = res["ruleId"]
            rule_idx = res["ruleIndex"]
            assert isinstance(rule_idx, int) and 0 <= rule_idx < len(rules)
            assert rules[rule_idx]["id"] == rule_id
            assert res["level"] in VALID_SARIF_LEVELS
            assert isinstance(res["message"]["text"], str) and res["message"]["text"]

            # Locations & physicalLocation validation
            locations = res["locations"]
            assert isinstance(locations, list) and len(locations) >= 1
            for loc in locations:
                phys = loc["physicalLocation"]
                uri = phys["artifactLocation"]["uri"]
                assert isinstance(uri, str) and uri
                assert "\\" not in uri
                assert not uri.startswith("/")

                region = phys["region"]
                assert isinstance(region["startLine"], int) and region["startLine"] >= 1
                assert isinstance(region["endLine"], int) and region["endLine"] >= region["startLine"]
                if "snippet" in region:
                    assert isinstance(region["snippet"]["text"], str)

            # Fixes validation (when present)
            if "fixes" in res:
                assert isinstance(res["fixes"], list) and len(res["fixes"]) >= 1
                for fix in res["fixes"]:
                    assert isinstance(fix["description"]["text"], str) and fix["description"]["text"]
                    changes = fix["artifactChanges"]
                    assert isinstance(changes, list) and len(changes) >= 1
                    for change in changes:
                        c_uri = change["artifactLocation"]["uri"]
                        assert isinstance(c_uri, str) and "\\" not in c_uri
                        replacements = change["replacements"]
                        assert isinstance(replacements, list) and len(replacements) >= 1
                        for rep in replacements:
                            dreg = rep["deletedRegion"]
                            assert isinstance(dreg["startLine"], int) and dreg["startLine"] >= 1
                            assert isinstance(dreg["endLine"], int) and dreg["endLine"] >= dreg["startLine"]
                            assert isinstance(rep["insertedContent"]["text"], str)
                            assert rep["insertedContent"]["text"]

            # Suppressions validation (when present)
            if "suppressions" in res:
                assert isinstance(res["suppressions"], list) and len(res["suppressions"]) >= 1
                for sup in res["suppressions"]:
                    assert sup["kind"] in VALID_SUPPRESSION_KINDS
                    assert sup["status"] in VALID_SUPPRESSION_STATUSES
                    assert isinstance(sup["justification"], str) and sup["justification"]


def test_vulnerable_fixture_produces_schema_valid_sarif_with_crosswalks_and_fixes() -> None:
    report = scan_path(VULNERABLE_FIXTURE)
    sarif_str = render_sarif_report(report)
    sarif = json.loads(sarif_str)

    assert_valid_sarif_v210(sarif)

    run = sarif["runs"][0]
    rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = run["results"]

    assert len(results) == len(report.findings)
    assert "ASH-LLM01-001" in rules_by_id
    assert "ASH-LLM02-001" in rules_by_id
    assert "ASH-LLM06-001" in rules_by_id

    # Verify crosswalk tags from crosswalk.py are populated on tool.driver.rules
    llm01_rule = rules_by_id["ASH-LLM01-001"]
    expected_cw = get_crosswalk("ASH-LLM01-001")
    tags = llm01_rule["properties"]["tags"]
    assert f"NIST-AI-RMF/{expected_cw.nist_ai_rmf}" in tags
    assert f"NIST-AI-600-1/{expected_cw.nist_ai_600_1}" in tags
    assert f"ISO-42001/{expected_cw.iso_42001}" in tags
    assert f"EU-AI-Act/{expected_cw.eu_ai_act}" in tags
    assert f"SOC2/{expected_cw.soc2}" in tags
    assert f"MITRE-ATLAS/{expected_cw.mitre_atlas}" in tags

    # Verify every finding with remediation_diff produces a structured SARIF fix
    for res in results:
        assert "fixes" in res
        inserted = res["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"]
        assert not inserted.startswith("+ ")


def test_severity_mapping_windows_uris_and_optional_fixes() -> None:
    assert severity_to_sarif_level(Severity.CRITICAL) == "error"
    assert severity_to_sarif_level(Severity.HIGH) == "error"
    assert severity_to_sarif_level(Severity.MEDIUM) == "warning"
    assert severity_to_sarif_level(Severity.LOW) == "note"

    finding_with_fix = Finding(
        rule_id="ASH-LLM01-001",
        title="Prompt Injection",
        owasp_category="LLM01: Prompt Injection",
        nist_rmf_function=NistFunction.MANAGE,
        severity=Severity.HIGH,
        file_path=r"src\agents\chat agent.py",
        line_number=42,
        code_snippet='  42 | prompt = f"{user_input}"',
        explanation="Unsanitized user input in prompt.",
        remediation_diff='- prompt = f"{user_input}"\n+ prompt = f"<user_input>{sanitize(user_input)}</user_input>"',
    )
    finding_without_fix = Finding(
        rule_id="ASH-LLM04-001",
        title="Missing Token Cap",
        owasp_category="LLM04/LLM10: Unbounded Consumption",
        nist_rmf_function=NistFunction.MEASURE,
        severity=Severity.LOW,
        file_path="./services/llm.py",
        line_number=10,
        code_snippet="  10 | client.chat.completions.create(...)",
        explanation="No max_tokens configured.",
        remediation_diff="",
    )

    report = AuditReport(
        target_path=".",
        scanned_files=2,
        findings=[finding_with_fix, finding_without_fix],
    )
    sarif = build_sarif_dict(report)
    assert_valid_sarif_v210(sarif)

    results = sarif["runs"][0]["results"]
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/agents/chat%20agent.py"
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert results[0]["locations"][0]["physicalLocation"]["region"]["endLine"] == 42
    assert "fixes" in results[0]
    assert (
        results[0]["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"]
        == 'prompt = f"<user_input>{sanitize(user_input)}</user_input>"'
    )

    assert results[1]["level"] == "note"
    assert results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "services/llm.py"
    assert "fixes" not in results[1]


def test_clean_fixture_and_risk_accepted_suppressions_in_sarif(tmp_path: Path) -> None:
    clean_report = scan_path(CLEAN_FIXTURE)
    clean_sarif = build_sarif_dict(clean_report)
    assert_valid_sarif_v210(clean_sarif)
    assert clean_sarif["runs"][0]["results"] == []
    assert clean_sarif["runs"][0]["tool"]["driver"]["rules"] == []

    # Accepted risk exception should appear with OASIS SARIF suppressions
    finding = Finding(
        rule_id="ASH-LLM04-001",
        title="Missing max_tokens",
        owasp_category="LLM04/LLM10: Unbounded Consumption",
        nist_rmf_function=NistFunction.MEASURE,
        severity=Severity.MEDIUM,
        file_path="batch.py",
        line_number=12,
        code_snippet="  12 | client.chat.completions.create(model='gpt-4o-mini', messages=m)",
        explanation="Missing max_tokens.",
        remediation_diff="- create()\n+ create(max_tokens=512)",
    )
    accepted = AcceptedFinding(
        finding=finding,
        owner="ML Team",
        approver="MRM Committee",
        justification="Offline batch job capped at org level.",
        compensating_control="Daily spend cap.",
        expires_on="2027-06-30",
    )
    suppressed_report = AuditReport(
        target_path=".",
        scanned_files=1,
        findings=[],
        accepted_findings=[accepted],
    )
    sarif = build_sarif_dict(suppressed_report)
    assert_valid_sarif_v210(sarif)
    assert len(sarif["runs"][0]["results"]) == 1
    sup = sarif["runs"][0]["results"][0]["suppressions"][0]
    assert sup["kind"] == "external"
    assert sup["status"] == "accepted"
    assert "MRM Committee" in sup["justification"]

    out_path = write_sarif_report(suppressed_report, tmp_path / "out.sarif")
    assert out_path.is_file()
    assert_valid_sarif_v210(json.loads(out_path.read_text(encoding="utf-8")))


def test_cli_format_sarif_and_format_all(tmp_path: Path) -> None:
    sarif_dir = tmp_path / "sarif_only"
    res_sarif = runner.invoke(
        app,
        [
            "scan",
            str(VULNERABLE_FIXTURE),
            "--format",
            "sarif",
            "--output-dir",
            str(sarif_dir),
        ],
    )
    assert res_sarif.exit_code == 0
    sarif_file = sarif_dir / "ashguard-report.sarif"
    assert sarif_file.is_file()
    assert not (sarif_dir / "ashguard-report.html").exists()
    assert_valid_sarif_v210(json.loads(sarif_file.read_text(encoding="utf-8")))

    all_dir = tmp_path / "all_formats"
    res_all = runner.invoke(
        app,
        [
            "scan",
            str(VULNERABLE_FIXTURE),
            "--format",
            "all",
            "--output-dir",
            str(all_dir),
            "--fail-on",
            "high",
        ],
    )
    assert res_all.exit_code == 1
    assert (all_dir / "ashguard-report.sarif").is_file()
    assert (all_dir / "ashguard-report.html").is_file()
    assert (all_dir / "ashguard-report.json").is_file()
    assert (all_dir / "AI_GOVERNANCE_CARD.md").is_file()
    assert_valid_sarif_v210(json.loads((all_dir / "ashguard-report.sarif").read_text(encoding="utf-8")))
