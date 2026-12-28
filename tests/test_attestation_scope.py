"""Unit tests for Attestation Scope & Control Boundary and partial-technical coverage tagging."""

from __future__ import annotations

import json
from pathlib import Path

from ashguard.models import ATTESTATION_SCOPE, ScanResult
from ashguard.reporters.html_dashboard import render_html_report
from ashguard.reporters.nist_card import OWASP_CATEGORIES, render_governance_card
from ashguard.reporters.sarif_reporter import SARIF_SCHEMA_URI, SARIF_VERSION, build_sarif_dict
from ashguard.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_FIXTURE = FIXTURES_DIR / "vulnerable_agent.py"
CLEAN_FIXTURE = FIXTURES_DIR / "clean_app.py"


def test_canonical_attestation_scope_constant_and_json_serialization() -> None:
    assert ATTESTATION_SCOPE["verification_method"] == "deterministic-static-analysis"
    assert ATTESTATION_SCOPE["control_coverage"] == "partial-technical"
    assert len(ATTESTATION_SCOPE["in_scope"]) >= 4
    assert len(ATTESTATION_SCOPE["out_of_scope"]) >= 4
    assert "EU AI Act" in ATTESTATION_SCOPE["disclaimer"]
    assert "ISO/IEC 42001" in ATTESTATION_SCOPE["disclaimer"]
    assert "NIST AI RMF" in ATTESTATION_SCOPE["disclaimer"]
    assert "SOC 2" in ATTESTATION_SCOPE["disclaimer"]
    assert "SR 11-7" in ATTESTATION_SCOPE["disclaimer"]

    report = scan_path(VULNERABLE_FIXTURE)
    assert isinstance(report, ScanResult)
    payload = json.loads(report.to_json())

    assert "attestation_scope" in payload
    assert payload["attestation_scope"]["verification_method"] == "deterministic-static-analysis"
    assert payload["attestation_scope"]["control_coverage"] == "partial-technical"
    assert payload["attestation_scope"]["disclaimer"] == ATTESTATION_SCOPE["disclaimer"]

    # Every finding's crosswalk metadata must carry partial-technical coverage
    assert len(payload["findings"]) > 0
    for finding in payload["findings"]:
        assert finding["controls"]["control_coverage"] == "partial-technical"


def test_governance_card_includes_attestation_scope_and_crosswalk_coverage() -> None:
    report = scan_path(VULNERABLE_FIXTURE)
    card_md = render_governance_card(report)

    assert "## Attestation Scope & Control Boundary" in card_md
    assert "`partial-technical`" in card_md
    assert "`deterministic-static-analysis`" in card_md
    assert "### Static Code Technical Controls Verified (Automated)" in card_md
    assert "### Organizational, Data, & Runtime Controls Required (Out of Scope)" in card_md
    assert "Scope & Limitations Disclaimer:" in card_md
    assert ATTESTATION_SCOPE["disclaimer"] in card_md

    # Verify the Multi-Framework Control Crosswalk Matrix has a Control Coverage column
    # and every OWASP row explicitly carries `partial-technical`
    assert "| Control Coverage |" in card_md
    crosswalk_section = card_md.split("### Multi-Framework Control Crosswalk Matrix", 1)[1].split("\n---\n", 1)[0]
    row_lines = [line for line in crosswalk_section.splitlines() if line.startswith("| **LLM")]
    assert len(row_lines) == len(OWASP_CATEGORIES)
    for row in row_lines:
        assert "`partial-technical`" in row


def test_html_report_includes_attestation_scope_panel_and_disclaimer() -> None:
    for fixture in (VULNERABLE_FIXTURE, CLEAN_FIXTURE):
        report = scan_path(fixture)
        html = render_html_report(report)

        assert "Attestation Scope &amp; Control Boundary" in html
        assert "partial-technical" in html
        assert "deterministic-static-analysis" in html
        assert "Static Code Technical Controls Verified (Automated)" in html
        assert "Organizational, Data, &amp; Runtime Controls Required (Out of Scope)" in html
        assert "Scope &amp; Limitations Disclaimer:" in html
        assert ATTESTATION_SCOPE["disclaimer"] in html
        assert "backdrop-filter" not in html


def test_sarif_report_includes_attestation_scope_and_rule_coverage_metadata() -> None:
    report = scan_path(VULNERABLE_FIXTURE)
    sarif = build_sarif_dict(report)
    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert sarif["version"] == SARIF_VERSION

    run_props = sarif["runs"][0]["properties"]
    assert run_props["controlCoverage"] == "partial-technical"
    assert run_props["attestationScope"]["verification_method"] == "deterministic-static-analysis"
    assert run_props["attestationScope"]["control_coverage"] == "partial-technical"
    assert run_props["attestationScope"]["disclaimer"] == ATTESTATION_SCOPE["disclaimer"]

    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) > 0
    for rule in rules:
        assert rule["properties"]["control_coverage"] == "partial-technical"
        assert rule["properties"]["controls"]["control_coverage"] == "partial-technical"
        assert "coverage/partial-technical" in rule["properties"]["tags"]

    for result in sarif["runs"][0]["results"]:
        assert result["properties"]["controls"]["control_coverage"] == "partial-technical"
