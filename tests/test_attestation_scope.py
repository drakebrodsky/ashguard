"""Tests for Attestation Scope & Control Boundary and partial-technical coverage tagging."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ashguard.models import ATTESTATION_SCOPE, AuditReport, ScanResult
from ashguard.reporters.html_dashboard import render_html_report
from ashguard.reporters.nist_card import OWASP_CATEGORIES, render_governance_card
from ashguard.reporters.sarif_reporter import SARIF_SCHEMA_URI, SARIF_VERSION, build_sarif_dict
from ashguard.scanner import scan_path
from conftest import CLEAN_FIXTURE, VULNERABLE_FIXTURE


def test_canonical_attestation_scope_constant_and_json_serialization(
    vulnerable_report: AuditReport,
) -> None:
    assert ATTESTATION_SCOPE["verification_method"] == "deterministic-static-analysis"
    assert ATTESTATION_SCOPE["control_coverage"] == "partial-technical"
    assert len(ATTESTATION_SCOPE["in_scope"]) >= 4
    assert len(ATTESTATION_SCOPE["out_of_scope"]) >= 4
    for framework in ("EU AI Act", "ISO/IEC 42001", "NIST AI RMF", "SOC 2", "SR 11-7"):
        assert framework in ATTESTATION_SCOPE["disclaimer"]

    assert isinstance(vulnerable_report, ScanResult)
    payload = json.loads(vulnerable_report.to_json())

    assert payload["attestation_scope"]["verification_method"] == "deterministic-static-analysis"
    assert payload["attestation_scope"]["control_coverage"] == "partial-technical"
    assert payload["attestation_scope"]["disclaimer"] == ATTESTATION_SCOPE["disclaimer"]

    assert len(payload["findings"]) > 0
    for finding in payload["findings"]:
        assert finding["controls"]["control_coverage"] == "partial-technical"


def test_governance_card_includes_attestation_scope_and_crosswalk_coverage(
    vulnerable_report: AuditReport,
) -> None:
    card_md = render_governance_card(vulnerable_report)

    assert "## Attestation Scope & Control Boundary" in card_md
    assert "`partial-technical`" in card_md
    assert "`deterministic-static-analysis`" in card_md
    assert "### Static Code Technical Controls Verified (Automated)" in card_md
    assert "### Organizational, Data, & Runtime Controls Required (Out of Scope)" in card_md
    assert "Scope & Limitations Disclaimer:" in card_md
    assert ATTESTATION_SCOPE["disclaimer"] in card_md

    assert "| Control Coverage |" in card_md
    crosswalk_section = card_md.split("### Multi-Framework Control Crosswalk Matrix", 1)[1].split(
        "\n---\n", 1
    )[0]
    row_lines = [line for line in crosswalk_section.splitlines() if line.startswith("| **LLM")]
    assert len(row_lines) == len(OWASP_CATEGORIES)
    for row in row_lines:
        assert "`partial-technical`" in row


@pytest.mark.parametrize("fixture", [VULNERABLE_FIXTURE, CLEAN_FIXTURE])
def test_html_report_includes_attestation_scope_panel_and_disclaimer(fixture: Path) -> None:
    html = render_html_report(scan_path(fixture))

    assert "Attestation Scope &amp; Control Boundary" in html
    assert "partial-technical" in html
    assert "deterministic-static-analysis" in html
    assert "Static Code Technical Controls Verified (Automated)" in html
    assert "Organizational, Data, &amp; Runtime Controls Required (Out of Scope)" in html
    assert "Scope &amp; Limitations Disclaimer:" in html
    assert ATTESTATION_SCOPE["disclaimer"] in html
    assert "backdrop-filter" not in html


def test_sarif_report_includes_attestation_scope_and_rule_coverage_metadata(
    vulnerable_report: AuditReport,
) -> None:
    sarif = build_sarif_dict(vulnerable_report)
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
