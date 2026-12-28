"""Tests for Ashguard rules, GRC policies, crosswalks, CLI, and reporters."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from typer.testing import CliRunner

from ashguard.cli import app
from ashguard.models import AuditReport, NistFunction, Severity
from ashguard.reporters.html_dashboard import render_html_report, write_html_report
from ashguard.reporters.nist_card import render_governance_card, write_governance_card
from ashguard.scanner import scan_path
from conftest import CLEAN_FIXTURE, VULNERABLE_FIXTURE

UNBOUNDED_OPENAI_SRC = (
    "from openai import OpenAI\n"
    "client = OpenAI(timeout=30.0)\n"
    "def run(msg: str):\n"
    "    return client.chat.completions.create("
    "model='gpt-4o-mini', messages=[{'role':'user','content':msg}])\n"
)


def test_vulnerable_agent_triggers_all_expected_owasp_categories(
    vulnerable_report: AuditReport,
) -> None:
    rule_ids = {f.rule_id for f in vulnerable_report.findings}
    expected_rules = {
        "ASH-LLM01-001",
        "ASH-LLM02-001",
        "ASH-LLM02-002",
        "ASH-LLM02-003",
        "ASH-LLM02-004",
        "ASH-LLM03-001",
        "ASH-LLM04-001",
        "ASH-LLM10-001",
        "ASH-LLM06-001",
        "ASH-LLM06-002",
        "ASH-LLM06-003",
    }

    assert vulnerable_report.scanned_files == 1
    assert expected_rules <= rule_ids
    assert vulnerable_report.readiness_score < 35
    assert vulnerable_report.risk_grade == "F"
    assert "OpenAI" in vulnerable_report.detected_providers
    assert "PyTorch" in vulnerable_report.detected_frameworks
    assert "gpt-4o-mini" in vulnerable_report.detected_models
    assert len(vulnerable_report.evidence_sha256) == 64

    for finding in vulnerable_report.findings:
        assert finding.rule_id
        assert finding.owasp_category
        assert isinstance(finding.nist_rmf_function, NistFunction)
        assert isinstance(finding.severity, Severity)
        assert finding.file_path
        assert finding.line_number >= 1
        assert finding.code_snippet
        assert finding.explanation
        assert finding.remediation_diff
        assert finding.controls.nist_ai_rmf
        assert finding.controls.nist_ai_600_1
        assert finding.controls.iso_42001
        assert finding.controls.eu_ai_act
        assert finding.controls.soc2
        assert finding.controls.mitre_atlas


def test_clean_app_has_zero_false_positives(clean_report: AuditReport) -> None:
    assert clean_report.scanned_files == 1
    assert clean_report.findings == []
    assert clean_report.readiness_score == 100
    assert clean_report.risk_grade == "A"
    assert clean_report.compliance_status == "READY FOR REVIEW"
    assert "gpt-4o-mini" in clean_report.detected_models


def test_ast_stack_detection_avoids_string_literal_false_positives() -> None:
    # Ashguard's own source contains provider names in regexes/tables; AST scan must ignore them
    src_dir = Path(__file__).parent.parent / "src"
    report = scan_path(src_dir)
    assert report.findings == []
    assert report.detected_providers == []
    assert report.detected_models == []


def test_ast_literal_eval_is_not_flagged(tmp_path: Path) -> None:
    sample = tmp_path / "safe_parse.py"
    sample.write_text(
        "import ast\ndef parse(llm_output: str):\n    return ast.literal_eval(llm_output)\n",
        encoding="utf-8",
    )
    report = scan_path(sample)
    assert all(f.rule_id != "ASH-LLM02-001" for f in report.findings)


def test_secrets_redaction_and_placeholder_exclusion(tmp_path: Path) -> None:
    sample = tmp_path / "keys.py"
    sample.write_text(
        'PLACEHOLDER = "sk-your-api-key-here-example"\n'
        'ANTHROPIC_KEY = "sk-ant-api03-SyntheticAuditToken9876543210XyZ"\n'
        'HF_TOKEN = "hf_SyntheticAuditToken9876543210AbCd"\n',
        encoding="utf-8",
    )
    report = scan_path(sample)
    key_findings = [f for f in report.findings if f.rule_id == "ASH-LLM06-001"]
    assert len(key_findings) == 2
    for f in key_findings:
        assert "9876543210" not in f.code_snippet
        assert "..." in f.code_snippet


def test_js_ts_and_supply_chain_dependency_rules(tmp_path: Path) -> None:
    (tmp_path / "agent.tsx").write_text(
        """
import OpenAI from "openai";
const openai = new OpenAI();

export async function handler(req: any) {
  const prompt = `Summarize this user payload: ${req.body.text}`;
  const response = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  console.log(response);
  const parsed = eval(response.choices[0].message.content);
  return <div dangerouslySetInnerHTML={{ __html: response }} />;
}
""",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "openai>=1.0.0\nlangchain\ntorch==2.5.1\n", encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "demo-ai-app",
                "dependencies": {
                    "openai": "^4.68.0",
                    "@anthropic-ai/sdk": "0.30.0",
                },
            }
        ),
        encoding="utf-8",
    )

    report = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert {
        "ASH-LLM01-001",
        "ASH-LLM02-001",
        "ASH-LLM02-005",
        "ASH-LLM04-001",
        "ASH-LLM10-001",
        "ASH-LLM06-002",
        "ASH-LLM03-002",
    } <= rule_ids
    assert "gpt-4o-mini" in report.detected_models

    dep_findings = [f for f in report.findings if f.rule_id == "ASH-LLM03-002"]
    flagged_titles = " ".join(f.title for f in dep_findings)
    assert "openai" in flagged_titles
    assert "langchain" in flagged_titles
    assert "torch" not in flagged_titles
    assert "@anthropic-ai/sdk" not in flagged_titles


def test_gitignore_binary_and_exclude_tests_filtering(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\nsecret_ignored.py\n", encoding="utf-8")
    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "bad.py").write_text("eval(llm_output)\n", encoding="utf-8")
    (tmp_path / "secret_ignored.py").write_text("eval(llm_output)\n", encoding="utf-8")
    (tmp_path / "binary.dat").write_bytes(b"\x00\x01\x02eval(llm_output)\x00")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_bad.py").write_text("eval(llm_output)\n", encoding="utf-8")
    (tmp_path / "clean.py").write_text("x = 1 + 1\n", encoding="utf-8")

    report_all = scan_path(tmp_path, exclude_tests=False)
    assert report_all.scanned_files == 2
    assert len(report_all.findings) == 1

    report_prod = scan_path(tmp_path, exclude_tests=True)
    assert report_prod.scanned_files == 1
    assert report_prod.findings == []


def test_policy_config_risk_tiering_and_time_bound_exceptions(tmp_path: Path) -> None:
    (tmp_path / "worker.py").write_text(UNBOUNDED_OPENAI_SRC, encoding="utf-8")
    (tmp_path / ".ashguard.toml").write_text(
        """
[system]
name = "Batch Summarizer"
risk_tier = "tier-1-high"
data_classification = "confidential"
model_owner = "Alice Smith"
security_reviewer = "Bob Jones"
governance_approver = "MRM Board"

[[exceptions]]
rule_id = "ASH-LLM04-001"
file_path = "worker.py"
owner = "Alice Smith"
approver = "MRM Board"
justification = "Internal batch summarizer capped by upstream org token budget."
compensating_control = "Hard daily budget ceiling + job timeout."
expires_on = "2027-06-30"
""",
        encoding="utf-8",
    )

    active_report = scan_path(tmp_path, as_of_date=date(2026, 12, 26))
    assert active_report.findings == []
    assert len(active_report.accepted_findings) == 1
    assert active_report.expired_exceptions == []
    assert active_report.readiness_score == 100

    card_md = render_governance_card(active_report)
    assert "Batch Summarizer" in card_md
    assert "Tier 1 — High Risk" in card_md
    assert "Approved Risk Exceptions Register" in card_md
    assert "MRM Board" in card_md
    assert "Alice Smith" in card_md

    html = render_html_report(active_report)
    assert "Approved Risk Exceptions Register" in html
    assert "2027-06-30" in html

    expired_report = scan_path(tmp_path, as_of_date=date(2027, 7, 1))
    assert len(expired_report.findings) == 1
    assert expired_report.accepted_findings == []
    assert len(expired_report.expired_exceptions) == 1
    assert expired_report.compliance_status == "EXPIRED EXCEPTION"


def test_cli_enforces_risk_tier_and_expired_exception_gates(
    tmp_path: Path, cli_runner: CliRunner
) -> None:
    (tmp_path / "svc.py").write_text(UNBOUNDED_OPENAI_SRC, encoding="utf-8")

    # Tier 1 fails on MEDIUM (ASH-LLM04-001) without an explicit --fail-on flag
    (tmp_path / ".ashguard.toml").write_text(
        '[system]\nrisk_tier = "tier-1-high"\n', encoding="utf-8"
    )
    assert cli_runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"]).exit_code == 1

    # Tier 3 only fails on CRITICAL
    (tmp_path / ".ashguard.toml").write_text(
        '[system]\nrisk_tier = "tier-3-low"\n', encoding="utf-8"
    )
    assert cli_runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"]).exit_code == 0

    # Expired exceptions fail CI regardless of risk tier
    (tmp_path / ".ashguard.toml").write_text(
        '[system]\nrisk_tier = "tier-3-low"\n'
        '[[exceptions]]\n'
        'rule_id = "ASH-LLM04-001"\n'
        'file_path = "svc.py"\n'
        'owner = "Dev"\n'
        'approver = "MRM"\n'
        'justification = "Temporary"\n'
        'compensating_control = "Budget cap"\n'
        'expires_on = "2020-01-01"\n',
        encoding="utf-8",
    )
    assert cli_runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"]).exit_code == 1


def test_markdown_card_and_html_dashboard_rendering(
    tmp_path: Path, vulnerable_report: AuditReport
) -> None:
    card_md = render_governance_card(vulnerable_report)
    for expected in (
        "## 1. MAP",
        "## 2. MEASURE",
        "## 3. MANAGE",
        "## 4. GOVERN",
        "Multi-Framework Control Crosswalk Matrix",
        "NIST AI 600-1",
        "ISO/IEC 42001",
        "EU AI Act",
        "Evidence Digest (SHA-256)",
        "gpt-4o-mini",
        "ASH-LLM01-001",
        "OpenAI",
    ):
        assert expected in card_md

    assert write_governance_card(vulnerable_report, tmp_path / "AI_GOVERNANCE_CARD.md").is_file()

    html = render_html_report(vulnerable_report)
    for expected in (
        "#0B0D10",
        "#26292E",
        "NIST AI RMF 1.0 Posture",
        "ISO 42001",
        "SOC 2",
        "ATLAS",
        "gpt-4o-mini",
        "Copy fix",
        "ASH-LLM02-001",
    ):
        assert expected in html
    assert "backdrop-filter" not in html
    assert "https://cdn." not in html
    assert "fonts.googleapis.com" not in html

    assert write_html_report(vulnerable_report, tmp_path / "ashguard-report.html").is_file()


def test_cli_scan_fail_on_exit_codes_and_all_outputs(
    tmp_path: Path, cli_runner: CliRunner
) -> None:
    res_fail = cli_runner.invoke(
        app,
        [
            "scan",
            str(VULNERABLE_FIXTURE),
            "--format",
            "all",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "high",
        ],
    )
    assert res_fail.exit_code == 1
    assert (tmp_path / "ashguard-report.html").is_file()
    assert (tmp_path / "ashguard-report.json").is_file()
    assert (tmp_path / "ashguard-report.sarif").is_file()
    assert (tmp_path / "AI_GOVERNANCE_CARD.md").is_file()

    data = json.loads((tmp_path / "ashguard-report.json").read_text(encoding="utf-8"))
    assert data["evidence_sha256"]
    assert "gpt-4o-mini" in data["detected_models"]
    assert data["findings"][0]["controls"]["iso_42001"]

    res_pass = cli_runner.invoke(
        app,
        ["scan", str(CLEAN_FIXTURE), "--format", "terminal", "--fail-on", "low"],
    )
    assert res_pass.exit_code == 0


def test_cli_card_init_ci_and_init_config(tmp_path: Path, cli_runner: CliRunner) -> None:
    out_card = tmp_path / "CUSTOM_CARD.md"
    res_card = cli_runner.invoke(
        app, ["card", str(VULNERABLE_FIXTURE), "--output", str(out_card)]
    )
    assert res_card.exit_code == 0
    assert out_card.is_file()
    assert "NIST AI RMF" in out_card.read_text(encoding="utf-8")

    res_ci = cli_runner.invoke(app, ["init-ci", "--path", str(tmp_path)])
    assert res_ci.exit_code == 0
    workflow = tmp_path / ".github" / "workflows" / "ashguard.yml"
    assert workflow.is_file()
    assert "ashguard scan" in workflow.read_text(encoding="utf-8")

    res_cfg = cli_runner.invoke(app, ["init-config", "--path", str(tmp_path)])
    assert res_cfg.exit_code == 0
    cfg_file = tmp_path / ".ashguard.toml"
    assert cfg_file.is_file()
    assert "risk_tier" in cfg_file.read_text(encoding="utf-8")
