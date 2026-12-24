"""Comprehensive test suite for Ashguard rules, GRC policies, crosswalks, CLI, and reporters."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from typer.testing import CliRunner

from ashguard.cli import app
from ashguard.models import NistFunction, Severity
from ashguard.reporters.html_dashboard import render_html_report, write_html_report
from ashguard.reporters.nist_card import render_governance_card, write_governance_card
from ashguard.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_FIXTURE = FIXTURES_DIR / "vulnerable_agent.py"
CLEAN_FIXTURE = FIXTURES_DIR / "clean_app.py"

runner = CliRunner()


def test_vulnerable_agent_triggers_all_expected_owasp_categories() -> None:
    report = scan_path(VULNERABLE_FIXTURE)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 1
    assert "ASH-LLM01-001" in rule_ids  # Prompt injection
    assert "ASH-LLM02-001" in rule_ids  # eval(llm_output)
    assert "ASH-LLM02-002" in rule_ids  # os.system
    assert "ASH-LLM02-003" in rule_ids  # subprocess shell=True
    assert "ASH-LLM02-004" in rule_ids  # raw SQL f-string
    assert "ASH-LLM03-001" in rule_ids  # torch.load(weights_only=False) & pickle.loads
    assert "ASH-LLM04-001" in rule_ids  # missing max_tokens
    assert "ASH-LLM10-001" in rule_ids  # missing timeout
    assert "ASH-LLM06-001" in rule_ids  # hardcoded API key
    assert "ASH-LLM06-002" in rule_ids  # raw prompt logging
    assert "ASH-LLM06-003" in rule_ids  # system prompt embedded secret

    assert report.readiness_score < 35
    assert report.risk_grade == "F"
    assert "OpenAI" in report.detected_providers
    assert "PyTorch" in report.detected_frameworks
    assert "gpt-4o-mini" in report.detected_models
    assert len(report.evidence_sha256) == 64

    # Verify every finding contains all required structured fields & multi-framework crosswalks
    for finding in report.findings:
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


def test_clean_app_has_zero_false_positives() -> None:
    report = scan_path(CLEAN_FIXTURE)
    assert report.scanned_files == 1
    assert report.findings == []
    assert report.readiness_score == 100
    assert report.risk_grade == "A"
    assert report.compliance_status == "READY FOR REVIEW"
    assert "gpt-4o-mini" in report.detected_models


def test_ast_stack_detection_avoids_string_literal_false_positives() -> None:
    # Scanning ashguard's own source tree must not hallucinate AI SDK imports from regex strings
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
    ts_file = tmp_path / "agent.tsx"
    ts_file.write_text(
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

    reqs = tmp_path / "requirements.txt"
    reqs.write_text("openai>=1.0.0\nlangchain\ntorch==2.5.1\n", encoding="utf-8")

    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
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
    assert "ASH-LLM01-001" in rule_ids
    assert "ASH-LLM02-001" in rule_ids
    assert "ASH-LLM02-005" in rule_ids
    assert "ASH-LLM04-001" in rule_ids
    assert "ASH-LLM10-001" in rule_ids
    assert "ASH-LLM06-002" in rule_ids
    assert "ASH-LLM03-002" in rule_ids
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

    # Without exclude_tests: tests/test_bad.py is scanned
    report_all = scan_path(tmp_path, exclude_tests=False)
    assert report_all.scanned_files == 2
    assert len(report_all.findings) == 1

    # With exclude_tests=True: only production clean.py is scanned
    report_prod = scan_path(tmp_path, exclude_tests=True)
    assert report_prod.scanned_files == 1
    assert report_prod.findings == []


def test_policy_config_risk_tiering_and_time_bound_exceptions(tmp_path: Path) -> None:
    app_file = tmp_path / "worker.py"
    app_file.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI(timeout=30.0)\n"
        "def run(msg: str):\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role':'user','content':msg}])\n",
        encoding="utf-8",
    )

    cfg = tmp_path / ".ashguard.toml"
    cfg.write_text(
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

    # 1) Active exception suppresses finding and populates Approved Risk Exceptions Register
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

    # 2) Expired exception re-activates finding and flags expired_exceptions
    expired_report = scan_path(tmp_path, as_of_date=date(2027, 7, 1))
    assert len(expired_report.findings) == 1
    assert expired_report.accepted_findings == []
    assert len(expired_report.expired_exceptions) == 1
    assert expired_report.compliance_status == "EXPIRED EXCEPTION"


def test_cli_enforces_risk_tier_and_expired_exception_gates(tmp_path: Path) -> None:
    app_file = tmp_path / "svc.py"
    app_file.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI(timeout=30.0)\n"
        "def ask(q: str):\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role':'user','content':q}])\n",
        encoding="utf-8",
    )

    # Tier 1 High Risk fails automatically on MEDIUM (ASH-LLM04-001) without passing --fail-on
    (tmp_path / ".ashguard.toml").write_text(
        '[system]\nrisk_tier = "tier-1-high"\n', encoding="utf-8"
    )
    res_t1 = runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"])
    assert res_t1.exit_code == 1

    # Tier 3 Low Risk passes on MEDIUM (only fails on CRITICAL)
    (tmp_path / ".ashguard.toml").write_text(
        '[system]\nrisk_tier = "tier-3-low"\n', encoding="utf-8"
    )
    res_t3 = runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"])
    assert res_t3.exit_code == 0

    # Expired exception fails CI even in Tier 3 Low Risk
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
    res_exp = runner.invoke(app, ["scan", str(tmp_path), "--format", "terminal"])
    assert res_exp.exit_code == 1


def test_markdown_card_and_html_dashboard_rendering(tmp_path: Path) -> None:
    report = scan_path(VULNERABLE_FIXTURE)

    card_md = render_governance_card(report)
    assert "## 1. MAP" in card_md
    assert "## 2. MEASURE" in card_md
    assert "## 3. MANAGE" in card_md
    assert "## 4. GOVERN" in card_md
    assert "Multi-Framework Control Crosswalk Matrix" in card_md
    assert "NIST AI 600-1" in card_md
    assert "ISO/IEC 42001" in card_md
    assert "EU AI Act" in card_md
    assert "Evidence Digest (SHA-256)" in card_md
    assert "gpt-4o-mini" in card_md
    assert "ASH-LLM01-001" in card_md
    assert "OpenAI" in card_md

    card_file = write_governance_card(report, tmp_path / "AI_GOVERNANCE_CARD.md")
    assert card_file.is_file()

    html = render_html_report(report)
    assert "#0B0D10" in html
    assert "#26292E" in html
    assert "backdrop-filter" not in html
    assert "NIST AI RMF 1.0 Posture" in html
    assert "ISO 42001" in html
    assert "SOC 2" in html
    assert "ATLAS" in html
    assert "gpt-4o-mini" in html
    assert "Copy fix" in html
    assert "ASH-LLM02-001" in html
    # Zero external CDN links
    assert "https://cdn." not in html
    assert "fonts.googleapis.com" not in html

    html_file = write_html_report(report, tmp_path / "ashguard-report.html")
    assert html_file.is_file()


def test_cli_scan_fail_on_exit_codes_and_all_outputs(tmp_path: Path) -> None:
    res_fail = runner.invoke(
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

    res_pass = runner.invoke(
        app,
        ["scan", str(CLEAN_FIXTURE), "--format", "terminal", "--fail-on", "low"],
    )
    assert res_pass.exit_code == 0


def test_cli_card_init_ci_and_init_config(tmp_path: Path) -> None:
    out_card = tmp_path / "CUSTOM_CARD.md"
    res_card = runner.invoke(app, ["card", str(VULNERABLE_FIXTURE), "--output", str(out_card)])
    assert res_card.exit_code == 0
    assert out_card.is_file()
    assert "NIST AI RMF" in out_card.read_text(encoding="utf-8")

    res_ci = runner.invoke(app, ["init-ci", "--path", str(tmp_path)])
    assert res_ci.exit_code == 0
    workflow = tmp_path / ".github" / "workflows" / "ashguard.yml"
    assert workflow.is_file()
    assert "ashguard scan" in workflow.read_text(encoding="utf-8")

    res_cfg = runner.invoke(app, ["init-config", "--path", str(tmp_path)])
    assert res_cfg.exit_code == 0
    cfg_file = tmp_path / ".ashguard.toml"
    assert cfg_file.is_file()
    assert "risk_tier" in cfg_file.read_text(encoding="utf-8")
