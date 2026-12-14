"""Comprehensive test suite for Ashguard rules, scoring, CLI, and reporters."""

from __future__ import annotations

import json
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

    # Verify every finding contains all required structured fields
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


def test_clean_app_has_zero_false_positives() -> None:
    report = scan_path(CLEAN_FIXTURE)
    assert report.scanned_files == 1
    assert report.findings == []
    assert report.readiness_score == 100
    assert report.risk_grade == "A"
    assert report.compliance_status == "READY FOR REVIEW"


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
    # Ensure full secret is redacted in code_snippet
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

    # Pinned deps should not be flagged; unpinned ones should
    dep_findings = [f for f in report.findings if f.rule_id == "ASH-LLM03-002"]
    flagged_titles = " ".join(f.title for f in dep_findings)
    assert "openai" in flagged_titles
    assert "langchain" in flagged_titles
    assert "torch" not in flagged_titles
    assert "@anthropic-ai/sdk" not in flagged_titles


def test_gitignore_and_binary_file_skipping(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\nsecret_ignored.py\n", encoding="utf-8")
    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "bad.py").write_text("eval(llm_output)\n", encoding="utf-8")
    (tmp_path / "secret_ignored.py").write_text("eval(llm_output)\n", encoding="utf-8")
    (tmp_path / "binary.dat").write_bytes(b"\x00\x01\x02eval(llm_output)\x00")
    (tmp_path / "clean.py").write_text("x = 1 + 1\n", encoding="utf-8")

    report = scan_path(tmp_path)
    assert report.scanned_files == 1
    assert report.findings == []


def test_markdown_card_and_html_dashboard_rendering(tmp_path: Path) -> None:
    report = scan_path(VULNERABLE_FIXTURE)

    card_md = render_governance_card(report)
    assert "## 1. MAP" in card_md
    assert "## 2. MEASURE" in card_md
    assert "## 3. MANAGE" in card_md
    assert "## 4. GOVERN" in card_md
    assert "ASH-LLM01-001" in card_md
    assert "OpenAI" in card_md

    card_file = write_governance_card(report, tmp_path / "AI_GOVERNANCE_CARD.md")
    assert card_file.is_file()

    html = render_html_report(report)
    assert "#0B0D10" in html
    assert "#26292E" in html
    assert "backdrop-filter" not in html
    assert "NIST AI RMF 1.0 Posture" in html
    assert "Copy fix" in html
    assert "ASH-LLM02-001" in html
    # Zero external CDN links
    assert "https://cdn." not in html
    assert "fonts.googleapis.com" not in html

    html_file = write_html_report(report, tmp_path / "ashguard-report.html")
    assert html_file.is_file()


def test_cli_scan_fail_on_exit_codes_and_all_outputs(tmp_path: Path) -> None:
    # Failing scan on vulnerable fixture with --fail-on high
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
    assert (tmp_path / "AI_GOVERNANCE_CARD.md").is_file()

    # Passing scan on clean fixture with --fail-on low
    res_pass = runner.invoke(
        app,
        ["scan", str(CLEAN_FIXTURE), "--format", "terminal", "--fail-on", "low"],
    )
    assert res_pass.exit_code == 0


def test_cli_card_and_init_ci(tmp_path: Path) -> None:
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
