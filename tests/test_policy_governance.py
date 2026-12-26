"""Tests for CODEOWNERS segregation-of-duties scaffolding and --strict-policy diff detection."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from ashguard.cli import app
from ashguard.reporters.html_dashboard import render_html_report
from ashguard.reporters.nist_card import render_governance_card
from ashguard.scanner import scan_path

runner = CliRunner()


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Dev")
    _git(repo, "config", "user.email", "dev@example.com")


def test_init_ci_scaffolds_workflow_codeowners_and_branch_protection_notice(tmp_path: Path) -> None:
    res = runner.invoke(app, ["init-ci", "--path", str(tmp_path)])
    assert res.exit_code == 0

    workflow = tmp_path / ".github" / "workflows" / "ashguard.yml"
    codeowners = tmp_path / ".github" / "CODEOWNERS"

    assert workflow.is_file()
    wf_text = workflow.read_text(encoding="utf-8")
    assert "--strict-policy" in wf_text
    assert "fetch-depth: 0" in wf_text
    assert "ashguard-report.sarif" in wf_text

    assert codeowners.is_file()
    co_text = codeowners.read_text(encoding="utf-8")
    assert ".ashguard.toml @org/appsec-team @org/model-risk-committee" in co_text
    assert ".github/workflows/ashguard.yml @org/appsec-team @org/model-risk-committee" in co_text

    # Branch protection guidance must appear in CLI output
    assert "Require review from Code Owners" in res.output


def test_init_ci_appends_to_existing_codeowners_and_supports_custom_owners(tmp_path: Path) -> None:
    github_dir = tmp_path / ".github"
    github_dir.mkdir(parents=True)
    codeowners = github_dir / "CODEOWNERS"
    codeowners.write_text("# Existing rules\n/infra/ @acme/platform\n", encoding="utf-8")

    res = runner.invoke(
        app,
        ["init-ci", "--path", str(tmp_path), "--owners", "@acme/appsec @acme/mrm"],
    )
    assert res.exit_code == 0

    co_text = codeowners.read_text(encoding="utf-8")
    assert "/infra/ @acme/platform" in co_text
    assert ".ashguard.toml @acme/appsec @acme/mrm" in co_text
    assert ".github/workflows/ashguard.yml @acme/appsec @acme/mrm" in co_text


def test_init_ci_no_codeowners_flag_skips_codeowners(tmp_path: Path) -> None:
    res = runner.invoke(app, ["init-ci", "--path", str(tmp_path), "--no-codeowners"])
    assert res.exit_code == 0
    assert (tmp_path / ".github" / "workflows" / "ashguard.yml").is_file()
    assert not (tmp_path / ".github" / "CODEOWNERS").exists()


def test_strict_policy_detects_risk_tier_downgrade_and_emits_banners(
    tmp_path: Path, monkeypatch
) -> None:
    _init_git_repo(tmp_path)

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    cfg = tmp_path / ".ashguard.toml"
    cfg.write_text(
        '[system]\nname = "Prod Agent"\nrisk_tier = "tier-1-high"\n\n[policy]\nfail_on = "medium"\n',
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "Initial baseline policy")

    # 1) Clean state: no policy drift detected
    clean_report = scan_path(tmp_path, strict_policy=True)
    assert clean_report.policy_change.detected is False
    assert "Governance Policy" not in render_governance_card(clean_report)
    assert "policy-banner" not in render_html_report(clean_report).split("</style>", 1)[1]

    # 2) Simulate PR branch weakening risk_tier, disabling a rule, and adding an exception
    _git(tmp_path, "checkout", "-b", "feat/weaken-policy")
    cfg.write_text(
        '[system]\nname = "Prod Agent"\nrisk_tier = "tier-3-low"\n\n'
        '[policy]\nfail_on = "critical"\ndisabled_rules = ["ASH-LLM01-001"]\n\n'
        '[[exceptions]]\n'
        'rule_id = "ASH-LLM04-001"\n'
        'file_path = "app.py"\n'
        'owner = "Dev"\n'
        'approver = "Self"\n'
        'justification = "Bypass"\n'
        'compensating_control = "None"\n'
        'expires_on = "2028-01-01"\n',
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".ashguard.toml")
    _git(tmp_path, "commit", "-m", "Quietly lower risk tier")

    report = scan_path(tmp_path, strict_policy=True, policy_base_ref="main")
    pc = report.policy_change
    assert pc.detected is True
    assert pc.is_weakening is True
    assert pc.risk_tier_downgraded is True
    assert pc.previous_risk_tier == "tier-1-high"
    assert pc.current_risk_tier == "tier-3-low"
    assert pc.fail_on_weakened is True
    assert pc.exceptions_added == 1
    assert pc.rules_disabled_added == ["ASH-LLM01-001"]

    # Verify CLI --strict-policy outputs banners in ALL artifacts + GITHUB_STEP_SUMMARY
    out_dir = tmp_path / "artifacts"
    summary_file = tmp_path / "gh_step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    res = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--format",
            "all",
            "--strict-policy",
            "--policy-base-ref",
            "main",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0
    assert "POLICY WEAKENED" in res.output

    card_md = (out_dir / "AI_GOVERNANCE_CARD.md").read_text(encoding="utf-8")
    assert "> [!CAUTION]" in card_md
    assert "Risk tier downgraded" in card_md
    assert "CODEOWNERS" in card_md

    html = (out_dir / "ashguard-report.html").read_text(encoding="utf-8")
    assert "policy-banner is-weakening" in html
    assert "Risk tier downgraded" in html

    json_data = json.loads((out_dir / "ashguard-report.json").read_text(encoding="utf-8"))
    assert json_data["policy_change"]["risk_tier_downgraded"] is True
    assert json_data["policy_change"]["exceptions_added"] == 1

    sarif_data = json.loads((out_dir / "ashguard-report.sarif").read_text(encoding="utf-8"))
    assert sarif_data["runs"][0]["properties"]["policyChange"]["is_weakening"] is True

    summary_md = summary_file.read_text(encoding="utf-8")
    assert "> [!CAUTION]" in summary_md
    assert "Risk tier downgraded" in summary_md
