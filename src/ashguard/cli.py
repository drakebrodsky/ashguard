"""Typer CLI entrypoints for Ashguard (`scan`, `card`, `init-ci`, `init-config`)."""

from __future__ import annotations

import os
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from ashguard import __version__
from ashguard.config import SAMPLE_CONFIG_TEMPLATE, load_config
from ashguard.models import AuditReport, Severity
from ashguard.reporters.html_dashboard import write_html_report
from ashguard.reporters.nist_card import write_governance_card
from ashguard.reporters.sarif_reporter import write_sarif_report
from ashguard.reporters.terminal import render_terminal_report
from ashguard.scanner import scan_path

app = typer.Typer(
    name="ashguard",
    help="Zero-API-cost offline static security auditor & NIST AI RMF governance card generator.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()

DEFAULT_CODEOWNERS = "@org/appsec-team @org/model-risk-committee"

GITHUB_WORKFLOW_TEMPLATE = """name: Ashguard AI Security & Governance Audit

on:
  push:
    branches: [ main, master ]
  pull_request:
    branches: [ main, master ]
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  ashguard-audit:
    name: OWASP LLM & NIST AI RMF Audit
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Ashguard
        run: pip install ashguard

      - name: Run Ashguard security scan & policy-diff audit
        run: |
          ashguard scan . \\
            --format all \\
            --strict-policy \\
            --output-dir ashguard-artifacts \\
            --fail-on high

      - name: Upload Ashguard reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: ashguard-governance-reports
          path: |
            ashguard-artifacts/ashguard-report.html
            ashguard-artifacts/ashguard-report.json
            ashguard-artifacts/ashguard-report.sarif
            ashguard-artifacts/AI_GOVERNANCE_CARD.md
          retention-days: 30
"""


class OutputFormat(str, Enum):
    terminal = "terminal"
    html = "html"
    json = "json"
    sarif = "sarif"
    all = "all"


def _emit_github_step_summary(report: AuditReport) -> None:
    """Write a prominent Markdown policy-diff warning to GITHUB_STEP_SUMMARY if in GitHub Actions."""
    summary_path_str = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path_str or not report.policy_change.detected:
        return

    pc = report.policy_change
    alert_kind = "CAUTION" if pc.is_weakening else "WARNING"
    heading = (
        "Governance Policy Weakened — Mandatory AppSec / MRM Review Required"
        if pc.is_weakening
        else "Governance Policy Modified (.ashguard.toml)"
    )
    bullet_lines = "\n".join(f"> - {reason}" for reason in pc.summary_reasons)
    block = (
        f"\n> [!{alert_kind}]\n"
        f"> **{heading}**\n>\n"
        f"> `.ashguard.toml` changed relative to `{pc.base_ref or 'HEAD'}`:\n"
        f"{bullet_lines}\n>\n"
        "> Verify CODEOWNERS approval before merging.\n"
    )
    try:
        with Path(summary_path_str).open("a", encoding="utf-8") as fh:
            fh.write(block)
    except OSError:
        pass


def _upsert_codeowners(repo_root: Path, owners: str, force: bool = False) -> tuple[Path, str]:
    """Create or safely append Ashguard policy ownership rules in `.github/CODEOWNERS`."""
    github_dir = repo_root / ".github"
    github_dir.mkdir(parents=True, exist_ok=True)
    codeowners_file = github_dir / "CODEOWNERS"

    policy_rule = f".ashguard.toml {owners}"
    workflow_rule = f".github/workflows/ashguard.yml {owners}"
    block = (
        "# Ashguard AI Governance Policy Ownership (Segregation of Duties)\n"
        "# Require AppSec & Model Risk Management approval for policy, exception, or CI gate edits.\n"
        f"{policy_rule}\n"
        f"{workflow_rule}\n"
    )

    if not codeowners_file.exists():
        codeowners_file.write_text(block, encoding="utf-8")
        return codeowners_file, "created"

    existing = codeowners_file.read_text(encoding="utf-8")
    existing_lines = [line.strip() for line in existing.splitlines() if line.strip() and not line.strip().startswith("#")]

    has_policy_rule = any(line.startswith(".ashguard.toml") for line in existing_lines)
    has_workflow_rule = any(line.startswith(".github/workflows/ashguard.yml") for line in existing_lines)

    if has_policy_rule and has_workflow_rule and not force:
        return codeowners_file, "unchanged"

    lines_to_append: list[str] = []
    if not has_policy_rule or force:
        lines_to_append.append(policy_rule)
    if not has_workflow_rule or force:
        lines_to_append.append(workflow_rule)

    if force:
        # Remove prior Ashguard rule lines before appending refreshed rules
        filtered = [
            line
            for line in existing.splitlines()
            if not line.strip().startswith((".ashguard.toml", ".github/workflows/ashguard.yml"))
        ]
        prefix = "\n".join(filtered).rstrip()
        new_content = f"{prefix}\n\n{block}" if prefix else block
        codeowners_file.write_text(new_content, encoding="utf-8")
        return codeowners_file, "updated"

    separator = "\n\n" if existing.strip() else ""
    append_block = (
        f"{separator}# Ashguard AI Governance Policy Ownership (Segregation of Duties)\n"
        + "\n".join(lines_to_append)
        + "\n"
    )
    codeowners_file.write_text(existing.rstrip() + append_block, encoding="utf-8")
    return codeowners_file, "appended"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold #F59E0B]ashguard[/bold #F59E0B] v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        callback=_version_callback,
        is_eager=True,
        help="Show Ashguard version and exit.",
    ),
) -> None:
    """Ashguard: Offline static security auditor for LLM & AI agent repositories."""


@app.command()
def scan(
    path: Path = typer.Argument(
        Path("."),
        help="File or repository directory to scan.",
        exists=True,
        resolve_path=False,
    ),
    format: OutputFormat = typer.Option(
        OutputFormat.terminal,
        "--format",
        "-f",
        case_sensitive=False,
        help="Output format: terminal, html, json, sarif, or all (terminal + HTML + JSON + SARIF + NIST card).",
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if findings meet or exceed severity (low|medium|high|critical). Overrides .ashguard.toml.",
    ),
    output_dir: Path = typer.Option(
        Path("."),
        "--output-dir",
        "-o",
        help="Directory where generated report artifacts are saved.",
    ),
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Explicit path to a .ashguard.toml policy configuration file.",
    ),
    exclude_tests: bool = typer.Option(
        False,
        "--exclude-tests",
        help="Exclude test directories and test/fixture files from production readiness scoring.",
    ),
    strict_policy: bool = typer.Option(
        False,
        "--strict-policy",
        help="Inspect Git diff for `.ashguard.toml` changes (risk-tier downgrades, new exceptions) and emit prominent PR warning banners.",
    ),
    policy_base_ref: Optional[str] = typer.Option(
        None,
        "--policy-base-ref",
        help="Optional Git base ref (e.g. origin/main) for --strict-policy diffing (defaults to GITHUB_BASE_REF or HEAD).",
    ),
) -> None:
    """Scan a repository or source file for OWASP LLM Top 10 & AI governance risks."""
    cli_threshold: Optional[Severity] = None
    if fail_on is not None:
        try:
            cli_threshold = Severity.from_str(fail_on)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            raise typer.Exit(code=2) from exc

    try:
        loaded_config = load_config(path, explicit_config=config)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    effective_threshold = cli_threshold or loaded_config.effective_fail_on
    report = scan_path(
        path,
        config=loaded_config,
        exclude_tests=exclude_tests,
        strict_policy=strict_policy,
        policy_base_ref=policy_base_ref,
    )

    if format in (OutputFormat.html, OutputFormat.json, OutputFormat.sarif, OutputFormat.all):
        output_dir.mkdir(parents=True, exist_ok=True)

    written_artifacts: list[Path] = []

    if format in (OutputFormat.terminal, OutputFormat.all):
        render_terminal_report(report, console=console)

    if format in (OutputFormat.html, OutputFormat.all):
        html_path = write_html_report(report, output_dir / "ashguard-report.html")
        written_artifacts.append(html_path)

    if format in (OutputFormat.json, OutputFormat.all):
        json_path = output_dir / "ashguard-report.json"
        json_path.write_text(report.to_json(), encoding="utf-8")
        written_artifacts.append(json_path)

    if format in (OutputFormat.sarif, OutputFormat.all):
        sarif_path = write_sarif_report(report, output_dir / "ashguard-report.sarif")
        written_artifacts.append(sarif_path)

    if format == OutputFormat.all:
        card_path = write_governance_card(report, output_dir / "AI_GOVERNANCE_CARD.md")
        written_artifacts.append(card_path)

    if strict_policy and report.policy_change.detected:
        _emit_github_step_summary(report)
        if format not in (OutputFormat.terminal, OutputFormat.all):
            reasons = "\n".join(f"  - {r}" for r in report.policy_change.summary_reasons)
            console.print(
                Panel(
                    f"[bold #EF4444]Governance Policy Modified (.ashguard.toml)[/bold #EF4444]\n"
                    f"{reasons}\n"
                    "[dim]Require CODEOWNERS (AppSec / MRM) review before merging.[/dim]",
                    title="[bold #F59E0B]Strict Policy Alert[/bold #F59E0B]",
                    border_style="#EF4444" if report.policy_change.is_weakening else "#F59E0B",
                )
            )

    if written_artifacts:
        lines = "\n".join(f"  [bold #F59E0B]>[/bold #F59E0B] {p}" for p in written_artifacts)
        console.print(
            Panel(
                lines,
                title="[bold #F59E0B]Generated Artifacts[/bold #F59E0B]",
                border_style="#30363D",
                padding=(0, 1),
            )
        )

    if report.expired_exceptions:
        console.print(
            f"[bold #EF4444]Policy gate failed:[/bold #EF4444] "
            f"{len(report.expired_exceptions)} expired risk exception(s) must be remediated or renewed."
        )
        raise typer.Exit(code=1)

    if effective_threshold is not None and report.has_findings_at_or_above(effective_threshold):
        console.print(
            f"[bold #EF4444]Policy gate failed:[/bold #EF4444] Found issues at or above "
            f"[bold]{effective_threshold.value}[/bold] severity."
        )
        raise typer.Exit(code=1)


@app.command()
def card(
    path: Path = typer.Argument(
        Path("."),
        help="File or repository directory to audit for the NIST AI RMF governance card.",
        exists=True,
        resolve_path=False,
    ),
    output: Path = typer.Option(
        Path("AI_GOVERNANCE_CARD.md"),
        "--output",
        "-o",
        help="Destination path for the generated Markdown governance card.",
    ),
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Explicit path to a .ashguard.toml policy configuration file.",
    ),
    exclude_tests: bool = typer.Option(
        False,
        "--exclude-tests",
        help="Exclude test directories and test/fixture files from governance evaluation.",
    ),
    strict_policy: bool = typer.Option(
        False,
        "--strict-policy",
        help="Detect `.ashguard.toml` changes vs Git base ref and include a policy-change alert banner.",
    ),
    policy_base_ref: Optional[str] = typer.Option(
        None,
        "--policy-base-ref",
        help="Optional Git base ref for --strict-policy diffing.",
    ),
) -> None:
    """Auto-generate a NIST AI RMF & multi-framework AI_GOVERNANCE_CARD.md for a repository."""
    try:
        loaded_config = load_config(path, explicit_config=config)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    report = scan_path(
        path,
        config=loaded_config,
        exclude_tests=exclude_tests,
        strict_policy=strict_policy,
        policy_base_ref=policy_base_ref,
    )
    output_path = write_governance_card(report, output)
    if strict_policy and report.policy_change.detected:
        _emit_github_step_summary(report)

    console.print(
        Panel(
            f"[bold #10B981]Generated NIST AI RMF Governance Card[/bold #10B981]\n"
            f"  Target: [bold]{report.target_path}[/bold]\n"
            f"  Readiness Score: [bold #F59E0B]{report.readiness_score}/100[/bold #F59E0B] "
            f"(Grade {report.risk_grade})\n"
            f"  Findings: [bold]{len(report.findings)}[/bold] open, "
            f"[bold]{len(report.accepted_findings)}[/bold] risk-accepted across "
            f"[bold]{report.scanned_files}[/bold] scanned file(s)\n"
            f"  Evidence SHA-256: [dim]{report.evidence_sha256[:16]}...[/dim]\n"
            f"  Output: [bold]{output_path}[/bold]",
            title="[bold #F59E0B]Ashguard Governance Card[/bold #F59E0B]",
            border_style="#F59E0B",
        )
    )


@app.command("init-ci")
def init_ci(
    path: Path = typer.Option(
        Path("."),
        "--path",
        "-p",
        help="Target repository root where .github/workflows/ashguard.yml will be created.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Overwrite existing workflow and refresh CODEOWNERS entries.",
    ),
    codeowners: bool = typer.Option(
        True,
        "--codeowners/--no-codeowners",
        help="Scaffold or append `.github/CODEOWNERS` rules protecting `.ashguard.toml` and CI workflow.",
    ),
    owners: str = typer.Option(
        DEFAULT_CODEOWNERS,
        "--owners",
        help="Space-separated GitHub teams/users assigned in `.github/CODEOWNERS`.",
    ),
) -> None:
    """Write a reusable GitHub Actions workflow and optional CODEOWNERS segregation-of-duties rules."""
    workflow_dir = path / ".github" / "workflows"
    workflow_file = workflow_dir / "ashguard.yml"

    if workflow_file.exists() and not force:
        console.print(
            f"[bold #F59E0B]Workflow already exists:[/bold #F59E0B] {workflow_file}\n"
            "Pass [bold]--force[/bold] to overwrite."
        )
        raise typer.Exit(code=1)

    workflow_dir.mkdir(parents=True, exist_ok=True)
    workflow_file.write_text(GITHUB_WORKFLOW_TEMPLATE, encoding="utf-8")

    codeowners_line = "  CODEOWNERS: [dim]skipped (--no-codeowners)[/dim]"
    branch_protection_tip = ""
    if codeowners:
        co_path, co_action = _upsert_codeowners(path, owners=owners.strip() or DEFAULT_CODEOWNERS, force=force)
        codeowners_line = f"  CODEOWNERS: [bold]{co_path}[/bold] ({co_action} -> [dim]{owners}[/dim])"
        branch_protection_tip = (
            "\n\n[bold #F59E0B]Segregation-of-Duties Next Step (Branch Protection):[/bold #F59E0B]\n"
            "  In GitHub -> Settings -> Branches / Rulesets, enable\n"
            "  [bold]\"Require review from Code Owners\"[/bold] on main/master so developers cannot\n"
            "  self-approve `.ashguard.toml` risk-tier downgrades or `[[exceptions]]` waivers."
        )

    console.print(
        Panel(
            f"[bold #10B981]Created GitHub Actions workflow (--strict-policy enabled)[/bold #10B981]\n"
            f"  Workflow:   [bold]{workflow_file}[/bold]\n"
            f"{codeowners_line}\n"
            f"  Triggers:   push & pull_request on main/master + workflow_dispatch"
            f"{branch_protection_tip}",
            title="[bold #F59E0B]Ashguard CI & Governance Initialized[/bold #F59E0B]",
            border_style="#10B981",
        )
    )


@app.command("init-config")
def init_config(
    path: Path = typer.Option(
        Path("."),
        "--path",
        "-p",
        help="Target repository root where .ashguard.toml will be created.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Overwrite an existing .ashguard.toml file.",
    ),
) -> None:
    """Scaffold a policy-as-code `.ashguard.toml` with SR 11-7 risk tiering & exception register."""
    cfg_file = path / ".ashguard.toml"
    if cfg_file.exists() and not force:
        console.print(
            f"[bold #F59E0B]Config already exists:[/bold #F59E0B] {cfg_file}\n"
            "Pass [bold]--force[/bold] to overwrite."
        )
        raise typer.Exit(code=1)

    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.write_text(SAMPLE_CONFIG_TEMPLATE, encoding="utf-8")
    console.print(
        Panel(
            f"[bold #10B981]Created Ashguard Policy Configuration[/bold #10B981]\n"
            f"  Path: [bold]{cfg_file}[/bold]\n"
            f"  Includes: SR 11-7 risk tiering, sign-off owners, and time-bound risk exceptions",
            title="[bold #F59E0B]Ashguard Policy Initialized[/bold #F59E0B]",
            border_style="#10B981",
        )
    )


if __name__ == "__main__":
    app()
