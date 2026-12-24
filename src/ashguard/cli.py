"""Typer CLI entrypoints for Ashguard (`scan`, `card`, `init-ci`, `init-config`)."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from ashguard import __version__
from ashguard.config import SAMPLE_CONFIG_TEMPLATE, load_config
from ashguard.models import Severity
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

jobs:
  ashguard-audit:
    name: OWASP LLM & NIST AI RMF Audit
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Ashguard
        run: pip install ashguard

      - name: Run Ashguard security scan & generate governance artifacts
        run: |
          ashguard scan . \\
            --format all \\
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
            ashguard-artifacts/AI_GOVERNANCE_CARD.md
          retention-days: 30
"""


class OutputFormat(str, Enum):
    terminal = "terminal"
    html = "html"
    json = "json"
    sarif = "sarif"
    all = "all"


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
    report = scan_path(path, config=loaded_config, exclude_tests=exclude_tests)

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
) -> None:
    """Auto-generate a NIST AI RMF & multi-framework AI_GOVERNANCE_CARD.md for a repository."""
    try:
        loaded_config = load_config(path, explicit_config=config)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    report = scan_path(path, config=loaded_config, exclude_tests=exclude_tests)
    output_path = write_governance_card(report, output)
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
        help="Overwrite an existing .github/workflows/ashguard.yml file.",
    ),
) -> None:
    """Write a reusable GitHub Actions workflow (.github/workflows/ashguard.yml)."""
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
    console.print(
        Panel(
            f"[bold #10B981]Created GitHub Actions workflow[/bold #10B981]\n"
            f"  Path: [bold]{workflow_file}[/bold]\n"
            f"  Triggers: push & pull_request on main/master + workflow_dispatch",
            title="[bold #F59E0B]Ashguard CI Initialized[/bold #F59E0B]",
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
