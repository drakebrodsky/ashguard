"""Rich terminal UI reporter for Ashguard audit reports."""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from ashguard.models import AuditReport, Finding, NistFunction, Severity

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#EF4444",
    Severity.HIGH: "#F97316",
    Severity.MEDIUM: "#F59E0B",
    Severity.LOW: "#38BDF8",
}

NIST_DESCRIPTIONS: dict[NistFunction, str] = {
    NistFunction.GOVERN: "Policies, credentials & agency bounds",
    NistFunction.MAP: "Supply chain, dependencies & model provenance",
    NistFunction.MEASURE: "Token limits, timeouts & runtime guardrails",
    NistFunction.MANAGE: "Prompt injection & output handling controls",
}


def _score_color(score: int) -> str:
    if score >= 85:
        return "#10B981"
    if score >= 60:
        return "#F59E0B"
    return "#EF4444"


def _progress_bar(score: int, width: int = 24) -> str:
    filled = round((score / 100) * width)
    empty = width - filled
    return f"[{'#' * filled}{'-' * empty}]"


def _guess_lexer(file_path: str) -> str:
    suffix = Path(file_path).suffix.lower()
    mapping = {
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".jsx": "jsx",
        ".tsx": "tsx",
        ".json": "json",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".toml": "toml",
    }
    return mapping.get(suffix, "text")


def _strip_line_prefixes(snippet: str) -> tuple[str, int]:
    """Convert `  12 | code` snippets into pure code plus starting line number for Rich Syntax."""
    raw_lines = snippet.splitlines()
    code_lines: list[str] = []
    start_line = 1
    for i, line in enumerate(raw_lines):
        if " | " in line:
            prefix, code = line.split(" | ", 1)
            if i == 0:
                try:
                    start_line = int(prefix.strip())
                except ValueError:
                    start_line = 1
            code_lines.append(code)
        else:
            code_lines.append(line)
    return "\n".join(code_lines), start_line


def render_terminal_report(report: AuditReport, console: Console | None = None) -> None:
    """Render the complete Ashguard security & governance audit to a Rich terminal."""
    out = console or Console()
    score = report.readiness_score
    s_color = _score_color(score)
    counts = report.severity_counts

    header_text = Text()
    header_text.append("ASHGUARD", style="bold #F59E0B")
    header_text.append("  AI Security & Multi-Framework GRC Auditor ", style="bold white")
    header_text.append(f"v{report.tool_version}\n\n", style="dim")

    header_text.append("Target: ", style="dim")
    header_text.append(f"{report.target_path}", style="bold white")
    header_text.append("   |   Files Scanned: ", style="dim")
    header_text.append(f"{report.scanned_files}", style="bold white")
    header_text.append("   |   Status: ", style="dim")
    header_text.append(f"{report.compliance_status}\n", style=f"bold {s_color}")

    header_text.append("AI Governance Readiness Score: ", style="dim")
    header_text.append(f"{score}/100 ", style=f"bold {s_color}")
    header_text.append(f"(Grade {report.risk_grade}) ", style=f"bold {s_color}")
    header_text.append(f"{_progress_bar(score)}\n", style=s_color)

    header_text.append("Findings: ", style="dim")
    header_text.append(f"CRITICAL {counts['CRITICAL']}", style="bold #EF4444")
    header_text.append("  |  ", style="dim")
    header_text.append(f"HIGH {counts['HIGH']}", style="bold #F97316")
    header_text.append("  |  ", style="dim")
    header_text.append(f"MEDIUM {counts['MEDIUM']}", style="bold #F59E0B")
    header_text.append("  |  ", style="dim")
    header_text.append(f"LOW {counts['LOW']}", style="bold #38BDF8")
    if report.accepted_findings:
        header_text.append("  |  ", style="dim")
        header_text.append(f"ACCEPTED {len(report.accepted_findings)}", style="bold #10B981")

    sys_meta = report.policy_profile.get("system", {})
    if report.policy_profile.get("config_path"):
        header_text.append("\nRisk Tier: ", style="dim")
        header_text.append(
            f"{sys_meta.get('risk_tier_label', 'Tier 2')}",
            style="bold white",
        )
        header_text.append("   |   Data Class: ", style="dim")
        header_text.append(f"{sys_meta.get('data_classification', 'internal')}", style="#E2E8F0")

    if report.detected_providers or report.detected_frameworks:
        header_text.append("\nDetected AI Stack: ", style="dim")
        stack_items = report.detected_providers + [
            f for f in report.detected_frameworks if f not in report.detected_providers
        ]
        header_text.append(", ".join(stack_items), style="#E2E8F0")

    if report.detected_models:
        header_text.append("\nDetected Models: ", style="dim")
        header_text.append(", ".join(report.detected_models), style="bold #38BDF8")

    if report.provenance.is_available:
        dirty_tag = " (dirty)" if report.provenance.is_dirty else ""
        header_text.append("\nProvenance: ", style="dim")
        header_text.append(
            f"{report.provenance.branch}@{report.provenance.commit_short}{dirty_tag}  |  "
            f"sha256:{report.evidence_sha256[:12]}",
            style="dim",
        )

    out.print()
    out.print(
        Panel(
            header_text,
            border_style="#F59E0B",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )

    if report.policy_change.detected:
        pc = report.policy_change
        banner_color = "#EF4444" if pc.is_weakening else "#F59E0B"
        banner_heading = (
            "POLICY WEAKENED (.ashguard.toml) — MANDATORY CODEOWNERS REVIEW"
            if pc.is_weakening
            else "GOVERNANCE POLICY MODIFIED (.ashguard.toml)"
        )
        reason_lines = "\n".join(f"  - {r}" for r in pc.summary_reasons)
        out.print(
            Panel(
                f"[bold {banner_color}]{banner_heading}[/bold {banner_color}]\n"
                f"[dim]Base ref:[/dim] {pc.base_ref or 'HEAD'}   [dim]|   File:[/dim] {pc.config_rel_path}\n"
                f"{reason_lines}\n"
                "[dim]Ensure AppSec / Model Risk Management (CODEOWNERS) review before merging.[/dim]",
                title=f"[bold {banner_color}]Strict Policy Diff Alert[/bold {banner_color}]",
                border_style=banner_color,
                box=box.ROUNDED,
                padding=(0, 2),
            )
        )

    if report.expired_exceptions:
        exp_lines = "\n".join(
            f"  - {e['rule_id']} in {e['file_path']} (expired {e['expires_on']}, approver: {e['approver']})"
            for e in report.expired_exceptions
        )
        out.print(
            Panel(
                f"[bold #EF4444]Expired Risk Exceptions Detected ({len(report.expired_exceptions)})[/bold #EF4444]\n"
                f"{exp_lines}",
                border_style="#EF4444",
                box=box.ROUNDED,
            )
        )

    if report.invalid_exceptions:
        inv_lines = "\n".join(
            f"  - {e['rule_id']} ({e['file_path']}): {e['reason']}"
            for e in report.invalid_exceptions
        )
        out.print(
            Panel(
                f"[bold #F59E0B]Rejected Incomplete Risk Exceptions ({len(report.invalid_exceptions)})[/bold #F59E0B]\n"
                f"{inv_lines}",
                border_style="#F59E0B",
                box=box.ROUNDED,
            )
        )

    nist_table = Table(
        title="[bold #F59E0B]NIST AI RMF 1.0 Readiness Breakdown[/bold #F59E0B]",
        box=box.SIMPLE_HEAVY,
        header_style="bold #E2E8F0",
        expand=True,
    )
    nist_table.add_column("NIST Function", style="bold white", width=14)
    nist_table.add_column("Control Focus", style="dim")
    nist_table.add_column("Open Findings", justify="right", width=14)
    nist_table.add_column("Function Score", justify="right", width=16)

    for fn in NistFunction:
        fn_score = report.nist_scores[fn.value]
        fn_count = report.nist_counts[fn.value]
        c = _score_color(fn_score)
        nist_table.add_row(
            fn.value,
            NIST_DESCRIPTIONS[fn],
            str(fn_count),
            f"[{c}]{fn_score}/100[/{c}]",
        )
    out.print(nist_table)

    if report.accepted_findings:
        exc_table = Table(
            title="[bold #10B981]Approved Time-Bound Risk Exceptions[/bold #10B981]",
            box=box.SIMPLE_HEAVY,
            header_style="bold #E2E8F0",
            expand=True,
        )
        exc_table.add_column("Rule ID", style="bold white")
        exc_table.add_column("Location")
        exc_table.add_column("Approver")
        exc_table.add_column("Expires", justify="right")
        for acc in report.accepted_findings:
            exc_table.add_row(
                acc.finding.rule_id,
                f"{acc.finding.file_path}:{acc.finding.line_number}",
                acc.approver,
                acc.expires_on,
            )
        out.print(exc_table)

    if not report.findings:
        out.print(
            Panel(
                "[bold #10B981]All checks passed.[/bold #10B981] Zero open OWASP LLM Top 10 or AI "
                "supply-chain security issues detected.",
                border_style="#10B981",
                box=box.ROUNDED,
                padding=(1, 2),
            )
        )
        return

    owasp_table = Table(
        title="[bold #F59E0B]OWASP Top 10 for LLM Applications Breakdown[/bold #F59E0B]",
        box=box.SIMPLE_HEAVY,
        header_style="bold #E2E8F0",
        expand=True,
    )
    owasp_table.add_column("OWASP Category", style="bold white")
    owasp_table.add_column("Findings", justify="right", style="bold #F59E0B", width=12)
    for category, count in report.owasp_counts.items():
        owasp_table.add_row(category, str(count))
    out.print(owasp_table)

    out.print(f"\n[bold #F59E0B]Detailed Findings ({len(report.findings)})[/bold #F59E0B]")
    for idx, finding in enumerate(report.findings, start=1):
        _render_finding_panel(finding, idx, out)


def _render_finding_panel(finding: Finding, index: int, console: Console) -> None:
    sev_color = SEVERITY_COLORS[finding.severity]
    title = (
        f"[bold {sev_color}][{finding.severity.value}][/bold {sev_color}] "
        f"[bold white]{finding.rule_id}[/bold white] - {finding.title}"
    )
    c = finding.controls
    subtitle = (
        f"NIST {c.nist_ai_rmf} | 600-1 {c.nist_ai_600_1} | "
        f"ISO {c.iso_42001} | SOC2 {c.soc2} | ATLAS {c.mitre_atlas}"
    )

    code_text, start_line = _strip_line_prefixes(finding.code_snippet)
    lexer = _guess_lexer(finding.file_path)

    console.print(
        Panel(
            f"[dim]Location:[/dim] [bold white]{finding.file_path}:{finding.line_number}[/bold white]  "
            f"[dim]|  EU AI Act:[/dim] {c.eu_ai_act}\n"
            f"[dim]Risk:[/dim] {finding.explanation}",
            title=f"#{index} {title}",
            subtitle=f"[dim]{subtitle}[/dim]",
            border_style=sev_color,
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )
    console.print(
        Syntax(
            code_text,
            lexer,
            theme="monokai",
            line_numbers=True,
            start_line=start_line,
            highlight_lines={finding.line_number},
        )
    )
    console.print(
        Panel(
            Syntax(finding.remediation_diff, "diff", theme="monokai"),
            title="[bold #10B981]Recommended Remediation[/bold #10B981]",
            border_style="#30363D",
            box=box.MINIMAL_HEAVY_HEAD,
            padding=(0, 1),
        )
    )
