"""OASIS SARIF v2.1.0 JSON reporter for GitHub Code Scanning and enterprise SIEM/GRC tools."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ashguard.models import AcceptedFinding, AuditReport, Finding, Severity

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://github.com/drakebrodsky/ashguard"
RULES_HELP_URI = "https://github.com/drakebrodsky/ashguard#detection-rules--grc-crosswalk-matrix"

SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.8",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def severity_to_sarif_level(severity: Severity) -> str:
    """Map Ashguard Severity to an OASIS SARIF v2.1.0 result level."""
    return SEVERITY_TO_SARIF_LEVEL[severity]


def _normalize_artifact_uri(file_path: str) -> str:
    """Convert a local/Windows path into a normalized POSIX relative URI for SARIF."""
    posix = file_path.replace("\\", "/").lstrip("/")
    while posix.startswith("./"):
        posix = posix[2:]
    return quote(posix, safe="/:@!$&'()*+,;=-._~")


def _rule_pascal_name(rule_id: str) -> str:
    """Produce a valid alphanumeric SARIF reportingDescriptor.name from a rule ID."""
    parts = re.split(r"[^A-Za-z0-9]+", rule_id)
    return "".join(part.capitalize() for part in parts if part) or "AshguardRule"


def _extract_fix_replacement_text(remediation_diff: str) -> str:
    """Extract clean inserted replacement lines from a unified diff snippet."""
    lines = remediation_diff.splitlines()
    added: list[str] = []
    for line in lines:
        if line.startswith("+++"):
            continue
        if line.startswith("+ "):
            added.append(line[2:])
        elif line.startswith("+"):
            added.append(line[1:])
    if added:
        return "\n".join(added)
    return remediation_diff.strip()


def _compute_line_range(finding: Finding) -> tuple[int, int]:
    """Return valid 1-indexed (startLine, endLine) bounds for a SARIF region."""
    start_line = max(1, int(finding.line_number))
    end_line = start_line
    return start_line, end_line


def _build_rule_tags(finding: Finding) -> list[str]:
    """Build deterministic security and GRC control crosswalk tags for a SARIF rule."""
    c = finding.controls
    owasp_code = finding.owasp_category.split(":", 1)[0].strip()
    return [
        "security",
        "ai-security",
        "owasp-llm",
        f"OWASP/{owasp_code}",
        f"NIST-AI-RMF/{c.nist_ai_rmf}",
        f"NIST-AI-600-1/{c.nist_ai_600_1}",
        f"ISO-42001/{c.iso_42001}",
        f"EU-AI-Act/{c.eu_ai_act}",
        f"SOC2/{c.soc2}",
        f"MITRE-ATLAS/{c.mitre_atlas}",
        f"coverage/{c.control_coverage}",
    ]


def _build_rule_descriptor(finding: Finding) -> dict[str, Any]:
    """Convert an Ashguard Finding into a SARIF v2.1.0 reportingDescriptor."""
    c = finding.controls
    help_md = (
        f"### {finding.rule_id} — {finding.title}\n\n"
        f"{finding.explanation}\n\n"
        f"**Control Crosswalk:** "
        f"OWASP `{finding.owasp_category}` | "
        f"NIST AI RMF `{c.nist_ai_rmf}` | "
        f"NIST AI 600-1 `{c.nist_ai_600_1}` | "
        f"ISO/IEC 42001 `{c.iso_42001}` | "
        f"EU AI Act `{c.eu_ai_act}` | "
        f"SOC 2 `{c.soc2}` | "
        f"MITRE ATLAS `{c.mitre_atlas}`"
    )
    if finding.remediation_diff.strip():
        help_md += f"\n\n**Recommended Remediation:**\n```diff\n{finding.remediation_diff}\n```"

    return {
        "id": finding.rule_id,
        "name": _rule_pascal_name(finding.rule_id),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.explanation},
        "helpUri": RULES_HELP_URI,
        "help": {
            "text": finding.explanation,
            "markdown": help_md,
        },
        "defaultConfiguration": {
            "level": severity_to_sarif_level(finding.severity),
        },
        "properties": {
            "precision": "high",
            "security-severity": SEVERITY_TO_SECURITY_SCORE[finding.severity],
            "owasp_category": finding.owasp_category,
            "nist_rmf_function": finding.nist_rmf_function.value,
            "control_coverage": c.control_coverage,
            "controls": c.to_dict(),
            "tags": _build_rule_tags(finding),
        },
    }


def _build_result(
    finding: Finding,
    rule_index: int,
    *,
    accepted: AcceptedFinding | None = None,
) -> dict[str, Any]:
    """Convert an Ashguard Finding (optionally risk-accepted) into a SARIF v2.1.0 result."""
    uri = _normalize_artifact_uri(finding.file_path)
    start_line, end_line = _compute_line_range(finding)
    fingerprint_seed = f"{finding.rule_id}:{uri}:{start_line}".encode("utf-8")
    primary_hash = hashlib.sha256(fingerprint_seed).hexdigest()[:32]

    region: dict[str, Any] = {
        "startLine": start_line,
        "endLine": end_line,
    }
    if finding.code_snippet.strip():
        region["snippet"] = {"text": finding.code_snippet}

    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": severity_to_sarif_level(finding.severity),
        "message": {
            "text": f"{finding.title}: {finding.explanation}",
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri,
                    },
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": primary_hash,
        },
        "properties": {
            "severity": finding.severity.value,
            "owasp_category": finding.owasp_category,
            "nist_rmf_function": finding.nist_rmf_function.value,
            "controls": finding.controls.to_dict(),
        },
    }

    if finding.remediation_diff.strip():
        replacement_text = _extract_fix_replacement_text(finding.remediation_diff)
        result["fixes"] = [
            {
                "description": {
                    "text": f"Apply recommended remediation for {finding.rule_id}",
                },
                "artifactChanges": [
                    {
                        "artifactLocation": {"uri": uri},
                        "replacements": [
                            {
                                "deletedRegion": {
                                    "startLine": start_line,
                                    "endLine": end_line,
                                },
                                "insertedContent": {
                                    "text": replacement_text,
                                },
                            }
                        ],
                    }
                ],
            }
        ]

    if accepted is not None:
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": (
                    f"{accepted.justification} "
                    f"(Compensating control: {accepted.compensating_control}; "
                    f"Owner: {accepted.owner}; Approver: {accepted.approver}; "
                    f"Expires: {accepted.expires_on})"
                ),
            }
        ]

    return result


def build_sarif_dict(report: AuditReport) -> dict[str, Any]:
    """Build an OASIS SARIF v2.1.0 compliant dictionary from an AuditReport."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}

    def _ensure_rule(finding: Finding) -> int:
        if finding.rule_id not in rule_indices:
            rule_indices[finding.rule_id] = len(rules)
            rules.append(_build_rule_descriptor(finding))
        return rule_indices[finding.rule_id]

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        idx = _ensure_rule(finding)
        results.append(_build_result(finding, idx))

    for accepted in report.accepted_findings:
        idx = _ensure_rule(accepted.finding)
        results.append(_build_result(accepted.finding, idx, accepted=accepted))

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "ashguard",
                "version": report.tool_version,
                "informationUri": TOOL_INFO_URI,
                "rules": rules,
            }
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "endTimeUtc": report.timestamp,
                "properties": {
                    "targetPath": report.target_path,
                    "scannedFiles": report.scanned_files,
                    "readinessScore": report.readiness_score,
                    "riskGrade": report.risk_grade,
                    "complianceStatus": report.compliance_status,
                    "evidenceSha256": report.evidence_sha256,
                },
            }
        ],
        "results": results,
        "properties": {
            "readinessScore": report.readiness_score,
            "riskGrade": report.risk_grade,
            "complianceStatus": report.compliance_status,
            "evidenceSha256": report.evidence_sha256,
            "provenance": report.provenance.to_dict(),
            "policyChange": report.policy_change.to_dict(),
            "controlCoverage": report.attestation_scope["control_coverage"],
            "attestationScope": report.attestation_scope,
            "detectedProviders": report.detected_providers,
            "detectedFrameworks": report.detected_frameworks,
            "detectedModels": report.detected_models,
            "acceptedFindingsCount": len(report.accepted_findings),
            "expiredExceptionsCount": len(report.expired_exceptions),
        },
    }

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def render_sarif_report(report: AuditReport, indent: int = 2) -> str:
    """Render an AuditReport as formatted OASIS SARIF v2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report), indent=indent)


def write_sarif_report(report: AuditReport, output_path: str | Path) -> Path:
    """Write the SARIF v2.1.0 report file (`ashguard-report.sarif`) to disk."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_sarif_report(report), encoding="utf-8")
    return dest
