"""Core data models for Ashguard findings, risk acceptances, and audit reports."""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from ashguard.crosswalk import ControlCrosswalk, get_crosswalk
from ashguard.provenance import GitProvenance, PolicyChangeAlert, compute_evidence_hash

ATTESTATION_SCOPE: dict[str, Any] = {
    "verification_method": "deterministic-static-analysis",
    "control_coverage": "partial-technical",
    "in_scope_label": "Static Code Technical Controls Verified (Automated)",
    "in_scope": [
        "OWASP LLM Top 10 static code patterns (prompt injection, insecure output handling, excessive agency, unbounded consumption, secret/prompt leakage, and unsafe model deserialization).",
        "AST and manifest inventory of hardcoded model identifiers, AI/ML SDK imports, and dependency version pinning.",
        "Policy-as-code risk tiering (.ashguard.toml), time-bound risk exception tracking, and segregation-of-duties policy-diff checks.",
        "Offline Git commit provenance (branch, SHA, working-tree state) and deterministic SHA-256 evidence digest.",
    ],
    "out_of_scope_label": "Organizational, Data, & Runtime Controls Required (Out of Scope)",
    "out_of_scope": [
        "Training and fine-tuning data provenance, licensing, lineage, and statistical bias/fairness evaluations.",
        "Runtime model behavior, output accuracy/hallucination testing, and dynamic environment-routed endpoints.",
        "Adversarial red-teaming, live penetration testing, and dynamic jailbreak/extraction resilience.",
        "Cloud infrastructure hardening, network segmentation, secrets-vault operations, and IAM access controls.",
        "Human-in-the-loop operational SOPs, incident response runbooks, governance approvals, and post-market monitoring.",
    ],
    "disclaimer": (
        "Passing Ashguard checks verify static code-level technical sub-controls only (partial-technical "
        "coverage) and do not constitute full statutory, regulatory, or certification compliance "
        "(e.g., EU AI Act, ISO/IEC 42001, NIST AI RMF, SOC 2, or Federal Reserve SR 11-7) without "
        "complementary organizational, data governance, and runtime operational evidence."
    ),
}


class Severity(str, Enum):
    """Finding severity levels ordered from highest to lowest risk."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }[self]

    @property
    def weight(self) -> int:
        """Penalty points deducted from the 100-point Governance Readiness Score."""
        return {
            Severity.CRITICAL: 20,
            Severity.HIGH: 12,
            Severity.MEDIUM: 6,
            Severity.LOW: 2,
        }[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value.lower() for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc


class NistFunction(str, Enum):
    """Core functions of the NIST AI Risk Management Framework (AI RMF 1.0)."""

    GOVERN = "GOVERN"
    MAP = "MAP"
    MEASURE = "MEASURE"
    MANAGE = "MANAGE"


@dataclass(slots=True)
class Finding:
    """A single static security or AI governance finding."""

    rule_id: str
    owasp_category: str
    nist_rmf_function: NistFunction
    severity: Severity
    file_path: str
    line_number: int
    code_snippet: str
    explanation: str
    remediation_diff: str
    title: str = ""
    controls: ControlCrosswalk = field(init=False)

    def __post_init__(self) -> None:
        if not self.title:
            self.title = f"{self.rule_id} ({self.owasp_category})"
        self.controls = get_crosswalk(self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["nist_rmf_function"] = self.nist_rmf_function.value
        data["severity"] = self.severity.value
        data["controls"] = self.controls.to_dict()
        return data


@dataclass(slots=True)
class AcceptedFinding:
    """A finding suppressed under an active, time-bound GRC risk acceptance."""

    finding: Finding
    owner: str
    approver: str
    justification: str
    compensating_control: str
    expires_on: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": self.finding.to_dict(),
            "exception": {
                "owner": self.owner,
                "approver": self.approver,
                "justification": self.justification,
                "compensating_control": self.compensating_control,
                "expires_on": self.expires_on,
            },
        }


@dataclass
class AuditReport:
    """Aggregated output of an Ashguard security & governance audit."""

    target_path: str
    scanned_files: int
    findings: list[Finding] = field(default_factory=list)
    detected_providers: list[str] = field(default_factory=list)
    detected_frameworks: list[str] = field(default_factory=list)
    detected_models: list[str] = field(default_factory=list)
    dependencies: dict[str, str] = field(default_factory=dict)
    accepted_findings: list[AcceptedFinding] = field(default_factory=list)
    expired_exceptions: list[dict[str, str]] = field(default_factory=list)
    invalid_exceptions: list[dict[str, str]] = field(default_factory=list)
    provenance: GitProvenance = field(default_factory=GitProvenance)
    policy_change: PolicyChangeAlert = field(default_factory=PolicyChangeAlert)
    policy_profile: dict[str, Any] = field(default_factory=dict)
    attestation_scope: dict[str, Any] = field(
        default_factory=lambda: copy.deepcopy(ATTESTATION_SCOPE)
    )
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    tool_version: str = "0.2.0"

    @property
    def readiness_score(self) -> int:
        """Weighted AI Governance Readiness Score from 0 (worst) to 100 (clean)."""
        penalty = sum(finding.severity.weight for finding in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.readiness_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 55:
            return "C"
        if score >= 35:
            return "D"
        return "F"

    @property
    def compliance_status(self) -> str:
        if self.expired_exceptions:
            return "EXPIRED EXCEPTION"
        score = self.readiness_score
        if score >= 85 and self.severity_counts[Severity.CRITICAL.value] == 0:
            return "READY FOR REVIEW"
        if score >= 60 and self.severity_counts[Severity.CRITICAL.value] == 0:
            return "CONDITIONAL"
        return "ACTION REQUIRED"

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def owasp_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.owasp_category] = counts.get(finding.owasp_category, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    @property
    def nist_counts(self) -> dict[str, int]:
        counts = {fn.value: 0 for fn in NistFunction}
        for finding in self.findings:
            counts[finding.nist_rmf_function.value] += 1
        return counts

    @property
    def nist_scores(self) -> dict[str, int]:
        """Per-NIST AI RMF function score (0-100) for compliance bars."""
        penalties = {fn.value: 0 for fn in NistFunction}
        for finding in self.findings:
            penalties[finding.nist_rmf_function.value] += finding.severity.weight
        return {fn: max(0, 100 - pen) for fn, pen in penalties.items()}

    @property
    def evidence_sha256(self) -> str:
        """Deterministic SHA-256 evidence digest linking findings, commit, and timestamp."""
        canonical_payload = {
            "tool_version": self.tool_version,
            "timestamp": self.timestamp,
            "target_path": self.target_path,
            "scanned_files": self.scanned_files,
            "commit_sha": self.provenance.commit_sha,
            "is_dirty": self.provenance.is_dirty,
            "findings": [
                (f.rule_id, f.file_path, f.line_number, f.severity.value)
                for f in self.findings
            ],
            "accepted": [
                (a.finding.rule_id, a.finding.file_path, a.expires_on, a.approver)
                for a in self.accepted_findings
            ],
        }
        return compute_evidence_hash(canonical_payload)

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "ashguard",
            "tool_version": self.tool_version,
            "timestamp": self.timestamp,
            "target_path": self.target_path,
            "scanned_files": self.scanned_files,
            "readiness_score": self.readiness_score,
            "risk_grade": self.risk_grade,
            "compliance_status": self.compliance_status,
            "evidence_sha256": self.evidence_sha256,
            "provenance": self.provenance.to_dict(),
            "policy_change": self.policy_change.to_dict(),
            "policy_profile": self.policy_profile,
            "attestation_scope": self.attestation_scope,
            "severity_counts": self.severity_counts,
            "owasp_counts": self.owasp_counts,
            "nist_counts": self.nist_counts,
            "nist_scores": self.nist_scores,
            "detected_providers": self.detected_providers,
            "detected_frameworks": self.detected_frameworks,
            "detected_models": self.detected_models,
            "dependencies": self.dependencies,
            "findings": [f.to_dict() for f in self.findings],
            "accepted_findings": [a.to_dict() for a in self.accepted_findings],
            "expired_exceptions": self.expired_exceptions,
            "invalid_exceptions": self.invalid_exceptions,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


# Alias for callers referencing ScanResult terminology
ScanResult = AuditReport
