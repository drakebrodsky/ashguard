"""Auto-generates NIST AI RMF 1.0 & multi-framework `AI_GOVERNANCE_CARD.md` documentation."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Template

from ashguard.models import AuditReport

OWASP_CATEGORIES: list[tuple[str, str, str, str, str, str, str]] = [
    (
        "LLM01: Prompt Injection",
        "Input delimiting, sanitization & instruction isolation",
        "MANAGE 2.2",
        "MG-2.2-001",
        "A.6.2.6",
        "Art. 15 (Robustness)",
        "CC6.1 / AML.T0051",
    ),
    (
        "LLM02: Insecure Output Handling",
        "Output sandboxing, no eval/exec/shell/raw SQL",
        "MANAGE 2.4",
        "MG-2.4-002",
        "A.6.2.6",
        "Art. 15 (Robustness)",
        "CC6.1 / AML.T0051.001",
    ),
    (
        "LLM03: Supply Chain Vulnerabilities",
        "Pinned AI SDKs & safe model weight serialization",
        "MAP 1.6 / 5.1",
        "MP-4.1-002",
        "A.10.3",
        "Art. 11 (Tech Docs)",
        "CC8.1 / AML.T0010",
    ),
    (
        "LLM04/LLM10: Unbounded Consumption",
        "Explicit max_tokens & request timeout guardrails",
        "MEASURE 2.5 / 2.6",
        "MS-2.5-002",
        "A.9.3",
        "Art. 15 (Robustness)",
        "CC7.2 / AML.T0029",
    ),
    (
        "LLM05: Excessive Agency",
        "Least-privilege tool permissions & no unrestricted REPLs",
        "GOVERN 1.4",
        "GV-1.3-002",
        "A.6.2.4",
        "Art. 14 (Oversight)",
        "CC6.3 / AML.T0054",
    ),
    (
        "LLM06: Sensitive Information Disclosure",
        "No hardcoded API keys, prompt leaks, or raw payload logs",
        "GOVERN 6.1 / MANAGE 4.1",
        "GV-6.1-001",
        "A.7.3",
        "Art. 10 (Data Gov)",
        "CC6.7 / AML.T0024",
    ),
]

GOVERNANCE_CARD_TEMPLATE = Template(
    """# AI Governance & Model Risk Card{% if system.name %} — {{ system.name }}{% endif %}

> Generated automatically by **Ashguard v{{ report.tool_version }}** aligned with **NIST AI RMF 1.0**, **NIST AI 600-1 (GenAI Profile)**, **ISO/IEC 42001**, **EU AI Act**, **SOC 2**, and **OWASP Top 10 for LLM Applications**.
{% if report.policy_change.detected %}
> [!{{ "CAUTION" if report.policy_change.is_weakening else "WARNING" }}]
> **{{ "Governance Policy Weakened — Mandatory AppSec / MRM Review Required" if report.policy_change.is_weakening else "Governance Policy Modified (.ashguard.toml)" }}**
>
> `{{ report.policy_change.config_rel_path }}` was modified relative to `{{ report.policy_change.base_ref or "HEAD" }}`:
{% for reason in report.policy_change.summary_reasons -%}
> - {{ reason }}
{% endfor -%}
>
> **Action Required:** Verify `.github/CODEOWNERS` approval from AppSec / Model Risk Management before merging.
{% endif %}

| Governance Attribute | Value |
| :--- | :--- |
| **Target Repository / Path** | `{{ report.target_path }}` |
| **Risk Tier (SR 11-7 / EU AI Act)** | **{{ system.risk_tier_label }}** (`{{ system.data_classification }}`) |
| **Audit Timestamp (UTC)** | `{{ report.timestamp }}` |
| **Git Provenance** | {% if report.provenance.is_available %}`{{ report.provenance.branch }}@{{ report.provenance.commit_short }}` ({{ "dirty working tree" if report.provenance.is_dirty else "clean commit" }}){% else %}_Non-Git directory_{% endif %} |
| **Evidence Digest (SHA-256)** | `{{ report.evidence_sha256 }}` |
| **Control Coverage** | `{{ scope.control_coverage }}` (`{{ scope.verification_method }}`) |
| **Files Scanned** | {{ report.scanned_files }} |
| **AI Governance Readiness Score** | **{{ report.readiness_score }} / 100** (Grade **{{ report.risk_grade }}**) |
| **Deployment Gate Status** | **{{ report.compliance_status }}** |
| **Open Findings / Accepted Risks** | {{ report.findings | length }} open (Critical: {{ sev.CRITICAL }}, High: {{ sev.HIGH }}, Medium: {{ sev.MEDIUM }}, Low: {{ sev.LOW }}) · {{ report.accepted_findings | length }} risk-accepted |

---

## Attestation Scope & Control Boundary

**Control Coverage:** `{{ scope.control_coverage }}` | **Verification Method:** `{{ scope.verification_method }}`

### Static Code Technical Controls Verified (Automated)
{% for item in scope.in_scope -%}
- {{ item }}
{% endfor %}

### Organizational, Data, & Runtime Controls Required (Out of Scope)
{% for item in scope.out_of_scope -%}
- {{ item }}
{% endfor %}

> [!NOTE]
> **Scope & Limitations Disclaimer:** {{ scope.disclaimer }}

---

## 1. MAP — System Context, Models, Frameworks & Supply Chain Inventory

Inventory of detected AI/ML SDKs, exact model identifiers, orchestration frameworks, external model APIs, and package dependency pins discovered through offline AST & manifest inspection.

### Detected External Model Providers
{% if report.detected_providers -%}
{% for provider in report.detected_providers -%}
- **{{ provider }}**
{% endfor -%}
{% else -%}
- *No external LLM provider SDK imports detected in scanned scope.*
{% endif %}

### Detected Model Identifiers
{% if report.detected_models -%}
{% for model_id in report.detected_models -%}
- `{{ model_id }}`
{% endfor -%}
{% else -%}
- *No static literal model identifiers detected in scanned scope.*
{% endif %}

### Detected AI/ML & Application Frameworks
{% if report.detected_frameworks -%}
{% for fw in report.detected_frameworks -%}
- **{{ fw }}**
{% endfor -%}
{% else -%}
- *No AI orchestration or web frameworks detected in scanned scope.*
{% endif %}

### AI/ML Dependency Pinning Inventory
{% if report.dependencies -%}
| Package | Version Specifier | Supply Chain Status |
| :--- | :--- | :--- |
{% for pkg, spec in report.dependencies.items() -%}
| `{{ pkg }}` | `{{ spec }}` | {{ "Pinned" if spec.startswith("==") or (not spec.startswith(("^", "~", ">", "<")) and spec not in ("*", "latest", "unpinned")) else "Review Pinning" }} |
{% endfor -%}
{% else -%}
*No `requirements.txt` or `package.json` AI dependency manifests were located in the scanned path.*
{% endif %}

---

## 2. MEASURE — Automated Security & Multi-Framework Compliance Crosswalk

### NIST AI RMF 1.0 Function Scores

| NIST AI RMF Function | Open Findings | Readiness Score | Status |
| :--- | :---: | :---: | :--- |
| **GOVERN** (Policy, Secrets & Agency) | {{ nist_counts.GOVERN }} | **{{ nist_scores.GOVERN }}/100** | {{ "PASS" if nist_scores.GOVERN >= 85 else "ACTION REQUIRED" }} |
| **MAP** (Supply Chain & Provenance) | {{ nist_counts.MAP }} | **{{ nist_scores.MAP }}/100** | {{ "PASS" if nist_scores.MAP >= 85 else "ACTION REQUIRED" }} |
| **MEASURE** (Token/Timeout Guardrails) | {{ nist_counts.MEASURE }} | **{{ nist_scores.MEASURE }}/100** | {{ "PASS" if nist_scores.MEASURE >= 85 else "ACTION REQUIRED" }} |
| **MANAGE** (Prompt & Output Controls) | {{ nist_counts.MANAGE }} | **{{ nist_scores.MANAGE }}/100** | {{ "PASS" if nist_scores.MANAGE >= 85 else "ACTION REQUIRED" }} |

### Multi-Framework Control Crosswalk Matrix

| OWASP LLM Category | NIST AI RMF 1.0 | NIST AI 600-1 | ISO/IEC 42001 | EU AI Act | SOC 2 / MITRE ATLAS | Control Coverage | Open | Result |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
{% for cat, desc, rmf, g600, iso, eu, soc_atlas in owasp_matrix -%}
| **{{ cat }}** | `{{ rmf }}` | `{{ g600 }}` | `{{ iso }}` | {{ eu }} | `{{ soc_atlas }}` | `{{ scope.control_coverage }}` | {{ owasp_counts.get(cat, 0) }} | {{ "PASS" if owasp_counts.get(cat, 0) == 0 else "FAIL" }} |
{% endfor %}

---

## 3. MANAGE — Open Findings, Mitigations & Risk Exceptions Register

{% if report.expired_exceptions -%}
### Expired Risk Exceptions (Action Required)

| Rule ID | File Pattern | Owner | Approver | Expired On |
| :--- | :--- | :--- | :--- | :--- |
{% for e in report.expired_exceptions -%}
| `{{ e.rule_id }}` | `{{ e.file_path }}` | {{ e.owner }} | {{ e.approver }} | **{{ e.expires_on }}** |
{% endfor %}
{% endif %}

{% if report.findings -%}
### Open Findings

| # | Severity | Rule ID | NIST / ISO / SOC 2 | Location | Issue |
| :-: | :---: | :--- | :--- | :--- | :--- |
{% for f in report.findings -%}
| {{ loop.index }} | **{{ f.severity.value }}** | `{{ f.rule_id }}` | `{{ f.controls.nist_ai_rmf }}` · `{{ f.controls.iso_42001 }}` · `{{ f.controls.soc2 }}` | `{{ f.file_path }}:{{ f.line_number }}` | {{ f.title }} |
{% endfor %}

### Priority Remediation Playbook
{% for f in report.findings -%}
#### {{ loop.index }}. [{{ f.severity.value }}] {{ f.rule_id }} — {{ f.title }}
- **Location:** `{{ f.file_path }}:{{ f.line_number }}`
- **Crosswalk:** `{{ f.owasp_category }}` | NIST `{{ f.controls.nist_ai_rmf }}` | NIST 600-1 `{{ f.controls.nist_ai_600_1 }}` | ISO 42001 `{{ f.controls.iso_42001 }}` | {{ f.controls.eu_ai_act }} | SOC 2 `{{ f.controls.soc2 }}` | MITRE ATLAS `{{ f.controls.mitre_atlas }}`
- **Risk Summary:** {{ f.explanation }}
- **Recommended Fix:**
```diff
{{ f.remediation_diff }}
```
{% endfor -%}
{% else -%}
**No open static security findings detected.** Continue monitoring via CI/CD (`ashguard scan . --fail-on high`) on every pull request.
{% endif %}

{% if report.accepted_findings -%}
### Approved Risk Exceptions Register (Time-Bound)

| Rule ID | Location | Owner | Approver | Compensating Control | Justification | Expires On |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
{% for a in report.accepted_findings -%}
| `{{ a.finding.rule_id }}` | `{{ a.finding.file_path }}:{{ a.finding.line_number }}` | {{ a.owner }} | {{ a.approver }} | {{ a.compensating_control }} | {{ a.justification }} | `{{ a.expires_on }}` |
{% endfor %}
{% endif %}

---

## 4. GOVERN — Human Oversight & Deployment Attestation Checklist

Complete and archive this attestation alongside release artifacts prior to production promotion:

- [{{ "x" if owasp_counts.get("LLM06: Sensitive Information Disclosure", 0) == 0 else " " }}] **Credential Hygiene (LLM06 / GOVERN 6.1 / ISO A.7.3):** Zero hardcoded AI API keys in source control; secrets injected via vault/environment variables; raw prompts/PII excluded from telemetry logs.
- [{{ "x" if owasp_counts.get("LLM01: Prompt Injection", 0) == 0 else " " }}] **Prompt Injection Defense (LLM01 / MANAGE 2.2 / EU AI Act Art. 15):** Untrusted user inputs are sanitized and isolated using structural delimiters or strict role separation.
- [{{ "x" if owasp_counts.get("LLM02: Insecure Output Handling", 0) == 0 else " " }}] **Output Sandboxing (LLM02 / MANAGE 2.4 / SOC 2 CC6.1):** LLM outputs are never passed into `eval`, `exec`, shell interpreters, raw SQL, or unsanitized HTML sinks.
- [{{ "x" if owasp_counts.get("LLM05: Excessive Agency", 0) == 0 else " " }}] **Least-Privilege Agency (LLM05 / GOVERN 1.4 / EU AI Act Art. 14):** Autonomous agent tools follow least-privilege scopes with human-in-the-loop approval for destructive or external actions.
- [{{ "x" if owasp_counts.get("LLM04/LLM10: Unbounded Consumption", 0) == 0 else " " }}] **Cost & Resilience Guardrails (LLM04/LLM10 / MEASURE 2.5 / ISO A.9.3):** All model calls enforce explicit `max_tokens` / `max_output_tokens`, timeouts, and upstream rate limits.
- [{{ "x" if owasp_counts.get("LLM03: Supply Chain Vulnerabilities", 0) == 0 else " " }}] **AI Supply Chain Integrity (LLM03 / MAP 5.1 / ISO A.10.3):** AI dependencies are version-pinned and model weights use safe serialization (`safetensors` or `weights_only=True`).
- [{{ "x" if (report.expired_exceptions | length) == 0 else " " }}] **Risk Exceptions Current:** All documented risk acceptances are within their approved expiration windows with verified compensating controls.
- [ ] **Human Oversight & Escalation:** Fallback procedures, incident response owner, and model rollback plan are documented and verified.

### Model Risk Sign-Off

| Role | Assigned Owner | Decision | Date |
| :--- | :--- | :--- | :--- |
| Engineering / Model Owner | {{ system.model_owner }} | Pending | _YYYY-MM-DD_ |
| Security / AppSec Reviewer | {{ system.security_reviewer }} | Pending | _YYYY-MM-DD_ |
| AI Governance / MRM Approver | {{ system.governance_approver }} | Pending | _YYYY-MM-DD_ |
"""
)


def render_governance_card(report: AuditReport) -> str:
    """Render the NIST AI RMF & multi-framework AI_GOVERNANCE_CARD.md Markdown content."""
    sys_meta = report.policy_profile.get("system", {})
    system = {
        "name": sys_meta.get("name", ""),
        "risk_tier_label": sys_meta.get("risk_tier_label", "Tier 2 — Moderate Risk"),
        "data_classification": sys_meta.get("data_classification", "internal"),
        "model_owner": sys_meta.get("model_owner", "_TBD_"),
        "security_reviewer": sys_meta.get("security_reviewer", "_TBD_"),
        "governance_approver": sys_meta.get("governance_approver", "_TBD_"),
    }
    return GOVERNANCE_CARD_TEMPLATE.render(
        report=report,
        system=system,
        scope=report.attestation_scope,
        sev=report.severity_counts,
        nist_counts=report.nist_counts,
        nist_scores=report.nist_scores,
        owasp_counts=report.owasp_counts,
        owasp_matrix=OWASP_CATEGORIES,
    )


def write_governance_card(report: AuditReport, output_path: str | Path) -> Path:
    """Write the rendered AI_GOVERNANCE_CARD.md to disk."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_governance_card(report), encoding="utf-8")
    return dest
