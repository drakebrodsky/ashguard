"""Auto-generates NIST AI RMF 1.0 aligned `AI_GOVERNANCE_CARD.md` documentation."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Template

from ashguard.models import AuditReport

OWASP_CATEGORIES: list[tuple[str, str]] = [
    ("LLM01: Prompt Injection", "Input delimiting, sanitization & instruction isolation"),
    ("LLM02: Insecure Output Handling", "Output sandboxing, no eval/exec/shell/raw SQL"),
    ("LLM03: Supply Chain Vulnerabilities", "Pinned AI SDKs & safe model weight serialization"),
    ("LLM04/LLM10: Unbounded Consumption", "Explicit max_tokens & request timeout guardrails"),
    ("LLM05: Excessive Agency", "Least-privilege tool permissions & no unrestricted REPLs"),
    ("LLM06: Sensitive Information Disclosure", "No hardcoded API keys, prompt leaks, or raw payload logs"),
]

GOVERNANCE_CARD_TEMPLATE = Template(
    """# AI Governance & Model Risk Card

> Generated automatically by **Ashguard v{{ report.tool_version }}** aligned with **NIST AI RMF 1.0** and **OWASP Top 10 for LLM Applications**.

| Governance Attribute | Value |
| :--- | :--- |
| **Target Repository / Path** | `{{ report.target_path }}` |
| **Audit Timestamp (UTC)** | `{{ report.timestamp }}` |
| **Files Scanned** | {{ report.scanned_files }} |
| **AI Governance Readiness Score** | **{{ report.readiness_score }} / 100** (Grade **{{ report.risk_grade }}**) |
| **Deployment Gate Status** | **{{ report.compliance_status }}** |
| **Open Security Findings** | {{ report.findings | length }} (Critical: {{ sev.CRITICAL }}, High: {{ sev.HIGH }}, Medium: {{ sev.MEDIUM }}, Low: {{ sev.LOW }}) |

---

## 1. MAP — System Context, Frameworks & External Model Providers

Inventory of detected AI/ML SDKs, orchestration frameworks, external model APIs, and package dependency pins discovered through offline static inspection.

### Detected External Model Providers
{% if report.detected_providers -%}
{% for provider in report.detected_providers -%}
- **{{ provider }}**
{% endfor -%}
{% else -%}
- *No external LLM provider SDK imports detected in scanned scope.*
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

## 2. MEASURE — Automated Security & Guardrail Evaluation

### NIST AI RMF Function Scores

| NIST AI RMF Function | Open Findings | Readiness Score | Status |
| :--- | :---: | :---: | :--- |
| **GOVERN** (Policy, Secrets & Agency) | {{ nist_counts.GOVERN }} | **{{ nist_scores.GOVERN }}/100** | {{ "PASS" if nist_scores.GOVERN >= 85 else "ACTION REQUIRED" }} |
| **MAP** (Supply Chain & Provenance) | {{ nist_counts.MAP }} | **{{ nist_scores.MAP }}/100** | {{ "PASS" if nist_scores.MAP >= 85 else "ACTION REQUIRED" }} |
| **MEASURE** (Token/Timeout Guardrails) | {{ nist_counts.MEASURE }} | **{{ nist_scores.MEASURE }}/100** | {{ "PASS" if nist_scores.MEASURE >= 85 else "ACTION REQUIRED" }} |
| **MANAGE** (Prompt & Output Controls) | {{ nist_counts.MANAGE }} | **{{ nist_scores.MANAGE }}/100** | {{ "PASS" if nist_scores.MANAGE >= 85 else "ACTION REQUIRED" }} |

### OWASP Top 10 for LLM Applications Coverage Matrix

| OWASP Category | Control Objective | Findings | Result |
| :--- | :--- | :---: | :--- |
{% for cat, desc in owasp_matrix -%}
| **{{ cat }}** | {{ desc }} | {{ owasp_counts.get(cat, 0) }} | {{ "PASS" if owasp_counts.get(cat, 0) == 0 else "FAIL" }} |
{% endfor %}

---

## 3. MANAGE — Open Findings & Required Mitigations

{% if report.findings -%}
| # | Severity | Rule ID | OWASP Category | NIST Function | Location | Issue |
| :-: | :---: | :--- | :--- | :---: | :--- | :--- |
{% for f in report.findings -%}
| {{ loop.index }} | **{{ f.severity.value }}** | `{{ f.rule_id }}` | {{ f.owasp_category }} | `{{ f.nist_rmf_function.value }}` | `{{ f.file_path }}:{{ f.line_number }}` | {{ f.title }} |
{% endfor %}

### Priority Remediation Playbook
{% for f in report.findings -%}
#### {{ loop.index }}. [{{ f.severity.value }}] {{ f.rule_id }} — {{ f.title }}
- **Location:** `{{ f.file_path }}:{{ f.line_number }}`
- **Mapping:** `{{ f.owasp_category }}` | NIST AI RMF `{{ f.nist_rmf_function.value }}`
- **Risk Summary:** {{ f.explanation }}
- **Recommended Fix:**
```diff
{{ f.remediation_diff }}
```
{% endfor -%}
{% else -%}
**No open static security findings detected.** Continue monitoring via CI/CD (`ashguard scan . --fail-on high`) on every pull request.
{% endif %}

---

## 4. GOVERN — Human Oversight & Deployment Attestation Checklist

Complete and archive this attestation alongside release artifacts prior to production promotion:

- [{{ "x" if owasp_counts.get("LLM06: Sensitive Information Disclosure", 0) == 0 else " " }}] **Credential Hygiene (LLM06):** Zero hardcoded AI API keys in source control; secrets injected via vault/environment variables; raw prompts/PII excluded from telemetry logs.
- [{{ "x" if owasp_counts.get("LLM01: Prompt Injection", 0) == 0 else " " }}] **Prompt Injection Defense (LLM01):** Untrusted user inputs are sanitized and isolated using structural delimiters or strict role separation.
- [{{ "x" if owasp_counts.get("LLM02: Insecure Output Handling", 0) == 0 else " " }}] **Output Sandboxing (LLM02):** LLM outputs are never passed into `eval`, `exec`, shell interpreters, raw SQL, or unsanitized HTML sinks.
- [{{ "x" if owasp_counts.get("LLM05: Excessive Agency", 0) == 0 else " " }}] **Least-Privilege Agency (LLM05):** Autonomous agent tools follow least-privilege scopes with human-in-the-loop approval for destructive or external actions.
- [{{ "x" if owasp_counts.get("LLM04/LLM10: Unbounded Consumption", 0) == 0 else " " }}] **Cost & Resilience Guardrails (LLM04/LLM10):** All model calls enforce explicit `max_tokens` / `max_output_tokens`, timeouts, and upstream rate limits.
- [{{ "x" if owasp_counts.get("LLM03: Supply Chain Vulnerabilities", 0) == 0 else " " }}] **AI Supply Chain Integrity (LLM03):** AI dependencies are version-pinned and model weights use safe serialization (`safetensors` or `weights_only=True`).
- [ ] **Human Oversight & Escalation:** Fallback procedures, incident response owner, and model rollback plan are documented and verified.

### Model Risk Sign-Off

| Role | Name | Decision | Date |
| :--- | :--- | :--- | :--- |
| Engineering Owner | _TBD_ | Pending | _YYYY-MM-DD_ |
| Security / AppSec Reviewer | _TBD_ | Pending | _YYYY-MM-DD_ |
| AI Governance / MRM Approver | _TBD_ | Pending | _YYYY-MM-DD_ |
"""
)


def render_governance_card(report: AuditReport) -> str:
    """Render the NIST AI RMF AI_GOVERNANCE_CARD.md Markdown content."""
    return GOVERNANCE_CARD_TEMPLATE.render(
        report=report,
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
