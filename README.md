<div align="center">

# ashguard

**Zero-API-cost, offline static security auditor & multi-framework AI governance card generator for Python & JS/TS AI repositories.**

[![PyPI version](https://img.shields.io/pypi/v/ashguard?style=flat-square&logo=pypi&logoColor=white&color=F59E0B)](https://pypi.org/project/ashguard/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-EF4444?style=flat-square&logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![NIST AI RMF](https://img.shields.io/badge/NIST-AI%20RMF%201.0%20%2B%20600--1-10B981?style=flat-square)](https://www.nist.gov/itl/ai-risk-management-framework)
[![ISO 42001 & EU AI Act](https://img.shields.io/badge/GRC-ISO%2042001%20%7C%20EU%20AI%20Act%20%7C%20SOC%202-6366F1?style=flat-square)](https://www.iso.org/standard/81230.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-6E7681?style=flat-square)](https://github.com/drakebrodsky/ashguard/blob/main/LICENSE)

<br />

<img src="https://raw.githubusercontent.com/drakebrodsky/ashguard/main/assets/report-preview.png" alt="Ashguard HTML Security & AI Governance Report" width="920" />

</div>

---

## Why `ashguard`?

Teams shipping LLM applications, RAG pipelines, and autonomous agents need fast, deterministic security and governance controls before deployment — without sending proprietary source code to third-party APIs or maintaining compliance spreadsheets by hand.

`ashguard` runs **100% offline** in milliseconds using Python's `ast` engine and compiled JS/TS pattern matchers to catch **OWASP Top 10 for LLM Applications** flaws and emit audit-ready **GRC / Model Risk Management** artifacts:

- **Zero API Cost & Air-Gap Safe:** Deterministic AST + regex engine; never transmits code over the network.
- **Multi-Framework GRC Control Crosswalk:** Maps every finding to exact control IDs across **NIST AI RMF 1.0**, **NIST AI 600-1 (GenAI Profile)**, **ISO/IEC 42001**, **EU AI Act**, **SOC 2**, and **MITRE ATLAS**.
- **Policy-as-Code & Time-Bound Risk Exceptions (`.ashguard.toml`):** Supports SR 11-7 risk tiering (`tier-1-high`, `tier-2-moderate`, `tier-3-low`) and auditable, expiring risk acceptances — active waivers populate an **Approved Risk Exceptions Register**, while expired waivers automatically fail CI.
- **AST-Driven Model Inventory & Audit Provenance:** Extracts exact model identifiers (`gpt-4o-mini`, `claude-3-5-sonnet`, `gemini-2.5-flash`), real SDK imports, Git commit SHA/branch state, and a deterministic **SHA-256 evidence digest**.
- **Standalone Dark HTML Security Report:** Exports a zero-external-dependency `ashguard-report.html` with interactive severity filters, NIST AI RMF posture bars, control crosswalk tags, IDE-style highlighted snippets, and one-click copyable fix diffs.

---

## Quick Start

```bash
pip install ashguard
ashguard init-config
ashguard scan . --format all --exclude-tests
```

### CLI Reference

| Command | Description |
| :--- | :--- |
| `ashguard scan <path> [--format terminal\|html\|json\|all] [--fail-on low\|medium\|high\|critical] [--config .ashguard.toml] [--exclude-tests] [--output-dir .]` | Scan a repository or file and generate terminal, HTML, JSON, and governance card reports. |
| `ashguard card <path> [--output AI_GOVERNANCE_CARD.md] [--config .ashguard.toml] [--exclude-tests]` | Generate a standalone multi-framework `AI_GOVERNANCE_CARD.md` with control crosswalks & evidence hash. |
| `ashguard init-config [--path .]` | Scaffold `.ashguard.toml` with SR 11-7 risk tiering, sign-off owners, and risk exception schema. |
| `ashguard init-ci [--path .]` | Scaffold `.github/workflows/ashguard.yml` into your repository. |

---

## Policy-as-Code & Time-Bound Risk Exceptions (`.ashguard.toml`)

```toml
[system]
name = "Customer Support Copilot"
risk_tier = "tier-1-high"          # tier-1-high (fail >= MEDIUM) | tier-2-moderate (>= HIGH) | tier-3-low (CRITICAL)
data_classification = "confidential"
model_owner = "ML Platform Team"
security_reviewer = "AppSec Team"
governance_approver = "Model Risk Committee"

[policy]
exclude_tests = true

[[exceptions]]
rule_id = "ASH-LLM04-001"
file_path = "src/legacy_batch.py"
owner = "ML Platform Team"
approver = "Model Risk Committee"
justification = "Offline nightly batch worker capped by provider daily spend limit."
compensating_control = "Hard $50/day org quota + 120s Kubernetes Job activeDeadlineSeconds."
expires_on = "2027-06-30"          # Automatically re-fails CI after expiration
```

---

## Detection Rules & GRC Crosswalk Matrix

| Rule ID | OWASP LLM Category | NIST AI RMF 1.0 | NIST AI 600-1 | ISO 42001 | EU AI Act | SOC 2 / ATLAS |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ASH-LLM01-001` | LLM01: Prompt Injection | `MANAGE 2.2` | `MG-2.2-001` | `A.6.2.6` | Art. 15 | `CC6.1` / `AML.T0051` |
| `ASH-LLM02-001..005` | LLM02: Insecure Output Handling | `MANAGE 2.4` | `MG-2.4-002` | `A.6.2.6` | Art. 15 | `CC6.1` / `AML.T0051.001` |
| `ASH-LLM03-001..003` | LLM03: Supply Chain & Serialization | `MAP 1.6` / `5.1` | `MP-4.1-002` | `A.10.3` | Art. 11 | `CC8.1` / `AML.T0010` |
| `ASH-LLM04-001` / `LLM10` | LLM04/10: Unbounded Consumption | `MEASURE 2.5` / `2.6` | `MS-2.5-002` | `A.9.3` | Art. 15 | `CC7.2` / `AML.T0029` |
| `ASH-LLM05-001..002` | LLM05: Excessive Agency | `GOVERN 1.4` | `GV-1.3-002` | `A.6.2.4` | Art. 14 | `CC6.3` / `AML.T0054` |
| `ASH-LLM06-001..003` | LLM06: Sensitive Info Disclosure | `GOVERN 6.1` / `MANAGE 4.1` | `GV-6.1-001` | `A.7.3` | Art. 10 | `CC6.7` / `AML.T0024` |

---

## GitHub Actions CI Integration

Run `ashguard init-ci` or add `.github/workflows/ashguard.yml` directly:

```yaml
name: Ashguard AI Security & Governance Audit

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  ashguard-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install ashguard
      - run: ashguard scan . --format all --exclude-tests --output-dir ashguard-artifacts --fail-on high
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: ashguard-governance-reports
          path: ashguard-artifacts/
```

---

## Docker Usage

```bash
docker build -t ashguard .
docker run --rm -v "$(pwd):/workspace" ashguard scan /workspace --format all --output-dir /workspace
```

---

## License

Released under the [MIT License](https://github.com/drakebrodsky/ashguard/blob/main/LICENSE).
