<div align="center">

# ashguard

**Offline static security scanner and GRC evidence generator for Python and JS/TS LLM repositories.**

[![PyPI version](https://img.shields.io/pypi/v/ashguard?style=flat-square&logo=pypi&logoColor=white&color=F59E0B)](https://pypi.org/project/ashguard/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-EF4444?style=flat-square&logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![NIST AI RMF](https://img.shields.io/badge/NIST-AI%20RMF%201.0%20%2B%20600--1-10B981?style=flat-square)](https://www.nist.gov/itl/ai-risk-management-framework)
[![ISO 42001 & EU AI Act](https://img.shields.io/badge/GRC-ISO%2042001%20%7C%20EU%20AI%20Act%20%7C%20SOC%202-6366F1?style=flat-square)](https://www.iso.org/standard/81230.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-6E7681?style=flat-square)](https://github.com/drakebrodsky/ashguard/blob/main/LICENSE)

<br />

<img src="https://raw.githubusercontent.com/drakebrodsky/ashguard/main/assets/report-preview.png" alt="Ashguard HTML Security and AI Governance Report" width="920" />

</div>

---

## Overview

`ashguard` runs deterministic static analysis (Python `ast` and compiled JS/TS/manifest pattern rules) with zero network or LLM API calls. It flags OWASP Top 10 for LLM Applications code issues and emits structured artifacts for AppSec and Model Risk Management (MRM) reviews:

- **Offline static engine:** Runs locally or in air-gapped CI; respects `.gitignore` and skips binary files.
- **Multi-format outputs:** Rich terminal summary, standalone HTML report (`ashguard-report.html`), JSON (`ashguard-report.json`), OASIS SARIF v2.1.0 (`ashguard-report.sarif`), and Markdown governance card (`AI_GOVERNANCE_CARD.md`).
- **Control crosswalks (`partial-technical`):** Maps each rule to control IDs in NIST AI RMF 1.0, NIST AI 600-1, ISO/IEC 42001, EU AI Act, SOC 2, and MITRE ATLAS.
- **Policy-as-code & segregation of duties:** `.ashguard.toml` defines SR 11-7 risk tiers and time-bound `[[exceptions]]` waivers (expired waivers fail CI). `init-ci` scaffolds `.github/CODEOWNERS` rules and `--strict-policy` alerts PR reviewers if `.ashguard.toml` is weakened.
- **Provenance & inventory:** Extracts Python AST SDK imports, literal model IDs (e.g., `gpt-4o-mini`, `claude-3-5-sonnet`, `gemini-2.5-flash`), dependency pins, Git commit/dirty status, and a deterministic SHA-256 evidence digest.

---

## Quick Start

```bash
pip install ashguard
ashguard init-config
ashguard scan . --format all --exclude-tests
```

### CLI Reference

| Command | Flags & Defaults | Description |
| :--- | :--- | :--- |
| `ashguard scan [PATH]` | `[PATH]` (default `.`), `-f/--format terminal\|html\|json\|sarif\|all` (default `terminal`), `--fail-on low\|medium\|high\|critical`, `-o/--output-dir PATH` (default `.`), `-c/--config PATH`, `--exclude-tests`, `--strict-policy`, `--policy-base-ref REF` | Run static security checks and write requested report formats (`all` outputs terminal, HTML, JSON, SARIF, and `AI_GOVERNANCE_CARD.md`). Exits `1` if findings meet `--fail-on` (or `.ashguard.toml` risk-tier threshold) or if any exception is expired. |
| `ashguard card [PATH]` | `[PATH]` (default `.`), `-o/--output PATH` (default `AI_GOVERNANCE_CARD.md`), `-c/--config PATH`, `--exclude-tests`, `--strict-policy`, `--policy-base-ref REF` | Generate a standalone `AI_GOVERNANCE_CARD.md` with stack/model inventory, crosswalk matrix, attestation boundaries, and SHA-256 digest. |
| `ashguard init-ci` | `-p/--path PATH` (default `.`), `-f/--force`, `--codeowners/--no-codeowners` (default `--codeowners`), `--owners TEXT` (default `@org/appsec-team @org/model-risk-committee`) | Write `.github/workflows/ashguard.yml` (with `--strict-policy`) and create or append `.github/CODEOWNERS` rules protecting `.ashguard.toml` and the workflow. |
| `ashguard init-config` | `-p/--path PATH` (default `.`), `-f/--force` | Write a starter `.ashguard.toml` with SR 11-7 risk tiering, sign-off owners, and commented `[[exceptions]]` syntax. |

Global options: `-v/--version`, `--help`.

---

## Policy-as-Code & Time-Bound Exceptions (`.ashguard.toml`)

```toml
[system]
name = "Customer Support Copilot"
risk_tier = "tier-1-high"            # tier-1-high (>= MEDIUM) | tier-2-moderate (>= HIGH) | tier-3-low (CRITICAL)
data_classification = "confidential"
model_owner = "ML Platform Team"
security_reviewer = "AppSec Team"
governance_approver = "Model Risk Committee"

[policy]
# fail_on = "high"                   # Optional override of tier-derived gate
exclude_tests = true
exclude_paths = []
disabled_rules = []

[[exceptions]]
rule_id = "ASH-LLM04-001"
file_path = "src/legacy_batch.py"    # Exact path or glob pattern
owner = "ML Platform Team"
approver = "Model Risk Committee"
justification = "Offline nightly batch worker capped by provider daily spend limit."
compensating_control = "Hard $50/day org quota + 120s Kubernetes Job activeDeadlineSeconds."
expires_on = "2027-06-30"            # ISO YYYY-MM-DD; expired waivers automatically fail CI
```

Active waivers move matching findings into the **Approved Risk Exceptions Register** (and emit SARIF `suppressions` with `kind: "external"`, `status: "accepted"`). Incomplete or expired entries do not suppress findings, and expired waivers fail `ashguard scan` with exit code `1`.

---

## Detection Rules & GRC Crosswalk Matrix

Every mapping below carries `control_coverage: partial-technical` in JSON, SARIF, HTML, and Markdown outputs.

| Rule ID | Severity | Detection Summary | NIST AI RMF 1.0 | NIST AI 600-1 | ISO 42001 | EU AI Act | SOC 2 / MITRE ATLAS |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `ASH-LLM01-001` | `HIGH` | Unsanitized user input interpolated into prompt templates without XML delimiters or sanitizer helpers | `MANAGE 2.2` | `MG-2.2-001` | `A.6.2.6` | Art. 15 | `CC6.1` / `AML.T0051` |
| `ASH-LLM02-001`..`004` | `CRITICAL` / `HIGH` | Model/tool output passed to `eval`/`exec` (excluding `ast.literal_eval`), `os.system`/`os.popen`, `subprocess(..., shell=True)`, or dynamic SQL `.execute()` | `MANAGE 2.4` | `MG-2.4-002` | `A.6.2.6` | Art. 15 | `CC6.1` / `AML.T0051.001` |
| `ASH-LLM02-005` | `HIGH` | Unsanitized LLM output rendered via React `dangerouslySetInnerHTML` | `MANAGE 2.4` | `MG-2.4-002` | `A.8.4` | Art. 15 | `CC6.1` / `AML.T0051.001` |
| `ASH-LLM03-001` | `CRITICAL` | Unsafe deserialization: `torch.load` without `weights_only=True`, `pickle`/`cloudpickle`/`dill`/`joblib.load` | `MAP 5.1` | `MP-4.1-002` | `A.10.3` | Art. 11 | `CC8.1` / `AML.T0010` |
| `ASH-LLM03-002` | `MEDIUM` | Unpinned AI/ML dependencies in `requirements*.txt` or `package.json` | `MAP 1.6` | `MP-4.1-001` | `A.10.3` | Art. 11 | `CC8.1` / `AML.T0010.002` |
| `ASH-LLM03-003` | `HIGH` | Pickle-backed model weight files committed in repo (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`) | `MAP 5.1` | `MP-4.1-002` | `A.10.3` | Art. 15 | `CC8.1` / `AML.T0010.003` |
| `ASH-LLM04-001` | `MEDIUM` | LLM client calls missing `max_tokens` / `max_output_tokens` cap | `MEASURE 2.5` | `MS-2.5-002` | `A.9.3` | Art. 15 | `CC7.2` / `AML.T0029` |
| `ASH-LLM10-001` | `MEDIUM` | LLM client or call missing `timeout` / `abortSignal` guardrail | `MEASURE 2.6` | `MS-2.6-001` | `A.9.3` | Art. 15 | `CC7.2` / `AML.T0029` |
| `ASH-LLM05-001`..`002` | `HIGH` | Dangerous agent flags (`allow_dangerous_code/deserialization/requests=True`) or unrestricted `PythonREPLTool`/`ShellTool`/`BashProcess` | `GOVERN 1.4` | `GV-1.3-002` | `A.6.2.4` | Art. 14 | `CC6.3` / `AML.T0054` |
| `ASH-LLM06-001` | `CRITICAL` | Hardcoded AI provider API keys (`sk-`, `sk-ant-`, `AIza`, `hf_`, `gsk_`; redacted in snippets) | `GOVERN 6.1` | `GV-6.1-001` | `A.7.3` | Art. 10 | `CC6.7` / `AML.T0024` |
| `ASH-LLM06-002` | `MEDIUM` | Raw prompt or completion variables logged via `logger.*`, `print`, or `console.log` | `MANAGE 4.1` | `MG-4.1-002` | `A.7.3` | Art. 10 | `CC6.7` / `AML.T0024` |
| `ASH-LLM06-003` | `HIGH` | Credentials or internal tokens embedded in system prompt strings | `GOVERN 6.1` | `GV-6.1-002` | `A.7.3` | Art. 10 | `CC6.7` / `AML.T0051.000` |

---

## Static Attestation Boundaries

`ashguard` tags all automated outputs with `verification_method: deterministic-static-analysis` and `control_coverage: partial-technical` so audit reviewers can separate code-level verification from controls that require separate evidence.

**Verified statically (automated, in scope):**
- OWASP LLM Top 10 static code patterns (hardcoded API keys, unsafe deserialization, unguarded sinks such as `eval`/`exec`/shell/raw SQL, missing token and timeout caps, raw prompt/completion logging, and unsafe prompt string interpolation).
- AST and manifest inventory of declared AI/ML SDK imports, literal model IDs, and package version pins.
- Policy-as-code risk tiering (`.ashguard.toml`), time-bound exception tracking, and Git policy-diff checks (`--strict-policy`).
- Offline Git commit provenance (`branch@sha`, dirty-tree flag) and deterministic SHA-256 report digest.

**Out of scope (requires runtime, data, or organizational attestation):**
- Semantic or multi-turn prompt injection resilience, adversarial red-teaming, and live jailbreak/extraction testing.
- Runtime model behavior, hallucination and accuracy benchmarks, and dynamically routed model endpoints resolved from environment variables or remote config.
- Training and fine-tuning dataset provenance, licensing, lineage, statistical bias/fairness evaluations, and model drift monitoring.
- Cloud infrastructure hardening, network segmentation, secrets-vault configuration, and live IAM access controls.
- Human-in-the-loop operational SOPs, incident response runbooks, governance sign-off workflows, and post-market monitoring.

> Passing `ashguard` checks verify static code-level technical sub-controls only (`partial-technical` coverage) and do not constitute full statutory, regulatory, or certification compliance (EU AI Act, ISO/IEC 42001, NIST AI RMF, SOC 2, or Federal Reserve SR 11-7) without complementary organizational, data governance, and runtime evidence.

---

## GitHub Actions CI Integration

Run `ashguard init-ci` (which also creates or appends `.github/CODEOWNERS` so AppSec/MRM review is required for `.ashguard.toml` changes when branch protection is enabled) or add `.github/workflows/ashguard.yml`:

```yaml
name: Ashguard AI Security & Governance Audit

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
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install ashguard
      - run: |
          ashguard scan . \
            --format all \
            --strict-policy \
            --output-dir ashguard-artifacts \
            --fail-on high
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: ashguard-governance-reports
          path: |
            ashguard-artifacts/ashguard-report.html
            ashguard-artifacts/ashguard-report.json
            ashguard-artifacts/ashguard-report.sarif
            ashguard-artifacts/AI_GOVERNANCE_CARD.md
          retention-days: 30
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
