<div align="center">

# ashguard

**Zero-API-cost, offline static security auditor & NIST AI RMF governance card generator for Python & JS/TS AI repositories.**

[![PyPI version](https://img.shields.io/pypi/v/ashguard?style=flat-square&logo=pypi&logoColor=white&color=F59E0B)](https://pypi.org/project/ashguard/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-EF4444?style=flat-square&logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![NIST AI RMF](https://img.shields.io/badge/NIST-AI%20RMF%201.0-10B981?style=flat-square)](https://www.nist.gov/itl/ai-risk-management-framework)
[![License: MIT](https://img.shields.io/badge/License-MIT-6E7681?style=flat-square)](LICENSE)

<br />

<img src="https://raw.githubusercontent.com/drakebrodsky/ashguard/main/assets/report-preview.png" alt="Ashguard HTML Security & AI Governance Report" width="920" />

</div>

---

## Why `ashguard`?

Teams shipping LLM applications, RAG pipelines, and autonomous agents need fast, deterministic security checks before deployment — without sending proprietary source code to third-party LLM APIs or paying per-token scanning fees.

`ashguard` runs **100% offline** in milliseconds using Python's `ast` engine and compiled JS/TS pattern matchers to catch **OWASP Top 10 for LLM Applications** flaws and emit audit-ready **NIST AI RMF 1.0** governance artifacts:

- **Zero API Cost & Air-Gap Safe:** Deterministic AST + regex engine; never transmits code over the network.
- **OWASP LLM Top 10 Coverage:** Detects Prompt Injection (`LLM01`), Insecure Output Handling (`LLM02`), AI Supply Chain & Pickle Deserialization (`LLM03`), Unbounded Consumption (`LLM04`/`LLM10`), Excessive Agency (`LLM05`), and Secret/Prompt Leakage (`LLM06`).
- **Auto-Generated `AI_GOVERNANCE_CARD.md`:** Maps detected providers, frameworks, dependency pins, readiness scores, and GRC attestation checklists to **NIST AI RMF (`MAP`, `MEASURE`, `MANAGE`, `GOVERN`)**.
- **Standalone Dark HTML Security Report:** Exports a zero-external-dependency `ashguard-report.html` with interactive severity filters, NIST AI RMF posture bars, IDE-style highlighted snippets, and one-click copyable fix diffs.

---

## Quick Start

```bash
pip install ashguard
ashguard scan . --format all --fail-on high
ashguard card . --output AI_GOVERNANCE_CARD.md
```

### CLI Reference

| Command | Description |
| :--- | :--- |
| `ashguard scan <path> [--format terminal\|html\|json\|all] [--fail-on high\|critical] [--output-dir .]` | Scan a repository or file and generate terminal, HTML, JSON, and NIST card reports. |
| `ashguard card <path> [--output AI_GOVERNANCE_CARD.md]` | Generate a standalone NIST AI RMF 1.0 governance & model risk card. |
| `ashguard init-ci [--path .]` | Scaffold `.github/workflows/ashguard.yml` into your repository. |

---

## Detection Rules Matrix

| Rule ID | OWASP Category | NIST Function | Severity | What It Catches |
| :--- | :--- | :---: | :---: | :--- |
| `ASH-LLM01-001` | LLM01: Prompt Injection | `MANAGE` | `HIGH` | Raw user input (`request.*`, `input()`, `sys.argv`, `req.body`, `req.query`) interpolated into prompt templates without sanitization or XML delimiters. |
| `ASH-LLM02-001..005` | LLM02: Insecure Output Handling | `MANAGE` | `CRITICAL` / `HIGH` | LLM/tool outputs passed into `eval()`, `exec()`, `os.system()`, `subprocess(..., shell=True)`, dynamic SQL `.execute()`, or React `dangerouslySetInnerHTML` (excludes safe `ast.literal_eval`). |
| `ASH-LLM03-001..003` | LLM03: Supply Chain | `MAP` | `CRITICAL` / `HIGH` / `MEDIUM` | Unsafe `torch.load(..., weights_only=False)`, `pickle.loads`, `joblib.load`, raw `.pkl`/`.pt` weights, and unpinned AI dependencies in `requirements.txt` / `package.json`. |
| `ASH-LLM04-001` / `ASH-LLM10-001` | LLM04/LLM10: Unbounded Consumption | `MEASURE` | `MEDIUM` | OpenAI, Anthropic, Google GenAI, LangChain, LiteLLM, or Vercel AI SDK calls missing `max_tokens`/`max_output_tokens` or `timeout` guardrails. |
| `ASH-LLM05-001..002` | LLM05: Excessive Agency | `GOVERN` | `HIGH` | Dangerous agent flags (`allow_dangerous_code=True`) and unrestricted execution tools (`PythonREPLTool`, `ShellTool`). |
| `ASH-LLM06-001..003` | LLM06: Sensitive Info Disclosure | `GOVERN` / `MANAGE` | `CRITICAL` / `HIGH` / `MEDIUM` | Hardcoded AI API keys (`sk-...`, `sk-ant-...`, `AIza...`, `hf_...`, `gsk_...`), secrets embedded in system prompts, and raw prompt/completion logging. |

---

## Sample `AI_GOVERNANCE_CARD.md` Preview

```markdown
# AI Governance & Model Risk Card

| Governance Attribute | Value |
| :--- | :--- |
| **Target Repository / Path** | `src/my_rag_service` |
| **AI Governance Readiness Score** | **88 / 100** (Grade **B**) |
| **Deployment Gate Status** | **READY FOR REVIEW** |

## 1. MAP — System Context, Frameworks & External Model Providers
- **Providers:** OpenAI, Anthropic
- **Frameworks:** LangChain, FastAPI

## 2. MEASURE — Automated Security & Guardrail Evaluation
| NIST AI RMF Function | Open Findings | Readiness Score | Status |
| :--- | :---: | :---: | :--- |
| **GOVERN** | 0 | **100/100** | PASS |
| **MAP** | 1 | **94/100** | PASS |
| **MEASURE** | 1 | **94/100** | PASS |
| **MANAGE** | 0 | **100/100** | PASS |

## 4. GOVERN — Human Oversight & Deployment Attestation Checklist
- [x] **Credential Hygiene (LLM06)**
- [x] **Prompt Injection Defense (LLM01)**
- [x] **Output Sandboxing (LLM02)**
- [ ] **Human Oversight & Escalation**
```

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
      - run: ashguard scan . --format all --output-dir ashguard-artifacts --fail-on high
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
