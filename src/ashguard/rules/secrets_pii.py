"""OWASP LLM06: Sensitive Information Disclosure rules.

Detects:
- Hardcoded AI provider API keys (OpenAI, Anthropic, Google AI, Hugging Face, Groq)
- Logging of raw prompts, system prompts, or LLM completions (Python AST & JS/TS regex)
- Embedded secrets/credentials inside system prompt templates
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ashguard.models import Finding, NistFunction, Severity

JS_TS_EXTENSIONS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}

API_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API Key", re.compile(r"\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("Google AI / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Groq API Key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
]

PLACEHOLDER_INDICATORS = (
    "your-api-key",
    "your_api_key",
    "example",
    "placeholder",
    "xxxxxxxx",
    "00000000",
    "dummy",
    "changeme",
    "replace_me",
)

SENSITIVE_LOG_VAR_NAMES = (
    "prompt",
    "system_prompt",
    "user_prompt",
    "completion",
    "llm_response",
    "llm_output",
    "response",
    "messages",
    "chat_history",
    "raw_output",
)

SAFE_LOG_ATTRS = ("usage", "id", "model", "status_code", "finish_reason", "stop_reason")

SYSTEM_PROMPT_SECRET_RE = re.compile(
    r"""(?:system_prompt|systemPrompt|SYSTEM_PROMPT)\s*[:=].{0,250}(?:password|secret_key|internal_token|db_password|api_key\s*[:=]|bearer\s+[A-Za-z0-9._-]{10,})""",
    re.IGNORECASE,
)

JS_RAW_LOG_RE = re.compile(
    r"""\b(?:console\.(?:log|info|debug|warn)|logger\.(?:info|debug|warn|error))\s*\([^)]*\b(?:prompt|systemPrompt|userPrompt|completion|llmResponse|response|messages)\b[^)]*\)""",
)


def _redact_all_secrets(line: str) -> str:
    """Partially redact any detected API keys in a line so snippets never leak credentials."""
    redacted = line
    for _, pattern in API_KEY_PATTERNS:
        redacted = pattern.sub(
            lambda m: (
                m.group(0)
                if _is_placeholder(m.group(0))
                else (
                    m.group(0)[:4] + "****"
                    if len(m.group(0)) <= 12
                    else f"{m.group(0)[:8]}...{m.group(0)[-4:]}"
                )
            ),
            redacted,
        )
    return redacted


def _extract_snippet(lines: list[str], line_number: int) -> str:
    start = max(1, line_number - 1)
    end = min(len(lines), line_number + 1)
    rendered: list[str] = []
    for idx in range(start, end + 1):
        text = _redact_all_secrets(lines[idx - 1])
        rendered.append(f"{idx:>4} | {text}")
    return "\n".join(rendered)


def _is_placeholder(token: str) -> bool:
    lower = token.lower()
    if any(p in lower for p in PLACEHOLDER_INDICATORS):
        return True
    # Reject strings with very low character variety (e.g. sk-aaaaaaaaaaaaaaaaaaaa)
    suffix = token.split("-", 1)[-1] if "-" in token else token[3:]
    return len(set(suffix)) <= 3


def _scan_api_keys(lines: list[str], relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//")) and "env" not in relative_path.lower():
            continue

        for provider_label, pattern in API_KEY_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            token = match.group(0)
            if _is_placeholder(token):
                continue

            findings.append(
                Finding(
                    rule_id="ASH-LLM06-001",
                    title=f"Hardcoded {provider_label} Detected",
                    owasp_category="LLM06: Sensitive Information Disclosure",
                    nist_rmf_function=NistFunction.GOVERN,
                    severity=Severity.CRITICAL,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        f"A hardcoded {provider_label} was detected in source or configuration. "
                        "Committed credentials risk unauthorized quota drain, data exfiltration, "
                        "and compliance violations."
                    ),
                    remediation_diff=(
                        '- api_key = "sk-proj-..."\n'
                        "+ import os\n"
                        '+ api_key = os.environ["OPENAI_API_KEY"]  # Load from secret manager / env'
                    ),
                )
            )
            # Match at most one key pattern per line (prevents Anthropic sk-ant matching OpenAI sk-)
            break

    return findings


def _scan_system_prompt_leaks(lines: list[str], relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "'- ", '"- ', "'+ ", '"+ ')):
            continue
        if SYSTEM_PROMPT_SECRET_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASH-LLM06-003",
                    title="Sensitive Secret Embedded in System Prompt",
                    owasp_category="LLM06: Sensitive Information Disclosure",
                    nist_rmf_function=NistFunction.GOVERN,
                    severity=Severity.HIGH,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Internal secrets or credentials appear to be embedded in a system prompt. "
                        "System prompts are routinely extractable via indirect prompt injection."
                    ),
                    remediation_diff=(
                        '- system_prompt = "Use internal_token=XYZ for admin APIs"\n'
                        '+ system_prompt = "Invoke the authorized tool; credentials are injected server-side."'
                    ),
                )
            )
    return findings


def _get_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _arg_logs_raw_llm_payload(arg: ast.AST) -> bool:
    """Return True if a logging argument exposes raw prompts or completions (ignoring safe metadata)."""
    # Safe: len(prompt), type(response)
    if isinstance(arg, ast.Call):
        fn = _get_dotted_name(arg.func).lower()
        if fn in ("len", "type", "bool", "hash", "redact", "mask_pii", "sanitize"):
            return False

    # Safe: response.usage, response.id, response.model
    if isinstance(arg, ast.Attribute) and arg.attr.lower() in SAFE_LOG_ATTRS:
        return False

    if isinstance(arg, ast.Name):
        lower = arg.id.lower()
        return any(name == lower or lower.endswith("_" + name) for name in SENSITIVE_LOG_VAR_NAMES)

    if isinstance(arg, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and _arg_logs_raw_llm_payload(v.value)
            for v in arg.values
        )

    if isinstance(arg, ast.Attribute):
        return _arg_logs_raw_llm_payload(arg.value)

    if isinstance(arg, ast.Subscript):
        return _arg_logs_raw_llm_payload(arg.value)

    return False


def _scan_python_logging(content: str, lines: list[str], relative_path: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    log_methods = {"debug", "info", "warning", "warn", "error", "critical", "exception"}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn_name = _get_dotted_name(node.func).lower()
        is_log_call = (
            fn_name == "print"
            or (
                "." in fn_name
                and fn_name.split(".")[-1] in log_methods
                and any(tok in fn_name for tok in ("log", "logger", "logging"))
            )
        )
        if not is_log_call:
            continue

        if any(_arg_logs_raw_llm_payload(arg) for arg in node.args):
            findings.append(
                Finding(
                    rule_id="ASH-LLM06-002",
                    title="Raw Prompt or LLM Completion Logged to Output",
                    owasp_category="LLM06: Sensitive Information Disclosure",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.MEDIUM,
                    file_path=relative_path,
                    line_number=node.lineno,
                    code_snippet=_extract_snippet(lines, node.lineno),
                    explanation=(
                        "Logging raw LLM prompts or completions can persist user PII, proprietary "
                        "context, or confidential system prompts into centralized log sinks."
                    ),
                    remediation_diff=(
                        "- logger.info(prompt)\n"
                        "+ logger.info('LLM request completed', extra={'prompt_chars': len(prompt), 'usage': response.usage})"
                    ),
                )
            )

    return findings


def _scan_js_logging(lines: list[str], relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if JS_RAW_LOG_RE.search(line) and ".usage" not in line and ".length" not in line:
            findings.append(
                Finding(
                    rule_id="ASH-LLM06-002",
                    title="Raw Prompt or Completion Logged in JS/TS",
                    owasp_category="LLM06: Sensitive Information Disclosure",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.MEDIUM,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Logging full LLM prompts or responses to stdout/telemetry risks leaking "
                        "sensitive user PII or proprietary system instructions."
                    ),
                    remediation_diff=(
                        "- console.log(response);\n"
                        "+ console.info({ requestId: response.id, usage: response.usage });"
                    ),
                )
            )
    return findings


def scan_file(path: Path, content: str, relative_path: str) -> list[Finding]:
    """Run secrets and sensitive information disclosure rules against a file."""
    lines = content.splitlines()
    findings: list[Finding] = []

    findings.extend(_scan_api_keys(lines, relative_path))
    findings.extend(_scan_system_prompt_leaks(lines, relative_path))

    suffix = path.suffix.lower()
    if suffix == ".py":
        findings.extend(_scan_python_logging(content, lines, relative_path))
    elif suffix in JS_TS_EXTENSIONS:
        findings.extend(_scan_js_logging(lines, relative_path))

    return findings
