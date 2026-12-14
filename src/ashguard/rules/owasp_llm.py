"""OWASP LLM Top 10 static analysis rules using Python AST and JS/TS regex analysis.

Covers:
- OWASP LLM01: Prompt Injection & Unsafe Prompt Construction
- OWASP LLM02: Insecure Output Handling (eval/exec/subprocess/os.system/SQL/dangerouslySetInnerHTML)
- OWASP LLM04 / LLM10: Unbounded Consumption (missing max_tokens / timeout guardrails)
- OWASP LLM05: Excessive Agency (dangerous shell/code tools & shell=True)
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ashguard.models import Finding, NistFunction, Severity

JS_TS_EXTENSIONS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}

PROMPT_VAR_KEYWORDS = (
    "prompt",
    "system_prompt",
    "instruction",
    "template",
    "llm_input",
    "agent_prompt",
    "user_prompt",
    "chat_prompt",
    "messages",
)

UNTRUSTED_INPUT_NAMES = (
    "user_input",
    "user_query",
    "user_message",
    "user_prompt",
    "raw_input",
    "raw_query",
    "query_text",
    "question",
    "user_text",
    "req_body",
    "payload",
)

SANITIZER_KEYWORDS = (
    "sanitize",
    "escape",
    "clean",
    "validate",
    "guard",
    "filter",
    "strip_injection",
    "safe_format",
    "delimit",
    "redact",
    "quote",
)

LLM_RESPONSE_KEYWORDS = (
    "llm",
    "response",
    "completion",
    "ai_output",
    "model_output",
    "agent_output",
    "tool_output",
    "generated",
    "reply",
    "answer",
    "assistant",
    "sql_query",
    "generated_code",
    "code_output",
    "shell_cmd",
    "command_output",
)

STRUCTURAL_DELIMITER_RE = re.compile(
    r"<\s*(?:user_input|user_message|user_query|document|context|data|input)\b[^>]*>",
    re.IGNORECASE,
)

# JS/TS regex patterns
JS_PROMPT_INJECTION_RE = re.compile(
    r"""(?:const|let|var)?\s*(?:prompt|systemPrompt|userPrompt|instruction|template|content)\s*[:=]\s*`[^`]*\$\{[^}]*(?:req\.(?:body|query|params)|userInput|userQuery|userMessage|rawInput)[^}]*\}[^`]*`""",
    re.IGNORECASE,
)

JS_EVAL_OUTPUT_RE = re.compile(
    r"""\b(?:eval|new\s+Function)\s*\([^)]*(?:response|completion|llm|output|generated|reply|answer|choices|content|toolOutput)[^)]*\)""",
    re.IGNORECASE,
)

JS_DANGEROUS_HTML_RE = re.compile(
    r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[^}]*(?:response|completion|llm|output|generated|reply|answer|message|content|markdown)[^}]*\}\s*\}""",
    re.IGNORECASE,
)

JS_EXEC_OUTPUT_RE = re.compile(
    r"""\b(?:exec|execSync|spawn|spawnSync)\s*\([^)]*(?:response|completion|llm|output|generated|toolOutput|command)[^)]*\)""",
    re.IGNORECASE,
)

JS_RAW_SQL_RE = re.compile(
    r"""\.(?:query|execute)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`]*\$\{[^}]*(?:response|completion|llm|output|generated|sql|query)[^}]*\}[^`]*`""",
    re.IGNORECASE,
)

JS_LLM_CALL_RE = re.compile(
    r"""(?:\.chat\.completions\.create|\.messages\.create|\bgenerateText|\bstreamText|\bgenerateContent)\s*\(\s*\{""",
)

JS_TOKEN_LIMIT_RE = re.compile(r"\b(?:max_tokens|maxTokens|maxOutputTokens|max_output_tokens|max_completion_tokens)\b")
JS_TIMEOUT_RE = re.compile(r"\b(?:timeout|abortSignal|signal)\b")


def _extract_snippet(lines: list[str], line_number: int, radius: int = 1) -> str:
    """Return a compact, 1-indexed code snippet around line_number."""
    start = max(1, line_number - radius)
    end = min(len(lines), line_number + radius)
    return "\n".join(f"{idx:>4} | {lines[idx - 1]}" for idx in range(start, end + 1))


def _get_dotted_name(node: ast.AST) -> str:
    """Resolve `a.b.c` from an AST Attribute/Name chain."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _get_dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return _get_dotted_name(node.value)
    return ""


def _is_sanitizer_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _get_dotted_name(node.func).lower()
    return any(keyword in name for keyword in SANITIZER_KEYWORDS)


def _node_is_untrusted_source(node: ast.AST, tainted_vars: set[str]) -> bool:
    """Return True if an AST expression directly reads untrusted user input."""
    if _is_sanitizer_call(node):
        return False

    dotted = _get_dotted_name(node).lower()
    if dotted in ("input", "sys.argv") or dotted.startswith(("request.", "flask.request.", "req.", "sys.argv")):
        return True

    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return True

    if isinstance(node, ast.Name) and any(k in node.id.lower() for k in UNTRUSTED_INPUT_NAMES):
        return True

    # Check nested expressions (e.g., request.json["prompt"], request.args.get("q"))
    if isinstance(node, (ast.Subscript, ast.Attribute)):
        return _node_is_untrusted_source(node.value, tainted_vars)

    if isinstance(node, ast.Call):
        if _is_sanitizer_call(node):
            return False
        fn_name = _get_dotted_name(node.func).lower()
        if fn_name in ("input",) or fn_name.startswith(("request.", "flask.request.", "req.")):
            return True
        if isinstance(node.func, ast.Attribute) and _node_is_untrusted_source(node.func.value, tainted_vars):
            return True

    return False


def _node_references_llm_output(node: ast.AST, llm_vars: set[str]) -> bool:
    """Return True if an AST expression references an LLM response or tool output."""
    if isinstance(node, ast.Name):
        lower = node.id.lower()
        return node.id in llm_vars or any(k in lower for k in LLM_RESPONSE_KEYWORDS)

    if isinstance(node, (ast.Attribute, ast.Subscript)):
        if _node_references_llm_output(node.value, llm_vars):
            return True
        if isinstance(node, ast.Attribute) and node.attr.lower() in (
            "content",
            "text",
            "choices",
            "output_text",
            "message",
        ):
            return _node_references_llm_output(node.value, llm_vars)

    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and _node_references_llm_output(v.value, llm_vars)
            for v in node.values
        )

    if isinstance(node, ast.BinOp):
        return _node_references_llm_output(node.left, llm_vars) or _node_references_llm_output(
            node.right, llm_vars
        )

    if isinstance(node, ast.Call):
        fn_name = _get_dotted_name(node.func).lower()
        if fn_name.endswith(".format") and isinstance(node.func, ast.Attribute):
            if any(_node_references_llm_output(arg, llm_vars) for arg in node.args):
                return True
            if any(_node_references_llm_output(kw.value, llm_vars) for kw in node.keywords):
                return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("strip", "lstrip", "rstrip", "replace"):
            return _node_references_llm_output(node.func.value, llm_vars)
        if any(
            marker in fn_name
            for marker in (
                "completions.create",
                "messages.create",
                "generate_content",
                "litellm.completion",
                ".invoke",
                ".predict",
            )
        ):
            return True

    return False


def _is_prompt_context(target_name: str, static_text: str) -> bool:
    lower_target = target_name.lower()
    if any(k in lower_target for k in PROMPT_VAR_KEYWORDS):
        return True
    lower_text = static_text.lower()
    prompt_phrases = (
        "you are a",
        "you are an",
        "system:",
        "assistant:",
        "answer the following",
        "summarize the following",
        "translate the following",
        "generate sql",
        "write python",
        "user asked",
    )
    return any(phrase in lower_text for phrase in prompt_phrases)


def _has_structural_delimiters(static_text: str) -> bool:
    return bool(STRUCTURAL_DELIMITER_RE.search(static_text))


class _PythonOwaspVisitor(ast.NodeVisitor):
    """AST visitor detecting OWASP LLM Top 10 anti-patterns in Python modules."""

    def __init__(self, relative_path: str, lines: list[str]) -> None:
        self.relative_path = relative_path
        self.lines = lines
        self.findings: list[Finding] = []
        self.tainted_vars: set[str] = set()
        self.llm_vars: set[str] = set()
        self.clients_with_timeout: set[str] = set()
        self.client_vars: set[str] = set()

    def _add(
        self,
        *,
        rule_id: str,
        title: str,
        owasp_category: str,
        nist_fn: NistFunction,
        severity: Severity,
        line_number: int,
        explanation: str,
        remediation_diff: str,
    ) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                owasp_category=owasp_category,
                nist_rmf_function=nist_fn,
                severity=severity,
                file_path=self.relative_path,
                line_number=line_number,
                code_snippet=_extract_snippet(self.lines, line_number),
                explanation=explanation,
                remediation_diff=remediation_diff,
            )
        )

    def _is_llm_call(self, call: ast.Call) -> tuple[bool, str]:
        fn = _get_dotted_name(call.func)
        fn_lower = fn.lower()
        llm_call_patterns = (
            ("completions.create", "OpenAI"),
            ("responses.create", "OpenAI"),
            ("messages.create", "Anthropic"),
            ("generate_content", "Google GenAI"),
            ("litellm.completion", "LiteLLM"),
            ("litellm.acompletion", "LiteLLM"),
            ("chatopenai", "LangChain"),
            ("chatanthropic", "LangChain"),
            ("chatgooglegenerativeai", "LangChain"),
        )
        for marker, provider in llm_call_patterns:
            if fn_lower.endswith(marker) or fn_lower == marker:
                return True, provider
        return False, ""

    def _is_client_constructor(self, call: ast.Call) -> bool:
        fn = _get_dotted_name(call.func)
        return fn.split(".")[-1] in {
            "OpenAI",
            "AsyncOpenAI",
            "AzureOpenAI",
            "Anthropic",
            "AsyncAnthropic",
            "Client",
            "GenerativeModel",
            "Groq",
            "ChatOpenAI",
            "ChatAnthropic",
            "ChatGoogleGenerativeAI",
        }

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track tainted variables, LLM response variables, and client timeout configuration
        target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]

        if isinstance(node.value, ast.Call):
            if self._is_client_constructor(node.value):
                kw_names = {kw.arg for kw in node.value.keywords if kw.arg}
                for name in target_names:
                    self.client_vars.add(name)
                    if kw_names & {"timeout", "request_timeout", "http_options"}:
                        self.clients_with_timeout.add(name)

            is_llm, _ = self._is_llm_call(node.value)
            if is_llm:
                self.llm_vars.update(target_names)

        if _node_is_untrusted_source(node.value, self.tainted_vars):
            self.tainted_vars.update(target_names)

        if _node_references_llm_output(node.value, self.llm_vars):
            self.llm_vars.update(target_names)

        # Check prompt construction assigned to variables (LLM01)
        for name in target_names:
            self._check_prompt_expression(node.value, target_name=name, line_number=node.lineno)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            name = node.target.id
            if _node_is_untrusted_source(node.value, self.tainted_vars):
                self.tainted_vars.add(name)
            if _node_references_llm_output(node.value, self.llm_vars):
                self.llm_vars.add(name)
            self._check_prompt_expression(node.value, target_name=name, line_number=node.lineno)
        self.generic_visit(node)

    def _check_prompt_expression(
        self, expr: ast.AST, *, target_name: str, line_number: int
    ) -> None:
        # 1) f-strings (JoinedStr)
        if isinstance(expr, ast.JoinedStr):
            static_parts = [
                part.value for part in expr.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
            ]
            static_text = "".join(static_parts)
            if not _is_prompt_context(target_name, static_text):
                return
            if _has_structural_delimiters(static_text):
                return

            for part in expr.values:
                if isinstance(part, ast.FormattedValue) and _node_is_untrusted_source(
                    part.value, self.tainted_vars
                ):
                    self._add(
                        rule_id="ASH-LLM01-001",
                        title="Unsanitized User Input Interpolated Into Prompt",
                        owasp_category="LLM01: Prompt Injection",
                        nist_fn=NistFunction.MANAGE,
                        severity=Severity.HIGH,
                        line_number=line_number,
                        explanation=(
                            "Raw user-controlled input is interpolated directly into an LLM prompt "
                            "template without sanitization or explicit structural delimiters, allowing "
                            "prompt injection attacks to override system instructions."
                        ),
                        remediation_diff=(
                            '- prompt = f"Summarize the following request: {user_input}"\n'
                            '+ clean_input = sanitize_user_input(user_input)\n'
                            '+ prompt = f"Summarize the content inside tags.\\n<user_input>{clean_input}</user_input>"'
                        ),
                    )
                    return

        # 2) str.format(...)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
            and isinstance(expr.func.value, ast.Constant)
            and isinstance(expr.func.value.value, str)
        ):
            static_text = expr.func.value.value
            if not _is_prompt_context(target_name, static_text) or _has_structural_delimiters(static_text):
                return
            all_args = list(expr.args) + [kw.value for kw in expr.keywords]
            if any(_node_is_untrusted_source(arg, self.tainted_vars) for arg in all_args):
                self._add(
                    rule_id="ASH-LLM01-001",
                    title="Unsanitized User Input Formatted Into Prompt",
                    owasp_category="LLM01: Prompt Injection",
                    nist_fn=NistFunction.MANAGE,
                    severity=Severity.HIGH,
                    line_number=line_number,
                    explanation=(
                        "Untrusted input is passed into `.format()` on a prompt template without "
                        "sanitization or structural isolation tags."
                    ),
                    remediation_diff=(
                        '- prompt = "Answer this: {}".format(user_input)\n'
                        '+ prompt = "Answer the delimited text:\\n<user_input>{}</user_input>".format(sanitize_input(user_input))'
                    ),
                )
                return

        # 3) String concatenation: "You are..." + user_input
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            static_parts = []
            if isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
                static_parts.append(expr.left.value)
            if isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, str):
                static_parts.append(expr.right.value)
            static_text = "".join(static_parts)
            if _is_prompt_context(target_name, static_text) and not _has_structural_delimiters(static_text):
                if _node_is_untrusted_source(expr.left, self.tainted_vars) or _node_is_untrusted_source(
                    expr.right, self.tainted_vars
                ):
                    self._add(
                        rule_id="ASH-LLM01-001",
                        title="Unsafe String Concatenation in Prompt Construction",
                        owasp_category="LLM01: Prompt Injection",
                        nist_fn=NistFunction.MANAGE,
                        severity=Severity.HIGH,
                        line_number=line_number,
                        explanation=(
                            "Raw user input is concatenated directly onto an LLM prompt string "
                            "without escaping or structural delimiters."
                        ),
                        remediation_diff=(
                            '- prompt = "System instructions: " + user_input\n'
                            '+ messages = [\n'
                            '+     {"role": "system", "content": "Follow policy strictly."},\n'
                            '+     {"role": "user", "content": sanitize_input(user_input)},\n'
                            '+ ]'
                        ),
                    )

    def visit_Call(self, node: ast.Call) -> None:
        fn_name = _get_dotted_name(node.func)
        fn_lower = fn_name.lower()

        # Check LLM02: Insecure Output Handling (eval / exec / subprocess / os.system / SQL)
        self._check_insecure_output_handling(node, fn_name, fn_lower)

        # Check LLM05: Excessive Agency (dangerous agent tools / allow_dangerous_code)
        self._check_excessive_agency(node, fn_name, fn_lower)

        # Check LLM04 & LLM10: Unbounded consumption (missing max_tokens / timeout)
        self._check_unbounded_consumption(node)

        # Check inline prompt injection inside LLM call keyword args (e.g. messages=[{"content": f"..."}])
        is_llm, _ = self._is_llm_call(node)
        if is_llm:
            for kw in node.keywords:
                if kw.arg in ("prompt", "contents", "input", "system", "messages"):
                    for child in ast.walk(kw.value):
                        if isinstance(child, ast.JoinedStr):
                            self._check_prompt_expression(
                                child, target_name="prompt", line_number=getattr(child, "lineno", node.lineno)
                            )

        self.generic_visit(node)

    def _check_insecure_output_handling(
        self, node: ast.Call, fn_name: str, fn_lower: str
    ) -> None:
        # Explicitly ignore ast.literal_eval (safe parser, false-positive guard)
        if fn_lower.endswith("literal_eval"):
            return

        # 1) eval() / exec()
        if fn_lower in ("eval", "exec", "builtins.eval", "builtins.exec"):
            first_arg = node.args[0] if node.args else None
            # Flag any eval/exec on LLM output or dynamic non-constant expression
            if first_arg is not None and (
                _node_references_llm_output(first_arg, self.llm_vars)
                or not isinstance(first_arg, ast.Constant)
            ):
                self._add(
                    rule_id="ASH-LLM02-001",
                    title=f"Insecure Code Execution via `{fn_name}()` on Model Output",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_fn=NistFunction.MANAGE,
                    severity=Severity.CRITICAL,
                    line_number=node.lineno,
                    explanation=(
                        f"Passing LLM-generated or dynamic output into `{fn_name}()` enables "
                        "arbitrary remote code execution if prompt injection or model hallucination "
                        "alters the output."
                    ),
                    remediation_diff=(
                        f"- result = {fn_name}(llm_output)\n"
                        "+ import ast\n"
                        "+ # Use structured JSON tool-calling or ast.literal_eval for data parsing\n"
                        "+ result = ast.literal_eval(llm_output)"
                    ),
                )
            return

        # 2) os.system() / os.popen()
        if fn_lower in ("os.system", "os.popen"):
            self._add(
                rule_id="ASH-LLM02-002",
                title=f"OS Command Execution via `{fn_name}()`",
                owasp_category="LLM02: Insecure Output Handling",
                nist_fn=NistFunction.MANAGE,
                severity=Severity.CRITICAL,
                line_number=node.lineno,
                explanation=(
                    f"Invoking `{fn_name}()` executes a shell command directly. If any portion "
                    "originates from an LLM or agent tool output, attackers can achieve full host takeover."
                ),
                remediation_diff=(
                    f"- {fn_name}(command)\n"
                    "+ import subprocess\n"
                    "+ ALLOWED_CMDS = {'status': ['git', 'status']}\n"
                    "+ subprocess.run(ALLOWED_CMDS[action], shell=False, check=True, timeout=15)"
                ),
            )
            return

        # 3) subprocess.run / Popen / call / check_output with LLM output or shell=True
        if fn_lower in (
            "subprocess.run",
            "subprocess.popen",
            "subprocess.call",
            "subprocess.check_output",
            "subprocess.check_call",
        ):
            shell_true = any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            uses_llm_out = bool(
                node.args and _node_references_llm_output(node.args[0], self.llm_vars)
            )
            if shell_true or uses_llm_out:
                self._add(
                    rule_id="ASH-LLM02-003",
                    title=f"Unsafe Subprocess Execution in `{fn_name}()`",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_fn=NistFunction.MANAGE,
                    severity=Severity.CRITICAL if (shell_true and uses_llm_out) else Severity.HIGH,
                    line_number=node.lineno,
                    explanation=(
                        f"`{fn_name}()` is invoked with `shell=True` or dynamic LLM/tool output, "
                        "exposing the application to command injection and excessive agency."
                    ),
                    remediation_diff=(
                        f"- {fn_name}(tool_cmd, shell=True)\n"
                        "+ # Validate against a strict command allowlist and disable shell interpretation\n"
                        "+ subprocess.run(validate_allowed_args(tool_cmd), shell=False, check=True, timeout=15)"
                    ),
                )
            return

        # 4) Raw SQL string formatting passed into cursor.execute(...)
        if fn_lower.endswith(".execute") and node.args:
            sql_arg = node.args[0]
            is_dynamic_sql = isinstance(sql_arg, ast.JoinedStr) or (
                isinstance(sql_arg, ast.BinOp) and isinstance(sql_arg.op, (ast.Add, ast.Mod))
            ) or (
                isinstance(sql_arg, ast.Call)
                and isinstance(sql_arg.func, ast.Attribute)
                and sql_arg.func.attr == "format"
            ) or _node_references_llm_output(sql_arg, self.llm_vars)

            if is_dynamic_sql and not isinstance(sql_arg, ast.Constant):
                self._add(
                    rule_id="ASH-LLM02-004",
                    title="Unsanitized Dynamic SQL Execution (Potential SQL Injection)",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_fn=NistFunction.MANAGE,
                    severity=Severity.CRITICAL,
                    line_number=node.lineno,
                    explanation=(
                        "Dynamic or LLM-generated SQL is executed directly via `.execute()` without "
                        "parameterized queries or read-only AST validation, enabling SQL injection."
                    ),
                    remediation_diff=(
                        '- cursor.execute(f"SELECT * FROM users WHERE name = \'{llm_output}\'")\n'
                        '+ cursor.execute("SELECT * FROM users WHERE name = ?", (validated_name,))'
                    ),
                )

    def _check_excessive_agency(self, node: ast.Call, fn_name: str, fn_lower: str) -> None:
        # Dangerous LangChain / agent flags
        for kw in node.keywords:
            if kw.arg in ("allow_dangerous_code", "allow_dangerous_deserialization", "allow_dangerous_requests"):
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        rule_id="ASH-LLM05-001",
                        title=f"Excessive Agent Privilege Flag `{kw.arg}=True`",
                        owasp_category="LLM05: Excessive Agency",
                        nist_fn=NistFunction.GOVERN,
                        severity=Severity.HIGH,
                        line_number=node.lineno,
                        explanation=(
                            f"Setting `{kw.arg}=True` grants the AI agent unrestricted execution or "
                            "deserialization privileges, violating least-privilege governance controls."
                        ),
                        remediation_diff=(
                            f"- agent = create_agent(..., {kw.arg}=True)\n"
                            "+ # Disable dangerous execution or isolate inside a zero-network sandbox\n"
                            f"+ agent = create_agent(..., {kw.arg}=False)"
                        ),
                    )
                    return

        # Dangerous unrestricted REPL / Shell tools
        base_name = fn_name.split(".")[-1]
        if base_name in ("PythonREPLTool", "ShellTool", "BashProcess", "PythonAstREPLTool"):
            self._add(
                rule_id="ASH-LLM05-002",
                title=f"Unrestricted Agent Execution Tool `{base_name}`",
                owasp_category="LLM05: Excessive Agency",
                nist_fn=NistFunction.GOVERN,
                severity=Severity.HIGH,
                line_number=node.lineno,
                explanation=(
                    f"Equipping an autonomous agent with `{base_name}` permits arbitrary code or "
                    "shell execution without human approval or container isolation."
                ),
                remediation_diff=(
                    f"- tools = [{base_name}()]\n"
                    "+ # Replace unrestricted REPL/Shell tools with narrowly scoped, human-approved functions\n"
                    "+ tools = [scoped_readonly_query_tool]"
                ),
            )

    def _check_unbounded_consumption(self, node: ast.Call) -> None:
        is_llm, provider = self._is_llm_call(node)
        if not is_llm:
            return

        kw_names = {kw.arg for kw in node.keywords if kw.arg}

        # Check token limit guardrail
        token_limit_keys = {
            "max_tokens",
            "max_output_tokens",
            "max_completion_tokens",
            "max_new_tokens",
            "generation_config",
            "config",
        }
        if not (kw_names & token_limit_keys):
            self._add(
                rule_id="ASH-LLM04-001",
                title=f"{provider} Call Missing `max_tokens` / `max_output_tokens` Limit",
                owasp_category="LLM04/LLM10: Unbounded Consumption",
                nist_fn=NistFunction.MEASURE,
                severity=Severity.MEDIUM,
                line_number=node.lineno,
                explanation=(
                    f"This {provider} inference call omits an explicit token cap (`max_tokens` or "
                    "`max_output_tokens`), exposing the service to denial-of-wallet and runaway "
                    "completion latency."
                ),
                remediation_diff=(
                    "- response = client.chat.completions.create(model='gpt-4o-mini', messages=messages)\n"
                    "+ response = client.chat.completions.create(\n"
                    "+     model='gpt-4o-mini',\n"
                    "+     messages=messages,\n"
                    "+     max_tokens=1024,\n"
                    "+     timeout=30.0,\n"
                    "+ )"
                ),
            )

        # Check timeout guardrail (either on the call itself or on the instantiated client)
        timeout_keys = {"timeout", "request_timeout", "http_options"}
        root_client = _get_dotted_name(node.func).split(".")[0]
        has_client_timeout = root_client in self.clients_with_timeout

        if not (kw_names & timeout_keys) and not has_client_timeout:
            self._add(
                rule_id="ASH-LLM10-001",
                title=f"{provider} Call Missing `timeout` Guardrail",
                owasp_category="LLM04/LLM10: Unbounded Consumption",
                nist_fn=NistFunction.MEASURE,
                severity=Severity.MEDIUM,
                line_number=node.lineno,
                explanation=(
                    f"This {provider} client call does not specify a `timeout` parameter on either "
                    "the client or the request, risking hung worker threads and resource exhaustion."
                ),
                remediation_diff=(
                    "- client = OpenAI()\n"
                    "+ client = OpenAI(timeout=30.0, max_retries=2)"
                ),
            )


def _scan_python(content: str, relative_path: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    lines = content.splitlines()
    visitor = _PythonOwaspVisitor(relative_path, lines)
    visitor.visit(tree)
    return visitor.findings


def _scan_js_ts(content: str, relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue

        # LLM01: Prompt Injection in template literals
        if JS_PROMPT_INJECTION_RE.search(line) and not STRUCTURAL_DELIMITER_RE.search(line):
            if not any(s in line.lower() for s in SANITIZER_KEYWORDS):
                findings.append(
                    Finding(
                        rule_id="ASH-LLM01-001",
                        title="Unsanitized User Input Interpolated Into JS/TS Prompt",
                        owasp_category="LLM01: Prompt Injection",
                        nist_rmf_function=NistFunction.MANAGE,
                        severity=Severity.HIGH,
                        file_path=relative_path,
                        line_number=idx,
                        code_snippet=_extract_snippet(lines, idx),
                        explanation=(
                            "Request or user-controlled data is interpolated directly into a prompt "
                            "template literal without sanitization or XML delimiter isolation."
                        ),
                        remediation_diff=(
                            "- const prompt = `Summarize this: ${req.body.text}`;\n"
                            "+ const safeText = sanitizeInput(req.body.text);\n"
                            "+ const prompt = `Summarize the tagged text:\\n<user_input>${safeText}</user_input>`;"
                        ),
                    )
                )

        # LLM02: eval / new Function on LLM output
        if JS_EVAL_OUTPUT_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASH-LLM02-001",
                    title="Insecure Code Execution (`eval` / `Function`) on LLM Output",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.CRITICAL,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Passing model responses into `eval()` or `new Function()` allows prompt "
                        "injections to execute arbitrary JavaScript."
                    ),
                    remediation_diff=(
                        "- const data = eval(llmResponse);\n"
                        "+ const data = JSON.parse(llmResponse);"
                    ),
                )
            )

        # LLM02: dangerouslySetInnerHTML with LLM response
        if JS_DANGEROUS_HTML_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASH-LLM02-005",
                    title="Unsanitized LLM Output Rendered via `dangerouslySetInnerHTML`",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.HIGH,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Rendering raw LLM output via `dangerouslySetInnerHTML` exposes users to "
                        "stored or reflected XSS via prompt injection."
                    ),
                    remediation_diff=(
                        "- <div dangerouslySetInnerHTML={{ __html: llmResponse }} />\n"
                        "+ import DOMPurify from 'dompurify';\n"
                        "+ <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(llmResponse) }} />"
                    ),
                )
            )

        # LLM02 / LLM05: child_process exec/spawn with LLM output
        if JS_EXEC_OUTPUT_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASH-LLM02-003",
                    title="Shell Command Execution on LLM/Tool Output",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.CRITICAL,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Executing shell commands constructed from LLM or tool output enables "
                        "arbitrary command injection on the host."
                    ),
                    remediation_diff=(
                        "- execSync(toolOutput);\n"
                        "+ // Enforce strict command allowlist with execFileSync (no shell)\n"
                        "+ execFileSync(allowedBinary, validatedArgs, { timeout: 15000 });"
                    ),
                )
            )

        # LLM02: Raw SQL template literal
        if JS_RAW_SQL_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASH-LLM02-004",
                    title="Dynamic SQL Template Literal with LLM Output",
                    owasp_category="LLM02: Insecure Output Handling",
                    nist_rmf_function=NistFunction.MANAGE,
                    severity=Severity.CRITICAL,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        "Interpolating LLM output directly into a SQL query string risks SQL injection."
                    ),
                    remediation_diff=(
                        "- db.query(`SELECT * FROM items WHERE id = ${llmOutput}`);\n"
                        "+ db.query('SELECT * FROM items WHERE id = $1', [validatedId]);"
                    ),
                )
            )

        # LLM04 / LLM10: JS/TS LLM call missing max_tokens / timeout
        if JS_LLM_CALL_RE.search(line):
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 12)])
            if not JS_TOKEN_LIMIT_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="ASH-LLM04-001",
                        title="JS/TS LLM Call Missing `max_tokens` / `maxTokens` Limit",
                        owasp_category="LLM04/LLM10: Unbounded Consumption",
                        nist_rmf_function=NistFunction.MEASURE,
                        severity=Severity.MEDIUM,
                        file_path=relative_path,
                        line_number=idx,
                        code_snippet=_extract_snippet(lines, idx),
                        explanation=(
                            "LLM invocation does not define a token output limit (`max_tokens` or "
                            "`maxTokens`), risking excessive API cost and runaway latency."
                        ),
                        remediation_diff=(
                            "- const res = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages });\n"
                            "+ const res = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages, max_tokens: 1024 }, { timeout: 30000 });"
                        ),
                    )
                )
            if not JS_TIMEOUT_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="ASH-LLM10-001",
                        title="JS/TS LLM Call Missing `timeout` / `abortSignal`",
                        owasp_category="LLM04/LLM10: Unbounded Consumption",
                        nist_rmf_function=NistFunction.MEASURE,
                        severity=Severity.MEDIUM,
                        file_path=relative_path,
                        line_number=idx,
                        code_snippet=_extract_snippet(lines, idx),
                        explanation=(
                            "LLM request omits a `timeout` or `AbortSignal`, risking hung connections."
                        ),
                        remediation_diff=(
                            "- const res = await generateText({ model, prompt });\n"
                            "+ const res = await generateText({ model, prompt, maxTokens: 1024, abortSignal: AbortSignal.timeout(30000) });"
                        ),
                    )
                )

    return findings


def scan_file(path: Path, content: str, relative_path: str) -> list[Finding]:
    """Run OWASP LLM Top 10 static checks on Python or JS/TS source files."""
    suffix = path.suffix.lower()
    if suffix == ".py":
        return _scan_python(content, relative_path)
    if suffix in JS_TS_EXTENSIONS:
        return _scan_js_ts(content, relative_path)
    return []
