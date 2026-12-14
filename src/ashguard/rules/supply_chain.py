"""OWASP LLM03: AI Supply Chain & Model Serialization Security rules.

Detects:
- Unsafe model deserialization in Python (`torch.load` without `weights_only=True`,
  `pickle.load/loads`, `joblib.load`, `cloudpickle.loads`, `dill.loads`)
- Unpinned AI/ML dependencies in `requirements*.txt` and `package.json`
- Raw pickle-based model weight files (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`)
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from ashguard.models import Finding, NistFunction, Severity

AI_PYTHON_PACKAGES: frozenset[str] = frozenset(
    {
        "openai",
        "anthropic",
        "google-genai",
        "google-generativeai",
        "langchain",
        "langchain-core",
        "langchain-openai",
        "langchain-anthropic",
        "langchain-community",
        "llama-index",
        "litellm",
        "transformers",
        "torch",
        "torchvision",
        "diffusers",
        "accelerate",
        "peft",
        "huggingface-hub",
        "chromadb",
        "pinecone",
        "pinecone-client",
        "qdrant-client",
        "weaviate-client",
        "faiss-cpu",
        "faiss-gpu",
        "crewai",
        "autogen",
        "pyautogen",
        "groq",
        "cohere",
        "ollama",
        "vllm",
        "tiktoken",
        "sentence-transformers",
        "joblib",
        "scikit-learn",
    }
)

AI_JS_PACKAGES: frozenset[str] = frozenset(
    {
        "openai",
        "@anthropic-ai/sdk",
        "@google/genai",
        "@google/generative-ai",
        "langchain",
        "@langchain/core",
        "@langchain/openai",
        "@langchain/anthropic",
        "@langchain/community",
        "ai",
        "@ai-sdk/openai",
        "@ai-sdk/anthropic",
        "@ai-sdk/google",
        "llamaindex",
        "@huggingface/inference",
        "groq-sdk",
        "cohere-ai",
        "chromadb",
        "@pinecone-database/pinecone",
    }
)

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?"
)


def _extract_snippet(lines: list[str], line_number: int) -> str:
    start = max(1, line_number - 1)
    end = min(len(lines), line_number + 1)
    return "\n".join(f"{idx:>4} | {lines[idx - 1]}" for idx in range(start, end + 1))


def _get_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _scan_python_deserialization(content: str, relative_path: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[Finding] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        fn_name = _get_dotted_name(node.func)
        fn_lower = fn_name.lower()

        # 1) torch.load(...) without explicit weights_only=True
        if fn_lower == "torch.load":
            weights_only_kw = next((kw for kw in node.keywords if kw.arg == "weights_only"), None)
            is_safe = (
                weights_only_kw is not None
                and isinstance(weights_only_kw.value, ast.Constant)
                and weights_only_kw.value.value is True
            )
            if not is_safe:
                findings.append(
                    Finding(
                        rule_id="ASH-LLM03-001",
                        title="Unsafe PyTorch Model Deserialization (`torch.load`)",
                        owasp_category="LLM03: Supply Chain Vulnerabilities",
                        nist_rmf_function=NistFunction.MAP,
                        severity=Severity.CRITICAL,
                        file_path=relative_path,
                        line_number=node.lineno,
                        code_snippet=_extract_snippet(lines, node.lineno),
                        explanation=(
                            "`torch.load()` without `weights_only=True` invokes Python's `pickle` "
                            "deserializer, allowing malicious model checkpoints to execute arbitrary code."
                        ),
                        remediation_diff=(
                            '- model_state = torch.load("weights.pt", weights_only=False)\n'
                            '+ # Prefer safetensors or enforce weights_only=True\n'
                            '+ from safetensors.torch import load_file\n'
                            '+ model_state = load_file("weights.safetensors")'
                        ),
                    )
                )
            continue

        # 2) pickle / cloudpickle / dill / joblib deserialization
        if fn_lower in (
            "pickle.load",
            "pickle.loads",
            "_pickle.loads",
            "cloudpickle.load",
            "cloudpickle.loads",
            "dill.load",
            "dill.loads",
            "joblib.load",
        ):
            findings.append(
                Finding(
                    rule_id="ASH-LLM03-001",
                    title=f"Unsafe Model/Artifact Deserialization via `{fn_name}()`",
                    owasp_category="LLM03: Supply Chain Vulnerabilities",
                    nist_rmf_function=NistFunction.MAP,
                    severity=Severity.CRITICAL,
                    file_path=relative_path,
                    line_number=node.lineno,
                    code_snippet=_extract_snippet(lines, node.lineno),
                    explanation=(
                        f"`{fn_name}()` executes arbitrary Python opcodes embedded inside serialized "
                        "artifacts. Loading untrusted or third-party model artifacts compromises the host."
                    ),
                    remediation_diff=(
                        f"- artifact = {fn_name}(data)\n"
                        "+ # Use safetensors for model weights or JSON/ONNX/skops for structured artifacts\n"
                        "+ from safetensors.torch import load_file\n"
                        "+ artifact = load_file('model.safetensors')"
                    ),
                )
            )

    return findings


def _scan_requirements_txt(content: str, relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", "-", "--")):
            continue
        match = REQ_LINE_RE.match(line)
        if not match:
            continue

        pkg_name = match.group(1).lower().replace("_", "-")
        operator = match.group(2)
        version = match.group(3)

        if pkg_name not in AI_PYTHON_PACKAGES:
            continue

        if operator != "==" or not version:
            findings.append(
                Finding(
                    rule_id="ASH-LLM03-002",
                    title=f"Unpinned AI Dependency `{pkg_name}` in `{Path(relative_path).name}`",
                    owasp_category="LLM03: Supply Chain Vulnerabilities",
                    nist_rmf_function=NistFunction.MAP,
                    severity=Severity.MEDIUM,
                    file_path=relative_path,
                    line_number=idx,
                    code_snippet=_extract_snippet(lines, idx),
                    explanation=(
                        f"AI package `{pkg_name}` is not pinned to an exact version (`==`). "
                        "Unpinned AI SDKs risk silent prompt-behavior drift, breaking schema changes, "
                        "or upstream supply-chain compromise."
                    ),
                    remediation_diff=(
                        f"- {line}\n"
                        f"+ {pkg_name}==<verified-version>  # Pin exact version + verify hash"
                    ),
                )
            )

    return findings


def _scan_package_json(content: str, relative_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    lines = content.splitlines()
    dep_sections = ("dependencies", "devDependencies", "optionalDependencies")

    for section in dep_sections:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if pkg.lower() not in AI_JS_PACKAGES or not isinstance(spec, str):
                continue
            cleaned = spec.strip()
            # Unpinned if wildcard, latest, or range (^, ~, >, <, x)
            is_unpinned = (
                cleaned in ("*", "latest", "next")
                or cleaned.startswith(("^", "~", ">", "<"))
                or ".x" in cleaned.lower()
            )
            if not is_unpinned:
                continue

            # Locate line number in package.json
            line_no = 1
            search_token = f'"{pkg}"'
            for idx, line in enumerate(lines, start=1):
                if search_token in line:
                    line_no = idx
                    break

            exact_example = cleaned.lstrip("^~>=< ") or "1.0.0"
            findings.append(
                Finding(
                    rule_id="ASH-LLM03-002",
                    title=f"Unpinned AI Dependency `{pkg}` (`{cleaned}`) in `package.json`",
                    owasp_category="LLM03: Supply Chain Vulnerabilities",
                    nist_rmf_function=NistFunction.MAP,
                    severity=Severity.MEDIUM,
                    file_path=relative_path,
                    line_number=line_no,
                    code_snippet=_extract_snippet(lines, line_no),
                    explanation=(
                        f"AI SDK `{pkg}` uses a floating version range (`{cleaned}`). Pin exact "
                        "versions and commit a lockfile to guarantee reproducible model behavior."
                    ),
                    remediation_diff=(
                        f'- "{pkg}": "{cleaned}"\n'
                        f'+ "{pkg}": "{exact_example}"'
                    ),
                )
            )

    return findings


def scan_artifact_path(path: Path, relative_path: str) -> list[Finding]:
    """Flag raw pickle-based model weight files committed in the repository."""
    return [
        Finding(
            rule_id="ASH-LLM03-003",
            title=f"Pickle-Based Model Weight Artifact `{path.name}`",
            owasp_category="LLM03: Supply Chain Vulnerabilities",
            nist_rmf_function=NistFunction.MAP,
            severity=Severity.HIGH,
            file_path=relative_path,
            line_number=1,
            code_snippet=f"   1 | [binary artifact] {relative_path}",
            explanation=(
                f"Model file `{path.name}` uses a pickle-backed format (`{path.suffix}`), which can "
                "embed arbitrary Python code executed on load. Prefer `.safetensors` or `.onnx`."
            ),
            remediation_diff=(
                f"- {relative_path}\n"
                f"+ {path.stem}.safetensors  # Convert weights with safetensors.torch.save_file()"
            ),
        )
    ]


def extract_dependencies(path: Path, content: str) -> dict[str, str]:
    """Extract AI/ML package names and version specifiers for the NIST MAP inventory."""
    deps: dict[str, str] = {}
    name_lower = path.name.lower()

    if name_lower.startswith("requirements") and path.suffix.lower() == ".txt":
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", "-")):
                continue
            match = REQ_LINE_RE.match(line)
            if not match:
                continue
            pkg = match.group(1).lower().replace("_", "-")
            if pkg in AI_PYTHON_PACKAGES:
                op = match.group(2) or ""
                ver = match.group(3) or "unpinned"
                deps[pkg] = f"{op}{ver}" if op else ver

    elif name_lower == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return deps
        for section in ("dependencies", "devDependencies"):
            entries = data.get(section)
            if isinstance(entries, dict):
                for pkg, spec in entries.items():
                    if pkg.lower() in AI_JS_PACKAGES and isinstance(spec, str):
                        deps[pkg] = spec

    return deps


def scan_file(path: Path, content: str, relative_path: str) -> list[Finding]:
    """Run AI supply-chain & deserialization rules on source and manifest files."""
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if suffix_lower == ".py":
        return _scan_python_deserialization(content, relative_path)
    if name_lower.startswith("requirements") and suffix_lower == ".txt":
        return _scan_requirements_txt(content, relative_path)
    if name_lower == "package.json":
        return _scan_package_json(content, relative_path)
    return []
