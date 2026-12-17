"""Rule orchestration and AST-aware AI stack / model identifier detection for Ashguard."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from ashguard.models import Finding
from ashguard.rules import owasp_llm, secrets_pii, supply_chain

JS_TS_EXTENSIONS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}

# Exact Python top-level module -> provider/framework mappings (AST import analysis)
PY_IMPORT_PROVIDERS: dict[str, str] = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "google.genai": "Google GenAI",
    "google.generativeai": "Google GenAI",
    "transformers": "Hugging Face",
    "huggingface_hub": "Hugging Face",
    "litellm": "LiteLLM",
    "groq": "Groq",
    "cohere": "Cohere",
    "ollama": "Ollama",
    "boto3": "AWS Bedrock",
}

PY_IMPORT_FRAMEWORKS: dict[str, str] = {
    "langchain": "LangChain",
    "langchain_core": "LangChain",
    "langchain_openai": "LangChain",
    "langchain_anthropic": "LangChain",
    "langchain_community": "LangChain",
    "llama_index": "LlamaIndex",
    "crewai": "CrewAI",
    "autogen": "AutoGen",
    "torch": "PyTorch",
    "chromadb": "ChromaDB",
    "pinecone": "Pinecone",
    "qdrant_client": "Qdrant",
    "weaviate": "Weaviate",
    "faiss": "FAISS",
    "fastapi": "FastAPI",
    "flask": "Flask",
}

# JS/TS import statement patterns (anchored to import/require to prevent false positives in strings)
JS_PROVIDER_IMPORTS: dict[str, re.Pattern[str]] = {
    "OpenAI": re.compile(r"""(?:from|require\()\s*['"](?:openai|@ai-sdk/openai)['"]"""),
    "Anthropic": re.compile(r"""(?:from|require\()\s*['"](?:@anthropic-ai/sdk|@ai-sdk/anthropic)['"]"""),
    "Google GenAI": re.compile(r"""(?:from|require\()\s*['"](?:@google/genai|@google/generative-ai|@ai-sdk/google)['"]"""),
    "Hugging Face": re.compile(r"""(?:from|require\()\s*['"]@huggingface/inference['"]"""),
    "Groq": re.compile(r"""(?:from|require\()\s*['"]groq-sdk['"]"""),
    "Cohere": re.compile(r"""(?:from|require\()\s*['"]cohere-ai['"]"""),
}

JS_FRAMEWORK_IMPORTS: dict[str, re.Pattern[str]] = {
    "LangChain": re.compile(r"""(?:from|require\()\s*['"](?:langchain|@langchain/[^'"]+)['"]"""),
    "LlamaIndex": re.compile(r"""(?:from|require\()\s*['"]llamaindex['"]"""),
    "Vercel AI SDK": re.compile(r"""(?:from|require\()\s*['"]ai['"]"""),
    "Express": re.compile(r"""(?:from|require\()\s*['"]express['"]"""),
    "ChromaDB": re.compile(r"""(?:from|require\()\s*['"]chromadb['"]"""),
}

# Realistic AI model identifier pattern (avoids capturing unrelated strings like model="user")
KNOWN_MODEL_ID_RE = re.compile(
    r"^(?:"
    r"gpt-[345][a-z0-9._-]*|"
    r"o[134](?:-[a-z0-9._-]+)?|"
    r"text-embedding-[a-z0-9._-]+|"
    r"claude-[a-z0-9._-]+|"
    r"gemini-[a-z0-9._-]+|"
    r"gemma-[a-z0-9._-]+|"
    r"llama[0-9._-][a-z0-9._/-]*|"
    r"meta-llama/[a-z0-9._-]+|"
    r"mistral-[a-z0-9._-]+|"
    r"mixtral-[a-z0-9._-]+|"
    r"deepseek-[a-z0-9._-]+|"
    r"qwen[0-9._-][a-z0-9._/-]*|"
    r"command-r[a-z0-9._-]*|"
    r"anthropic\.claude-[a-z0-9._:-]+|"
    r"amazon\.(?:titan|nova)-[a-z0-9._:-]+|"
    r"whisper-[a-z0-9._-]+"
    r")$",
    re.IGNORECASE,
)

JS_MODEL_LITERAL_RE = re.compile(
    r"""\b(?:model|modelName|model_name)\s*[:=]\s*['"]([A-Za-z0-9._:/-]{4,64})['"]"""
)

MANIFEST_PROVIDER_MAP: dict[str, str] = {
    "openai": "OpenAI",
    "@ai-sdk/openai": "OpenAI",
    "anthropic": "Anthropic",
    "@anthropic-ai/sdk": "Anthropic",
    "@ai-sdk/anthropic": "Anthropic",
    "google-genai": "Google GenAI",
    "google-generativeai": "Google GenAI",
    "@google/genai": "Google GenAI",
    "@google/generative-ai": "Google GenAI",
    "transformers": "Hugging Face",
    "huggingface-hub": "Hugging Face",
    "@huggingface/inference": "Hugging Face",
    "litellm": "LiteLLM",
    "groq": "Groq",
    "groq-sdk": "Groq",
    "cohere": "Cohere",
    "cohere-ai": "Cohere",
    "ollama": "Ollama",
}

MANIFEST_FRAMEWORK_MAP: dict[str, str] = {
    "langchain": "LangChain",
    "langchain-core": "LangChain",
    "langchain-openai": "LangChain",
    "@langchain/core": "LangChain",
    "llama-index": "LlamaIndex",
    "llamaindex": "LlamaIndex",
    "crewai": "CrewAI",
    "autogen": "AutoGen",
    "pyautogen": "AutoGen",
    "ai": "Vercel AI SDK",
    "torch": "PyTorch",
    "chromadb": "ChromaDB",
    "pinecone": "Pinecone",
    "pinecone-client": "Pinecone",
    "qdrant-client": "Qdrant",
    "weaviate-client": "Weaviate",
    "faiss-cpu": "FAISS",
}


def run_all_rules(path: Path, content: str, relative_path: str) -> list[Finding]:
    """Execute all static analysis rule modules against a single text file."""
    findings: list[Finding] = []
    findings.extend(owasp_llm.scan_file(path, content, relative_path))
    findings.extend(secrets_pii.scan_file(path, content, relative_path))
    findings.extend(supply_chain.scan_file(path, content, relative_path))
    return findings


def scan_binary_artifact(path: Path, relative_path: str) -> list[Finding]:
    """Inspect binary model artifact paths (e.g. .pkl, .pt) for serialization risks."""
    return supply_chain.scan_artifact_path(path, relative_path)


def extract_dependencies(path: Path, content: str) -> dict[str, str]:
    """Extract AI/ML dependencies and version specifiers from manifest files."""
    return supply_chain.extract_dependencies(path, content)


def _match_py_module(module_name: str, mapping: dict[str, str]) -> str | None:
    if module_name in mapping:
        return mapping[module_name]
    top_pkg = module_name.split(".", 1)[0]
    if top_pkg in mapping:
        return mapping[top_pkg]
    # Handle google.genai / google.generativeai two-segment namespaces
    parts = module_name.split(".")
    if len(parts) >= 2:
        two_seg = f"{parts[0]}.{parts[1]}"
        if two_seg in mapping:
            return mapping[two_seg]
    return None


def _detect_python_stack(content: str) -> tuple[set[str], set[str], set[str]]:
    providers: set[str] = set()
    frameworks: set[str] = set()
    models: set[str] = set()

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return providers, frameworks, models

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name == "boto3" and "bedrock" not in content.lower():
                    continue
                prov = _match_py_module(name, PY_IMPORT_PROVIDERS)
                if prov:
                    providers.add(prov)
                fw = _match_py_module(name, PY_IMPORT_FRAMEWORKS)
                if fw:
                    frameworks.add(fw)

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            imported_names = [a.name for a in node.names]
            # Handle `from google import genai`
            if mod == "google" and any(n in ("genai", "generativeai") for n in imported_names):
                providers.add("Google GenAI")
            if mod == "boto3" and "bedrock" not in content.lower():
                continue
            prov = _match_py_module(mod, PY_IMPORT_PROVIDERS)
            if prov:
                providers.add(prov)
            fw = _match_py_module(mod, PY_IMPORT_FRAMEWORKS)
            if fw:
                frameworks.add(fw)
            # Detect Azure OpenAI imports explicitly
            if any(n in ("AzureOpenAI", "AzureChatOpenAI") for n in imported_names):
                providers.add("Azure OpenAI")

        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in ("model", "model_name", "model_id", "deployment_name"):
                    if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        val = kw.value.value.strip()
                        if KNOWN_MODEL_ID_RE.match(val):
                            models.add(val)

    return providers, frameworks, models


def _detect_js_stack(content: str) -> tuple[set[str], set[str], set[str]]:
    providers: set[str] = set()
    frameworks: set[str] = set()
    models: set[str] = set()

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("//", "*")):
            continue
        for name, pattern in JS_PROVIDER_IMPORTS.items():
            if pattern.search(line):
                providers.add(name)
        for name, pattern in JS_FRAMEWORK_IMPORTS.items():
            if pattern.search(line):
                frameworks.add(name)
        for match in JS_MODEL_LITERAL_RE.finditer(line):
            candidate = match.group(1).strip()
            if KNOWN_MODEL_ID_RE.match(candidate):
                models.add(candidate)

    return providers, frameworks, models


def _detect_manifest_stack(path: Path, content: str) -> tuple[set[str], set[str], set[str]]:
    providers: set[str] = set()
    frameworks: set[str] = set()
    deps = extract_dependencies(path, content)
    for pkg in deps:
        if pkg in MANIFEST_PROVIDER_MAP:
            providers.add(MANIFEST_PROVIDER_MAP[pkg])
        if pkg in MANIFEST_FRAMEWORK_MAP:
            frameworks.add(MANIFEST_FRAMEWORK_MAP[pkg])
    return providers, frameworks, set()


def detect_ai_stack(path: Path, content: str) -> tuple[set[str], set[str], set[str]]:
    """Detect external LLM providers, AI/web frameworks, and exact model IDs in a file."""
    suffix = path.suffix.lower()
    name_lower = path.name.lower()

    if suffix == ".py":
        return _detect_python_stack(content)
    if suffix in JS_TS_EXTENSIONS:
        return _detect_js_stack(content)
    if name_lower == "package.json" or (name_lower.startswith("requirements") and suffix == ".txt"):
        return _detect_manifest_stack(path, content)
    return set(), set(), set()
