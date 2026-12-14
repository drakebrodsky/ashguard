"""Rule orchestration and AI stack detection for Ashguard."""

from __future__ import annotations

import re
from pathlib import Path

from ashguard.models import Finding
from ashguard.rules import owasp_llm, secrets_pii, supply_chain

PROVIDER_PATTERNS: dict[str, re.Pattern[str]] = {
    "OpenAI": re.compile(
        r"\b(?:from\s+openai|import\s+openai|OpenAI\(|AsyncOpenAI\(|@openai|\"openai\"|'openai')",
        re.IGNORECASE,
    ),
    "Anthropic": re.compile(
        r"\b(?:from\s+anthropic|import\s+anthropic|Anthropic\(|AsyncAnthropic\(|@anthropic-ai/sdk)",
        re.IGNORECASE,
    ),
    "Google GenAI": re.compile(
        r"\b(?:google\.genai|google\.generativeai|@google/genai|@google/generative-ai|ChatGoogleGenerativeAI|genai\.Client)",
        re.IGNORECASE,
    ),
    "Hugging Face": re.compile(
        r"\b(?:from\s+transformers|import\s+transformers|huggingface_hub|@huggingface/inference|AutoModel)",
        re.IGNORECASE,
    ),
    "LiteLLM": re.compile(r"\b(?:import\s+litellm|from\s+litellm|litellm\.completion)", re.IGNORECASE),
    "Groq": re.compile(r"\b(?:from\s+groq|import\s+groq|groq-sdk|Groq\()", re.IGNORECASE),
    "Cohere": re.compile(r"\b(?:import\s+cohere|from\s+cohere|cohere-ai)", re.IGNORECASE),
    "Ollama": re.compile(r"\b(?:import\s+ollama|from\s+ollama|ChatOllama|ollama\.chat)", re.IGNORECASE),
    "AWS Bedrock": re.compile(r"\b(?:bedrock-runtime|ChatBedrock|BedrockRuntime)", re.IGNORECASE),
    "Azure OpenAI": re.compile(r"\b(?:AzureOpenAI|AzureChatOpenAI)", re.IGNORECASE),
}

FRAMEWORK_PATTERNS: dict[str, re.Pattern[str]] = {
    "LangChain": re.compile(r"\b(?:langchain|@langchain/core|@langchain/openai|ChatOpenAI|ChatAnthropic)", re.IGNORECASE),
    "LlamaIndex": re.compile(r"\b(?:llama_index|llama-index|llamaindex)", re.IGNORECASE),
    "CrewAI": re.compile(r"\b(?:crewai|from\s+crewai)", re.IGNORECASE),
    "AutoGen": re.compile(r"\b(?:autogen|pyautogen|ConversableAgent)", re.IGNORECASE),
    "Vercel AI SDK": re.compile(r"""(?:from\s+['"]ai['"]|generateText\(|streamText\()"""),
    "PyTorch": re.compile(r"\b(?:import\s+torch|from\s+torch|torch\.load)", re.IGNORECASE),
    "ChromaDB": re.compile(r"\b(?:chromadb|Chroma\()", re.IGNORECASE),
    "FastAPI": re.compile(r"\b(?:from\s+fastapi|FastAPI\()", re.IGNORECASE),
    "Flask": re.compile(r"\b(?:from\s+flask|Flask\()", re.IGNORECASE),
    "Express": re.compile(r"""(?:require\(['"]express['"]\)|from\s+['"]express['"])"""),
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


def detect_ai_stack(path: Path, content: str) -> tuple[set[str], set[str]]:
    """Detect external LLM providers and AI/web frameworks referenced in a file."""
    providers: set[str] = set()
    frameworks: set[str] = set()

    for name, pattern in PROVIDER_PATTERNS.items():
        if pattern.search(content):
            providers.add(name)

    for name, pattern in FRAMEWORK_PATTERNS.items():
        if pattern.search(content):
            frameworks.add(name)

    return providers, frameworks
