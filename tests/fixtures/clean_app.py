"""Clean, hardened LLM application baseline fixture for Ashguard false-positive testing."""

import ast
import logging
import os
import sqlite3
from typing import Any

import torch
from openai import OpenAI

logger = logging.getLogger(__name__)


def sanitize_input(text: str) -> str:
    """Strip control characters and bound untrusted user input length."""
    return text.replace("\x00", "").strip()[:2000]


def run_clean_assistant(raw_question: str, doc_id: int) -> dict[str, Any]:
    client = OpenAI(
        api_key=os.environ["OPENAI_API_KEY"],
        timeout=30.0,
        max_retries=2,
    )

    # Safe: sanitized AND isolated with explicit XML structural delimiters
    safe_question = sanitize_input(raw_question)
    prompt = (
        "Answer strictly based on the tagged input below.\n"
        f"<user_input>{safe_question}</user_input>"
    )

    # Safe metadata logging (length & usage, never raw prompt/completion text)
    logger.info("Submitting prompt length=%d", len(prompt))

    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "Return a Python literal dict with key 'answer'."},
            {"role": "user", "content": prompt},
        ],
        max_tokens=512,
        timeout=25.0,
    )
    logger.info("Completed request usage=%s", response.usage)

    # Safe: ast.literal_eval must NOT be flagged as eval()
    parsed = ast.literal_eval("{'status': 'ok'}")

    # Safe: parameterized SQL query
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("SELECT 1 WHERE ? > 0", (doc_id,))

    # Safe: torch.load with explicit weights_only=True
    weights = torch.load("weights.pt", weights_only=True)

    return {"parsed": parsed, "weights": weights}
