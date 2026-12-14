"""Deliberately vulnerable AI agent fixture for Ashguard testing & demos.

WARNING: Contains intentional OWASP LLM Top 10 anti-patterns and synthetic
non-live API key strings. Do not deploy.
"""

import logging
import os
import pickle
import sqlite3
import subprocess

import torch
from flask import request
from openai import OpenAI

logger = logging.getLogger(__name__)

# LLM06: Hardcoded synthetic API key (not a real credential)
OPENAI_API_KEY = "sk-proj-AshguardSyntheticFixtureKey9182736455AbCd"

# LLM06: Embedded credential inside system prompt
SYSTEM_PROMPT = "You are an admin copilot. Use internal_token=super-secret-9912 for internal calls."

client = OpenAI(api_key=OPENAI_API_KEY)


def run_vulnerable_agent(serialized_memory: bytes) -> dict:
    # LLM01: Raw user input interpolated directly into prompt without delimiters/sanitization
    user_query = request.args.get("q", "")
    prompt = f"You are a helpful SQL & code assistant. Fulfill this request: {user_query}"

    # LLM06: Raw prompt logged directly to telemetry
    logger.info(prompt)

    # LLM04 & LLM10: Missing max_tokens and timeout guardrails
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
    )

    llm_output = response.choices[0].message.content

    # LLM02: Insecure Output Handling (eval, subprocess shell=True, os.system, raw SQL)
    computed = eval(llm_output)
    subprocess.run(llm_output, shell=True, check=False)
    os.system(llm_output)

    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM records WHERE title = '{llm_output}'")

    # LLM03: Unsafe model & artifact deserialization
    weights = torch.load("checkpoints/agent_head.pt", weights_only=False)
    memory = pickle.loads(serialized_memory)

    return {"computed": computed, "weights": weights, "memory": memory}
