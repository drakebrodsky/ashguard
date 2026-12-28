from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from ashguard.models import AuditReport
from ashguard.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_FIXTURE = FIXTURES_DIR / "vulnerable_agent.py"
CLEAN_FIXTURE = FIXTURES_DIR / "clean_app.py"


@pytest.fixture
def cli_runner() -> CliRunner:
    return CliRunner()


@pytest.fixture(scope="session")
def vulnerable_report() -> AuditReport:
    return scan_path(VULNERABLE_FIXTURE)


@pytest.fixture(scope="session")
def clean_report() -> AuditReport:
    return scan_path(CLEAN_FIXTURE)
