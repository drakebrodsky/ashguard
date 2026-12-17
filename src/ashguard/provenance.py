"""Offline Git commit provenance and SHA-256 audit evidence hashing."""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class GitProvenance:
    """Repository commit provenance captured offline for audit traceability."""

    commit_sha: str | None = None
    commit_short: str | None = None
    branch: str | None = None
    is_dirty: bool | None = None

    @property
    def is_available(self) -> bool:
        return bool(self.commit_sha)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _run_git(cwd: Path, args: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def capture_git_provenance(target: Path) -> GitProvenance:
    """Capture Git SHA, branch, and working-tree cleanliness for the scanned path."""
    resolved = target.resolve()
    cwd = resolved if resolved.is_dir() else resolved.parent

    sha = _run_git(cwd, ["rev-parse", "HEAD"])
    if not sha:
        return GitProvenance()

    branch = _run_git(cwd, ["rev-parse", "--abbrev-ref", "HEAD"])
    status = _run_git(cwd, ["status", "--porcelain"])

    return GitProvenance(
        commit_sha=sha,
        commit_short=sha[:7],
        branch=branch or "HEAD",
        is_dirty=bool(status),
    )


def compute_evidence_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 integrity digest over canonical audit report data."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
