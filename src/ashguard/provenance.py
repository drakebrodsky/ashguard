"""Offline Git commit provenance, policy-diff inspection, and SHA-256 audit evidence hashing."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tomllib
from dataclasses import asdict, dataclass, field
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


@dataclass(slots=True)
class PolicyChangeAlert:
    """Segregation-of-duties alert when `.ashguard.toml` is modified in a PR or working tree."""

    detected: bool = False
    base_ref: str | None = None
    config_rel_path: str | None = None
    change_type: str = "none"  # none | modified | added | deleted
    risk_tier_downgraded: bool = False
    previous_risk_tier: str | None = None
    current_risk_tier: str | None = None
    fail_on_weakened: bool = False
    exceptions_added: int = 0
    rules_disabled_added: list[str] = field(default_factory=list)
    summary_reasons: list[str] = field(default_factory=list)

    @property
    def is_weakening(self) -> bool:
        return (
            self.risk_tier_downgraded
            or self.fail_on_weakened
            or self.exceptions_added > 0
            or bool(self.rules_disabled_added)
            or self.change_type == "deleted"
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["is_weakening"] = self.is_weakening
        return data


_TIER_STRICTNESS: dict[str, int] = {
    "1": 3,
    "high": 3,
    "tier-1": 3,
    "tier-1-high": 3,
    "2": 2,
    "medium": 2,
    "moderate": 2,
    "tier-2": 2,
    "tier-2-moderate": 2,
    "3": 1,
    "low": 1,
    "tier-3": 1,
    "tier-3-low": 1,
}

_FAIL_ON_STRICTNESS: dict[str, int] = {
    "low": 4,
    "medium": 3,
    "high": 2,
    "critical": 1,
}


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


def _git_ref_exists(cwd: Path, ref: str) -> bool:
    return _run_git(cwd, ["rev-parse", "--verify", "--quiet", ref]) is not None


def _normalize_tier(raw: dict[str, Any]) -> tuple[str, int]:
    sys_tbl = raw.get("system", {})
    if not isinstance(sys_tbl, dict):
        return "tier-2-moderate", 2
    val = str(sys_tbl.get("risk_tier", "tier-2-moderate")).strip().lower().replace("_", "-")
    return val, _TIER_STRICTNESS.get(val, 2)


def _normalize_fail_on(raw: dict[str, Any]) -> tuple[str | None, int]:
    pol_tbl = raw.get("policy", {})
    if not isinstance(pol_tbl, dict) or not pol_tbl.get("fail_on"):
        return None, 0
    val = str(pol_tbl["fail_on"]).strip().lower()
    return val, _FAIL_ON_STRICTNESS.get(val, 0)


def _parse_toml_safe(text: str | None) -> dict[str, Any]:
    if not text:
        return {}
    try:
        parsed = tomllib.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except tomllib.TOMLDecodeError:
        return {}


def detect_policy_changes(
    target: Path,
    *,
    config_path: Path | None = None,
    base_ref: str | None = None,
) -> PolicyChangeAlert:
    """Detect whether `.ashguard.toml` was modified relative to a base ref or HEAD."""
    resolved = target.resolve()
    cwd = resolved if resolved.is_dir() else resolved.parent

    repo_root_str = _run_git(cwd, ["rev-parse", "--show-toplevel"])
    if not repo_root_str:
        return PolicyChangeAlert()

    repo_root = Path(repo_root_str).resolve()
    cfg_file = (
        config_path.resolve()
        if config_path is not None
        else (cwd / ".ashguard.toml" if (cwd / ".ashguard.toml").exists() else repo_root / ".ashguard.toml")
    )

    try:
        rel_cfg = cfg_file.relative_to(repo_root).as_posix()
    except ValueError:
        return PolicyChangeAlert()

    # Resolve comparison base ref (explicit -> GitHub PR base ref -> HEAD)
    resolved_base: str | None = None
    if base_ref:
        if _git_ref_exists(repo_root, base_ref):
            resolved_base = base_ref
    else:
        gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
        if gh_base:
            for candidate in (f"origin/{gh_base}", gh_base):
                if _git_ref_exists(repo_root, candidate):
                    resolved_base = candidate
                    break
        if resolved_base is None and _git_ref_exists(repo_root, "HEAD"):
            resolved_base = "HEAD"

    if resolved_base is None:
        return PolicyChangeAlert()

    diff_status = _run_git(repo_root, ["diff", "--name-status", resolved_base, "--", rel_cfg])
    untracked_status = _run_git(repo_root, ["status", "--porcelain", "--", rel_cfg])

    if not diff_status and not untracked_status:
        return PolicyChangeAlert(base_ref=resolved_base, config_rel_path=rel_cfg)

    change_type = "modified"
    if diff_status:
        code = diff_status.split()[0].upper()
        if code.startswith("A"):
            change_type = "added"
        elif code.startswith("D"):
            change_type = "deleted"
        else:
            change_type = "modified"
    elif untracked_status and untracked_status.startswith("??"):
        change_type = "added"

    old_text = _run_git(repo_root, ["show", f"{resolved_base}:{rel_cfg}"])
    new_text = cfg_file.read_text(encoding="utf-8", errors="ignore") if cfg_file.is_file() else None

    old_data = _parse_toml_safe(old_text)
    new_data = _parse_toml_safe(new_text)

    reasons: list[str] = []
    risk_tier_downgraded = False
    prev_tier: str | None = None
    curr_tier: str | None = None
    fail_on_weakened = False
    exceptions_added = 0
    rules_disabled_added: list[str] = []

    if change_type == "deleted":
        reasons.append(f"Governance policy file `{rel_cfg}` was deleted relative to `{resolved_base}`.")
    elif change_type == "added":
        reasons.append(f"New governance policy file `{rel_cfg}` was introduced relative to `{resolved_base}`.")
        new_excs = new_data.get("exceptions", [])
        if isinstance(new_excs, list) and len(new_excs) > 0:
            exceptions_added = len(new_excs)
            reasons.append(f"{exceptions_added} new `[[exceptions]]` waiver(s) declared in `{rel_cfg}`.")
    else:
        prev_tier, prev_rank = _normalize_tier(old_data)
        curr_tier, curr_rank = _normalize_tier(new_data)
        if curr_rank < prev_rank:
            risk_tier_downgraded = True
            reasons.append(f"Risk tier downgraded: `{prev_tier}` -> `{curr_tier}`.")

        old_fail, old_fail_rank = _normalize_fail_on(old_data)
        new_fail, new_fail_rank = _normalize_fail_on(new_data)
        if old_fail_rank > new_fail_rank and old_fail is not None:
            fail_on_weakened = True
            reasons.append(
                f"Policy `fail_on` threshold weakened: `{old_fail}` -> `{new_fail or 'removed'}`."
            )

        old_excs = old_data.get("exceptions", []) if isinstance(old_data.get("exceptions"), list) else []
        new_excs = new_data.get("exceptions", []) if isinstance(new_data.get("exceptions"), list) else []
        if len(new_excs) > len(old_excs):
            exceptions_added = len(new_excs) - len(old_excs)
            reasons.append(
                f"{exceptions_added} new `[[exceptions]]` risk waiver(s) added "
                f"({len(old_excs)} -> {len(new_excs)})."
            )

        old_pol = old_data.get("policy", {}) if isinstance(old_data.get("policy"), dict) else {}
        new_pol = new_data.get("policy", {}) if isinstance(new_data.get("policy"), dict) else {}
        old_disabled = {str(r).strip().upper() for r in old_pol.get("disabled_rules", [])}
        new_disabled = {str(r).strip().upper() for r in new_pol.get("disabled_rules", [])}
        added_disabled = sorted(new_disabled - old_disabled)
        if added_disabled:
            rules_disabled_added = added_disabled
            reasons.append(f"Rule(s) newly disabled: {', '.join(added_disabled)}.")

        if not old_pol.get("exclude_tests", False) and new_pol.get("exclude_tests", False):
            reasons.append("`exclude_tests` was enabled (reduced scan scope).")

    if not reasons:
        reasons.append(f"Policy file `{rel_cfg}` was modified relative to `{resolved_base}`.")

    return PolicyChangeAlert(
        detected=True,
        base_ref=resolved_base,
        config_rel_path=rel_cfg,
        change_type=change_type,
        risk_tier_downgraded=risk_tier_downgraded,
        previous_risk_tier=prev_tier,
        current_risk_tier=curr_tier,
        fail_on_weakened=fail_on_weakened,
        exceptions_added=exceptions_added,
        rules_disabled_added=rules_disabled_added,
        summary_reasons=reasons,
    )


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
