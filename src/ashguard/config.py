"""Policy-as-code configuration (.ashguard.toml), SR 11-7 risk tiering, and time-bound exceptions."""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from ashguard.models import Severity


class RiskTier(str, Enum):
    """Model Risk Management (SR 11-7 / EU AI Act aligned) system risk tiers."""

    TIER_1_HIGH = "tier-1-high"
    TIER_2_MODERATE = "tier-2-moderate"
    TIER_3_LOW = "tier-3-low"

    @property
    def label(self) -> str:
        return {
            RiskTier.TIER_1_HIGH: "Tier 1 — High Risk",
            RiskTier.TIER_2_MODERATE: "Tier 2 — Moderate Risk",
            RiskTier.TIER_3_LOW: "Tier 3 — Low Risk / Prototype",
        }[self]

    @property
    def default_fail_on(self) -> Severity:
        return {
            RiskTier.TIER_1_HIGH: Severity.MEDIUM,
            RiskTier.TIER_2_MODERATE: Severity.HIGH,
            RiskTier.TIER_3_LOW: Severity.CRITICAL,
        }[self]

    @classmethod
    def from_str(cls, value: str) -> "RiskTier":
        normalized = value.strip().lower().replace("_", "-")
        aliases = {
            "1": cls.TIER_1_HIGH,
            "high": cls.TIER_1_HIGH,
            "tier-1": cls.TIER_1_HIGH,
            "tier-1-high": cls.TIER_1_HIGH,
            "2": cls.TIER_2_MODERATE,
            "medium": cls.TIER_2_MODERATE,
            "moderate": cls.TIER_2_MODERATE,
            "tier-2": cls.TIER_2_MODERATE,
            "tier-2-moderate": cls.TIER_2_MODERATE,
            "3": cls.TIER_3_LOW,
            "low": cls.TIER_3_LOW,
            "tier-3": cls.TIER_3_LOW,
            "tier-3-low": cls.TIER_3_LOW,
        }
        if normalized not in aliases:
            valid = ", ".join(t.value for t in cls)
            raise ValueError(f"Invalid risk_tier '{value}'. Expected one of: {valid}")
        return aliases[normalized]


@dataclass(slots=True)
class SystemMetadata:
    """Governance & ownership metadata declared in `.ashguard.toml`."""

    name: str = ""
    risk_tier: RiskTier = RiskTier.TIER_2_MODERATE
    data_classification: str = "internal"
    model_owner: str = "_TBD_"
    security_reviewer: str = "_TBD_"
    governance_approver: str = "_TBD_"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["risk_tier"] = self.risk_tier.value
        data["risk_tier_label"] = self.risk_tier.label
        return data


@dataclass(slots=True)
class RiskException:
    """Time-bound, auditable risk acceptance record for a specific finding."""

    rule_id: str
    file_path: str
    owner: str
    approver: str
    justification: str
    compensating_control: str
    expires_on: str  # ISO YYYY-MM-DD

    def parse_expiry(self) -> date | None:
        try:
            return date.fromisoformat(self.expires_on.strip())
        except ValueError:
            return None

    def is_complete(self) -> bool:
        return all(
            bool(val and val.strip())
            for val in (
                self.rule_id,
                self.file_path,
                self.owner,
                self.approver,
                self.justification,
                self.compensating_control,
                self.expires_on,
            )
        ) and self.parse_expiry() is not None

    def is_expired(self, as_of: date | None = None) -> bool:
        expiry = self.parse_expiry()
        if expiry is None:
            return True
        ref_date = as_of or datetime.now(timezone.utc).date()
        return ref_date > expiry

    def matches(self, rule_id: str, file_path: str) -> bool:
        if self.rule_id.strip().upper() != rule_id.strip().upper():
            return False
        norm_target = file_path.replace("\\", "/")
        norm_pattern = self.file_path.replace("\\", "/").lstrip("./")
        return norm_target == norm_pattern or fnmatch.fnmatch(norm_target, norm_pattern)

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class AshguardConfig:
    """Parsed `.ashguard.toml` policy configuration."""

    config_path: str | None = None
    system: SystemMetadata = field(default_factory=SystemMetadata)
    fail_on: Severity | None = None
    exclude_tests: bool = False
    exclude_paths: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    exceptions: list[RiskException] = field(default_factory=list)

    @property
    def effective_fail_on(self) -> Severity | None:
        """Return explicit policy fail_on, or tier default if a config file was loaded."""
        if self.fail_on is not None:
            return self.fail_on
        if self.config_path is not None:
            return self.system.risk_tier.default_fail_on
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "config_path": self.config_path,
            "system": self.system.to_dict(),
            "fail_on": self.effective_fail_on.value if self.effective_fail_on else None,
            "exclude_tests": self.exclude_tests,
            "exclude_paths": self.exclude_paths,
            "disabled_rules": self.disabled_rules,
            "exceptions_configured": len(self.exceptions),
        }


SAMPLE_CONFIG_TEMPLATE = """# Ashguard Policy-as-Code & AI Governance Configuration (.ashguard.toml)
# Aligns automated security gates with SR 11-7 Model Risk Tiering & NIST AI RMF 1.0.

[system]
name = "My AI Application"
# Risk tier automatically sets default CI policy gates unless overridden in [policy]:
#   tier-1-high     -> fail on MEDIUM and above
#   tier-2-moderate -> fail on HIGH and above
#   tier-3-low      -> fail on CRITICAL only
risk_tier = "tier-2-moderate"
data_classification = "internal"   # public | internal | confidential | restricted-pii
model_owner = "Engineering Owner"
security_reviewer = "AppSec Team"
governance_approver = "AI Governance / MRM"

[policy]
# Uncomment to override the tier-derived threshold:
# fail_on = "high"
exclude_tests = false
exclude_paths = []
disabled_rules = []

# Time-bound risk acceptance register (optional).
# Active exceptions appear in AI_GOVERNANCE_CARD.md; expired exceptions automatically fail CI.
#
# [[exceptions]]
# rule_id = "ASH-LLM04-001"
# file_path = "src/legacy_batch.py"
# owner = "ML Platform Team"
# approver = "Model Risk Committee"
# justification = "Offline batch worker protected by account-level daily spend cap."
# compensating_control = "Hard $50/day provider quota + 120s Kubernetes Job deadline."
# expires_on = "2027-06-30"
"""


def find_config_file(target: Path, explicit_config: Path | None = None) -> Path | None:
    """Locate `.ashguard.toml` explicitly or within the scanned target directory."""
    if explicit_config is not None:
        if not explicit_config.is_file():
            raise FileNotFoundError(f"Config file not found: {explicit_config}")
        return explicit_config.resolve()

    resolved = target.resolve()
    search_dir = resolved if resolved.is_dir() else resolved.parent
    candidate = search_dir / ".ashguard.toml"
    if candidate.is_file():
        return candidate
    return None


def load_config(target: Path, explicit_config: Path | None = None) -> AshguardConfig:
    """Load and validate `.ashguard.toml` if present, otherwise return defaults."""
    cfg_path = find_config_file(target, explicit_config=explicit_config)
    if cfg_path is None:
        return AshguardConfig()

    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    sys_raw = raw.get("system", {})
    if not isinstance(sys_raw, dict):
        raise ValueError("[system] section in .ashguard.toml must be a table.")

    tier_val = sys_raw.get("risk_tier", RiskTier.TIER_2_MODERATE.value)
    system = SystemMetadata(
        name=str(sys_raw.get("name", "")),
        risk_tier=RiskTier.from_str(str(tier_val)),
        data_classification=str(sys_raw.get("data_classification", "internal")),
        model_owner=str(sys_raw.get("model_owner", "_TBD_")),
        security_reviewer=str(sys_raw.get("security_reviewer", "_TBD_")),
        governance_approver=str(sys_raw.get("governance_approver", "_TBD_")),
    )

    pol_raw = raw.get("policy", {})
    if not isinstance(pol_raw, dict):
        raise ValueError("[policy] section in .ashguard.toml must be a table.")

    fail_on_raw = pol_raw.get("fail_on")
    fail_on = Severity.from_str(str(fail_on_raw)) if fail_on_raw else None
    exclude_tests = bool(pol_raw.get("exclude_tests", False))
    exclude_paths = [str(p) for p in pol_raw.get("exclude_paths", [])]
    disabled_rules = [str(r).strip().upper() for r in pol_raw.get("disabled_rules", [])]

    exc_raw = raw.get("exceptions", [])
    if not isinstance(exc_raw, list):
        raise ValueError("[[exceptions]] in .ashguard.toml must be an array of tables.")

    exceptions: list[RiskException] = []
    for entry in exc_raw:
        if not isinstance(entry, dict):
            continue
        exceptions.append(
            RiskException(
                rule_id=str(entry.get("rule_id", "")).strip(),
                file_path=str(entry.get("file_path", "")).strip(),
                owner=str(entry.get("owner", "")).strip(),
                approver=str(entry.get("approver", "")).strip(),
                justification=str(entry.get("justification", "")).strip(),
                compensating_control=str(entry.get("compensating_control", "")).strip(),
                expires_on=str(entry.get("expires_on", "")).strip(),
            )
        )

    return AshguardConfig(
        config_path=str(cfg_path),
        system=system,
        fail_on=fail_on,
        exclude_tests=exclude_tests,
        exclude_paths=exclude_paths,
        disabled_rules=disabled_rules,
        exceptions=exceptions,
    )
