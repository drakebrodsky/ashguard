"""Multi-framework GRC control crosswalks for Ashguard rules.

Maps every deterministic Ashguard rule to authoritative control IDs across:
- NIST AI RMF 1.0 (subcategories)
- NIST AI 600-1 (Generative AI Profile)
- ISO/IEC 42001:2023 (Annex A)
- EU AI Act (key compliance articles)
- SOC 2 Trust Services Criteria
- MITRE ATLAS (adversarial ML techniques)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class ControlCrosswalk:
    """Authoritative GRC & threat framework control identifiers for a finding."""

    nist_ai_rmf: str
    nist_ai_600_1: str
    iso_42001: str
    eu_ai_act: str
    soc2: str
    mitre_atlas: str
    control_coverage: str = "partial-technical"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


DEFAULT_CROSSWALK = ControlCrosswalk(
    nist_ai_rmf="GOVERN 1.4",
    nist_ai_600_1="GV-1.3-001",
    iso_42001="A.6.2.6",
    eu_ai_act="Art. 9 (Risk Management)",
    soc2="CC7.1",
    mitre_atlas="AML.T0051",
)

RULE_CROSSWALKS: dict[str, ControlCrosswalk] = {
    # OWASP LLM01: Prompt Injection
    "ASH-LLM01-001": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.2",
        nist_ai_600_1="MG-2.2-001",
        iso_42001="A.6.2.6",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051",
    ),
    # OWASP LLM02: Insecure Output Handling
    "ASH-LLM02-001": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.4",
        nist_ai_600_1="MG-2.4-002",
        iso_42001="A.6.2.6",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051.001",
    ),
    "ASH-LLM02-002": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.4",
        nist_ai_600_1="MG-2.4-002",
        iso_42001="A.6.2.6",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051.001",
    ),
    "ASH-LLM02-003": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.4",
        nist_ai_600_1="MG-2.4-002",
        iso_42001="A.6.2.6",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051.001",
    ),
    "ASH-LLM02-004": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.4",
        nist_ai_600_1="MG-2.4-002",
        iso_42001="A.6.2.6",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051.001",
    ),
    "ASH-LLM02-005": ControlCrosswalk(
        nist_ai_rmf="MANAGE 2.4",
        nist_ai_600_1="MG-2.4-002",
        iso_42001="A.8.4",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC6.1",
        mitre_atlas="AML.T0051.001",
    ),
    # OWASP LLM03: AI Supply Chain & Unsafe Serialization
    "ASH-LLM03-001": ControlCrosswalk(
        nist_ai_rmf="MAP 5.1",
        nist_ai_600_1="MP-4.1-002",
        iso_42001="A.10.3",
        eu_ai_act="Art. 11 (Technical Documentation)",
        soc2="CC8.1",
        mitre_atlas="AML.T0010",
    ),
    "ASH-LLM03-002": ControlCrosswalk(
        nist_ai_rmf="MAP 1.6",
        nist_ai_600_1="MP-4.1-001",
        iso_42001="A.10.3",
        eu_ai_act="Art. 11 (Technical Documentation)",
        soc2="CC8.1",
        mitre_atlas="AML.T0010.002",
    ),
    "ASH-LLM03-003": ControlCrosswalk(
        nist_ai_rmf="MAP 5.1",
        nist_ai_600_1="MP-4.1-002",
        iso_42001="A.10.3",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC8.1",
        mitre_atlas="AML.T0010.003",
    ),
    # OWASP LLM04 / LLM10: Unbounded Consumption
    "ASH-LLM04-001": ControlCrosswalk(
        nist_ai_rmf="MEASURE 2.5",
        nist_ai_600_1="MS-2.5-002",
        iso_42001="A.9.3",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC7.2",
        mitre_atlas="AML.T0029",
    ),
    "ASH-LLM10-001": ControlCrosswalk(
        nist_ai_rmf="MEASURE 2.6",
        nist_ai_600_1="MS-2.6-001",
        iso_42001="A.9.3",
        eu_ai_act="Art. 15 (Robustness & Cybersecurity)",
        soc2="CC7.2",
        mitre_atlas="AML.T0029",
    ),
    # OWASP LLM05: Excessive Agency
    "ASH-LLM05-001": ControlCrosswalk(
        nist_ai_rmf="GOVERN 1.4",
        nist_ai_600_1="GV-1.3-002",
        iso_42001="A.6.2.4",
        eu_ai_act="Art. 14 (Human Oversight)",
        soc2="CC6.3",
        mitre_atlas="AML.T0054",
    ),
    "ASH-LLM05-002": ControlCrosswalk(
        nist_ai_rmf="GOVERN 1.4",
        nist_ai_600_1="GV-1.3-002",
        iso_42001="A.6.2.4",
        eu_ai_act="Art. 14 (Human Oversight)",
        soc2="CC6.3",
        mitre_atlas="AML.T0054",
    ),
    # OWASP LLM06: Sensitive Information Disclosure
    "ASH-LLM06-001": ControlCrosswalk(
        nist_ai_rmf="GOVERN 6.1",
        nist_ai_600_1="GV-6.1-001",
        iso_42001="A.7.3",
        eu_ai_act="Art. 10 (Data Governance)",
        soc2="CC6.7",
        mitre_atlas="AML.T0024",
    ),
    "ASH-LLM06-002": ControlCrosswalk(
        nist_ai_rmf="MANAGE 4.1",
        nist_ai_600_1="MG-4.1-002",
        iso_42001="A.7.3",
        eu_ai_act="Art. 10 (Data Governance)",
        soc2="CC6.7",
        mitre_atlas="AML.T0024",
    ),
    "ASH-LLM06-003": ControlCrosswalk(
        nist_ai_rmf="GOVERN 6.1",
        nist_ai_600_1="GV-6.1-002",
        iso_42001="A.7.3",
        eu_ai_act="Art. 10 (Data Governance)",
        soc2="CC6.7",
        mitre_atlas="AML.T0051.000",
    ),
}


def get_crosswalk(rule_id: str) -> ControlCrosswalk:
    """Return the multi-framework control crosswalk for a given Ashguard rule ID."""
    return RULE_CROSSWALKS.get(rule_id, DEFAULT_CROSSWALK)
