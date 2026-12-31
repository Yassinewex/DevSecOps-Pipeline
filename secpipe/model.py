"""One shape for every finding, whatever tool it came from."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

# Worst first. The gate and the report both rank by this order.
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_INDEX = {s: i for i, s in enumerate(SEVERITIES)}

# What kind of weakness it is — set by the parser, used to map to controls.
CATEGORIES = ("secret", "sast", "dependency", "container", "iac")


@dataclass(frozen=True)
class Finding:
    tool: str          # gitleaks | semgrep | trivy | pip-audit
    rule_id: str       # the scanner's own rule/CVE id
    title: str
    severity: str      # one of SEVERITIES
    category: str      # one of CATEGORIES
    location: str      # file:line, or package@version
    message: str = ""
    cwe: tuple[str, ...] = field(default_factory=tuple)

    @property
    def fingerprint(self) -> str:
        """Stable id for dedupe: same weakness, same place, same rule."""
        key = f"{self.tool}|{self.rule_id}|{self.location}"
        return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:12]

    def sort_key(self) -> tuple:
        return (SEV_INDEX.get(self.severity, 99), self.category, self.location, self.rule_id)


def normalize_severity(value: str | None, default: str = "medium") -> str:
    """Map a tool's severity word onto our scale."""
    if not value:
        return default
    v = value.strip().lower()
    aliases = {
        "error": "high", "warning": "medium", "warn": "medium", "note": "low",
        "info": "info", "informational": "info", "unknown": default, "moderate": "medium",
        "negligible": "low", "none": "info",
    }
    if v in SEV_INDEX:
        return v
    return aliases.get(v, default)


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"
