"""Merge the findings, score them, and decide whether the build may pass.

The gate is the point of a DevSecOps pipeline: a policy says which severities
block a release. Everything is deterministic, so the same inputs always give
the same decision.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .controls import controls_for, coverage
from .ingest import load_dir, load_file
from .model import SEVERITIES, Finding

DEFAULT_POLICY = {
    "fail_on": ["critical", "high"],
    "weights": {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0},
    "waivers": [],  # list of {fingerprint, reason}
}


def load_policy(path: str | Path | None) -> dict:
    policy = dict(DEFAULT_POLICY)
    if path and Path(path).exists():
        loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        policy.update(loaded)
    policy.setdefault("weights", DEFAULT_POLICY["weights"])
    return policy


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in sorted(findings, key=lambda x: x.sort_key()):
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    return out


@dataclass
class Report:
    findings: list[Finding]
    policy: dict
    waived: list[Finding] = field(default_factory=list)

    def counts(self) -> dict:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def by_tool(self) -> dict:
        d: dict[str, int] = {}
        for f in self.findings:
            d[f.tool] = d.get(f.tool, 0) + 1
        return dict(sorted(d.items()))

    def by_category(self) -> dict:
        d: dict[str, int] = {}
        for f in self.findings:
            d[f.category] = d.get(f.category, 0) + 1
        return dict(sorted(d.items(), key=lambda kv: -kv[1]))

    def coverage(self) -> dict:
        return coverage(self.findings)

    @property
    def score(self) -> int:
        w = self.policy["weights"]
        penalty = sum(w.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    @property
    def blocking(self) -> list[Finding]:
        fail_on = set(self.policy.get("fail_on", []))
        return [f for f in self.findings if f.severity in fail_on]

    @property
    def passed(self) -> bool:
        return not self.blocking

    def to_dict(self) -> dict:
        return {
            "gate": "PASS" if self.passed else "FAIL",
            "score": self.score,
            "grade": self.grade,
            "total": len(self.findings),
            "blocking": len(self.blocking),
            "waived": len(self.waived),
            "fail_on": self.policy.get("fail_on", []),
            "counts": self.counts(),
            "by_tool": self.by_tool(),
            "by_category": self.by_category(),
            "coverage": self.coverage(),
            "findings": [
                {
                    "tool": f.tool, "rule_id": f.rule_id, "title": f.title,
                    "severity": f.severity, "category": f.category, "location": f.location,
                    "owasp": controls_for(f).owasp,
                    "iso27001": controls_for(f).iso27001,
                    "nis2": controls_for(f).nis2,
                }
                for f in self.findings
            ],
        }


def aggregate(findings: list[Finding], policy: dict) -> Report:
    findings = _dedupe(findings)
    waived_fps = {w.get("fingerprint") for w in policy.get("waivers", [])}
    kept = [f for f in findings if f.fingerprint not in waived_fps]
    waived = [f for f in findings if f.fingerprint in waived_fps]
    kept.sort(key=lambda f: f.sort_key())
    return Report(findings=kept, policy=policy, waived=waived)


def aggregate_path(path: str | Path, policy_path: str | Path | None = None) -> Report:
    p = Path(path)
    findings = load_dir(p) if p.is_dir() else load_file(p)
    return aggregate(findings, load_policy(policy_path))


def load_aggregated(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
