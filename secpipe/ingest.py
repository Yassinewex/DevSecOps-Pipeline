"""Read each scanner's output and turn it into Findings.

One parser per tool, in the tool's own real format:
  gitleaks   -> JSON array        (secrets)
  semgrep    -> JSON (--json)     (SAST)
  trivy      -> JSON              (dependencies, container, IaC misconfig)
  pip-audit  -> JSON (-f json)    (Python dependencies)

The parser is picked from the file's shape, so you can point `load_dir` at a
folder of mixed outputs and it sorts them out.
"""
from __future__ import annotations

import json
from pathlib import Path

from .model import Finding, normalize_severity, severity_from_cvss

# pip-audit does not emit a severity. This is the default it is given; it is
# configurable in the policy and stated plainly in the report.
PIP_AUDIT_DEFAULT_SEVERITY = "high"


def _loc(path: str, line: int | None) -> str:
    return f"{path}:{line}" if line else (path or "unknown")


def parse_gitleaks(data) -> list[Finding]:
    out = []
    for r in data or []:
        rule = r.get("RuleID", "secret")
        # A leaked private key or cloud key is worse than a generic token.
        sev = "critical" if any(k in rule.lower() for k in ("private-key", "aws", "gcp", "azure")) else "high"
        out.append(Finding(
            tool="gitleaks", rule_id=rule,
            title=r.get("Description", "Hardcoded secret"),
            severity=sev, category="secret",
            location=_loc(r.get("File", ""), r.get("StartLine")),
            message=f"Secret matched rule '{rule}'.",
        ))
    return out


def parse_semgrep(data) -> list[Finding]:
    out = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe", [])
        if isinstance(cwe, str):
            cwe = [cwe]
        out.append(Finding(
            tool="semgrep", rule_id=r.get("check_id", "semgrep.rule"),
            title=(extra.get("message", "") or r.get("check_id", "")).strip().split("\n")[0][:120],
            severity=normalize_severity(extra.get("severity")),
            category="sast",
            location=_loc(r.get("path", ""), (r.get("start") or {}).get("line")),
            message=extra.get("message", "").strip(),
            cwe=tuple(str(c) for c in cwe),
        ))
    return out


def parse_pip_audit(data) -> list[Finding]:
    out = []
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    for dep in deps or []:
        name, version = dep.get("name", "?"), dep.get("version", "?")
        for v in dep.get("vulns", []) or []:
            fix = ", ".join(v.get("fix_versions", []) or []) or "no fixed version yet"
            out.append(Finding(
                tool="pip-audit", rule_id=v.get("id", "VULN"),
                title=f"{name} {version} is vulnerable ({v.get('id', 'advisory')})",
                severity=PIP_AUDIT_DEFAULT_SEVERITY, category="dependency",
                location=f"{name}@{version}",
                message=(v.get("description", "") or "").strip()[:240] + f" Fix: {fix}.",
            ))
    return out


def parse_trivy(data) -> list[Finding]:
    out = []
    for res in (data or {}).get("Results", []):
        target = res.get("Target", "")
        cls = res.get("Class", "")
        os_types = ("debian", "alpine", "redhat", "ubuntu")
        cat = "iac" if cls == "config" else ("container" if res.get("Type") in os_types else "dependency")
        for v in res.get("Vulnerabilities", []) or []:
            cvss = 0.0
            for d in (v.get("CVSS") or {}).values():
                cvss = max(cvss, float(d.get("V3Score") or d.get("V2Score") or 0) or 0)
            sev = normalize_severity(v.get("Severity")) if not cvss else severity_from_cvss(cvss)
            out.append(Finding(
                tool="trivy", rule_id=v.get("VulnerabilityID", "CVE"),
                title=v.get("Title", f"{v.get('PkgName', '')} vulnerability")[:120],
                severity=sev, category="dependency",
                location=f"{v.get('PkgName', '')}@{v.get('InstalledVersion', '')}",
                message=(v.get("Description", "") or "")[:240],
            ))
        for m in res.get("Misconfigurations", []) or []:
            out.append(Finding(
                tool="trivy", rule_id=m.get("ID", "MISCONF"),
                title=m.get("Title", "Misconfiguration")[:120],
                severity=normalize_severity(m.get("Severity")),
                category=cat if cat == "iac" else "container",
                location=_loc(target, (m.get("CauseMetadata") or {}).get("StartLine")),
                message=(m.get("Message", "") or m.get("Description", ""))[:240],
            ))
    return out


def parse_auto(data) -> list[Finding]:
    """Pick the parser from the data's shape."""
    if isinstance(data, list):
        # gitleaks is a bare array of objects with RuleID.
        if data and isinstance(data[0], dict) and "RuleID" in data[0]:
            return parse_gitleaks(data)
        return parse_gitleaks(data)
    if isinstance(data, dict):
        results = data.get("results")
        if isinstance(results, list) and (not results or "check_id" in results[0]):
            return parse_semgrep(data)
        if "Results" in data:
            return parse_trivy(data)
        if "dependencies" in data:
            return parse_pip_audit(data)
    return []


def load_file(path: str | Path) -> list[Finding]:
    text = Path(path).read_text(encoding="utf-8")
    return parse_auto(json.loads(text))


def load_dir(path: str | Path) -> list[Finding]:
    out = []
    for f in sorted(Path(path).glob("*.json")):
        out += load_file(f)
    return out
