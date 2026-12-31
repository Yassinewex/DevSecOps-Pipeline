"""Map every finding to the frameworks an auditor asks about.

Each finding gets three tags:
  - OWASP Top 10 (2021)
  - ISO/IEC 27001:2022 Annex A control
  - EU NIS2 Directive, Article 21(2) measure

The base mapping is by category. For SAST findings the OWASP class is refined
from the rule id, because "injection" and "weak crypto" are different risks.
"""
from __future__ import annotations

from dataclasses import dataclass

from .model import Finding


@dataclass(frozen=True)
class Controls:
    owasp: str
    iso27001: str
    nis2: str


# category -> the usual frameworks for that kind of weakness
BY_CATEGORY = {
    "secret": Controls("A07:2021 Identification & Authentication Failures",
                       "A.5.17 Authentication information",
                       "Art.21(2)(j) Use of cryptography; secrets management"),
    "sast": Controls("A04:2021 Insecure Design",
                    "A.8.28 Secure coding",
                    "Art.21(2)(e) Security in development & acquisition"),
    "dependency": Controls("A06:2021 Vulnerable & Outdated Components",
                          "A.8.8 Management of technical vulnerabilities",
                          "Art.21(2)(d) Supply-chain security"),
    "container": Controls("A05:2021 Security Misconfiguration",
                         "A.8.9 Configuration management",
                         "Art.21(2)(e) Security in development & acquisition"),
    "iac": Controls("A05:2021 Security Misconfiguration",
                   "A.8.9 Configuration management",
                   "Art.21(2)(e) Security in development & acquisition"),
}

# For SAST, refine the OWASP class from the rule id. Order matters: the first
# list whose needle appears in the rule id wins, so the specific ones come first.
_SAST_OWASP = [
    (("pickle", "yaml-load", "deseriali", "marshal", "data-integrity"),
     "A08:2021 Software & Data Integrity Failures"),
    (("ssrf", "request-forgery"),
     "A10:2021 Server-Side Request Forgery"),
    (("sql", "injection", "command", "subprocess", "shell", "os-system", "eval", "code-exec"),
     "A03:2021 Injection"),
    (("md5", "sha1", "weak-crypto", "weak-hash", "insecure-cipher", "insecure-hash", "crypto"),
     "A02:2021 Cryptographic Failures"),
    (("path-traversal", "open-redirect", "broken-access"),
     "A01:2021 Broken Access Control"),
    (("debug", "flask-debug", "misconfig"),
     "A05:2021 Security Misconfiguration"),
]


def controls_for(f: Finding) -> Controls:
    base = BY_CATEGORY.get(f.category, BY_CATEGORY["sast"])
    if f.category != "sast":
        return base
    rid = f.rule_id.lower()
    for needles, owasp in _SAST_OWASP:
        if any(n in rid for n in needles):
            return Controls(owasp, base.iso27001, base.nis2)
    return base


def coverage(findings) -> dict:
    """What each framework is hit by, for the report and CONTROLS.md."""
    owasp: dict[str, int] = {}
    iso: dict[str, int] = {}
    nis2: dict[str, int] = {}
    for f in findings:
        c = controls_for(f)
        owasp[c.owasp] = owasp.get(c.owasp, 0) + 1
        iso[c.iso27001] = iso.get(c.iso27001, 0) + 1
        nis2[c.nis2] = nis2.get(c.nis2, 0) + 1
    def srt(d: dict) -> dict:
        return dict(sorted(d.items(), key=lambda kv: (-kv[1], kv[0])))
    return {"owasp": srt(owasp), "iso27001": srt(iso), "nis2": srt(nis2)}
