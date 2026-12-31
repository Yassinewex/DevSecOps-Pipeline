"""Tests: each parser reads its tool's format, the frameworks map correctly,
the sample scores are honest, the gate blocks and passes as the policy says,
and the generated files are up to date.
"""
from pathlib import Path

from secpipe import __main__ as cli
from secpipe.controls import controls_for
from secpipe.docs import build
from secpipe.gate import aggregate, aggregate_path, load_policy
from secpipe.ingest import load_file
from secpipe.model import Finding, normalize_severity, severity_from_cvss
from secpipe.report import render

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
POLICY = ROOT / "policy.yaml"
REPORT = aggregate_path(FIX, POLICY)


# ---------------------------------------------------------------- parsers
def test_each_parser_reads_its_tool():
    assert len(load_file(FIX / "gitleaks.json")) == 2
    assert len(load_file(FIX / "semgrep.json")) == 5
    assert len(load_file(FIX / "trivy.json")) == 4
    assert len(load_file(FIX / "pip-audit.json")) == 4


def test_gitleaks_severity_and_category():
    fs = load_file(FIX / "gitleaks.json")
    assert all(f.category == "secret" for f in fs)
    assert any(f.severity == "critical" for f in fs)  # the AWS key


def test_trivy_uses_cvss_when_present():
    fs = load_file(FIX / "trivy.json")
    openssl = next(f for f in fs if "openssl" in f.location)
    assert openssl.severity == "critical"  # CVSS 9.8


# ---------------------------------------------------------------- severity mapping
def test_normalize_severity():
    assert normalize_severity("ERROR") == "high"
    assert normalize_severity("WARNING") == "medium"
    assert normalize_severity(None, default="low") == "low"
    assert normalize_severity("CRITICAL") == "critical"


def test_severity_from_cvss():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(4.0) == "medium"
    assert severity_from_cvss(0) == "info"


# ---------------------------------------------------------------- framework mapping
def _sast(rule_id):
    return controls_for(Finding("semgrep", rule_id, "t", "high", "sast", "f.py:1"))


def test_owasp_refined_from_rule():
    assert "A03" in _sast("python.audit.tainted-sql-string").owasp
    assert "A02" in _sast("python.insecure-hash-algorithm-md5").owasp
    assert "A08" in _sast("python.deserialization.avoid-pickle").owasp  # not A02 via "des"


def test_secret_and_dependency_controls():
    secret = controls_for(Finding("gitleaks", "aws", "t", "high", "secret", "f:1"))
    dep = controls_for(Finding("pip-audit", "CVE", "t", "high", "dependency", "p@1"))
    assert "A07" in secret.owasp and "A.5.17" in secret.iso27001
    assert "A06" in dep.owasp and "Supply-chain" in dep.nis2


# ---------------------------------------------------------------- the aggregate
def test_sample_counts_are_the_published_number():
    assert REPORT.counts() == {"critical": 2, "high": 10, "medium": 2, "low": 1, "info": 0}
    assert len(REPORT.findings) == 15
    assert REPORT.by_tool() == {"gitleaks": 2, "pip-audit": 4, "semgrep": 5, "trivy": 4}


def test_vulnerable_sample_fails_the_gate():
    assert REPORT.passed is False
    assert len(REPORT.blocking) == 12
    assert REPORT.score == 0 and REPORT.grade == "F"


def test_dedupe_collapses_a_repeat():
    f = Finding("semgrep", "r1", "t", "high", "sast", "a.py:1")
    r = aggregate([f, f], load_policy(POLICY))
    assert len(r.findings) == 1


def test_clean_scan_passes():
    r = aggregate([], load_policy(POLICY))
    assert r.passed and r.score == 100 and r.grade == "A"


def test_a_waiver_unblocks():
    f = Finding("semgrep", "r1", "t", "high", "sast", "a.py:1")
    policy = load_policy(POLICY)
    policy["waivers"] = [{"fingerprint": f.fingerprint, "reason": "accepted risk"}]
    r = aggregate([f], policy)
    assert r.passed and r.waived and not r.findings


# ---------------------------------------------------------------- report & docs
def test_report_shows_the_gate():
    assert "GATE FAIL" in render(REPORT, "fixtures")
    assert "NIS2" in render(REPORT, "fixtures")


def test_generated_files_up_to_date():
    assert build() == [], "run: python -m secpipe build"


# ---------------------------------------------------------------- the CLI gate exit code
def test_cli_gate_blocks_and_passes(tmp_path):
    assert cli.main(["gate", str(FIX), "--policy", str(POLICY)]) == 1
    clean = tmp_path / "clean.json"
    clean.write_text('{"results": []}', encoding="utf-8")
    assert cli.main(["gate", str(clean), "--policy", str(POLICY)]) == 0
