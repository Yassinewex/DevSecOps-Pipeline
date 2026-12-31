<div align="center">

# 🔐 DevSecOps-Pipeline

**Run four security scanners on every push, merge their findings into one gate, map each one to NIS2 / ISO 27001 / OWASP — and block the build before a vulnerable app ships.**

[![tests](https://github.com/Yassinewex/DevSecOps-Pipeline/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/DevSecOps-Pipeline/actions/workflows/tests.yml)
[![security](https://github.com/Yassinewex/DevSecOps-Pipeline/actions/workflows/security.yml/badge.svg)](https://github.com/Yassinewex/DevSecOps-Pipeline/actions/workflows/security.yml)
![DevSecOps](https://img.shields.io/badge/type-DevSecOps-0078D4)
![NIS2](https://img.shields.io/badge/maps%20to-NIS2%20%7C%20ISO%2027001-1F6FEB)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/pipeline.svg" alt="On every push the pipeline runs Gitleaks, Semgrep, Trivy and pip-audit. secpipe merges the findings, maps each to NIS2, ISO 27001 and OWASP, scores the result, and the gate blocks the release when the policy says so. On the sample app the gate fails with 15 findings, 12 blocking." width="920">

[Try it in 30 seconds](#-try-it-in-30-seconds) · [What it scans](#-what-it-scans) · [Frameworks](#-frameworks-nis2--iso-27001--owasp) · [Results](#-results) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 In one line
A **DevSecOps gate**: it runs the industry scanners against your code, dependencies and container, then **`secpipe`**
(this repo's engine) merges everything into one decision — a posture score, a pass/fail gate, and a tag on every finding
saying **which NIS2, ISO 27001 and OWASP control it breaks**. If something critical is found, the release is stopped.

It is the **prevention** layer for the pipeline. [Cloud-Guard](https://github.com/Yassinewex/Cloud-Guard) does the same
for the cloud **configuration**; this does it for the **code before it ships**.

---

## 🚀 Try it in 30 seconds

No deploy, no cloud, no login. The repo ships example scanner outputs, so you see the whole gate run offline:

```
git clone https://github.com/Yassinewex/DevSecOps-Pipeline
cd DevSecOps-Pipeline
pip install -r requirements.txt
python -m secpipe gate tests/fixtures --policy policy.yaml
```

You get this (and the command exits non-zero, so a CI pipeline stops here):

```
GATE FAIL — score 0/100 (grade F), 2 critical, 10 high, 2 medium, 1 low
  15 findings · 12 blocking · gitleaks:2 · pip-audit:4 · semgrep:5 · trivy:4
```

| Command | What it does |
|---|---|
| `python -m secpipe gate <dir>` | Run the gate; **exit 1** if the policy says block |
| `python -m secpipe report <dir> --out report.html` | A full HTML report with the score and framework coverage |
| `python -m secpipe aggregate <dir> -o result.json` | The merged findings as JSON (for a dashboard or a PR comment) |
| `python -m secpipe controls` | Print the NIS2 / ISO 27001 / OWASP mapping table |

**On your own project**, the real scanners run in CI — see [`.github/workflows/security.yml`](.github/workflows/security.yml).
It installs Gitleaks, Semgrep, Trivy and pip-audit, runs them on the sample app, and feeds their output to the same gate.

---

## 🔎 What it scans

Four open-source scanners, one for each place a vulnerability hides:

| Scanner | Catches | Example on the sample app |
|---|---|---|
| **Gitleaks** | hardcoded secrets | an AWS key committed in source |
| **Semgrep** | insecure code (SAST) | SQL injection, command injection, MD5, `pickle` |
| **Trivy** | vulnerable OS packages + IaC misconfig | old base image CVEs, a container running as root |
| **pip-audit** | vulnerable Python dependencies | `Flask 0.12.2`, `PyYAML 5.3`, … with known CVEs |

`secpipe` reads each tool's native JSON, normalizes severity onto one scale, de-duplicates, scores, and gates.
Adding a scanner is one parser function — the gate and the report don't change.

---

## 🧭 Frameworks (NIS2 · ISO 27001 · OWASP)

Every finding is tagged against the frameworks an auditor actually asks about — useful anywhere, and expected in the EU
under **NIS2**. The full table is in **[docs/CONTROLS.md](docs/CONTROLS.md)**.

| Category | OWASP Top 10 (2021) | ISO/IEC 27001:2022 | EU NIS2 Art. 21(2) |
|---|---|---|---|
| secret | A07 Identification & Auth Failures | A.5.17 Authentication information | (j) Cryptography & secrets |
| code (SAST) | A03 Injection / A02 Crypto / A08 Integrity | A.8.28 Secure coding | (e) Security in development |
| dependency | A06 Vulnerable & Outdated Components | A.8.8 Technical vulnerabilities | (d) Supply-chain security |
| container / IaC | A05 Security Misconfiguration | A.8.9 Configuration management | (e) Security in development |

---

## 📸 Report

<img src="docs/images/report.png" alt="The HTML report: a GATE FAIL banner, grade F score 0, severity counts, framework-coverage cards for NIS2, ISO 27001 and OWASP, and each finding with its three control tags" width="880">

---

## 📊 Results

The example dataset (`tests/fixtures/`, one output per scanner) aggregates to:

**15 findings — 2 critical, 10 high, 2 medium, 1 low → score 0 / F → GATE FAIL (12 blocking).**

Mapped to frameworks: **NIS2** — 7× Art.21(2)(e), 6× (d), 2× (j); **ISO 27001** — 6× A.8.8, 5× A.8.28; **OWASP** —
6× A06, 3× A05, 2× A03. A clean scan gives **100 / A → GATE PASS**. These numbers are pinned by the test suite, so the
README and the engine can never drift apart.

**Honest about what it is**
- `secpipe` — the aggregator, the control mapping, the scoring and the gate — is the original work here, and it is fully tested.
- The scanners themselves are the well-known open-source tools; this project **orchestrates** them, it does not reimplement them.
- The files in `tests/fixtures/` are **example outputs written in each scanner's real JSON schema** to make the tests deterministic — they are not captured from one specific run. The **live** numbers come from CI running the real tools (see the *security* workflow), and will move as the tools and the CVE feeds update.
- It is a point-in-time scan in the pipeline. It is not runtime monitoring — that is [Cloud-SOC](https://github.com/Yassinewex/Cloud-SOC)'s job.

---

## 🧩 With my other projects

Prevent, detect, respond — and the attack that tests it all.

| Project | Side | Its part |
|---|---|---|
| 🔐 **DevSecOps-Pipeline** | 🔵 prevent | Blocks vulnerable **code** before it ships (SAST, deps, containers) |
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | 🔵 prevent | Attacks the **running app** before launch — ship / don't-ship (DAST) |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | 🔵 prevent | Fixes the **cloud config** before an attack (CSPM) |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | 🔵 detect | Catches the attack in the logs if a door was left open |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | 🔵 detect | The Windows detection rules |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | 🔵 respond | Where the alerts land, for triage |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | 🔴 attack | Attacks the lab to test the defense |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | 🔵 detect | Reads the phishing email that starts it all |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | 🎯 target | The network to attack and defend |

**The loop:** DevSecOps-Pipeline and Cloud-Guard close the doors before release → if one stays open, Cloud-SOC detects the
attack → the alert goes to the SOC → Red-Team-Lab proves whether the defense holds.

---

## ✅ Tests

| Test | What it checks |
|---|---|
| Parsers | Each tool's real JSON is read into the common finding shape |
| Mapping | Secrets → A07, injection → A03, crypto → A02, `pickle` → A08, deps → A06 |
| Scoring | The sample scores exactly 15 findings / F; a clean scan 100 / A |
| Gate | `gate` exits 1 on the vulnerable sample, 0 on a clean one; a waiver unblocks |
| Docs | `CONTROLS.md` and the sample result match the engine |
| Lint | `ruff` clean |

## 🗂️ Files

```
app/         a deliberately vulnerable sample app — the scan target (DO NOT DEPLOY)
secpipe/     ingest the scanners · map to frameworks · score · gate · report
tests/       the tests, with example scanner outputs in tests/fixtures/
samples/     the aggregated result of the sample scan (generated)
docs/        the framework mapping and the diagram
policy.yaml  the gate policy: which severities block a release
.github/     tests CI, and the security CI that runs the real scanners
```

## 🎓 Skills shown
DevSecOps · CI/CD security · SAST · SCA (dependencies) · secret scanning · container & IaC scanning · security gates ·
NIS2 / ISO 27001 / OWASP mapping · risk scoring · Python · continuous testing
