# Framework mapping

Every finding is tagged against three frameworks, so the report answers the
question an auditor actually asks: *which control does this break?* The base
mapping is by category; for SAST the OWASP class is refined from the rule.

## By category

| Category | OWASP Top 10 (2021) | ISO/IEC 27001:2022 | EU NIS2 Art. 21(2) |
|---|---|---|---|
| **secret** | A07:2021 Identification & Authentication Failures | A.5.17 Authentication information | Art.21(2)(j) Use of cryptography; secrets management |
| **sast** | A04:2021 Insecure Design | A.8.28 Secure coding | Art.21(2)(e) Security in development & acquisition |
| **dependency** | A06:2021 Vulnerable & Outdated Components | A.8.8 Management of technical vulnerabilities | Art.21(2)(d) Supply-chain security |
| **container** | A05:2021 Security Misconfiguration | A.8.9 Configuration management | Art.21(2)(e) Security in development & acquisition |
| **iac** | A05:2021 Security Misconfiguration | A.8.9 Configuration management | Art.21(2)(e) Security in development & acquisition |

## On the sample app

What the scanners found on the deliberately vulnerable sample, by framework:

### EU NIS2 — Art. 21(2)

| Control | Findings |
|---|---|
| Art.21(2)(e) Security in development & acquisition | 7 |
| Art.21(2)(d) Supply-chain security | 6 |
| Art.21(2)(j) Use of cryptography; secrets management | 2 |

### ISO/IEC 27001:2022

| Control | Findings |
|---|---|
| A.8.8 Management of technical vulnerabilities | 6 |
| A.8.28 Secure coding | 5 |
| A.5.17 Authentication information | 2 |
| A.8.9 Configuration management | 2 |

### OWASP Top 10 (2021)

| Control | Findings |
|---|---|
| A06:2021 Vulnerable & Outdated Components | 6 |
| A05:2021 Security Misconfiguration | 3 |
| A03:2021 Injection | 2 |
| A07:2021 Identification & Authentication Failures | 2 |
| A02:2021 Cryptographic Failures | 1 |
| A08:2021 Software & Data Integrity Failures | 1 |
