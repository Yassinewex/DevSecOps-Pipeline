"""Write the files made from the engine: the control catalog and a sample
aggregated result. `python -m secpipe build` regenerates them; the tests check
they are up to date."""
from __future__ import annotations

import json
from pathlib import Path

from .controls import BY_CATEGORY
from .gate import aggregate_path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
POLICY = ROOT / "policy.yaml"


def controls_md() -> str:
    out = [
        "# Framework mapping",
        "",
        "Every finding is tagged against three frameworks, so the report answers the",
        "question an auditor actually asks: *which control does this break?* The base",
        "mapping is by category; for SAST the OWASP class is refined from the rule.",
        "",
        "## By category",
        "",
        "| Category | OWASP Top 10 (2021) | ISO/IEC 27001:2022 | EU NIS2 Art. 21(2) |",
        "|---|---|---|---|",
    ]
    for cat, c in BY_CATEGORY.items():
        out.append(f"| **{cat}** | {c.owasp} | {c.iso27001} | {c.nis2} |")
    out += [
        "",
        "## On the sample app",
        "",
        "What the scanners found on the deliberately vulnerable sample, by framework:",
        "",
    ]
    cov = aggregate_path(FIXTURES, POLICY).coverage()
    frameworks = (("EU NIS2 — Art. 21(2)", "nis2"), ("ISO/IEC 27001:2022", "iso27001"),
                  ("OWASP Top 10 (2021)", "owasp"))
    for name, key in frameworks:
        out += [f"### {name}", "", "| Control | Findings |", "|---|---|"]
        for k, v in cov[key].items():
            out.append(f"| {k} | {v} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def sample_aggregated_str() -> str:
    return json.dumps(aggregate_path(FIXTURES, POLICY).to_dict(), indent=2) + "\n"


def build(root: Path = ROOT) -> list[str]:
    writes = {
        root / "docs" / "CONTROLS.md": controls_md(),
        root / "samples" / "aggregated.json": sample_aggregated_str(),
    }
    changed = []
    for p, text in writes.items():
        if (p.read_text(encoding="utf-8") if p.exists() else None) != text:
            p.write_text(text, encoding="utf-8", newline="\n")
            changed.append(p.name)
    return changed
