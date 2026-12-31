"""Command line for secpipe — the gate step of a DevSecOps pipeline.

  python -m secpipe aggregate <dir|file> [--policy policy.yaml] [-o out.json]
  python -m secpipe gate <dir|file|aggregated.json> [--policy policy.yaml]   # exit 1 if the gate fails
  python -m secpipe report <dir|file> [--policy policy.yaml] [--out report.html]
  python -m secpipe controls          # print the framework mapping
  python -m secpipe build             # rewrite docs/CONTROLS.md and the sample result

`gate` is the one CI calls: it prints the decision and exits non-zero when a
release should be blocked, so the pipeline stops on its own.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .controls import BY_CATEGORY
from .docs import build as build_docs
from .gate import Report, aggregate, aggregate_path, load_policy
from .ingest import load_dir, load_file
from .model import SEVERITIES
from .report import render


def _report(path: str, policy: str | None) -> Report:
    return aggregate_path(path, policy)


def _print_summary(r: Report) -> None:
    c = r.counts()
    print(("GATE PASS" if r.passed else "GATE FAIL")
          + f" — score {r.score}/100 (grade {r.grade}), "
          + ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s]) or "no findings")
    print(f"  {len(r.findings)} findings · {len(r.blocking)} blocking · "
          + " · ".join(f"{k}:{v}" for k, v in r.by_tool().items()))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="secpipe", description="Merge security scanners, map to NIS2/ISO/OWASP, and gate the build.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("aggregate", "gate", "report"):
        q = sub.add_parser(name)
        q.add_argument("path")
        q.add_argument("--policy", default="policy.yaml")
        if name == "aggregate":
            q.add_argument("-o", "--out")
        if name == "report":
            q.add_argument("--out", default="report.html")
    sub.add_parser("controls")
    sub.add_parser("build")
    args = p.parse_args(argv)

    if args.cmd == "controls":
        print(f"{'CATEGORY':12} {'OWASP':42} {'ISO 27001':34} NIS2")
        for cat, c in BY_CATEGORY.items():
            print(f"{cat:12} {c.owasp:42} {c.iso27001:34} {c.nis2}")
        return 0

    if args.cmd == "build":
        changed = build_docs()
        print("Updated: " + (", ".join(changed) if changed else "nothing to change"))
        return 0

    # aggregate / gate / report accept a scan dir, a single file, or an aggregated.json
    src = Path(args.path)
    if src.is_file() and src.name.endswith(".json") and args.cmd == "gate":
        data = json.loads(src.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "gate" in data:  # already aggregated
            passed = data["gate"] == "PASS"
            print(f"{data['gate']} — score {data['score']}/100 ({data['grade']}), {data['blocking']} blocking")
            return 0 if passed else 1

    if args.cmd == "aggregate":
        r = _report(args.path, args.policy)
        text = json.dumps(r.to_dict(), indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8", newline="\n")
            print(f"Wrote {args.out} — {len(r.findings)} findings, gate {'PASS' if r.passed else 'FAIL'}")
        else:
            print(text)
        return 0

    if args.cmd == "report":
        r = _report(args.path, args.policy)
        Path(args.out).write_text(render(r, src.name), encoding="utf-8", newline="\n")
        print(f"Wrote {args.out} — gate {'PASS' if r.passed else 'FAIL'}, score {r.score}/100")
        return 0

    if args.cmd == "gate":
        findings = load_dir(src) if src.is_dir() else load_file(src)
        r = aggregate(findings, load_policy(args.policy))
        _print_summary(r)
        return 0 if r.passed else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
