"""One self-contained HTML page: the gate decision, the score, the framework
coverage (NIS2 / ISO 27001 / OWASP), and every finding."""
from __future__ import annotations

import html
from pathlib import Path

from .controls import controls_for
from .gate import Report
from .model import SEVERITIES

SEV_COLOR = {"critical": "#e5484d", "high": "#f2893b", "medium": "#e0b23a", "low": "#5aa0d6", "info": "#7c8aa0"}
GRADE_COLOR = {"A": "#2ea36b", "B": "#6fae3f", "C": "#e0b23a", "D": "#f2893b", "F": "#e5484d"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#0b0f14;color:#dbe4ee;
font-family:'Segoe UI',system-ui,-apple-system,Helvetica,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1040px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:30px;margin:0 0 4px}.sub{color:#8aa0b6;margin:0 0 24px}
.gate{border-radius:12px;padding:16px 22px;margin:0 0 24px;font-size:20px;font-weight:700}
.gate{display:flex;gap:14px;align-items:center}
.gate small{font-weight:500;font-size:14px;opacity:.9}
.top{display:flex;gap:20px;align-items:center;flex-wrap:wrap;margin:0 0 26px}
.grade{width:110px;height:110px;border-radius:18px;display:flex;flex-direction:column;
align-items:center;justify-content:center;color:#0b0f14;font-weight:800}
.grade b{font-size:44px;line-height:1}.grade span{font-size:12px;font-weight:700}
.counts{display:flex;gap:10px;flex-wrap:wrap}
.pill{border-radius:10px;padding:9px 15px;min-width:86px;background:#111926;border:1px solid #1f2d3d}
.pill b{font-size:22px;display:block}.pill span{font-size:11px;color:#8aa0b6;text-transform:uppercase}
h2{font-size:15px;color:#8aa0b6;text-transform:uppercase;letter-spacing:.04em;margin:30px 0 10px}
.cov{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
.card{background:#111926;border:1px solid #1f2d3d;border-radius:10px;padding:14px 16px}
.card h3{margin:0 0 8px;font-size:13px;color:#9db3c9}
.row{display:flex;justify-content:space-between;gap:10px;font-size:13px;padding:3px 0;border-top:1px solid #182333}
.row:first-of-type{border-top:0}.row b{color:#cdd9e6}
.find{background:#111926;border:1px solid #1f2d3d;border-left-width:4px;border-radius:10px}
.find{padding:13px 17px;margin:9px 0}
.fh{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline}
.title{font-weight:600}.sev{font-size:12px;font-weight:700;text-transform:uppercase}
.meta{font-size:12px;color:#8aa0b6;margin-top:3px}
.loc{font-family:'Cascadia Code',Consolas,monospace;color:#9db3c9}
.chips{margin-top:9px;display:flex;gap:7px;flex-wrap:wrap}
.chip{font-size:11px;padding:3px 9px;border-radius:999px;background:#0a1018;border:1px solid #223247;color:#9db3c9}
.clean{background:#10351f;border:1px solid #1d5636;border-radius:12px;padding:20px;color:#8ff0b5}
"""


def _find_html(f) -> str:
    c, col = controls_for(f), SEV_COLOR[f.severity]
    chips = "".join(f'<span class="chip">{html.escape(x)}</span>' for x in (c.owasp, c.iso27001, c.nis2))
    return f"""
    <div class="find" style="border-left-color:{col}">
      <div class="fh"><span class="title">{html.escape(f.title)}</span>
        <span class="sev" style="color:{col}">{f.severity}</span></div>
      <div class="meta"><span class="loc">{html.escape(f.location)}</span> · {html.escape(f.tool)}
        · {html.escape(f.rule_id)}</div>
      <div class="chips">{chips}</div>
    </div>"""


def _cov_card(title: str, data: dict) -> str:
    rows = "".join(f'<div class="row"><span>{html.escape(k)}</span><b>{v}</b></div>' for k, v in data.items())
    return f'<div class="card"><h3>{html.escape(title)}</h3>{rows or "<div class=row>none</div>"}</div>'


def render(report: Report, title: str) -> str:
    passed = report.passed
    gate_bg = "#10351f" if passed else "#3a1416"
    gate_fg = "#5fcf8f" if passed else "#ff6b70"
    gate_txt = "GATE PASS" if passed else "GATE FAIL"
    fail_on = ", ".join(report.policy.get("fail_on", []))
    reason = ("No blocking findings." if passed
              else f"{len(report.blocking)} finding(s) at {fail_on} — a release is blocked.")
    counts = report.counts()
    pills = "".join(
        f'<div class="pill" style="border-color:{SEV_COLOR[s]}44">'
        f'<b style="color:{SEV_COLOR[s]}">{counts[s]}</b><span>{s}</span></div>'
        for s in SEVERITIES
    )
    cov = report.coverage()
    if report.findings:
        body = "".join(_find_html(f) for f in report.findings)
    else:
        body = '<div class="clean">✓ Clean. No findings from any scanner.</div>'
    g = report.grade
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>DevSecOps pipeline report</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>DevSecOps pipeline report</h1>
<p class="sub">{html.escape(title)} · {len(report.findings)} findings · gate policy: fail on {html.escape(fail_on)}</p>
<div class="gate" style="background:{gate_bg};color:{gate_fg}">{gate_txt}<small>{html.escape(reason)}</small></div>
<div class="top">
  <div class="grade" style="background:{GRADE_COLOR[g]}"><b>{g}</b><span>SCORE {report.score}</span></div>
  <div class="counts">{pills}</div>
</div>
<h2>Framework coverage</h2>
<div class="cov">
  {_cov_card("EU NIS2 — Art. 21(2)", cov["nis2"])}
  {_cov_card("ISO/IEC 27001:2022", cov["iso27001"])}
  {_cov_card("OWASP Top 10 (2021)", cov["owasp"])}
</div>
<h2>Findings</h2>
{body}
</div></body></html>"""


def write(report: Report, out: Path, title: str) -> Path:
    out.write_text(render(report, title), encoding="utf-8", newline="\n")
    return out
