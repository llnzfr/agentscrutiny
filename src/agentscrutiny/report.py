"""Build reports and render text, JSON, Markdown, SARIF and a share card."""

from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
from typing import Any

from . import WATERMARK, __version__
from .checks import ScanResult
from .models import RULES, Finding, grade_for_score, risk_for_score

DISCLAIMER = (
    "Local static scan only. Heuristic rules cannot prove an agent setup is safe; "
    "a human owner must review the permissions, tools and secrets in use."
)
COLORS = {
    "clean": "#34d399",
    "low": "#34d399",
    "medium": "#fbbf24",
    "high": "#fb923c",
    "critical": "#f87171",
}
SEVERITY_COLORS = {
    "critical": "#f87171",
    "high": "#fb923c",
    "medium": "#fbbf24",
    "low": "#94a3b8",
    "info": "#94a3b8",
}


def build_report(result: ScanResult) -> dict[str, Any]:
    findings = sorted(
        result.findings,
        key=lambda f: (-f.weight, f.path, f.line if f.line is not None else 0, f.rule, f.fingerprint),
    )
    raw_score = sum(f.weight for f in findings)
    score = min(100, raw_score)
    grade = grade_for_score(score)
    risk = risk_for_score(score)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    top_actions: list[str] = []
    for f in findings:
        if f.remediation not in top_actions:
            top_actions.append(f.remediation)
        if len(top_actions) >= 4:
            break
    if not top_actions:
        top_actions.append("No high-signal findings. Keep permissions narrow and review new MCP servers and hooks.")

    finding_dicts = [f.to_dict() for f in findings]
    canonical = {
        "tool": "agentscrutiny",
        "version": __version__,
        "root": result.root,
        "score": score,
        "grade": grade,
        "risk": risk,
        "findings": finding_dicts,
        "suppressed": result.suppressed,
    }
    receipt_sha = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {
        "tool": "agentscrutiny",
        "version": __version__,
        "watermark": WATERMARK,
        "root": result.root,
        "receipt": f"as-{receipt_sha[:12]}",
        "receipt_sha256": receipt_sha,
        "score": score,
        "score_raw": raw_score,
        "capped": raw_score > 100,
        "grade": grade,
        "risk": risk,
        "disclaimer": DISCLAIMER,
        "summary": {
            "findings_total": len(findings),
            "files_scanned": result.files_scanned,
            "suppressed": result.suppressed,
            "counts_by_severity": counts,
            "counts_by_category": _category_counts(findings),
        },
        "top_actions": top_actions,
        "findings": finding_dicts,
        "warnings": list(result.warnings),
    }


def _category_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1
    return dict(sorted(counts.items()))


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _safe_cell(value: object) -> str:
    text = str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return text.replace("<", "&lt;").replace(">", "&gt;")


def to_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append(f"## Agent attack surface: grade {report['grade']} · {report['score']}/100 ({report['risk']})")
    lines.append("")
    lines.append(
        f"**Receipt:** `{report['receipt']}` · **Files scanned:** {s['files_scanned']} · "
        f"**Findings:** {s['findings_total']} · **Suppressed:** {s['suppressed']}"
    )
    lines.append("")
    lines.append(f"> {report['disclaimer']}")
    lines.append("")
    if report["top_actions"]:
        lines.append("### Fix first")
        lines.append("")
        for action in report["top_actions"]:
            lines.append(f"- {action}")
        lines.append("")
    if report["findings"]:
        lines.append(f"### Findings ({s['findings_total']})")
        lines.append("")
        lines.append("| Severity | Rule | Location | Evidence | Fix |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            location = f["path"] + (f":{f['line']}" if f["line"] is not None else "")
            evidence = f["evidence"]
            if f.get("occurrences", 1) > 1:
                evidence += f" ({f['occurrences']} occurrences)"
            lines.append(
                f"| {f['severity'].upper()} | {f['rule']} {_safe_cell(f['title'])} | "
                f"{_safe_cell(location)} | {_safe_cell(evidence)} | {_safe_cell(f['remediation'])} |"
            )
        lines.append("")
    else:
        lines.append("No findings at the selected severity level.")
        lines.append("")
    if report["warnings"]:
        lines.append("### Notes")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {w}")
        lines.append("")
    lines.append(f"_agentscrutiny {report['version']} · {report['watermark']}_")
    return "\n".join(lines) + "\n"


def to_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append(f"agentscrutiny {report['version']} ({report['watermark']})")
    lines.append("")
    lines.append(f"AGENT ATTACK SURFACE · {report['root']}")
    lines.append(
        f"Grade: {report['grade']} · Risk: {report['risk'].upper()} · Score: {report['score']}/100"
        + (" (capped)" if report["capped"] else "")
    )
    lines.append(f"Receipt: {report['receipt']}")
    lines.append(
        f"Files scanned: {s['files_scanned']} · Findings: {s['findings_total']} · "
        f"Suppressed: {s['suppressed']}"
    )
    lines.append(
        "Severity: critical {c}, high {h}, medium {m}, low {l}".format(
            c=s["counts_by_severity"]["critical"], h=s["counts_by_severity"]["high"],
            m=s["counts_by_severity"]["medium"], l=s["counts_by_severity"]["low"],
        )
    )
    lines.append("")
    if report["top_actions"]:
        lines.append("FIX FIRST")
        for i, action in enumerate(report["top_actions"], start=1):
            lines.append(f"  {i}. {action}")
        lines.append("")
    lines.append(f"FINDINGS ({s['findings_total']})")
    if not report["findings"]:
        lines.append("  No findings at this severity level.")
    for f in report["findings"]:
        location = f["path"] + (f":{f['line']}" if f["line"] is not None else "")
        extra = f" x{f['occurrences']}" if f.get("occurrences", 1) > 1 else ""
        lines.append(f"  [{f['rule']}] {f['severity'].upper()} {location}  {f['title']}{extra}")
        lines.append(f"      {f['message']}")
        lines.append(f"      evidence: {f['evidence']}")
        lines.append(f"      fix: {f['remediation']}")
    if report["warnings"]:
        lines.append("")
        for warning in report["warnings"]:
            lines.append(f"WARNING: {warning}")
    lines.append("")
    lines.append(f"NOTE: {DISCLAIMER}")
    return "\n".join(lines) + "\n"


def to_sarif(report: dict[str, Any]) -> str:
    used_rules = sorted({f["rule"] for f in report["findings"]})
    rule_defs = []
    for rule_id in used_rules:
        rule = RULES[rule_id]
        rule_defs.append(
            {
                "id": rule.id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "properties": {"category": rule.category, "defaultSeverity": "error" if rule.weight >= 16 else "warning" if rule.weight >= 8 else "note"},
            }
        )
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    results = []
    for f in report["findings"]:
        results.append(
            {
                "ruleId": f["rule"],
                "level": level_map.get(f["severity"], "note"),
                "message": {"text": f"{f['message']} Evidence: {f['evidence']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": str(f["path"]).replace("\\", "/"),
                                "uriBaseId": "SRCROOT",
                            },
                            "region": {"startLine": int(f["line"]) if isinstance(f["line"], int) and f["line"] > 0 else 1},
                        }
                    }
                ],
                "partialFingerprints": {"agentscrutiny/v1": f["fingerprint"]},
                "properties": {
                    "severity": f["severity"],
                    "category": f["category"],
                    "weight": f["weight"],
                    "remediation": f["remediation"],
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentscrutiny",
                        "version": report["version"],
                        "informationUri": "https://github.com/llnzfr/agentscrutiny",
                        "rules": rule_defs,
                    }
                },
                "originalUriBaseIds": {"SRCROOT": {"uri": "file:///"}},
                "results": results,
                "properties": {
                    "receipt": report["receipt"],
                    "score": report["score"],
                    "grade": report["grade"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def to_html(report: dict[str, Any]) -> str:
    s = report["summary"]
    risk = str(report["risk"])
    color = COLORS.get(risk, "#2dd4bf")
    grade = _esc(report["grade"])
    score = int(report["score"])
    root = _esc(report["root"])

    def stat(value: object, label: str) -> str:
        return f'<div class="stat"><div class="stat-value">{_esc(value)}</div><div class="stat-label">{_esc(label)}</div></div>'

    stats_html = "".join(
        [
            stat(s["files_scanned"], "files scanned"),
            stat(s["findings_total"], "findings", ),
            stat(s["counts_by_severity"]["critical"], "critical"),
            stat(s["counts_by_severity"]["high"], "high"),
            stat(s["suppressed"], "baseline suppressed"),
        ]
    )

    actions_html = ""
    if report["top_actions"]:
        items = "".join(f"<li>{_esc(a)}</li>" for a in report["top_actions"])
        actions_html = f'<section class="panel"><h2>Fix first</h2><ol class="actions">{items}</ol></section>'

    findings_html = ""
    if report["findings"]:
        rows = []
        for f in report["findings"]:
            location = f["path"] + (f":{f['line']}" if f["line"] is not None else "")
            evidence = f["evidence"]
            if f.get("occurrences", 1) > 1:
                evidence += f" ({f['occurrences']} occurrences)"
            sev_color = SEVERITY_COLORS.get(f["severity"], "#94a3b8")
            rows.append(
                f'''<tr>
<td><span class="sev" style="--sev:{sev_color}">{_esc(f["severity"].upper())}</span></td>
<td><strong>{_esc(f["rule"])}</strong><div class="muted">{_esc(f["title"])}</div></td>
<td><code class="loc">{_esc(location)}</code></td>
<td class="evidence"><div>{_esc(f["message"])}</div><code class="ev">{_esc(evidence)}</code><div class="fix">Fix: {_esc(f["remediation"])}</div></td>
</tr>'''
            )
        findings_html = f'''<section class="panel">
<h2>Findings <span class="count">{s["findings_total"]}</span></h2>
<div class="table-wrap"><table>
<thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Why it matters and fix</th></tr></thead>
<tbody>{"".join(rows)}</tbody>
</table></div>
</section>'''
    else:
        findings_html = '<section class="panel"><h2>Findings</h2><p class="muted">No findings at this severity level. Keep permissions narrow and review new tools.</p></section>'

    categories = s.get("counts_by_category", {})
    cats_html = ""
    if categories:
        chips = "".join(
            f'<span class="chip">{_esc(cat)} <strong>{int(num)}</strong></span>'
            for cat, num in categories.items()
        )
        cats_html = f'<section class="chips">{chips}</section>'

    warnings_html = ""
    if report["warnings"]:
        items = "".join(f"<li>{_esc(w)}</li>" for w in report["warnings"])
        warnings_html = f'<section class="panel subtle"><h2>Notes</h2><ul class="notes">{items}</ul></section>'

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Agent attack surface · {root} · {_esc(report["receipt"])}</title>
<style>
:root {{ color-scheme: dark; --bg:#080b10; --panel:#10151d; --line:#202a36; --text:#e6edf3; --muted:#8b98a5; --accent:{color}; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:radial-gradient(1000px 520px at 90% -10%, #13261f 0%, transparent 60%), var(--bg); color:var(--text); font-family: Inter, "Segoe UI", system-ui, -apple-system, sans-serif; line-height:1.5; }}
.page {{ max-width:1180px; margin:0 auto; padding:40px 22px 56px; }}
.top {{ display:flex; flex-wrap:wrap; justify-content:space-between; gap:14px; align-items:center; margin-bottom:26px; }}
.brand {{ display:flex; align-items:center; gap:10px; font-weight:800; font-size:20px; letter-spacing:.01em; }}
.brand-mark {{ width:30px; height:30px; border-radius:8px; background:var(--accent); color:#07110d; display:inline-flex; align-items:center; justify-content:center; font-weight:900; }}
.receipt {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; color:var(--muted); border:1px solid var(--line); padding:6px 10px; border-radius:999px; }}
.hero {{ display:grid; grid-template-columns:1fr auto; gap:28px; align-items:center; padding:30px; background:linear-gradient(135deg, rgba(16,21,29,.98), rgba(16,21,29,.72)); border:1px solid var(--line); border-radius:22px; box-shadow:0 20px 60px rgba(0,0,0,.35); }}
.kicker {{ text-transform:uppercase; letter-spacing:.16em; font-size:12px; color:var(--accent); font-weight:800; margin:0 0 8px; }}
h1 {{ margin:0 0 10px; font-size:clamp(30px, 5vw, 50px); line-height:1.04; letter-spacing:-.03em; overflow-wrap:anywhere; }}
.risk-pill {{ display:inline-flex; padding:6px 12px; border:1px solid var(--accent); color:var(--accent); border-radius:999px; font-weight:800; font-size:13px; letter-spacing:.06em; }}
.sub {{ color:var(--muted); margin:12px 0 0; max-width:650px; }}
.grade {{ width:172px; height:172px; border-radius:26px; background:color-mix(in srgb, var(--accent) 16%, #0b1017); border:1px solid color-mix(in srgb, var(--accent) 55%, var(--line)); display:grid; place-items:center; text-align:center; box-shadow:0 0 46px color-mix(in srgb, var(--accent) 22%, transparent); }}
.grade-letter {{ font-size:86px; line-height:1; font-weight:900; color:var(--accent); letter-spacing:-.06em; }}
.grade-label {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.14em; margin-top:2px; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:12px; margin:16px 28px; }}
.stat {{ background:rgba(16,21,29,.72); border:1px solid var(--line); border-radius:14px; padding:14px 16px; }}
.stat-value {{ font-size:24px; font-weight:800; letter-spacing:-.02em; }}
.stat-label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; margin-top:2px; }}
h2 {{ font-size:19px; letter-spacing:-.01em; margin:0 0 14px; display:flex; align-items:center; gap:8px; }}
.count {{ font-size:12px; color:var(--muted); border:1px solid var(--line); border-radius:999px; padding:2px 8px; font-weight:600; }}
section {{ margin-top:22px; }}
.panel {{ background:rgba(16,21,29,.80); border:1px solid var(--line); border-radius:18px; padding:22px; }}
.panel.subtle {{ background:rgba(16,21,29,.45); }}
.actions {{ margin:0; padding-left:22px; display:grid; gap:8px; }}
.chips {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:18px; }}
.chip {{ font-size:12px; color:var(--muted); border:1px solid var(--line); background:#0c1117; border-radius:999px; padding:5px 10px; }}
.chip strong {{ color:var(--text); }}
.table-wrap {{ overflow-x:auto; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th {{ text-align:left; color:var(--muted); font-weight:700; font-size:11px; text-transform:uppercase; letter-spacing:.08em; padding:8px 10px; border-bottom:1px solid var(--line); }}
td {{ padding:11px 10px; border-bottom:1px solid #202a3699; vertical-align:top; }}
tr:last-child td {{ border-bottom:0; }}
.sev {{ display:inline-block; color:var(--sev); border:1px solid color-mix(in srgb, var(--sev) 50%, transparent); border-radius:999px; padding:2px 8px; font-size:10px; font-weight:800; letter-spacing:.06em; }}
.muted {{ color:var(--muted); }}
.loc, .ev {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; overflow-wrap:anywhere; }}
.ev {{ display:block; color:#cbd5e1; margin-top:5px; }}
.fix {{ color:var(--muted); font-size:12px; margin-top:5px; }}
.notes {{ margin:0; padding-left:18px; color:var(--muted); font-size:13px; }}
footer {{ margin-top:26px; padding-top:16px; border-top:1px solid var(--line); color:var(--muted); font-size:12px; display:flex; flex-wrap:wrap; justify-content:space-between; gap:10px; }}
@media (max-width:720px) {{ .hero {{ grid-template-columns:1fr; }} .grade {{ width:132px; height:132px; }} .grade-letter {{ font-size:64px; }} .stats {{ margin:16px 0; }} }}
@media print {{ body {{ background:#fff; color:#111; }} .panel, .hero {{ background:#fff; border-color:#ccc; box-shadow:none; }} }}
</style>
</head>
<body>
<main class="page">
  <div class="top">
    <div class="brand"><span class="brand-mark">A</span> agentscrutiny</div>
    <div class="receipt">receipt {_esc(report["receipt"])} · {_esc(report["version"])} · {_esc(report["watermark"])}</div>
  </div>
  <section class="hero" style="--score:{score}">
    <div>
      <p class="kicker">Agent attack surface card</p>
      <h1>{root}</h1>
      <span class="risk-pill">{_esc(risk.upper())} · {score}/100</span>
      <p class="sub">{_esc(DISCLAIMER)}</p>
    </div>
    <div class="grade" aria-label="Grade {grade}">
      <div><div class="grade-letter">{grade}</div><div class="grade-label">security grade</div></div>
    </div>
  </section>
  <section class="stats">{stats_html}</section>
  {cats_html}
  {actions_html}
  {findings_html}
  {warnings_html}
  <footer>
    <span>agentscrutiny {_esc(report["version"])} · zero network calls · deterministic static checks</span>
    <span>{_esc(report["watermark"])}</span>
  </footer>
</main>
</body>
</html>
'''
