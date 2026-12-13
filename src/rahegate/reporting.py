"""Standalone offline HTML report (no network requests, scripts or third-party assets)."""
from __future__ import annotations

from html import escape
from pathlib import Path
from .models import utcnow


def generate_html(store, destination: str | Path) -> Path:
    findings = store.list_findings()
    metrics = store.metrics()
    def chip(value: str) -> str:
        return '<span class="chip">' + escape(value) + '</span>'
    rows = "\n".join(
        "<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in
            (f["severity"], f["control_id"], f["resource_id"], f["status"], f["observations"])) + "</tr>"
        for f in findings
    )
    bars = "\n".join(
        f'<div class="bar-row"><span>{escape(severity)}</span><div class="bar"><div style="width:{round(100 * count / max(1, metrics["total_findings"]))}%"></div></div><b>{count}</b></div>'
        for severity, count in metrics["by_severity"].items()
    )
    def card(label, value):
        return f'<article class="kpi"><small>{escape(label)}</small><strong>{escape(str(value))}</strong></article>'
    html = f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>RaheGate | Security Operations Report</title>
<style>
:root{{--bg:#0a1222;--card:#15233a;--stroke:#2e3f58;--text:#ebf2ff;--muted:#9dadc5;--mint:#5ee0b4}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.5 system-ui,Segoe UI,Arial;color:var(--text);background:var(--bg)}}
main{{max-width:1120px;margin:0 auto;padding:54px 24px}}h1{{font-size:38px;letter-spacing:-1.2px;margin:8px 0}}h2{{margin:36px 0 16px;font-size:20px}}
.header{{display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap}}.eyebrow{{font-weight:700;color:var(--mint);letter-spacing:2px;font-size:12px}}.muted,small{{color:var(--muted)}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-top:28px}}.kpi{{border:1px solid var(--stroke);background:var(--card);border-radius:12px;padding:20px}}.kpi strong{{display:block;font-size:28px;margin-top:6px}}.panel{{border:1px solid var(--stroke);background:var(--card);border-radius:14px;padding:22px}}.bar-row{{display:grid;grid-template-columns:115px 1fr 30px;gap:12px;align-items:center;margin:12px 0}}.bar{{background:#0c1728;height:12px;border-radius:12px;overflow:hidden}}.bar div{{height:100%;background:#48c8a1;border-radius:12px}}table{{width:100%;border-collapse:collapse}}th{{text-align:left;color:var(--muted);font-size:12px;text-transform:uppercase}}th,td{{border-bottom:1px solid var(--stroke);padding:12px;word-break:break-word}}.tablewrap{{overflow-x:auto}}.chip{{border:1px solid var(--stroke);padding:6px 10px;border-radius:8px}}footer{{margin-top:25px;color:var(--muted);font-size:12px}}
</style></head><body><main><div class="header"><div><div class="eyebrow">SECURITY OPERATIONS / RAHEGATE</div><h1>Detection & Remediation</h1><div class="muted">Report generated {escape(utcnow())} · Offline analytics</div></div><div>{chip("Auditable · Approval-gated")}</div></div>
<section class="metrics">{card('Unique findings', metrics['total_findings'])}{card('Open', metrics['open_findings'])}{card('Verified resolved', metrics['resolved_findings'])}{card('Remediation successes', metrics['remediation_successes'])}{card('Remediation failures',metrics['remediation_failures'])}{card('Total observations',metrics['total_observations'])}</section>
<h2>Finding severity distribution</h2><div class="panel">{bars}</div>
<h2>Finding inventory</h2><div class="panel tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Resource</th><th>Status</th><th>Observations</th></tr></thead><tbody>{rows}</tbody></table></div>
<footer>Lab metrics. No production SLA claims. Resolution time measures first observation through verified successful action. All finding text is HTML-escaped.</footer></main></body></html>'''
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path
