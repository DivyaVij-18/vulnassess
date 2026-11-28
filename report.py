"""Report generation: Markdown, HTML and JSON from an assessment dict."""
import json
from html import escape

from .models import SEVERITIES

COLORS = {"High": "#c62828", "Medium": "#ef6c00", "Low": "#f9a825", "Informational": "#1565c0"}


def _summary_text(a):
    c = a["counts"]
    total = sum(c.values())
    return (f"The assessment of {a['target']} ({a['ip']}) scanned {a['ports_scanned']} ports and found "
            f"{len(a['ports'])} open. {total} finding(s) were recorded: {c['High']} High, {c['Medium']} Medium, "
            f"{c['Low']} Low, {c['Informational']} Informational. Overall risk rating: {a['overall_risk']}.")


def to_json(a):
    return json.dumps(a, indent=2)


def to_markdown(a):
    L = [f"# Security Assessment Report", "",
         "## 1. Target Information",
         f"- **Target:** {a['target']}", f"- **IP address:** {a['ip']}",
         f"- **Scan date/time:** {a['started_at']}", f"- **Duration:** {a['duration']} s",
         f"- **Ports scanned:** {a['ports_scanned']}", f"- **Overall risk:** {a['overall_risk']}", "",
         "## 2. Executive Summary", _summary_text(a), "",
         "## 3. Severity Statistics", "| Severity | Count |", "|---|---|"]
    L += [f"| {s} | {a['counts'][s]} |" for s in SEVERITIES]
    L += ["", "## 4. Open Ports and Services", "| Port | Service | Banner |", "|---|---|---|"]
    L += [f"| {p['port']}/tcp | {p['service']} | {p['banner'].splitlines()[0][:60].replace('|', '/') if p['banner'] else '-'} |"
          for p in a["ports"]] or ["| - | none | - |"]
    L += ["", "## 5. Security Findings"]
    if not a["findings"]:
        L.append("No findings.")
    for i, f in enumerate(a["findings"], 1):
        port = f"port {f['port']}" if f["port"] else "host-wide"
        L += ["", f"### 5.{i} [{f['severity']}] {f['title']}",
              f"- **Category:** {f['category']}  |  **Location:** {port}",
              f"- **Why it was identified:** {f['description']}",
              f"- **Recommendation:** {f['recommendation']}"]
    L += ["", "## 6. Disclaimer",
          "This automated assessment uses a limited set of predefined checks and is not a complete penetration test. "
          "It must only be run against systems you own or are authorised to test."]
    return "\n".join(L) + "\n"


def to_html(a):
    e = escape
    badge = lambda s: f'<span class="b" style="background:{COLORS.get(s, "#555")}">{e(s)}</span>'
    stats = "".join(f'<div class="card" style="border-top:4px solid {COLORS[s]}"><b>{a["counts"][s]}</b><br>{s}</div>'
                    for s in SEVERITIES)
    ports = "".join(f"<tr><td>{p['port']}/tcp</td><td>{e(p['service'])}</td>"
                    f"<td><code>{e(p['banner'].splitlines()[0][:80]) if p['banner'] else '-'}</code></td></tr>"
                    for p in a["ports"]) or "<tr><td colspan=3>No open ports</td></tr>"
    finds = "".join(
        f'<div class="f"><h3>{badge(f["severity"])} {e(f["title"])}</h3>'
        f'<p class="m">{e(f["category"])} &middot; {"port " + str(f["port"]) if f["port"] else "host-wide"}</p>'
        f'<p><b>Why:</b> {e(f["description"])}</p><p><b>Fix:</b> {e(f["recommendation"])}</p></div>'
        for f in a["findings"]) or "<p>No findings.</p>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Security Assessment - {e(a['target'])}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:30px auto;padding:0 16px;color:#222}}
h1{{border-bottom:3px solid #1a237e;padding-bottom:8px}} h2{{color:#1a237e;margin-top:30px}}
table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ddd;padding:6px 10px;text-align:left}} th{{background:#eee}}
.cards{{display:flex;gap:12px}} .card{{flex:1;background:#fafafa;padding:12px;text-align:center;font-size:14px}} .card b{{font-size:26px}}
.b{{color:#fff;padding:2px 8px;border-radius:4px;font-size:13px}} .f{{border:1px solid #ddd;border-radius:6px;padding:4px 16px;margin:12px 0}}
.m{{color:#666;font-size:13px;margin-top:-8px}} .small{{color:#777;font-size:12px}}
</style></head><body>
<h1>Security Assessment Report</h1>
<table><tr><th>Target</th><td>{e(a['target'])}</td><th>IP</th><td>{e(a['ip'])}</td></tr>
<tr><th>Scan time</th><td>{e(a['started_at'])}</td><th>Overall risk</th><td>{badge(a['overall_risk'])}</td></tr></table>
<h2>Executive Summary</h2><p>{e(_summary_text(a))}</p>
<h2>Severity Statistics</h2><div class="cards">{stats}</div>
<h2>Open Ports and Services</h2><table><tr><th>Port</th><th>Service</th><th>Banner</th></tr>{ports}</table>
<h2>Security Findings</h2>{finds}
<p class="small">Automated assessment using a limited set of predefined checks; not a full penetration test.
Run only against systems you own or are authorised to test.</p></body></html>"""


def to_comparison_markdown(c):
    L = [f"# Comparison: assessment #{c['old']['id']} -> #{c['new']['id']}", "",
         f"- Target: {c['new']['target']}", f"- Old: {c['old']['started_at']} ({c['old']['overall_risk']})",
         f"- New: {c['new']['started_at']} ({c['new']['overall_risk']})", ""]
    L += ["## Newly opened ports", ", ".join(map(str, c["new_ports"])) or "none", "",
          "## Closed ports", ", ".join(map(str, c["closed_ports"])) or "none", "", "## New findings"]
    L += [f"- {t} (port {p})" for t, p in c["new_findings"]] or ["none"]
    L += ["", "## Resolved findings"]
    L += [f"- {t} (port {p})" for t, p in c["resolved_findings"]] or ["none"]
    return "\n".join(L) + "\n"


FORMATS = {"md": to_markdown, "html": to_html, "json": to_json}


def write_reports(a, formats, out_dir):
    from pathlib import Path
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = a["started_at"].replace(":", "").replace("-", "").replace("T", "_")
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in a["target"])
    paths = []
    for fmt in formats:
        path = out / f"report_{safe}_{stamp}.{fmt}"
        path.write_text(FORMATS[fmt](a), encoding="utf-8")
        paths.append(path)
    return paths
