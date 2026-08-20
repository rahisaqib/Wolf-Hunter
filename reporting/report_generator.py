#!/usr/bin/env python3
"""
Wolf Hunter - Report Generator
Generates comprehensive HTML security reports with severity-graded findings.
"""

import os
import json
from datetime import datetime
from rich.console import Console

console = Console()

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Wolf Hunter Security Report — {{ target }}</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#c9d1d9;--text-dim:#8b949e;
--critical:#f85149;--high:#f0883e;--medium:#d29922;--low:#58a6ff;--info:#8b949e;
--accent:#1f6feb;--green:#3fb950}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,-apple-system,sans-serif;
line-height:1.6;padding:20px}
.container{max-width:1200px;margin:0 auto}
h1{color:#fff;font-size:2.2em;margin-bottom:10px;letter-spacing:-0.5px}
h2{color:#fff;font-size:1.5em;margin:30px 0 15px;padding-bottom:8px;border-bottom:1px solid var(--border)}
h3{color:var(--text);font-size:1.1em;margin:15px 0 8px}
.banner{background:linear-gradient(135deg,#1a1a2e,#16213e);border:1px solid var(--border);
border-radius:12px;padding:30px;margin-bottom:30px;text-align:center}
.banner h1{color:var(--critical);text-shadow:0 0 20px rgba(248,81,73,0.3)}
.banner .subtitle{color:var(--text-dim);font-size:0.95em;margin-top:5px}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:15px;margin:20px 0}
.meta-card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:15px;text-align:center}
.meta-card .label{color:var(--text-dim);font-size:0.8em;text-transform:uppercase;letter-spacing:1px}
.meta-card .value{font-size:1.8em;font-weight:700;margin-top:5px}
.risk-score{font-size:3em;font-weight:900}
.risk-low{color:var(--green)}.risk-med{color:var(--medium)}.risk-high{color:var(--critical)}
.severity-bar{display:flex;gap:8px;margin:20px 0;flex-wrap:wrap}
.sev-badge{padding:8px 16px;border-radius:20px;font-weight:700;font-size:0.85em;display:flex;align-items:center;gap:6px}
.sev-critical{background:rgba(248,81,73,0.15);color:var(--critical);border:1px solid var(--critical)}
.sev-high{background:rgba(240,136,62,0.15);color:var(--high);border:1px solid var(--high)}
.sev-medium{background:rgba(210,153,34,0.15);color:var(--medium);border:1px solid var(--medium)}
.sev-low{background:rgba(88,166,255,0.15);color:var(--low);border:1px solid var(--low)}
.sev-info{background:rgba(139,148,158,0.15);color:var(--info);border:1px solid var(--info)}
.finding{background:var(--card);border:1px solid var(--border);border-radius:8px;margin:12px 0;overflow:hidden}
.finding-header{padding:15px 20px;cursor:pointer;display:flex;justify-content:space-between;align-items:center}
.finding-header:hover{background:rgba(255,255,255,0.03)}
.finding-title{font-weight:600;font-size:1em}
.finding-body{padding:0 20px 20px;display:none}
.finding-body.open{display:block}
.finding-field{margin:10px 0}.finding-field .label{color:var(--text-dim);font-size:0.8em;
text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px}
.finding-field .content{background:var(--bg);border:1px solid var(--border);border-radius:6px;
padding:10px 14px;font-family:'Cascadia Code','Fira Code',monospace;font-size:0.85em;
white-space:pre-wrap;word-break:break-word;max-height:200px;overflow-y:auto}
table{width:100%;border-collapse:collapse;margin:15px 0}
th,td{padding:10px 14px;text-align:left;border:1px solid var(--border)}
th{background:var(--card);color:#fff;font-weight:600;font-size:0.85em;text-transform:uppercase;letter-spacing:0.5px}
td{font-size:0.9em}
tr:nth-child(even){background:rgba(255,255,255,0.02)}
.chain{background:var(--card);border:1px solid var(--critical);border-radius:8px;padding:20px;margin:15px 0}
.chain-title{color:var(--critical);font-weight:700;font-size:1.1em}
.chain-steps{display:flex;align-items:center;gap:8px;margin:12px 0;flex-wrap:wrap}
.chain-step{padding:6px 12px;border:1px solid var(--border);border-radius:6px;font-size:0.85em}
.chain-arrow{color:var(--critical);font-weight:bold;font-size:1.2em}
.chain-narrative{color:var(--text-dim);font-style:italic;margin-top:10px;font-size:0.9em}
.chart-bar{display:flex;align-items:center;gap:10px;margin:6px 0}
.chart-bar .bar{height:22px;border-radius:4px;min-width:2px;transition:width 0.3s}
.chart-bar .bar-label{font-size:0.85em;min-width:80px}
.chart-bar .bar-count{font-size:0.85em;font-weight:600;min-width:30px}
footer{text-align:center;color:var(--text-dim);margin-top:40px;padding:20px;border-top:1px solid var(--border);font-size:0.85em}
@media print{body{background:#fff;color:#000}.finding-body{display:block!important}
.banner{background:#f8f9fa;border-color:#ddd}.finding,.meta-card,.chain{border-color:#ddd;background:#f8f9fa}}
@media(max-width:768px){.meta-grid{grid-template-columns:1fr 1fr}.chain-steps{flex-direction:column}
.chain-arrow{transform:rotate(90deg)}}
</style>
</head>
<body>
<div class="container">
<div class="banner">
<h1>🐺 WOLF HUNTER</h1>
<div class="subtitle">Web Application Security Assessment Report</div>
<div class="subtitle" style="margin-top:8px">{{ target }} — {{ scan_date }}</div>
</div>

<h2>📊 Executive Summary</h2>
<div class="meta-grid">
<div class="meta-card">
<div class="label">Risk Score</div>
<div class="risk-score {{ risk_class }}">{{ risk_score }}</div>
</div>
<div class="meta-card">
<div class="label">Total Findings</div>
<div class="value">{{ total_findings }}</div>
</div>
<div class="meta-card">
<div class="label">Scan Duration</div>
<div class="value" style="font-size:1.2em">{{ scan_duration }}</div>
</div>
<div class="meta-card">
<div class="label">Modules Run</div>
<div class="value">{{ modules_run }}</div>
</div>
</div>

<div class="severity-bar">
<span class="sev-badge sev-critical">🔴 Critical: {{ critical }}</span>
<span class="sev-badge sev-high">🟠 High: {{ high }}</span>
<span class="sev-badge sev-medium">🟡 Medium: {{ medium }}</span>
<span class="sev-badge sev-low">🔵 Low: {{ low }}</span>
<span class="sev-badge sev-info">⚪ Info: {{ info }}</span>
</div>

<h3>Severity Distribution</h3>
{{ severity_chart }}

<h2>🏆 OWASP Top 10 Coverage</h2>
{{ owasp_table }}

{{ chains_section }}

{{ chain_exploitation_section }}

<h2>🔍 Detailed Findings</h2>
{{ findings_html }}

<h2>🎯 Target Information</h2>
{{ target_info_table }}

<h2>🔧 Tools Used</h2>
{{ tools_table }}

{{ safety_section }}

{{ command_log_section }}

{{ transcript_section }}

<footer>
Generated by Wolf Hunter v1.0.0 — Full Web Application Security Testing Framework<br>
Report generated: {{ generated_at }}<br>
⚠ This report is confidential. Handle according to your organization's data classification policy.
</footer>
</div>
<script>
document.querySelectorAll('.finding-header').forEach(h=>{
h.addEventListener('click',()=>{
const body=h.nextElementSibling;
body.classList.toggle('open');
h.querySelector('.toggle').textContent=body.classList.contains('open')?'▼':'▶';
});
});
</script>
</body>
</html>"""


class ReportGenerator:
    """Generate comprehensive HTML and JSON security reports."""

    def __init__(self, config, result_store):
        self.config = config
        self.results = result_store
        self.output_dir = config.get("output_dir", ".")

    def generate(self):
        """Generate the full HTML report. Returns file path."""
        stats = self.results.get_statistics()
        target_info = self.config.get("target_info", {})
        findings = self.results.get_all_findings()

        # Sort findings by severity
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: sev_order.get(f.get("severity", "info"), 5))

        risk_score = stats.get("risk_score", 0)
        risk_class = "risk-low" if risk_score < 30 else ("risk-med" if risk_score < 60 else "risk-high")

        html = HTML_TEMPLATE
        html = html.replace("{{ target }}", target_info.get("url", self.config.get("target", "")))
        html = html.replace("{{ scan_date }}", datetime.now().strftime("%Y-%m-%d %H:%M"))
        html = html.replace("{{ risk_score }}", str(risk_score))
        html = html.replace("{{ risk_class }}", risk_class)
        html = html.replace("{{ total_findings }}", str(stats.get("total", 0)))
        html = html.replace("{{ scan_duration }}", stats.get("scan_duration", "N/A") if "scan_duration" in stats else "N/A")
        html = html.replace("{{ modules_run }}", str(len(self.results.modules_run)))
        html = html.replace("{{ critical }}", str(stats["by_severity"].get("critical", 0)))
        html = html.replace("{{ high }}", str(stats["by_severity"].get("high", 0)))
        html = html.replace("{{ medium }}", str(stats["by_severity"].get("medium", 0)))
        html = html.replace("{{ low }}", str(stats["by_severity"].get("low", 0)))
        html = html.replace("{{ info }}", str(stats["by_severity"].get("info", 0)))
        html = html.replace("{{ generated_at }}", datetime.now().isoformat())
        html = html.replace("{{ severity_chart }}", self._severity_chart(stats))
        html = html.replace("{{ owasp_table }}", self._owasp_table())
        html = html.replace("{{ chains_section }}", self._chains_section())
        html = html.replace("{{ chain_exploitation_section }}", self._chain_exploitation_section())
        html = html.replace("{{ findings_html }}", self._findings_html(findings))
        html = html.replace("{{ target_info_table }}", self._target_info_table(target_info))
        html = html.replace("{{ tools_table }}", self._tools_table())
        html = html.replace("{{ safety_section }}", self._safety_section())
        html = html.replace("{{ command_log_section }}", self._command_log_section())
        html = html.replace("{{ transcript_section }}", self._transcript_section())

        # Save report
        os.makedirs(self.output_dir, exist_ok=True)
        report_path = os.path.join(self.output_dir, "wolf_hunter_report.html")
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(html)

        console.print(f"  [green]✓ HTML report saved: {report_path}[/]")
        return report_path

    def _severity_chart(self, stats):
        """Generate CSS bar chart for severity distribution."""
        sev_data = stats.get("by_severity", {})
        total = max(sum(sev_data.values()), 1)
        colors = {"critical": "var(--critical)", "high": "var(--high)", "medium": "var(--medium)",
                   "low": "var(--low)", "info": "var(--info)"}
        html = ""
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = sev_data.get(sev, 0)
            width = max(int(count / total * 100), 2) if count > 0 else 0
            html += f"""<div class="chart-bar">
<span class="bar-label">{sev.upper()}</span>
<div class="bar" style="width:{width}%;background:{colors[sev]}"></div>
<span class="bar-count">{count}</span>
</div>"""
        return html

    def _owasp_table(self):
        """Generate OWASP Top 10 coverage table."""
        coverage = self.results.get_data("owasp_coverage", {})
        owasp = self.config.get("owasp", {})
        html = "<table><tr><th>ID</th><th>Category</th><th>Findings</th><th>Max Severity</th></tr>"
        for cat_id in ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]:
            info = owasp.get(cat_id, {"name": cat_id})
            cov = coverage.get(cat_id, {"findings": 0, "max_severity": "—"})
            count = cov.get("findings", 0)
            max_sev = cov.get("max_severity", "—")
            sev_colors = {"critical": "var(--critical)", "high": "var(--high)", "medium": "var(--medium)",
                           "low": "var(--low)", "info": "var(--info)"}
            color = sev_colors.get(max_sev, "var(--text-dim)")
            html += f'<tr><td><strong>{cat_id}</strong></td><td>{info.get("name","")}</td>'
            html += f'<td style="text-align:center">{count}</td>'
            html += f'<td style="text-align:center;color:{color}">{max_sev.upper() if max_sev != "—" else "—"}</td></tr>'
        html += "</table>"
        return html

    def _chains_section(self):
        """Generate vulnerability chains section with full engine data."""
        # Try new chain engine data first, fall back to legacy
        chains = self.results.get_data("attack_chains", [])
        if not chains:
            chains = self.results.get_data("vuln_chains", [])
        if not chains:
            return ""

        # Risk summary
        risk_summary = self.results.get_data("risk_summary", {})
        priv_summary = self.results.get_data("privilege_summary", {})
        trust_summary = self.results.get_data("trust_summary", {})

        html = '<h2>⚡ Attack Chain Intelligence</h2>'

        # Intelligence summary cards
        if risk_summary:
            html += '<div class="meta-grid">'
            html += f'<div class="meta-card"><div class="label">Confirmed Chains</div><div class="value">{len([c for c in chains if c.get("status") in ("CONFIRMED","VALIDATED","REPORTED")])}</div></div>'
            html += f'<div class="meta-card"><div class="label">Max Privilege</div><div class="value" style="font-size:1em">{priv_summary.get("current_state", "N/A")}</div></div>'
            html += f'<div class="meta-card"><div class="label">Trust Crossings</div><div class="value">{trust_summary.get("total_crossings", 0)}</div></div>'
            html += f'<div class="meta-card"><div class="label">Chain Risk</div><div class="value">{risk_summary.get("overall_risk", 0)}/100</div></div>'
            html += '</div>'

        # Each chain
        for chain in chains:
            sev = chain.get("severity", chain.get("combined_severity", "info"))
            confidence = chain.get("confidence", 0)
            status = chain.get("status", "UNKNOWN")
            scoring = chain.get("scoring", {})

            sev_colors = {"critical": "var(--critical)", "high": "var(--high)",
                           "medium": "var(--medium)", "low": "var(--low)", "info": "var(--info)"}
            border_color = sev_colors.get(sev, "var(--border)")

            html += f'<div class="chain" style="border-color:{border_color}">'
            html += f'<div class="chain-title">{chain.get("title", "")}</div>'
            html += f'<div style="color:var(--text-dim);font-size:0.85em;margin:4px 0">'
            html += f'Chain ID: {chain.get("chain_id", "")} | Status: {status} | Confidence: {confidence:.0%}'
            html += '</div>'

            # Steps visualization
            steps = chain.get("step_details", chain.get("steps", []))
            html += '<div class="chain-steps">'
            for i, step in enumerate(steps):
                if isinstance(step, dict):
                    step_sev = step.get("severity", "info")
                    step_title = step.get("title", "")[:50]
                else:
                    step_sev = "info"
                    step_title = str(step)[:50]
                html += f'<span class="chain-step sev-{step_sev}">{step_title}</span>'
                if i < len(steps) - 1:
                    html += '<span class="chain-arrow">→</span>'
            html += '</div>'

            # Severity + scoring
            html += f'<div style="margin-top:8px"><strong>Chain Severity:</strong> '
            html += f'<span class="sev-badge sev-{sev}">{sev.upper()}</span></div>'

            if scoring.get("explanation"):
                html += f'<div class="finding-field"><div class="label">Risk Scoring</div>'
                html += f'<div class="content">{_escape(scoring["explanation"])}</div></div>'

            # Privilege progression
            priv_prog = chain.get("privilege_progression", [])
            if priv_prog and len(set(priv_prog)) > 1:
                html += f'<div style="margin-top:8px"><strong>Privilege Progression:</strong> '
                html += ' → '.join(dict.fromkeys(priv_prog))
                html += '</div>'

            # Trust boundary crossings
            tb = chain.get("trust_boundary_crossings", [])
            if tb and len(set(tb)) > 1:
                html += f'<div style="margin-top:4px"><strong>Trust Zones:</strong> '
                html += ' → '.join(dict.fromkeys(tb))
                html += '</div>'

            # Why escalated
            why = chain.get("why_escalated", "")
            if why:
                html += f'<div style="margin-top:8px;padding:8px;background:rgba(248,81,73,0.1);border-radius:6px">'
                html += f'<strong>Why severity was escalated:</strong> {why}</div>'

            # Narrative
            narrative = chain.get("attack_narrative", "")
            if narrative:
                html += f'<div class="chain-narrative">{narrative}</div>'

            # Root cause
            root = chain.get("root_cause", "")
            if root:
                html += f'<div style="margin-top:6px"><strong>Root Cause:</strong> {root}</div>'

            html += '</div>'

        return html

    def _findings_html(self, findings):
        """Generate HTML for all findings."""
        sev_colors = {"critical": "var(--critical)", "high": "var(--high)", "medium": "var(--medium)",
                       "low": "var(--low)", "info": "var(--info)"}
        html = ""
        for i, f in enumerate(findings):
            sev = f.get("severity", "info")
            color = sev_colors.get(sev, "var(--text)")
            html += f'''<div class="finding" style="border-left:3px solid {color}">
<div class="finding-header">
<span class="finding-title"><span class="sev-badge sev-{sev}" style="display:inline;padding:3px 8px;font-size:0.75em">{sev.upper()}</span> {f.get("title","")}</span>
<span class="toggle" style="color:var(--text-dim)">▶</span>
</div>
<div class="finding-body">'''
            if f.get("description"):
                html += f'<div class="finding-field"><div class="label">Description</div><p>{f["description"]}</p></div>'
            if f.get("evidence"):
                html += f'<div class="finding-field"><div class="label">Evidence</div><div class="content">{_escape(f["evidence"])}</div></div>'
            if f.get("remediation"):
                html += f'<div class="finding-field"><div class="label">Remediation</div><p>{f["remediation"]}</p></div>'
            meta = []
            if f.get("owasp_category"):
                meta.append(f'<strong>OWASP:</strong> {f["owasp_category"]}')
            if f.get("cvss_score"):
                meta.append(f'<strong>CVSS:</strong> {f["cvss_score"]}')
            if f.get("cve_id"):
                meta.append(f'<strong>CVE:</strong> {f["cve_id"]}')
            if f.get("tool_used"):
                meta.append(f'<strong>Tool:</strong> {f["tool_used"]}')
            if f.get("endpoint"):
                meta.append(f'<strong>Endpoint:</strong> {f["endpoint"]}')
            if meta:
                html += '<div class="finding-field"><div class="label">Metadata</div><p>' + " &nbsp;|&nbsp; ".join(meta) + '</p></div>'
            html += '</div></div>'
        return html

    def _target_info_table(self, info):
        """Generate target information table."""
        rows = [
            ("URL", info.get("url", "")), ("IP", info.get("ip", "")),
            ("Hostname", info.get("hostname", "")), ("Port", str(info.get("port", ""))),
            ("HTTPS", "Yes" if info.get("is_https") else "No"),
            ("Type", "Dynamic" if info.get("is_dynamic") else "Static"),
            ("Server", info.get("server", "")), ("Powered By", info.get("powered_by", "")),
            ("CMS", info.get("cms", "None")),
            ("Technologies", ", ".join(info.get("technologies", []))),
        ]
        html = "<table>"
        for label, value in rows:
            html += f"<tr><td><strong>{label}</strong></td><td>{value or '—'}</td></tr>"
        html += "</table>"
        return html

    def _tools_table(self):
        """Generate tools used table."""
        tools = self.config.get("tools", {})
        html = "<table><tr><th>Tool</th><th>Status</th></tr>"
        for tool, path in sorted(tools.items()):
            status = f'<span style="color:var(--green)">✓ Available</span>' if path else '<span style="color:var(--critical)">✗ Missing</span>'
            html += f"<tr><td>{tool}</td><td>{status}</td></tr>"
        html += "</table>"
        return html

    def _chain_exploitation_section(self):
        """Render the chain-driven exploitation walk-through with copy-paste PoCs."""
        exec_results = self.results.get_data("chain_exploitation", []) or []
        if not exec_results:
            return ""
        sev_colors = {"critical": "var(--critical)", "high": "var(--high)",
                      "medium": "var(--medium)", "low": "var(--low)", "info": "var(--info)"}
        html = '<h2>💀 Chain-Driven Exploitation</h2>'
        html += ('<p style="color:var(--text-dim)">Each attack chain was walked step-by-step '
                 'against the target. Steps are non-destructive verifications; copy-paste PoCs '
                 'reproduce each link.</p>')
        for r in exec_results:
            sev = r.get("severity", "info")
            border = sev_colors.get(sev, "var(--border)")
            html += f'<div class="chain" style="border-color:{border}">'
            html += f'<div class="chain-title">{_escape(r.get("title", ""))}</div>'
            html += (f'<div style="color:var(--text-dim);font-size:0.85em;margin:4px 0">'
                     f'Chain ID: {r.get("chain_id","")} | Status: {r.get("status","")} | '
                     f'Steps: {r.get("steps_executed",0)}/{r.get("steps_total",0)} | '
                     f'Confidence: {r.get("confidence",0):.0%}</div>')
            marker_colors = {"✓": "var(--green)", "○": "var(--medium)", "✗": "var(--critical)"}
            for s in r.get("step_log", []):
                mc = marker_colors.get(s.get("marker", ""), "var(--text)")
                html += (f'<div style="margin:6px 0"><span style="color:{mc};font-weight:700">'
                         f'{s.get("marker","")}</span> <strong>Step {s.get("step","")}:</strong> '
                         f'{_escape(s.get("title",""))} '
                         f'<span style="color:var(--text-dim)">[{s.get("category","")}]</span><br>'
                         f'<span style="color:var(--text-dim)">{_escape(s.get("action",""))} — '
                         f'{_escape(s.get("outcome",""))}</span></div>')
            if r.get("poc"):
                html += ('<div class="finding-field"><div class="label">Copy-paste PoC</div>'
                         f'<div class="content">{_escape(r["poc"])}</div></div>')
            html += '</div>'
        return html

    def _safety_section(self):
        """Render the Scope Guard / safety-profile summary."""
        s = self.results.get_data("safety_summary", {}) or {}
        if not s:
            return ""
        rows = [
            ("Safety Profile", f'{s.get("profile","").upper()} — {s.get("description","")}'),
            ("Rate Limit", s.get("rate_limit", "")),
            ("Authorized", "Yes" if s.get("authorized") else "No"),
            ("Scope Allowlist", s.get("allowlist", "")),
            ("Scope Denylist", s.get("denylist", "")),
            ("Out-of-scope requests blocked", str(s.get("blocked", 0))),
        ]
        html = '<h2>🛡 Scope Guard & Safety Profile</h2><table>'
        for label, value in rows:
            html += f"<tr><td><strong>{label}</strong></td><td>{_escape(value)}</td></tr>"
        html += "</table>"
        return html

    def _command_log_section(self):
        """Render the log of every external command executed during the scan."""
        cmd_log = self.results.get_data("command_log", []) or []
        if not cmd_log:
            return ""
        html = '<h2>⚙ Executed Commands</h2>'
        html += (f'<p style="color:var(--text-dim)">{len(cmd_log)} external commands were run '
                 'during this scan.</p>')
        html += ('<table><tr><th>#</th><th>Tool</th><th>Command</th><th>RC</th>'
                 '<th>Duration (s)</th></tr>')
        for i, c in enumerate(cmd_log, 1):
            rc = c.get("returncode")
            rc_color = "var(--green)" if rc == 0 else "var(--critical)"
            html += (f'<tr><td>{i}</td><td>{_escape(c.get("tool",""))}</td>'
                     f'<td style="font-family:monospace;font-size:0.8em">{_escape(c.get("command",""))}</td>'
                     f'<td style="color:{rc_color};text-align:center">{rc}</td>'
                     f'<td style="text-align:right">{c.get("duration","")}</td></tr>')
        html += '</table>'
        return html

    def _transcript_section(self):
        """Render the HTTP request/response transcript captured by the scanner."""
        transcript = self.results.get_data("http_transcript", []) or []
        if not transcript:
            return ""
        html = '<h2>🌐 HTTP Request/Response Transcript</h2>'
        html += (f'<p style="color:var(--text-dim)">{len(transcript)} HTTP exchanges recorded '
                 'by the scanner\'s own clients.</p>')
        for e in transcript:
            status = e.get("status")
            scolor = ("var(--green)" if str(status).startswith("2")
                      else "var(--medium)" if str(status).startswith("3")
                      else "var(--critical)")
            title = f'{e.get("method","")} {e.get("url","")} → {status}'
            req_headers = "\n".join(f"{k}: {v}" for k, v in (e.get("req_headers") or {}).items())
            resp_headers = "\n".join(f"{k}: {v}" for k, v in (e.get("resp_headers") or {}).items())
            html += f'''<div class="finding" style="border-left:3px solid {scolor}">
<div class="finding-header">
<span class="finding-title">#{e.get("seq","")} [{_escape(e.get("module",""))}] {_escape(title)}</span>
<span class="toggle" style="color:var(--text-dim)">▶</span>
</div>
<div class="finding-body">'''
            if req_headers:
                html += ('<div class="finding-field"><div class="label">Request Headers</div>'
                         f'<div class="content">{_escape(req_headers)}</div></div>')
            if e.get("req_body"):
                html += ('<div class="finding-field"><div class="label">Request Body</div>'
                         f'<div class="content">{_escape(e["req_body"])}</div></div>')
            if resp_headers:
                html += ('<div class="finding-field"><div class="label">Response Headers</div>'
                         f'<div class="content">{_escape(resp_headers)}</div></div>')
            if e.get("resp_body"):
                html += ('<div class="finding-field"><div class="label">Response Body</div>'
                         f'<div class="content">{_escape(e["resp_body"])}</div></div>')
            html += '</div></div>'
        return html


def _escape(text):
    """HTML-escape text."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
