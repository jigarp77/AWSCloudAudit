"""
CloudAudit Pro — HTML Reporter
Generates a fully interactive single-file HTML report with:
- Executive dashboard
- Per-account risk scores
- Filterable findings table
- Expandable runbook per finding
- AI insights panel
- Delta indicators (NEW/PERSISTENT/RESOLVED)
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path

from cloudaudit.models import OrgScanResult, Severity, Module


def generate_html(result: OrgScanResult, output_path: str, company_name: str = "My Organization") -> str:
    findings_data = []
    for f in result.all_findings:
        findings_data.append({
            "id":           f.finding_id,
            "check_id":     f.check_id,
            "title":        f.title,
            "description":  f.description,
            "severity":     f.severity.value,
            "module":       f.module.value,
            "account":      f.account_name,
            "account_id":   f.account_id,
            "region":       f.region,
            "resource":     f.resource_id,
            "resource_arn": f.resource_arn,
            "status":       f.status.value,
            "cost_impact":  f.monthly_cost_impact,
            "controls":     f.compliance_controls,
            "pillar":       f.well_arch_pillar,
            "suppressed":   f.suppressed,
            "first_seen":   f.first_seen[:10] if f.first_seen else "",
            "cli_fix":      f.remediation.cli,
            "tf_fix":       f.remediation.terraform,
            "console_fix":  f.remediation.console,
            "effort":       f.remediation.effort,
            "details":      f.details,
        })

    account_data = []
    for ar in result.account_results:
        account_data.append({
            "id":      ar.account_id,
            "name":    ar.account_name,
            "score":   ar.risk_score,
            "critical":ar.critical_count,
            "high":    ar.high_count,
            "savings": round(ar.monthly_savings, 2),
            "status":  ar.status,
        })

    ai = result.ai_analysis or {}
    delta = result.delta or {}
    manifest = result.manifest

    sev_counts = {s.value: 0 for s in Severity}
    for f in result.active_findings:
        sev_counts[f.severity.value] += 1

    total_savings = round(result.total_monthly_savings, 2)
    run_date = datetime.now(timezone.utc).strftime("%B %d, %Y %H:%M UTC")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CloudAudit Pro — {company_name} — {run_date}</title>
<style>
:root {{
  --bg: #050912; --surface: #0f172a; --surface2: #1e293b; --border: #1e293b;
  --text: #e2e8f0; --muted: #64748b; --dim: #94a3b8;
  --critical: #ef4444; --high: #f97316; --medium: #f59e0b;
  --low: #3b82f6; --info: #6b7280; --green: #22c55e;
  --purple: #a855f7; --cyan: #06b6d4;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); font-size: 13px; }}
a {{ color: var(--cyan); text-decoration: none; }}

/* ── HEADER ──────────────────────────────────────────────────────────────── */
.header {{ background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
           padding: 20px 28px; border-bottom: 1px solid var(--border); display: flex;
           align-items: center; justify-content: space-between; }}
.header h1 {{ font-size: 18px; font-weight: 800; }}
.header p {{ color: var(--muted); font-size: 11px; margin-top: 2px; }}
.run-meta {{ text-align: right; font-size: 11px; color: var(--muted); }}

/* ── NAV ─────────────────────────────────────────────────────────────────── */
.nav {{ display: flex; gap: 2px; padding: 10px 16px 0; background: #0a0f1e;
        border-bottom: 1px solid var(--border); overflow-x: auto; }}
.tab {{ padding: 8px 16px; font-size: 11px; font-weight: 700; cursor: pointer;
        border-radius: 6px 6px 0 0; white-space: nowrap; color: var(--muted);
        background: var(--surface); border: 1px solid var(--border); border-bottom: none;
        transition: all 0.15s; }}
.tab.active {{ background: var(--surface2); color: #60a5fa; border-color: #3b82f640; }}

/* ── CONTENT ─────────────────────────────────────────────────────────────── */
.page {{ display: none; padding: 20px 24px; }}
.page.active {{ display: block; }}

/* ── DASHBOARD METRICS ───────────────────────────────────────────────────── */
.metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 20px; }}
.metric {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
           padding: 14px 16px; }}
.metric-val {{ font-size: 28px; font-weight: 800; line-height: 1; }}
.metric-label {{ font-size: 10px; color: var(--muted); text-transform: uppercase;
                 letter-spacing: 0.08em; margin-top: 4px; }}
.metric-sub {{ font-size: 11px; color: var(--dim); margin-top: 2px; }}

/* ── RISK SCORE RING ─────────────────────────────────────────────────────── */
.risk-ring {{ width: 80px; height: 80px; position: relative; display: flex;
              align-items: center; justify-content: center; }}
.risk-ring svg {{ position: absolute; top: 0; left: 0; transform: rotate(-90deg); }}
.risk-ring-val {{ font-size: 22px; font-weight: 800; position: relative; }}

/* ── CARDS ───────────────────────────────────────────────────────────────── */
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
.card-title {{ font-size: 11px; font-weight: 700; text-transform: uppercase;
               letter-spacing: 0.08em; color: var(--muted); margin-bottom: 10px; }}
.grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 12px; }}
.grid3 {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; margin-bottom: 12px; }}

/* ── SEVERITY BADGES ─────────────────────────────────────────────────────── */
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 10px; font-weight: 700; }}
.badge-CRITICAL {{ background: #ef444420; color: var(--critical); border: 1px solid #ef444440; }}
.badge-HIGH {{ background: #f9731620; color: var(--high); border: 1px solid #f9731640; }}
.badge-MEDIUM {{ background: #f59e0b20; color: var(--medium); border: 1px solid #f59e0b40; }}
.badge-LOW {{ background: #3b82f620; color: var(--low); border: 1px solid #3b82f640; }}
.badge-INFO {{ background: #6b728020; color: var(--info); border: 1px solid #6b728040; }}
.badge-NEW {{ background: #ef444415; color: #f87171; border: 1px solid #ef444425; }}
.badge-PERSISTENT {{ background: #f59e0b15; color: #fbbf24; border: 1px solid #f59e0b25; }}
.badge-RESOLVED {{ background: #22c55e15; color: #4ade80; border: 1px solid #22c55e25; }}

/* ── FILTERS ─────────────────────────────────────────────────────────────── */
.filter-bar {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; align-items: center; }}
.filter-select {{ background: var(--surface2); border: 1px solid var(--border); color: var(--dim);
                  padding: 6px 10px; border-radius: 6px; font-size: 11px; cursor: pointer; }}
.filter-input {{ background: var(--surface2); border: 1px solid var(--border); color: var(--text);
                 padding: 6px 10px; border-radius: 6px; font-size: 11px; flex: 1; min-width: 160px; }}
.filter-btn {{ background: #3b82f620; border: 1px solid #3b82f640; color: #60a5fa;
               padding: 6px 12px; border-radius: 6px; font-size: 11px; cursor: pointer;
               font-weight: 600; }}

/* ── FINDINGS TABLE ──────────────────────────────────────────────────────── */
.findings-table {{ width: 100%; border-collapse: collapse; font-size: 11px; }}
.findings-table th {{ text-align: left; padding: 8px 10px; background: var(--surface2);
                      color: var(--muted); font-weight: 600; text-transform: uppercase;
                      font-size: 10px; letter-spacing: 0.05em; position: sticky; top: 0; }}
.findings-table td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
.findings-table tr:hover td {{ background: #0f172a; cursor: pointer; }}
.findings-table .suppressed td {{ opacity: 0.4; }}

/* ── FINDING DETAIL ──────────────────────────────────────────────────────── */
.finding-detail {{ display: none; background: #0a0f1e; border-top: 1px solid var(--border);
                   padding: 14px; }}
.finding-detail.open {{ display: block; }}
.detail-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
.fix-block {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 6px;
              padding: 10px; margin-top: 8px; }}
.fix-title {{ font-size: 10px; font-weight: 700; color: var(--muted); text-transform: uppercase;
              letter-spacing: 0.06em; margin-bottom: 6px; }}
.fix-code {{ background: #020814; border: 1px solid #1e293b; border-radius: 4px;
             padding: 8px; font-family: 'Courier New', monospace; font-size: 11px;
             color: #86efac; white-space: pre-wrap; word-break: break-all; position: relative; }}
.copy-btn {{ position: absolute; top: 6px; right: 6px; background: #3b82f620;
             border: 1px solid #3b82f640; color: #60a5fa; padding: 2px 8px;
             border-radius: 4px; font-size: 10px; cursor: pointer; }}
.copy-btn:hover {{ background: #3b82f640; }}

/* ── AI PANEL ────────────────────────────────────────────────────────────── */
.ai-panel {{ background: linear-gradient(135deg, #1e1b4b20 0%, #312e8120 100%);
             border: 1px solid #7c3aed30; border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
.ai-label {{ font-size: 10px; font-weight: 700; text-transform: uppercase;
             letter-spacing: 0.08em; color: #c084fc; margin-bottom: 8px; }}
.ai-summary {{ color: var(--dim); line-height: 1.7; font-size: 12px; }}
.top10-item {{ display: flex; gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--border); }}
.top10-rank {{ width: 24px; height: 24px; border-radius: 50%; background: var(--surface2);
               display: flex; align-items: center; justify-content: center; font-size: 11px;
               font-weight: 800; flex-shrink: 0; color: #60a5fa; }}
.top10-body {{ flex: 1; }}
.top10-title {{ font-weight: 600; font-size: 12px; margin-bottom: 2px; }}
.top10-why {{ color: var(--muted); font-size: 11px; }}
.top10-meta {{ display: flex; gap: 6px; margin-top: 4px; }}

/* ── ACCOUNT CARDS ───────────────────────────────────────────────────────── */
.account-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 12px; }}
.account-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
                 padding: 14px; }}
.account-name {{ font-weight: 700; font-size: 13px; margin-bottom: 2px; }}
.account-id {{ color: var(--muted); font-size: 10px; margin-bottom: 10px; }}
.account-stats {{ display: flex; gap: 8px; flex-wrap: wrap; }}

/* ── DELTA BAR ───────────────────────────────────────────────────────────── */
.delta-bar {{ display: flex; gap: 12px; background: var(--surface); border: 1px solid var(--border);
              border-radius: 8px; padding: 10px 14px; margin-bottom: 12px; }}
.delta-item {{ font-size: 11px; }}
.delta-new {{ color: #f87171; font-weight: 700; }}
.delta-persistent {{ color: #fbbf24; font-weight: 700; }}
.delta-resolved {{ color: #4ade80; font-weight: 700; }}

/* ── UTILS ───────────────────────────────────────────────────────────────── */
.savings-highlight {{ color: #4ade80; font-weight: 700; }}
.tag {{ display: inline-block; background: var(--surface2); border: 1px solid var(--border);
        border-radius: 4px; padding: 1px 6px; font-size: 10px; color: var(--dim); margin: 1px; }}
.empty-state {{ text-align: center; padding: 40px; color: var(--muted); }}
.score-bar {{ display: flex; align-items: center; gap: 8px; }}
.score-track {{ flex: 1; height: 6px; background: var(--surface2); border-radius: 3px; overflow: hidden; }}
.score-fill {{ height: 100%; border-radius: 3px; }}
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>☁️ CloudAudit Pro</h1>
    <p>{company_name} · Run ID: {manifest.run_id} · {run_date}</p>
  </div>
  <div class="run-meta">
    <div>Trigger: {manifest.trigger}</div>
    <div>Accounts: {len(result.account_results)}</div>
    <div>Version: {manifest.tool_version}</div>
  </div>
</div>

<div class="nav">
  <div class="tab active" onclick="showPage('dashboard',this)">📊 Dashboard</div>
  <div class="tab" onclick="showPage('findings',this)">🔍 All Findings</div>
  <div class="tab" onclick="showPage('security',this)">🔐 Security</div>
  <div class="tab" onclick="showPage('cost',this)">💰 Cost</div>
  <div class="tab" onclick="showPage('health',this)">🩺 Health</div>
  <div class="tab" onclick="showPage('accounts',this)">🏢 Accounts</div>
  {"<div class='tab' onclick=\"showPage('ai',this)\">🤖 AI Insights</div>" if ai else ""}
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- DASHBOARD PAGE                                                     -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page active" id="page-dashboard">

  {"<!-- Delta bar -->" + f"""
  <div class="delta-bar">
    <span>vs prior run ({delta.get('prior_run','N/A')}):</span>
    <span class="delta-new">🔴 {delta.get('new',0)} NEW</span>
    <span class="delta-persistent">🟡 {delta.get('persistent',0)} PERSISTENT</span>
    <span class="delta-resolved">🟢 {delta.get('resolved',0)} RESOLVED</span>
  </div>""" if delta else ""}

  <div class="metrics">
    <div class="metric">
      <div class="metric-val" style="color:{_risk_color(result.org_risk_score)}">{result.org_risk_score}</div>
      <div class="metric-label">Org Risk Score</div>
      <div class="metric-sub">out of 100</div>
    </div>
    <div class="metric">
      <div class="metric-val" style="color:var(--critical)">{sev_counts.get('CRITICAL',0)}</div>
      <div class="metric-label">Critical Findings</div>
      <div class="metric-sub">{sev_counts.get('HIGH',0)} High</div>
    </div>
    <div class="metric">
      <div class="metric-val" style="color:var(--green)">${total_savings:,.0f}</div>
      <div class="metric-label">Monthly Savings</div>
      <div class="metric-sub">Recoverable / mo</div>
    </div>
    <div class="metric">
      <div class="metric-val">{len(result.active_findings)}</div>
      <div class="metric-label">Active Findings</div>
      <div class="metric-sub">{sev_counts.get('MEDIUM',0)} Medium</div>
    </div>
    <div class="metric">
      <div class="metric-val">{len(result.account_results)}</div>
      <div class="metric-label">Accounts Scanned</div>
      <div class="metric-sub">{manifest.run_id[:8]}</div>
    </div>
    <div class="metric">
      <div class="metric-val" style="color:var(--green)">${total_savings * 12:,.0f}</div>
      <div class="metric-label">Annual Opportunity</div>
      <div class="metric-sub">Projected savings</div>
    </div>
  </div>

  {"<!-- AI Executive Summary -->" + f"""
  <div class="ai-panel">
    <div class="ai-label">🤖 AI Executive Summary</div>
    <div class="ai-summary">{ai.get('executive_summary','No AI analysis available.')}</div>
    <div style="margin-top:10px;color:var(--muted);font-size:11px;">
      Risk Level: <strong style="color:{_risk_color(ai.get('org_risk_score',0))}">{ai.get('risk_level','—')}</strong> &nbsp;|&nbsp;
      Savings Range: <strong class="savings-highlight">${ai.get('monthly_savings_low',0):,.0f}–${ai.get('monthly_savings_high',0):,.0f}/mo</strong>
    </div>
  </div>""" if ai and ai.get('executive_summary') else ""}

  <div class="grid2">
    <div class="card">
      <div class="card-title">Findings by Severity</div>
      {"".join(f'<div style="display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--border)"><span class="badge badge-{sev}">{sev}</span><div class="score-bar" style="flex:1"><div class="score-track"><div class="score-fill" style="width:{(cnt/max(len(result.active_findings),1))*100:.0f}%;background:{_sev_color(sev)}"></div></div></div><strong style="color:{_sev_color(sev)}">{cnt}</strong></div>' for sev,cnt in sev_counts.items() if cnt > 0)}
    </div>
    <div class="card">
      <div class="card-title">Quick Wins (< 30 min each)</div>
      {"".join(f'<div style="padding:5px 0;border-bottom:1px solid var(--border);color:var(--dim);font-size:11px;">✅ {qw}</div>' for qw in (ai.get('quick_wins',[]) or ['Run cloudaudit scan --module cost to see quick cost wins'])[:5]) if ai else '<div class="empty-state">Enable AI for quick win recommendations</div>'}
    </div>
  </div>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- FINDINGS PAGE                                                      -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-findings">
  <div class="filter-bar">
    <input class="filter-input" type="text" placeholder="Search findings..." id="search-input" oninput="filterFindings()">
    <select class="filter-select" id="filter-severity" onchange="filterFindings()">
      <option value="">All Severities</option>
      <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option>
    </select>
    <select class="filter-select" id="filter-module" onchange="filterFindings()">
      <option value="">All Modules</option>
      <option>security</option><option>cost</option><option>access</option>
      <option>health</option><option>network</option><option>data_protection</option>
    </select>
    <select class="filter-select" id="filter-account" onchange="filterFindings()">
      <option value="">All Accounts</option>
      {"".join(f'<option>{ar.account_name}</option>' for ar in result.account_results)}
    </select>
    <select class="filter-select" id="filter-status" onchange="filterFindings()">
      <option value="">All Statuses</option>
      <option>NEW</option><option>PERSISTENT</option><option>RESOLVED</option>
    </select>
    <button class="filter-btn" onclick="clearFilters()">Clear</button>
    <span id="findings-count" style="color:var(--muted);font-size:11px;"></span>
  </div>

  <table class="findings-table" id="findings-table">
    <thead>
      <tr>
        <th>Severity</th><th>Status</th><th>Finding</th>
        <th>Account</th><th>Region</th><th>Module</th>
        <th>Savings/mo</th><th>Effort</th>
      </tr>
    </thead>
    <tbody id="findings-tbody"></tbody>
  </table>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- SECURITY PAGE                                                      -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-security">
  <div class="card">
    <div class="card-title">🔐 Security Findings</div>
    <div id="security-findings-container"></div>
  </div>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- COST PAGE                                                          -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-cost">
  <div class="metrics">
    <div class="metric">
      <div class="metric-val" style="color:var(--green)">${total_savings:,.0f}</div>
      <div class="metric-label">Monthly Recoverable</div>
    </div>
    <div class="metric">
      <div class="metric-val" style="color:var(--green)">${total_savings * 12:,.0f}</div>
      <div class="metric-label">Annual Opportunity</div>
    </div>
  </div>
  <div class="card">
    <div class="card-title">💰 Cost Optimization Findings</div>
    <div id="cost-findings-container"></div>
  </div>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- HEALTH PAGE                                                        -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-health">
  <div class="card">
    <div class="card-title">🩺 Health & EOL Findings</div>
    <div id="health-findings-container"></div>
  </div>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- ACCOUNTS PAGE                                                      -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-accounts">
  <div class="account-grid" id="accounts-grid"></div>
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- AI INSIGHTS PAGE                                                   -->
<!-- ═══════════════════════════════════════════════════════════════════ -->
<div class="page" id="page-ai">
  <div id="ai-content"></div>
</div>

<script>
const FINDINGS = {json.dumps(findings_data)};
const ACCOUNTS = {json.dumps(account_data)};
const AI = {json.dumps(ai or {})};

// ── NAVIGATION ───────────────────────────────────────────────────────────────
function showPage(id, tab) {{
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('page-' + id).classList.add('active');
  tab.classList.add('active');
}}

// ── FINDINGS TABLE ────────────────────────────────────────────────────────────
function renderFindings(findings) {{
  const tbody = document.getElementById('findings-tbody');
  tbody.innerHTML = '';
  findings.forEach(f => {{
    const savingsStr = f.cost_impact < 0
      ? `<span class="savings-highlight">${{Math.abs(f.cost_impact).toFixed(0)}}/mo</span>`
      : '—';
    const tr = document.createElement('tr');
    if (f.suppressed) tr.className = 'suppressed';
    tr.innerHTML = `
      <td><span class="badge badge-${{f.severity}}">${{f.severity}}</span></td>
      <td><span class="badge badge-${{f.status}}">${{f.status}}</span></td>
      <td><strong>${{f.title}}</strong><br><span style="color:var(--muted)">${{f.resource}}</span></td>
      <td>${{f.account}}</td>
      <td>${{f.region}}</td>
      <td><span class="tag">${{f.module}}</span></td>
      <td>${{savingsStr}}</td>
      <td><span class="tag">${{f.effort}}</span></td>`;
    tr.onclick = () => toggleDetail(f, tr);
    tbody.appendChild(tr);
  }});
  document.getElementById('findings-count').textContent = `${{findings.length}} findings`;
}}

function toggleDetail(f, tr) {{
  const existing = tr.nextElementSibling;
  if (existing && existing.classList.contains('finding-detail')) {{
    existing.classList.toggle('open');
    return;
  }}
  const detail = document.createElement('tr');
  const tdSpan = document.createElement('td');
  tdSpan.colSpan = 8;
  tdSpan.className = 'finding-detail open';
  const controlsHtml = (f.controls||[]).map(c => `<span class="tag">${{c}}</span>`).join('');
  const cliHtml = f.cli_fix ? `
    <div class="fix-block">
      <div class="fix-title">🖥 AWS CLI</div>
      <div class="fix-code" id="cli-${{f.id}}">${{escHtml(f.cli_fix)}}<button class="copy-btn" onclick="copyCode('cli-${{f.id}}')">Copy</button></div>
    </div>` : '';
  const tfHtml = f.tf_fix ? `
    <div class="fix-block">
      <div class="fix-title">🏗 Terraform</div>
      <div class="fix-code" id="tf-${{f.id}}">${{escHtml(f.tf_fix)}}<button class="copy-btn" onclick="copyCode('tf-${{f.id}}')">Copy</button></div>
    </div>` : '';
  const consoleHtml = f.console_fix ? `
    <div class="fix-block">
      <div class="fix-title">🌐 Console Steps</div>
      <div class="fix-code">${{escHtml(f.console_fix)}}</div>
    </div>` : '';
  tdSpan.innerHTML = `
    <div style="padding:4px 0 8px;color:var(--dim);line-height:1.7">${{f.description}}</div>
    <div style="margin-bottom:8px;font-size:11px;color:var(--muted)">
      ARN: ${{f.resource_arn || '—'}} &nbsp;|&nbsp; First seen: ${{f.first_seen}} &nbsp;|&nbsp; 
      Pillar: ${{f.pillar}}
    </div>
    <div style="margin-bottom:8px">${{controlsHtml}}</div>
    <div style="font-weight:700;font-size:11px;color:var(--muted);margin-bottom:6px">REMEDIATION RUNBOOK</div>
    ${{cliHtml}}${{tfHtml}}${{consoleHtml}}`;
  detail.appendChild(tdSpan);
  tr.parentNode.insertBefore(detail, tr.nextSibling);
}}

function copyCode(elemId) {{
  const el = document.getElementById(elemId);
  const text = el.innerText.replace(/Copy$/, '').trim();
  navigator.clipboard.writeText(text).then(() => {{
    const btn = el.querySelector('.copy-btn');
    btn.textContent = '✓ Copied';
    setTimeout(() => btn.textContent = 'Copy', 2000);
  }});
}}

function escHtml(str) {{
  return (str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}

// ── FILTERING ─────────────────────────────────────────────────────────────────
function filterFindings() {{
  const search = document.getElementById('search-input').value.toLowerCase();
  const sev    = document.getElementById('filter-severity').value;
  const mod    = document.getElementById('filter-module').value;
  const acc    = document.getElementById('filter-account').value;
  const status = document.getElementById('filter-status').value;
  const filtered = FINDINGS.filter(f =>
    (!sev    || f.severity === sev) &&
    (!mod    || f.module === mod) &&
    (!acc    || f.account === acc) &&
    (!status || f.status === status) &&
    (!search || f.title.toLowerCase().includes(search) ||
                f.resource.toLowerCase().includes(search) ||
                f.description.toLowerCase().includes(search))
  );
  renderFindings(filtered);
}}

function clearFilters() {{
  ['filter-severity','filter-module','filter-account','filter-status'].forEach(id => {{
    document.getElementById(id).value = '';
  }});
  document.getElementById('search-input').value = '';
  filterFindings();
}}

// ── MODULE-SPECIFIC TABLES ────────────────────────────────────────────────────
function renderModuleFindings(containerId, module) {{
  const container = document.getElementById(containerId);
  const filtered  = FINDINGS.filter(f => f.module === module && !f.suppressed);
  if (!filtered.length) {{
    container.innerHTML = '<div class="empty-state">No findings in this module ✓</div>';
    return;
  }}
  filtered.sort((a,b) => (b.severity==='CRITICAL'?5:b.severity==='HIGH'?4:b.severity==='MEDIUM'?3:b.severity==='LOW'?2:1) -
                          (a.severity==='CRITICAL'?5:a.severity==='HIGH'?4:a.severity==='MEDIUM'?3:a.severity==='LOW'?2:1));
  container.innerHTML = filtered.map(f => `
    <div style="padding:10px 0;border-bottom:1px solid var(--border);cursor:pointer" onclick="showFindingDetail('${{f.id}}')">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
        <span class="badge badge-${{f.severity}}">${{f.severity}}</span>
        <span class="badge badge-${{f.status}}">${{f.status}}</span>
        <strong>${{f.title}}</strong>
        ${{f.cost_impact < 0 ? `<span class="savings-highlight" style="margin-left:auto">-$$${{Math.abs(f.cost_impact).toFixed(0)}}/mo</span>` : ''}}
      </div>
      <div style="color:var(--muted);font-size:11px;padding-left:4px">
        ${{f.account}} / ${{f.region}} / ${{f.resource}}
      </div>
    </div>`).join('');
}}

// ── ACCOUNTS ──────────────────────────────────────────────────────────────────
function renderAccounts() {{
  const grid = document.getElementById('accounts-grid');
  grid.innerHTML = ACCOUNTS.map(a => {{
    const color = a.score >= 75 ? 'var(--critical)' : a.score >= 50 ? 'var(--high)' :
                  a.score >= 25 ? 'var(--medium)' : 'var(--green)';
    return `
      <div class="account-card">
        <div style="display:flex;justify-content:space-between;align-items:flex-start">
          <div>
            <div class="account-name">${{a.name}}</div>
            <div class="account-id">${{a.id}}</div>
          </div>
          <div style="font-size:24px;font-weight:800;color:${{color}}">${{a.score}}</div>
        </div>
        <div class="account-stats">
          <span class="badge badge-CRITICAL">${{a.critical}} Critical</span>
          <span class="badge badge-HIGH">${{a.high}} High</span>
          <span class="savings-highlight" style="font-size:11px;font-weight:700">$$${{a.savings.toFixed(0)}}/mo waste</span>
        </div>
        <div style="margin-top:8px">
          <div class="score-bar">
            <span style="font-size:10px;color:var(--muted);width:50px">Risk</span>
            <div class="score-track">
              <div class="score-fill" style="width:${{a.score}}%;background:${{color}}"></div>
            </div>
          </div>
        </div>
      </div>`;
  }}).join('');
}}

// ── AI PAGE ───────────────────────────────────────────────────────────────────
function renderAI() {{
  const container = document.getElementById('ai-content');
  if (!AI || !AI.executive_summary) {{
    container.innerHTML = '<div class="empty-state">AI analysis was not run. Use --ai flag to enable.</div>';
    return;
  }}
  const top10Html = (AI.top10_actions||[]).map(a => `
    <div class="top10-item">
      <div class="top10-rank">${{a.rank}}</div>
      <div class="top10-body">
        <div class="top10-title">${{a.title}}</div>
        <div class="top10-why">${{a.why}}</div>
        <div class="top10-meta">
          <span class="tag">Effort: ${{a.effort}}</span>
          <span class="tag">Impact: ${{a.impact}}</span>
          ${{a.estimated_savings > 0 ? `<span class="savings-highlight" style="font-size:11px">-$$${{a.estimated_savings.toFixed(0)}}/mo</span>` : ''}}
        </div>
      </div>
    </div>`).join('');

  container.innerHTML = `
    <div class="ai-panel">
      <div class="ai-label">🤖 AI Executive Summary</div>
      <div class="ai-summary">${{AI.executive_summary}}</div>
    </div>
    <div class="grid2" style="margin-bottom:12px">
      <div class="card">
        <div class="card-title">Security Risk</div>
        <div style="color:var(--dim);font-size:12px;line-height:1.7">${{AI.security_risk_summary||'—'}}</div>
      </div>
      <div class="card">
        <div class="card-title">Cost Opportunity</div>
        <div style="color:var(--dim);font-size:12px;line-height:1.7">${{AI.cost_opportunity_summary||'—'}}</div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">🎯 Top 10 Priority Actions</div>
      ${{top10Html}}
    </div>
    <div class="grid2">
      <div class="card">
        <div class="card-title">⚡ Quick Wins (< 30 min)</div>
        ${{(AI.quick_wins||[]).map(qw => `<div style="padding:5px 0;border-bottom:1px solid var(--border);color:var(--dim);font-size:11px">✅ ${{qw}}</div>`).join('')}}
      </div>
      <div class="card">
        <div class="card-title">🗺 Strategic Recommendations</div>
        ${{(AI.strategic_recommendations||[]).map(sr => `<div style="padding:5px 0;border-bottom:1px solid var(--border);color:var(--dim);font-size:11px">→ ${{sr}}</div>`).join('')}}
      </div>
    </div>`;
}}

function showFindingDetail(id) {{
  // Switch to findings page and highlight
  showPage('findings', document.querySelectorAll('.tab')[1]);
  document.getElementById('search-input').value = id;
  filterFindings();
}}

// ── INIT ───────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {{
  renderFindings(FINDINGS.filter(f => !f.suppressed));
  renderModuleFindings('security-findings-container', 'security');
  renderModuleFindings('cost-findings-container', 'cost');
  renderModuleFindings('health-findings-container', 'health');
  renderAccounts();
  renderAI();
}});
</script>
</body>
</html>"""

    Path(output_path).write_text(html, encoding="utf-8")
    return output_path


def _risk_color(score: int) -> str:
    if score >= 75: return "#ef4444"
    if score >= 50: return "#f97316"
    if score >= 25: return "#f59e0b"
    return "#22c55e"


def _sev_color(sev: str) -> str:
    return {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#f59e0b",
            "LOW": "#3b82f6", "INFO": "#6b7280"}.get(sev, "#6b7280")
