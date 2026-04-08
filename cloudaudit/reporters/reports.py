"""
CloudAudit Pro — SARIF & PDF Reporters
SARIF: Machine-readable findings for Security Hub / GitHub Code Scanning.
PDF: 2-page executive summary via WeasyPrint.
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path

from cloudaudit.models import OrgScanResult, Severity


# ═══════════════════════════════════════════════════════════════════════════════
# SARIF REPORTER
# ═══════════════════════════════════════════════════════════════════════════════

SARIF_SEVERITY_MAP = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
    "INFO":     "none",
}

ASFF_SEVERITY_MAP = {
    "CRITICAL": {"Label": "CRITICAL", "Normalized": 90},
    "HIGH":     {"Label": "HIGH",     "Normalized": 70},
    "MEDIUM":   {"Label": "MEDIUM",   "Normalized": 40},
    "LOW":      {"Label": "LOW",      "Normalized": 10},
    "INFO":     {"Label": "INFORMATIONAL", "Normalized": 0},
}


def generate_sarif(result: OrgScanResult, output_path: str) -> str:
    """Generate SARIF 2.1.0 format (compatible with GitHub Code Scanning and Security Hub)."""
    rules = {}
    for f in result.active_findings:
        if f.check_id not in rules:
            rules[f.check_id] = {
                "id":               f.check_id,
                "name":             f.check_id,
                "shortDescription": {"text": f.title},
                "fullDescription":  {"text": f.description[:1024]},
                "defaultConfiguration": {
                    "level": SARIF_SEVERITY_MAP.get(f.severity.value, "warning")
                },
                "properties": {
                    "tags":           f.compliance_controls,
                    "precision":      "high",
                    "security-severity": _sarif_security_score(f.severity),
                },
                "helpUri": f"https://docs.cloudaudit.io/checks/{f.check_id.lower()}",
            }

    sarif_results = []
    for f in result.active_findings:
        sarif_results.append({
            "ruleId":  f.check_id,
            "level":   SARIF_SEVERITY_MAP.get(f.severity.value, "warning"),
            "message": {
                "text": f"{f.description}\n\nRemediation: {f.remediation.cli or f.remediation.console or 'See documentation.'}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f"aws://{f.account_id}/{f.region}/{f.resource_type}/{f.resource_id}",
                    }
                },
                "logicalLocations": [{
                    "name":              f.resource_id,
                    "fullyQualifiedName": f.resource_arn,
                    "kind": "resource",
                }]
            }],
            "properties": {
                "account":      f.account_name,
                "account_id":   f.account_id,
                "region":       f.region,
                "module":       f.module.value,
                "status":       f.status.value,
                "finding_id":   f.finding_id,
                "cost_impact":  f.monthly_cost_impact,
                "controls":     f.compliance_controls,
            },
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name":            "CloudAudit Pro",
                    "version":         result.manifest.tool_version,
                    "informationUri":  "https://github.com/crescix/cloudaudit-pro",
                    "rules":           list(rules.values()),
                }
            },
            "results": sarif_results,
            "properties": {
                "runId":       result.manifest.run_id,
                "scanDate":    result.manifest.scan_start,
                "accounts":    [ar.account_id for ar in result.account_results],
                "orgRiskScore": result.org_risk_score,
            }
        }]
    }

    Path(output_path).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return output_path


def generate_asff(result: OrgScanResult, output_path: str) -> str:
    """Generate AWS Security Finding Format (ASFF) for Security Hub ingestion."""
    findings = []
    account_id  = result.manifest.scope_accounts[0] if result.manifest.scope_accounts else "000000000000"
    region      = "us-east-1"
    product_arn = f"arn:aws:securityhub:{region}:{account_id}:product/{account_id}/default"

    for f in result.active_findings[:100]:  # Security Hub has limits
        findings.append({
            "SchemaVersion":     "2018-10-08",
            "Id":                f"{f.account_id}/{f.region}/{f.finding_id}",
            "ProductArn":        product_arn,
            "GeneratorId":       f"cloudaudit-pro/{f.check_id}",
            "AwsAccountId":      f.account_id,
            "Types":             [f"Software and Configuration Checks/AWS Security Best Practices/{f.module.value}"],
            "CreatedAt":         f.first_seen or datetime.now(timezone.utc).isoformat(),
            "UpdatedAt":         f.last_seen or datetime.now(timezone.utc).isoformat(),
            "Severity":          ASFF_SEVERITY_MAP.get(f.severity.value, {"Label": "INFORMATIONAL", "Normalized": 0}),
            "Title":             f.title[:256],
            "Description":       f.description[:1024],
            "Resources": [{
                "Type": f.resource_type,
                "Id":   f.resource_arn or f"arn:aws::{f.account_id}:{f.region}:{f.resource_id}",
                "Partition": "aws",
                "Region":    f.region,
            }],
            "Compliance": {
                "Status": "FAILED",
                "RelatedRequirements": f.compliance_controls,
            },
            "Remediation": {
                "Recommendation": {
                    "Text": (f.remediation.cli or f.remediation.console or "See documentation.")[:512],
                }
            },
            "RecordState": "ACTIVE",
            "WorkflowState": "NEW" if f.status.value == "NEW" else "NOTIFIED",
        })

    Path(output_path).write_text(json.dumps({"Findings": findings}, indent=2), encoding="utf-8")
    return output_path


def _sarif_security_score(severity: Severity) -> str:
    return {"CRITICAL": "9.8", "HIGH": "7.5", "MEDIUM": "4.0",
            "LOW": "1.5", "INFO": "0.0"}.get(severity.value, "0.0")


# ═══════════════════════════════════════════════════════════════════════════════
# PDF REPORTER (Executive — 2 pages via WeasyPrint)
# ═══════════════════════════════════════════════════════════════════════════════

def generate_pdf(result: OrgScanResult, output_path: str, company_name: str = "My Organization") -> str:
    """
    Generate a 2-page executive PDF:
    Page 1: Risk score, key metrics, top 5 findings, savings
    Page 2: Per-account risk, compliance scores, AI narrative
    """
    ai         = result.ai_analysis or {}
    run_date   = datetime.now(timezone.utc).strftime("%B %d, %Y")
    sev_counts = {s.value: 0 for s in Severity}
    for f in result.active_findings:
        sev_counts[f.severity.value] += 1

    top_findings = sorted(result.active_findings,
                          key=lambda f: (-f.severity.weight, f.monthly_cost_impact))[:8]

    account_rows = "".join(
        f"""<tr>
          <td>{ar.account_name}</td>
          <td>{ar.account_id}</td>
          <td style="color:{'#ef4444' if ar.risk_score>=75 else '#f97316' if ar.risk_score>=50 else '#22c55e'};font-weight:bold">{ar.risk_score}</td>
          <td style="color:#ef4444;font-weight:bold">{ar.critical_count}</td>
          <td style="color:#22c55e;font-weight:bold">${ar.monthly_savings:,.0f}</td>
        </tr>"""
        for ar in sorted(result.account_results, key=lambda a: -a.risk_score)
    )

    finding_rows = "".join(
        f"""<tr>
          <td><span class="badge-{f.severity.value}">{f.severity.value}</span></td>
          <td>{f.title[:70]}</td>
          <td>{f.account_name}</td>
          <td>{'<span class="savings">-$' + str(abs(round(f.monthly_cost_impact))) + '/mo</span>' if f.monthly_cost_impact < 0 else '—'}</td>
        </tr>"""
        for f in top_findings
    )

    html = f"""<!DOCTYPE html>
<html>
<head>
<style>
  @page {{ size: A4 landscape; margin: 1.5cm; }}
  body {{ font-family: 'Helvetica Neue', Arial, sans-serif; font-size: 10pt;
          color: #1e293b; background: white; margin: 0; }}
  .page-break {{ page-break-after: always; }}
  h1 {{ font-size: 22pt; color: #0f172a; margin: 0; }}
  h2 {{ font-size: 13pt; color: #334155; margin: 0 0 8px 0; border-bottom: 2px solid #3b82f6; padding-bottom: 4px; }}
  h3 {{ font-size: 10pt; color: #64748b; margin: 0 0 6px 0; text-transform: uppercase; letter-spacing: 0.05em; }}

  .header {{ background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
             color: white; padding: 18px 24px; border-radius: 8px; margin-bottom: 16px;
             display: flex; justify-content: space-between; align-items: center; }}
  .header-meta {{ font-size: 9pt; color: #94a3b8; text-align: right; }}

  .metrics {{ display: flex; gap: 12px; margin-bottom: 16px; }}
  .metric {{ flex: 1; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
             padding: 12px; text-align: center; }}
  .metric-val {{ font-size: 24pt; font-weight: 800; line-height: 1; }}
  .metric-label {{ font-size: 8pt; color: #64748b; text-transform: uppercase;
                   letter-spacing: 0.05em; margin-top: 2px; }}

  .grid2 {{ display: flex; gap: 14px; margin-bottom: 14px; }}
  .card {{ flex: 1; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
           padding: 12px; }}

  table {{ width: 100%; border-collapse: collapse; font-size: 9pt; }}
  th {{ background: #1e293b; color: #e2e8f0; padding: 7px 8px; text-align: left;
        font-size: 8pt; text-transform: uppercase; letter-spacing: 0.04em; }}
  td {{ padding: 6px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}

  .badge-CRITICAL {{ background: #fef2f2; color: #dc2626; border: 1px solid #fca5a5;
                    padding: 1px 6px; border-radius: 8px; font-size: 8pt; font-weight: bold; }}
  .badge-HIGH     {{ background: #fff7ed; color: #ea580c; border: 1px solid #fed7aa;
                    padding: 1px 6px; border-radius: 8px; font-size: 8pt; font-weight: bold; }}
  .badge-MEDIUM   {{ background: #fffbeb; color: #d97706; border: 1px solid #fde68a;
                    padding: 1px 6px; border-radius: 8px; font-size: 8pt; font-weight: bold; }}
  .badge-LOW      {{ background: #eff6ff; color: #2563eb; border: 1px solid #bfdbfe;
                    padding: 1px 6px; border-radius: 8px; font-size: 8pt; font-weight: bold; }}

  .savings {{ color: #16a34a; font-weight: bold; }}
  .risk-critical {{ color: #dc2626; font-weight: bold; }}
  .risk-high {{ color: #ea580c; font-weight: bold; }}
  .risk-ok   {{ color: #16a34a; font-weight: bold; }}

  .executive-summary {{ background: #f0f9ff; border-left: 4px solid #3b82f6; padding: 12px 14px;
                        border-radius: 0 8px 8px 0; font-size: 10pt; line-height: 1.7;
                        color: #0f172a; margin-bottom: 14px; }}

  .footer {{ position: fixed; bottom: 0; left: 0; right: 0; text-align: center;
             font-size: 8pt; color: #94a3b8; border-top: 1px solid #e2e8f0;
             padding: 6px; background: white; }}
</style>
</head>
<body>

<!-- ═══════════════ PAGE 1 ═══════════════ -->
<div class="header">
  <div>
    <h1>☁ CloudAudit Pro</h1>
    <div style="color:#94a3b8;margin-top:4px;font-size:10pt">{company_name} — Executive Security & Cost Report</div>
  </div>
  <div class="header-meta">
    <div>{run_date}</div>
    <div>Run ID: {result.manifest.run_id[:12]}</div>
    <div>{len(result.account_results)} Accounts Audited</div>
  </div>
</div>

{f'<div class="executive-summary"><strong>AI Assessment:</strong> {ai.get("executive_summary","")}</div>' if ai.get("executive_summary") else ""}

<div class="metrics">
  <div class="metric">
    <div class="metric-val" style="color:{'#dc2626' if result.org_risk_score>=75 else '#ea580c' if result.org_risk_score>=50 else '#16a34a'}">{result.org_risk_score}</div>
    <div class="metric-label">Org Risk Score</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:#dc2626">{sev_counts.get('CRITICAL',0)}</div>
    <div class="metric-label">Critical Findings</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:#ea580c">{sev_counts.get('HIGH',0)}</div>
    <div class="metric-label">High Findings</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:#16a34a">${result.total_monthly_savings:,.0f}</div>
    <div class="metric-label">Monthly Savings</div>
  </div>
  <div class="metric">
    <div class="metric-val" style="color:#16a34a">${result.total_monthly_savings*12:,.0f}</div>
    <div class="metric-label">Annual Opportunity</div>
  </div>
</div>

<div class="grid2">
  <div class="card">
    <h2>Top Priority Findings</h2>
    <table>
      <tr><th>Sev</th><th>Finding</th><th>Account</th><th>Savings</th></tr>
      {finding_rows}
    </table>
  </div>
  <div class="card">
    <h2>Findings by Severity</h2>
    <table>
      <tr><th>Severity</th><th>Count</th><th>% of Total</th></tr>
      {"".join(f'<tr><td><span class="badge-{sev}">{sev}</span></td><td>{cnt}</td><td>{cnt/max(len(result.active_findings),1)*100:.1f}%</td></tr>' for sev,cnt in sev_counts.items() if cnt > 0)}
    </table>
  </div>
</div>

<div class="page-break"></div>

<!-- ═══════════════ PAGE 2 ═══════════════ -->
<div class="header">
  <div>
    <h1>Account Risk Analysis</h1>
    <div style="color:#94a3b8;margin-top:4px;font-size:10pt">{company_name} — Page 2 of 2</div>
  </div>
  <div class="header-meta">{run_date} · {len(result.account_results)} Accounts</div>
</div>

<div class="card" style="margin-bottom:14px">
  <h2>Per-Account Risk Summary</h2>
  <table>
    <tr><th>Account</th><th>ID</th><th>Risk Score</th><th>Critical</th><th>Monthly Waste</th></tr>
    {account_rows}
  </table>
</div>

{f"""<div class="card" style="margin-bottom:14px">
  <h2>AI Recommendations</h2>
  <h3>Security Risk</h3>
  <p style="margin:0 0 10px;line-height:1.6">{ai.get('security_risk_summary','')}</p>
  <h3>Cost Opportunity</h3>
  <p style="margin:0 0 10px;line-height:1.6">{ai.get('cost_opportunity_summary','')}</p>
  <h3>Quick Wins</h3>
  {"".join(f'<div style="padding:3px 0;color:#374151">✓ {qw}</div>' for qw in (ai.get('quick_wins') or [])[:5])}
</div>""" if ai else ""}

<div class="footer">
  CloudAudit Pro {result.manifest.tool_version} · {company_name} · {run_date} · Confidential
</div>

</body>
</html>"""

    try:
        from weasyprint import HTML
        HTML(string=html).write_pdf(output_path)
    except ImportError:
        # Fall back to saving HTML version if WeasyPrint unavailable
        html_fallback = output_path.replace(".pdf", "_executive.html")
        Path(html_fallback).write_text(html, encoding="utf-8")
        return html_fallback

    return output_path
