"""
CloudAudit Pro — Integration Layer
All optional, config-driven integrations:
- Slack webhook notifications
- SES email with PDF attachment
- S3 archival of all run artifacts
- AWS Security Hub ASFF push
- Jira ticket creation for CRITICAL/HIGH
"""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import structlog

from cloudaudit.models import OrgScanResult, Severity
from cloudaudit.config import (
    NotificationsConfig, S3ArchivalConfig, SecurityHubConfig, JiraConfig
)

log = structlog.get_logger()


# ═══════════════════════════════════════════════════════════════════════════════
# SLACK
# ═══════════════════════════════════════════════════════════════════════════════

def notify_slack(result: OrgScanResult, config: NotificationsConfig, html_url: str = "") -> bool:
    """Post scan summary to Slack webhook. Returns True on success."""
    if not config.slack_webhook_url:
        log.debug("slack_skipped", reason="no_webhook_url")
        return False

    try:
        import requests
    except ImportError:
        log.error("slack_failed", reason="requests_not_installed")
        return False

    risk_score  = result.org_risk_score
    risk_emoji  = "🔴" if risk_score >= 75 else "🟠" if risk_score >= 50 else "🟡" if risk_score >= 25 else "🟢"
    delta       = result.delta or {}

    # Main summary block
    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"☁️ CloudAudit Pro — Scan Complete",
            }
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*{risk_emoji} Org Risk Score*\n`{risk_score}/100`"},
                {"type": "mrkdwn", "text": f"*💰 Monthly Savings Found*\n`${result.total_monthly_savings:,.0f}/mo`"},
                {"type": "mrkdwn", "text": f"*🔴 Critical Findings*\n`{result.critical_count}`"},
                {"type": "mrkdwn", "text": f"*📊 Total Active Findings*\n`{len(result.active_findings)}`"},
            ]
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"*Delta vs prior run:* "
                    f"🔴 {delta.get('new',0)} new  "
                    f"🟡 {delta.get('persistent',0)} persistent  "
                    f"🟢 {delta.get('resolved',0)} resolved"
                ),
            }
        },
    ]

    if html_url:
        blocks.append({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "📄 View Full Report"},
                "url": html_url,
                "style": "primary",
            }]
        })

    # Alert block for critical findings
    if result.critical_count > 0:
        top_criticals = [f for f in result.active_findings if f.severity == Severity.CRITICAL][:3]
        crit_text = "\n".join(f"• *{f.check_id}* {f.title} ({f.account_name})" for f in top_criticals)
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"🚨 *Top Critical Findings:*\n{crit_text}",
            }
        })

    payload = {
        "channel":   config.slack_channel,
        "username":  "CloudAudit Pro",
        "icon_emoji": ":cloud:",
        "blocks":    blocks,
    }

    try:
        resp = requests.post(config.slack_webhook_url, json=payload, timeout=10)
        if resp.status_code == 200:
            log.info("slack_notified", channel=config.slack_channel)
            return True
        else:
            log.warning("slack_failed", status=resp.status_code, body=resp.text[:200])
            return False
    except Exception as exc:
        log.error("slack_exception", error=str(exc))
        return False


# ═══════════════════════════════════════════════════════════════════════════════
# SES EMAIL
# ═══════════════════════════════════════════════════════════════════════════════

def send_email_report(
    result: OrgScanResult,
    config: NotificationsConfig,
    pdf_path: Optional[str] = None,
    html_path: Optional[str] = None,
) -> bool:
    """Send executive PDF via SES. Falls back to HTML if PDF unavailable."""
    if not config.email_recipients or not config.ses_from_address:
        log.debug("email_skipped", reason="no_recipients_or_from_address")
        return False

    try:
        import boto3
        import base64
    except ImportError:
        log.error("email_failed", reason="boto3_not_installed")
        return False

    # Build HTML email body
    risk_score = result.org_risk_score
    risk_color = "#dc2626" if risk_score >= 75 else "#ea580c" if risk_score >= 50 else "#16a34a"

    body_html = f"""
    <html><body style="font-family:Arial,sans-serif;color:#1e293b;max-width:600px;margin:0 auto">
      <div style="background:linear-gradient(135deg,#0f172a,#1e1b4b);padding:20px;border-radius:8px;margin-bottom:16px">
        <h1 style="color:white;margin:0;font-size:20px">☁️ CloudAudit Pro — Scan Complete</h1>
        <p style="color:#94a3b8;margin:4px 0 0">Run ID: {result.manifest.run_id}</p>
      </div>
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="padding:8px;text-align:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">
            <div style="font-size:32px;font-weight:800;color:{risk_color}">{risk_score}</div>
            <div style="font-size:10px;color:#64748b;text-transform:uppercase">Org Risk Score</div>
          </td>
          <td width="12"></td>
          <td style="padding:8px;text-align:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">
            <div style="font-size:32px;font-weight:800;color:#dc2626">{result.critical_count}</div>
            <div style="font-size:10px;color:#64748b;text-transform:uppercase">Critical Findings</div>
          </td>
          <td width="12"></td>
          <td style="padding:8px;text-align:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">
            <div style="font-size:32px;font-weight:800;color:#16a34a">${result.total_monthly_savings:,.0f}</div>
            <div style="font-size:10px;color:#64748b;text-transform:uppercase">Monthly Savings</div>
          </td>
        </tr>
      </table>
      {f'<p style="margin-top:16px;color:#0f172a;line-height:1.7">{result.ai_analysis.get("executive_summary","")}</p>' if result.ai_analysis else ""}
      <p style="color:#64748b;font-size:11px;margin-top:24px">
        CloudAudit Pro v{result.manifest.tool_version} · 
        {datetime.now(timezone.utc).strftime("%B %d, %Y")} · 
        {len(result.account_results)} accounts audited
      </p>
    </body></html>"""

    # Build raw email with attachment
    import email.mime.multipart as mm
    import email.mime.text as mt
    import email.mime.base as mb
    from email import encoders

    msg = mm.MIMEMultipart("mixed")
    msg["Subject"] = f"CloudAudit Pro — Org Risk {risk_score}/100 · ${result.total_monthly_savings:,.0f}/mo savings · {datetime.now(timezone.utc).strftime('%Y-%m-%d')}"
    msg["From"]    = config.ses_from_address
    msg["To"]      = ", ".join(config.email_recipients)

    msg.attach(mt.MIMEText(body_html, "html"))

    # Attach PDF if available
    if pdf_path and Path(pdf_path).exists():
        with open(pdf_path, "rb") as f:
            part = mb.MIMEBase("application", "pdf")
            part.set_payload(f.read())
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", f'attachment; filename="cloudaudit-executive-{result.manifest.run_id[:8]}.pdf"')
            msg.attach(part)

    try:
        ses = boto3.client("ses", region_name=config.ses_region)
        ses.send_raw_email(
            Source=config.ses_from_address,
            Destinations=config.email_recipients,
            RawMessage={"Data": msg.as_bytes()},
        )
        log.info("email_sent", recipients=config.email_recipients)
        return True
    except Exception as exc:
        log.error("email_failed", error=str(exc))
        return False


# ═══════════════════════════════════════════════════════════════════════════════
# S3 ARCHIVAL
# ═══════════════════════════════════════════════════════════════════════════════

def archive_to_s3(run_dir: str, result: OrgScanResult, config: S3ArchivalConfig) -> bool:
    """Upload all artifacts from the run directory to S3."""
    if not config.enabled or not config.bucket:
        log.debug("s3_archival_skipped")
        return False

    try:
        import boto3
    except ImportError:
        return False

    s3   = boto3.client("s3", region_name=config.region)
    date = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    prefix = f"{config.prefix}/{date}/{result.manifest.run_id}"
    run_path = Path(run_dir)
    uploaded = 0

    for file_path in run_path.rglob("*"):
        if file_path.is_file():
            key = f"{prefix}/{file_path.relative_to(run_path)}"
            content_type = _content_type(file_path.suffix)
            try:
                s3.upload_file(
                    str(file_path), config.bucket, key,
                    ExtraArgs={"ContentType": content_type}
                )
                uploaded += 1
            except Exception as exc:
                log.warning("s3_upload_failed", file=str(file_path), error=str(exc))

    log.info("s3_archival_complete", bucket=config.bucket, prefix=prefix, files=uploaded)
    return True


def _content_type(suffix: str) -> str:
    return {
        ".html": "text/html",
        ".json": "application/json",
        ".pdf":  "application/pdf",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".yaml": "application/yaml",
        ".sarif": "application/json",
    }.get(suffix.lower(), "application/octet-stream")


# ═══════════════════════════════════════════════════════════════════════════════
# AWS SECURITY HUB
# ═══════════════════════════════════════════════════════════════════════════════

def push_to_security_hub(asff_path: str, config: SecurityHubConfig, account_id: str) -> bool:
    """Push ASFF-format findings to AWS Security Hub."""
    if not config.enabled:
        log.debug("security_hub_skipped")
        return False

    if not Path(asff_path).exists():
        log.warning("security_hub_asff_not_found", path=asff_path)
        return False

    try:
        import boto3
    except ImportError:
        return False

    with open(asff_path) as f:
        data = json.load(f)

    findings = data.get("Findings", [])
    if not findings:
        return True

    hub    = boto3.client("securityhub", region_name=config.region)
    chunks = [findings[i:i+100] for i in range(0, len(findings), 100)]
    total_imported = 0

    for chunk in chunks:
        try:
            resp = hub.batch_import_findings(Findings=chunk)
            failed = resp.get("FailedCount", 0)
            imported = resp.get("SuccessCount", 0)
            total_imported += imported
            if failed:
                log.warning("security_hub_partial_failure", failed=failed, imported=imported)
        except Exception as exc:
            log.error("security_hub_push_failed", error=str(exc))
            return False

    log.info("security_hub_push_complete", total_imported=total_imported)
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# JIRA
# ═══════════════════════════════════════════════════════════════════════════════

def create_jira_tickets(result: OrgScanResult, config: JiraConfig) -> int:
    """Create Jira tickets for CRITICAL/HIGH findings. Returns ticket count created."""
    if not config.enabled or not config.base_url or not config.project_key:
        log.debug("jira_skipped", reason="not_configured")
        return 0

    if not config.api_token:
        log.warning("jira_skipped", reason="no_api_token")
        return 0

    try:
        import requests
    except ImportError:
        return 0

    target_findings = [
        f for f in result.active_findings
        if f.severity.value in config.create_for and f.status.value == "NEW"
    ]

    if not target_findings:
        log.info("jira_no_new_findings_to_ticket")
        return 0

    auth   = (config.user_email, config.api_token)
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    created = 0

    for finding in target_findings[:50]:  # Safety cap
        jira_priority = "Highest" if finding.severity == Severity.CRITICAL else "High"

        description = f"""h2. Finding Details
*Check ID:* {finding.check_id}
*Severity:* {finding.severity.value}
*Account:* {finding.account_name} ({finding.account_id})
*Region:* {finding.region}
*Resource:* {finding.resource_id}
*ARN:* {finding.resource_arn}

h2. Description
{finding.description}

h2. Remediation Runbook
{f"*AWS CLI:*{{code}}{finding.remediation.cli}{{code}}" if finding.remediation.cli else ""}
{f"*Terraform:*{{code}}{finding.remediation.terraform}{{code}}" if finding.remediation.terraform else ""}
{f"*Console Steps:* {finding.remediation.console}" if finding.remediation.console else ""}

h2. Compliance Controls
{', '.join(finding.compliance_controls) or 'N/A'}

h2. Metadata
* Finding ID: {finding.finding_id}
* Module: {finding.module.value}
* Well-Arch Pillar: {finding.well_arch_pillar}
* Monthly Cost Impact: ${abs(finding.monthly_cost_impact):.2f}/mo
* Run ID: {result.manifest.run_id}"""

        payload = {
            "fields": {
                "project":     {"key": config.project_key},
                "summary":     f"[CloudAudit] [{finding.severity.value}] {finding.title[:200]}",
                "description": description,
                "issuetype":   {"name": "Bug"},
                "priority":    {"name": jira_priority},
                "labels":      ["cloudaudit", finding.module.value, finding.severity.value.lower()],
            }
        }

        try:
            resp = requests.post(
                f"{config.base_url.rstrip('/')}/rest/api/2/issue",
                json=payload, auth=auth, headers=headers, timeout=15,
            )
            if resp.status_code in (200, 201):
                ticket_key = resp.json().get("key", "")
                log.info("jira_ticket_created", ticket=ticket_key, finding=finding.check_id)
                created += 1
            else:
                log.warning("jira_ticket_failed", status=resp.status_code, finding=finding.check_id)
        except Exception as exc:
            log.error("jira_exception", error=str(exc), finding=finding.check_id)

    log.info("jira_done", created=created, total_targeted=len(target_findings))
    return created
