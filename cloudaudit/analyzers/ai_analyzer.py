"""
CloudAudit Pro — AI Analysis Engine
Uses Claude API to produce prioritized insights, executive narrative,
risk scoring, savings estimates, and remediation priority ranking.
Returns structured JSON — not just prose.
"""
from __future__ import annotations
import json
import structlog

from cloudaudit.models import OrgScanResult, Severity
from cloudaudit.config import AIConfig

log = structlog.get_logger()

SYSTEM_PROMPT = """You are CloudAudit Pro's AI analysis engine — an expert AWS security architect, 
FinOps engineer, and cloud reliability specialist. You receive structured AWS audit scan data and 
produce actionable, prioritized analysis.

CRITICAL RULES:
1. Return ONLY valid JSON — no markdown, no preamble, no code fences
2. Be specific and quantitative — use actual numbers from the scan data
3. Prioritize by business impact, not just severity labels
4. Executive narrative must be ≤3 sentences — board-ready, jargon-free
5. TOP10 action list must be cross-module, sorted by (severity × cost impact × ease of fix)
6. Every recommendation must reference actual finding IDs from the data

Output this exact JSON structure:
{
  "org_risk_score": <0-100 integer>,
  "risk_level": "<CRITICAL|HIGH|MEDIUM|LOW>",
  "executive_summary": "<2-3 sentences, board-ready>",
  "monthly_savings_low": <float>,
  "monthly_savings_high": <float>,
  "top10_actions": [
    {
      "rank": 1,
      "title": "<action title>",
      "why": "<1 sentence business reason>",
      "finding_ids": ["<id1>", "<id2>"],
      "effort": "<Low|Medium|High>",
      "impact": "<Low|Medium|High>",
      "estimated_savings": <float or 0>
    }
  ],
  "security_risk_summary": "<2 sentences on top security risk>",
  "cost_opportunity_summary": "<2 sentences on top cost opportunity>",
  "architectural_antipatterns": ["<pattern1>", "<pattern2>"],
  "quick_wins": ["<action that takes < 30 mins to fix>"],
  "strategic_recommendations": ["<longer-term architectural improvement>"],
  "account_risk_scores": {
    "<account_id>": {"score": <int>, "top_risk": "<1 sentence>"}
  },
  "compliance_gaps": {
    "cis": {"score": <0-100>, "critical_controls_failing": ["<control>"]},
    "well_architected": {"weakest_pillar": "<pillar>", "score": <0-100>}
  }
}"""


def _build_scan_summary(result: OrgScanResult) -> dict:
    """Build a concise summary of scan data for the AI prompt (token-efficient)."""
    findings_by_severity = {}
    findings_by_module   = {}
    top_findings         = []

    for f in result.active_findings:
        sev = f.severity.value
        mod = f.module.value
        findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1
        findings_by_module[mod]   = findings_by_module.get(mod, 0) + 1

    # Top 30 highest-impact findings for AI context
    sorted_findings = sorted(
        result.active_findings,
        key=lambda f: (f.severity.weight, abs(f.monthly_cost_impact)),
        reverse=True
    )
    for f in sorted_findings[:30]:
        top_findings.append({
            "id":            f.finding_id,
            "check_id":      f.check_id,
            "title":         f.title,
            "severity":      f.severity.value,
            "module":        f.module.value,
            "account":       f.account_name,
            "region":        f.region,
            "resource":      f.resource_id,
            "monthly_cost":  round(f.monthly_cost_impact, 2),
            "controls":      f.compliance_controls,
        })

    account_summaries = []
    for ar in result.account_results:
        account_summaries.append({
            "account_id":   ar.account_id,
            "name":         ar.account_name,
            "risk_score":   ar.risk_score,
            "critical":     ar.critical_count,
            "high":         ar.high_count,
            "monthly_waste": round(ar.monthly_savings, 2),
            "status":       ar.status,
        })

    return {
        "org_summary": {
            "total_accounts":      len(result.account_results),
            "total_findings":      len(result.active_findings),
            "by_severity":         findings_by_severity,
            "by_module":           findings_by_module,
            "total_monthly_savings": round(result.total_monthly_savings, 2),
            "delta":               result.delta,
        },
        "accounts":        account_summaries,
        "top_findings":    top_findings,
    }


def run_ai_analysis(result: OrgScanResult, config: AIConfig) -> dict:
    """
    Send scan data to Claude API and return structured AI analysis.
    Returns empty dict if AI is disabled or API key is missing.
    """
    if not config.enabled:
        log.info("ai_analysis_skipped", reason="disabled")
        return {}

    if not config.api_key:
        log.warning("ai_analysis_skipped", reason="no_api_key")
        return {}

    try:
        import anthropic
        client = anthropic.Anthropic(api_key=config.api_key)
    except ImportError:
        log.error("anthropic_sdk_not_installed")
        return {}

    log.info("ai_analysis_start", model=config.model)

    scan_summary = _build_scan_summary(result)
    user_message = (
        f"Analyze this AWS multi-account audit scan data and produce actionable insights:\n\n"
        f"{json.dumps(scan_summary, indent=2)}\n\n"
        f"Produce the JSON analysis as specified. Reference actual finding IDs."
    )

    try:
        response = client.messages.create(
            model=config.model,
            max_tokens=config.max_tokens,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_message}],
        )
        raw_text = response.content[0].text.strip()

        # Strip any accidental markdown fences
        if raw_text.startswith("```"):
            raw_text = raw_text.split("```")[1]
            if raw_text.startswith("json"):
                raw_text = raw_text[4:]
            raw_text = raw_text.strip()

        analysis = json.loads(raw_text)
        log.info("ai_analysis_complete",
                 risk_score=analysis.get("org_risk_score"),
                 savings_low=analysis.get("monthly_savings_low"),
                 top10_count=len(analysis.get("top10_actions", [])))
        return analysis

    except json.JSONDecodeError as exc:
        log.error("ai_analysis_json_parse_failed", error=str(exc))
        return {"error": "AI response was not valid JSON", "raw": raw_text[:500]}
    except Exception as exc:
        log.error("ai_analysis_failed", error=str(exc))
        return {"error": str(exc)}
