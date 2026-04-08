"""
CloudAudit Pro — Core Data Models
All finding types, scan results, and report structures.
"""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    @property
    def weight(self) -> int:
        return {"CRITICAL": 100, "HIGH": 75, "MEDIUM": 40, "LOW": 10, "INFO": 1}[self.value]

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "#ef4444",
            "HIGH":     "#f97316",
            "MEDIUM":   "#f59e0b",
            "LOW":      "#3b82f6",
            "INFO":     "#6b7280",
        }[self.value]

    @property
    def badge_class(self) -> str:
        return {
            "CRITICAL": "badge-critical",
            "HIGH":     "badge-high",
            "MEDIUM":   "badge-medium",
            "LOW":      "badge-low",
            "INFO":     "badge-info",
        }[self.value]


class FindingStatus(str, Enum):
    NEW        = "NEW"
    PERSISTENT = "PERSISTENT"
    RESOLVED   = "RESOLVED"


class Module(str, Enum):
    SECURITY        = "security"
    COST            = "cost"
    UTILIZATION     = "utilization"
    ACCESS          = "access"
    HEALTH          = "health"
    NETWORK         = "network"
    DATA_PROTECTION = "data_protection"
    COMPLIANCE      = "compliance"


@dataclass
class Remediation:
    cli:       str = ""
    terraform: str = ""
    console:   str = ""
    effort:    str = "Low"   # Low / Medium / High
    risk:      str = "Low"   # Low / Medium / High


@dataclass
class Finding:
    check_id:              str
    title:                 str
    description:           str
    severity:              Severity
    module:                Module
    account_id:            str
    account_name:          str
    region:                str
    resource_type:         str
    resource_id:           str
    resource_arn:          str
    details:               dict              = field(default_factory=dict)
    remediation:           Remediation       = field(default_factory=Remediation)
    monthly_cost_impact:   float             = 0.0   # negative = saving opportunity
    compliance_controls:   list[str]         = field(default_factory=list)
    well_arch_pillar:      str               = "Security"
    status:                FindingStatus     = FindingStatus.NEW
    first_seen:            str               = ""
    last_seen:             str               = ""
    suppressed:            bool              = False
    suppression_reason:    str               = ""
    suppression_expiry:    str               = ""
    suppression_approver:  str               = ""

    def __post_init__(self):
        now = datetime.now(timezone.utc).isoformat()
        if not self.first_seen:
            self.first_seen = now
        if not self.last_seen:
            self.last_seen = now

    @property
    def finding_id(self) -> str:
        key = f"{self.module}:{self.check_id}:{self.account_id}:{self.region}:{self.resource_arn}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_id"]  = self.finding_id
        d["severity"]    = self.severity.value
        d["module"]      = self.module.value
        d["status"]      = self.status.value
        return d


@dataclass
class AccountScanResult:
    account_id:    str
    account_name:  str
    regions:       list[str]
    status:        str            = "PENDING"   # PENDING / RUNNING / COMPLETE / PARTIAL / FAILED
    error:         str            = ""
    findings:      list[Finding]  = field(default_factory=list)
    scan_start:    str            = ""
    scan_end:      str            = ""
    modules_run:   list[str]      = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        if not self.findings:
            return 0
        active = [f for f in self.findings if not f.suppressed]
        if not active:
            return 0
        raw = sum(f.severity.weight for f in active)
        return min(100, int(raw / max(len(active), 1) * 1.5))

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL and not f.suppressed)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH and not f.suppressed)

    @property
    def monthly_savings(self) -> float:
        return sum(abs(f.monthly_cost_impact) for f in self.findings
                   if f.monthly_cost_impact < 0 and not f.suppressed)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "findings"}
        d["findings"]     = [f.to_dict() for f in self.findings]
        d["risk_score"]   = self.risk_score
        d["monthly_savings"] = self.monthly_savings
        return d


@dataclass
class ScanManifest:
    run_id:          str
    tool_version:    str        = "1.0.0"
    operator:        str        = ""
    trigger:         str        = "cli"   # cli / jenkins / github-actions
    scope_accounts:  list[str]  = field(default_factory=list)
    scope_modules:   list[str]  = field(default_factory=list)
    scope_regions:   list[str]  = field(default_factory=list)
    severity_filter: list[str]  = field(default_factory=list)
    ai_enabled:      bool       = False
    scan_start:      str        = ""
    scan_end:        str        = ""
    duration_secs:   float      = 0.0
    output_dir:      str        = ""
    prior_run_id:    str        = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class OrgScanResult:
    manifest:       ScanManifest
    account_results: list[AccountScanResult]   = field(default_factory=list)
    ai_analysis:    dict                        = field(default_factory=dict)
    delta:          dict                        = field(default_factory=dict)

    @property
    def all_findings(self) -> list[Finding]:
        out = []
        for ar in self.account_results:
            out.extend(ar.findings)
        return out

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.all_findings if not f.suppressed]

    @property
    def total_monthly_savings(self) -> float:
        return sum(abs(f.monthly_cost_impact) for f in self.active_findings
                   if f.monthly_cost_impact < 0)

    @property
    def org_risk_score(self) -> int:
        scores = [a.risk_score for a in self.account_results if a.status in ("COMPLETE", "PARTIAL")]
        if not scores:
            return 0
        return int(sum(scores) / len(scores))

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.active_findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.active_findings if f.severity == Severity.HIGH)

    def to_dict(self) -> dict:
        return {
            "manifest":       self.manifest.to_dict(),
            "account_results": [a.to_dict() for a in self.account_results],
            "ai_analysis":    self.ai_analysis,
            "delta":          self.delta,
            "summary": {
                "org_risk_score":       self.org_risk_score,
                "total_monthly_savings": self.total_monthly_savings,
                "total_findings":        len(self.active_findings),
                "critical_count":        self.critical_count,
                "high_count":            self.high_count,
            }
        }
