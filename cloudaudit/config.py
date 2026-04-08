"""
CloudAudit Pro — Configuration Management
Loads, validates, and provides typed access to config.yaml.
"""
from __future__ import annotations
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import yaml


# ── AWS region list ──────────────────────────────────────────────────────────
ALL_REGIONS = [
    "us-east-1","us-east-2","us-west-1","us-west-2",
    "ca-central-1","eu-west-1","eu-west-2","eu-west-3",
    "eu-central-1","eu-north-1","eu-south-1",
    "ap-east-1","ap-south-1","ap-southeast-1","ap-southeast-2",
    "ap-northeast-1","ap-northeast-2","ap-northeast-3",
    "sa-east-1","af-south-1","me-south-1",
]


@dataclass
class AccountConfig:
    account_id:   str
    name:         str
    role_name:    str = "CloudAuditRole"
    tags:         dict = field(default_factory=dict)
    regions:      list[str] = field(default_factory=list)

    @property
    def role_arn(self) -> str:
        return f"arn:aws:iam::{self.account_id}:role/{self.role_name}"


@dataclass
class ThresholdConfig:
    ec2_cpu_low_pct:          float = 5.0
    ec2_cpu_high_pct:         float = 85.0
    rds_cpu_low_pct:          float = 5.0
    ebs_unattached_days:      int   = 7
    snapshot_age_days:        int   = 30
    access_key_age_days:      int   = 90
    cert_expiry_warn_days:    int   = 60
    cert_expiry_critical_days:int   = 30
    ri_coverage_min_pct:      float = 70.0
    metric_lookback_days:     int   = 14


@dataclass
class ScanConfig:
    max_accounts_parallel: int       = 5
    max_regions_parallel:  int       = 3
    api_calls_per_second:  float     = 10.0
    retry_max_attempts:    int       = 5
    retry_base_delay:      float     = 1.0
    checkpoint_dir:        str       = "./runs"
    default_regions:       list[str] = field(default_factory=lambda: ["us-east-1", "us-east-2", "us-west-2", "eu-west-1"])


@dataclass
class ReportConfig:
    output_dir:          str       = "./output"
    formats:             list[str] = field(default_factory=lambda: ["html", "pdf", "xlsx", "sarif"])
    company_name:        str       = "My Organization"
    logo_path:           str       = ""
    include_suppressed:  bool      = False


@dataclass
class AIConfig:
    enabled:         bool  = False
    model:           str   = "claude-sonnet-4-20250514"
    max_tokens:      int   = 4096
    api_key_env_var: str   = "ANTHROPIC_API_KEY"

    @property
    def api_key(self) -> str:
        return os.environ.get(self.api_key_env_var, "")


@dataclass
class NotificationsConfig:
    slack_webhook_url:   str       = ""
    slack_channel:       str       = "#aws-audit"
    email_recipients:    list[str] = field(default_factory=list)
    ses_from_address:    str       = ""
    ses_region:          str       = "us-east-1"


@dataclass
class S3ArchivalConfig:
    enabled:    bool = False
    bucket:     str  = ""
    prefix:     str  = "cloudaudit-runs"
    region:     str  = "us-east-1"


@dataclass
class SecurityHubConfig:
    enabled:           bool = False
    region:            str  = "us-east-1"
    product_arn_suffix: str = "cloudaudit-pro"


@dataclass
class JiraConfig:
    enabled:       bool = False
    base_url:      str  = ""
    project_key:   str  = ""
    api_token_env: str  = "JIRA_API_TOKEN"
    user_email:    str  = ""
    create_for:    list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])

    @property
    def api_token(self) -> str:
        return os.environ.get(self.api_token_env, "")


@dataclass
class ComplianceConfig:
    frameworks: list[str] = field(default_factory=lambda: ["cis", "well_architected"])
    # Add "soc2", "pci", "nist" as needed


@dataclass
class AuditConfig:
    master_account_id: str
    master_region:     str                = "us-east-1"
    accounts:          list[AccountConfig] = field(default_factory=list)
    default_role_name: str                = "CloudAuditRole"
    default_regions:   list[str]          = field(default_factory=list)
    modules:           list[str]          = field(default_factory=list)

    scan:          ScanConfig          = field(default_factory=ScanConfig)
    thresholds:    ThresholdConfig     = field(default_factory=ThresholdConfig)
    report:        ReportConfig        = field(default_factory=ReportConfig)
    ai:            AIConfig            = field(default_factory=AIConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    s3_archival:   S3ArchivalConfig    = field(default_factory=S3ArchivalConfig)
    security_hub:  SecurityHubConfig   = field(default_factory=SecurityHubConfig)
    jira:          JiraConfig          = field(default_factory=JiraConfig)
    compliance:    ComplianceConfig    = field(default_factory=ComplianceConfig)

    ALL_MODULES = ["security", "cost", "utilization", "access", "health", "network", "data_protection", "compliance"]

    def get_effective_modules(self, requested: list[str] | None = None) -> list[str]:
        base = requested or self.modules or self.ALL_MODULES
        return [m for m in base if m in self.ALL_MODULES]

    def get_account(self, account_id: str) -> Optional[AccountConfig]:
        return next((a for a in self.accounts if a.account_id == account_id), None)


def load_config(config_path: str = "config.yaml") -> AuditConfig:
    path = Path(config_path)
    if not path.exists():
        print(f"[ERROR] Config file not found: {config_path}")
        print("Run 'cloudaudit setup' to create one.")
        sys.exit(1)

    with open(path) as f:
        raw = yaml.safe_load(f)

    cfg = raw.get("cloudaudit", raw)

    # ── accounts ─────────────────────────────────────────────────────────────
    accounts: list[AccountConfig] = []
    for a in cfg.get("accounts", []):
        accounts.append(AccountConfig(
            account_id=str(a["account_id"]),
            name=a.get("name", str(a["account_id"])),
            role_name=a.get("role_name", cfg.get("default_role_name", "CloudAuditRole")),
            tags=a.get("tags", {}),
            regions=a.get("regions", []),
        ))

    # ── scan config ──────────────────────────────────────────────────────────
    s = cfg.get("scan", {})
    scan = ScanConfig(
        max_accounts_parallel=s.get("max_accounts_parallel", 5),
        max_regions_parallel=s.get("max_regions_parallel", 3),
        api_calls_per_second=s.get("api_calls_per_second", 10.0),
        retry_max_attempts=s.get("retry_max_attempts", 5),
        retry_base_delay=s.get("retry_base_delay", 1.0),
        checkpoint_dir=s.get("checkpoint_dir", "./runs"),
        default_regions=s.get("default_regions", ["us-east-1","us-east-2","us-west-2","eu-west-1"]),
    )

    # ── thresholds ───────────────────────────────────────────────────────────
    t = cfg.get("thresholds", {})
    thresholds = ThresholdConfig(
        ec2_cpu_low_pct=t.get("ec2_cpu_low_pct", 5.0),
        ec2_cpu_high_pct=t.get("ec2_cpu_high_pct", 85.0),
        rds_cpu_low_pct=t.get("rds_cpu_low_pct", 5.0),
        ebs_unattached_days=t.get("ebs_unattached_days", 7),
        snapshot_age_days=t.get("snapshot_age_days", 30),
        access_key_age_days=t.get("access_key_age_days", 90),
        cert_expiry_warn_days=t.get("cert_expiry_warn_days", 60),
        cert_expiry_critical_days=t.get("cert_expiry_critical_days", 30),
        ri_coverage_min_pct=t.get("ri_coverage_min_pct", 70.0),
        metric_lookback_days=t.get("metric_lookback_days", 14),
    )

    # ── report ───────────────────────────────────────────────────────────────
    r = cfg.get("report", {})
    report = ReportConfig(
        output_dir=r.get("output_dir", "./output"),
        formats=r.get("formats", ["html", "pdf", "xlsx", "sarif"]),
        company_name=r.get("company_name", "My Organization"),
        logo_path=r.get("logo_path", ""),
        include_suppressed=r.get("include_suppressed", False),
    )

    # ── ai ───────────────────────────────────────────────────────────────────
    ai_raw = cfg.get("ai", {})
    ai = AIConfig(
        enabled=ai_raw.get("enabled", False),
        model=ai_raw.get("model", "claude-sonnet-4-20250514"),
        max_tokens=ai_raw.get("max_tokens", 4096),
        api_key_env_var=ai_raw.get("api_key_env_var", "ANTHROPIC_API_KEY"),
    )

    # ── notifications ────────────────────────────────────────────────────────
    n = cfg.get("notifications", {})
    notifications = NotificationsConfig(
        slack_webhook_url=n.get("slack_webhook_url", ""),
        slack_channel=n.get("slack_channel", "#aws-audit"),
        email_recipients=n.get("email_recipients", []),
        ses_from_address=n.get("ses_from_address", ""),
        ses_region=n.get("ses_region", "us-east-1"),
    )

    # ── s3 archival ──────────────────────────────────────────────────────────
    s3r = cfg.get("s3_archival", {})
    s3_archival = S3ArchivalConfig(
        enabled=s3r.get("enabled", False),
        bucket=s3r.get("bucket", ""),
        prefix=s3r.get("prefix", "cloudaudit-runs"),
        region=s3r.get("region", "us-east-1"),
    )

    # ── security hub ─────────────────────────────────────────────────────────
    sh = cfg.get("security_hub", {})
    security_hub = SecurityHubConfig(
        enabled=sh.get("enabled", False),
        region=sh.get("region", "us-east-1"),
    )

    # ── jira ─────────────────────────────────────────────────────────────────
    j = cfg.get("jira", {})
    jira = JiraConfig(
        enabled=j.get("enabled", False),
        base_url=j.get("base_url", ""),
        project_key=j.get("project_key", ""),
        api_token_env=j.get("api_token_env", "JIRA_API_TOKEN"),
        user_email=j.get("user_email", ""),
        create_for=j.get("create_for", ["CRITICAL", "HIGH"]),
    )

    # ── compliance ───────────────────────────────────────────────────────────
    comp = cfg.get("compliance", {})
    compliance = ComplianceConfig(
        frameworks=comp.get("frameworks", ["cis", "well_architected"]),
    )

    return AuditConfig(
        master_account_id=str(cfg.get("master_account_id", "")),
        master_region=cfg.get("master_region", "us-east-1"),
        accounts=accounts,
        default_role_name=cfg.get("default_role_name", "CloudAuditRole"),
        default_regions=cfg.get("default_regions", scan.default_regions),
        modules=cfg.get("modules", []),
        scan=scan,
        thresholds=thresholds,
        report=report,
        ai=ai,
        notifications=notifications,
        s3_archival=s3_archival,
        security_hub=security_hub,
        jira=jira,
        compliance=compliance,
    )
