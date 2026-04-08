"""
CloudAudit Pro — Base Scanner
All scanners inherit from this. Provides session management,
rate-limited boto3 calls, and structured finding creation.
"""
from __future__ import annotations
import boto3
from datetime import datetime, timezone
from typing import Any
import structlog

from cloudaudit.models import Finding, Severity, Module, Remediation
from cloudaudit.config import AuditConfig
from cloudaudit.rate_limiter import aws_call, paginate, get_limiter

log = structlog.get_logger()


class BaseScanner:
    MODULE: Module = None

    def __init__(self, session: boto3.Session, account_id: str, account_name: str,
                 region: str, config: AuditConfig):
        self.session      = session
        self.account_id   = account_id
        self.account_name = account_name
        self.region       = region
        self.config       = config
        self.thresholds   = config.thresholds
        self.findings:    list[Finding] = []

    def client(self, service: str) -> Any:
        return self.session.client(service, region_name=self.region)

    def call(self, client, method: str, service: str = "aws", **kwargs) -> Any:
        return aws_call(getattr(client, method), service=service,
                        max_attempts=self.config.scan.retry_max_attempts,
                        base_delay=self.config.scan.retry_base_delay,
                        **kwargs)

    def paginate_all(self, client, method: str, result_key: str, service: str = "aws", **kwargs) -> list:
        return paginate(client, method, result_key, service=service, **kwargs)

    def add_finding(
        self,
        check_id:            str,
        title:               str,
        description:         str,
        severity:            Severity,
        resource_type:       str,
        resource_id:         str,
        resource_arn:        str       = "",
        details:             dict      = None,
        remediation:         Remediation = None,
        monthly_cost_impact: float     = 0.0,
        compliance_controls: list[str] = None,
        well_arch_pillar:    str       = "Security",
    ) -> Finding:
        if not resource_arn:
            resource_arn = f"arn:aws:{resource_type.split(':')[0]}:{self.region}:{self.account_id}:{resource_id}"

        finding = Finding(
            check_id=check_id,
            title=title,
            description=description,
            severity=severity,
            module=self.MODULE,
            account_id=self.account_id,
            account_name=self.account_name,
            region=self.region,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_arn=resource_arn,
            details=details or {},
            remediation=remediation or Remediation(),
            monthly_cost_impact=monthly_cost_impact,
            compliance_controls=compliance_controls or [],
            well_arch_pillar=well_arch_pillar,
        )
        self.findings.append(finding)
        log.debug("finding_added", check_id=check_id, severity=severity.value,
                  resource=resource_id, account=self.account_id)
        return finding

    def scan(self) -> list[Finding]:
        raise NotImplementedError

    @staticmethod
    def days_old(dt) -> int:
        if dt is None:
            return 0
        if hasattr(dt, "tzinfo") and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - dt
        return delta.days

    @staticmethod
    def safe_get(obj: dict, *keys, default=None):
        for k in keys:
            if not isinstance(obj, dict):
                return default
            obj = obj.get(k, default)
        return obj
