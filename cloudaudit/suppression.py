"""
CloudAudit Pro — Suppression Engine
Manages known exceptions: resource ARN + reason + expiry + approver.
Suppressed findings never count toward stats but are tracked separately.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import yaml
import structlog

from cloudaudit.models import Finding

log = structlog.get_logger()


class SuppressionRule:
    def __init__(self, rule: dict):
        self.resource_pattern = rule.get("resource_arn", "*")
        self.check_id         = rule.get("check_id", "*")
        self.account_id       = rule.get("account_id", "*")
        self.reason           = rule.get("reason", "No reason provided")
        self.approver         = rule.get("approver", "")
        self.expires          = rule.get("expires", "")   # ISO date string or ""
        self._compiled        = re.compile(
            self.resource_pattern.replace("*", ".*").replace("?", "."), re.IGNORECASE
        )

    def is_expired(self) -> bool:
        if not self.expires:
            return False
        try:
            expiry = datetime.fromisoformat(self.expires)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            return datetime.now(timezone.utc) > expiry
        except ValueError:
            return False

    def matches(self, finding: Finding) -> bool:
        if self.is_expired():
            return False
        if self.account_id != "*" and self.account_id != finding.account_id:
            return False
        if self.check_id != "*" and self.check_id != finding.check_id:
            return False
        return bool(self._compiled.match(finding.resource_arn))


class SuppressionEngine:
    def __init__(self, suppression_file: str = "suppressions.yaml"):
        self.rules: list[SuppressionRule] = []
        self._file = suppression_file
        self._load()

    def _load(self) -> None:
        path = Path(self._file)
        if not path.exists():
            log.debug("no_suppression_file", path=self._file)
            return
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        raw_rules = data.get("suppressions", [])
        self.rules = [SuppressionRule(r) for r in raw_rules]
        active    = sum(1 for r in self.rules if not r.is_expired())
        expired   = len(self.rules) - active
        log.info("suppressions_loaded", total=len(self.rules), active=active, expired=expired)

    def apply(self, findings: list[Finding]) -> list[Finding]:
        """Apply suppression rules — marks findings as suppressed in-place."""
        suppressed_count = 0
        for finding in findings:
            for rule in self.rules:
                if rule.matches(finding):
                    finding.suppressed          = True
                    finding.suppression_reason  = rule.reason
                    finding.suppression_expiry  = rule.expires
                    finding.suppression_approver= rule.approver
                    suppressed_count += 1
                    break
        if suppressed_count:
            log.info("suppressions_applied", count=suppressed_count)
        return findings

    def add_rule(self, resource_arn: str, check_id: str = "*", account_id: str = "*",
                 reason: str = "", approver: str = "", expires_days: int = 0) -> None:
        path = Path(self._file)
        data = {}
        if path.exists():
            with open(path) as f:
                data = yaml.safe_load(f) or {}
        rules = data.get("suppressions", [])

        expiry = ""
        if expires_days > 0:
            from datetime import timedelta
            expiry = (datetime.now(timezone.utc) + timedelta(days=expires_days)).date().isoformat()

        rules.append({
            "resource_arn": resource_arn,
            "check_id":     check_id,
            "account_id":   account_id,
            "reason":       reason,
            "approver":     approver,
            "expires":      expiry,
            "added":        datetime.now(timezone.utc).isoformat(),
        })
        data["suppressions"] = rules
        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False)
        log.info("suppression_added", resource_arn=resource_arn)

    def list_rules(self, show_expired: bool = False) -> list[dict]:
        out = []
        for r in self.rules:
            if not show_expired and r.is_expired():
                continue
            out.append({
                "resource_pattern": r.resource_pattern,
                "check_id":         r.check_id,
                "account_id":       r.account_id,
                "reason":           r.reason,
                "approver":         r.approver,
                "expires":          r.expires,
                "expired":          r.is_expired(),
            })
        return out
