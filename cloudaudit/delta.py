"""
CloudAudit Pro — Delta Engine
Compares current scan findings to the prior run.
Tags each finding as NEW, PERSISTENT, or RESOLVED.
"""
from __future__ import annotations
import json
from pathlib import Path
from datetime import datetime, timezone
import structlog

from cloudaudit.models import Finding, FindingStatus, OrgScanResult

log = structlog.get_logger()


class DeltaEngine:
    def __init__(self, runs_dir: str = "./runs"):
        self._runs_dir = Path(runs_dir)

    def get_prior_run_path(self, exclude_run_id: str) -> Path | None:
        """Find the most recent completed run that isn't the current one."""
        if not self._runs_dir.exists():
            return None
        candidates = sorted(
            [d for d in self._runs_dir.iterdir() if d.is_dir() and d.name != exclude_run_id],
            reverse=True,
        )
        for candidate in candidates:
            manifest_path = candidate / "manifest.json"
            if manifest_path.exists():
                return candidate
        return None

    def load_prior_finding_ids(self, prior_run_path: Path) -> dict[str, dict]:
        """Load finding_id → {first_seen, severity} from prior run."""
        out: dict[str, dict] = {}
        results_file = prior_run_path / "org_results.json"
        if not results_file.exists():
            return out
        with open(results_file) as f:
            data = json.load(f)
        for account in data.get("account_results", []):
            for f in account.get("findings", []):
                if not f.get("suppressed"):
                    out[f["finding_id"]] = {
                        "first_seen": f.get("first_seen", ""),
                        "severity":   f.get("severity", ""),
                        "status":     f.get("status", "PERSISTENT"),
                    }
        return out

    def apply_delta(self, result: OrgScanResult) -> dict:
        """
        Mutates findings in-place with NEW/PERSISTENT/RESOLVED status.
        Returns a delta summary dict.
        """
        prior_path = self.get_prior_run_path(result.manifest.run_id)
        if prior_path is None:
            log.info("delta_no_prior_run", run_id=result.manifest.run_id)
            # All findings are NEW
            for f in result.all_findings:
                f.status = FindingStatus.NEW
            return {"new": len(result.active_findings), "persistent": 0, "resolved": 0, "prior_run": None}

        prior_ids = self.load_prior_finding_ids(prior_path)
        current_ids = set()

        new_count        = 0
        persistent_count = 0

        for finding in result.all_findings:
            current_ids.add(finding.finding_id)
            if finding.finding_id in prior_ids:
                finding.status    = FindingStatus.PERSISTENT
                finding.first_seen = prior_ids[finding.finding_id].get("first_seen", finding.first_seen)
                persistent_count += 1
            else:
                finding.status = FindingStatus.NEW
                new_count += 1

        resolved_ids  = set(prior_ids.keys()) - current_ids
        resolved_count = len(resolved_ids)

        result.manifest.prior_run_id = prior_path.name
        delta = {
            "new":       new_count,
            "persistent": persistent_count,
            "resolved":   resolved_count,
            "prior_run":  prior_path.name,
        }
        result.delta = delta
        log.info("delta_applied", **delta)
        return delta

    @staticmethod
    def load_run(run_path: Path) -> dict | None:
        results_file = run_path / "org_results.json"
        if not results_file.exists():
            return None
        with open(results_file) as f:
            return json.load(f)
