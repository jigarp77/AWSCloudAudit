"""
CloudAudit Pro — Scan Orchestrator
Manages the full scan pipeline:
- Parallel account scanning (configurable concurrency)
- Per-account checkpoint persistence
- Module dispatch and result aggregation
- AI analysis, delta engine, report generation, integrations
"""
from __future__ import annotations
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import boto3
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.table import Table
from rich import box
import structlog

from cloudaudit.models import (
    OrgScanResult, AccountScanResult, ScanManifest, Severity, FindingStatus
)
from cloudaudit.config import AuditConfig
from cloudaudit.credentials import CredentialCache
from cloudaudit.suppression import SuppressionEngine
from cloudaudit.delta import DeltaEngine
from cloudaudit.scanners import MODULE_SCANNER_MAP
from cloudaudit.analyzers.ai_analyzer import run_ai_analysis
from cloudaudit.reporters import generate_html, generate_xlsx, generate_sarif, generate_asff, generate_pdf
from cloudaudit.integrations import (
    notify_slack, send_email_report, archive_to_s3,
    push_to_security_hub, create_jira_tickets,
)

log = structlog.get_logger()
console = Console()


class ScanOrchestrator:
    def __init__(
        self,
        config:          AuditConfig,
        cache:           CredentialCache,
        suppression:     SuppressionEngine,
        modules:         Optional[list[str]]  = None,
        accounts:        Optional[list[str]]  = None,
        regions:         Optional[list[str]]  = None,
        severity_filter: Optional[list[str]]  = None,
        dry_run:         bool = False,
        resume:          bool = False,
    ):
        self.config          = config
        self.cache           = cache
        self.suppression     = suppression
        self.modules         = config.get_effective_modules(modules)
        self.account_filter  = accounts or []
        self.region_filter   = regions  or []
        self.severity_filter = [s.upper() for s in severity_filter] if severity_filter else []
        self.dry_run         = dry_run
        self.resume          = resume
        self.run_id          = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]

    # ── MAIN ENTRY POINT ──────────────────────────────────────────────────────

    def run(self) -> OrgScanResult:
        run_dir = Path(self.config.scan.checkpoint_dir) / self.run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        manifest = ScanManifest(
            run_id=self.run_id,
            trigger=os.environ.get("CLOUDAUDIT_TRIGGER", "cli"),
            operator=os.environ.get("USER", os.environ.get("USERNAME", "unknown")),
            scope_accounts=[a.account_id for a in self._get_target_accounts()],
            scope_modules=self.modules,
            scope_regions=self._get_target_regions(),
            severity_filter=self.severity_filter,
            ai_enabled=self.config.ai.enabled,
            scan_start=datetime.now(timezone.utc).isoformat(),
            output_dir=str(run_dir),
        )

        result = OrgScanResult(manifest=manifest)

        if self.dry_run:
            console.print(f"\n[bold yellow]🔍 DRY RUN — No AWS API calls will be made[/bold yellow]")
            console.print(f"Would scan: {len(self._get_target_accounts())} accounts × "
                          f"{len(self._get_target_regions())} regions × {len(self.modules)} modules")
            return result

        # ── SCAN PHASE ────────────────────────────────────────────────────────
        console.rule(f"[bold cyan]CloudAudit Pro — Run {self.run_id}[/bold cyan]")
        account_results = self._scan_all_accounts(run_dir)
        result.account_results = account_results

        # ── POST-PROCESSING ───────────────────────────────────────────────────
        with console.status("[cyan]Applying suppression rules..."):
            all_findings = result.all_findings
            self.suppression.apply(all_findings)

        with console.status("[cyan]Computing delta vs prior run..."):
            delta_engine = DeltaEngine(runs_dir=self.config.scan.checkpoint_dir)
            delta_engine.apply_delta(result)

        # Filter by severity if requested
        if self.severity_filter:
            for ar in result.account_results:
                ar.findings = [
                    f for f in ar.findings
                    if f.severity.value in self.severity_filter or f.suppressed
                ]

        # ── AI ANALYSIS ───────────────────────────────────────────────────────
        if self.config.ai.enabled:
            with console.status("[magenta]🤖 Running AI analysis..."):
                result.ai_analysis = run_ai_analysis(result, self.config.ai)

        # ── SAVE RESULTS ──────────────────────────────────────────────────────
        manifest.scan_end     = datetime.now(timezone.utc).isoformat()
        manifest.duration_secs = (
            datetime.fromisoformat(manifest.scan_end) -
            datetime.fromisoformat(manifest.scan_start)
        ).total_seconds()

        results_path = run_dir / "org_results.json"
        results_path.write_text(json.dumps(result.to_dict(), indent=2, default=str), encoding="utf-8")

        manifest_path = run_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest.to_dict(), indent=2, default=str), encoding="utf-8")

        # ── REPORTS ───────────────────────────────────────────────────────────
        output_dir = Path(self.config.report.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        report_paths = self._generate_reports(result, output_dir, run_dir)

        # ── INTEGRATIONS ──────────────────────────────────────────────────────
        self._run_integrations(result, report_paths, str(run_dir))

        # ── PRINT SUMMARY ─────────────────────────────────────────────────────
        self._print_summary(result, report_paths)

        return result

    # ── ACCOUNT SCANNING ─────────────────────────────────────────────────────

    def _get_target_accounts(self):
        accounts = self.config.accounts
        if self.account_filter:
            accounts = [a for a in accounts
                        if a.account_id in self.account_filter or a.name in self.account_filter]
        return accounts

    def _get_target_regions(self) -> list[str]:
        return self.region_filter or self.config.default_regions or ["us-east-1"]

    def _scan_all_accounts(self, run_dir: Path) -> list[AccountScanResult]:
        accounts  = self._get_target_accounts()
        regions   = self._get_target_regions()
        max_workers = self.config.scan.max_accounts_parallel

        account_results: list[AccountScanResult] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            overall = progress.add_task(f"[cyan]Scanning {len(accounts)} account(s)...", total=len(accounts))

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {
                    executor.submit(
                        self._scan_account, account, regions, run_dir, progress
                    ): account
                    for account in accounts
                }

                for future in as_completed(futures):
                    account = futures[future]
                    try:
                        ar = future.result()
                        account_results.append(ar)
                        progress.advance(overall)
                    except Exception as exc:
                        log.error("account_scan_exception", account=account.account_id, error=str(exc))
                        ar = AccountScanResult(
                            account_id=account.account_id,
                            account_name=account.name,
                            regions=regions,
                            status="FAILED",
                            error=str(exc),
                        )
                        account_results.append(ar)
                        progress.advance(overall)

        return account_results

    def _scan_account(
        self, account, regions: list[str], run_dir: Path, progress
    ) -> AccountScanResult:
        checkpoint_path = run_dir / f"{account.account_id}.json"

        # Resume: if checkpoint exists and is COMPLETE, skip
        if self.resume and checkpoint_path.exists():
            with open(checkpoint_path) as f:
                cached = json.load(f)
            if cached.get("status") == "COMPLETE":
                log.info("resume_account_skipped", account=account.account_id)
                # Reconstruct from checkpoint (simplified)
                ar = AccountScanResult(
                    account_id=account.account_id,
                    account_name=account.name,
                    regions=regions,
                    status="COMPLETE",
                )
                return ar

        ar = AccountScanResult(
            account_id=account.account_id,
            account_name=account.name,
            regions=regions,
            status="RUNNING",
            scan_start=datetime.now(timezone.utc).isoformat(),
        )

        all_findings = []
        region_parallel = self.config.scan.max_regions_parallel

        with ThreadPoolExecutor(max_workers=region_parallel) as rex:
            region_futures = {
                rex.submit(self._scan_account_region, account, region, ar): region
                for region in regions
            }
            for rf in as_completed(region_futures):
                region = region_futures[rf]
                try:
                    findings = rf.result()
                    all_findings.extend(findings)
                except Exception as exc:
                    log.warning("region_scan_failed", account=account.account_id,
                                region=region, error=str(exc))
                    ar.status = "PARTIAL"

        ar.findings   = all_findings
        ar.scan_end   = datetime.now(timezone.utc).isoformat()
        ar.modules_run = self.modules
        if ar.status == "RUNNING":
            ar.status = "COMPLETE"

        # Write checkpoint
        checkpoint_path.write_text(json.dumps(ar.to_dict(), indent=2, default=str), encoding="utf-8")
        log.info("account_scan_complete", account=account.account_id,
                 findings=len(all_findings), status=ar.status)
        return ar

    def _scan_account_region(self, account, region: str, ar: AccountScanResult) -> list:
        session = self.cache.get_session(account.role_arn, region)
        findings = []

        for module_name in self.modules:
            scanner_cls = MODULE_SCANNER_MAP.get(module_name)
            if not scanner_cls:
                continue
            try:
                scanner = scanner_cls(
                    session=session,
                    account_id=account.account_id,
                    account_name=account.name,
                    region=region,
                    config=self.config,
                )
                module_findings = scanner.scan()
                findings.extend(module_findings)
                log.debug("module_scan_complete", module=module_name, account=account.account_id,
                          region=region, count=len(module_findings))
            except Exception as exc:
                log.warning("module_scan_failed", module=module_name, account=account.account_id,
                            region=region, error=str(exc))

        return findings

    # ── REPORT GENERATION ────────────────────────────────────────────────────

    def _generate_reports(self, result: OrgScanResult, output_dir: Path, run_dir: Path) -> dict[str, str]:
        company   = self.config.report.company_name
        formats   = self.config.report.formats
        paths: dict[str, str] = {}

        run_tag = self.run_id[:8]

        if "html" in formats:
            p = str(output_dir / f"cloudaudit-{run_tag}.html")
            with console.status("[cyan]Generating HTML report..."):
                generate_html(result, p, company)
            paths["html"] = p
            console.print(f"  [green]✓[/green] HTML report: {p}")

        if "xlsx" in formats:
            p = str(output_dir / f"cloudaudit-{run_tag}.xlsx")
            with console.status("[cyan]Generating Excel report..."):
                generate_xlsx(result, p, company)
            paths["xlsx"] = p
            console.print(f"  [green]✓[/green] Excel report: {p}")

        if "sarif" in formats:
            sarif_p = str(output_dir / f"cloudaudit-{run_tag}.sarif")
            asff_p  = str(output_dir / f"cloudaudit-{run_tag}.asff.json")
            with console.status("[cyan]Generating SARIF/ASFF..."):
                generate_sarif(result, sarif_p)
                generate_asff(result, asff_p)
            paths["sarif"] = sarif_p
            paths["asff"]  = asff_p
            console.print(f"  [green]✓[/green] SARIF: {sarif_p}")

        if "pdf" in formats:
            p = str(output_dir / f"cloudaudit-{run_tag}-executive.pdf")
            with console.status("[cyan]Generating executive PDF..."):
                result_p = generate_pdf(result, p, company)
            paths["pdf"] = result_p
            console.print(f"  [green]✓[/green] Executive PDF: {result_p}")

        # Copy all reports to run archive directory
        import shutil
        for path_val in paths.values():
            try:
                shutil.copy2(path_val, run_dir / Path(path_val).name)
            except Exception:
                pass

        return paths

    # ── INTEGRATIONS ─────────────────────────────────────────────────────────

    def _run_integrations(self, result: OrgScanResult, report_paths: dict, run_dir: str) -> None:
        n = self.config.notifications
        s3c = self.config.s3_archival
        sh  = self.config.security_hub
        j   = self.config.jira

        if n.slack_webhook_url:
            with console.status("[cyan]Notifying Slack..."):
                notify_slack(result, n)

        if n.email_recipients:
            with console.status("[cyan]Sending email report..."):
                send_email_report(result, n,
                                  pdf_path=report_paths.get("pdf"),
                                  html_path=report_paths.get("html"))

        if s3c.enabled:
            with console.status(f"[cyan]Archiving to S3 s3://{s3c.bucket}/..."):
                archive_to_s3(run_dir, result, s3c)

        if sh.enabled and "asff" in report_paths:
            with console.status("[cyan]Pushing to Security Hub..."):
                push_to_security_hub(
                    report_paths["asff"], sh,
                    account_id=self.config.master_account_id,
                )

        if j.enabled:
            with console.status("[cyan]Creating Jira tickets..."):
                n_tickets = create_jira_tickets(result, j)
                if n_tickets:
                    console.print(f"  [green]✓[/green] Created {n_tickets} Jira ticket(s)")

    # ── SUMMARY TABLE ────────────────────────────────────────────────────────

    def _print_summary(self, result: OrgScanResult, report_paths: dict) -> None:
        console.rule("[bold green]Scan Complete[/bold green]")

        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan")
        table.add_column("Metric",   width=30, style="dim")
        table.add_column("Value",    width=25)

        risk_color = "red" if result.org_risk_score >= 75 else "yellow" if result.org_risk_score >= 50 else "green"

        table.add_row("Org Risk Score",        f"[{risk_color}]{result.org_risk_score}/100[/{risk_color}]")
        table.add_row("Critical Findings",     f"[red]{result.critical_count}[/red]")
        table.add_row("High Findings",         f"[orange1]{result.high_count}[/orange1]")
        table.add_row("Total Active Findings", str(len(result.active_findings)))
        table.add_row("Monthly Savings Found", f"[green]${result.total_monthly_savings:,.2f}/mo[/green]")
        table.add_row("Annual Opportunity",    f"[green]${result.total_monthly_savings*12:,.2f}[/green]")
        table.add_row("NEW findings",          f"[red]{result.delta.get('new', 0)}[/red]")
        table.add_row("RESOLVED since last",   f"[green]{result.delta.get('resolved', 0)}[/green]")
        table.add_row("Run ID",                self.run_id)
        table.add_row("Duration",              f"{result.manifest.duration_secs:.0f}s")

        console.print(table)

        console.print("\n[bold]📁 Report Artifacts:[/bold]")
        for fmt, path in report_paths.items():
            console.print(f"  [{fmt.upper()}] {path}")
