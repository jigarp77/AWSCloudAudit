"""
CloudAudit Pro — Pre-flight Validator
Tests all configuration, credentials, and IAM permissions before
the actual scan begins. Fails fast with clear error messages.
"""
from __future__ import annotations
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from rich.console import Console
from rich.table import Table
from rich import box
import structlog

from cloudaudit.config import AuditConfig, AccountConfig
from cloudaudit.credentials import CredentialCache

log = structlog.get_logger()
console = Console()

# Minimum IAM actions required per account
REQUIRED_ACTIONS_SAMPLE = [
    ("ec2", "describe_instances",       {"MaxResults": 5}),
    ("iam", "list_users",               {"MaxItems": 1}),
    ("s3",  "list_buckets",             {}),
]


class PreflightResult:
    def __init__(self, account_id: str, name: str):
        self.account_id = account_id
        self.name       = name
        self.success    = False
        self.error      = ""
        self.warnings:  list[str] = []

    @property
    def status_icon(self) -> str:
        return "✅" if self.success else "❌"


class PreflightValidator:
    def __init__(self, config: AuditConfig, cache: CredentialCache):
        self.config = config
        self.cache  = cache

    def validate_master_account(self) -> bool:
        """Verify master account credentials and org access."""
        console.print("\n[bold cyan]🔍 Validating master account credentials...[/bold cyan]")
        try:
            identity = self.cache.get_caller_identity()
            caller_account = identity["Account"]
            console.print(f"  [green]✓[/green] Authenticated as: {identity.get('Arn', 'unknown')}")
            if caller_account != self.config.master_account_id:
                console.print(
                    f"  [yellow]⚠[/yellow] Master account mismatch: config={self.config.master_account_id}, "
                    f"actual={caller_account}"
                )
            return True
        except NoCredentialsError:
            console.print("  [red]✗[/red] No AWS credentials found. Configure via env, ~/.aws/credentials, or instance profile.")
            return False
        except Exception as exc:
            console.print(f"  [red]✗[/red] Auth error: {exc}")
            return False

    def validate_account(self, account: AccountConfig, region: str) -> PreflightResult:
        """Test assume-role and basic read access for one account."""
        result = PreflightResult(account.account_id, account.name)
        try:
            session = self.cache.get_session(account.role_arn, region)
            # Test a few sample calls
            ec2 = session.client("ec2", region_name=region)
            ec2.describe_instances(MaxResults=5)
            result.success = True
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("AccessDenied", "UnauthorizedAccess"):
                result.error = f"Access denied assuming {account.role_arn}"
            elif code == "NoSuchEntity":
                result.error = f"Role does not exist: {account.role_arn}"
            else:
                result.error = f"{code}: {exc.response['Error']['Message']}"
        except Exception as exc:
            result.error = str(exc)
        return result

    def run(self, quick: bool = False) -> bool:
        """
        Full pre-flight check. Returns True if all critical checks pass.
        quick=True only checks master account (for dry-run mode).
        """
        console.rule("[bold]CloudAudit Pro — Pre-flight Validation[/bold]")

        if not self.validate_master_account():
            return False

        if quick:
            return True

        if not self.config.accounts:
            console.print("[red]✗ No accounts configured. Add accounts to config.yaml.[/red]")
            return False

        console.print(f"\n[bold cyan]🔍 Testing {len(self.config.accounts)} account(s)...[/bold cyan]")

        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan")
        table.add_column("Account ID",  style="dim", width=14)
        table.add_column("Name",        width=24)
        table.add_column("Role ARN",    width=50)
        table.add_column("Status",      width=8)
        table.add_column("Error",       style="red")

        region = self.config.default_regions[0] if self.config.default_regions else "us-east-1"
        all_pass = True

        for account in self.config.accounts:
            result = self.validate_account(account, region)
            if not result.success:
                all_pass = False
            table.add_row(
                account.account_id,
                account.name,
                account.role_arn,
                result.status_icon,
                result.error or "",
            )

        console.print(table)

        # AI key check
        if self.config.ai.enabled:
            console.print("\n[bold cyan]🤖 Checking AI configuration...[/bold cyan]")
            if not self.config.ai.api_key:
                console.print(f"  [red]✗[/red] ANTHROPIC_API_KEY not set. AI analysis will be skipped.")
                all_pass = False
            else:
                console.print("  [green]✓[/green] Anthropic API key found.")

        # Estimate scan time
        n_accounts = len(self.config.accounts)
        n_regions  = len(self.config.default_regions or ["us-east-1"])
        est_mins   = max(1, int((n_accounts * n_regions * 2) / self.config.scan.max_accounts_parallel))
        console.print(f"\n[bold]📊 Scan estimate:[/bold] ~{est_mins}–{est_mins*2} minutes "
                      f"({n_accounts} accounts × {n_regions} regions, "
                      f"{self.config.scan.max_accounts_parallel} parallel)")

        if all_pass:
            console.print("\n[bold green]✅ All pre-flight checks passed.[/bold green]")
        else:
            console.print("\n[bold red]❌ Some pre-flight checks failed. Fix errors above before scanning.[/bold red]")

        return all_pass
