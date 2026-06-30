# ☁️ CloudAudit Pro

**Enterprise AWS Multi-Account Audit Tool with AI Analysis**

Built by [Jigar Patel](https://jigarp77.github.io/) — a production-grade security, cost, and compliance audit tool for organizations running AWS at scale.

---

## What It Does

CloudAudit Pro scans every AWS account in your organization and delivers:

| Stakeholder | What they get | Time to insight |
|---|---|---|
| **CFO** | Executive PDF: `$47,230/mo recoverable. Top 3 actions to save $28K.` | < 2 min |
| **CISO** | Org risk score 0–100, CIS compliance %, top 3 attack vectors | < 2 min |
| **SRE Lead** | EOL services, cert expiries, EKS/RDS version drift with SLA tiers | < 5 min |
| **DevOps Eng** | Every finding has a copy-paste AWS CLI fix + Terraform snippet | < 5 min |
| **FinOps** | Excel pivot-table data: service × account × region × $ waste × effort | < 10 min |
| **Security Eng** | Auto-pushed to Security Hub — appears in existing workflow | Automatic |

---

## 9 Audit Modules

| Module | What it checks |
|---|---|
| **security** | IAM blast radius, wildcard policies, privilege escalation, public snapshots, SGs, CloudTrail, GuardDuty, KMS, Secrets Manager |
| **cost** | 6-source: Compute Optimizer + gp2→gp3 + RI/SP gaps + idle resources + S3 lifecycle + data transfer |
| **access** | Credential report, stale keys, cross-account roles, IAM Access Analyzer findings |
| **health** | EOL OS/AMI, ACM cert expiry, RDS/EKS version drift, Lambda deprecated runtimes |
| **network** | VPC flow logs, public IPs, WAF coverage on ALBs |
| **data_protection** | S3 versioning/encryption, RDS backup/encryption, EBS encryption, DynamoDB PITR |
| **compliance** | CIS AWS v2.0, AWS Well-Architected (6 pillars), SOC 2, PCI DSS v4.0, NIST 800-53 |
| **utilization** | P95 CloudWatch metrics for EC2, RDS, Lambda, ECS — not just averages |
| **ai** | Claude-powered TOP 10 action list, executive narrative, savings range, architectural antipatterns |

---

## Quick Start

### 1. Deploy IAM Role to Every Target Account

```bash
# Deploy CloudFormation stack in each target account
aws cloudformation deploy \
  --stack-name CloudAuditRole \
  --template-file iam/cloudaudit-role.yaml \
  --parameter-overrides MasterAccountId=123456789012 \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

### 2. Install

```bash
pip install -r requirements.txt
pip install -e .
```

### 3. Setup

```bash
cloudaudit setup        # Interactive wizard → creates config.yaml
cloudaudit validate     # Test all account credentials + IAM permissions
```

### 4. Scan

```bash
# Full scan, all modules
cloudaudit scan

# Security + cost only, production account, with AI
cloudaudit scan --module security --module cost --account production --ai

# Dry run (shows scope without scanning)
cloudaudit scan --dry-run

# Resume an interrupted scan
cloudaudit scan --resume

# Critical/High only, specific region
cloudaudit scan --severity CRITICAL --severity HIGH --region us-east-1
```

---

## CLI Reference

```
cloudaudit setup                          # Interactive config wizard
cloudaudit validate [--account prod]      # Pre-flight: test creds + perms + estimate time
cloudaudit scan [OPTIONS]                 # Run audit
cloudaudit report [--run RUN_ID]          # Re-generate reports from existing scan data
cloudaudit diff [--run-a A] [--run-b B]   # What changed between two runs?
cloudaudit suppress add --arn ... --reason "..." --expires 90d
cloudaudit suppress list [--expired]
cloudaudit version
```

### Scan options

| Flag | Description |
|---|---|
| `--module security,cost` | Run specific modules only |
| `--account prod,staging` | Limit to specific account IDs or names |
| `--region us-east-1` | Limit to specific regions |
| `--severity CRITICAL,HIGH` | Only report at or above this severity |
| `--ai` | Enable AI analysis (requires `ANTHROPIC_API_KEY`) |
| `--no-ai` | Disable AI analysis (overrides config) |
| `--dry-run` | Show scope without scanning |
| `--resume` | Skip accounts with completed checkpoints |
| `--skip-preflight` | Skip pre-flight validation |

---

## Report Artifacts

Each scan run generates 4 artifacts in `./output/`:

| Artifact | Audience | Contents |
|---|---|---|
| `cloudaudit-{run}.html` | Engineer | Interactive SPA — filterable findings, expandable runbooks with copy-paste CLI fix |
| `cloudaudit-{run}-executive.pdf` | CFO / CISO | 2-page executive summary — risk score, $ savings, top findings, trend |
| `cloudaudit-{run}.xlsx` | FinOps | 1 tab/module, PivotTable-ready, sorted by $ impact |
| `cloudaudit-{run}.sarif` | Security Hub / GitHub | SARIF 2.1.0 + ASFF format for automated ingestion |

---

## Delta Tracking

Every run is compared to the prior run:

- 🔴 **NEW** — appeared since last scan
- 🟡 **PERSISTENT** — existed in last scan too (with `first_seen` date preserved)
- 🟢 **RESOLVED** — was in last scan, gone now

Shown in the HTML dashboard header, Slack notification, and email subject.

---

## Suppression Rules

Known exceptions never count toward stats and are tracked separately.

```bash
# Suppress a specific finding
cloudaudit suppress add \
  --arn "arn:aws:ec2:*:*:security-group/sg-12345abc" \
  --check-id SEC008 \
  --reason "Bastion host, intentionally public SSH" \
  --approver "security@company.com" \
  --expires 90

# List all suppressions
cloudaudit suppress list

# List including expired
cloudaudit suppress list --expired
```

Rules support glob patterns: `arn:aws:s3:::public-*` matches any bucket starting with `public-`.

---

## Optional Integrations

All integrations are disabled by default. Enable in `config.yaml`:

| Integration | What it does |
|---|---|
| **Slack** | Post scan summary + critical alerts to a channel |
| **Amazon SES** | Email executive PDF to configured recipients |
| **S3 Archival** | Upload all run artifacts (JSON/HTML/PDF/XLSX) to S3 |
| **Security Hub** | Push ASFF-format findings — appear alongside GuardDuty/Inspector |
| **Jira** | Auto-create tickets for NEW Critical/High findings (runbook pre-filled) |

---

## IAM Permissions Required

CloudAudit Pro is **100% read-only**. The CloudFormation template creates a role with:

- `ReadOnlyAccess` (AWS managed)
- `SecurityAudit` (AWS managed)
- Extended read-only for: IAM credential report, Cost Explorer, Compute Optimizer, AWS Health, Support (Trusted Advisor), Access Analyzer, CloudWatch GetMetric, WAF, Organizations

**Zero write permissions at any point.**

---

## CI/CD Integration

### Jenkins

```bash
# Run with parameters
jenkins.createBuild('CloudAudit', {MODULES: 'security,cost', ENABLE_AI: true})
```

See [`Jenkinsfile`](Jenkinsfile) — includes HTML artifact publishing and Slack failure alerts.

### GitHub Actions

```bash
# Manual trigger
gh workflow run audit.yml -f enable_ai=true -f modules=security
```

See [`.github/workflows/audit.yml`](.github/workflows/audit.yml) — includes SARIF upload to GitHub Security tab.

### Docker

```bash
docker build -t cloudaudit-pro .

docker run --rm \
  -v $(pwd)/config.yaml:/app/config.yaml \
  -v $(pwd)/output:/app/output \
  -v $(pwd)/runs:/app/runs \
  -e AWS_ACCESS_KEY_ID \
  -e AWS_SECRET_ACCESS_KEY \
  -e AWS_SESSION_TOKEN \
  -e ANTHROPIC_API_KEY \
  cloudaudit-pro scan
```

---

## Architecture

```
CLI / Jenkins / GitHub Actions
  → Pre-flight Validator (fail fast — test all accounts before scanning)
  → STS Credential Cache (session reuse, 5-min TTL margin)
  → Parallel Scanner (token bucket rate limiter, paginator-first, checkpoints)
      ├── SecurityScanner     (13 checks, IAM blast radius, 5-layer analysis)
      ├── CostScanner         (11 checks, 6-source intelligence)
      ├── AccessScanner       (5 checks, credential report, Access Analyzer)
      ├── HealthScanner       (7 checks, EOL, cert expiry, version drift)
      ├── NetworkScanner      (3 checks, flow logs, WAF)
      └── DataProtectionScanner (6 checks, S3/RDS/EBS/DynamoDB)
  → Suppression Filter (ARN glob + check_id + account + expiry matching)
  → Delta Engine (NEW / PERSISTENT / RESOLVED vs prior run)
  → Claude AI Analyzer (optional: TOP 10, risk score, savings range, narrative)
  → Report Generator
      ├── HTML (interactive SPA with runbooks + filters)
      ├── PDF  (2-page executive, WeasyPrint)
      ├── XLSX (FinOps pivot-table ready, 1 tab/module)
      └── SARIF/ASFF (Security Hub + GitHub Security)
  → Integration Layer
      ├── Slack webhook
      ├── SES email (PDF attached)
      ├── S3 archival
      ├── Security Hub ASFF push
      └── Jira ticket creation
```

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `AWS_ACCESS_KEY_ID` | Yes (or instance role) | AWS credentials for master account |
| `AWS_SECRET_ACCESS_KEY` | Yes (or instance role) | AWS credentials |
| `AWS_SESSION_TOKEN` | No | For temporary credentials |
| `ANTHROPIC_API_KEY` | Only with `--ai` | Claude API key for AI analysis |
| `JIRA_API_TOKEN` | Only with Jira enabled | Jira API token |
| `CLOUDAUDIT_TRIGGER` | No | Set to `jenkins` or `github-actions` for manifest tracking |

---

## License

MIT — Built by [JIGAR](https://jigarp77.github.io/)
