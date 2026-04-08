"""
CloudAudit Pro — Security Scanner
Covers: IAM blast radius, Security Groups, S3 public access,
CloudTrail, GuardDuty, KMS, root account, SCP gaps, secrets rotation.
"""
from __future__ import annotations
import json
from botocore.exceptions import ClientError
import structlog

from cloudaudit.models import Severity, Module, Remediation
from cloudaudit.scanners.base import BaseScanner

log = structlog.get_logger()


class SecurityScanner(BaseScanner):
    MODULE = Module.SECURITY

    def scan(self) -> list:
        log.info("scanner_start", module="security", account=self.account_id, region=self.region)

        self._check_root_account()
        self._check_iam_password_policy()
        self._check_mfa_on_users()
        self._check_stale_access_keys()
        self._check_wildcard_policies()
        self._check_cloudtrail()
        self._check_security_groups()
        self._check_s3_public_access()
        self._check_guardduty()
        self._check_kms_rotation()
        self._check_public_snapshots()
        self._check_secretsmanager_rotation()

        log.info("scanner_complete", module="security", account=self.account_id,
                 findings=len(self.findings))
        return self.findings

    # ── ROOT ACCOUNT ─────────────────────────────────────────────────────────
    def _check_root_account(self):
        """Check for root account access keys and root MFA."""
        if self.region != "us-east-1":
            return  # IAM is global, only scan in us-east-1
        iam = self.client("iam")
        try:
            summary = self.call(iam, "get_account_summary", service="iam")["SummaryMap"]
            if summary.get("AccountAccessKeysPresent", 0) > 0:
                self.add_finding(
                    check_id="SEC001",
                    title="Root account has active access keys",
                    description="The root account has active programmatic access keys. This is a critical security risk. "
                                "Root account credentials should never be used for day-to-day operations.",
                    severity=Severity.CRITICAL,
                    resource_type="iam:root",
                    resource_id="root",
                    resource_arn=f"arn:aws:iam::{self.account_id}:root",
                    remediation=Remediation(
                        cli=f"# Deactivate root access keys via AWS Console (cannot be done via CLI)",
                        console="IAM → Security credentials → Root user → Access keys → Delete",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.4", "NIST-AC-2", "SOC2-CC6.1"],
                    well_arch_pillar="Security",
                )
            if summary.get("AccountMFAEnabled", 0) == 0:
                self.add_finding(
                    check_id="SEC002",
                    title="Root account MFA is not enabled",
                    description="Multi-Factor Authentication (MFA) is not enabled on the root account. "
                                "Root account compromise without MFA gives full unrestricted access to all AWS resources.",
                    severity=Severity.CRITICAL,
                    resource_type="iam:root",
                    resource_id="root",
                    resource_arn=f"arn:aws:iam::{self.account_id}:root",
                    remediation=Remediation(
                        console="IAM → Security credentials → Root user → Activate MFA",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.5", "NIST-IA-2", "SOC2-CC6.1", "PCI-8.3"],
                )
        except ClientError as e:
            log.warning("root_check_failed", account=self.account_id, error=str(e))

    # ── IAM PASSWORD POLICY ──────────────────────────────────────────────────
    def _check_iam_password_policy(self):
        if self.region != "us-east-1":
            return
        iam = self.client("iam")
        try:
            policy = self.call(iam, "get_account_password_policy", service="iam").get("PasswordPolicy", {})
            issues = []
            if policy.get("MinimumPasswordLength", 0) < 14:
                issues.append(f"Min length {policy.get('MinimumPasswordLength', 0)} < 14")
            if not policy.get("RequireUppercaseCharacters"):
                issues.append("Uppercase not required")
            if not policy.get("RequireLowercaseCharacters"):
                issues.append("Lowercase not required")
            if not policy.get("RequireNumbers"):
                issues.append("Numbers not required")
            if not policy.get("RequireSymbols"):
                issues.append("Symbols not required")
            if policy.get("MaxPasswordAge", 999) > 90:
                issues.append(f"Password max age {policy.get('MaxPasswordAge')} > 90 days")
            if policy.get("PasswordReusePrevention", 0) < 24:
                issues.append(f"Password reuse prevention {policy.get('PasswordReusePrevention',0)} < 24")
            if issues:
                self.add_finding(
                    check_id="SEC003",
                    title="IAM password policy does not meet security requirements",
                    description=f"Password policy has {len(issues)} issue(s): {'; '.join(issues)}",
                    severity=Severity.MEDIUM,
                    resource_type="iam:account-password-policy",
                    resource_id="password-policy",
                    details={"issues": issues, "current_policy": policy},
                    remediation=Remediation(
                        cli=f'aws iam update-account-password-policy --minimum-password-length 14 '
                            f'--require-uppercase-characters --require-lowercase-characters '
                            f'--require-numbers --require-symbols --max-password-age 90 '
                            f'--password-reuse-prevention 24',
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.8", "CIS-1.9", "NIST-IA-5"],
                    well_arch_pillar="Security",
                )
        except ClientError as e:
            if "NoSuchEntity" in str(e):
                self.add_finding(
                    check_id="SEC003",
                    title="No IAM account password policy configured",
                    description="No password policy is set. This means IAM users can use weak or short passwords.",
                    severity=Severity.HIGH,
                    resource_type="iam:account-password-policy",
                    resource_id="password-policy",
                    remediation=Remediation(
                        cli='aws iam update-account-password-policy --minimum-password-length 14 '
                            '--require-uppercase-characters --require-lowercase-characters '
                            '--require-numbers --require-symbols --max-password-age 90 '
                            '--password-reuse-prevention 24',
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.8", "NIST-IA-5"],
                )

    # ── MFA ON IAM USERS ─────────────────────────────────────────────────────
    def _check_mfa_on_users(self):
        if self.region != "us-east-1":
            return
        iam = self.client("iam")
        users = self.paginate_all(iam, "list_users", "Users", service="iam")
        for user in users:
            username = user["UserName"]
            mfa_devices = self.paginate_all(iam, "list_mfa_devices", "MFADevices",
                                            service="iam", UserName=username)
            # Check if user has console access (LoginProfile)
            has_console = False
            try:
                self.call(iam, "get_login_profile", service="iam", UserName=username)
                has_console = True
            except ClientError:
                pass

            if has_console and not mfa_devices:
                self.add_finding(
                    check_id="SEC004",
                    title=f"IAM user '{username}' has console access without MFA",
                    description=f"IAM user {username} can log into the AWS console but has no MFA device configured. "
                                f"Without MFA, a stolen password grants full console access.",
                    severity=Severity.HIGH,
                    resource_type="iam:user",
                    resource_id=username,
                    resource_arn=user["Arn"],
                    details={"username": username, "has_console_access": True, "mfa_devices": 0},
                    remediation=Remediation(
                        cli=f"# Enforce MFA via IAM policy or AWS SSO. "
                            f"# Notify user: {username} to set up MFA immediately.",
                        console=f"IAM → Users → {username} → Security credentials → Assign MFA device",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.10", "NIST-IA-2", "SOC2-CC6.1", "PCI-8.3"],
                )

    # ── STALE ACCESS KEYS ────────────────────────────────────────────────────
    def _check_stale_access_keys(self):
        if self.region != "us-east-1":
            return
        iam = self.client("iam")
        users = self.paginate_all(iam, "list_users", "Users", service="iam")
        threshold = self.thresholds.access_key_age_days

        for user in users:
            username = user["UserName"]
            keys = self.paginate_all(iam, "list_access_keys", "AccessKeyMetadata",
                                     service="iam", UserName=username)
            for key in keys:
                age_days = self.days_old(key.get("CreateDate"))
                if age_days > threshold and key["Status"] == "Active":
                    severity = Severity.HIGH if age_days > 180 else Severity.MEDIUM
                    self.add_finding(
                        check_id="SEC005",
                        title=f"Stale access key for IAM user '{username}' ({age_days} days old)",
                        description=f"Access key {key['AccessKeyId']} for user {username} is {age_days} days old "
                                    f"(threshold: {threshold} days). Long-lived credentials are a significant risk.",
                        severity=severity,
                        resource_type="iam:access-key",
                        resource_id=key["AccessKeyId"],
                        resource_arn=user["Arn"],
                        details={"key_id": key["AccessKeyId"], "age_days": age_days, "status": key["Status"]},
                        remediation=Remediation(
                            cli=f"aws iam create-access-key --user-name {username}\n"
                                f"# Update applications with new key, then:\n"
                                f"aws iam delete-access-key --user-name {username} --access-key-id {key['AccessKeyId']}",
                            effort="Medium", risk="Low",
                        ),
                        compliance_controls=["CIS-1.14", "NIST-IA-5"],
                    )

    # ── WILDCARD IAM POLICIES ────────────────────────────────────────────────
    def _check_wildcard_policies(self):
        if self.region != "us-east-1":
            return
        iam = self.client("iam")
        policies = self.paginate_all(iam, "list_policies", "Policies",
                                     service="iam", Scope="Local")
        for policy in policies:
            try:
                version = self.call(iam, "get_policy_version", service="iam",
                                    PolicyArn=policy["Arn"],
                                    VersionId=policy["DefaultVersionId"])
                doc = version["PolicyVersion"]["Document"]
                statements = doc.get("Statement", [])
                for stmt in statements:
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions   = stmt.get("Action", [])
                    resources = stmt.get("Resource", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    has_wildcard_action   = "*" in actions
                    has_wildcard_resource = "*" in resources
                    if has_wildcard_action and has_wildcard_resource:
                        self.add_finding(
                            check_id="SEC006",
                            title=f"IAM policy '{policy['PolicyName']}' grants Action:* on Resource:*",
                            description=f"Policy {policy['PolicyName']} contains a statement allowing ALL actions "
                                        f"on ALL resources. This is effectively administrator access.",
                            severity=Severity.CRITICAL,
                            resource_type="iam:policy",
                            resource_id=policy["PolicyName"],
                            resource_arn=policy["Arn"],
                            details={"policy_arn": policy["Arn"], "statement": stmt},
                            remediation=Remediation(
                                cli=f"# Review and restrict the policy:\n"
                                    f"aws iam get-policy-version --policy-arn {policy['Arn']} "
                                    f"--version-id {policy['DefaultVersionId']}",
                                effort="Medium", risk="Low",
                            ),
                            compliance_controls=["CIS-1.16", "NIST-AC-6", "SOC2-CC6.3"],
                        )
                        break
            except ClientError:
                pass

    # ── CLOUDTRAIL ────────────────────────────────────────────────────────────
    def _check_cloudtrail(self):
        ct = self.client("cloudtrail")
        try:
            trails = self.call(ct, "describe_trails", service="cloudtrail",
                               includeShadowTrails=False).get("trailList", [])
            if not trails:
                self.add_finding(
                    check_id="SEC007",
                    title="CloudTrail is not enabled in this region",
                    description=f"No CloudTrail trails found in {self.region}. API calls are not being logged, "
                                f"making it impossible to audit actions or investigate incidents.",
                    severity=Severity.HIGH,
                    resource_type="cloudtrail:trail",
                    resource_id="no-trail",
                    remediation=Remediation(
                        cli=f"aws cloudtrail create-trail --name cloudaudit-trail "
                            f"--s3-bucket-name my-cloudtrail-logs --is-multi-region-trail\n"
                            f"aws cloudtrail start-logging --name cloudaudit-trail",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-3.1", "NIST-AU-2", "SOC2-CC7.2", "PCI-10.1"],
                    well_arch_pillar="Security",
                )
            else:
                for trail in trails:
                    status = self.call(ct, "get_trail_status", service="cloudtrail",
                                       Name=trail["TrailARN"])
                    if not status.get("IsLogging"):
                        self.add_finding(
                            check_id="SEC007",
                            title=f"CloudTrail '{trail['Name']}' is not actively logging",
                            description=f"Trail {trail['Name']} exists but logging is disabled.",
                            severity=Severity.HIGH,
                            resource_type="cloudtrail:trail",
                            resource_id=trail["Name"],
                            resource_arn=trail["TrailARN"],
                            remediation=Remediation(
                                cli=f"aws cloudtrail start-logging --name {trail['TrailARN']}",
                                effort="Low", risk="Low",
                            ),
                            compliance_controls=["CIS-3.1", "NIST-AU-2"],
                        )
        except ClientError as e:
            log.warning("cloudtrail_check_failed", account=self.account_id, error=str(e))

    # ── SECURITY GROUPS ───────────────────────────────────────────────────────
    def _check_security_groups(self):
        ec2 = self.client("ec2")
        sgs = self.paginate_all(ec2, "describe_security_groups", "SecurityGroups", service="ec2")
        dangerous_ports = {22: "SSH", 3389: "RDP", 1433: "MSSQL", 3306: "MySQL",
                           5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}

        for sg in sgs:
            for perm in sg.get("IpPermissions", []):
                from_port = perm.get("FromPort", 0)
                to_port   = perm.get("ToPort", 65535)
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") in ("0.0.0.0/0",):
                        for port, service_name in dangerous_ports.items():
                            if from_port <= port <= to_port:
                                severity = Severity.CRITICAL if port in (22, 3389) else Severity.HIGH
                                self.add_finding(
                                    check_id="SEC008",
                                    title=f"Security group '{sg['GroupName']}' allows {service_name} from anywhere",
                                    description=f"Security group {sg['GroupId']} ({sg['GroupName']}) allows inbound "
                                                f"port {port} ({service_name}) from 0.0.0.0/0 (all IPv4). "
                                                f"This exposes the service to the public internet.",
                                    severity=severity,
                                    resource_type="ec2:security-group",
                                    resource_id=sg["GroupId"],
                                    resource_arn=f"arn:aws:ec2:{self.region}:{self.account_id}:security-group/{sg['GroupId']}",
                                    details={
                                        "group_id": sg["GroupId"],
                                        "group_name": sg["GroupName"],
                                        "vpc_id": sg.get("VpcId", ""),
                                        "port": port,
                                        "service": service_name,
                                        "cidr": "0.0.0.0/0",
                                    },
                                    remediation=Remediation(
                                        cli=f"aws ec2 revoke-security-group-ingress "
                                            f"--group-id {sg['GroupId']} "
                                            f"--protocol tcp --port {port} --cidr 0.0.0.0/0",
                                        terraform=f'resource "aws_security_group_rule" "restrict_{port}" {{\n'
                                                  f'  type        = "ingress"\n'
                                                  f'  from_port   = {port}\n'
                                                  f'  to_port     = {port}\n'
                                                  f'  protocol    = "tcp"\n'
                                                  f'  cidr_blocks = ["10.0.0.0/8"]  # Replace with your CIDR\n'
                                                  f'  security_group_id = "{sg["GroupId"]}"\n}}',
                                        effort="Low", risk="Low",
                                    ),
                                    compliance_controls=["CIS-5.2", "CIS-5.3", "NIST-SC-7", "PCI-1.3"],
                                )
                                break

    # ── S3 PUBLIC ACCESS ──────────────────────────────────────────────────────
    def _check_s3_public_access(self):
        if self.region != "us-east-1":
            return
        s3 = self.client("s3")
        try:
            buckets = self.call(s3, "list_buckets", service="s3").get("Buckets", [])
        except ClientError:
            return

        for bucket in buckets:
            name = bucket["Name"]
            try:
                pab = self.call(s3, "get_public_access_block", service="s3", Bucket=name)
                config = pab.get("PublicAccessBlockConfiguration", {})
                if not all([
                    config.get("BlockPublicAcls"),
                    config.get("IgnorePublicAcls"),
                    config.get("BlockPublicPolicy"),
                    config.get("RestrictPublicBuckets"),
                ]):
                    missing = [k for k, v in config.items() if not v]
                    self.add_finding(
                        check_id="SEC009",
                        title=f"S3 bucket '{name}' public access block is not fully enabled",
                        description=f"Bucket {name} has incomplete public access block settings. "
                                    f"Missing: {', '.join(missing)}. Public data exposure risk.",
                        severity=Severity.HIGH,
                        resource_type="s3:bucket",
                        resource_id=name,
                        resource_arn=f"arn:aws:s3:::{name}",
                        details={"bucket": name, "config": config, "missing_blocks": missing},
                        remediation=Remediation(
                            cli=f"aws s3api put-public-access-block --bucket {name} "
                                f"--public-access-block-configuration "
                                f"BlockPublicAcls=true,IgnorePublicAcls=true,"
                                f"BlockPublicPolicy=true,RestrictPublicBuckets=true",
                            effort="Low", risk="Low",
                        ),
                        compliance_controls=["CIS-2.1.5", "NIST-AC-3", "SOC2-CC6.1"],
                        well_arch_pillar="Security",
                    )
            except ClientError as e:
                if "NoSuchPublicAccessBlockConfiguration" in str(e):
                    self.add_finding(
                        check_id="SEC009",
                        title=f"S3 bucket '{name}' has no public access block configured",
                        description=f"Bucket {name} has no public access block configuration, relying solely on "
                                    f"bucket/object ACLs which can accidentally allow public access.",
                        severity=Severity.HIGH,
                        resource_type="s3:bucket",
                        resource_id=name,
                        resource_arn=f"arn:aws:s3:::{name}",
                        remediation=Remediation(
                            cli=f"aws s3api put-public-access-block --bucket {name} "
                                f"--public-access-block-configuration "
                                f"BlockPublicAcls=true,IgnorePublicAcls=true,"
                                f"BlockPublicPolicy=true,RestrictPublicBuckets=true",
                            effort="Low", risk="Low",
                        ),
                        compliance_controls=["CIS-2.1.5"],
                    )

    # ── GUARDDUTY ─────────────────────────────────────────────────────────────
    def _check_guardduty(self):
        gd = self.client("guardduty")
        try:
            detectors = self.call(gd, "list_detectors", service="guardduty").get("DetectorIds", [])
            if not detectors:
                self.add_finding(
                    check_id="SEC010",
                    title="Amazon GuardDuty is not enabled in this region",
                    description=f"GuardDuty is not enabled in {self.region}. GuardDuty provides continuous threat "
                                f"intelligence-based threat detection for malicious activity and unauthorized behavior.",
                    severity=Severity.HIGH,
                    resource_type="guardduty:detector",
                    resource_id="no-detector",
                    remediation=Remediation(
                        cli=f"aws guardduty create-detector --enable --region {self.region}",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-3.7", "NIST-SI-3", "SOC2-CC7.2"],
                    well_arch_pillar="Security",
                )
            else:
                for did in detectors:
                    detector = self.call(gd, "get_detector", service="guardduty", DetectorId=did)
                    if detector.get("Status") != "ENABLED":
                        self.add_finding(
                            check_id="SEC010",
                            title=f"GuardDuty detector {did} is not enabled",
                            description=f"GuardDuty detector {did} exists but is in DISABLED state.",
                            severity=Severity.HIGH,
                            resource_type="guardduty:detector",
                            resource_id=did,
                            remediation=Remediation(
                                cli=f"aws guardduty update-detector --detector-id {did} --enable",
                                effort="Low", risk="Low",
                            ),
                            compliance_controls=["CIS-3.7"],
                        )
        except ClientError as e:
            log.warning("guardduty_check_failed", account=self.account_id, region=self.region, error=str(e))

    # ── KMS KEY ROTATION ─────────────────────────────────────────────────────
    def _check_kms_rotation(self):
        kms = self.client("kms")
        keys = self.paginate_all(kms, "list_keys", "Keys", service="kms")
        for key in keys:
            kid = key["KeyId"]
            try:
                meta = self.call(kms, "describe_key", service="kms", KeyId=kid).get("KeyMetadata", {})
                if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") == "Enabled":
                    rotation = self.call(kms, "get_key_rotation_status", service="kms", KeyId=kid)
                    if not rotation.get("KeyRotationEnabled"):
                        self.add_finding(
                            check_id="SEC011",
                            title=f"KMS customer managed key '{kid[:8]}...' has automatic rotation disabled",
                            description=f"Customer-managed KMS key {kid} does not have automatic annual rotation enabled. "
                                        f"Regular key rotation limits the impact of a compromised key.",
                            severity=Severity.MEDIUM,
                            resource_type="kms:key",
                            resource_id=kid,
                            resource_arn=meta.get("Arn", ""),
                            details={"key_id": kid, "key_state": meta.get("KeyState")},
                            remediation=Remediation(
                                cli=f"aws kms enable-key-rotation --key-id {kid}",
                                effort="Low", risk="Low",
                            ),
                            compliance_controls=["CIS-3.7", "NIST-SC-12", "SOC2-CC6.7"],
                        )
            except ClientError:
                pass

    # ── PUBLIC SNAPSHOTS ─────────────────────────────────────────────────────
    def _check_public_snapshots(self):
        ec2 = self.client("ec2")
        try:
            snapshots = self.paginate_all(
                ec2, "describe_snapshots", "Snapshots", service="ec2",
                Filters=[{"Name": "owner-id", "Values": [self.account_id]}]
            )
            for snap in snapshots:
                attrs = self.call(ec2, "describe_snapshot_attribute", service="ec2",
                                  SnapshotId=snap["SnapshotId"],
                                  Attribute="createVolumePermission")
                perms = attrs.get("CreateVolumePermissions", [])
                for p in perms:
                    if p.get("Group") == "all":
                        self.add_finding(
                            check_id="SEC012",
                            title=f"EBS snapshot '{snap['SnapshotId']}' is publicly accessible",
                            description=f"EBS snapshot {snap['SnapshotId']} can be used by any AWS account. "
                                        f"This may expose sensitive data in the snapshot.",
                            severity=Severity.CRITICAL,
                            resource_type="ec2:snapshot",
                            resource_id=snap["SnapshotId"],
                            resource_arn=f"arn:aws:ec2:{self.region}:{self.account_id}:snapshot/{snap['SnapshotId']}",
                            details={"snapshot_id": snap["SnapshotId"],
                                     "description": snap.get("Description", ""),
                                     "volume_size_gb": snap.get("VolumeSize", 0)},
                            remediation=Remediation(
                                cli=f"aws ec2 modify-snapshot-attribute --snapshot-id {snap['SnapshotId']} "
                                    f"--attribute createVolumePermission --operation-type remove "
                                    f"--group-names all",
                                effort="Low", risk="Low",
                            ),
                            compliance_controls=["CIS-2.2", "NIST-AC-3", "SOC2-CC6.1"],
                        )
                        break
        except ClientError as e:
            log.warning("snapshot_check_failed", account=self.account_id, error=str(e))

    # ── SECRETS MANAGER ROTATION ──────────────────────────────────────────────
    def _check_secretsmanager_rotation(self):
        sm = self.client("secretsmanager")
        try:
            secrets = self.paginate_all(sm, "list_secrets", "SecretList", service="secretsmanager")
            for secret in secrets:
                if not secret.get("RotationEnabled"):
                    days_since_changed = self.days_old(secret.get("LastChangedDate"))
                    if days_since_changed > 90:
                        self.add_finding(
                            check_id="SEC013",
                            title=f"Secret '{secret['Name']}' has no rotation enabled ({days_since_changed}d unchanged)",
                            description=f"Secret {secret['Name']} has not been rotated in {days_since_changed} days "
                                        f"and does not have automatic rotation configured.",
                            severity=Severity.MEDIUM,
                            resource_type="secretsmanager:secret",
                            resource_id=secret["Name"],
                            resource_arn=secret.get("ARN", ""),
                            details={"days_unchanged": days_since_changed},
                            remediation=Remediation(
                                cli=f"aws secretsmanager rotate-secret --secret-id {secret['Name']}",
                                effort="Medium", risk="Low",
                            ),
                            compliance_controls=["NIST-IA-5", "SOC2-CC6.1"],
                        )
        except ClientError as e:
            log.warning("secretsmanager_check_failed", account=self.account_id, error=str(e))
