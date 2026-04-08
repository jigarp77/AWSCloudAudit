"""
CloudAudit Pro — Access, Health, Network & Data Protection Scanners
"""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
from botocore.exceptions import ClientError
import structlog

from cloudaudit.models import Severity, Module, Remediation
from cloudaudit.scanners.base import BaseScanner

log = structlog.get_logger()


# ═══════════════════════════════════════════════════════════════════════════════
# ACCESS SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

class AccessScanner(BaseScanner):
    MODULE = Module.ACCESS

    def scan(self) -> list:
        log.info("scanner_start", module="access", account=self.account_id, region=self.region)
        if self.region == "us-east-1":
            self._check_credential_report()
            self._check_users_with_both_access_types()
            self._check_iam_access_analyzer()
            self._check_cross_account_roles()
        log.info("scanner_complete", module="access", account=self.account_id, findings=len(self.findings))
        return self.findings

    def _check_credential_report(self):
        iam = self.client("iam")
        try:
            self.call(iam, "generate_credential_report", service="iam")
            import time; time.sleep(2)
            resp = self.call(iam, "get_credential_report", service="iam")
            import csv, io
            lines = resp["Content"].decode("utf-8").splitlines()
            reader = csv.DictReader(lines)
            threshold = self.thresholds.access_key_age_days

            for row in reader:
                user = row.get("user", "")
                if user == "<root_account>":
                    continue
                for key_num in ["1", "2"]:
                    key_active   = row.get(f"access_key_{key_num}_active", "false") == "true"
                    key_last_used = row.get(f"access_key_{key_num}_last_used_date", "N/A")
                    if key_active and key_last_used not in ("N/A", "no_information"):
                        try:
                            last_used = datetime.fromisoformat(key_last_used.replace("Z", "+00:00"))
                            days_unused = self.days_old(last_used)
                            if days_unused > threshold:
                                self.add_finding(
                                    check_id="ACC001",
                                    title=f"User '{user}' access key {key_num} unused for {days_unused} days",
                                    description=f"IAM user {user}'s access key {key_num} is active but has not been "
                                                f"used in {days_unused} days (threshold: {threshold}). "
                                                f"Unused credentials should be deactivated.",
                                    severity=Severity.MEDIUM,
                                    resource_type="iam:user",
                                    resource_id=user,
                                    details={"user": user, "key_num": key_num, "days_unused": days_unused},
                                    remediation=Remediation(
                                        cli=f"# Find the key ID first:\n"
                                            f"aws iam list-access-keys --user-name {user}\n"
                                            f"# Then deactivate:\n"
                                            f"aws iam update-access-key --user-name {user} "
                                            f"--access-key-id <KEY_ID> --status Inactive",
                                        effort="Low", risk="Low",
                                    ),
                                    compliance_controls=["CIS-1.12", "NIST-AC-2"],
                                )
                        except ValueError:
                            pass
        except ClientError as e:
            log.warning("credential_report_failed", account=self.account_id, error=str(e))

    def _check_users_with_both_access_types(self):
        iam = self.client("iam")
        users = self.paginate_all(iam, "list_users", "Users", service="iam")
        for user in users:
            uname = user["UserName"]
            has_console = False
            try:
                self.call(iam, "get_login_profile", service="iam", UserName=uname)
                has_console = True
            except ClientError:
                pass
            keys = self.paginate_all(iam, "list_access_keys", "AccessKeyMetadata",
                                     service="iam", UserName=uname)
            has_prog = any(k["Status"] == "Active" for k in keys)
            if has_console and has_prog:
                self.add_finding(
                    check_id="ACC002",
                    title=f"IAM user '{uname}' has both console and programmatic access",
                    description=f"User {uname} has both AWS console login and active access keys. "
                                f"This increases the attack surface. Human users should use SSO; "
                                f"service accounts should not have console access.",
                    severity=Severity.LOW,
                    resource_type="iam:user",
                    resource_id=uname,
                    resource_arn=user["Arn"],
                    remediation=Remediation(
                        cli=f"# If service account, remove console:\n"
                            f"aws iam delete-login-profile --user-name {uname}\n"
                            f"# If human user, remove access keys and use SSO instead",
                        effort="Medium", risk="Low",
                    ),
                    compliance_controls=["CIS-1.15", "NIST-AC-2"],
                )

    def _check_iam_access_analyzer(self):
        aa = self.client("accessanalyzer")
        try:
            analyzers = self.call(aa, "list_analyzers", service="access-analyzer").get("analyzers", [])
            if not analyzers:
                self.add_finding(
                    check_id="ACC003",
                    title="IAM Access Analyzer is not enabled in this account",
                    description="IAM Access Analyzer identifies resources shared externally. "
                                "Without it, you have no automated way to detect unintended public access.",
                    severity=Severity.MEDIUM,
                    resource_type="accessanalyzer:analyzer",
                    resource_id="no-analyzer",
                    remediation=Remediation(
                        cli=f"aws accessanalyzer create-analyzer "
                            f"--analyzer-name cloudaudit-analyzer "
                            f"--type ACCOUNT "
                            f"--region {self.region}",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-1.20", "NIST-AC-3"],
                )
            else:
                for analyzer in analyzers:
                    findings = self.paginate_all(aa, "list_findings", "findings",
                                                 service="access-analyzer",
                                                 analyzerArn=analyzer["arn"],
                                                 filter={"status": {"eq": ["ACTIVE"]}})
                    for f in findings[:20]:  # Cap at 20 per analyzer
                        self.add_finding(
                            check_id="ACC004",
                            title=f"Access Analyzer: {f.get('resourceType','resource')} has external access",
                            description=f"IAM Access Analyzer found resource {f.get('resource','')} "
                                        f"is accessible from {f.get('principal', {}).get('AWS', 'external')}. "
                                        f"Verify this is intentional.",
                            severity=Severity.HIGH,
                            resource_type=f.get("resourceType", "aws:resource"),
                            resource_id=f.get("id", ""),
                            resource_arn=f.get("resource", ""),
                            details={"finding_id": f.get("id"), "resource_type": f.get("resourceType"),
                                     "principal": f.get("principal")},
                            remediation=Remediation(
                                console="IAM → Access Analyzer → Archive or fix the finding",
                                effort="Medium", risk="Low",
                            ),
                            compliance_controls=["CIS-1.20", "NIST-AC-3"],
                        )
        except ClientError as e:
            log.warning("access_analyzer_failed", account=self.account_id, error=str(e))

    def _check_cross_account_roles(self):
        iam = self.client("iam")
        roles = self.paginate_all(iam, "list_roles", "Roles", service="iam")
        for role in roles:
            try:
                import json, urllib.parse
                doc = role.get("AssumeRolePolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(urllib.parse.unquote(doc))
                for stmt in doc.get("Statement", []):
                    principal = stmt.get("Principal", {})
                    aws_principals = principal.get("AWS", []) if isinstance(principal, dict) else []
                    if isinstance(aws_principals, str):
                        aws_principals = [aws_principals]
                    for p in aws_principals:
                        if "arn:aws:iam::" in p and self.account_id not in p and "*" not in p:
                            self.add_finding(
                                check_id="ACC005",
                                title=f"Role '{role['RoleName']}' trusts an external account",
                                description=f"IAM role {role['RoleName']} allows cross-account access from "
                                            f"{p}. Verify this is intentional and the external account is trusted.",
                                severity=Severity.INFO,
                                resource_type="iam:role",
                                resource_id=role["RoleName"],
                                resource_arn=role["Arn"],
                                details={"role": role["RoleName"], "trusted_principal": p},
                                remediation=Remediation(
                                    cli=f"aws iam get-role --role-name {role['RoleName']}",
                                    effort="Low", risk="Low",
                                ),
                                compliance_controls=["CIS-1.16", "NIST-AC-2"],
                            )
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════════════
# HEALTH SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

class HealthScanner(BaseScanner):
    MODULE = Module.HEALTH

    # EOL OS/AMI detection
    EOL_PATTERNS = {
        "Amazon Linux":    {"versions": ["2018", "amzn-ami"], "severity": Severity.HIGH},
        "Ubuntu 18.04":    {"versions": ["ubuntu-18.04", "bionic"], "severity": Severity.HIGH},
        "Ubuntu 20.04":    {"versions": ["ubuntu-20.04", "focal"], "severity": Severity.MEDIUM},
        "Windows 2012":    {"versions": ["Windows_Server-2012", "win-2012"], "severity": Severity.CRITICAL},
        "Windows 2016":    {"versions": ["Windows_Server-2016"], "severity": Severity.MEDIUM},
        "CentOS 7":        {"versions": ["CentOS Linux 7", "centos7"], "severity": Severity.HIGH},
        "RHEL 7":          {"versions": ["RHEL-7", "rhel-7"], "severity": Severity.HIGH},
        "Python 3.8":      {"versions": ["python3.8"], "severity": Severity.HIGH},
        "Python 3.9":      {"versions": ["python3.9"], "severity": Severity.MEDIUM},
        "Node.js 16":      {"versions": ["nodejs16.x"], "severity": Severity.HIGH},
        "Node.js 18":      {"versions": ["nodejs18.x"], "severity": Severity.MEDIUM},
        "Ruby 2.7":        {"versions": ["ruby2.7"], "severity": Severity.HIGH},
        "Java 8":          {"versions": ["java8"], "severity": Severity.HIGH},
    }

    def scan(self) -> list:
        log.info("scanner_start", module="health", account=self.account_id, region=self.region)
        self._check_aws_health_events()
        self._check_ec2_eol_amis()
        self._check_acm_cert_expiry()
        self._check_rds_versions()
        self._check_lambda_eol_runtimes()
        self._check_eks_versions()
        log.info("scanner_complete", module="health", account=self.account_id, findings=len(self.findings))
        return self.findings

    def _check_aws_health_events(self):
        if self.region != "us-east-1":
            return
        health = self.client("health")
        try:
            events = self.paginate_all(health, "describe_events", "events", service="health",
                                       filter={
                                           "eventStatusCodes": ["open", "upcoming"],
                                           "regions": [self.region],
                                       })
            for event in events[:25]:
                sev_map = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
                self.add_finding(
                    check_id="HLTH001",
                    title=f"AWS Health: {event.get('eventTypeCode','Unknown event')}",
                    description=f"Active AWS Health event affecting your account: "
                                f"{event.get('eventTypeCode')} in {event.get('region', 'global')}. "
                                f"Status: {event.get('statusCode')}.",
                    severity=sev_map.get(event.get("eventScopeCode", "LOW"), Severity.LOW),
                    resource_type="aws:health-event",
                    resource_id=event.get("arn", "").split("/")[-1],
                    resource_arn=event.get("arn", ""),
                    details={"event_code": event.get("eventTypeCode"),
                             "region": event.get("region"),
                             "status": event.get("statusCode"),
                             "start_time": str(event.get("startTime", ""))},
                    remediation=Remediation(
                        console="AWS Console → Health Dashboard → View event details",
                        effort="Medium", risk="Medium",
                    ),
                    compliance_controls=[],
                    well_arch_pillar="Reliability",
                )
        except ClientError as e:
            if "SubscriptionRequiredException" in str(e):
                log.info("health_api_requires_business_support", account=self.account_id)
            else:
                log.warning("health_check_failed", error=str(e))

    def _check_ec2_eol_amis(self):
        ec2 = self.client("ec2")
        reservations = self.paginate_all(ec2, "describe_instances", "Reservations", service="ec2",
                                         Filters=[{"Name": "instance-state-name", "Values": ["running"]}])
        for res in reservations:
            for inst in res.get("Instances", []):
                ami_id = inst.get("ImageId", "")
                if not ami_id:
                    continue
                try:
                    images = self.call(ec2, "describe_images", service="ec2",
                                       ImageIds=[ami_id]).get("Images", [])
                    if images:
                        ami_name = images[0].get("Name", "") + " " + images[0].get("Description", "")
                        ami_lower = ami_name.lower()
                        iid  = inst["InstanceId"]
                        tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}

                        for eol_name, info in self.EOL_PATTERNS.items():
                            if any(pattern.lower() in ami_lower for pattern in info["versions"]):
                                self.add_finding(
                                    check_id="HLTH002",
                                    title=f"EC2 '{tags.get('Name', iid)}' runs EOL OS: {eol_name}",
                                    description=f"Instance {iid} is running an end-of-life operating system "
                                                f"({eol_name}) which no longer receives security patches. "
                                                f"AMI: {ami_id} ({images[0].get('Name','')})",
                                    severity=info["severity"],
                                    resource_type="ec2:instance",
                                    resource_id=iid,
                                    resource_arn=f"arn:aws:ec2:{self.region}:{self.account_id}:instance/{iid}",
                                    details={"instance_id": iid, "ami_id": ami_id,
                                             "eol_os": eol_name, "tags": tags},
                                    remediation=Remediation(
                                        cli=f"# Create new instance with updated AMI, migrate workload, terminate old",
                                        effort="High", risk="Medium",
                                    ),
                                    compliance_controls=["CIS-6.1", "NIST-SI-2"],
                                    well_arch_pillar="Security",
                                )
                                break
                except ClientError:
                    pass

    def _check_acm_cert_expiry(self):
        acm = self.client("acm")
        certs = self.paginate_all(acm, "list_certificates", "CertificateSummaryList", service="acm")
        warn_days     = self.thresholds.cert_expiry_warn_days
        critical_days = self.thresholds.cert_expiry_critical_days

        for cert in certs:
            arn = cert["CertificateArn"]
            try:
                detail = self.call(acm, "describe_certificate", service="acm",
                                   CertificateArn=arn).get("Certificate", {})
                expiry = detail.get("NotAfter")
                if expiry:
                    days_left = -self.days_old(expiry)  # negative = future
                    if days_left < critical_days:
                        sev = Severity.CRITICAL
                        msg = f"expires in {days_left} days — IMMEDIATE ACTION REQUIRED"
                    elif days_left < warn_days:
                        sev = Severity.HIGH
                        msg = f"expires in {days_left} days"
                    else:
                        continue

                    domain = detail.get("DomainName", cert.get("DomainName", "unknown"))
                    self.add_finding(
                        check_id="HLTH003",
                        title=f"ACM certificate for '{domain}' {msg}",
                        description=f"SSL/TLS certificate {arn.split('/')[-1]} for domain {domain} "
                                    f"{msg}. Expired certificates cause service outages and browser warnings.",
                        severity=sev,
                        resource_type="acm:certificate",
                        resource_id=arn.split("/")[-1],
                        resource_arn=arn,
                        details={"domain": domain, "days_left": days_left,
                                 "expiry": str(expiry), "status": detail.get("Status")},
                        remediation=Remediation(
                            cli=f"aws acm renew-certificate --certificate-arn {arn}",
                            console="ACM → Certificates → Select cert → Renew",
                            effort="Low", risk="Low",
                        ),
                        compliance_controls=["NIST-SC-8", "PCI-4.1"],
                        well_arch_pillar="Reliability",
                    )
            except ClientError:
                pass

    def _check_rds_versions(self):
        rds = self.client("rds")
        instances = self.paginate_all(rds, "describe_db_instances", "DBInstances", service="rds")
        eol_versions = {
            "mysql": ["5.6", "5.7"],
            "postgres": ["11", "12"],
            "mariadb": ["10.3", "10.4"],
            "oracle-ee": ["12.2"],
        }
        for db in instances:
            engine  = db.get("Engine", "")
            version = db.get("EngineVersion", "")
            did     = db["DBInstanceIdentifier"]

            if not db.get("AutoMinorVersionUpgrade"):
                self.add_finding(
                    check_id="HLTH004",
                    title=f"RDS '{did}' has auto minor version upgrade disabled",
                    description=f"RDS instance {did} ({engine} {version}) has AutoMinorVersionUpgrade=false. "
                                f"Minor version upgrades include important security patches.",
                    severity=Severity.MEDIUM,
                    resource_type="rds:instance",
                    resource_id=did,
                    resource_arn=db.get("DBInstanceArn", ""),
                    remediation=Remediation(
                        cli=f"aws rds modify-db-instance --db-instance-identifier {did} "
                            f"--auto-minor-version-upgrade --apply-immediately",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-6.1", "NIST-SI-2"],
                    well_arch_pillar="Reliability",
                )

            for eol_engine, eol_vers in eol_versions.items():
                if engine == eol_engine and any(version.startswith(v) for v in eol_vers):
                    self.add_finding(
                        check_id="HLTH005",
                        title=f"RDS '{did}' runs EOL engine version: {engine} {version}",
                        description=f"RDS instance {did} is running {engine} {version} which is approaching or past "
                                    f"end of life. AWS will force upgrade or no longer provide patches.",
                        severity=Severity.HIGH,
                        resource_type="rds:instance",
                        resource_id=did,
                        resource_arn=db.get("DBInstanceArn", ""),
                        details={"engine": engine, "version": version},
                        remediation=Remediation(
                            cli=f"aws rds modify-db-instance --db-instance-identifier {did} "
                                f"--engine-version <latest_version> --apply-immediately",
                            effort="High", risk="High",
                        ),
                        compliance_controls=["CIS-6.1", "NIST-SI-2"],
                        well_arch_pillar="Reliability",
                    )
                    break

    def _check_lambda_eol_runtimes(self):
        lmb = self.client("lambda")
        functions = self.paginate_all(lmb, "list_functions", "Functions", service="lambda")
        eol_runtimes = {
            "python3.8":  Severity.HIGH,
            "python3.9":  Severity.MEDIUM,
            "nodejs14.x": Severity.CRITICAL,
            "nodejs16.x": Severity.HIGH,
            "ruby2.7":    Severity.HIGH,
            "java8":      Severity.HIGH,
            "go1.x":      Severity.MEDIUM,
            "dotnet6":    Severity.MEDIUM,
        }
        for fn in functions:
            runtime = fn.get("Runtime", "")
            fname   = fn["FunctionName"]
            if runtime in eol_runtimes:
                self.add_finding(
                    check_id="HLTH006",
                    title=f"Lambda '{fname}' uses deprecated runtime: {runtime}",
                    description=f"Lambda function {fname} uses runtime {runtime} which is deprecated or EOL. "
                                f"AWS will block creation/updates for deprecated runtimes and eventually stop executing them.",
                    severity=eol_runtimes[runtime],
                    resource_type="lambda:function",
                    resource_id=fname,
                    resource_arn=fn["FunctionArn"],
                    details={"runtime": runtime, "last_modified": fn.get("LastModified")},
                    remediation=Remediation(
                        cli=f"aws lambda update-function-configuration "
                            f"--function-name {fname} --runtime <new_runtime>",
                        effort="Medium", risk="Medium",
                    ),
                    compliance_controls=["NIST-SI-2", "CIS-6.1"],
                    well_arch_pillar="Reliability",
                )

    def _check_eks_versions(self):
        eks = self.client("eks")
        LATEST_EKS = "1.29"
        try:
            clusters = self.paginate_all(eks, "list_clusters", "clusters", service="eks")
            for cluster_name in clusters:
                cluster = self.call(eks, "describe_cluster", service="eks",
                                    name=cluster_name).get("cluster", {})
                version = cluster.get("version", "")
                try:
                    major, minor = version.split(".")
                    latest_major, latest_minor = LATEST_EKS.split(".")
                    if int(minor) < int(latest_minor) - 2:
                        sev = Severity.HIGH if int(minor) < int(latest_minor) - 3 else Severity.MEDIUM
                        self.add_finding(
                            check_id="HLTH007",
                            title=f"EKS cluster '{cluster_name}' is on version {version} (latest: {LATEST_EKS})",
                            description=f"EKS cluster {cluster_name} is running Kubernetes {version}. "
                                        f"Latest stable is {LATEST_EKS}. Older versions lose AWS support "
                                        f"and may have unpatched CVEs.",
                            severity=sev,
                            resource_type="eks:cluster",
                            resource_id=cluster_name,
                            resource_arn=cluster.get("arn", ""),
                            details={"current_version": version, "latest_version": LATEST_EKS},
                            remediation=Remediation(
                                cli=f"aws eks update-cluster-version --name {cluster_name} "
                                    f"--kubernetes-version {LATEST_EKS}",
                                effort="High", risk="High",
                            ),
                            compliance_controls=["NIST-SI-2"],
                            well_arch_pillar="Reliability",
                        )
                except ValueError:
                    pass
        except ClientError as e:
            log.warning("eks_check_failed", account=self.account_id, error=str(e))


# ═══════════════════════════════════════════════════════════════════════════════
# NETWORK SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

class NetworkScanner(BaseScanner):
    MODULE = Module.NETWORK

    def scan(self) -> list:
        log.info("scanner_start", module="network", account=self.account_id, region=self.region)
        self._check_vpc_flow_logs()
        self._check_public_resources()
        self._check_waf_on_albs()
        log.info("scanner_complete", module="network", account=self.account_id, findings=len(self.findings))
        return self.findings

    def _check_vpc_flow_logs(self):
        ec2 = self.client("ec2")
        vpcs = self.paginate_all(ec2, "describe_vpcs", "Vpcs", service="ec2")
        for vpc in vpcs:
            vid = vpc["VpcId"]
            flow_logs = self.call(ec2, "describe_flow_logs", service="ec2",
                                  Filters=[{"Name": "resource-id", "Values": [vid]}]).get("FlowLogs", [])
            active = [fl for fl in flow_logs if fl.get("FlowLogStatus") == "ACTIVE"]
            if not active:
                self.add_finding(
                    check_id="NET001",
                    title=f"VPC '{vid}' has no active flow logs",
                    description=f"VPC {vid} does not have active VPC Flow Logs enabled. Without flow logs, "
                                f"network traffic to/from resources cannot be monitored or analyzed for security incidents.",
                    severity=Severity.MEDIUM,
                    resource_type="ec2:vpc",
                    resource_id=vid,
                    resource_arn=f"arn:aws:ec2:{self.region}:{self.account_id}:vpc/{vid}",
                    details={"vpc_id": vid, "is_default": vpc.get("IsDefault", False)},
                    remediation=Remediation(
                        cli=f"aws ec2 create-flow-logs --resource-type VPC "
                            f"--resource-ids {vid} "
                            f"--traffic-type ALL "
                            f"--log-destination-type cloud-watch-logs "
                            f"--log-group-name /aws/vpc/flowlogs",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-3.9", "NIST-AU-2", "PCI-10.3"],
                    well_arch_pillar="Security",
                )

    def _check_public_resources(self):
        ec2 = self.client("ec2")
        reservations = self.paginate_all(ec2, "describe_instances", "Reservations", service="ec2",
                                         Filters=[{"Name": "instance-state-name", "Values": ["running"]}])
        for res in reservations:
            for inst in res.get("Instances", []):
                if inst.get("PublicIpAddress") and not inst.get("SubnetId", "").startswith("subnet-"):
                    iid   = inst["InstanceId"]
                    tags  = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                    self.add_finding(
                        check_id="NET002",
                        title=f"EC2 '{tags.get('Name', iid)}' has a public IP address",
                        description=f"Instance {iid} has public IP {inst.get('PublicIpAddress')}. "
                                    f"Verify this is intentional. Workloads behind a load balancer should not "
                                    f"have public IPs directly.",
                        severity=Severity.INFO,
                        resource_type="ec2:instance",
                        resource_id=iid,
                        details={"public_ip": inst.get("PublicIpAddress"),
                                 "instance_type": inst.get("InstanceType")},
                        well_arch_pillar="Security",
                    )

    def _check_waf_on_albs(self):
        elbv2   = self.client("elbv2")
        waf     = self.client("wafv2")
        lbs     = self.paginate_all(elbv2, "describe_load_balancers", "LoadBalancers", service="elbv2")

        for lb in lbs:
            if lb.get("Type") != "application":
                continue
            arn  = lb["LoadBalancerArn"]
            name = lb["LoadBalancerName"]
            if lb.get("Scheme") != "internet-facing":
                continue
            try:
                assoc = self.call(waf, "get_web_acl_for_resource", service="wafv2",
                                  ResourceArn=arn)
                if not assoc.get("WebACL"):
                    self.add_finding(
                        check_id="NET003",
                        title=f"Internet-facing ALB '{name}' has no WAF WebACL attached",
                        description=f"Application Load Balancer {name} is internet-facing but has no AWS WAF "
                                    f"WebACL protecting it. Without WAF, it is vulnerable to common web attacks "
                                    f"(SQLi, XSS, DDoS).",
                        severity=Severity.MEDIUM,
                        resource_type="elbv2:loadbalancer",
                        resource_id=name,
                        resource_arn=arn,
                        remediation=Remediation(
                            cli=f"aws wafv2 associate-web-acl "
                                f"--web-acl-arn <your-web-acl-arn> "
                                f"--resource-arn {arn}",
                            effort="Medium", risk="Low",
                        ),
                        compliance_controls=["NIST-SC-5", "PCI-6.6"],
                        well_arch_pillar="Security",
                    )
            except ClientError:
                pass


# ═══════════════════════════════════════════════════════════════════════════════
# DATA PROTECTION SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

class DataProtectionScanner(BaseScanner):
    MODULE = Module.DATA_PROTECTION

    def scan(self) -> list:
        log.info("scanner_start", module="data_protection", account=self.account_id, region=self.region)
        self._check_s3_versioning()
        self._check_rds_backup_and_encryption()
        self._check_ebs_encryption()
        self._check_dynamodb_pitr()
        log.info("scanner_complete", module="data_protection", account=self.account_id, findings=len(self.findings))
        return self.findings

    def _check_s3_versioning(self):
        if self.region != "us-east-1":
            return
        s3 = self.client("s3")
        try:
            buckets = self.call(s3, "list_buckets", service="s3").get("Buckets", [])
            for bucket in buckets:
                name = bucket["Name"]
                try:
                    versioning = self.call(s3, "get_bucket_versioning", service="s3", Bucket=name)
                    status = versioning.get("Status", "Disabled")
                    if status != "Enabled":
                        self.add_finding(
                            check_id="DATA001",
                            title=f"S3 bucket '{name}' does not have versioning enabled",
                            description=f"S3 bucket {name} does not have versioning enabled. "
                                        f"Without versioning, accidentally deleted or overwritten objects cannot be recovered.",
                            severity=Severity.MEDIUM,
                            resource_type="s3:bucket",
                            resource_id=name,
                            resource_arn=f"arn:aws:s3:::{name}",
                            remediation=Remediation(
                                cli=f"aws s3api put-bucket-versioning --bucket {name} "
                                    f"--versioning-configuration Status=Enabled",
                                effort="Low", risk="Low",
                            ),
                            compliance_controls=["CIS-2.1.3", "NIST-CP-9", "SOC2-CC9.1"],
                            well_arch_pillar="Reliability",
                        )
                except ClientError:
                    pass
        except ClientError:
            pass

    def _check_rds_backup_and_encryption(self):
        rds = self.client("rds")
        instances = self.paginate_all(rds, "describe_db_instances", "DBInstances", service="rds")
        for db in instances:
            did = db["DBInstanceIdentifier"]

            if db.get("BackupRetentionPeriod", 0) < 7:
                self.add_finding(
                    check_id="DATA002",
                    title=f"RDS '{did}' backup retention is {db.get('BackupRetentionPeriod',0)} days (< 7)",
                    description=f"RDS instance {did} has a backup retention period of only "
                                f"{db.get('BackupRetentionPeriod',0)} days. Best practice is minimum 7 days.",
                    severity=Severity.MEDIUM,
                    resource_type="rds:instance",
                    resource_id=did,
                    resource_arn=db.get("DBInstanceArn", ""),
                    remediation=Remediation(
                        cli=f"aws rds modify-db-instance --db-instance-identifier {did} "
                            f"--backup-retention-period 7 --apply-immediately",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-2.3.1", "NIST-CP-9", "PCI-12.3"],
                    well_arch_pillar="Reliability",
                )

            if not db.get("StorageEncrypted"):
                self.add_finding(
                    check_id="DATA003",
                    title=f"RDS '{did}' storage is not encrypted at rest",
                    description=f"RDS instance {did} does not have encryption at rest enabled. "
                                f"Data at rest is unencrypted, which is a compliance violation in many frameworks.",
                    severity=Severity.HIGH,
                    resource_type="rds:instance",
                    resource_id=did,
                    resource_arn=db.get("DBInstanceArn", ""),
                    details={"engine": db.get("Engine"), "instance_class": db.get("DBInstanceClass")},
                    remediation=Remediation(
                        cli=f"# Encryption can only be enabled on a new instance via snapshot restore:\n"
                            f"# 1. Create snapshot: aws rds create-db-snapshot --db-instance-identifier {did}\n"
                            f"# 2. Copy with encryption, restore, cut over",
                        effort="High", risk="Medium",
                    ),
                    compliance_controls=["CIS-2.3.1", "NIST-SC-28", "PCI-3.5", "SOC2-CC6.1"],
                    well_arch_pillar="Security",
                )

    def _check_ebs_encryption(self):
        ec2 = self.client("ec2")
        volumes = self.paginate_all(ec2, "describe_volumes", "Volumes", service="ec2")
        unencrypted = [v for v in volumes if not v.get("Encrypted")]
        if unencrypted:
            for vol in unencrypted[:20]:  # Cap
                size_gb = vol.get("Size", 0)
                state   = vol.get("State", "unknown")
                self.add_finding(
                    check_id="DATA004",
                    title=f"EBS volume '{vol['VolumeId']}' ({size_gb}GB) is not encrypted",
                    description=f"EBS volume {vol['VolumeId']} ({size_gb}GB, {state}) is not encrypted. "
                                f"Unencrypted volumes expose data if the underlying storage is compromised.",
                    severity=Severity.MEDIUM,
                    resource_type="ec2:volume",
                    resource_id=vol["VolumeId"],
                    resource_arn=f"arn:aws:ec2:{self.region}:{self.account_id}:volume/{vol['VolumeId']}",
                    details={"size_gb": size_gb, "state": state, "type": vol.get("VolumeType")},
                    remediation=Remediation(
                        cli=f"# Create encrypted snapshot, restore to new encrypted volume, swap attachment\n"
                            f"# Enable default EBS encryption:\n"
                            f"aws ec2 enable-ebs-encryption-by-default",
                        effort="Medium", risk="Medium",
                    ),
                    compliance_controls=["CIS-2.2.1", "NIST-SC-28", "PCI-3.5"],
                    well_arch_pillar="Security",
                )

        # Check if default encryption is enabled for future volumes
        try:
            enc_default = self.call(ec2, "get_ebs_encryption_by_default", service="ec2")
            if not enc_default.get("EbsEncryptionByDefault"):
                self.add_finding(
                    check_id="DATA005",
                    title="EBS default encryption is not enabled for this account/region",
                    description=f"Account {self.account_id} in {self.region} does not have EBS default encryption enabled. "
                                f"New volumes created without explicit encryption will be unencrypted.",
                    severity=Severity.MEDIUM,
                    resource_type="ec2:ebs-encryption",
                    resource_id="ebs-encryption-default",
                    remediation=Remediation(
                        cli=f"aws ec2 enable-ebs-encryption-by-default --region {self.region}",
                        effort="Low", risk="Low",
                    ),
                    compliance_controls=["CIS-2.2.1", "NIST-SC-28"],
                )
        except ClientError:
            pass

    def _check_dynamodb_pitr(self):
        ddb = self.client("dynamodb")
        tables = self.paginate_all(ddb, "list_tables", "TableNames", service="dynamodb")
        for table_name in tables:
            try:
                pitr = self.call(ddb, "describe_continuous_backups", service="dynamodb",
                                 TableName=table_name)
                status = (pitr.get("ContinuousBackupsDescription", {})
                          .get("PointInTimeRecoveryDescription", {})
                          .get("PointInTimeRecoveryStatus", "DISABLED"))
                if status != "ENABLED":
                    self.add_finding(
                        check_id="DATA006",
                        title=f"DynamoDB table '{table_name}' does not have PITR enabled",
                        description=f"DynamoDB table {table_name} does not have Point-in-Time Recovery (PITR) enabled. "
                                    f"Without PITR, accidental deletes/overwrites cannot be recovered.",
                        severity=Severity.MEDIUM,
                        resource_type="dynamodb:table",
                        resource_id=table_name,
                        resource_arn=f"arn:aws:dynamodb:{self.region}:{self.account_id}:table/{table_name}",
                        remediation=Remediation(
                            cli=f"aws dynamodb update-continuous-backups "
                                f"--table-name {table_name} "
                                f"--point-in-time-recovery-specification PointInTimeRecoveryEnabled=true",
                            effort="Low", risk="Low",
                        ),
                        compliance_controls=["NIST-CP-9", "SOC2-CC9.1"],
                        well_arch_pillar="Reliability",
                    )
            except ClientError:
                pass
