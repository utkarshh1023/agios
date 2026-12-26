"""Reads settings from one AWS account and says what should change. List, Get and Describe calls only."""

import logging
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

log = logging.getLogger("aegis.cloud")
WORLD = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22: "SSH", 3389: "remote desktop", 5432: "PostgreSQL", 3306: "MySQL", 1433: "SQL Server", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
KEY_AGE = 90

# code: (category, title when it passes, severity, what to do)
CHECKS: dict[str, tuple[str, str, str, str]] = {
    "S3_PUBLIC": ("Storage", "Buckets are not public", "critical", "Turn on Block Public Access for the bucket. If it must be public, put a content network in front of it or accept this on purpose."),
    "S3_ENCRYPTION": ("Storage", "Buckets use a managed encryption key", "low", "Set a KMS key as the default encryption of the bucket."),
    "SG_OPEN_ADMIN": ("Network", "Remote access and databases are closed to the internet", "high", "Remove the rule, or limit it to your own addresses."),
    "IAM_WILDCARD": ("Access", "No role may do everything", "high", "List only the actions and resources that the role uses. IAM Access Analyzer can suggest them."),
    "IAM_OLD_KEYS": ("Access", f"Access keys are younger than {KEY_AGE} days", "medium", "Replace the key, or better, use a role instead of a key. Delete it if nothing uses it."),
    "IAM_ROOT_MFA": ("Access", "The root account uses MFA", "critical", "Sign in as root and turn on MFA, best with a hardware key."),
    "IAM_ROOT_KEYS": ("Access", "The root account has no access keys", "critical", "Delete the access keys of the root account. Nothing should need them."),
    "TRUST_EXTERNAL_ID": ("Access", "The role for AEGIS ONE asks for the external ID", "high", "Add the condition sts:ExternalId to the trust policy of the role, with the ID shown in AEGIS ONE."),
    "CLOUDTRAIL_ON": ("Logging", "Activity is recorded in every region", "high", "Create a trail for all regions and start it."),
    "CLOUDTRAIL_VALIDATION": ("Logging", "Activity logs cannot be changed unnoticed", "medium", "Turn on log file validation for the trail."),
    "RDS_ENCRYPTION": ("Databases", "Databases are encrypted", "high", "Copy a snapshot with encryption turned on, and restore the database from it."),
    "RDS_PUBLIC": ("Databases", "Databases are not reachable from the internet", "critical", "Set the database to not publicly accessible."),
    "EBS_ENCRYPTION": ("Storage", "New disks are encrypted by default", "medium", "Turn on EBS encryption by default in this region."),
}


class NoAccess(Exception):
    """The role could not be used. The message is written for the customer."""


def connect(role_arn: str, external_id: str, account: str) -> tuple[boto3.Session, bool]:
    """A session that lasts 15 minutes, and whether the role insists on the external ID."""
    sts = boto3.client("sts", region_name="us-east-1")
    try:
        c = sts.assume_role(RoleArn=role_arn, RoleSessionName="aegis-one", ExternalId=external_id, DurationSeconds=900)["Credentials"]
    except ClientError as exc:
        raise NoAccess("AWS refused access to the role. Check its name and trust policy, and the external ID.") from exc
    except BotoCoreError as exc:
        raise NoAccess("AEGIS ONE could not sign in to AWS itself. This is not a problem in your account.") from exc
    session = boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"])
    if session.client("sts", region_name="us-east-1").get_caller_identity()["Account"] != account:
        raise NoAccess("The role belongs to another account.")
    try:
        sts.assume_role(RoleArn=role_arn, RoleSessionName="aegis-one-check", DurationSeconds=900)
        return session, False
    except ClientError:
        return session, True


class Assessment:
    def __init__(self, session: boto3.Session, account: str, regions: list[str], strict_trust: bool | None = None) -> None:
        self.session, self.account, self.regions, self.strict_trust = session, account, regions, strict_trust
        self.passed: dict[str, int] = {}
        self.failed: dict[str, int] = {}
        self.findings: list[dict[str, Any]] = []
        self.resources: dict[str, dict[str, Any]] = {}
        self.skipped: list[str] = []

    # --- collecting ---

    def good(self, code: str) -> None:
        self.passed[code] = self.passed.get(code, 0) + 1

    def bad(self, code: str, title: str, resource: str, region: str, evidence: dict[str, Any], arn: str | None = None) -> None:
        category, _, severity, remediation = CHECKS[code]
        self.failed[code] = self.failed.get(code, 0) + 1
        self.findings.append({"check_code": code, "category": category, "severity": severity, "title": title, "arn": arn, "resource": resource[:300], "region": region, "evidence": evidence, "remediation": remediation})

    def judge(self, code: str, ok: bool, *problem: Any) -> None:
        self.good(code) if ok else self.bad(code, *problem)

    def keep(self, arn: str, type_: str, name: str, region: str, kind: str | None, value: int = 2, **more: Any) -> dict[str, Any]:
        r = {"arn": arn, "type": type_, "name": name, "region": region, "configuration": {"kind": kind, "value": value, "links": [], **more}}
        self.resources[arn] = r
        return r["configuration"]

    def link(self, owner: str, start: str, end: str, relation: str, note: str, weakness: str | None = None, fix: str | None = None) -> None:
        self.resources[owner]["configuration"]["links"].append({"from": start, "to": end, "relation": relation, "note": note, "weakness": weakness, "fix": fix})

    def pages(self, client: Any, call: str, key: str, **args: Any) -> Iterator[Any]:
        for page in client.get_paginator(call).paginate(**args):
            yield from page[key]

    def run(self) -> dict[str, Any]:
        parts: list[tuple[str, Callable[[], None]]] = [("iam", self.iam), ("s3", self.s3), ("trail", self.trail)]
        for region in self.regions:
            parts += [(f"ec2 {region}", lambda r=region: self.ec2(r)), (f"rds {region}", lambda r=region: self.rds(r))]
        for name, part in parts:
            try:
                part()
            except (ClientError, BotoCoreError) as exc:
                # What could not be read is not counted. It must never look like a pass.
                log.warning("account %s: %s skipped: %s", self.account, name, type(exc).__name__)
                self.skipped.append(name)
        if len(self.skipped) == len(parts):
            raise NoAccess("The role exists, but it may not read any settings. Attach the AWS policy SecurityAudit to it.")
        self.reach()
        if self.strict_trust is not None:
            self.judge("TRUST_EXTERNAL_ID", self.strict_trust, "The role for AEGIS ONE can be used without the external ID.", "trust policy", "global", {"external_id_required": False})
        checks = [{"code": c, "category": category, "title": title, "severity": severity, "passed": self.passed.get(c, 0), "failed": self.failed.get(c, 0)}
                  for c, (category, title, severity, _) in CHECKS.items() if c in self.passed or c in self.failed]
        return {"checks": checks, "findings": self.findings, "resources": list(self.resources.values()), "skipped": self.skipped}

    # --- reading ---

    def iam(self) -> None:
        iam = self.session.client("iam")
        summary = iam.get_account_summary()["SummaryMap"]
        self.judge("IAM_ROOT_MFA", bool(summary.get("AccountMFAEnabled")), "The root account is protected by a password only.", "root account", "global", {"mfa": False})
        self.judge("IAM_ROOT_KEYS", not summary.get("AccountAccessKeysPresent"), "The root account has access keys. Whoever finds one owns the account.", "root account", "global", {"access_keys": True})
        policies, roles, users, more = {}, [], [], {}
        while True:  # one call for everything, so large accounts are not hit with thousands
            page = iam.get_account_authorization_details(Filter=["User", "Role", "LocalManagedPolicy", "AWSManagedPolicy"], **more)
            for p in page["Policies"]:
                policies[p["Arn"]] = next((v["Document"] for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), {})
            roles += page["RoleDetailList"]
            users += page["UserDetailList"]
            if not page.get("IsTruncated"):
                break
            more = {"Marker": page["Marker"]}
        for r in roles:
            if r["Path"].startswith("/aws-service-role/"):
                continue  # made and limited by AWS
            wide = next((found for name, document in [*((p["PolicyName"], p["PolicyDocument"]) for p in r.get("RolePolicyList", [])), *((p["PolicyName"], policies.get(p["PolicyArn"], {})) for p in r["AttachedManagedPolicies"])]
                         if (found := _too_wide(name, document))), None)
            self.keep(r["Arn"], "iam:role", r["RoleName"], "global", "iam_role", wide=wide)
            self.judge("IAM_WILDCARD", wide is None, "This role may do far more than it needs. If it is stolen, so is everything it can reach.", r["RoleName"], "global", wide, r["Arn"])
            for profile in r.get("InstanceProfileList", []):
                self.resources[r["Arn"]]["configuration"].setdefault("profiles", []).append(profile["Arn"])
        now = datetime.now(UTC)
        for u in users:
            for key in self.pages(iam, "list_access_keys", "AccessKeyMetadata", UserName=u["UserName"]):
                if key["Status"] != "Active":
                    continue
                age = (now - key["CreateDate"]).days
                used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
                evidence = {"key_ends_with": key["AccessKeyId"][-4:], "key_age_days": age, "last_used_days": (now - used).days if used else None}
                self.judge("IAM_OLD_KEYS", age <= KEY_AGE, f"This access key is {age} days old.", f"user/{u['UserName']}", "global", evidence)

    def s3(self) -> None:
        s3 = self.session.client("s3")
        try:
            account = self.session.client("s3control", region_name="us-east-1").get_public_access_block(AccountId=self.account)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            account = {}
        for b in s3.list_buckets()["Buckets"]:
            name = b["Name"]
            region = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
            block = {k: account.get(k) or v for k, v in {"IgnorePublicAcls": False, "RestrictPublicBuckets": False, **_optional(s3.get_public_access_block, "PublicAccessBlockConfiguration", {}, Bucket=name)}.items()}
            by_policy = _optional(s3.get_bucket_policy_status, "PolicyStatus", {}, Bucket=name).get("IsPublic", False) and not block["RestrictPublicBuckets"]
            by_acl = any(g["Grantee"].get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers")) for g in s3.get_bucket_acl(Bucket=name)["Grants"]) and not block["IgnorePublicAcls"]
            arn, rules = f"arn:aws:s3:::{name}", _optional(s3.get_bucket_encryption, "ServerSideEncryptionConfiguration", {}, Bucket=name).get("Rules", [])
            default = rules[0].get("ApplyServerSideEncryptionByDefault", {}) if rules else {}
            self.keep(arn, "s3:bucket", name, region, "storage", 4)
            if by_policy or by_acl:
                self.link(arn, "internet", arn, "can_access", f"Anyone can read {name}.", "public_exposure", f"Turn on Block Public Access for {name}.")
            self.judge("S3_PUBLIC", not (by_policy or by_acl), "Anyone on the internet can read this bucket.", name, region, {"by_policy": by_policy, "by_acl": by_acl}, arn)
            self.judge("S3_ENCRYPTION", "KMSMasterKeyID" in default, "This bucket uses the default encryption instead of a key you control.", name, region, {"algorithm": default.get("SSEAlgorithm"), "kms_key": None}, arn)

    def trail(self) -> None:
        client = self.session.client("cloudtrail", region_name=self.regions[0])
        trails = client.describe_trails(includeShadowTrails=True)["trailList"]
        running = [t for t in trails if client.get_trail_status(Name=t["TrailARN"])["IsLogging"]]
        self.judge("CLOUDTRAIL_ON", any(t.get("IsMultiRegionTrail") for t in running), "Nobody could find out later what happened in this account.", "account setting", "global",
                   {"trails": len(trails), "running": len(running), "all_regions": False})
        for t in running:
            self.judge("CLOUDTRAIL_VALIDATION", bool(t.get("LogFileValidationEnabled")), "Someone could change the activity log without anyone noticing.", t["Name"], t.get("HomeRegion", "global"), {"log_file_validation": False})

    def ec2(self, region: str) -> None:
        ec2 = self.session.client("ec2", region_name=region)
        open_groups: dict[str, list[int]] = {}
        for g in self.pages(ec2, "describe_security_groups", "SecurityGroups"):
            ports: set[int] = set()
            for rule in g["IpPermissions"]:
                if WORLD & {x.get("CidrIp") or x.get("CidrIpv6") for x in [*rule.get("IpRanges", []), *rule.get("Ipv6Ranges", [])]}:
                    first, last = rule.get("FromPort", 0), rule.get("ToPort", 65535)
                    ports |= {p for p in ADMIN_PORTS if rule["IpProtocol"] in ("-1", "tcp") and first <= p <= last}
            names = ", ".join(f"{p} ({ADMIN_PORTS[p]})" for p in sorted(ports))
            open_groups[g["GroupId"]] = sorted(ports)
            self.judge("SG_OPEN_ADMIN", not ports, f"Anyone on the internet can try to connect to port {names}.", g["GroupName"], region, {"group": g["GroupId"], "ports": sorted(ports), "source": "0.0.0.0/0"})
        for reservation in self.pages(ec2, "describe_instances", "Reservations"):
            for i in reservation["Instances"]:
                if i["State"]["Name"] in ("terminated", "shutting-down"):
                    continue
                arn = f"arn:aws:ec2:{region}:{self.account}:instance/{i['InstanceId']}"
                name = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name" and t["Value"]), i["InstanceId"])
                address = i.get("PublicIpAddress")
                self.keep(arn, "ec2:instance", name, region, "server", public_ip=address, profile=(i.get("IamInstanceProfile") or {}).get("Arn"))
                groups = [*i.get("SecurityGroups", []), *(g for n in i.get("NetworkInterfaces", []) for g in n.get("Groups", []))]
                ports = sorted({p for g in groups for p in open_groups.get(g["GroupId"], [])})
                if address and ports:
                    self.link(arn, "internet", arn, "can_access", f"Port {ports[0]} ({ADMIN_PORTS[ports[0]]}) of {name} is open to the internet.", "public_exposure", f"Close port {ports[0]} of {name} to the internet.")
                elif address:
                    self.link(arn, "internet", arn, "can_access", f"{name} has a public address.")
        on = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
        self.judge("EBS_ENCRYPTION", on, "New disks are created without encryption.", "account setting", region, {"encryption_by_default": False, "region": region}, None)

    def rds(self, region: str) -> None:
        for d in self.pages(self.session.client("rds", region_name=region), "describe_db_instances", "DBInstances"):
            arn, name = d["DBInstanceArn"], d["DBInstanceIdentifier"]
            self.keep(arn, "rds:instance", name, region, "database", 4, engine=d.get("Engine"))
            public = bool(d.get("PubliclyAccessible"))
            if public:
                self.link(arn, "internet", arn, "can_access", f"The database {name} has a public address.", "public_exposure", f"Set {name} to not publicly accessible.")
            self.judge("RDS_ENCRYPTION", bool(d.get("StorageEncrypted")), "The disks of this database are not encrypted.", name, region, {"encrypted": False}, arn)
            self.judge("RDS_PUBLIC", not public, "This database can be reached from the internet.", name, region, {"publicly_accessible": True}, arn)

    def reach(self) -> None:
        """Machine to role, and a role that may do everything to the data it can reach."""
        stores = [r for r in self.resources.values() if r["configuration"]["kind"] in ("storage", "database")]
        roles = [r for r in self.resources.values() if r["type"] == "iam:role"]
        for r in roles:
            profiles, wide = r["configuration"].pop("profiles", []), r["configuration"].pop("wide", None)
            for m in self.resources.values():
                if m["type"] == "ec2:instance" and m["configuration"].get("profile") in profiles and profiles:
                    self.link(m["arn"], m["arn"], r["arn"], "has_access_to", f"{m['name']} runs with the role {r['name']}.")
            if wide:
                service = wide["action"].split(":")[0]
                for s in stores:
                    if service in ("*", s["type"].split(":")[0]):
                        self.link(r["arn"], r["arn"], s["arn"], "can_access", f"{r['name']} may do {wide['action']} on everything, so also on {s['name']}.", "excessive_permission", f"Limit the role {r['name']} to what it needs.")


def _optional(call: Callable[..., Any], key: str, default: Any, **args: Any) -> Any:
    """A setting that was never made is an error in S3. Anything else, a refused call too, goes up."""
    try:
        return call(**args)[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy", "ServerSideEncryptionConfigurationNotFoundError"):
            return default
        raise


def _too_wide(name: str, document: dict[str, Any]) -> dict[str, Any] | None:
    """The first statement that allows a whole service, or everything, on every resource."""
    def as_list(v: Any) -> list[Any]:
        return v if isinstance(v, list) else [v]
    for s in as_list(document.get("Statement", [])):
        if s.get("Effect") == "Allow" and "*" in as_list(s.get("Resource", [])) and not s.get("Condition"):
            wide = [a for a in as_list(s.get("Action", [])) if a == "*" or a.endswith(":*") and a.split(":")[0] in ("s3", "iam", "rds", "dynamodb", "kms", "secretsmanager", "ec2", "lambda", "sts")]
            if "NotAction" in s:
                wide = ["*"]  # everything except a few things
            if wide:
                return {"policy": name, "action": "*" if "*" in wide else wide[0], "resource": "*"}
    return None
