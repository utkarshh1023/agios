import json
import time

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from aegis_cloud import checks
from aegis_cloud.checks import Assessment, NoAccess, _too_wide
from aegis_cloud.worker import perform, sign

ACCOUNT, REGION, KEY = "123456789012", "ap-south-1", b"k" * 40
ROLE = f"arn:aws:iam::{ACCOUNT}:role/aegis-one-readonly"
ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})


@pytest.fixture(autouse=True)
def aws(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with mock_aws():
        yield


def assess():
    result = Assessment(boto3.Session(), ACCOUNT, [REGION]).run()
    return result, {c["code"]: c for c in result["checks"]}, {(f["check_code"], f["resource"]) for f in result["findings"]}


def instance(profile=None, group=None, name="web"):
    ec2 = boto3.client("ec2")
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    image = ec2.describe_images()["Images"][0]["ImageId"]
    more = {"IamInstanceProfile": {"Arn": profile}} if profile else {}
    return ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
                             NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": True, "Groups": [group] if group else []}], **more)["Instances"][0]["InstanceId"]


def test_an_empty_account_is_not_perfect():
    result, by_code, found = assess()
    assert result["skipped"] == []
    assert {("IAM_ROOT_MFA", "root account"), ("CLOUDTRAIL_ON", "account setting"), ("EBS_ENCRYPTION", "account setting")} <= found
    assert "RDS_PUBLIC" not in by_code  # no database, so nothing passed either
    assert by_code["IAM_ROOT_KEYS"]["passed"] == 1


def test_public_buckets_are_found_and_blocked_ones_are_not():
    s3 = boto3.client("s3")
    where = {"CreateBucketConfiguration": {"LocationConstraint": REGION}}
    policy = lambda b: json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{b}/*"}]})  # noqa: E731
    for name in ("private", "by-acl", "blocked", "keyed"):
        s3.create_bucket(Bucket=name, **where)
    s3.put_bucket_acl(Bucket="by-acl", ACL="public-read")
    s3.put_bucket_policy(Bucket="blocked", Policy=policy("blocked"))
    s3.put_public_access_block(Bucket="blocked", PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket="keyed", ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/x"}}]})
    result, by_code, found = assess()
    assert {r for c, r in found if c == "S3_PUBLIC"} == {"by-acl"}
    assert {r for c, r in found if c == "S3_ENCRYPTION"} == {"private", "by-acl", "blocked"}
    assert (by_code["S3_PUBLIC"]["passed"], by_code["S3_PUBLIC"]["failed"]) == (3, 1)


def test_the_way_from_the_internet_to_the_data():
    ec2, iam, s3 = boto3.client("ec2"), boto3.client("iam"), boto3.client("s3")
    group = ec2.create_security_group(GroupName="legacy-admin", Description="x", VpcId=ec2.describe_vpcs()["Vpcs"][0]["VpcId"])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=TRUST)
    iam.put_role_policy(RoleName="web-role", PolicyName="web", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}}))
    profile = iam.create_instance_profile(InstanceProfileName="web")["InstanceProfile"]["Arn"]
    iam.add_role_to_instance_profile(InstanceProfileName="web", RoleName="web-role")
    s3.create_bucket(Bucket="invoices", CreateBucketConfiguration={"LocationConstraint": REGION})
    machine = instance(profile, group)
    result, _, found = assess()
    assert {("SG_OPEN_ADMIN", "legacy-admin"), ("IAM_WILDCARD", "web-role")} <= found
    links = {(x["from"], x["to"], x["weakness"]) for r in result["resources"] for x in r["configuration"]["links"]}
    me, role = f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{machine}", f"arn:aws:iam::{ACCOUNT}:role/web-role"
    assert links >= {("internet", me, "public_exposure"), (me, role, None), (role, "arn:aws:s3:::invoices", "excessive_permission")}


def test_databases_trails_and_keys():
    rds, trail, iam, s3 = boto3.client("rds"), boto3.client("cloudtrail"), boto3.client("iam"), boto3.client("s3")
    rds.create_db_instance(DBInstanceIdentifier="open-db", Engine="postgres", DBInstanceClass="db.t3.micro", PubliclyAccessible=True, StorageEncrypted=False, AllocatedStorage=20)
    rds.create_db_instance(DBInstanceIdentifier="good-db", Engine="postgres", DBInstanceClass="db.t3.micro", PubliclyAccessible=False, StorageEncrypted=True, AllocatedStorage=20)
    s3.create_bucket(Bucket="kestrel-trail", CreateBucketConfiguration={"LocationConstraint": REGION})
    trail.create_trail(Name="org", S3BucketName="kestrel-trail", IsMultiRegionTrail=True, EnableLogFileValidation=False)
    trail.start_logging(Name="org")
    iam.create_user(UserName="ci")
    iam.create_access_key(UserName="ci")
    _, by_code, found = assess()
    assert {("RDS_PUBLIC", "open-db"), ("RDS_ENCRYPTION", "open-db"), ("CLOUDTRAIL_VALIDATION", "org")} <= found
    assert by_code["CLOUDTRAIL_ON"]["passed"] == by_code["IAM_OLD_KEYS"]["passed"] == by_code["RDS_PUBLIC"]["passed"] == 1


def test_an_old_key_is_reported_without_the_key(monkeypatch):
    from datetime import UTC, datetime, timedelta
    iam = boto3.client("iam")
    iam.create_user(UserName="ci")
    key = iam.create_access_key(UserName="ci")["AccessKey"]["AccessKeyId"]

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(UTC) + timedelta(days=120)
    monkeypatch.setattr(checks, "datetime", Later)
    result, _, found = assess()
    assert ("IAM_OLD_KEYS", "user/ci") in found
    assert key not in json.dumps(result)


def test_what_cannot_be_read_never_counts_as_passed(monkeypatch):
    def refuse(self, *_):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": ""}}, "x")
    monkeypatch.setattr(Assessment, "s3", refuse)
    result, by_code, _ = assess()
    assert result["skipped"] == ["s3"] and "S3_PUBLIC" not in by_code
    for part in ("iam", "trail", "ec2", "rds"):
        monkeypatch.setattr(Assessment, part, refuse)
    with pytest.raises(NoAccess):
        assess()


@pytest.mark.parametrize("statement, wide", [
    ({"Effect": "Allow", "Action": "*", "Resource": "*"}, True), ({"Effect": "Allow", "Action": ["s3:GetObject", "iam:*"], "Resource": ["*"]}, True), ({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::one/*"}, False),
    ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False), ({"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}, False), ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, True),
])
def test_what_counts_as_too_wide(statement, wide):
    assert bool(_too_wide("p", {"Statement": [statement]})) is wide


def order(**more):
    body = json.dumps({"organization_id": "o", "account_id": "a", "account_ref": ACCOUNT, "role_arn": ROLE, "external_id": "e" * 36, "regions": [REGION], "issued_at": time.time(), **more})
    return body, sign(body, KEY)


def test_only_signed_and_fresh_orders_are_carried_out():
    body, signature = order()
    assert perform(body, "0" * 64, KEY) is None
    assert perform(body.replace(ACCOUNT, "999999999999"), signature, KEY) is None
    assert perform(*order(issued_at=time.time() - 4000), KEY)["status"] == "failed"
    done = perform(body, signature, KEY)
    assert done["status"] == "completed"
    json.dumps(done)


def test_another_account_behind_the_role_is_refused():
    outcome = perform(*order(account_ref="999999999999"), KEY)
    assert (outcome["status"], outcome["error"]) == ("failed", "The role belongs to another account.")


def test_only_reading_calls_are_made(monkeypatch):
    """The promise to customers: nothing in their account is changed."""
    calls = []
    from botocore.client import BaseClient
    real = BaseClient._make_api_call
    monkeypatch.setattr(BaseClient, "_make_api_call", lambda self, name, args: (calls.append(name), real(self, name, args))[1])
    perform(*order(), KEY)
    assert calls and all(c.startswith(("List", "Get", "Describe", "AssumeRole")) for c in calls)
