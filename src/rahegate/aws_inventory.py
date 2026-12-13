"""Read-only AWS inventory collector. Scanner errors are reported, never treated as a clean scan.

Use a dedicated read-only role. Avoid using remediation permissions during scans.
"""
from __future__ import annotations

from datetime import datetime, timezone


def collect(session, region: str = "us-east-1", max_iam_users: int = 200) -> tuple[dict, list[str]]:
    account = session.client("sts").get_caller_identity()["Account"]
    data = {"account_id": account, "region": region, "origin": "aws", "s3_buckets": [],
            "security_groups": [], "iam_keys": [], "rds_instances": []}
    errors: list[str] = []
    try:
        data["account_public_access_block"] = session.client("s3control", region_name=region).get_public_access_block(
            AccountId=account).get("PublicAccessBlockConfiguration", {})
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlockConfigurationException"):
            data["account_public_access_block"] = {}
        else:
            errors.append(f"s3control get_public_access_block: {type(exc).__name__}: {exc}")
    s3 = session.client("s3", region_name=region)
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            name = bucket["Name"]
            try:
                location = s3.get_bucket_location(Bucket=name, ExpectedBucketOwner=account).get("LocationConstraint")
                bucket_region = "us-east-1" if location in (None, "") else ("eu-west-1" if location == "EU" else location)
                if bucket_region != region:
                    continue
                try:
                    config = s3.get_public_access_block(Bucket=name, ExpectedBucketOwner=account).get("PublicAccessBlockConfiguration", {})
                except Exception as exc:
                    code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
                    if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlockConfigurationException"):
                        config = {}
                    else:
                        raise
                data["s3_buckets"].append({"name": name, "region": region, "public_access_block": config})
            except Exception as exc:
                errors.append(f"s3 bucket {name}: {type(exc).__name__}: {exc}")
    except Exception as exc:
        errors.append(f"s3 list_buckets: {type(exc).__name__}: {exc}")

    try:
        ec2 = session.client("ec2", region_name=region)
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for sg in page.get("SecurityGroups", []):
                data["security_groups"].append({"group_id": sg["GroupId"],
                                                  "ip_permissions": sg.get("IpPermissions", [])})
    except Exception as exc:
        errors.append(f"ec2 describe_security_groups: {type(exc).__name__}: {exc}")

    try:
        rds = session.client("rds", region_name=region)
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page.get("DBInstances", []):
                data["rds_instances"].append({"db_instance_id": db["DBInstanceIdentifier"],
                    "publicly_accessible": db.get("PubliclyAccessible", False), "engine": db.get("Engine")})
    except Exception as exc:
        errors.append(f"rds describe_db_instances: {type(exc).__name__}: {exc}")

    try:
        iam = session.client("iam")
        n = 0
        for page in iam.get_paginator("list_users").paginate():
            for user in page.get("Users", []):
                n += 1
                if n > max_iam_users:
                    errors.append(f"iam list_users: safety limit of {max_iam_users} reached; scan incomplete")
                    break
                try:
                    for key in iam.list_access_keys(UserName=user["UserName"]).get("AccessKeyMetadata", []):
                        age = (datetime.now(timezone.utc) - key["CreateDate"].astimezone(timezone.utc)).days
                        data["iam_keys"].append({"access_key_id": key["AccessKeyId"], "status": key["Status"],
                                                  "age_days": age, "user": user["UserName"]})
                except Exception as exc:
                    errors.append(f"iam key metadata user {user['UserName']}: {type(exc).__name__}: {exc}")
            if n > max_iam_users:
                break
    except Exception as exc:
        errors.append(f"iam list_users: {type(exc).__name__}: {exc}")

    try:
        trails = session.client("cloudtrail", region_name=region).describe_trails(includeShadowTrails=True)
        data["cloudtrail_trails"] = [{"name": t.get("Name"),
                                     "is_multi_region": bool(t.get("IsMultiRegionTrail"))}
                                    for t in trails.get("trailList", [])]
    except Exception as exc:
        errors.append(f"cloudtrail describe_trails: {type(exc).__name__}: {exc}")
    return data, errors
