"""Short-lived cross-account sessions via sts:AssumeRole. No long-lived keys are created or stored."""
from __future__ import annotations

import re

ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
SESSION_NAME = re.compile(r"^[\w+=,.@-]{2,64}$")


def role_arn(account_id: str, role_name: str, partition: str = "aws") -> str:
    if not re.fullmatch(r"\d{12}", account_id) or not re.fullmatch(r"[\w+=,.@-]{1,64}", role_name):
        raise ValueError("Invalid account ID or role name")
    return f"arn:{partition}:iam::{account_id}:role/{role_name}"


def assume_role_session(base_session, arn: str, session_name: str, external_id: str | None = None,
                        duration_seconds: int = 900):
    """Return a boto3 Session for `arn`, verified to land in the account the ARN names."""
    import boto3

    match = ROLE_ARN.match(arn)
    if not match:
        raise ValueError("Invalid IAM role ARN")
    if not SESSION_NAME.match(session_name):
        raise ValueError("Invalid role session name")
    if not 900 <= duration_seconds <= 3600:
        raise ValueError("Session duration must be 900-3600 seconds")
    params = {"RoleArn": arn, "RoleSessionName": session_name, "DurationSeconds": duration_seconds}
    if external_id:
        params["ExternalId"] = external_id
    creds = base_session.client("sts").assume_role(**params)["Credentials"]
    session = boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                            aws_secret_access_key=creds["SecretAccessKey"],
                            aws_session_token=creds["SessionToken"],
                            region_name=base_session.region_name)
    landed = session.client("sts").get_caller_identity()["Account"]
    if landed != match.group(1):
        raise PermissionError("Assumed role resolved to an unexpected account")
    return session
