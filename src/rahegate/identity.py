"""Map an authenticated principal ARN to the person behind it, using only AWS-asserted names.

Separation of duties is only as strong as the identity it compares. A role session name is chosen
by whoever calls AssumeRole, so it identifies a person only when the role's trust policy forces it
(sts:RoleSessionName = ${aws:username}) or AWS sets it (IAM Identity Center sessions).
"""
from __future__ import annotations

import re
from fnmatch import fnmatchcase

IAM_USER = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):user/(?:[\w+=,.@-]+/)*([\w+=,.@-]+)$")
ROLE_SESSION = re.compile(r"^arn:aws[a-z-]*:sts::(\d{12}):assumed-role/([\w+=,.@-]+)/([\w+=,.@-]+)$")
SYSTEM_SCANNER = "system:scanner"


def human_identity(arn: str | None, session_name_roles: list[str]) -> str | None:
    """`<account>:<name>` for an IAM user or a session whose name AWS guarantees; None otherwise."""
    if not arn:
        return None
    if match := IAM_USER.match(arn):
        return f"{match.group(1)}:{match.group(2).lower()}"
    if match := ROLE_SESSION.match(arn):
        account, role, session = match.groups()
        if role.startswith("AWSReservedSSO_") or role in session_name_roles:
            return f"{account}:{session.lower()}"
    return None


def allowed(arn: str | None, patterns: list[str]) -> bool:
    return bool(arn) and any(fnmatchcase(arn, pattern) for pattern in patterns)
