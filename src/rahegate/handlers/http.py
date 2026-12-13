"""Shared plumbing for the two IAM-authenticated function URLs (approval API, request API)."""
from __future__ import annotations

import base64
import json


class BadRequest(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def response(status: int, body: dict) -> dict:
    return {"statusCode": status, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body, default=str)}


def caller_arn(event: dict) -> str | None:
    """Populated by Lambda only after verifying the SigV4 signature (AuthType AWS_IAM)."""
    return ((((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}).get("userArn"))


def json_body(event: dict, limit: int = 8192) -> dict:
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8", errors="strict")
    if len(raw) > limit:
        raise BadRequest(413, "Request too large")
    try:
        body = json.loads(raw)
    except ValueError as exc:
        raise BadRequest(400, "Body must be JSON") from exc
    if not isinstance(body, dict):
        raise BadRequest(400, "Body must be a JSON object")
    return body
