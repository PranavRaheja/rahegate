"""Operator-side calls: SigV4-signed requests to the approval and request function URLs."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from urllib.parse import urlparse

FUNCTION_URL_HOST = re.compile(r"^[a-z0-9]+\.lambda-url\.([a-z0-9-]+)\.on\.aws$")


def url_region(url: str) -> str:
    parsed = urlparse(url)
    match = FUNCTION_URL_HOST.match(parsed.hostname or "")
    if parsed.scheme != "https" or not match:
        raise ValueError("Approval URL must be an https Lambda function URL (*.lambda-url.<region>.on.aws)")
    return match.group(1)


def call_function_url(url: str, payload: dict, profile: str | None, timeout: int = 15) -> tuple[int, dict]:
    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    region = url_region(url)
    credentials = boto3.Session(profile_name=profile, region_name=region).get_credentials()
    if credentials is None:
        raise ValueError("No AWS credentials found for the approver profile")
    body = json.dumps(payload).encode()
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(credentials.get_frozen_credentials(), "lambda", region).add_auth(signed)
    request = urllib.request.Request(url, data=body, headers=dict(signed.headers.items()), method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {"error": exc.reason}
