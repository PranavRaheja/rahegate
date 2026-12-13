"""Lazily built AWS clients and configuration, injectable for tests."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from functools import cached_property

from ..cross_account import role_arn


@dataclass
class Runtime:
    env: dict = field(default_factory=lambda: dict(os.environ))
    session: object = None
    audit_sink: object = None

    def _session(self):
        if self.session is None:
            import boto3
            self.session = boto3.Session()
        return self.session

    @cached_property
    def store(self):
        from ..cloud.store import CloudStore
        return CloudStore(self._session().resource("dynamodb"), self.env["RAHEGATE_FINDINGS_TABLE"],
                          self.env["RAHEGATE_APPROVALS_TABLE"], self.env["RAHEGATE_EVENTS_TABLE"],
                          self.env["RAHEGATE_REQUESTS_TABLE"])

    @cached_property
    def audit(self):
        if self.audit_sink is not None:
            return self.audit_sink
        from ..cloud.audit import S3AuditSink
        return S3AuditSink(self._session().client("s3"), self.env["RAHEGATE_AUDIT_BUCKET"])

    @cached_property
    def sfn(self):
        return self._session().client("stepfunctions")

    @cached_property
    def sns(self):
        return self._session().client("sns")

    @property
    def base_session(self):
        return self._session()

    @cached_property
    def policy(self) -> dict:
        return json.loads(self.env.get("RAHEGATE_POLICY", "{}"))

    @cached_property
    def targets(self) -> list[dict]:
        return json.loads(self.env.get("RAHEGATE_TARGETS", "[]"))

    @property
    def external_id(self) -> str | None:
        return self.env.get("RAHEGATE_EXTERNAL_ID") or None

    @property
    def function_name(self) -> str:
        return self.env.get("AWS_LAMBDA_FUNCTION_NAME", "local")

    def scanner_role(self, account_id: str) -> str:
        return role_arn(account_id, self.env.get("RAHEGATE_SCANNER_ROLE_NAME", "RaheGateScannerRole"))

    def remediator_role(self, account_id: str) -> str:
        return role_arn(account_id, self.env.get("RAHEGATE_REMEDIATOR_ROLE_NAME", "RaheGateRemediatorRole"))

    @property
    def approval_ttl_minutes(self) -> int:
        return int(self.policy.get("approval_ttl_minutes", 60))

    def _patterns(self, name: str) -> list[str]:
        return [p for p in json.loads(self.env.get(name, "[]")) if p]

    @property
    def approver_patterns(self) -> list[str]:
        return self._patterns("RAHEGATE_APPROVER_PATTERNS")

    @property
    def requester_patterns(self) -> list[str]:
        return self._patterns("RAHEGATE_REQUESTER_PATTERNS")

    @property
    def session_name_roles(self) -> list[str]:
        """Roles whose trust policy forces sts:RoleSessionName = ${aws:username}."""
        return self._patterns("RAHEGATE_SESSION_NAME_ROLES")


_runtime: Runtime | None = None


def get_runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        _runtime = Runtime()
    return _runtime


def set_runtime(runtime: Runtime | None) -> None:
    global _runtime
    _runtime = runtime
