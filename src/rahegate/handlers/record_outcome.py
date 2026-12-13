"""Terminal workflow bookkeeping for non-success paths."""
from __future__ import annotations

from ..cloud.telemetry import emit
from .runtime import get_runtime

OUTCOMES = ("INELIGIBLE", "EXPIRED", "REJECTED", "DENIED", "FAILED")


def handler(event, context):
    rt = get_runtime()
    outcome = event.get("outcome")
    if outcome not in OUTCOMES:
        raise ValueError("Unknown outcome")
    state = event.get("state") or {}
    error = state.get("error") or {}
    rt.audit.write(f"workflow.{outcome.lower()}", {
        "finding_id": state.get("finding_id"), "error": error.get("Error"),
        "cause": str(error.get("Cause", ""))[:500],
        "reasons": (state.get("preflight") or {}).get("reasons")}, rt.function_name)
    emit("WorkflowOutcome", 1, Outcome=outcome)
    return {"outcome": outcome}
