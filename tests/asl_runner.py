"""Minimal Amazon States Language interpreter for the subset remediation.asl.json uses.

Supports Task (plain Lambda and lambda:invoke.waitForTaskToken), Choice (BooleanEquals), Succeed,
Fail, Parameters with JSONPath (".$" keys, "$", "$.a.b", "$$.Task.Token", "$$.Execution.Id"),
ResultPath (path, null, omitted), Retry (ErrorEquals/MaxAttempts) and Catch. Waits are skipped.
Unknown constructs raise, so the deployed definition can't silently drift beyond what is tested.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

ASL_PATH = (Path(__file__).resolve().parents[1] / "deploy" / "terraform" / "modules" / "security_pipeline"
            / "remediation.asl.json")
WAIT_FOR_TOKEN = "arn:aws:states:::lambda:invoke.waitForTaskToken"
SUPPORTED_KEYS = {"Type", "Resource", "Parameters", "ResultPath", "Retry", "Catch", "Next", "Choices",
                  "Default", "TimeoutSeconds", "Error", "Cause", "Comment"}


def load_definition() -> dict:
    """Render the template exactly as Terraform's templatefile() would, with function names as ARNs."""
    text = ASL_PATH.read_text()
    values = {"partition": "aws", "approval_timeout_seconds": "3600"}
    rendered = re.sub(r"\$\{(\w+)\}", lambda m: values.get(m.group(1), m.group(1).removesuffix("_arn")), text)
    return json.loads(rendered)


class StatesError(Exception):
    def __init__(self, name: str, cause: str = ""):
        super().__init__(f"{name}: {cause}")
        self.name, self.cause = name, cause


def _path(data, path: str, context: dict):
    if path == "$":
        return data
    root, rest = (context, path[3:]) if path.startswith("$$.") else (data, path[2:])
    value = root
    for part in rest.split("."):
        if not isinstance(value, dict) or part not in value:
            raise StatesError("States.Runtime", f"path {path} not found")
        value = value[part]
    return value


def _resolve(template, data, context):
    if isinstance(template, dict):
        out = {}
        for key, value in template.items():
            if key.endswith(".$"):
                out[key[:-2]] = copy.deepcopy(_path(data, value, context))
            else:
                out[key] = _resolve(value, data, context)
        return out
    return template


def _place(data, result_path, result):
    if result_path is None:
        return data
    if result_path == "$":
        return result
    updated = copy.deepcopy(data)
    target = updated
    parts = result_path[2:].split(".")
    for part in parts[:-1]:
        target = target.setdefault(part, {})
    target[parts[-1]] = result
    return updated


def _matches(error_equals: list[str], name: str) -> bool:
    return name in error_equals or ("States.ALL" in error_equals and name != "States.Runtime")


class AslRunner:
    def __init__(self, definition: dict, functions: dict, sfn, execution_id: str = "arn:aws:states:test:exec"):
        self.definition, self.functions, self.sfn = definition, functions, sfn
        self.context = {"Execution": {"Id": execution_id}, "Task": {}}
        self.history: list[str] = []
        self.status = "NOT_STARTED"
        self.error = None
        self.token = None

    def start(self, execution_input: dict) -> "AslRunner":
        self.data = copy.deepcopy(execution_input)
        self.current = self.definition["StartAt"]
        self.status = "RUNNING"
        self._run()
        return self

    def resume(self) -> "AslRunner":
        """Continue after the approval API has called SendTaskSuccess/Failure for our token."""
        assert self.status == "WAITING"
        state = self.definition["States"][self.current]
        success = [out for token, out in self.sfn.success if token == self.token]
        failure = [err for token, err in self.sfn.failure if token == self.token]
        self.status = "RUNNING"
        if success:
            self._advance(state, _place(self.data, state.get("ResultPath", "$"), success[-1]))
        elif failure:
            self._fail_or_catch(state, StatesError(failure[-1], "SendTaskFailure"))
        else:
            raise AssertionError("resume() called before any task token callback")
        self._run()
        return self

    def timeout(self) -> "AslRunner":
        assert self.status == "WAITING"
        self.status = "RUNNING"
        self._fail_or_catch(self.definition["States"][self.current], StatesError("States.Timeout"))
        self._run()
        return self

    # ---------------------------------------------------------------------------------------
    def _run(self):
        while self.status == "RUNNING":
            state = self.definition["States"][self.current]
            unknown = set(state) - SUPPORTED_KEYS
            if unknown:
                raise NotImplementedError(f"{self.current}: unsupported keys {unknown}")
            self.history.append(self.current)
            kind = state["Type"]
            if kind == "Succeed":
                self.status = "SUCCEEDED"
            elif kind == "Fail":
                self.status, self.error = "FAILED", state["Error"]
            elif kind == "Choice":
                self.current = next((c["Next"] for c in state["Choices"]
                                     if _path(self.data, c["Variable"], self.context) is c["BooleanEquals"]),
                                    state["Default"])
            elif kind == "Task":
                self._task(state)
            else:
                raise NotImplementedError(kind)

    def _task(self, state):
        try:
            self._task_inner(state)
        except StatesError as exc:
            if exc.name != "States.Runtime":
                raise
            # Like AWS: an unresolvable path fails the execution and cannot be caught by States.ALL.
            self.status, self.error = "FAILED", "States.Runtime"

    def _task_inner(self, state):
        if state["Resource"] == WAIT_FOR_TOKEN:
            self.token = f"token-{len(self.history)}"
            self.context["Task"] = {"Token": self.token}
            params = _resolve(state["Parameters"], self.data, self.context)
            try:
                self.functions[params["FunctionName"]](params["Payload"], None)
            except Exception as exc:  # noqa: BLE001 - mirrors Lambda error propagation
                self._fail_or_catch(state, StatesError(type(exc).__name__, str(exc)))
                return
            self.status = "WAITING"
            return
        attempts: dict[int, int] = {}
        while True:
            payload = _resolve(state["Parameters"], self.data, self.context) if "Parameters" in state else self.data
            try:
                result = self.functions[state["Resource"]](copy.deepcopy(payload), None)
                break
            except Exception as exc:  # noqa: BLE001
                error = StatesError(type(exc).__name__, str(exc))
                retrier = next((i for i, r in enumerate(state.get("Retry", []))
                                if _matches(r["ErrorEquals"], error.name)), None)
                if retrier is not None and attempts.get(retrier, 0) < state["Retry"][retrier]["MaxAttempts"]:
                    attempts[retrier] = attempts.get(retrier, 0) + 1
                    continue
                self._fail_or_catch(state, error)
                return
        self._advance(state, _place(self.data, state.get("ResultPath", "$"), json.loads(json.dumps(result, default=str))))

    def _advance(self, state, data):
        self.data = data
        self.current = state["Next"]

    def _fail_or_catch(self, state, error: StatesError):
        for catcher in state.get("Catch", []):
            if _matches(catcher["ErrorEquals"], error.name):
                self.data = _place(self.data, catcher.get("ResultPath", "$"), {"Error": error.name, "Cause": error.cause})
                self.current = catcher["Next"]
                return
        self.status, self.error = "FAILED", error.name
