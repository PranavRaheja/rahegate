"""CloudWatch Embedded Metric Format: metrics from log lines, no PutMetricData permission needed."""
from __future__ import annotations

import json
import time

NAMESPACE = "RaheGate"


def emit(metric: str, value: float = 1, unit: str = "Count", **dimensions: str) -> None:
    print(json.dumps({
        "_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [{
            # The empty dimension set publishes an aggregate that CloudWatch alarms can target directly.
            "Namespace": NAMESPACE, "Dimensions": [[], sorted(dimensions)] if dimensions else [[]],
            "Metrics": [{"Name": metric, "Unit": unit}]}]},
        metric: value, **dimensions}))
