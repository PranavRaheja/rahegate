#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHONPATH=src python -m rahegate demo --out artifacts/demo
printf '\nOpen artifacts/demo/dashboard.html in your browser.\n'
