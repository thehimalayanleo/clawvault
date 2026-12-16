#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "============================================================"
echo "  ClawVault — Zero-Trust Holiday Concierge (OpenClaw + OpenShell)"
echo "============================================================"

echo ""
echo "[1/4] Checking NVIDIA OpenShell Gateway status..."
openshell status

echo ""
echo "[2/4] Linting OpenShell security policy (openshell/clawvault-policy.yaml)..."
openshell policy lint openshell/clawvault-policy.yaml

echo ""
echo "[3/4] Running zero-trust receipt triage + 8 live OpenShell enforcement probes..."
python3 engine/openshell_runner.py --budget 1200

echo ""
echo "[4/4] Starting ClawVault Control Room at http://127.0.0.1:8765 ..."
echo "      Press Ctrl+C to stop."
python3 dashboard/server.py --port 8765
