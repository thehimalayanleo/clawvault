#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=================================================================="
echo "  ClawVault — Zero-Trust Holiday Concierge (OpenClaw + OpenShell)"
echo "=================================================================="

echo ""
echo "[1/5] Checking NVIDIA OpenShell Gateway & OpenClaw Sandbox status..."
openshell status
openclaw sandbox explain | head -n 14 || true

echo ""
echo "[2/5] Linting OpenShell security policy (openshell/clawvault-policy.yaml)..."
openshell policy lint openshell/clawvault-policy.yaml

echo ""
echo "[3/6] Running zero-trust receipt triage + 8 unmasked OpenShell probes + OCSF capture..."
python3 engine/openshell_runner.py --budget 1200

echo ""
echo "[4/6] Running Live Hijacked-LLM Proof (0% regex prefiltering -> blocked by OpenShell)..."
python3 engine/llm_untrusted_test.py

echo ""
echo "[5/6] Running Privileged OpenClaw Concierge (uses real read tool on sanitized outputs)..."
python3 engine/openclaw_concierge.py

echo ""
echo "[6/6] Starting ClawVault Control Room at http://127.0.0.1:8765 ..."
echo "      Press Ctrl+C to stop."
python3 dashboard/server.py --port 8765
