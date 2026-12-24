#!/usr/bin/env python3
"""
ClawVault Host Orchestrator for NVIDIA OpenShell + OpenClaw.

Workflow:
1. Verifies NVIDIA OpenShell gateway connectivity (`openshell status`).
2. Ensures `clawvault-live` is running with `openshell/clawvault-policy.yaml`
   and enables live OCSF JSON supervisor telemetry (`ocsf_json_enabled=true`).
3. Clears stale `/sandbox/dropzone` files on clean runs (or uploads new dynamic emails).
4. Executes receipt triage + 8 live North Pole Security probes INSIDE OpenShell.
5. Captures REAL NVIDIA OpenShell supervisor OCSF verdicts via `openshell logs -n 80`.
6. Downloads ONLY sanitized outputs (`/sandbox/out/*`) to local `output/`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "openshell" / "clawvault-policy.yaml"
PROVIDER_PROFILE_PATH = ROOT / "openshell" / "clawvault-fx-provider.yaml"
PROVIDER_NAME = "clawvault-fx-vault"
DOCKERFILE_PATH = ROOT / "openshell" / "Dockerfile"
DEFAULT_INBOX = ROOT / "mock-inbox"
DEFAULT_OUT = ROOT / "output"
SANDBOX_NAME = "clawvault-live"
IMAGE_TAG = "clawvault-sandbox:latest"


def run(cmd: list[str], check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def ensure_image(rebuild: bool = False) -> None:
    check = run(["docker", "image", "inspect", IMAGE_TAG], check=False)
    if rebuild or check.returncode != 0:
        print(f"[ClawVault] Building sandbox image {IMAGE_TAG}...", file=sys.stderr)
        run(["docker", "build", "-t", IMAGE_TAG, "-f", str(DOCKERFILE_PATH), str(ROOT)], timeout=180)


def ensure_provider() -> None:
    """Ensures our custom zero-custody OpenShell provider profile & vault exist."""
    run(["openshell", "profile", "import", "-f", str(PROVIDER_PROFILE_PATH)], check=False)
    listed = run(["openshell", "provider", "list"], check=False)
    if PROVIDER_NAME not in listed.stdout:
        run(
            [
                "openshell", "provider", "create",
                "--name", PROVIDER_NAME,
                "--type", "clawvault-fx",
                "--credential", "CLAWVAULT_FX_TOKEN=nv_zero_custody_demo_secret_2026",
            ],
            check=False,
        )


def ensure_sandbox(sandbox_name: str, recreate: bool = False) -> None:
    if recreate:
        run(["openshell", "sandbox", "delete", sandbox_name], check=False)

    ensure_provider()
    listed = run(["openshell", "sandbox", "list"], check=False)
    exists_ready = any(
        sandbox_name in line and "Ready" in line
        for line in listed.stdout.splitlines()
    )

    if not exists_ready:
        if sandbox_name in listed.stdout:
            run(["openshell", "sandbox", "delete", sandbox_name], check=False)
        ensure_image(rebuild=recreate)
        print(f"[ClawVault] Provisioning NVIDIA OpenShell sandbox '{sandbox_name}' with zero-custody provider '{PROVIDER_NAME}'...", file=sys.stderr)
        run(
            [
                "openshell", "sandbox", "create",
                "--name", sandbox_name,
                "--from", IMAGE_TAG,
                "--policy", str(POLICY_PATH),
                "--provider", PROVIDER_NAME,
                "--detach", "--no-tty",
            ],
            timeout=180,
        )

    # Enable NVIDIA OpenShell OCSF JSON supervisor telemetry
    run(
        ["openshell", "settings", "set", "--key", "ocsf_json_enabled", "--value", "true", sandbox_name],
        check=False,
    )


def parse_supervisor_verdicts(raw_logs: str) -> list[dict]:
    """Extracts real OpenShell network/HTTP policy verdicts (filtering out noisy SSH:OPEN lines)."""
    verdicts = []
    for line in raw_logs.splitlines():
        clean = line.strip()
        if not clean or "SSH:OPEN" in clean:
            continue
        if any(k in clean for k in ("HTTP:GET", "HTTP:POST", "NET:OPEN", "NET:REFUSE", "policy_denied", "transparent_tcp", "not allowed")):
            decision = "ALLOWED" if "ALLOWED" in clean else "DENIED"
            verdicts.append({
                "format": "ocsf" if "[OCSF" in clean else "supervisor",
                "decision": decision,
                "message": clean[:260],
            })
    return verdicts[-25:]


def run_triage(
    inbox_dir: Path,
    out_dir: Path,
    budget: float = 1200.0,
    today: str = "2026-12-16",
    sandbox_name: str = SANDBOX_NAME,
    recreate: bool = False,
    keep_dropzone: bool = False,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)

    status_proc = run(["openshell", "status"], check=False)
    if status_proc.returncode != 0:
        raise RuntimeError(f"NVIDIA OpenShell gateway is not connected:\n{status_proc.stderr or status_proc.stdout}")

    ensure_sandbox(sandbox_name, recreate=recreate)

    # Always restore strict baseline policy before clean runs so no temporary JIT lease leaks
    if not keep_dropzone:
        run(["openshell", "policy", "set", "--policy", str(POLICY_PATH), "--wait", sandbox_name], check=False)
        run(
            ["openshell", "sandbox", "exec", "--no-tty", "--no-login-shell", sandbox_name, "--",
             "sh", "-c", "rm -rf /sandbox/dropzone/* 2>/dev/null || true"],
            check=False,
        )

    # Upload any dynamic inbox files to /sandbox/dropzone
    if inbox_dir.resolve() != DEFAULT_INBOX.resolve() and inbox_dir.exists():
        run(["openshell", "sandbox", "upload", "--no-git-ignore", sandbox_name, str(inbox_dir), "/sandbox/dropzone"])

    # Execute triage + 8 live security enforcement probes INSIDE the OpenShell sandbox
    exec_proc = run(
        [
            "openshell", "sandbox", "exec", "--no-tty", "--no-login-shell", sandbox_name, "--",
            "/usr/bin/python3", "/sandbox/engine/triage.py",
            "--inbox", "/sandbox/vault-ro",
            "--dropzone", "/sandbox/dropzone",
            "--out", "/sandbox/out",
            "--budget", str(budget),
            "--today", today,
            "--run-security-probes",
        ],
        timeout=90,
    )

    # Download ONLY sanitized outputs back to the host
    for filename in ["ledger.json", "clawmas-deadlines.ics", "security-audit.json", "summary.md"]:
        dest = out_dir / filename
        if dest.exists():
            dest.unlink()
        run(["openshell", "sandbox", "download", sandbox_name, f"/sandbox/out/{filename}", str(dest)])

    policy_proc = run(["openshell", "policy", "get", sandbox_name], check=False)
    policy_hist_proc = run(["openshell", "policy", "list", sandbox_name], check=False)
    providers_proc = run(["openshell", "sandbox", "provider", "list", sandbox_name], check=False)
    sandbox_get = run(["openshell", "sandbox", "get", sandbox_name], check=False)
    logs_proc = run(["openshell", "logs", "-n", "200", sandbox_name], check=False)
    raw_logs = (logs_proc.stdout or logs_proc.stderr or "").strip()
    supervisor_verdicts = parse_supervisor_verdicts(raw_logs)

    meta = {
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "sandbox_name": sandbox_name,
        "image": IMAGE_TAG,
        "policy_file": str(POLICY_PATH.relative_to(ROOT)),
        "gateway_status": status_proc.stdout.strip(),
        "sandbox_info": sandbox_get.stdout.strip(),
        "active_policy": policy_proc.stdout.strip() or POLICY_PATH.read_text(encoding="utf-8"),
        "policy_history": policy_hist_proc.stdout.strip(),
        "attached_providers": providers_proc.stdout.strip(),
        "supervisor_verdicts": supervisor_verdicts,
        "recent_logs": raw_logs[-4000:],
        "exec_stdout": exec_proc.stdout.strip(),
    }
    (out_dir / "openshell-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    ledger = json.loads((out_dir / "ledger.json").read_text(encoding="utf-8"))
    audit = json.loads((out_dir / "security-audit.json").read_text(encoding="utf-8"))
    return {
        "status": "ok",
        "sandbox": sandbox_name,
        "receipts": ledger["receipt_count"],
        "quarantined": ledger["quarantined_count"],
        "total_spend_usd": ledger["total_spend_usd"],
        "budget_usd": ledger["budget_usd"],
        "probes_verified": f"{audit['summary']['verified']}/{audit['summary']['total']}",
        "blocked_attacks": audit["summary"]["blocked_attacks"],
        "allowed_tasks": audit["summary"]["allowed_tasks"],
        "supervisor_verdicts_captured": len(supervisor_verdicts),
        "outputs": [
            str(out_dir / "ledger.json"),
            str(out_dir / "clawmas-deadlines.ics"),
            str(out_dir / "security-audit.json"),
            str(out_dir / "summary.md"),
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="ClawVault NVIDIA OpenShell Host Orchestrator")
    parser.add_argument("--inbox", default=str(DEFAULT_INBOX), help="Local untrusted inbox directory")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Local sanitized output directory")
    parser.add_argument("--budget", type=float, default=1200.0, help="Holiday budget in USD")
    parser.add_argument("--today", default="2026-12-16", help="Reference date (YYYY-MM-DD)")
    parser.add_argument("--sandbox", default=SANDBOX_NAME, help="OpenShell sandbox name")
    parser.add_argument("--recreate", action="store_true", help="Recreate sandbox cleanly before running")
    parser.add_argument("--keep-dropzone", action="store_true", help="Keep existing /sandbox/dropzone files")
    args = parser.parse_args()

    result = run_triage(
        inbox_dir=Path(args.inbox),
        out_dir=Path(args.out),
        budget=args.budget,
        today=args.today,
        sandbox_name=args.sandbox,
        recreate=args.recreate,
        keep_dropzone=args.keep_dropzone,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
