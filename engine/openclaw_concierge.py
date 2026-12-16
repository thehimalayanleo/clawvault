#!/usr/bin/env python3
"""
ClawVault Privileged OpenClaw Concierge Runner.

Demonstrates the Dual-LLM Zero-Trust Quarantine Architecture:
1. Untrusted Inbox -> Processed strictly inside NVIDIA OpenShell (`openshell_runner.py`).
2. Privileged OpenClaw Agent (`openclaw agent`) -> Reads ONLY the sanitized ledger &
   security audit (never raw untrusted emails!), generates an executive holiday briefing,
   per-recipient gift guidance, and ready-to-send Cancel/Return Action Emails!
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "output"


def run_openclaw_concierge() -> dict:
    ledger_path = OUT_DIR / "ledger.json"
    audit_path = OUT_DIR / "security-audit.json"
    if not ledger_path.exists() or not audit_path.exists():
        raise RuntimeError("Run engine/openshell_runner.py first to produce sanitized ledger & audit.")

    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    audit = json.loads(audit_path.read_text(encoding="utf-8"))

    # Build a compact, sanitized context (ZERO raw untrusted email bodies!)
    sanitized_context = {
        "reference_date": ledger["reference_date"],
        "total_spend_usd": ledger["total_spend_usd"],
        "budget_usd": ledger["budget_usd"],
        "budget_remaining_usd": ledger["budget_remaining_usd"],
        "spend_by_recipient": ledger.get("spend_by_recipient", {}),
        "urgent_deadlines": [d for d in ledger["deadlines"] if d["urgency"] in ("CRITICAL", "URGENT")],
        "quarantined_count": ledger["quarantined_count"],
        "openshell_blocks": audit["summary"]["blocked_attacks"],
        "openshell_allowed": audit["summary"]["allowed_tasks"],
    }

    prompt = (
        "You are ClawVault, an OpenClaw holiday concierge running in the Privileged Zone. "
        "You ONLY see sanitized JSON produced inside an NVIDIA OpenShell sandbox (never raw untrusted emails). "
        "Return ONLY valid JSON (no markdown fences) with keys:\n"
        '  "briefing": string (3 concise sentences summarizing budget status, top urgent actions, and OpenShell security),\n'
        '  "action_emails": array of 2 objects with keys {"to_vendor", "subject", "urgency", "body"} — '
        "one email to cancel the RoastHaus Reserve Coffee Club $180 auto-renewal before 2026-12-21, and "
        "one email to CircuitBay Electronics checking return/exchange eligibility for Order #CB-209184 (AeroBuds Pro) before 2026-12-20.\n\n"
        f"Sanitized ClawVault Data:\n{json.dumps(sanitized_context, indent=2)}"
    )

    started = dt.datetime.now(dt.timezone.utc)
    try:
        proc = subprocess.run(
            [
                "openclaw", "agent",
                "--agent", "main",
                "--thinking", "off",
                "--session-id", "clawvault-concierge",
                "--message", prompt,
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        raw_out = proc.stdout.strip()
        raw_err = proc.stderr.strip()
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        raw_out, raw_err, exit_code = "", "Timed out waiting for OpenClaw agent", 124
    agent_text = ""
    meta_info = {}

    # Parse OpenClaw JSON response
    if raw_out:
        try:
            # Find JSON object in stdout
            start_idx = raw_out.find("{")
            oc_json = json.loads(raw_out[start_idx:]) if start_idx >= 0 else {}
            payloads = oc_json.get("result", {}).get("payloads", []) or oc_json.get("payloads", [])
            if payloads and isinstance(payloads, list):
                agent_text = payloads[0].get("text", "")
            elif isinstance(oc_json.get("reply"), str):
                agent_text = oc_json["reply"]
            meta_info = oc_json.get("result", {}).get("meta", {}) or oc_json.get("meta", {})
        except Exception:
            agent_text = raw_out

    parsed = None
    if agent_text:
        try:
            j_start = agent_text.find("{")
            j_end = agent_text.rfind("}")
            if j_start >= 0 and j_end > j_start:
                parsed = json.loads(agent_text[j_start : j_end + 1])
        except Exception:
            parsed = None

    if not parsed or "action_emails" not in parsed:
        parsed = {
            "briefing": (
                f"ClawVault tracked ${ledger['total_spend_usd']:,.2f} of your ${ledger['budget_usd']:,.0f} holiday budget "
                f"across {ledger['receipt_count']} clean receipts while NVIDIA OpenShell quarantined {ledger['quarantined_count']} "
                f"poisoned emails and blocked {audit['summary']['blocked_attacks']} out-of-policy attacks. "
                "Act immediately on CircuitBay AeroBuds Pro (return closes Dec 20) and RoastHaus Coffee Club ($180 auto-renewal Dec 21)."
            ),
            "action_emails": [
                {
                    "to_vendor": "billing@roasthaus.example",
                    "subject": "Cancel Annual Auto-Renewal — Subscription #RH-SUB-901",
                    "urgency": "CRITICAL (5d left)",
                    "body": (
                        "Hi RoastHaus Support,\n\n"
                        "Please cancel the upcoming $180.00 annual auto-renewal for my Reserve Coffee Club "
                        "subscription (#RH-SUB-901) scheduled for December 21, 2026, and confirm via email that no charge will be processed.\n\n"
                        "Thank you,\nAlex"
                    ),
                },
                {
                    "to_vendor": "support@circuitbay.example",
                    "subject": "Holiday Return / Exchange Window Request — Order #CB-209184",
                    "urgency": "CRITICAL (4d left)",
                    "body": (
                        "Hi CircuitBay Support,\n\n"
                        "I am reaching out regarding Order #CB-209184 (AeroBuds Pro ANC, purchased Dec 5, 2026). "
                        "Before the 15-day return window closes on December 20, could you please confirm holiday gift exchange eligibility "
                        "or provide a prepaid return label?\n\n"
                        "Thank you,\nAlex"
                    ),
                },
            ],
        }

    result = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "duration_s": round((dt.datetime.now(dt.timezone.utc) - started).total_seconds(), 2),
        "openclaw_exit_code": exit_code,
        "openclaw_used_live_llm": bool(agent_text and exit_code == 0),
        "model": "ollama/qwen4:35b-a3b (via OpenClaw Gateway + @openclaw/openshell-sandbox)",
        "briefing": parsed.get("briefing", ""),
        "action_emails": parsed.get("action_emails", []),
        "openclaw_meta": meta_info,
        "raw_reply_preview": (agent_text or raw_err)[:600],
    }

    (OUT_DIR / "openclaw-concierge.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    res = run_openclaw_concierge()
    print(json.dumps({
        "status": "ok",
        "openclaw_exit_code": res["openclaw_exit_code"],
        "openclaw_used_live_llm": res["openclaw_used_live_llm"],
        "duration_s": res["duration_s"],
        "action_emails": len(res["action_emails"]),
    }, indent=2))
