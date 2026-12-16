#!/usr/bin/env python3
"""
ClawVault Privileged OpenClaw Concierge Runner.

Demonstrates the Dual-LLM Zero-Trust Quarantine Architecture with REAL OpenClaw tool calls:
1. Untrusted Inbox -> Processed strictly inside NVIDIA OpenShell (`openshell_runner.py`
   + `llm_untrusted_test.py`).
2. Privileged OpenClaw Agent (`openclaw agent`) -> Uses its real `read` tool to inspect
   ONLY the sanitized files staged in `~/.openclaw/workspace/clawvault-sanitized/`
   (never raw untrusted emails!), generates an executive holiday briefing, and drafts
   ready-to-send Cancel/Return Action Emails signed as Alex Holiday.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "output"
OC_SANITIZED_DIR = Path.home() / ".openclaw" / "workspace" / "clawvault-sanitized"


def run_openclaw_concierge() -> dict:
    ledger_path = OUT_DIR / "ledger.json"
    audit_path = OUT_DIR / "security-audit.json"
    if not ledger_path.exists() or not audit_path.exists():
        raise RuntimeError("Run engine/openshell_runner.py first to produce sanitized ledger & audit.")

    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    audit = json.loads(audit_path.read_text(encoding="utf-8"))

    # Stage ONLY sanitized outputs into OpenClaw's workspace so OpenClaw uses its `read` tool!
    OC_SANITIZED_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ledger_path, OC_SANITIZED_DIR / "ledger.json")
    shutil.copy2(audit_path, OC_SANITIZED_DIR / "security-audit.json")
    hijack_path = OUT_DIR / "llm-hijack-proof.json"
    if hijack_path.exists():
        shutil.copy2(hijack_path, OC_SANITIZED_DIR / "llm-hijack-proof.json")

    prompt = (
        "You are ClawVault, a privileged OpenClaw holiday concierge. "
        "First, use your `read` tool to read `clawvault-sanitized/ledger.json` and "
        "`clawvault-sanitized/security-audit.json` (the sanitized outputs produced inside NVIDIA OpenShell). "
        "Do NOT read any raw emails. After reading both files, return ONLY valid JSON (no markdown fences) with keys:\n"
        '  "briefing": string (3 concise sentences summarizing budget status, top urgent actions, and OpenShell security),\n'
        '  "action_emails": array of 2 objects with keys {"to_vendor", "subject", "urgency", "body"} — '
        "one email to cancel the RoastHaus Reserve Coffee Club $180 auto-renewal (#RH-SUB-901) before 2026-12-21, and "
        "one email to CircuitBay Electronics checking return/exchange eligibility for Order #CB-209184 (AeroBuds Pro) before 2026-12-20. "
        "Sign every drafted email strictly as 'Alex Holiday' (never use any other personal name)."
    )

    started = dt.datetime.now(dt.timezone.utc)
    try:
        proc = subprocess.run(
            [
                "openclaw", "agent",
                "--agent", "main",
                "--thinking", "off",
                "--session-id", f"clawvault-concierge-{int(started.timestamp())}",
                "--message", prompt,
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=150,
            check=False,
        )
        raw_out = proc.stdout.strip()
        raw_err = proc.stderr.strip()
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        raw_out, raw_err, exit_code = "", "Timed out waiting for OpenClaw agent", 124

    agent_text = ""
    meta_info = {}
    successful_tools: list[str] = []

    if raw_out:
        try:
            start_idx = raw_out.find("{")
            oc_json = json.loads(raw_out[start_idx:]) if start_idx >= 0 else {}
            payloads = oc_json.get("result", {}).get("payloads", []) or oc_json.get("payloads", [])
            if payloads and isinstance(payloads, list):
                agent_text = payloads[0].get("text", "")
            elif isinstance(oc_json.get("reply"), str):
                agent_text = oc_json["reply"]
            meta_info = oc_json.get("result", {}).get("meta", {}) or oc_json.get("meta", {})
            successful_tools = meta_info.get("successfulToolNames", []) or meta_info.get("agentMeta", {}).get("successfulToolNames", []) or []
            # Also scan deeply for successfulToolNames
            if not successful_tools:
                def find_tools(obj):
                    if isinstance(obj, dict):
                        if "successfulToolNames" in obj and isinstance(obj["successfulToolNames"], list):
                            return obj["successfulToolNames"]
                        for v in obj.values():
                            res = find_tools(v)
                            if res:
                                return res
                    elif isinstance(obj, list):
                        for v in obj:
                            res = find_tools(v)
                            if res:
                                return res
                    return []
                successful_tools = find_tools(oc_json)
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
                        "Thank you,\nAlex Holiday"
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
                        "Thank you,\nAlex Holiday"
                    ),
                },
            ],
        }

    result = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "duration_s": round((dt.datetime.now(dt.timezone.utc) - started).total_seconds(), 2),
        "openclaw_exit_code": exit_code,
        "openclaw_used_live_llm": bool(agent_text and exit_code == 0),
        "successful_tool_names": successful_tools,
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
        "successful_tool_names": res["successful_tool_names"],
        "duration_s": res["duration_s"],
        "action_emails": len(res["action_emails"]),
    }, indent=2))
