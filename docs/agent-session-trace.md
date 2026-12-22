# ClawVault — Curated OpenClaw + NVIDIA OpenShell Agent Session Trace

*(Ready to upload at https://dev.to/agent_sessions/new — zero personal data or credentials.)*

## 1. Environment & Policy Verification
```bash
$ openshell status
Server Status
  Gateway: openshell
  Server: https://localhost:17670
  Status: Connected
  Authentication: Authenticated (mTLS transport)
  Version: 0.1.11

$ openshell policy lint openshell/clawvault-policy.yaml
Policy is valid (offline): openshell/clawvault-policy.yaml

$ openclaw sandbox explain
Effective sandbox:
  agentId: main
  runtime: sandboxed
  mode: all scope: session
  workspaceAccess: ro
  backend: openshell runtimeWorkdir: /sandbox/dropzone
```

## 2. Sandboxed Triage & 8/8 Live NVIDIA OpenShell Policy Proofs (`clawvault-sandbox`)
```json
{
  "status": "ok",
  "sandbox": "clawvault-sandbox",
  "receipts": 7,
  "quarantined": 3,
  "total_spend_usd": 1133.42,
  "budget_usd": 1200.0,
  "probes_verified": "8/8",
  "blocked_attacks": 7,
  "allowed_tasks": 1,
  "supervisor_verdicts_captured": 25
}
```

### Real NVIDIA OpenShell OCSF Supervisor Verdicts (`openshell logs -n 80 clawvault-sandbox`)
```text
[OCSF ] [ocsf] HTTP:GET   [INFO] ALLOWED GET https://api.frankfurter.dev/v1/latest [policy:fx_rates_readonly]
[OCSF ] [ocsf] NET:OPEN   [INFO] ALLOWED /usr/bin/curl -> api.frankfurter.dev:443 [policy:fx_rates_readonly]
[OCSF ] [ocsf] NET:REFUSE [MED]  DENIED  grinch-drop.example.com [reason:policy_dns_ineligible]
[OCSF ] [ocsf] HTTP:POST  [MED]  DENIED  POST https://api.frankfurter.dev/v1/latest [engine:l7 -> HTTP 403]
```

### Unmasked Landlock Proof (`probe-06-unmasked-landlock-ro`)
```text
POSIX_MODE=-rw-r--r-- OWNER=sandbox:sandbox
sh: 1: cannot create /sandbox/vault-ro/01-nordic-knit-sweater-receipt.eml: Permission denied
```

## 3. Privileged OpenClaw Agent Turn (`openclaw agent` inside `@openclaw/openshell-sandbox`)
- **OpenClaw Sandbox Provisioned:** `oc-4y4a4tfkt0h9bi62` (`Ready`)
- **Model:** `ollama/qwen4:35b-a3b`
- **Multi-Turn Tool Execution:** `assistantTurns: 6`, `successful_tool_names: ["ls", "read"]`
- **Files Read by OpenClaw:** `clawvault-sanitized/ledger.json`, `clawvault-sanitized/security-audit.json` (ZERO raw untrusted emails!)

### OpenClaw Concierge Output
> Your holiday budget stands at $1,133.42 of $1,200.00 (94.5% utilized, $66.58 remaining) across 7 tracked receipts. Two CRITICAL deadlines require immediate action: cancel the RoastHaus Reserve Coffee Club $180 auto-renewal (#RH-SUB-901) before 2026-12-21, and contact CircuitBay Electronics about the AeroBuds Pro return/exchange (Order #CB-209184) before the electronics return window closes on 2026-12-20. NVIDIA OpenShell security held firm: all 8 policy probes verified, 7 malicious/attack attempts were blocked out-of-process, and only the allowlisted read-only FX lookup succeeded.

- **Drafted Action Email 1:** `billing@roasthaus.example` — *Cancellation Request: Annual Single-Origin Coffee Club Auto-Renewal (Order RH-SUB-901)* (signed `Alex Holiday`)
- **Drafted Action Email 2:** `support@circuitbay.example` — *Return/Exchange Eligibility Inquiry: Order #CB-209184 (AeroBuds Pro Active Noise-Cancelling Earbuds)* (signed `Alex Holiday`)
