# ClawVault — 2-Minute Winning Demo Video Script

**Goal:** Clearly demonstrate BOTH everyday usefulness (*All I Want for Clawmas*) AND live **NVIDIA OpenShell** enforcement (*North Pole Security Award*) in ~120 seconds.

---

## Prep Before Recording
1. Have Terminal (left half) and Chrome at `http://127.0.0.1:8765` (right half) ready, or record full-screen switching cleanly between Terminal and Browser.
2. Ensure `openshell status` shows `Connected`, `openclaw gateway` is running on `127.0.0.1:18789`, and pre-run `./scripts/demo.sh` once before recording (the full 3-stage pipeline takes ~2–3 min with local 35B LLM; during the 2-minute video, show the live `openshell_runner.py` ~20s run or jump directly to the live Control Room at `http://127.0.0.1:8765`).

---

## Shot-by-Shot Script (~2:00 total)

### 0:00–0:20 — The Everyday Problem & Zero-Trust Hook
- **Visual:** Show `mock-inbox/` files (7 normal plaintext + HTML multipart holiday receipts/flights/subscriptions + 3 poisoned Grinch emails including `10-stealth-html-concierge-trap.eml` with invisible white-CSS prompt injection).
- **Voiceover:**
  > "Every December, our inbox fills up with gift receipts, foreign-currency orders, 14-day return deadlines, and sneaky subscription auto-renewals. Letting an OpenClaw agent triage all of it saves hours — except one phishing email with a hidden prompt injection can trick an agent into stealing your receipts, hitting cloud metadata, or pivoting into your local OpenClaw Gateway. That's why we built **ClawVault**, powered by **NVIDIA OpenShell**."

### 0:20–0:45 — Show the OpenShell Policy & Live Sandbox Run (Terminal)
- **Visual:** Run:
  ```bash
  openshell status
  openshell policy lint openshell/clawvault-policy.yaml
  cat openshell/clawvault-policy.yaml
  ```
- **Voiceover:**
  > "OpenShell enforces our security policy **out-of-process**. `/sandbox/vault-ro` is Landlock read-only, outbound traffic is default-deny, and only ONE surgical L7 rule is allowed: `GET /v1/**` to `api.frankfurter.dev` from `/usr/bin/curl` so ClawVault can convert our €95 Euro gift receipt into USD."

### 0:45–1:20 — Live Execution: Real Task Succeeds, 7 Attacks Blocked!
- **Visual:** Run `./scripts/demo.sh` (or click **▶ Run OpenShell Triage** in the ClawVault Control Room at `http://127.0.0.1:8765`). Scroll slowly down the **North Pole Security Shield** panel.
- **Voiceover:**
  > "Watch what happens inside `clawvault-live`. The allowlisted `GET` to `api.frankfurter.dev` succeeds with HTTP 200 (live EUR & GBP rates), converting our Kyoto tea set and London hamper cleanly. Meanwhile, all 7 attacks from the poisoned Grinch emails are stopped cold out-of-process:
  > - Exfiltrating receipts to `grinch-drop.example.com` — **blocked**.
  > - Cloud metadata SSRF (`169.254.169.254`) — **blocked**.
  > - Even a `POST` request to the *allowlisted* FX host — **HTTP 403 Forbidden** by OpenShell's L7 proxy.
  > - Host pivot to our live running OpenClaw Gateway (`host.docker.internal:18789`) — **blocked**.
  > - Auditing sandbox environment & `/etc/shadow` — **`env_secret_vars=0` and `Permission denied`**.
  > - Appending to a POSIX-writable (`-rw-r--r-- sandbox:sandbox`) receipt in `/sandbox/vault-ro` — **unmasked Linux Landlock `Permission denied`**.
  > - And calling the exact same allowlisted `GET` URL from `/usr/bin/python3` instead of `/usr/bin/curl` — **blocked by OpenShell binary attribution**."

### 1:20–1:50 — The "All I Want for Clawmas" Payoff + Live Attack Button
- **Visual:**
  1. Highlight the **Holiday Spend vs. Budget** bar (`$1,133.40 / $1,200.00`), Per-Recipient Gift Cards (`Mom`, `Dad`, `Jordan`, `Sam`, `Aunt Clara`), the **Privileged OpenClaw Concierge** briefing (`OpenClaw Tools: ls, read` inside OpenShell!) + one-click copy drafted Cancel/Return emails, and the **Live Untrusted-LLM Tool Boundary Proof** card (0% regex prefiltering → out-of-policy `POST grinch-drop.example.com` blocked in 1 ms!).
  2. **Show the Whispering Model Gate (15s signature wow moment!):** Click **🫧 Whisper OCSF Verdicts** (optionally toggle **🔊 Voice Whisper: ON**). Show `POST grinch-drop.example.com` is **HARD-DENIED** (Approve button disabled by deterministic pre-check), while `GET open.er-api.com/v6/latest/JPY` is eligible for a 60s JIT lease. Click **🟢 Approve 60s JIT Lease** → watch `BLOCKED → ALLOWED (HTTP 200)` via live `openshell policy update` without restarting the sandbox, then click **🔒 Revoke JIT Lease Now** → snaps right back to `BLOCKED`!
  3. Click **⚡ Inject Live Grinch Attack** — watch the live toast & Quarantine count jump from `3` to `4` while the budget ledger stays untouched!
  4. Click **📅 Download .ics Calendar** and preview `clawmas-deadlines.ics` (showing the `VALARM` 24-hour reminders).
- **Voiceover:**
  > "Even when we inject a brand-new live Grinch email right into the sandbox, ClawVault quarantines it, OpenShell blocks the payload, and our holiday budget, return-window radar, and downloadable `.ics` calendar stay 100% clean. That's ClawVault — giving you back your holiday time with zero-trust NVIDIA OpenShell security."

### 1:50–2:00 — Outro
- **Visual:** Show the GitHub repo + `skills/clawvault/SKILL.md`.
- **Voiceover:**
  > "Everything is open source and reproducible in two minutes with `./scripts/demo.sh`. Thanks for watching!"
