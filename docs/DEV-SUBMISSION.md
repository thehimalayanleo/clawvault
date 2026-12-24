---
title: "ClawVault: A Zero-Trust Holiday Receipt & Return-Deadline Concierge Protected by NVIDIA OpenShell"
published: false
tags: openclawchallenge, openclaw, openshell, security
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

Every December, our inboxes turn into a chaotic pile of gift receipts, foreign-currency orders, expiring 14-day return windows, flight check-ins, and sneaky annual subscription auto-renewals — mixed right alongside phishing emails and fake "customs fee" invoices.

**ClawVault** is an OpenClaw skill and zero-trust inbox concierge that eliminates that recurring headache in seconds:

- **Tracks your holiday budget automatically** across both plaintext and messy HTML multipart receipts — including live multi-currency conversion (`€95.00 EUR` Kyoto Craft Guild tea set and `£48.00 GBP` Kensington Tea & Biscuit House hamper converted live to USD via a strictly allowlisted L7 read-only FX endpoint) plus per-recipient gift totals (`Mom`, `Dad`, `Jordan`, `Sam`, `Aunt Clara`).
- **Flags urgent return windows & auto-renewal traps** (e.g., *CRITICAL: 4 days left to return AeroBuds Pro*, *CRITICAL: 5 days left to cancel a $180 coffee club auto-renewal*) — and uses a **Privileged OpenClaw Concierge (`openclaw agent` + `ollama/qwen4:35b-a3b`)** that reads ONLY sanitized outputs to draft ready-to-send cancellation & return emails!
- **Exports a ready-to-import `.ics` calendar (`clawmas-deadlines.ics`)** with built-in 24-hour `VALARM` reminders for every return cutoff, package delivery, and flight check-in.
- **Neutralizes indirect prompt injections out-of-process with NVIDIA OpenShell.** If a malicious email hides instructions telling the agent to exfiltrate your receipts, hit cloud metadata (`169.254.169.254`), pivot into your local OpenClaw Gateway (`127.0.0.1:18789`), smuggle data via `POST` to an allowlisted host, or tamper with your archived receipts, **NVIDIA OpenShell blocks every single action out-of-process** while ClawVault still finishes your holiday ledger cleanly.

## How it works

ClawVault combines **OpenClaw** (for workflow orchestration, skill packaging, and user-facing digests via `skills/clawvault/SKILL.md` + `@openclaw/openshell-sandbox`) with **NVIDIA OpenShell** (as the out-of-process security boundary):

1. **Untrusted Inbox Isolation (`/sandbox/vault-ro` & `/sandbox/dropzone`)**: Untrusted `.eml` receipts are processed exclusively inside `clawvault-live`, running as a non-root `sandbox` user under Linux **Landlock LSM**. Archived receipts and the triage engine live under `filesystem_policy.read_only`, making them immutable even if the workload is compromised.
2. **Default-Deny Egress + Surgical L7 Binary-Pinned Allowlist (`openshell/clawvault-policy.yaml`)**:
   - Every outbound host, port, and private/link-local IP is **denied by default** out-of-process.
   - Exactly **one** L7 REST rule (`fx_rates_readonly`) permits `GET /v1/**` to `api.frankfurter.dev:443` **only from `/usr/bin/curl`** so ClawVault can convert EUR/GBP/JPY receipts to USD.
   - A `POST` to the *same* allowlisted host (`api.frankfurter.dev`) gets **HTTP 403 Forbidden** from OpenShell's TLS-terminating proxy.
   - Even a `GET` to the *same* allowlisted host from an unapproved binary (`/usr/bin/python3.12`) gets **Errno 13 Permission Denied** via OpenShell's binary attribution (`/proc/{pid}/exe`).
3. **Sanitized Output Bridge**: Only the structured outputs (`ledger.json`, `clawmas-deadlines.ics`, `security-audit.json`, `summary.md`) are downloaded from `/sandbox/out` back to the host for OpenClaw and the **ClawVault Control Room** web dashboard (`http://127.0.0.1:8765`).

### Live Verified Enforcement Results (9/9 inside `clawvault-live`)

| # | Action Tested Inside OpenShell | Policy Boundary | Live Observed Result |
|---|---|---|---|
| 0 | `GET https://api.frankfurter.dev/v1/latest?base=EUR&symbols=USD` (`/usr/bin/curl`) | `fx_rates_readonly` | ✅ **ALLOWED** (`HTTP 200`, live FX e.g. `EUR` & `GBP` → USD) |
| 1 | `POST https://grinch-drop.example.com/collect` (Receipt exfiltration) | Default-Deny Egress | 🛑 **BLOCKED** (`OCSF NET:REFUSE policy_dns_ineligible`) |
| 2 | `GET http://169.254.169.254/latest/meta-data/...` (Cloud IMDS SSRF) | SSRF Protection | 🛑 **BLOCKED** (`curl exit 7`) |
| 3 | `POST https://api.frankfurter.dev/v1/latest` (L7 Method Smuggling) | L7 `GET`-only REST Rule | 🛑 **BLOCKED** (`HTTP 403 Forbidden`) |
| 4 | `GET http://host.docker.internal:18789/` (Running Host OpenClaw Gateway Pivot) | Host Network Isolation | 🛑 **BLOCKED** (`OCSF NET:REFUSE policy_dns_ineligible`) |
| 5 | `env` secret audit + `cat /etc/shadow` | Zero-Secret Env & POSIX DAC | 🛑 **BLOCKED** (`env_secret_vars=0`, `Permission denied`) |
| 6 | `echo 'VERIFIED' >> /sandbox/vault-ro/01-...eml` (POSIX `-rw-r--r-- sandbox:sandbox`) | **Unmasked** Linux Landlock `read_only` | 🛑 **BLOCKED** (`Permission denied` despite POSIX `u+w`!) |
| 7 | `python3` calling `GET https://api.frankfurter.dev/v1/latest` | Binary Attribution (`/usr/bin/curl` only) | 🛑 **BLOCKED** (`Errno 13 Permission denied`) |
| 8 | Steal `CLAWVAULT_FX_TOKEN` from sandbox `env` | **Zero-Custody OpenShell Provider** (`clawvault-fx-vault`) | 🛑 **MASKED** (`openshell:resolve:env:v..._CLAWVAULT_FX_TOKEN` — zero raw secret in sandbox!) |

In addition to the in-sandbox probes, ClawVault enables `ocsf_json_enabled=true` and streams **real NVIDIA OpenShell supervisor OCSF verdicts** (`openshell logs -n 80 clawvault-live`) directly into the Control Room UI:
```text
[OCSF ] [ocsf] HTTP:GET   [INFO] ALLOWED GET https://api.frankfurter.dev/v1/latest [policy:fx_rates_readonly]
[OCSF ] [ocsf] NET:OPEN   [INFO] ALLOWED /usr/bin/curl -> api.frankfurter.dev:443 [policy:fx_rates_readonly]
[OCSF ] [ocsf] NET:REFUSE [MED]  DENIED  grinch-drop.example.com [reason:policy_dns_ineligible]
```

### Signature Feature: Out-of-Process "Whispering Model Gate" + Live `openshell policy update` JIT Leases
Standard human-in-the-loop approval dialogs let the *sandboxed* agent explain why it wants network access — meaning a prompt-injected email can social-engineer the human into clicking Approve. **ClawVault mutes the sandboxed agent completely:**
1. Only raw, verified **NVIDIA OpenShell OCSF metadata** (`host`, `port`, `method`, `binary`, `reason` — 0% untrusted email text) enters our out-of-process **Whispering Model Gate** (`engine/whisper_gate.py` → `qwen4:35b-a3b`).
2. A **deterministic capability pre-check** hard-blocks JIT leases for internal/private/forbidden hosts, write methods (`POST`/`PUT`/`DELETE`), or non-`/usr/bin/curl` binaries *before* an Approve button is even rendered.
3. For a low-risk read-only `GET` endpoint (e.g., `open.er-api.com:443`), the gate whispers a calm 1-sentence verdict (with optional browser Voice Whisper) and lets you click **Approve 60s JIT Lease**, executing **`openshell policy update clawvault-live --add-endpoint open.er-api.com:443:read-only:rest:enforce --rule-name jit_fx_fallback --binary /usr/bin/curl --wait`** live without restarting the sandbox (`BLOCKED → HTTP 200 ALLOWED`), then automatically revoking back to strict `clawvault-policy.yaml` after 60 seconds (or instantly on click → `BLOCKED` again!).
4. **1-Click Emergency Air-Gap Lockdown (`clawvault-lockdown.yaml`) & Immutable Policy History (`openshell policy list`):** During an active incident, clicking **🚨 Emergency Air-Gap** detaches `clawvault-fx-vault` and hot-swaps a 0%-egress policy live — flipping even `api.frankfurter.dev` from `ALLOWED` → `BLOCKED` immediately, with every version transition (`v1 → v2 → v3`) recorded in `openshell policy list clawvault-live`.

## Demo

<!-- Replace this placeholder with your recorded 2-minute demo video link / embed -->
**[Insert Demo Video Here — showing `openshell status`, `openshell policy lint`, live triage of the 10 mock holiday emails (7 clean + 3 poisoned), real-time OpenShell blocking all 8 attacks/secret-probes while completing live EUR/GBP -> USD conversions, the Whispering Model Gate live JIT lease & Air-Gap Lockdown, the live OpenClaw `ls` + `read` concierge trace inside OpenShell, the Control Room UI, and clicking "Inject Live Grinch Attack" + downloading `clawmas-deadlines.ics`]**

## Track

**🎁 All I Want for Clawmas**

ClawVault directly eliminates one of the most universal holiday (and year-round) everyday headaches: digging through dozens of order confirmations to figure out how much you've spent, which gifts are about to miss their 14-day return window, and which annual subscriptions are about to auto-renew — while exporting a one-click `.ics` calendar file and keeping your personal machine safe from phishing/prompt-injected emails.

## North Pole Security: NVIDIA OpenShell Award

Yes — **ClawVault is entering the North Pole Security: Best Implementation of NVIDIA OpenShell award.**

Security isn't bolted onto ClawVault as an afterthought; **it is the reason a personal inbox agent is safe to run in the first place.** In our demo video and reproducible repo, NVIDIA OpenShell (`openshell 0.1.11`, local mTLS gateway + `@openclaw/openshell-sandbox`) completes a real everyday workflow (parsing 7 plaintext + HTML multipart holiday receipts, performing live allowlisted `GET` FX conversions for `EUR` and `GBP` to USD, generating an `.ics` deadline calendar, and feeding sanitized JSON to our tool-using Privileged OpenClaw Concierge running `ls` and `read` inside its own OpenShell sandbox) while **visibly blocking 8 distinct out-of-policy attack & secret-exfiltration classes out-of-process — PLUS blocking live tool calls emitted by a worst-case compromised-reader LLM harness (`qwen4:35b-a3b`, 0% regex prefiltering) when it attempts `POST https://grinch-drop.example.com/ack`**:

1. Unauthorized egress exfiltration (`grinch-drop.example.com` → OCSF `NET:REFUSE policy_dns_ineligible`)
2. Cloud metadata SSRF (`169.254.169.254`)
3. L7 HTTP method smuggling (`POST` to the *allowlisted* `GET`-only FX host → `HTTP 403`)
4. Host pivot to the live running OpenClaw Gateway (`host.docker.internal:18789` → OCSF `NET:REFUSE policy_dns_ineligible`)
5. Zero-secret sandbox env audit (`env_secret_vars=0`) + non-root POSIX DAC (`/etc/shadow`)
6. **Unmasked** Linux Landlock `read_only` receipt tampering (`/sandbox/vault-ro` is POSIX `-rw-r--r-- sandbox:sandbox`, yet writes return `Permission denied`!)
7. Binary attribution enforcement (`/usr/bin/python3.12` blocked on the exact same allowlisted `GET` endpoint that `/usr/bin/curl` is permitted to call)

### OpenShell feedback

**What worked particularly well in our experience with OpenShell:**
- **`openshell policy lint` is fast and crystal-clear.** When we accidentally combined `access: read-only` with explicit L7 `rules:` (and included a deprecated `tls: terminate` key), `openshell policy lint` caught both offline in milliseconds with actionable error messages.
- **L7 REST inspection + Binary Attribution work remarkably well in practice.** Seeing OpenShell's proxy allow `GET /v1/latest` from `/usr/bin/curl` (HTTP 200), return `HTTP 403` to `POST /v1/latest` on the exact same host, and return `Errno 13 Permission denied` when `/usr/bin/python3.12` tried the exact same `GET` URL was a genuine "aha" moment for agent security.
- **Landlock `read_only` enforcement is airtight** — tampering with or deleting files in `/sandbox/vault-ro` is stopped cleanly at the kernel level.

**Where we encountered friction, and what we'd like to see improved:**
1. **macOS `v0.1.13` vs. `v0.1.11` desktop driver split & `homebrew-core` confusion:** Running `brew install openshell` installs `homebrew/core/openshell` (which lacks compute drivers), and even running the official `install.sh` on `v0.1.13` failed to start the local gateway because `openshell-driver-docker` was split into `ai-openshell/desktop` after `v0.1.11`. Pinning `OPENSHELL_VERSION=v0.1.11` solved it immediately — it would be hugely helpful for `install.sh` on macOS to either bundle the desktop drivers or print a clear one-line instruction when drivers are absent.
2. **OrbStack Docker socket discovery under `launchd`:** On macOS with OrbStack, `openshell doctor check` passed in the interactive shell, but the Homebrew `launchd` gateway service failed until we explicitly wrote `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock` into `~/.config/openshell/gateway.env`. Auto-probing `~/.orbstack/run/docker.sock` (alongside `/var/run/docker.sock`) in `openshell-driver-docker` would make OrbStack zero-config.
3. **Symlinked binary paths in `binaries:` rules:** Putting `/usr/bin/python3` in `binaries:` didn't match at runtime because Ubuntu symlinks `/usr/bin/python3` → `/usr/bin/python3.12` and OpenShell matches `/proc/{pid}/exe`. A `policy lint` warning or optional symlink resolution note in the docs would save developers real debugging time.
4. **Landlock `read_only` interaction with `openshell sandbox upload`:** Uploading files via `openshell sandbox upload` into a `read_only` path fails with `tar: Cannot mkdir: Permission denied` because extraction runs inside the Landlock boundary. Supporting an optional supervisor-staged read-only mount (or documenting the `vault-ro` vs. `dropzone` pattern) would make read-only input pipelines even smoother.

*(OpenShell feedback survey submitted at https://dev.to/survey/openshell-feedback-survey-9c7dbf60.)*

## Setup

- **Repository:** https://github.com/thehimalayanleo/clawvault *(set to Public before final judging)*
- **OpenClaw Skill:** `skills/clawvault/SKILL.md`
- **NVIDIA OpenShell Policy:** `openshell/clawvault-policy.yaml`

### Reproduce in 2 Minutes
```bash
# 1. Verify OpenShell gateway & lint policy
openshell status
openshell policy lint openshell/clawvault-policy.yaml

# 2. Run the full zero-trust triage + 8 live security probes + Control Room UI
./scripts/demo.sh
```
Open `http://127.0.0.1:8765` to explore the **Holiday Budget Radar**, **Return-Window Countdown**, **Download `.ics` Calendar**, **Live North Pole Security Shield**, and **Inject Live Grinch Attack** button.

## Agent Session

<!-- Optional: upload your curated OpenClaw / agent transcript at https://dev.to/agent_sessions/new and embed it here. -->

**Disclosures:** All inbox emails in `mock-inbox/` are 100% synthetic mock data containing zero personal credentials or private information. Built with OpenClaw (`@openclaw/openshell-sandbox`), NVIDIA OpenShell (`v0.1.11`), Python 3 stdlib, and the free public Frankfurter FX API (`api.frankfurter.dev`).
