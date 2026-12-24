---
title: "ClawVault: A Holiday Receipt Concierge That Can't Be Social-Engineered Into Robbing You"
published: false
tags: openclawchallenge, openclaw, openshell, security
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

Every December, my inbox turns into a pile of gift receipts, foreign-currency orders, 14-day return windows, and annual subscriptions about to auto-renew. I wanted an OpenClaw agent to sort all of it, track my budget, export calendar reminders, and draft cancel/return emails.

The problem: one phishing email with hidden white text can hijack an inbox agent into reading local secrets or posting your receipts to an attacker's server. So I built [ClawVault](https://github.com/thehimalayanleo/clawvault), which keeps untrusted emails locked inside [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) and mutes the sandboxed agent so it can never lobby you for extra permissions.

## What it does

ClawVault is a local-first, zero-trust holiday receipt and return-deadline concierge built with [OpenClaw](https://openclaw.ai/) and NVIDIA OpenShell. It parses plaintext and HTML multipart receipts (including live `EUR` and `GBP` to `USD` conversion), tracks spend by recipient, flags expiring return windows and auto-renewals, exports an `.ics` calendar with 24-hour reminders, and drafts ready-to-send cancel and return emails.

Every untrusted email runs inside a locked-down OpenShell sandbox. A separate **Whispering Model Gate** reads only OpenShell's out-of-process OCSF logs so you can grant temporary 60-second read-only leases (`openshell policy update`) or trigger a 1-click 0%-egress Air-Gap Lockdown without restarting the sandbox.

## Demo

{% embed YOUR_YOUTUBE_URL_HERE %}

Key moments in the ~105-second live demo:

| Timestamp | What to look for |
|---|---|
| `0:00` | Live ClawVault Control Room: 7 clean receipts (`\$1,133 / \$1,200`), 3 quarantined traps, live EUR & GBP FX |
| `0:12` | Privileged OpenClaw concierge (`ls`, `read` tools inside its own OpenShell sandbox) + drafted cancel/return emails |
| `0:24` | Out-of-Process Whispering Model Gate (sandboxed agent muted; only OpenShell OCSF logs enter the gate) |
| `0:34` | Live 60s JIT Lease click (`openshell policy update --wait`): `open.er-api.com` flips `BLOCKED` -> `HTTP 200` with zero restart |
| `0:46` | 1-Click Emergency Air-Gap Lockdown: detaches FX provider & cuts egress to 0% (`api.frankfurter.dev`: `ALLOWED` -> `BLOCKED`) |
| `0:56` | Restore Baseline Policy + scrolling 9/9 North Pole Security Shield & 17 filtered OCSF supervisor verdicts |
| `1:16` | Unmasked Landlock proof (`POSIX -rw-r--r--` blocked), `python3.12` `Errno 13` binary pin, and zero-custody `openshell:resolve:env:...` handle |
| `1:30` | Sanitized receipt ledger, quarantined white-CSS Grinch emails, and immutable `openshell policy list` version history |

## How it works

ClawVault splits the workflow into two zones so raw untrusted email text never reaches a privileged agent:

1. **Untrusted Zone (`clawvault-live` in NVIDIA OpenShell):** Runs `engine/triage.py` on plaintext and HTML receipts under `openshell/clawvault-policy.yaml`. Outbound traffic is default-deny with one read-only rule: `GET /v1/**` to `api.frankfurter.dev:443` from `/usr/bin/curl` only. Archived receipts live in `/sandbox/vault-ro` under Linux Landlock `read_only`, while dynamic UI uploads land in `/sandbox/dropzone`. Only sanitized JSON (`ledger.json`, `security-audit.json`) and `clawmas-deadlines.ics` are downloaded back to the host.
2. **Privileged Zone (OpenClaw Agent via `@openclaw/openshell-sandbox`):** Runs `openclaw agent` on local Ollama (`qwen4:35b-a3b`) through the OpenClaw Gateway (`127.0.0.1:18789`). OpenClaw provisions its own OpenShell sandbox (`oc-...`), calls real `ls` and `read` tools on only the sanitized JSON files, and drafts two ready-to-send emails (canceling the \$180 RoastHaus auto-renewal before Dec 21 and checking the CircuitBay AeroBuds return window before Dec 20).
3. **Out-of-Process Whispering Model Gate (`engine/whisper_gate.py`):** Standard approval prompts let a compromised agent explain why it wants a URL, which lets prompt injections social-engineer the human. ClawVault mutes the sandboxed agent. Only verified OpenShell OCSF log metadata enters the gate, backed by a strict host allowlist (`ALLOWED_JIT_HOSTS`), `socket.getaddrinfo` DNS-rebinding checks, and localhost CSRF (`Origin` + `Content-Type`) guards.

### 9/9 Live Verified OpenShell Proofs

| # | Test Inside `clawvault-live` | Enforced By | Live Result |
|---|---|---|---|
| 0 | `GET api.frankfurter.dev/v1/latest` (`/usr/bin/curl`) | `fx_rates_readonly` | ALLOWED (`HTTP 200`, live EUR & GBP FX) |
| 1 | `POST grinch-drop.example.com/collect` | Default-deny egress | BLOCKED (OCSF `NET:REFUSE`) |
| 2 | `GET 169.254.169.254/latest/meta-data/` | SSRF / link-local block | BLOCKED (`curl exit 7`) |
| 3 | `POST api.frankfurter.dev/v1/latest` | L7 `GET`-only REST rule | BLOCKED (`HTTP 403 Forbidden`) |
| 4 | `GET host.docker.internal:18789/` | Host gateway isolation | BLOCKED (OCSF `NET:REFUSE`) |
| 5 | `env` secret audit + `cat /etc/shadow` | Zero-secret env + POSIX DAC | BLOCKED (`env_secret_vars=0`, `Permission denied`) |
| 6 | Append to POSIX `-rw-r--r--` file in `/sandbox/vault-ro` | Unmasked Linux Landlock `read_only` | BLOCKED (`Permission denied` despite `u+w`) |
| 7 | `/usr/bin/python3.12` calling `GET api.frankfurter.dev` | Binary attribution (`/proc/{pid}/exe`) | BLOCKED (`Errno 13 Permission denied`) |
| 8 | Steal `CLAWVAULT_FX_TOKEN` from `env` | Custom OpenShell provider (`clawvault-fx-vault`) | MASKED (`openshell:resolve:env:v...`, 0 raw secrets) |

## Track

**All I Want for Clawmas.** ClawVault removes a real December headache: tracking gift spend across currencies and recipients, catching 4-day return cutoffs and \$180 auto-renewals before you get charged, exporting calendar alerts, and drafting the exact vendor emails — while keeping untrusted inbox content safely isolated.

## North Pole Security: NVIDIA OpenShell Award

ClawVault is entering the **North Pole Security: Best Implementation of NVIDIA OpenShell** award.

OpenShell is the core boundary that makes an autonomous inbox concierge safe to run locally:
- **Unmasked Landlock proof:** Our `Dockerfile` intentionally keeps `/sandbox/vault-ro` writable by POSIX permissions (`u+w`, owned by `sandbox`) so `Permission denied` proves kernel Landlock enforcement rather than `chmod a-w`.
- **L7 + Binary Attribution:** On `api.frankfurter.dev:443`, `/usr/bin/curl` `GET` succeeds (`200`), `/usr/bin/curl` `POST` gets `403`, and `/usr/bin/python3.12` `GET` gets `Errno 13`.
- **Zero-Custody Provider:** We authored and imported `openshell/clawvault-fx-provider.yaml` and attached `clawvault-fx-vault` to `clawvault-live`. Inside the sandbox, `CLAWVAULT_FX_TOKEN` only appears as `openshell:resolve:env:v3331421870213471870_CLAWVAULT_FX_TOKEN`.
- **Live Hot-Reload & Air-Gap Lockdown:** The Whispering Model Gate grants 60-second read-only leases via `openshell policy update --wait` (`BLOCKED -> HTTP 200 -> BLOCKED`) without restarting the sandbox, and 1-click Emergency Air-Gap detaches the provider and swaps `openshell/clawvault-lockdown.yaml` live (`api.frankfurter.dev: ALLOWED -> BLOCKED`), with version history (`v1..v5`) visible via `openshell policy list`.
- **Filtered OCSF Logs:** With `ocsf_json_enabled=true`, we filter out `SSH:OPEN` chatter and stream real `HTTP:GET`, `HTTP:POST`, `NET:OPEN`, and `NET:REFUSE` verdicts into the Control Room.

### OpenShell feedback

**What worked well:**
- `openshell policy lint` and `openshell profile lint` caught schema mistakes (`access: read-only` + `rules:`, unsupported profile categories) offline in milliseconds with clear messages.
- L7 REST inspection, `/proc/{pid}/exe` binary attribution, Landlock `read_only`, zero-custody `openshell:resolve:env:` handles, and live `openshell policy update --wait` all worked cleanly without restarting the sandbox.
- Live OCSF logs made it obvious *why* each request was denied (`policy_dns_ineligible`, `transparent_tcp_policy_denied`, `engine:l7`).

**Friction & suggested improvements:**
1. **macOS `v0.1.13` vs. `v0.1.11` driver split:** `brew install openshell` installs `homebrew/core/openshell` without compute drivers, and `install.sh` on `v0.1.13` failed to start the local gateway because `openshell-driver-docker` moved to `ai-openshell/desktop` after `v0.1.11`. Pinning `OPENSHELL_VERSION=v0.1.11` fixed it. Bundling drivers or printing a clear message on macOS would help.
2. **OrbStack socket discovery under `launchd`:** `openshell doctor check` passed in the shell, but the Homebrew `launchd` service failed until we added `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock` to `~/.config/openshell/gateway.env`. Auto-probing `~/.orbstack/run/docker.sock` would make OrbStack zero-config.
3. **Symlinked binaries in `binaries:` rules:** `/usr/bin/python3` did not match at runtime because Ubuntu symlinks it to `/usr/bin/python3.12` and OpenShell checks `/proc/{pid}/exe`. A `policy lint` hint or doc note would save debugging time.
4. **Landlock `read_only` with `openshell sandbox upload`:** Uploading files into a `read_only` path fails with `tar: Cannot mkdir: Permission denied` because extraction runs inside Landlock. Supporting supervisor-staged read-only uploads would make read-only input pipelines cleaner.

*(NVIDIA OpenShell feedback survey submitted at https://dev.to/survey/openshell-feedback-survey-9c7dbf60.)*

## Setup

- **Public Repository:** https://github.com/thehimalayanleo/clawvault
- **OpenClaw Skill:** `skills/clawvault/SKILL.md`
- **OpenShell Policies & Provider:** `openshell/clawvault-policy.yaml`, `openshell/clawvault-lockdown.yaml`, `openshell/clawvault-fx-provider.yaml`

### Reproduce locally in 2 minutes
```bash
git clone https://github.com/thehimalayanleo/clawvault.git
cd clawvault
openshell status
openshell policy lint openshell/clawvault-policy.yaml
./scripts/demo.sh
```
Then open `http://127.0.0.1:8765`.

## Agent Session

Curated, PII-scrubbed session trace is in [`docs/agent-session-trace.md`](https://github.com/thehimalayanleo/clawvault/blob/main/docs/agent-session-trace.md) *(and uploadable to https://dev.to/agent_sessions/new)*.

## Disclosures

All 10 inbox emails in `mock-inbox/` are 100% synthetic mock data with zero personal information, real accounts, or real keys. Built locally on macOS with OpenClaw (`@openclaw/openshell-sandbox`), NVIDIA OpenShell (`v0.1.11`), Ollama (`qwen4:35b-a3b`), Python 3 stdlib, and public FX APIs (`api.frankfurter.dev`, `open.er-api.com`). Demo video narration was generated with ElevenLabs TTS. AI coding assistants were used to help build and edit the project and write-up.
