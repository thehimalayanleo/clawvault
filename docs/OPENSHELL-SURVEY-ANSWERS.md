# NVIDIA OpenShell Feedback Survey — Copy-Paste Answers

**Mandatory for North Pole Security Award (NVIDIA DGX Spark):**
Submit at: https://dev.to/survey/openshell-feedback-survey-9c7dbf60

---

### Project Name & Use Case
**ClawVault** — A zero-trust holiday receipt, return-deadline, and inbox concierge built with OpenClaw (`@openclaw/openshell-sandbox`) and NVIDIA OpenShell (`v0.1.11`, local mTLS gateway on Apple Silicon macOS with OrbStack Docker).

### What Worked Particularly Well
1. **`openshell policy lint` is fast and genuinely helpful.** It caught invalid combinations (`access: read-only` + explicit L7 `rules:`) and deprecated keys (`tls: terminate`) offline in milliseconds with clear error messages.
2. **L7 REST inspection + Binary Attribution are rock-solid.** In a single live sandbox (`clawvault-sandbox`), OpenShell allowed `GET /v1/latest` to `api.frankfurter.dev:443` from `/usr/bin/curl` (`HTTP 200`), returned `HTTP 403 Forbidden` to `POST /v1/latest` on the exact same host, and blocked `/usr/bin/python3.12` on the exact same `GET` URL (`Errno 13 Permission denied`) via `/proc/{pid}/exe` binary attribution.
3. **Linux Landlock `read_only` enforcement is airtight.** Even when `/sandbox/vault-ro` is intentionally POSIX-writable (`-rw-r--r-- sandbox:sandbox`), Landlock stops tampering with `Permission denied`.
4. **Live OCSF JSON supervisor telemetry (`ocsf_json_enabled=true` + `openshell logs -n 80`)** gave us structured, auditable `HTTP:GET ALLOWED`, `HTTP:POST DENIED`, and `NET:REFUSE` verdicts we could stream directly into our Control Room dashboard.

### Where We Encountered Friction & Suggested Improvements
1. **macOS `v0.1.13` vs. `v0.1.11` desktop driver split & `homebrew-core` confusion:** Running `brew install openshell` installs `homebrew/core/openshell` without compute drivers, and `install.sh` on `v0.1.13` failed to start the local gateway because `openshell-driver-docker` moved to `ai-openshell/desktop` after `v0.1.11`. Pinning `OPENSHELL_VERSION=v0.1.11` worked immediately; having `install.sh` bundle or auto-install the desktop drivers (or print a direct fix) on macOS would remove a major first-run hurdle.
2. **OrbStack Docker socket discovery under Homebrew `launchd`:** `openshell doctor check` passed in an interactive shell, but the `launchd` gateway service failed until we manually wrote `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock` into `~/.config/openshell/gateway.env`. Auto-probing `~/.orbstack/run/docker.sock` alongside `/var/run/docker.sock` would make OrbStack zero-config.
3. **Symlinked binary paths in `binaries:` rules:** Listing `/usr/bin/python3` did not match at runtime because Ubuntu symlinks `/usr/bin/python3` → `/usr/bin/python3.12` and OpenShell checks `/proc/{pid}/exe`. A `policy lint` hint or doc callout about symlinks would save debugging time.
4. **Landlock `read_only` interaction with `openshell sandbox upload`:** Uploading files via `openshell sandbox upload` into a `read_only` path fails with `tar: Cannot mkdir: Permission denied` because extraction runs inside the Landlock boundary. Supporting an optional supervisor-staged read-only upload (or documenting the `vault-ro` vs. `dropzone` pattern) would make read-only input pipelines much smoother.
