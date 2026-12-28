# Staturix Edge Collector — Agent & Engineering Rules (`AGENTS.md`)

These rules govern all code, configuration, packaging, documentation, and release work in **`staturix-collector`** (mirrored from `staturix-flyio/AGENTS.md`). Follow them strictly on every change.

---

## 1. Scope & Sellability
- Ship the smallest complete vertical slice that solves a real customer workflow. Do not add unrequested libraries, speculative abstractions, or demo-only widgets.
- Before writing code, state which existing files you will touch and what you will **not** change.
- Never replace real logic with mocks, hardcoded metrics, stubbed responses, or silent `TODO`s unless explicitly asked (`--mock` mode is strictly opt-in for demos/tests). If an API spec or credential requirement is missing, stop and ask.

---

## 2. Git & GitHub Identity (Mandatory)
- **Never** commit or push under a personal GitHub identity (`meresey`).
- Always author commits as **`Admin <admin@staturix.com>`** (`git -c user.name="Admin" -c user.email="admin@staturix.com" commit ...`) and push using the **`Staturix-admin`** GitHub account (`staturix/staturix-collector`).
- **Never** commit secrets, `*.env` files with live credentials, `*.key` files, customer certificates, or CA private keys. Never print raw secret values in logs, error messages, or responses.

---

## 3. Zero-PII, Outbound-Only & Supply-Chain Security Invariants (Non-Negotiable)
- **Zero External Go Dependencies:** Keep `go.mod` strictly Go standard library only. Never introduce third-party Go modules.
- **Zero Inbound Ports:** Communicate strictly outbound HTTPS (`TCP 443`) over TLS 1.3 + Mutual TLS (mTLS) to the Staturix Ingest Gateway. Never open listening sockets in the collector binary.
- **Zero PII / Zero Raw Logs:**
  - Query only read-only summary/count endpoints (`pii_fields_included: 0`, `raw_events_included: 0`).
  - Active Directory (`active_directory`) must connect strictly over **LDAPS (`636`, TLS 1.2+)** (reject plaintext `ldap://`), request zero attributes (`"1.1"`) with `typesOnly=true`, and count entries in RAM without storing or logging DNs/attributes.
  - Microsoft Entra ID (`entra_id_directory`) must use `$count=true&$top=1` (`ConsistencyLevel: eventual`) and read only `@odata.count`.
  - Never relax strict metric allowlists or PII regex guards in `internal/schema/telemetry.go` — keep allowlists 1:1 in sync with `staturix-flyio/gateway/internal/schema/telemetry.go`.
- **Zero-Key-Exposure mTLS & Internal CA Trust:**
  - Customer `client.key` stays on-prem (`chmod 600`) and is never transmitted.
  - Never use `InsecureSkipVerify: true` for OEM consoles or AD DCs; load bank internal CAs via `ca_cert_path`.
  - Remote control-plane sync (`GET /v1/config`) may only override safe non-secret settings (`enabled`, `licensed_qty`, `in_scope_assets`, `poll_interval_minutes`, `paused`) — never credentials, env var names, or internal URLs.
  - Local customer kill switch (`PAUSE_SYNC` file / `paused: true`) always takes highest precedence over remote config.

---

## 4. Reliability, Scoring Parity & Error Handling
- **Explicit Go Error & Context Handling:** Handle every error explicitly, respect `context.Context` timeouts and cancellations, and never swallow errors.
- **Durable & Idempotent Delivery:** Queue envelopes to disk (`spool_dir`) before uplink, quarantine permanently rejected payloads (`4xx`), retry transient failures with backoff, and log delivered envelopes locally to `outbound.jsonl`.
- **Automatic `in_scope_assets` Reconciliation:**
  - Directory connectors (`active_directory`, `entra_id_directory`) run first each cycle and populate `in_scope_assets` for `crowdstrike_falcon`, `forcepoint_dlp`, `tenable_exposure`, and `cyberark_pvwa` only when `in_scope_assets == 0` (auto mode).
  - Never overwrite an explicit manual `in_scope_assets > 0` override (e.g., `imperva_dam` production DBs).
- **1:1 Threshold Parity with Staturix Regulatory Targets:** Keep collector `DEGRADED` thresholds aligned with `staturix-flyio` `compliance_controls` `PASS` targets:
  - `imperva_waf` / `imperva_dam`: blocking `>= 85%`, gateway uptime `100%` (CBK target `>= 99%`)
  - `crowdstrike_falcon`: prevention enforced `>= 90%`
  - `tenable_exposure` (`.sc` / `.io`): scan completion `>= 90%`
  - `forcepoint_dlp`: blocking `>= 85%`
  - `cyberark_pvwa`: `accounts_compliant_policy_pct >= 95%`
- **Hardened Packaging:** Keep container images Google Distroless (`nonroot` UID `65532`), multi-arch (`linux/amd64` + `linux/arm64`), signed with Sigstore Cosign (Keyless OIDC) and SPDX SBOMs via GitHub Actions. Keep `README.md`, `deploy/install-collector.sh`, `deploy/docker-compose.yml`, and `staturix-flyio/docs/manual/` in sync with config and release changes.

---

## 5. Verification Gate (Required Before Saying "Done")
- Run `go vet ./...` and `go test -race ./...` (or `go test ./...` inside Docker `golang:1.23-alpine` if `go` is unavailable locally) and verify `go.mod` has zero external dependencies before pushing.
- Finish every task with a short **Verification Receipt**:
  1. Exact commands run and pass/fail results.
  2. Live/smoke checks performed (dry-run, stub test, or CI workflow status).
  3. What was **not** tested and any residual production risk.
