# Staturix Edge Collector (`staturix-collector`) — v1.4.0

Lightweight, zero-inbound, zero-PII security posture collector built in pure Go (zero external dependencies in `go.mod`).

## Security Control Connectors (6 Controls Across 5 OEMs)
1. **CyberArk PVWA / Privilege Cloud** (`internal/connectors/cyberark.go`) — Edge Collector / ISPSS Cloud Pull
2. **Imperva WAF** (`imperva_waf`, `internal/connectors/imperva.go`) — SecureSphere MX On-Prem (`edge_collector`)
3. **Imperva DAM** (`imperva_dam`, `internal/connectors/imperva.go`) — SecureSphere MX On-Prem (`edge_collector`)
4. **Tenable Exposure** (`internal/connectors/tenable.go`) — Dual-mode: Tenable.sc (`edge_collector`) & Tenable.io (`cloud_pull`)
5. **Forcepoint DLP** (`internal/connectors/forcepoint.go`) — FSM On-Prem (`edge_collector`)
6. **CrowdStrike Falcon** (`internal/connectors/crowdstrike.go`) — Falcon Cloud API (`cloud_pull`, EU-1 / US-1 / US-2)

## Zero-Dependency Directory Auto-Discovery & `in_scope_assets` Reconciliation
Staturix strictly separates **Security Coverage (`in_scope_assets`)** from **Commercial FinOps (`licensed_qty`)**:
- **`in_scope_assets`** drives Pillar 1 Coverage (`asset_coverage_pct`) — never distorted by spare growth licenses.
- **`licensed_qty`** feeds only the separate FinOps License Utilization panel (`< 75%` under-used or `> 100%` true-up risk) and never penalizes security posture scores.
- **Optional Directory Auto-Discovery (`internal/connectors/reconcile.go`):**
  - **Active Directory On-Prem LDAPS (`active_directory`)** — Pure Go ASN.1/BER over LDAPS `:636` (TLS 1.2+, custom internal CA via `ca_cert_path`, plaintext `ldap://` rejected), requesting zero attributes (`"1.1"`, `typesOnly=true`) and counting entries in RAM.
  - **Microsoft Entra ID (`entra_id_directory`)** — Read-only Graph API `$count=true&$top=1` (`ConsistencyLevel: eventual`) reading only `@odata.count`.
  - Directory connectors run first each cycle and automatically populate `in_scope_assets` for `crowdstrike_falcon`, `forcepoint_dlp`, `tenable_exposure`, and `cyberark_pvwa` whenever `in_scope_assets == 0` (auto mode), while always preserving explicit manual overrides (e.g., `imperva_dam` production DBs).

## Outbound Control Plane Heartbeat (Zero Inbound Ports)
On every scheduled heartbeat (skipped in `--dry-run` and `--export-only` modes), `staturix-collector` polls `GET /v1/config?tenant_id=...` over TLS 1.3 + Mutual TLS (`TCP 443`) to honor:
- **Remote Pause Sync** toggled from the Staturix Portal (local `/etc/staturix-collector/PAUSE_SYNC` kill switch always retains highest precedence).
- **Dynamic Poll Interval Updates** (bounded to `1–1440` minutes, automatically resetting the active ticker).
- **Non-Secret Connector Overrides** (`enabled`, `licensed_qty`, and `in_scope_assets` only — credentials, env var names, and internal URLs remain strictly local).

## Hardened Deployment (`install-collector.sh` & `docker-compose.yml`)
1. **Auditable Host Bootstrap (`deploy/install-collector.sh`):** Makes zero outbound network calls, creates `/etc/staturix-collector/certs`, `/var/lib/staturix-collector/{spool,exports}`, and `/var/log/staturix-collector` with Distroless `nonroot` (`65532:65532`) ownership, idempotently generates local RSA-4096 `client.key` (`0640`) + `collector.csr`, and writes a commented `/etc/staturix-collector/secrets.env` (`0600`) template.
   ```bash
   sudo ./deploy/install-collector.sh --tenant-id <your-tenant-id> --org "<Institution Legal Name>"
   ```
2. **Hardened Container Runtime (`deploy/docker-compose.yml`):** Runs the multi-arch Google Distroless image (`linux/amd64` + `linux/arm64`) as UID/GID `65532:65532` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, read-only `/etc/staturix-collector`, and writable spool (`/var/lib/staturix-collector`) and audit log (`/var/log/staturix-collector/outbound.jsonl`) mounts, loading credentials strictly via `env_file: /etc/staturix-collector/secrets.env`.
   ```bash
   sudo docker compose -f deploy/docker-compose.yml up -d
   ```

## Release Artifacts & Supply-Chain Provenance (`v1.4.0`)
- **Container Image (GHCR):** `ghcr.io/staturix/staturix-collector:1.4.0` (also tagged `1.4` and `latest`), signed with **Sigstore Cosign (Keyless OIDC)** with attached **SPDX SBOM attestation**.
- **GitHub Release (`v1.4.0`):** Publishes static `staturix-collector-linux-amd64` and `staturix-collector-linux-arm64` binaries, `staturix-collector.service`, `SHA256SUMS.txt`, `staturix-collector-source.spdx.json`, and `staturix-collector-image.spdx.json`.
  ```bash
  cosign verify ghcr.io/staturix/staturix-collector:1.4.0 \
    --certificate-identity-regexp="https://github.com/staturix/staturix-collector/" \
    --certificate-oidc-issuer="https://token.actions.githubusercontent.com"
  ```

## Verification

```bash
# Run vet, live-REST httptest suites, directory discovery, control-plane mTLS tests & race detector
go vet ./... && go test -v -race ./...

# Dry-run mock demo for CAB / Board (verifies pii_fields_included: 0 and raw_events_included: 0)
go run ./cmd/staturix-collector --config configs/collector.example.json --mock --dry-run

# Guided CLI setup wizard
go run ./cmd/staturix-collector --setup --config configs/collector.local.json
```
