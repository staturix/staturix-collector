# Staturix Edge Collector (`staturix-collector`) — v1.3.0-pilot-hardened

Lightweight, zero-inbound, zero-PII security posture collector built in pure Go (zero external runtime dependencies).

## All 6 Wave 1 Strategic OEM Controls Live (Across 5 OEMs)
1. **CyberArk PVWA / Privilege Cloud** (`internal/connectors/cyberark.go`) — Edge Collector / ISPSS Cloud Pull
2. **Imperva WAF** (`imperva_waf`, `internal/connectors/imperva.go`) — SecureSphere MX On-Prem (`edge_collector`)
3. **Imperva DAM** (`imperva_dam`, `internal/connectors/imperva.go`) — SecureSphere MX On-Prem (`edge_collector`)
4. **Tenable Exposure** (`internal/connectors/tenable.go`) — Dual-mode: Tenable.sc (`edge_collector`) & Tenable.io (`cloud_pull`)
5. **Forcepoint DLP** (`internal/connectors/forcepoint.go`) — FSM On-Prem (`edge_collector`)
6. **CrowdStrike Falcon** (`internal/connectors/crowdstrike.go`) — Falcon Cloud API (`cloud_pull`, EU-1 / US-1 / US-2)

## Outbound Control Plane Heartbeat (Zero Inbound Ports)
On every scheduled heartbeat (skipped in `--dry-run` and `--export-only` modes), `staturix-collector` polls `GET /v1/config?tenant_id=...` over the same TLS 1.3 mTLS channel to honor:
- **Remote Pause Sync** toggled from the Staturix Portal (local `PAUSE_SYNC` kill switch always retains highest precedence).
- **Dynamic Poll Interval Updates** (bounded to `1–1440` minutes, automatically resetting the active ticker).
- **Non-Secret Connector Overrides** (`enabled` and `licensed_qty` only—credentials and internal URLs remain strictly local).

## Verification

```bash
# Run all live-REST httptest suites, control-plane mTLS tests & race detector
go test -v -race ./...

# Dry-run mock demo for CAB / Board
go run ./cmd/staturix-collector --config configs/collector.example.json --mock --dry-run

# Guided CLI setup wizard
go run ./cmd/staturix-collector --setup --config configs/collector.local.json
```
