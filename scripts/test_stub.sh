#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SCENARIO="healthy"
MODE="single"
DRY_RUN="false"

usage() {
  cat <<EOF
Usage: ./scripts/test_stub.sh [scenario] [--multi] [--dry-run]

Scenarios (default: healthy):
  healthy             All 5 OEMs healthy (strong score, no cap)
  dlp-drift           Forcepoint DLP 78.6% blocking (DEGRADED, ODPC finding, no 69-cap)
  imperva-alert-only  Imperva WAF/DAM <75% blocking (DEGRADED, triggers 69-point cap)
  cyberark-outage     CyberArk CPM & PSM disconnected (OFFLINE, triggers 69-point cap)
  crowdstrike-rfm     CrowdStrike prevention degraded (DEGRADED)
  tenable-offline     Tenable scanners offline (OFFLINE, triggers 69-point cap)

Flags:
  --multi             Simulate 2 segmented VLAN collectors (zone-core + zone-soc)
  --dry-run           Print sanitized payloads locally without pushing to staging
  -h, --help          Show this help message

Examples:
  ./scripts/test_stub.sh
  ./scripts/test_stub.sh cyberark-outage
  ./scripts/test_stub.sh healthy --multi
  ./scripts/test_stub.sh dlp-drift --dry-run
EOF
}

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --multi)
      MODE="multi"
      ;;
    --dry-run)
      DRY_RUN="true"
      ;;
    healthy|dlp-drift|imperva-alert-only|cyberark-outage|crowdstrike-rfm|tenable-offline)
      SCENARIO="$arg"
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      usage
      exit 1
      ;;
  esac
done

DOCKER_BIN="$(command -v docker || true)"
if [[ -z "${DOCKER_BIN}" && -x "/Applications/Docker.app/Contents/Resources/bin/docker" ]]; then
  DOCKER_BIN="/Applications/Docker.app/Contents/Resources/bin/docker"
fi
if [[ -z "${DOCKER_BIN}" ]]; then
  echo "Error: Docker binary not found. Please start Docker Desktop." >&2
  exit 1
fi

ENV_ARGS=(--env-file "${REPO_ROOT}/configs/stub.env.example")
COLLECTOR_FLAGS="--once"

if [[ "${DRY_RUN}" == "true" ]]; then
  COLLECTOR_FLAGS="--dry-run --once"
else
  if [[ ! -f "${REPO_ROOT}/staging.env" ]]; then
    echo "Error: ${REPO_ROOT}/staging.env not found (required to push to staging; use --dry-run for local test)." >&2
    exit 1
  fi
  ENV_ARGS+=(--env-file "${REPO_ROOT}/staging.env")
fi

if [[ "${MODE}" == "multi" ]]; then
  RUN_CMD="/tmp/staturix-collector --config configs/collector.stub-zone-core.json ${COLLECTOR_FLAGS} && /tmp/staturix-collector --config configs/collector.stub-zone-soc.json ${COLLECTOR_FLAGS}"
else
  RUN_CMD="/tmp/staturix-collector --config configs/collector.stub.json ${COLLECTOR_FLAGS}"
fi

echo "==> Running 5-OEM stub test (scenario=${SCENARIO}, mode=${MODE}, dry_run=${DRY_RUN})"
"${DOCKER_BIN}" run --rm \
  "${ENV_ARGS[@]}" \
  -v "${REPO_ROOT}:/src:ro" \
  -w /tmp \
  golang:1.22 sh -c "
    set -e
    cp -r /src /tmp/col && cd /tmp/col
    go build -o /tmp/oem-stub ./cmd/oem-stub
    go build -o /tmp/staturix-collector ./cmd/staturix-collector
    /tmp/oem-stub --addr 127.0.0.1:9090 --scenario ${SCENARIO} &
    STUB_PID=\$!
    sleep 1
    ${RUN_CMD}
    kill \$STUB_PID 2>/dev/null || true
  "
