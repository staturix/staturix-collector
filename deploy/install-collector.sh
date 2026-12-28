#!/usr/bin/env bash
# Staturix Edge Collector — Auditable Host Bootstrap Script
# Zero outbound downloads, zero secrets sent off-prem, idempotent directory & CSR setup.
# Compatible with Distroless nonroot container (UID/GID 65532:65532) and Linux systemd.

set -euo pipefail

NONROOT_UID=65532
NONROOT_GID=65532
ETC_DIR="/etc/staturix-collector"
CERTS_DIR="${ETC_DIR}/certs"
LIB_DIR="/var/lib/staturix-collector"
LOG_DIR="/var/log/staturix-collector"
SECRETS_FILE="${ETC_DIR}/secrets.env"

TENANT_ID="${TENANT_ID:-}"
ORG_NAME="${ORG_NAME:-}"

usage() {
  cat <<'EOF'
Usage:
  sudo ./install-collector.sh --tenant-id <tnt_your_bank_ke> --org "<Institution Legal Name>"

What this script does (read-only/local host prep only):
  1. Creates /etc/staturix-collector/certs, /var/lib/staturix-collector/{spool,exports},
     and /var/log/staturix-collector with least-privilege permissions for UID/GID 65532 (nonroot).
  2. Idempotently generates an RSA-4096 mTLS private key (client.key) and CSR (collector.csr)
     locally so private keys never leave your host.
  3. Idempotently writes a commented /etc/staturix-collector/secrets.env template (chmod 600).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tenant-id)
      TENANT_ID="${2:-}"
      shift 2
      ;;
    --org)
      ORG_NAME="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: please run with sudo/root so ownership (65532:65532) and chmod 600 can be applied." >&2
  exit 1
fi

if [[ -z "${TENANT_ID}" ]]; then
  read -r -p "Tenant ID (e.g., tnt_meridian_bank_ke): " TENANT_ID
fi
if [[ -z "${ORG_NAME}" ]]; then
  read -r -p "Institution Legal Name (e.g., Meridian Commercial Bank Ltd): " ORG_NAME
fi

if [[ ! "${TENANT_ID}" =~ ^tnt_[a-z0-9_]{1,96}$ ]]; then
  echo "Error: invalid tenant ID '${TENANT_ID}'. Expected format: tnt_<lowercase_slug> (e.g. tnt_meridian_bank_ke)." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required to generate the local mTLS keypair and CSR." >&2
  exit 1
fi

echo "==> 1. Creating collector directories with Distroless nonroot ownership (${NONROOT_UID}:${NONROOT_GID})"
mkdir -p "${CERTS_DIR}" "${LIB_DIR}/spool" "${LIB_DIR}/exports" "${LOG_DIR}"

chown root:"${NONROOT_GID}" "${ETC_DIR}" "${CERTS_DIR}"
chmod 0750 "${ETC_DIR}" "${CERTS_DIR}"

chown -R "${NONROOT_UID}:${NONROOT_GID}" "${LIB_DIR}" "${LOG_DIR}"
chmod 0750 "${LIB_DIR}" "${LIB_DIR}/spool" "${LIB_DIR}/exports" "${LOG_DIR}"

echo "==> 2. Checking local mTLS private key & CSR (idempotent)"
KEY_PATH="${CERTS_DIR}/client.key"
CSR_PATH="${CERTS_DIR}/collector.csr"

if [[ -f "${KEY_PATH}" ]]; then
  echo "    Existing ${KEY_PATH} detected — preserving key (not overwriting)."
else
  umask 077
  openssl req -new -newkey rsa:4096 -nodes \
    -keyout "${KEY_PATH}" \
    -out "${CSR_PATH}" \
    -subj "/CN=${TENANT_ID}.staturix.io/O=${ORG_NAME}"
  chown root:"${NONROOT_GID}" "${KEY_PATH}"
  chmod 0640 "${KEY_PATH}"
  chmod 0644 "${CSR_PATH}"
  echo "    Generated private key: ${KEY_PATH} (stays on this host)"
  echo "    Generated CSR:         ${CSR_PATH} (send ONLY this file to Staturix onboarding)"
fi

echo "==> 3. Checking local credentials template (${SECRETS_FILE})"
if [[ -f "${SECRETS_FILE}" ]]; then
  echo "    Existing ${SECRETS_FILE} detected — preserving existing secrets."
else
  cat > "${SECRETS_FILE}" <<'EOF'
# Staturix Edge Collector — Local Read-Only OEM Credentials
# Format: KEY=VALUE (NO 'export' prefix, NO quotes around values)
# Uncomment ONLY the systems enabled in /etc/staturix-collector/collector.json.

# --- Optional Directory Auto-Discovery (Supplies live in_scope_assets when set to 0) ---
# Active Directory On-Prem LDAPS :636 (Standard read-only Domain User — NO Domain Admin needed)
# STATURIX_AD_BIND_DN=CN=svc-staturix-ro,OU=ServiceAccounts,DC=bank,DC=local
# STATURIX_AD_BIND_PASSWORD=ReplaceWithReadOnlyADPassword

# Microsoft Entra ID Graph API (App Registration: Device.Read.All, User.Read.All, RoleManagement.Read.Directory)
# STATURIX_ENTRA_CLIENT_ID=00000000-0000-0000-0000-000000000000
# STATURIX_ENTRA_CLIENT_SECRET=ReplaceWithEntraClientSecret

# --- CyberArk PVWA / Privilege Cloud (PAM — Read-Only Auditor) ---
# STATURIX_CYBERARK_USER=svc-staturix-auditor
# STATURIX_CYBERARK_PASS=ReplaceWithReadOnlyCyberArkPassword

# --- Imperva SecureSphere MX (Shared by Imperva WAF & Imperva DAM — Read-Only MX API) ---
# STATURIX_IMPERVA_USER=staturix_ro
# STATURIX_IMPERVA_PASS=ReplaceWithReadOnlyImpervaPassword

# --- Tenable (.sc On-Prem or .io Cloud — Read-Only API Keys) ---
# STATURIX_TENABLE_ACCESS_KEY=ReplaceWithTenableAccessKey
# STATURIX_TENABLE_SECRET_KEY=ReplaceWithTenableSecretKey

# --- Forcepoint DLP (FSM On-Prem — Read-Only REST Reporter) ---
# STATURIX_FORCEPOINT_USER=staturix_ro
# STATURIX_FORCEPOINT_PASS=ReplaceWithReadOnlyForcepointPassword

# --- CrowdStrike Falcon (Cloud OAuth2 — Hosts:Read, Prevention Policies:Read) ---
# STATURIX_CROWDSTRIKE_CLIENT_ID=ReplaceWithFalconClientID
# STATURIX_CROWDSTRIKE_SECRET=ReplaceWithFalconClientSecret
EOF
  chown root:root "${SECRETS_FILE}"
  chmod 0600 "${SECRETS_FILE}"
  echo "    Created template: ${SECRETS_FILE} (chmod 600)"
fi

cat <<EOF

Bootstrap complete. Next steps:
  1. Send ONLY ${CSR_PATH} to your Staturix onboarding contact (never send client.key).
  2. Save the returned 90-day client.crt and staturix-ca.crt into ${CERTS_DIR}/
     (and mount your internal bank root CA as ${CERTS_DIR}/internal-ca.crt if needed).
  3. Download collector.json from the Staturix Portal (/portal -> Plugin Config Generator)
     and place it at ${ETC_DIR}/collector.json (chmod 640, chown root:${NONROOT_GID}).
  4. Edit ${SECRETS_FILE} and uncomment read-only credentials for enabled connectors only.
  5. Run a one-shot connectivity check:
       sudo docker compose -f deploy/docker-compose.yml run --rm staturix-collector \\
         -config /etc/staturix-collector/collector.json -once
  6. Start continuously:
       sudo docker compose -f deploy/docker-compose.yml up -d
EOF
