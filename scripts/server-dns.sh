#!/usr/bin/env bash
# BlackCloud Linux Server SmartDNS Setup Script
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/shabane/blackCloud-desktop/main/scripts/server-dns.sh | sudo bash -s -- --server https://dns.example.com
#   curl -fsSL ... | sudo bash -s -- --server https://dns.example.com --token <YOUR_TOKEN>
#   curl -fsSL ... | sudo bash -s -- --uninstall

set -euo pipefail

CONFIG_DIR="/etc/blackcloud"
ENV_FILE="${CONFIG_DIR}/server.env"
ALLOW_SCRIPT="/usr/local/bin/blackcloud-server-allow.sh"
CRON_FILE="/etc/cron.d/blackcloud-server-allow"
RESOLVED_DROPIN_DIR="/etc/systemd/resolved.conf.d"
RESOLVED_DROPIN="${RESOLVED_DROPIN_DIR}/99-blackcloud.conf"
RESOLV_BACKUP="${CONFIG_DIR}/resolv.conf.bak"

SERVER_URL="${BLACKCLOUD_SERVER:-}"
TOKEN="${BLACKCLOUD_TOKEN:-}"
UNINSTALL=0

info()  { printf "\033[1;35m[BlackCloud]\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m[OK]\033[0m %s\n" "$*"; }
warn()  { printf "\033[1;33m[WARN]\033[0m %s\n" "$*"; }
err()   { printf "\033[1;31m[ERROR]\033[0m %s\n" "$*" >&2; }

usage() {
  cat <<'EOF'
BlackCloud Linux Server SmartDNS Installer

Options:
  --server <URL>    BlackCloud server URL (e.g. https://dns.example.com)
  --token  <TOKEN>  Personal DoH/Access Token from your BlackCloud Portal
  --uninstall       Restore previous DNS config and remove BlackCloud heartbeat
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)
      SERVER_URL="${2:-}"
      shift 2
      ;;
    --token)
      TOKEN="${2:-}"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "Unknown argument: $1"
      usage
      exit 1
      ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  err "Please run as root (use sudo)."
  exit 1
fi

do_uninstall() {
  info "Removing BlackCloud Linux Server SmartDNS configuration..."
  rm -f "${CRON_FILE}" "${ALLOW_SCRIPT}" "${ENV_FILE}"

  if [[ -f "${RESOLVED_DROPIN}" ]]; then
    rm -f "${RESOLVED_DROPIN}"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved; then
      systemctl restart systemd-resolved || true
    fi
    ok "Removed systemd-resolved drop-in."
  fi

  if [[ -f "${RESOLV_BACKUP}" ]]; then
    cp -f "${RESOLV_BACKUP}" /etc/resolv.conf
    rm -f "${RESOLV_BACKUP}"
    ok "Restored /etc/resolv.conf from backup."
  fi

  ok "BlackCloud Server DNS uninstalled cleanly."
  exit 0
}

if [[ "${UNINSTALL}" -eq 1 ]]; then
  do_uninstall
fi

if ! command -v curl >/dev/null 2>&1; then
  err "curl is required. Install it first (e.g. apt-get install -y curl)."
  exit 1
fi

# Interactive prompts when piped via curl | sudo bash
if [[ -z "${SERVER_URL}" ]]; then
  if [[ -r /dev/tty ]]; then
    read -r -p "BlackCloud Server URL (e.g. https://dns.example.com): " SERVER_URL </dev/tty
  fi
fi
SERVER_URL="${SERVER_URL%/}"
if [[ ! "${SERVER_URL}" =~ ^https://[^[:space:]]+$ ]]; then
  err "Server URL must start with https:// (got: '${SERVER_URL}')."
  exit 1
fi

if [[ -z "${TOKEN}" ]]; then
  if [[ -r /dev/tty ]]; then
    read -r -s -p "BlackCloud Personal Token (from Portal): " TOKEN </dev/tty
    printf "\n"
  fi
fi
TOKEN="$(printf '%s' "${TOKEN}" | tr -d '[:space:]')"
if [[ -z "${TOKEN}" ]]; then
  err "Token is required. Copy your personal token from your BlackCloud Portal."
  exit 1
fi

info "Authenticating token with ${SERVER_URL}..."
ME_JSON="$(curl -fsS --max-time 15 -H "Authorization: Bearer ${TOKEN}" "${SERVER_URL}/api/v1/me" || true)"
if [[ -z "${ME_JSON}" ]]; then
  err "Authentication failed. Check your token and server URL."
  exit 1
fi

extract_json_str() {
  local key="$1"
  printf '%s' "${ME_JSON}" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

USERNAME="$(extract_json_str "username")"
PLAN_MODE="$(extract_json_str "plan_mode")"
PLAIN_DNS_IP="$(extract_json_str "plain_dns_ip")"

if [[ -z "${USERNAME}" ]]; then
  err "Invalid response from ${SERVER_URL}/api/v1/me. Verify your token."
  exit 1
fi
if [[ "${PLAN_MODE}" == "expired" ]]; then
  err "Your subscription has expired. Please renew in the portal first."
  exit 1
fi
if [[ -z "${PLAIN_DNS_IP}" ]]; then
  err "Server did not return a Plain DNS IP (plain_dns_ip)."
  exit 1
fi

ok "Signed in as '${USERNAME}' (DNS Server: ${PLAIN_DNS_IP})."

info "Authorizing this server's public IP..."
ALLOW_HTTP="$(curl -sS --max-time 15 -o /dev/null -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  "${SERVER_URL}/allow" || echo "000")"
if [[ "${ALLOW_HTTP}" != "200" && "${ALLOW_HTTP}" != "201" ]]; then
  err "Failed to authorize server IP via POST /allow (HTTP ${ALLOW_HTTP})."
  exit 1
fi
ok "Server IP authorized."

# Save token securely (0600 root:root) for automatic IP allowlist renewal.
mkdir -p "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"
umask 077
cat > "${ENV_FILE}" <<EOF
BLACKCLOUD_SERVER="${SERVER_URL}"
BLACKCLOUD_TOKEN="${TOKEN}"
BLACKCLOUD_DNS_IP="${PLAIN_DNS_IP}"
EOF
chmod 600 "${ENV_FILE}"

# Install lightweight heartbeat script + cron (every 2 hours) to keep IP allowlisted.
cat > "${ALLOW_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ENV_FILE="/etc/blackcloud/server.env"
[[ -r "${ENV_FILE}" ]] || exit 0
# shellcheck disable=SC1090
source "${ENV_FILE}"
curl -fsS --max-time 15 -X POST \
  -H "Authorization: Bearer ${BLACKCLOUD_TOKEN}" \
  "${BLACKCLOUD_SERVER}/allow" >/dev/null 2>&1 || true
EOF
chmod 700 "${ALLOW_SCRIPT}"

cat > "${CRON_FILE}" <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
0 */2 * * * root ${ALLOW_SCRIPT}
EOF
chmod 644 "${CRON_FILE}"
ok "Installed 2-hour IP allowlist heartbeat (${CRON_FILE})."

# Configure system DNS cleanly (systemd-resolved if active, else /etc/resolv.conf).
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved; then
  info "Configuring systemd-resolved -> ${PLAIN_DNS_IP}..."
  mkdir -p "${RESOLVED_DROPIN_DIR}"
  cat > "${RESOLVED_DROPIN}" <<EOF
[Resolve]
DNS=${PLAIN_DNS_IP}
FallbackDNS=
Domains=~.
DNSStubListener=yes
EOF
  systemctl restart systemd-resolved
  ok "systemd-resolved configured and restarted."
else
  info "Configuring /etc/resolv.conf -> ${PLAIN_DNS_IP}..."
  if [[ -f /etc/resolv.conf && ! -f "${RESOLV_BACKUP}" ]]; then
    cp -f /etc/resolv.conf "${RESOLV_BACKUP}"
  fi
  cat > /etc/resolv.conf <<EOF
# Managed by BlackCloud (uninstall with --uninstall)
nameserver ${PLAIN_DNS_IP}
options timeout:2 attempts:2
EOF
  ok "/etc/resolv.conf updated (backup saved to ${RESOLV_BACKUP})."
fi

# Quick verification check.
if command -v getent >/dev/null 2>&1; then
  RESOLVED_IP="$(getent ahostsv4 openai.com 2>/dev/null | awk 'NR==1{print $1}' || true)"
  if [[ -n "${RESOLVED_IP}" ]]; then
    ok "Live DNS check: openai.com -> ${RESOLVED_IP}"
  fi
fi

printf "\n"
ok "BlackCloud SmartDNS is now active on this server!"
printf "   To revert anytime, run:\n"
printf "   curl -fsSL https://raw.githubusercontent.com/shabane/blackCloud-desktop/main/scripts/server-dns.sh | sudo bash -s -- --uninstall\n\n"
