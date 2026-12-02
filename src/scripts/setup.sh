set -euo pipefail

# === replaced at serve time by the API ====================================
SERVER_URL="https://YOUR_HOST"
EXPECTED_SHA256=""   # optional: set to pin a specific build, leave empty to skip
# ==========================================================================
DOWNLOAD_URL="${SERVER_URL}/api/v1/binaries/linux_agent"
ENROLL_URL="${SERVER_URL}/api/v1/agent-enroll"
VPN_PROFILE_URL="${SERVER_URL}/api/v1/vpn/server/profile-by-token"   # v9.1.x: --vpn

BINARY_PATH="/usr/local/bin/sentinel-agent"    # exec-safe location
CONFIG_DIR="/etc/sentinel-agent"               # .env lives here
ENV_FILE="${CONFIG_DIR}/.env"
SERVICE_FILE="/etc/systemd/system/sentinel-agent.service"
LOG_DIR="/var/log/sentinel-agent"

SERVER_IP=""
AGENT_NAME=""
GROUP_NAME=""
ENROLL_TOKEN=""
ACTION="install"
KEEP_CONFIG=""
VPN=0                 # v9.1.x: --vpn -> fetch the agent's VPN profile, install the client, talk to the server through the tunnel
VPN_SERVER_IP=""; VPN_PROTOCOL=""; VPN_ASSIGNED_IP=""

# filled by enroll()
MQTT_HOST=""; MQTT_PORT=""; MQTT_USER=""; MQTT_PASS=""; MQTT_TLS=""; MQTT_CA_PEM=""; MQTT_PLAIN_PORT=""; MQTT_CA_FILE=""

# --- helpers ---------------------------------------------------------------

log()  { printf "\033[1;32m[+]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[!]\033[0m %s\n" "$*"; }
err()  { printf "\033[1;31m[x]\033[0m %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

require_root() {
    [ "$(id -u)" -eq 0 ] || die "Run as root (use sudo)."
}

require_linux() {
    [ "$(uname -s)" = "Linux" ] || die "This installer is Linux only."
}

require_systemd() {
    command -v systemctl >/dev/null 2>&1 \
        || die "systemd not found. This installer only supports systemd-based distros."
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --server-ip)   SERVER_IP="$2";   shift 2 ;;
            --server-url)  SERVER_URL="$2"; DOWNLOAD_URL="${SERVER_URL}/api/v1/binaries/linux_agent"
                           ENROLL_URL="${SERVER_URL}/api/v1/agent-enroll"
                           VPN_PROFILE_URL="${SERVER_URL}/api/v1/vpn/server/profile-by-token"; shift 2 ;;
            --vpn)         VPN=1; shift ;;
            --token)       ENROLL_TOKEN="$2"; shift 2 ;;
            --agent-name)  AGENT_NAME="$2";  shift 2 ;;
            --group-name)  GROUP_NAME="$2";  shift 2 ;;
            --uninstall)   ACTION="uninstall"; shift ;;
            --keep-config) KEEP_CONFIG="--keep-config"; shift ;;
            -h|--help)
                sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
                exit 0 ;;
            *) die "Unknown argument: $1" ;;
        esac
    done
}

prompt_if_missing() {
    if [ -z "$ENROLL_TOKEN" ]; then
        if [ -t 0 ]; then
            read -r -p "Enrollment token (from the Installation page): " ENROLL_TOKEN
        else
            die "No enrollment token. Copy the install command from the Installation page (use --token <token>)."
        fi
    fi
    if [ -z "$AGENT_NAME" ]; then
        local default_name; default_name="$(hostname)"
        if [ -t 0 ]; then
            read -r -p "Agent name [${default_name}]: " AGENT_NAME
            AGENT_NAME="${AGENT_NAME:-$default_name}"
        else
            AGENT_NAME="$default_name"
            log "Using hostname as agent name: ${AGENT_NAME}"
        fi
    fi
    [ -n "$AGENT_NAME" ] || die "Agent name is required."
}

json_field() {   # json_field '<json>' key   -> value (string/number/bool) or empty
    printf '%s' "$1" | python3 -c '
import sys, json
key = sys.argv[1]
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
d = d.get("data", d) if isinstance(d, dict) else {}
v = d.get(key)
if v is None: sys.exit(0)
print(str(v).lower() if isinstance(v, bool) else v)
' "$2" 2>/dev/null || true
}

enroll() {
    command -v python3 >/dev/null 2>&1 || die "python3 is required by the installer."
    log "Enrolling ${AGENT_NAME} with ${ENROLL_URL}"
    local facts; facts="$(python3 - <<PY
import json, platform, socket
print(json.dumps({"host_name": socket.gethostname(), "os": platform.system(),
                  "release": platform.release(), "version": platform.version(),
                  "machine_architecture": platform.machine()}))
PY
)"
    local body; body="$(printf '{"token":"%s","agent_name":"%s","host_facts":%s}' "$ENROLL_TOKEN" "$AGENT_NAME" "$facts")"
    local resp
    if command -v curl >/dev/null 2>&1; then
        resp="$(curl -fsS -X POST -H 'Content-Type: application/json' -d "$body" "$ENROLL_URL")" \
            || die "Enrollment failed. The token may be expired/used - generate a new install command."
    else
        resp="$(wget -q -O - --header='Content-Type: application/json' --post-data="$body" "$ENROLL_URL")" \
            || die "Enrollment failed. The token may be expired/used - generate a new install command."
    fi
    MQTT_HOST="$(json_field "$resp" mqtt_host)"
    MQTT_PORT="$(json_field "$resp" mqtt_port)"
    MQTT_USER="$(json_field "$resp" mqtt_user)"
    MQTT_PASS="$(json_field "$resp" mqtt_pass)"
    MQTT_TLS="$(json_field "$resp" mqtt_tls)"
    MQTT_CA_PEM="$(json_field "$resp" mqtt_ca)"                 # v9.26.0: the server's CA certificate (PEM)
    MQTT_PLAIN_PORT="$(json_field "$resp" mqtt_plain_port)"
    [ -n "$MQTT_HOST" ] && [ -n "$MQTT_USER" ] && [ -n "$MQTT_PASS" ] \
        || die "Enrollment response was incomplete: ${resp}"
    SERVER_IP="$MQTT_HOST"
    if [ -n "$VPN_SERVER_IP" ]; then
        SERVER_IP="$VPN_SERVER_IP"     # v9.1.x: the broker is reached at the server's tunnel address
        if [ "${MQTT_TLS:-false}" = "true" ] && [ -n "$MQTT_CA_PEM" ]; then
            # v9.26.0: the VPN tunnel already encrypts, and the broker's certificate does not carry the tunnel address
            MQTT_TLS="false"; MQTT_CA_PEM=""; MQTT_PORT="${MQTT_PLAIN_PORT:-1883}"
        fi
        log "Enrolled. Broker through the VPN: ${SERVER_IP}:${MQTT_PORT} (tls=${MQTT_TLS:-false}) user=${MQTT_USER}"
    else
        log "Enrolled. Broker: ${MQTT_HOST}:${MQTT_PORT} (tls=${MQTT_TLS:-false}) user=${MQTT_USER}"
    fi
}

# --- v9.1.x: agent through the remote-access VPN --------------------------
# Order matters: the profile is fetched with the enrollment token BEFORE enroll() burns it. The
# server hands the profile out once (the key is erased there); a failed install needs a new command.

http_post_json() {   # http_post_json URL BODY -> response body (empty on failure)
    if command -v curl >/dev/null 2>&1; then
        curl -fsS -X POST -H 'Content-Type: application/json' -d "$2" "$1" 2>/dev/null || true
    else
        wget -q -O - --header='Content-Type: application/json' --post-data="$2" "$1" 2>/dev/null || true
    fi
}

pkg_install() {   # pkg_install <package> - dnf / yum / apt-get / zypper, whichever the distro has
    if command -v dnf >/dev/null 2>&1; then dnf install -y "$1"
    elif command -v yum >/dev/null 2>&1; then yum install -y "$1"
    elif command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y "$1"
    elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install "$1"
    else return 1; fi
}

vpn_fetch_profile() {
    log "Fetching the VPN profile for ${AGENT_NAME} from ${VPN_PROFILE_URL}"
    local body resp
    body="$(printf '{"token":"%s","agent_name":"%s"}' "$ENROLL_TOKEN" "$AGENT_NAME")"
    resp="$(http_post_json "$VPN_PROFILE_URL" "$body")"
    [ -n "$resp" ] || die "Could not fetch the VPN profile. The token may be expired/used, or the remote-access server is stopped - generate a new 'Enroll through VPN' command."
    VPN_PROTOCOL="$(json_field "$resp" protocol)"
    VPN_SERVER_IP="$(json_field "$resp" server_ip)"
    VPN_ASSIGNED_IP="$(json_field "$resp" assigned_ip)"
    VPN_PROFILE_TEXT="$(printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("data", d).get("profile", ""))' 2>/dev/null || true)"
    [ -n "$VPN_PROTOCOL" ] && [ -n "$VPN_SERVER_IP" ] && [ -n "$VPN_PROFILE_TEXT" ] || die "VPN profile response was incomplete."
    log "VPN profile: ${VPN_PROTOCOL}, this agent ${VPN_ASSIGNED_IP}, RADIS at ${VPN_SERVER_IP} through the tunnel"
}

vpn_install_client() {
    case "$VPN_PROTOCOL" in
        wireguard)
            if ! command -v wg-quick >/dev/null 2>&1; then
                log "Installing wireguard-tools from the distribution repository"
                pkg_install wireguard-tools || die "Could not install wireguard-tools (RHEL/Oracle Linux 8: enable EPEL or ELRepo first: dnf install -y epel-release; dnf install -y wireguard-tools kmod-wireguard)."
            fi
            mkdir -p /etc/wireguard
            printf '%s\n' "$VPN_PROFILE_TEXT" > /etc/wireguard/guardlynx.conf
            chmod 600 /etc/wireguard/guardlynx.conf
            systemctl enable --now wg-quick@guardlynx >/dev/null 2>&1 || { systemctl status wg-quick@guardlynx --no-pager || true; die "wg-quick@guardlynx did not start (kernel module missing? journalctl -u wg-quick@guardlynx)."; }
            log "WireGuard tunnel 'guardlynx' is up (systemd: wg-quick@guardlynx)" ;;
        openvpn)
            if ! command -v openvpn >/dev/null 2>&1; then
                log "Installing openvpn from the distribution repository"
                pkg_install openvpn || die "Could not install openvpn (RHEL/Oracle Linux: dnf install -y epel-release first)."
            fi
            mkdir -p /etc/openvpn/client
            printf '%s\n' "$VPN_PROFILE_TEXT" > /etc/openvpn/client/guardlynx.conf
            chmod 600 /etc/openvpn/client/guardlynx.conf
            systemctl enable --now openvpn-client@guardlynx >/dev/null 2>&1 || { systemctl status openvpn-client@guardlynx --no-pager || true; die "openvpn-client@guardlynx did not start (journalctl -u openvpn-client@guardlynx)."; }
            log "OpenVPN tunnel 'guardlynx' is up (systemd: openvpn-client@guardlynx)" ;;
        *) die "Unknown VPN protocol '${VPN_PROTOCOL}' in the profile." ;;
    esac
    unset VPN_PROFILE_TEXT
    local i
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if ping -c 1 -W 2 "$VPN_SERVER_IP" >/dev/null 2>&1; then log "RADIS answers at ${VPN_SERVER_IP} through the tunnel"; return 0; fi
        sleep 2
    done
    warn "No reply from ${VPN_SERVER_IP} through the tunnel yet (UDP port closed on the way? check the server's public endpoint/port). Continuing - the agent retries."
}

download_binary() {
    local url="${DOWNLOAD_URL}"
    log "Downloading agent from ${url}"
    local tmp; tmp="$(mktemp)"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$tmp" \
            || die "Download failed. Check the URL or your network."
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$url" -O "$tmp" \
            || die "Download failed. Check the URL or your network."
    else
        die "Neither curl nor wget is available. Install one and retry."
    fi

    if [ -n "$EXPECTED_SHA256" ]; then
        local got; got="$(sha256sum "$tmp" | awk '{print $1}')"
        if [ "$got" != "$EXPECTED_SHA256" ]; then
            rm -f "$tmp"
            die "SHA-256 mismatch: expected ${EXPECTED_SHA256}, got ${got}."
        fi
        log "SHA-256 verified."
    fi

    install -m 0755 "$tmp" "$BINARY_PATH"
    rm -f "$tmp"
    log "Installed binary at ${BINARY_PATH}"
}

write_env() {
    mkdir -p "$CONFIG_DIR"
    if [ "${MQTT_TLS:-false}" = "true" ] && [ -n "$MQTT_CA_PEM" ]; then
        # v9.26.0: the agent accepts only a broker whose certificate was signed by this CA
        MQTT_CA_FILE="$(dirname "${BINARY_PATH}")/radis-ca.crt"
        printf '%s\n' "$MQTT_CA_PEM" > "$MQTT_CA_FILE"
        chmod 644 "$MQTT_CA_FILE"
        log "Encrypted connection: the server's CA certificate is in ${MQTT_CA_FILE}"
    fi
    cat > "$ENV_FILE" <<EOF
# Sentinel Agent configuration - written by installer on $(date -u +%FT%TZ)
AGENT_NAME=${AGENT_NAME}
SERVER_IP=${SERVER_IP}
SERVER_URL=${SERVER_URL}
MQTT_PORT=${MQTT_PORT:-1883}
MQTT_USER=${MQTT_USER}
MQTT_PASS=${MQTT_PASS}
MQTT_TLS=${MQTT_TLS:-false}
MQTT_CA_FILE=${MQTT_CA_FILE}
MQTT_TLS_INSECURE=false
EOF
    chmod 600 "$ENV_FILE"
    chown root:root "$ENV_FILE"
    log "Wrote ${ENV_FILE} (mode 0600, root-only)"

    cp "$ENV_FILE" "$(dirname ${BINARY_PATH})/.env"
    chmod 600 "$(dirname ${BINARY_PATH})/.env"
    chown root:root "$(dirname ${BINARY_PATH})/.env"
    log "Copied .env to $(dirname ${BINARY_PATH})/.env"
}

# v9.1: keep the uninstaller on the machine so it works without the server (offline uninstall)
install_uninstaller() {
    if curl -fsSL --max-time 20 "${SERVER_URL}/api/v1/scripts/uninstall-linux.sh" -o "${CONFIG_DIR}/uninstall.sh" 2>/dev/null \
       && bash -n "${CONFIG_DIR}/uninstall.sh" 2>/dev/null; then
        chmod 700 "${CONFIG_DIR}/uninstall.sh"
        log "Uninstaller saved: sudo bash ${CONFIG_DIR}/uninstall.sh"
    else
        rm -f "${CONFIG_DIR}/uninstall.sh"
        log "Uninstaller not saved (server did not provide it) - the one-line uninstall command still works."
    fi
}

write_service() {
    mkdir -p "$LOG_DIR"
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Sentinel security agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=${ENV_FILE}
ExecStart=${BINARY_PATH}
Restart=on-failure
RestartSec=5s
StandardOutput=append:${LOG_DIR}/agent.log
StandardError=append:${LOG_DIR}/agent.err
NoNewPrivileges=false
ProtectSystem=false

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$SERVICE_FILE"
    log "Wrote ${SERVICE_FILE}"
}

enable_and_start() {
    log "Reloading systemd..."
    systemctl stop sentinel-agent.service 2>/dev/null || true
    systemctl disable sentinel-agent.service 2>/dev/null || true
    systemctl daemon-reload
    sleep 1

    systemctl enable sentinel-agent.service >/dev/null
    systemctl daemon-reload
    systemctl restart sentinel-agent.service

    sleep 3
    if systemctl is-active --quiet sentinel-agent.service; then
        log "sentinel-agent service is running."
    else
        warn "Service did NOT start cleanly. Last 20 log lines:"
        journalctl -u sentinel-agent.service -n 20 --no-pager || true
        if [ -f "${LOG_DIR}/agent.err" ]; then
            warn "Error log:"
            tail -20 "${LOG_DIR}/agent.err"
        fi
        exit 1
    fi
}

print_done() {
    cat <<EOF

============================================================
  Sentinel Agent installed.

  Status:       systemctl status sentinel-agent
  Logs (live):  journalctl -u sentinel-agent -f
  Logs (file):  ${LOG_DIR}/agent.log
  Error log:    ${LOG_DIR}/agent.err
  Config file:  ${ENV_FILE}
  Binary:       ${BINARY_PATH}

  Connected to: ${SERVER_IP}$( [ "$VPN" = 1 ] && printf ' (through the %s tunnel, this agent %s)' "$VPN_PROTOCOL" "$VPN_ASSIGNED_IP" )
  Agent name:   ${AGENT_NAME}
  Group name:   ${GROUP_NAME:-none}

  To uninstall (works offline too):
      sudo bash ${CONFIG_DIR}/uninstall.sh
============================================================
EOF
}

# --- uninstall path --------------------------------------------------------

uninstall() {
    # v9.5.5: the complete uninstaller (service, processes, firewall rules, VPN tunnel, files) - the copy saved at
    # install time, else the server's, else a plain removal. Add --keep-config to keep the enrollment and logs.
    local keep="${KEEP_CONFIG}" tmp
    cd / 2>/dev/null || true
    if [ -f "${CONFIG_DIR}/uninstall.sh" ] && bash -n "${CONFIG_DIR}/uninstall.sh" 2>/dev/null; then
        log "Running the saved uninstaller ${CONFIG_DIR}/uninstall.sh"
        tmp="$(mktemp)"; cp "${CONFIG_DIR}/uninstall.sh" "$tmp"
        bash "$tmp" $keep; rm -f "$tmp"; return 0
    fi
    tmp="$(mktemp)"
    if [ "${SERVER_URL}" != "https://YOUR_HOST" ] && curl -fsSL --max-time 20 "${SERVER_URL}/api/v1/scripts/uninstall-linux.sh" -o "$tmp" 2>/dev/null \
       && grep -q "RADIS-Agent" "$tmp" && bash -n "$tmp" 2>/dev/null; then
        log "Running the uninstaller from ${SERVER_URL}"
        bash "$tmp" $keep; rm -f "$tmp"; return 0
    fi
    rm -f "$tmp"
    warn "No uninstaller on this machine or the server - plain removal (firewall rules the agent made are not removed)."
    systemctl stop    sentinel-agent.service 2>/dev/null || true
    systemctl disable sentinel-agent.service 2>/dev/null || true
    rm -f "$SERVICE_FILE" "$BINARY_PATH"
    systemctl daemon-reload
    [ -n "$keep" ] || rm -rf "$CONFIG_DIR" "$LOG_DIR"
    log "Sentinel Agent uninstalled."
}

# --- main ------------------------------------------------------------------

parse_args "$@"
require_root
require_linux
require_systemd

if [ "$ACTION" = "uninstall" ]; then
    uninstall
    exit 0
fi

prompt_if_missing
if [ "$VPN" = 1 ]; then
    vpn_fetch_profile
    vpn_install_client
fi
enroll
download_binary
write_env
install_uninstaller
write_service
enable_and_start
print_done