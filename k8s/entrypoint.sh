#!/bin/bash
# RADIS node agent - container entrypoint (Kubernetes DaemonSet, v9.4). ASCII only.
#
# 1. enrolls this node with POST <GUARDLYNX_SERVER_URL>/api/v1/containers/k8s/enroll?format=env using the
#    cluster's enrollment token (Secret guardlynx-node-agent) and the node name (downward API), which answers
#    the agent's .env (AGENT_NAME=<cluster>-<node>, broker host / port / account);
# 2. starts the agent from the writable state folder (an emptyDir), where it keeps .env and its retry cache.
# A pod restart enrolls again (the broker password is renewed); nothing is kept on the node.
set -euo pipefail

STATE="${GUARDLYNX_STATE_DIR:-/opt/guardlynx/state}"
BIN="${GUARDLYNX_AGENT_BIN:-/opt/guardlynx/linux_agent}"

log() { printf '%s [guardlynx-entrypoint] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

[ -n "${GUARDLYNX_SERVER_URL:-}" ]   || die "GUARDLYNX_SERVER_URL is not set (Secret guardlynx-node-agent)"
[ -n "${GUARDLYNX_ENROLL_TOKEN:-}" ] || die "GUARDLYNX_ENROLL_TOKEN is not set (Secret guardlynx-node-agent)"
[ -n "${GUARDLYNX_K8S_CLUSTER:-}" ]  || die "GUARDLYNX_K8S_CLUSTER is not set (DaemonSet env)"
[ -n "${NODE_NAME:-}" ]              || die "NODE_NAME is not set (downward API fieldRef spec.nodeName)"
case "$GUARDLYNX_ENROLL_TOKEN$GUARDLYNX_K8S_CLUSTER$NODE_NAME" in
  *[!A-Za-z0-9._-]*) die "token, cluster or node name contains unexpected characters" ;;
esac

mkdir -p "$STATE/tmp"
export TMPDIR="$STATE/tmp"            # PyInstaller unpacks the agent here
cp -f "$BIN" "$STATE/linux_agent"
chmod 0755 "$STATE/linux_agent"

CA_OPT=()
if [ -n "${GUARDLYNX_CA_FILE:-}" ]; then
  [ -r "$GUARDLYNX_CA_FILE" ] || die "GUARDLYNX_CA_FILE=$GUARDLYNX_CA_FILE is not readable"
  CA_OPT=(--cacert "$GUARDLYNX_CA_FILE")
fi

URL="${GUARDLYNX_SERVER_URL%/}/api/v1/containers/k8s/enroll?format=env"
BODY=$(printf '{"token":"%s","cluster":"%s","node":"%s","host_facts":{"host_name":"%s","os":"Linux","release":"%s","machine_architecture":"%s"}}' \
  "$GUARDLYNX_ENROLL_TOKEN" "$GUARDLYNX_K8S_CLUSTER" "$NODE_NAME" "$NODE_NAME" "$(uname -r)" "$(uname -m)")

attempt=0
while :; do
  attempt=$((attempt + 1))
  code=$(curl -sS "${CA_OPT[@]}" --max-time 30 -o "$STATE/.env.new" -w '%{http_code}' -X POST \
           -H 'Content-Type: application/json' -d "$BODY" "$URL" || echo 000)
  if [ "$code" = "200" ]; then
    break
  fi
  case "$code" in
    401|409|422) die "enrollment refused (HTTP $code): $(head -c 300 "$STATE/.env.new" 2>/dev/null) - check the token / cluster in the Secret" ;;
  esac
  wait=$(( attempt < 6 ? attempt * 5 : 60 ))
  log "enrollment at $URL failed (HTTP $code), retry in ${wait}s"
  sleep "$wait"
done

{
  cat "$STATE/.env.new"
  [ -n "${MQTT_CA_FILE:-}" ] && echo "MQTT_CA_FILE=$MQTT_CA_FILE"
  [ -n "${MQTT_TLS_INSECURE:-}" ] && echo "MQTT_TLS_INSECURE=$MQTT_TLS_INSECURE"
  true
} > "$STATE/.env"
chmod 0600 "$STATE/.env"
rm -f "$STATE/.env.new"
log "enrolled as $(sed -n 's/^AGENT_NAME=//p' "$STATE/.env") - starting the agent"
exec "$STATE/linux_agent"
