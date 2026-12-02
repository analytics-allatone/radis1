#!/usr/bin/env bash
# RADIS — test the server → agent → server command path, hop by hop.
# Run on the server, in the project folder (where .env and docker-compose.yml are):
#
#     bash diagnose-commands.sh <agent-name>
#
# It sends a real "active_test" command with the same account the API uses
# (MQTT_USER), watches the topics with the broker admin account, and tells you
# exactly which hop fails. Read-only: it changes nothing.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
AGENT="${1:-}"
BROKER="${BROKER_CONTAINER:-sentinelmqtt}"
API="${API_CONTAINER:-radis}"

envval() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- | sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"; }
MU=$(envval MQTT_USER);       MU=${MU:-sentinel-server}
MP=$(envval MQTT_PASS)
AU=$(envval MQTT_ADMIN_USER); AU=${AU:-sentinel-admin}
AP=$(envval MQTT_ADMIN_PASS)

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
head1() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ctrl()  { docker exec -e U="$AU" -e P="$AP" "$BROKER" sh -c 'mosquitto_ctrl -u "$U" -P "$P" dynsec "$@" 2>&1 | grep -v -i -e "^warning" -e "without encryption" -e "configuration changes you are making" -e "^$"' sh "$@"; }

if [ -z "$AGENT" ]; then
  echo "usage: bash diagnose-commands.sh <agent-name>"
  echo; echo "accounts on the broker:"; ctrl listClients
  exit 1
fi

head1 "1. Account the API sends commands with: $MU"
OUT=$(ctrl getClient "$MU"); echo "$OUT"
if echo "$OUT" | grep -q "sentinel-server"; then green "   ok: has the sentinel-server role (may publish server/#)"
else red "   PROBLEM: no 'sentinel-server' role — the broker drops every command this account publishes."
     echo "   fix: docker exec $BROKER sh -c 'mosquitto_ctrl -u \"\$MQTT_ADMIN_USER\" -P \"\$MQTT_ADMIN_PASS\" dynsec addClientRole $MU sentinel-server 1'"; fi

head1 "2. Agent account: $AGENT"
OUT=$(ctrl getClient "$AGENT"); echo "$OUT"
if echo "$OUT" | grep -qi "not found"; then red "   PROBLEM: no broker account named '$AGENT' — check the name, or re-enroll the agent."; exit 1; fi
if echo "$OUT" | grep -q "sentinel-agent-$AGENT"; then green "   ok: has its own role sentinel-agent-$AGENT"
else red "   PROBLEM: no 'sentinel-agent-$AGENT' role — restart the API (docker compose restart sentinel-api) so it migrates agents."; fi
if echo "$OUT" | grep -q "^Connections:"; then green "   ok: connected right now"
else echo "   (this Mosquitto version does not list connections here; step 3 shows whether it answers)"; fi

head1 "3. Live test: send 'active_test' as $MU and wait up to 12 s for the reply"
RID="diag-$(date +%s)-$$"
TMP=$(mktemp)
docker exec -e U="$AU" -e P="$AP" "$BROKER" sh -c \
  'mosquitto_sub -h localhost -p 1883 -u "$U" -P "$P" -t "server/command/'"$AGENT"'" -t "agent/response/'"$AGENT"'" -v -W 12 2>/dev/null' > "$TMP" &
SUB=$!
sleep 2
docker exec -e U="$MU" -e P="$MP" "$BROKER" sh -c \
  'mosquitto_pub -h localhost -p 1883 -u "$U" -P "$P" -q 1 -t "server/command/'"$AGENT"'" -m "{\"command\":\"active_test\",\"args\":{},\"request_id\":\"'"$RID"'\"}"' 2>&1 | grep -v -i "warning\|encryption"
wait $SUB 2>/dev/null
SAW_CMD=$(grep -c "^server/command/$AGENT .*$RID" "$TMP")
SAW_REPLY=$(grep "^agent/response/$AGENT .*$RID" "$TMP" | head -1)
rm -f "$TMP"

if [ "$SAW_CMD" -eq 0 ]; then
  red "   FAILED at hop 1: the broker did not accept the command from '$MU' (permission) — fix step 1."
elif [ -z "$SAW_REPLY" ]; then
  red "   FAILED at hop 2/3: the command went out, but agent '$AGENT' did not answer."
  echo "   On the agent machine check C:\\sentinel-agent\\logs\\agent.log :"
  echo "     - first line must be 'RADIS-Agent 9.6.0' (else it runs an old exe)"
  echo "     - 'listening for commands on server/command/$AGENT' must appear after '[MQTT] connected'"
  echo "     - 'refused the command subscription' => AGENT_NAME in C:\\sentinel-agent\\.env must be exactly '$AGENT'"
  echo "     - service running: Get-Service sentinel-agent"
else
  green "   SUCCESS: the agent answered: ${SAW_REPLY#agent/response/$AGENT }"
  echo "   Broker and agent work. If the dashboard still fails, the API is the problem — see step 4."
fi

head1 "4. The API container"
docker exec "$API" sh -c 'echo "broker=$MQTT_HOST:${MQTT_PORT:-1883} user=$MQTT_USER"' 2>/dev/null || red "   container '$API' not running"
echo "   expected: broker=sentinelmqtt:1883 (or this server's address) user=$MU"
docker logs "$API" 2>&1 | grep -E "\[dynsec\]|\[ingest\] (connected|broker error)" | tail -6 | sed 's/^/   /'
N=$(docker logs "$API" --since 10m 2>&1 | grep -ciE "did not respond| 504 ")
echo "   commands without an answer in the last 10 min: $N"
