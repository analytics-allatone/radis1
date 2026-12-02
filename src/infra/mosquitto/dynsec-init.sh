#!/bin/sh
# Runs once before the broker (docker compose service "mqtt-init").
#
# Makes sure the Dynamic Security admin account stored in the broker volume
# matches MQTT_ADMIN_USER / MQTT_ADMIN_PASS from .env:
#   * no dynsec file yet          -> create it
#   * file exists, login works    -> keep it (agent accounts preserved)
#   * file exists, login refused  -> .env changed since the volume was made:
#                                    back the old file up and re-create it, so
#                                    the broker becomes healthy again (agents
#                                    enrolled against the old file re-enroll)
set -u

F="${DYNSEC_FILE:-/mosquitto/config/dynamic-security.json}"
PLUGIN="${DYNSEC_PLUGIN:-/usr/lib/mosquitto_dynamic_security.so}"
PORT="${DYNSEC_VERIFY_PORT:-18830}"
OWNER="${DYNSEC_OWNER:-1883:1883}"     # uid of the mosquitto user in eclipse-mosquitto
USER_="${MQTT_ADMIN_USER:-sentinel-admin}"
PASS_="${MQTT_ADMIN_PASS:?MQTT_ADMIN_PASS is not set in .env}"

init() {
  mosquitto_ctrl dynsec init "$F" "$USER_" "$PASS_" >/dev/null || return 1
  chown "$OWNER" "$F" 2>/dev/null || true
  chmod 600 "$F" 2>/dev/null || true
  echo "[mqtt-init] dynsec initialised for admin '$USER_'"
}

if [ ! -s "$F" ]; then
  rm -f "$F"
  init
  exit $?
fi

# Verify the stored admin with a throwaway broker on loopback.
CONF=/tmp/dynsec-verify.conf
cat > "$CONF" <<EOF
listener $PORT 127.0.0.1
allow_anonymous false
persistence false
plugin $PLUGIN
plugin_opt_config_file $F
EOF
mosquitto -c "$CONF" >/tmp/dynsec-verify.log 2>&1 &
PID=$!

ok=1
i=0
while [ $i -lt 20 ]; do
  i=$((i + 1))
  sleep 0.5
  # mosquitto_ctrl exits 0 even when refused, so judge by its output
  out=$(mosquitto_ctrl -h 127.0.0.1 -p "$PORT" -u "$USER_" -P "$PASS_" dynsec listClients 2>&1)
  case "$out" in
    *"ot authori"*|*"ot authorised"*|*"ad user"*) break ;;          # broker up, credentials wrong
    *"rror"*|*"efused"*) continue ;;                                # broker not listening yet
  esac
  if printf '%s\n' "$out" | grep -qx "$USER_"; then ok=0; break; fi
done
kill "$PID" 2>/dev/null
wait "$PID" 2>/dev/null

if [ $ok -eq 0 ]; then
  echo "[mqtt-init] dynsec admin matches .env — keeping existing accounts"
  exit 0
fi

BAK="$F.bak.$(date +%Y%m%d%H%M%S)"
echo "[mqtt-init] dynsec admin does NOT match .env (volume was created with other credentials)."
echo "[mqtt-init] backing up to $(basename "$BAK") and re-initialising — re-enroll existing agents."
mv "$F" "$BAK"
init
