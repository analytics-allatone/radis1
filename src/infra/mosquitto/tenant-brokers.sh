#!/bin/sh
# RADIS 9.17.0 - SaaS mode: one message broker per customer place ("slot"), all in this container.
#
# Slot N listens on port (SAAS_MQTT_PORT_BASE + N) and has its own account file, its own data folder and its own
# admin password. Agents of two customers therefore never share a broker: an agent name, a topic or a password of
# one customer does not exist in another customer's broker.
#
# The admin password of slot N is sha256("<SAAS_MQTT_SECRET>:admin:<N>") (first 40 hex characters) - the RADIS
# server derives the same value (src/saas/core.py broker_admin_password), so nothing is copied between the two.
#
#   SAAS_MQTT_SECRET      required, 24 characters or more (setup writes it to .env)
#   SAAS_MAX_ACCOUNTS     number of slots (default 20)
#   SAAS_MQTT_PORT_BASE   default 21000 -> ports 21001 .. 21000 + SAAS_MAX_ACCOUNTS
#   TENANT_MQTT_DIR       where the slots keep their files (default /mosquitto/tenants)
#   TENANT_MQTT_BIND      address to listen on (default: all)
#   TENANT_MQTT_USER      run the brokers as this user (default: mosquitto's own choice)
set -u
N="${SAAS_MAX_ACCOUNTS:-20}"
BASE="${SAAS_MQTT_PORT_BASE:-21000}"
DIR="${TENANT_MQTT_DIR:-/mosquitto/tenants}"
SECRET="${SAAS_MQTT_SECRET:-}"
PLUGIN="${TENANT_MQTT_PLUGIN:-}"
if [ "${#SECRET}" -lt 24 ]; then echo "[tenant-mqtt] SAAS_MQTT_SECRET is missing or shorter than 24 characters - not starting" >&2; exit 1; fi
if [ -z "$PLUGIN" ]; then
  for p in /usr/lib/mosquitto_dynamic_security.so /usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so /usr/lib/aarch64-linux-gnu/mosquitto_dynamic_security.so; do
    [ -f "$p" ] && PLUGIN="$p" && break
  done
fi
[ -f "$PLUGIN" ] || { echo "[tenant-mqtt] the dynamic security plugin was not found" >&2; exit 1; }

pids=""
stop_all() { for p in $pids; do kill "$p" 2>/dev/null; done; wait; exit 0; }
trap stop_all TERM INT

i=1
while [ "$i" -le "$N" ]; do
  d="$DIR/slot$i"; mkdir -p "$d/data"
  pass=$(printf '%s' "$SECRET:admin:$i" | sha256sum | cut -c1-40)
  # the account file is made once; a slot that already has agents keeps them
  if [ ! -s "$d/dynamic-security.json" ]; then
    mosquitto_ctrl dynsec init "$d/dynamic-security.json" sentinel-admin "$pass" >/dev/null 2>&1 \
      || { echo "[tenant-mqtt] slot $i: could not create the account file" >&2; exit 1; }
  fi
  {
    [ -n "${TENANT_MQTT_USER:-}" ] && echo "user $TENANT_MQTT_USER"
    echo "persistence true"
    echo "persistence_location $d/data/"
    echo "autosave_interval 60"
    echo "log_dest stdout"
    echo "log_type error"
    echo "log_type warning"
    echo "max_queued_messages 100000"
    echo "max_inflight_messages 100"
    echo "message_size_limit 1048576"
    echo "persistent_client_expiration 7d"
    echo "allow_anonymous false"
    echo "plugin $PLUGIN"
    echo "plugin_opt_config_file $d/dynamic-security.json"
    if [ -n "${TENANT_MQTT_BIND:-}" ]; then echo "listener $((BASE + i)) $TENANT_MQTT_BIND"; else echo "listener $((BASE + i))"; fi
    echo "protocol mqtt"
  } > "$d/mosquitto.conf"
  chown -R mosquitto:mosquitto "$d" 2>/dev/null || true
  mosquitto -c "$d/mosquitto.conf" &
  pids="$pids $!"
  i=$((i + 1))
done
echo "[tenant-mqtt] $N brokers on ports $((BASE + 1))..$((BASE + N))"
# if one broker ends, end the container: the restart policy brings all of them back
while :; do
  for p in $pids; do kill -0 "$p" 2>/dev/null || { echo "[tenant-mqtt] a broker ended - restarting the container" >&2; stop_all; }; done
  sleep 5 & wait $!
done
