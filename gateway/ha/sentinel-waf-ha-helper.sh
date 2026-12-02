#!/usr/bin/env bash
# RADIS WAF gateway — HA helper on the HOST (systemd unit sentinel-waf-ha.service,
# installed by setup-waf.sh 8.9 when --ha-vip is used).
#
# The gateway container cannot touch keepalived. This loop shares the directory
# /var/lib/sentinel-waf-ha (mounted read-write at /run/sentinel-waf-ha in the container):
#   helper      heartbeat (epoch) — the agent only accepts console commands while it is fresh
#   config      VIP / ROUTER_ID / PRIORITY / INTERFACE from /etc/sentinel-waf/gateway.env
#   state       MASTER | BACKUP | FAULT (written by sentinel-waf-notify.sh)
#   priority    the priority keepalived currently runs with
#   request     id=<id>  action=priority value=<1-254>  |  action=restore      (written by the agent)
#   result      id=<id> ok=1|0 msg=…                                           (written here)
# "failover now" and "drain" in the console lower the priority (the other node takes the
# virtual IP within ~3 s); "restore" puts the priority from gateway.env back.
set -u
DIR=${SENTINEL_HA_DIR:-/var/lib/sentinel-waf-ha}
ENV_FILE=${SENTINEL_GATEWAY_ENV:-/etc/sentinel-waf/gateway.env}
KC=${KEEPALIVED_CONF:-/etc/keepalived/keepalived.conf}
mkdir -p "$DIR"
log() { logger -t sentinel-waf-ha "$*" 2>/dev/null || true; echo "$(date -u +%FT%TZ) $*"; }

write_config() {
  # shellcheck disable=SC1090
  [ -r "$ENV_FILE" ] && . "$ENV_FILE"
  local iface="${HA_IF:-}"
  [ -z "$iface" ] && iface=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  printf 'VIP=%s\nROUTER_ID=%s\nPRIORITY=%s\nINTERFACE=%s\n' "${HA_VIP:-}" "${HA_RID:-51}" "${HA_PRIO:-100}" "$iface" > "$DIR/config.tmp" \
    && mv -f "$DIR/config.tmp" "$DIR/config"
  current_priority > "$DIR/priority.tmp" && mv -f "$DIR/priority.tmp" "$DIR/priority"
}

current_priority() { sed -n -E 's/^[[:space:]]*priority[[:space:]]+([0-9]+).*/\1/p' "$KC" 2>/dev/null | head -1; }

set_priority() { # $1 = new priority → 0 ok / 1 failed, message on stdout
  local new="$1" cur
  [[ "$new" =~ ^[0-9]+$ ]] && [ "$new" -ge 1 ] && [ "$new" -le 254 ] || { echo "priority must be 1-254"; return 1; }
  [ -f "$KC" ] || { echo "$KC not found — keepalived is not configured on this host"; return 1; }
  cur=$(current_priority)
  if [ "$cur" = "$new" ]; then echo "priority already $new"; return 0; fi
  cp -a "$KC" "$KC.bak-helper"
  sed -i -E "s/^([[:space:]]*priority[[:space:]]+)[0-9]+/\1$new/" "$KC"
  if ! keepalived -t -f "$KC" >/tmp/sentinel-waf-ha-t.log 2>&1; then
    cp -a "$KC.bak-helper" "$KC"; echo "keepalived rejected the change: $(tail -c 300 /tmp/sentinel-waf-ha-t.log)"; return 1
  fi
  if systemctl reload keepalived 2>/dev/null || systemctl kill -s HUP keepalived 2>/dev/null; then
    echo "$new" > "$DIR/priority"
    echo "priority $cur → $new, keepalived reloaded"
    return 0
  fi
  cp -a "$KC.bak-helper" "$KC"; echo "keepalived could not be reloaded (systemctl reload keepalived)"; return 1
}

handle_request() {
  local id="" action="" value="" ok=0 msg
  # shellcheck disable=SC2162
  while IFS='=' read k v; do case "$k" in id) id=$v;; action) action=$v;; value) value=$v;; esac; done < "$DIR/request"
  rm -f "$DIR/request"
  [ -n "$id" ] || return
  case "$action" in
    priority) msg=$(set_priority "$value") && ok=1;;
    restore)
      # shellcheck disable=SC1090
      [ -r "$ENV_FILE" ] && . "$ENV_FILE"
      msg=$(set_priority "${HA_PRIO:-100}") && ok=1;;
    *) msg="unknown action '$action'";;
  esac
  log "request $id $action ${value:-} → ok=$ok $msg"
  printf 'id=%s\nok=%s\nmsg=%s\n' "$id" "$ok" "$msg" > "$DIR/result.tmp" && mv -f "$DIR/result.tmp" "$DIR/result"
}

case "${1:-run}" in
  --once) write_config; [ -f "$DIR/request" ] && handle_request; date +%s > "$DIR/helper"; exit 0;;
  --set-priority) set_priority "$2"; exit $?;;
  --restore) [ -r "$ENV_FILE" ] && . "$ENV_FILE"; set_priority "${HA_PRIO:-100}"; exit $?;;
  run) ;;
  *) echo "usage: $0 [run|--once|--set-priority N|--restore]"; exit 2;;
esac

log "sentinel-waf-ha helper started (dir $DIR)"
write_config
n=0
while :; do
  date +%s > "$DIR/helper.tmp" && mv -f "$DIR/helper.tmp" "$DIR/helper"
  [ -f "$DIR/request" ] && handle_request
  n=$((n + 1)); [ $((n % 30)) -eq 0 ] && write_config         # pick up a changed gateway.env / keepalived.conf once a minute
  sleep 2
done
