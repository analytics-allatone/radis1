#!/usr/bin/env bash
# Update the RADIS WAF gateway software on THIS server — keeps the token, certificates,
# GeoIP database, HA (keepalived) settings and buffered logs, and rolls back automatically
# when the new version does not come up healthy.
#
#   sudo bash update-gateway.sh                    download the gateway package from RADIS
#   sudo bash update-gateway.sh --zip FILE         use a package you copied here (9.0: `--zip` may be omitted)
#                                                  (guardlynx-gateway-*.tar.gz from WAF → Gateways,
#                                                   a gateway.zip, or the full RADIS release zip)
#   --check     only show the installed and the available version
#   --force     reinstall even when the versions are equal
#
# In an HA pair update one node at a time: the virtual IP moves to the other node while this
# one restarts (≈ 10–30 s) and the console shows both versions until both are updated.
{   # 9.15.1: bash reads this whole block before it runs it - the script replaces its own file near the end
set -uo pipefail
cd "$(dirname "$0")" || exit 1
HERE=$(pwd)
CONF_FILE=/etc/sentinel-waf/gateway.env
WORK=/var/lib/sentinel-waf-update
ZIP="" CHECK=0 FORCE=0
while [ $# -gt 0 ]; do case "$1" in
  --zip) ZIP="$2"; shift 2;; --check) CHECK=1; shift;; --force) FORCE=1; shift;;
  -h|--help) sed -n 2,14p "$HERE/$(basename "$0")"; exit 0;;
  *.zip|*.tar.gz|*.tgz) [ -z "$ZIP" ] && [ -f "$1" ] && { ZIP="$1"; shift; continue; }
     echo "package file not found: $1"; exit 2;;
  *) echo "unknown option $1 (see --help)"; exit 2;; esac; done
logs_of() { local l; l=$($CT logs sentinel-waf 2>&1); printf '%s\n' "$l"; }
say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ok()   { printf '   \033[32m✔\033[0m %s\n' "$*"; }
die()  { printf '   \033[31m✘\033[0m %s\n' "$*"; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash update-gateway.sh"
if command -v podman >/dev/null && { ! command -v docker >/dev/null || docker --version 2>/dev/null | grep -qi podman; }; then CT=podman; else CT=docker; fi
command -v "$CT" >/dev/null && $CT info >/dev/null 2>&1 || die "$CT is not running (on Podman hosts run this script with sudo)"

say "Current gateway"
$CT inspect sentinel-waf >/dev/null 2>&1 || die "no container named sentinel-waf on this server — install with setup-waf.sh first"
CUR=$($CT exec sentinel-waf cat /opt/sentinel/VERSION 2>/dev/null || $CT exec sentinel-waf python3 /opt/sentinel/agent.py --version 2>/dev/null | head -1)
CUR=${CUR:-"before 8.8"}
ok "running version $CUR (image $($CT inspect -f '{{.Config.Image}}' sentinel-waf))"

# settings: saved by setup-waf.sh ≥ 8.8, or read from the running container (older installs)
if [ ! -s "$CONF_FILE" ]; then
  envof() { $CT inspect -f '{{range .Config.Env}}{{println .}}{{end}}' sentinel-waf | sed -n "s/^$1=//p" | head -1; }
  mountof() { $CT inspect -f '{{range .Mounts}}{{.Destination}}={{.Source}}{{println}}{{end}}' sentinel-waf | sed -n "s|^$1=||p" | head -1; }
  portof() { $CT inspect -f "{{range \$p, \$b := .HostConfig.PortBindings}}{{if eq \$p \"$1/tcp\"}}{{range \$b}}{{.HostIp}} {{.HostPort}}{{end}}{{end}}{{end}}" sentinel-waf; }
  read -r B80 P80 <<<"$(portof 80)"; [ -z "${P80:-}" ] && { P80=$B80; B80=""; }
  read -r B443 P443 <<<"$(portof 443)"; [ -z "${P443:-}" ] && { P443=$B443; }
  mkdir -p /etc/sentinel-waf && chmod 700 /etc/sentinel-waf
  {
    echo "# reconstructed from the running sentinel-waf container by update-gateway.sh $(date -u +%FT%TZ)"
    printf 'URL=%q\nTOKEN=%q\nHTTP=%q\nHTTPS=%q\nBIND=%q\n' "$(envof GUARDLYNX_URL)" "$(envof GATEWAY_TOKEN)" "${P80:-80}" "${P443:-443}" "${B80:-}"
    printf 'CA=%q\nINSECURE=%q\nCONTROL_URL=%q\nGEOIP=%q\nGATEWAY_DIR=%q\n' "$(mountof /etc/ssl/guardlynx-ca.pem)" \
      "$( [ "$(envof GUARDLYNX_INSECURE)" = 1 ] && echo 1 || echo 0)" "$(envof CONTROL_URL)" "$(mountof /etc/nginx/geoip)" "$HERE"
  } > "$CONF_FILE.tmp" && chmod 600 "$CONF_FILE.tmp" && mv -f "$CONF_FILE.tmp" "$CONF_FILE"
  ok "settings taken over from the running container into $CONF_FILE"
fi
# shellcheck disable=SC1090
. "$CONF_FILE"
[ -n "${URL:-}" ] && [ -n "${TOKEN:-}" ] || die "$CONF_FILE has no URL/TOKEN — rerun setup-waf.sh --url … --token …"
GW_DIR=${GATEWAY_DIR:-$HERE}

say "New version"
STAGE="$WORK/stage-$(date +%Y%m%d%H%M%S)"
mkdir -p "$STAGE/pkg"
PKG="$STAGE/package"
if [ -n "$ZIP" ]; then
  [ -f "$ZIP" ] || die "$ZIP not found"
  cp "$ZIP" "$PKG"
  ok "package $ZIP"
else
  TLS=(); [ "${INSECURE:-0}" = 1 ] && TLS+=(-k); [ -n "${CA:-}" ] && TLS+=(--cacert "$CA")
  CODE=$(curl -sS "${TLS[@]}" -D "$STAGE/headers" -o "$PKG" -w '%{http_code}' --max-time 300 \
         -H "X-Gateway-Token: $TOKEN" "$URL/api/v1/waf-gateway/package" 2>"$STAGE/curl.err")
  case "$CODE" in
    200) ok "downloaded the gateway package from $URL";;
    404) die "RADIS at $URL does not offer the gateway package (it runs a version before 8.8, or its gateway/ folder is missing): update RADIS first, or use --zip";;
    401|403) die "RADIS rejected this gateway's token (HTTP $CODE) — was it rotated? Rerun setup-waf.sh with the new token";;
    *) die "download failed (HTTP $CODE): $(head -c 200 "$STAGE/curl.err")";;
  esac
fi
case "$(head -c 4 "$PKG" | od -An -tx1 | tr -d ' ')" in
  504b0304) command -v unzip >/dev/null || die "unzip is not installed (dnf install unzip)"; unzip -q "$PKG" -d "$STAGE/pkg" || die "cannot unpack the zip";;
  1f8b*) tar -xzf "$PKG" -C "$STAGE/pkg" --no-same-owner || die "cannot unpack the tar.gz";;
  *) die "the package is neither .zip nor .tar.gz";;
esac
NEW_DIR=""
for f in $(find "$STAGE/pkg" -maxdepth 5 -type f -name agent.py 2>/dev/null | sort); do   # gateway/agent.py, not agent/agent.py
  d=$(dirname "$f"); [ -f "$d/Dockerfile" ] && [ -f "$d/setup-waf.sh" ] && { NEW_DIR=$d; break; }
done
[ -f "$NEW_DIR/agent.py" ] && [ -f "$NEW_DIR/Dockerfile" ] && [ -f "$NEW_DIR/setup-waf.sh" ] || die "the package does not contain a gateway folder (agent.py, Dockerfile, setup-waf.sh)"
NEW=$(sed -n 's/^AGENT_VERSION *= *"\([^"]*\)".*/\1/p' "$NEW_DIR/agent.py" | head -1)
[ -n "$NEW" ] || die "the package has no AGENT_VERSION — it is older than 8.8"
bash -n "$NEW_DIR/setup-waf.sh" || die "setup-waf.sh in the package is damaged"
command -v python3 >/dev/null && { python3 -m py_compile "$NEW_DIR"/*.py || die "agent.py in the package is damaged"; }
ok "package version $NEW (installed: $CUR)"
if [ "$CHECK" = 1 ]; then echo; [ "$NEW" = "$CUR" ] && echo "Up to date." || echo "Update available: $CUR → $NEW. Run: sudo bash $0"; rm -rf "$STAGE"; exit 0; fi
if [ "$NEW" = "$CUR" ] && [ "$FORCE" = 0 ]; then echo; echo "Already up to date ($CUR). Use --force to reinstall."; rm -rf "$STAGE"; exit 0; fi

say "Building sentinel-waf-gateway:$NEW"
$CT build -t "sentinel-waf-gateway:$NEW" "$NEW_DIR" || die "image build failed — nothing was changed, the gateway keeps running $CUR"

say "Switching to $NEW"
echo "   (update-gateway.sh of 9.15.2)"
# 9.15.1: after a reboot the gateway is run by systemd (container-sentinel-waf.service, made by "podman generate
# systemd --new"): that container is created with --rm, so stopping it REMOVES it and there is nothing to rename.
# Then the old version is kept as its image (and its unit file) instead of as a stopped container.
UNIT=container-sentinel-waf.service
OLD_IMG=$($CT inspect -f '{{.Image}}' sentinel-waf 2>/dev/null)
AUTORM=$($CT inspect -f '{{.HostConfig.AutoRemove}}' sentinel-waf 2>/dev/null)
MANAGED=0
if command -v systemctl >/dev/null 2>&1; then
  case "$(systemctl is-active "$UNIT" 2>/dev/null)" in active|activating|reloading) MANAGED=1;; esac
  # 9.15.2: the container itself says which unit runs it
  [ -n "$($CT inspect -f '{{index .Config.Labels "PODMAN_SYSTEMD_UNIT"}}' sentinel-waf 2>/dev/null | tr -d '[:space:]' | sed 's/<novalue>//')" ] && MANAGED=1
fi
KEPT=container
$CT rm -f sentinel-waf-previous >/dev/null 2>&1 || true
if [ "$MANAGED" = 1 ]; then
  [ -n "$OLD_IMG" ] || die "cannot read the image of the running gateway — nothing was changed"
  cp -f "/etc/systemd/system/$UNIT" "$WORK/$UNIT.before-$NEW" 2>/dev/null
  systemctl stop "$UNIT" || die "could not stop the running gateway (systemctl stop $UNIT)"
  $CT rm -f sentinel-waf >/dev/null 2>&1 || true
  KEPT=unit
  ok "stopped $CUR (run by systemd; kept as image ${OLD_IMG:0:12} and its unit file for roll-back)"
elif [ "$AUTORM" = true ]; then
  [ -n "$OLD_IMG" ] || die "cannot read the image of the running gateway — nothing was changed"
  $CT stop -t 30 sentinel-waf >/dev/null || die "could not stop the running gateway"
  $CT rm -f sentinel-waf >/dev/null 2>&1 || true
  KEPT=image
  ok "stopped $CUR (kept as image ${OLD_IMG:0:12} for roll-back)"
else
  $CT stop -t 30 sentinel-waf >/dev/null || die "could not stop the running gateway"
  if $CT inspect sentinel-waf >/dev/null 2>&1 && $CT rename sentinel-waf sentinel-waf-previous 2>/dev/null; then
    ok "stopped $CUR (kept as container sentinel-waf-previous for roll-back)"
  else
    # 9.15.2: stopping it removed it although nothing said it would - go on with the image instead of giving up
    [ -n "$OLD_IMG" ] || die "the gateway container disappeared when it was stopped and its image is not known — start it again: systemctl start $UNIT"
    command -v systemctl >/dev/null 2>&1 && systemctl stop "$UNIT" >/dev/null 2>&1
    $CT rm -f sentinel-waf >/dev/null 2>&1 || true
    KEPT=unit
    cp -f "/etc/systemd/system/$UNIT" "$WORK/$UNIT.before-$NEW" 2>/dev/null
    ok "stopped $CUR (the container was removed by the stop; kept as image ${OLD_IMG:0:12} for roll-back)"
  fi
fi
rollback() {
  printf '\n\033[31m%s\033[0m\n' "The new version did not come up healthy: $1 — rolling back to $CUR"
  $CT logs --tail 40 sentinel-waf > "$WORK/failed-$NEW.log" 2>&1 && echo "   its log: $WORK/failed-$NEW.log"
  $CT rm -f sentinel-waf >/dev/null 2>&1
  BACK=0
  if [ "$KEPT" = container ]; then
    $CT rename sentinel-waf-previous sentinel-waf && $CT start sentinel-waf >/dev/null && BACK=1
    HOW="$CT rename sentinel-waf-previous sentinel-waf && $CT start sentinel-waf"
  else
    HOW="cd $GW_DIR && bash setup-waf.sh --reuse-config --image $OLD_IMG --skip-build --no-ha-config"
    if [ "$KEPT" = unit ] && [ -s "$WORK/$UNIT.before-$NEW" ]; then
      cp -f "$WORK/$UNIT.before-$NEW" "/etc/systemd/system/$UNIT" && systemctl daemon-reload && systemctl start "$UNIT" && BACK=1
    fi
    if [ "$BACK" = 0 ]; then                    # the old program, started the way it was installed, from its image
      $CT rm -f sentinel-waf >/dev/null 2>&1
      bash "$GW_DIR/setup-waf.sh" --reuse-config --image "$OLD_IMG" --skip-build --no-ha-config > "$WORK/rollback-$NEW.log" 2>&1 && BACK=1
    fi
  fi
  [ "$BACK" = 1 ] && echo "   rolled back: sentinel-waf runs $CUR again" || echo "   ROLL-BACK FAILED — start it by hand: $HOW"
  rm -rf "$STAGE"
  exit 1
}
bash "$NEW_DIR/setup-waf.sh" --reuse-config --image "sentinel-waf-gateway:$NEW" --skip-build --no-ha-config \
  > "$WORK/setup-$NEW.log" 2>&1 || rollback "setup-waf.sh failed ($(grep -E '✘|problem' "$WORK/setup-$NEW.log" | head -3 | tr '\n' ' '))"

say "Health check"
HEALTHY=0
for _ in $(seq 1 60); do
  sleep 1
  [ "$($CT inspect -f '{{.State.Running}}' sentinel-waf 2>/dev/null)" = true ] || continue
  $CT exec sentinel-waf curl -fsS -m 2 -o /dev/null http://127.0.0.1:8081/__sentinel/health 2>/dev/null || continue
  if logs_of | grep -cE "applied configuration|restored the last good configuration" >/dev/null; then HEALTHY=1; break; fi
done
[ "$HEALTHY" = 1 ] || rollback "nginx did not answer or no configuration was applied within 60 s"
RUNNING=$($CT exec sentinel-waf cat /opt/sentinel/VERSION 2>/dev/null)
[ "$RUNNING" = "$NEW" ] || rollback "the container reports version '${RUNNING:-?}', expected $NEW"
ok "gateway $NEW is serving and applied its configuration from RADIS"
$CT rm -f sentinel-waf-previous >/dev/null 2>&1
rm -f "$WORK/$UNIT.before-$NEW" 2>/dev/null

# install the new package files next to this script (geoip/ and local files are kept)
BK="$WORK/backup-$CUR-$(date +%Y%m%d%H%M%S)"
mkdir -p "$BK" && cp -a "$GW_DIR/." "$BK/" 2>/dev/null
( cd "$NEW_DIR" && find . -type f ! -path './geoip/*' -print0 | while IFS= read -r -d '' f; do
    mkdir -p "$GW_DIR/$(dirname "$f")" && cp -f "$f" "$GW_DIR/$f"; done )
chmod +x "$GW_DIR"/*.sh "$GW_DIR"/ha/*.sh 2>/dev/null
if [ -n "${HA_VIP:-}" ] && [ -x /usr/local/sbin/sentinel-waf-check.sh ]; then
  install -o root -g root -m 0755 "$GW_DIR/ha/sentinel-waf-check.sh" /usr/local/sbin/sentinel-waf-check.sh
  install -o root -g root -m 0755 "$GW_DIR/ha/sentinel-waf-notify.sh" /usr/local/sbin/sentinel-waf-notify.sh
  # 8.9: host helper that lets the console change the VRRP priority (failover now / drain)
  if [ -f "$GW_DIR/ha/sentinel-waf-ha-helper.sh" ] && command -v systemctl >/dev/null; then
    install -o root -g root -m 0755 "$GW_DIR/ha/sentinel-waf-ha-helper.sh" /usr/local/sbin/sentinel-waf-ha-helper.sh
    install -o root -g root -m 0644 "$GW_DIR/ha/sentinel-waf-ha.service" /etc/systemd/system/sentinel-waf-ha.service
    systemctl daemon-reload && systemctl enable sentinel-waf-ha.service >/dev/null 2>&1 && systemctl restart sentinel-waf-ha.service \
      && ok "HA helper (sentinel-waf-ha.service) installed — console failover / drain available" || true
  fi
fi
rm -rf "$STAGE"
$CT image prune -f >/dev/null 2>&1
echo
echo "Updated $CUR → $NEW. Previous files: $BK. The console (WAF → Gateways) shows the new version within ~10 s."
exit 0
}
