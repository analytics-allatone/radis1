#!/usr/bin/env bash
# RADIS WAF gateway — one-line installer (v9.0).
#
#   curl -fsSL '<RADIS>/api/v1/waf-cloud/bootstrap.sh?code=<one-time code>' | sudo bash
#
# Served by RADIS with its address and a one-time code filled in. It
#   1. exchanges the code for this node's gateway token (the code stops working),
#   2. installs Podman (or uses Docker / Podman already present), curl and tar — dnf (Oracle Linux /
#      Rocky / AlmaLinux / CentOS Stream), yum, or apt-get (Ubuntu / Debian); v9.1 both branches tested,
#   3. downloads the gateway package and the server's GeoIP databases (if any),
#   4. runs setup-waf.sh --url … --token … --node-name … with the group's options,
# and reports every phase to RADIS (WAF → Admin → node jobs). Log: /var/log/guardlynx-bootstrap.log
set -uo pipefail
GL_URL=@GL_URL@
GL_CODE=@GL_CODE@
DIR="${GL_INSTALL_DIR:-/opt/guardlynx-waf}"
LOG="${GL_LOG:-/var/log/guardlynx-bootstrap.log}"
GL_KEY="" GL_TOKEN="" GL_NODE_NAME="" PHASE="start"
GL_SETUP_ARGS=()
CURL=(curl -fsS --retry 3 --retry-delay 3 --max-time 120)

say() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG" >&2; }
json_str() { printf '%s' "$1" | tail -c 1500 | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n\r\t' '   ' | tr -d '\000-\010\013\014\016-\037'; }
report() {   # report PHASE true|false "message"
  [ -n "$GL_KEY" ] || return 0
  curl -fsS --max-time 15 -X POST -H "Content-Type: application/json" -H "X-Bootstrap-Key: $GL_KEY" \
    --data "{\"phase\":\"$1\",\"ok\":$2,\"message\":\"$(json_str "$3")\"}" \
    "$GL_URL/api/v1/waf-cloud/bootstrap/progress" >/dev/null 2>&1 || true
}
fail() { say "FAILED ($PHASE): $*"; report "$PHASE" false "$*"; exit 1; }
phase() { PHASE="$1"; say "== $2"; report "$1" true "$2"; }

mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
[ "$(id -u)" = 0 ] || { echo "run as root:  curl -fsSL '…/bootstrap.sh?code=…' | sudo bash"; exit 1; }
say "RADIS WAF gateway installer — RADIS at $GL_URL"

# 1. the one-time code → this node's token (shell-quoted variables, nothing is evaluated but assignments)
PHASE="token"
ENVF=$(umask 077; mktemp)
http=$(curl -sS --max-time 60 -o "$ENVF" -w '%{http_code}' -X POST -H "Content-Type: application/json" \
       --data "{\"code\":\"$GL_CODE\"}" "$GL_URL/api/v1/waf-cloud/bootstrap?format=env") \
  || { rm -f "$ENVF"; say "cannot reach RADIS at $GL_URL"; exit 1; }
if [ "$http" != 200 ]; then
  say "RADIS refused the bootstrap code (HTTP $http): $(head -c 300 "$ENVF")"; rm -f "$ENVF"; exit 1
fi
grep -Eqv "^(GL_TOKEN|GL_KEY|GL_NODE_NAME|GL_SETUP_ARGS)=|^$" "$ENVF" && { rm -f "$ENVF"; say "unexpected answer from RADIS"; exit 1; }
# shellcheck disable=SC1090
. "$ENVF"; rm -f "$ENVF"
[ -n "$GL_TOKEN" ] && [ -n "$GL_KEY" ] || { say "RADIS did not return a token"; exit 1; }
report token true "token received by $(hostname 2>/dev/null || echo this host)"

# 2. container runtime + tools — dnf (Oracle Linux, Rocky, AlmaLinux, CentOS Stream), yum (old RHEL)
#    or apt-get (Ubuntu 22.04 / 24.04, Debian 12: podman is in the default repositories). The host
#    firewall (firewalld on the dnf family, ufw on Ubuntu) is handled by setup-waf.sh --open-firewall.
phase packages "checking Podman / Docker, curl, tar (and the OS package manager)"
OS_ID=$( . /etc/os-release 2>/dev/null && printf '%s %s' "${ID:-?}" "${VERSION_ID:-}" )
say "operating system: ${OS_ID:-unknown}"
need=()
command -v podman >/dev/null 2>&1 || command -v docker >/dev/null 2>&1 || need+=(podman)
command -v curl >/dev/null 2>&1 || need+=(curl)
command -v tar >/dev/null 2>&1 || need+=(tar)
if [ "${#need[@]}" -gt 0 ]; then
  say "installing ${need[*]}"
  # v9.5: no weak dependencies / recommends and no docs — about a third fewer packages, a faster node
  if command -v dnf >/dev/null 2>&1; then out=$(dnf -y install --setopt=install_weak_deps=False --nodocs "${need[@]}" 2>&1) || fail "dnf install ${need[*]} failed: $out"
  elif command -v yum >/dev/null 2>&1; then out=$(yum -y install "${need[@]}" 2>&1) || fail "yum install ${need[*]} failed: $out"
  elif command -v apt-get >/dev/null 2>&1; then
    out=$( { DEBIAN_FRONTEND=noninteractive apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${need[@]}"; } 2>&1) \
      || fail "apt-get install ${need[*]} failed: $out"
  else fail "no dnf, yum or apt-get on this host — install Podman or Docker by hand, then run the installer again with a new code"; fi
fi
command -v podman >/dev/null 2>&1 || command -v docker >/dev/null 2>&1 || fail "Podman / Docker is still missing after the package installation"
command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1 || fail "curl / tar are still missing after the package installation"

# 3. gateway package + GeoIP databases
phase package "downloading the gateway package"
mkdir -p "$DIR" || fail "cannot create $DIR"
"${CURL[@]}" -H "X-Gateway-Token: $GL_TOKEN" -o "$DIR/gateway.tar.gz" "$GL_URL/api/v1/waf-gateway/package" \
  || fail "download of the gateway package from $GL_URL failed"
tar -xzf "$DIR/gateway.tar.gz" -C "$DIR" || fail "the gateway package is damaged"
[ -f "$DIR/gateway/setup-waf.sh" ] || fail "setup-waf.sh missing in the gateway package"
mkdir -p "$DIR/gateway/geoip"
phase geoip "downloading GeoIP databases"
files=$("${CURL[@]}" -H "X-Bootstrap-Key: $GL_KEY" "$GL_URL/api/v1/waf-cloud/bootstrap/geoip" 2>>"$LOG") || files=""
n=0
for f in $files; do
  case "$f" in *[!A-Za-z0-9._-]*|.*) continue ;; *.mmdb) ;; *) continue ;; esac
  if "${CURL[@]}" -H "X-Bootstrap-Key: $GL_KEY" -o "$DIR/gateway/geoip/$f" "$GL_URL/api/v1/waf-cloud/bootstrap/geoip/$f"; then
    n=$((n + 1))
  else say "GeoIP $f: download failed (country blocking needs it; copy it to $DIR/gateway/geoip later)"; fi
done
report geoip true "$n GeoIP database(s) downloaded"

# 4. setup-waf.sh
phase setup "running setup-waf.sh (build/run the gateway container, firewall)"
cd "$DIR/gateway" || fail "cannot enter $DIR/gateway"
OUT=$(mktemp)
bash ./setup-waf.sh --url "$GL_URL" --token "$GL_TOKEN" --node-name "$GL_NODE_NAME" "${GL_SETUP_ARGS[@]}" 2>&1 | tee -a "$LOG" > "$OUT"
rc=${PIPESTATUS[0]}
if [ "$rc" != 0 ]; then
  msg=$(tail -n 25 "$OUT"); rm -f "$OUT"
  fail "setup-waf.sh exited with $rc: $msg"
fi
rm -f "$OUT"
phase done "setup-waf.sh finished — the gateway reports to RADIS within a minute"
say "done. Gateway files: $DIR/gateway   log: $LOG"
