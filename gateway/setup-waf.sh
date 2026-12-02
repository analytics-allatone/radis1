#!/usr/bin/env bash
# Run the RADIS WAF gateway on THIS server (e.g. a DMZ VM in front of your web servers).
#
#   1. In RADIS: WAF → Gateways → Register gateway → copy the token
#   2. Copy this "gateway" folder to the server, then:
#        sudo bash setup-waf.sh --url https://guardlynx.bank.local:8000 --token gwt_xxxxx
#
# Options:
#   --http-port 80 --https-port 443   published ports (change if a web server already uses 80/443)
#   --bind 0.0.0.0                    publish on one address only (e.g. the public NIC's IP or the HA virtual IP)
#   --open-firewall                   also open the ports (and VRRP for HA) in firewalld / ufw on this host
#   --ca /path/internal-ca.pem        RADIS uses an internal CA
#   --insecure                        skip TLS verification to RADIS (lab only)
#   --control-url URL                 address the gateway forwards unknown ACME HTTP-01 checks to (default --url)
#   --node-name NAME                  name this node reports (default: host name)
#   --trusted-proxies CIDR[,CIDR]     load balancers in front of the gateway whose X-Forwarded-For is trusted
#   GeoIP (country blocking + countries in events):
#   --geoip PATH                      the .mmdb file, or a folder to search (default: auto-discovery, see below)
#   --require-geoip                   stop with an error when no usable GeoIP database is found
#                                     (also when --geoip / WAF_GEOIP_PATH is given and unusable)
#     auto-discovery looks for GeoLite2-Country.mmdb, GeoLite2-City.mmdb, GeoIP2-*.mmdb,
#     dbip-country(-lite)*.mmdb, dbip-city-lite*.mmdb in: ./geoip, this folder's parent,
#     /u01 (recursively), /opt, /srv, /data, /usr/share/GeoIP, /usr/local/share/GeoIP,
#     /var/lib/GeoIP, /etc/GeoIP, $HOME
#   High availability, active-passive with a floating IP (keepalived/VRRP on this host):
#   --ha-vip 203.0.113.10/24          the virtual IP clients use (DNS points here); same on both nodes
#   --ha-interface eth0               NIC that carries the virtual IP (default: the default-route NIC)
#   --ha-priority 150                 higher wins; e.g. 150 on the primary, 100 on the standby
#   --ha-router-id 51                 VRRP id 1-255, the same on both nodes, unique in the LAN
#   --ha-peer 10.0.0.12               the other node's address — unicast VRRP (required in clouds
#                                     without multicast: OCI, AWS, Azure); repeat for more peers
#   WAF_HA_AUTH_PASS (environment)    shared VRRP password, 1-8 characters, the same on both nodes
#     v8.9: with --ha-vip the host also gets sentinel-waf-ha.service (ha/sentinel-waf-ha-helper.sh),
#     which lets the console change this node's VRRP priority ("Failover now", "Drain") and
#     shows the keepalived state / priority under WAF → Admin.
#   Maintenance:
#   --reuse-config                    use the settings saved by the last run (/etc/sentinel-waf/gateway.env)
#   --image TAG --skip-build          run an existing image (used by update-gateway.sh for roll-back)
#   --role lb                         v9.5: a RADIS LB pair node (TCP load balancer in front of the WAF nodes)
#   --proxy-protocol                  v9.5: WAF node behind the LB pair: also listen on 8080 / 8443 with PROXY protocol
#   --no-ha-config                    leave keepalived as it is (update-gateway.sh: no failover flap)
#   --ha-print                        only print the keepalived.conf this node would get (needs --ha-* options)
#   --check                           only run the pre-flight checks, change nothing
#                                     (also useful before `docker compose --profile waf up`)
set -uo pipefail
cd "$(dirname "$0")" || exit 1
HERE=$(pwd)
CONF_DIR=${WAF_CONF_DIR:-/etc/sentinel-waf}           # WAF_CONF_DIR: test hook
CONF_FILE=$CONF_DIR/gateway.env
URL="" TOKEN="" HTTP=80 HTTPS=443 BIND="" CA="" INSECURE=0 OPENFW=0 CHECK=0
ROLE="${ROLE:-waf}" PP="${PP:-0}" PP_HTTP=8080 PP_HTTPS=8443   # v9.5: --role lb (RADIS LB pair node), --proxy-protocol (WAF node behind it)
CONTROL_URL="" NODE_NAME="" TRUSTED_PROXIES="" GEOIP="${WAF_GEOIP_PATH:-}" REQUIRE_GEOIP=0
HA_VIP="" HA_IF="" HA_PRIO="" HA_RID=51 HA_PEERS="" HA_PASS="" REUSE=0 IMAGE="sentinel-waf-gateway:latest" SKIP_BUILD=0 HA_CONFIG=1 HA_PRINT=0
ARGS=("$@")
for a in "$@"; do [ "$a" = "--reuse-config" ] && REUSE=1; done
if [ "$REUSE" = 1 ]; then
  # shellcheck disable=SC1090
  if [ -r "$CONF_FILE" ]; then . "$CONF_FILE"
  elif [ -e "$CONF_FILE" ]; then echo "cannot read $CONF_FILE — run with sudo"; exit 1
  else echo "no saved settings ($CONF_FILE) — run setup-waf.sh with --url and --token first"; exit 1; fi
fi
set -- "${ARGS[@]}"
while [ $# -gt 0 ]; do case "$1" in
  --url) URL="$2"; shift 2;; --token) TOKEN="$2"; shift 2;;
  --http-port) HTTP="$2"; shift 2;; --https-port) HTTPS="$2"; shift 2;;
  --bind) BIND="$2"; shift 2;; --ca) CA="$2"; shift 2;;
  --insecure) INSECURE=1; shift;; --open-firewall) OPENFW=1; shift;;
  --check) CHECK=1; shift;;
  --control-url) CONTROL_URL="$2"; shift 2;; --node-name) NODE_NAME="$2"; shift 2;;
  --trusted-proxies) TRUSTED_PROXIES="$2"; shift 2;;
  --geoip) GEOIP="$2"; shift 2;; --require-geoip) REQUIRE_GEOIP=1; shift;;
  --ha-vip) HA_VIP="$2"; shift 2;; --ha-interface) HA_IF="$2"; shift 2;;
  --ha-priority) HA_PRIO="$2"; shift 2;; --ha-router-id) HA_RID="$2"; shift 2;;
  --ha-peer) HA_PEERS="${HA_PEERS:+$HA_PEERS }$2"; shift 2;;
  --reuse-config) shift;; --image) IMAGE="$2"; shift 2;; --skip-build) SKIP_BUILD=1; shift;;
  --no-ha-config) HA_CONFIG=0; shift;;
  --net-subnet) NET_SUBNET="$2"; shift 2;; --container-ip) WAF_IP="$2"; shift 2;;
  --external-if) EXT_IF="$2"; shift 2;; --no-firewall-unit) FW_UNIT=0; shift;;
  --ha-print) HA_PRINT=1; shift;;
  --role) ROLE="$2"; shift 2;; --proxy-protocol) PP=1; shift;;
  -h|--help) sed -n 2,39p "$0"; exit 0;;
  *) echo "unknown option $1 (see --help)"; exit 2;; esac; done

logs_of() { local l; l=$($CT logs sentinel-waf 2>&1); printf '%s\n' "$l"; }
say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ok()   { printf '   \033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '   \033[33m!\033[0m %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
bad()  { printf '   \033[31m✘\033[0m %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
fix()  { printf '     fix: %s\n' "$*"; }
PROBLEMS=0 WARNINGS=0
SUDO=""; [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null && SUDO="sudo"

# container runtime: Docker, or Podman (Oracle Linux / RHEL ship Podman; `docker` may be
# the podman-docker shim). Every container command below goes through $CT.
if command -v podman >/dev/null && { ! command -v docker >/dev/null || docker --version 2>/dev/null | grep -qi podman; }; then
  CT=podman
else
  CT=docker
fi
# the gateway gets its own network with a FIXED address, so host firewall rules
# (waf-firewall.sh) survive rebuilds; override with --net-subnet / --container-ip
NET_NAME=sentinel-waf-net
NET_SUBNET=${NET_SUBNET:-10.89.250.0/24}
WAF_IP=${WAF_IP:-10.89.250.10}
EXT_IF=${EXT_IF:-}
FW_UNIT=${FW_UNIT:-1}
PY=""; for p in python3 python3.12 python3.11 python3.9 python3.6; do command -v $p >/dev/null && { PY=$p; break; }; done

render_keepalived() { # keepalived.conf for this node from ha/keepalived.conf.tmpl
  local uni="" src
  if [ -n "$HA_PEERS" ]; then
    src=$(ip -4 -o addr show dev "$HA_IF" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -v "^${HA_VIP%/*}$" | head -1)
    uni="    unicast_src_ip ${src:-0.0.0.0}\n    unicast_peer {\n"
    for pr in $HA_PEERS; do uni="$uni        $pr\n"; done
    uni="$uni    }\n"
  fi
  sed -e "s|@ROUTER_ID@|sentinel_waf_$(hostname -s 2>/dev/null | tr -c 'A-Za-z0-9_\n' _)|" -e "s|@STATE@|${STATE:-BACKUP}|" \
      -e "s|@INTERFACE@|$HA_IF|g" -e "s|@VRID@|$HA_RID|" -e "s|@PRIORITY@|$HA_PRIO|" \
      -e "s|@AUTH_PASS@|$HA_PASS|" -e "s|@VIP@|$HA_VIP|" "$HERE/ha/keepalived.conf.tmpl" \
    | awk -v u="$uni" '{ if ($0=="@UNICAST@    virtual_ipaddress {") { printf "%s", u; print "    virtual_ipaddress {" } else print }'
}

# ── pre-flight ───────────────────────────────────────────────────────────────
if [ "$HA_PRINT" = 1 ]; then
  [ -n "$HA_VIP" ] || { echo "--ha-print needs --ha-vip"; exit 2; }
  case "$HA_VIP" in */*) ;; *) HA_VIP="$HA_VIP/32";; esac
  HA_IF=${HA_IF:-$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')}
  HA_PRIO=${HA_PRIO:-100}; HA_PASS="${WAF_HA_AUTH_PASS:-${HA_PASS:-}}"
  [ -n "$HA_PASS" ] || { echo "set WAF_HA_AUTH_PASS"; exit 2; }
  STATE=BACKUP; [ "$HA_PRIO" -ge 150 ] && STATE=MASTER
  render_keepalived; exit 0
fi
say "Pre-flight checks"

# container runtime
if ! command -v "$CT" >/dev/null; then
  bad "neither Docker nor Podman is installed"; fix "Oracle Linux/RHEL: $SUDO dnf install -y podman   |   Docker: https://docs.docker.com/engine/install/"
elif ! $CT info >/dev/null 2>&1; then
  if [ "$CT" = docker ] && $SUDO docker info >/dev/null 2>&1; then
    bad "your user cannot talk to Docker"; fix "$SUDO usermod -aG docker $USER  (then log out and in), or run this script with sudo"
  elif [ "$CT" = podman ]; then
    bad "podman does not work for this user"; fix "run this script with sudo (the gateway must run as root to bind ports 80/443 and own the firewall rules)"
  else
    bad "the Docker daemon is not running"; fix "$SUDO systemctl enable --now docker"
  fi
else
  ok "$CT $($CT version --format '{{.Server.Version}}' 2>/dev/null || $CT --version 2>/dev/null | awk '{print $3}') is running"
  [ "$CT" = podman ] && [ "$(id -u)" -ne 0 ] && warn "Podman as a non-root user: the gateway will run rootless (ports <1024 and the host firewall rules need root) — use sudo"
fi

# disk space where the runtime keeps images (a full disk breaks the image build)
DROOT=$($CT info --format '{{.DockerRootDir}}' 2>/dev/null || $CT info --format '{{.Store.GraphRoot}}' 2>/dev/null || echo /var/lib/containers)
[ -d "$DROOT" ] || DROOT=/
FREE_GB=$(df -Pk "$DROOT" 2>/dev/null | awk 'NR==2 {printf "%d", $4/1048576}')
if [ -n "$FREE_GB" ] && [ "$FREE_GB" -lt 3 ] && [ "$SKIP_BUILD" = 0 ]; then
  bad "only ${FREE_GB} GB free on $DROOT — the gateway image needs about 1 GB to build, plus logs"
  fix "$CT image prune -af   (never '$CT volume prune')"
else
  ok "${FREE_GB:-?} GB free on $DROOT"
fi

# ports already taken by another program (Apache/nginx/IIS-on-Linux, another container…)
port_owner() {
  if command -v ss >/dev/null; then
    $SUDO ss -H -ltnp "sport = :$1" 2>/dev/null | sed -n 's/.*users:((\("[^"]*"\).*/\1/p' | head -1
  elif command -v netstat >/dev/null; then
    $SUDO netstat -ltnp 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" {print $7; exit}'
  fi
}
port_busy() {
  if command -v ss >/dev/null; then [ -n "$($SUDO ss -H -ltn "sport = :$1" 2>/dev/null)" ]
  else (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; fi
}
for P in "$HTTP" "$HTTPS"; do
  if port_busy "$P"; then
    OWNER=$(port_owner "$P")
    if $CT ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -q "^sentinel-waf .*:$P->"; then
      ok "port $P is used by the existing sentinel-waf container (it will be replaced)"
    else
      bad "port $P is already in use${OWNER:+ by $OWNER}"
      fix "stop that service (e.g. $SUDO systemctl disable --now httpd nginx apache2), or publish the gateway on other ports: --http-port 8080 --https-port 8443 (and forward 80/443 to them on your firewall/load balancer)"
    fi
  else
    ok "port $P is free"
  fi
done

# host firewall — Docker-published ports bypass ufw, but NOT firewalld's zones on RHEL/Oracle Linux
if command -v firewall-cmd >/dev/null && $SUDO firewall-cmd --state >/dev/null 2>&1; then
  MISSING=""
  for P in "$HTTP" "$HTTPS"; do
    $SUDO firewall-cmd --query-port="$P/tcp" >/dev/null 2>&1 || \
      { [ "$P" = 80 ] && $SUDO firewall-cmd --query-service=http >/dev/null 2>&1; } || \
      { [ "$P" = 443 ] && $SUDO firewall-cmd --query-service=https >/dev/null 2>&1; } || MISSING="$MISSING $P"
  done
  if [ -n "$MISSING" ]; then
    if [ "$OPENFW" = 1 ] && [ "$CHECK" = 0 ]; then
      for P in $MISSING; do $SUDO firewall-cmd --permanent --add-port="$P/tcp" >/dev/null; done
      $SUDO firewall-cmd --reload >/dev/null && ok "opened$MISSING/tcp in firewalld"
    else
      warn "firewalld is active and does not allow$MISSING/tcp"
      fix "rerun with --open-firewall, or: for p in$MISSING; do $SUDO firewall-cmd --permanent --add-port=\$p/tcp; done; $SUDO firewall-cmd --reload"
    fi
  else
    ok "firewalld allows $HTTP and $HTTPS"
  fi
elif command -v ufw >/dev/null && $SUDO ufw status 2>/dev/null | grep -q "Status: active"; then
  if [ "$OPENFW" = 1 ] && [ "$CHECK" = 0 ]; then
    $SUDO ufw allow "$HTTP/tcp" >/dev/null; $SUDO ufw allow "$HTTPS/tcp" >/dev/null; ok "allowed $HTTP and $HTTPS in ufw"
  else
    warn "ufw is active. Docker publishes ports around ufw, so they are usually reachable anyway; to make it explicit: $SUDO ufw allow $HTTP/tcp && $SUDO ufw allow $HTTPS/tcp"
  fi
else
  ok "no host firewall (firewalld/ufw) is blocking"
fi

# cloud provider firewall — cannot be checked from inside the VM
if [ -r /sys/class/dmi/id/chassis_asset_tag ] && grep -qi "oraclecloud" /sys/class/dmi/id/chassis_asset_tag 2>/dev/null; then
  warn "Oracle Cloud VM: also add ingress rules for TCP $HTTP and $HTTPS from 0.0.0.0/0 in the subnet's Security List / NSG (OCI console → Networking → VCN → Security)"
  [ -n "$HA_VIP" ] && warn "Oracle Cloud: a VRRP floating IP needs unicast peers (--ha-peer) AND the VIP added as a secondary private IP that keepalived moves (OCI does not route an unknown IP) — see WAF-GATEWAY.md, or use active-active behind an OCI load balancer"
elif [ -r /sys/class/dmi/id/sys_vendor ] && grep -qiE "amazon|google|microsoft" /sys/class/dmi/id/sys_vendor 2>/dev/null; then
  warn "cloud VM: also allow TCP $HTTP and $HTTPS inbound in the provider's security group / firewall rules"
fi

# SELinux relabel for the bind mounts
VOLZ=""
if command -v getenforce >/dev/null && [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
  VOLZ=",z"; ok "SELinux is enforcing — mounts will be relabelled (:z)"
fi

# ── GeoIP database ─────────────────────────────────────────────────────────
# Why a file under /u01 was never used before v8.8: only <this folder>/geoip/GeoLite2-Country.mmdb
# was mounted into the container (one fixed folder, one fixed file name, Country only).
GEO_NAMES="GeoLite2-Country.mmdb GeoLite2-City.mmdb GeoIP2-Country.mmdb GeoIP2-City.mmdb dbip-country-lite*.mmdb dbip-country*.mmdb dbip-city-lite*.mmdb dbip-city*.mmdb"
GEO_DIRS="$HERE/geoip $(dirname "$HERE") /u01 /opt /srv /data /usr/share/GeoIP /usr/local/share/GeoIP /var/lib/GeoIP /etc/GeoIP ${HOME:-/root}"
newest() { # newest regular file among the arguments
  local best="" bt=0 t
  for f in "$@"; do [ -f "$f" ] || continue; t=$(stat -c %Y "$f" 2>/dev/null || echo 0); [ "$t" -gt "$bt" ] && { best=$f; bt=$t; }; done
  printf '%s' "$best"
}
find_geoip() { # $1 = file or folder (optional) → path of the best database
  local roots="$GEO_DIRS" n f all=()
  if [ -n "${1:-}" ]; then
    [ -f "$1" ] && { printf '%s' "$1"; return; }
    roots="$1"
  fi
  # one walk per folder (a large /u01 is walked once, not once per file name)
  for d in $roots; do
    [ -d "$d" ] || continue
    while IFS= read -r f; do all+=("$f"); done < <(find "$d" -xdev -maxdepth 7 -type f -iname '*.mmdb' -size +1k \
        -not -path '*/proc/*' -not -path '*/.snapshot/*' 2>/dev/null | head -200)
  done
  [ ${#all[@]} -gt 0 ] || return 0
  for n in $GEO_NAMES; do
    hits=()
    # shellcheck disable=SC2254   # $n is a file-name glob on purpose
    for f in "${all[@]}"; do case "$(basename "$f")" in $n) hits+=("$f");; esac; done
    [ ${#hits[@]} -gt 0 ] && { newest "${hits[@]}"; return; }
  done
  [ -n "${1:-}" ] && newest "${all[@]}"     # an explicit folder: any .mmdb will do
}
GEO_FILE="" GEO_MOUNT="" GEO_IN=""
say "GeoIP database"
GEO_FILE=$(find_geoip "$GEOIP")
if [ -z "$GEO_FILE" ]; then
  if [ -n "$GEOIP" ]; then
    bad "no GeoIP database at $GEOIP"
    fix "give the .mmdb file itself, e.g. --geoip /u01/geoip/GeoLite2-Country.mmdb (Country or City, MaxMind or DB-IP lite)"
  elif [ "$REQUIRE_GEOIP" = 1 ]; then
    bad "no GeoIP database found (searched: $GEO_DIRS)"
    fix "download GeoLite2-Country.mmdb (https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) and pass --geoip /path/GeoLite2-Country.mmdb"
  else
    warn "no GeoIP database found (searched: $GEO_DIRS) — country blocking and countries in WAF events stay OFF on this gateway"
    fix "put GeoLite2-Country.mmdb (or GeoLite2-City.mmdb) on this server and rerun with --geoip /path/to/file.mmdb"
  fi
else
  GEO_FILE=$(readlink -f "$GEO_FILE")
  if [ ! -r "$GEO_FILE" ]; then
    bad "$GEO_FILE is not readable"; fix "$SUDO chmod a+r '$GEO_FILE'"
  elif [ -n "$PY" ]; then
    REP=$($PY -I "$HERE/mmdb.py" "$GEO_FILE" 8.8.8.8 2>&1); RC=$?
    INFO=$(printf '%s' "$REP" | $PY -c 'import json,sys
try:
    d=json.load(sys.stdin)
except ValueError:
    print("unreadable report"); sys.exit()
if d.get("ok"):
    print("%s, built %s, country path %s, test lookup %s" % (d.get("type"), d.get("build_date"), ".".join(d.get("schema") or []), ", ".join("%s=%s" % kv for kv in (d.get("probe") or {}).items()) or "n/a"))
else:
    print(d.get("error"))' 2>/dev/null)
    if [ "$RC" = 0 ]; then ok "GeoIP database $GEO_FILE ($INFO)"
    else bad "GeoIP database $GEO_FILE is not usable: $INFO"; fix "download a fresh GeoLite2-Country.mmdb / GeoLite2-City.mmdb"; fi
  else
    ok "GeoIP database $GEO_FILE (verified inside the container after start — no python3 on this host)"
  fi
  # Mount the folder when it holds only GeoIP files (updates by geoipupdate are picked up live);
  # otherwise mount just the file, so e.g. /u01 is never relabelled or exposed as a whole.
  GDIR=$(dirname "$GEO_FILE")
  OTHERS=$(find "$GDIR" -maxdepth 1 -mindepth 1 ! -iname '*.mmdb' ! -iname '*.txt' ! -iname '*license*' ! -iname '*copyright*' ! -iname 'readme*' 2>/dev/null | head -1)
  if [ -z "$OTHERS" ] && [ "$GDIR" != "/" ] && [ "$GDIR" != "/u01" ]; then
    GEO_MOUNT="$GDIR:/etc/nginx/geoip:ro$VOLZ"
  else
    GEO_MOUNT="$GEO_FILE:/etc/nginx/geoip/$(basename "$GEO_FILE"):ro$VOLZ"
  fi
  GEO_IN="/etc/nginx/geoip/$(basename "$GEO_FILE")"
fi

# ── high availability (keepalived) ──────────────────────────────────────────
if [ -n "$HA_VIP" ]; then
  say "High availability (keepalived, virtual IP $HA_VIP)"
  case "$HA_VIP" in */*) ;; *) HA_VIP="$HA_VIP/32";; esac
  [ "$HA_CONFIG" = 0 ] && HA_PASS="${HA_PASS:-unchanged}"
  printf '%s' "${HA_VIP%/*}" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { bad "--ha-vip must be an IPv4 address, e.g. 203.0.113.10/24"; }
  [ -z "$HA_IF" ] && HA_IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  if [ -z "$HA_IF" ] || ! ip link show "$HA_IF" >/dev/null 2>&1; then bad "network interface '${HA_IF:-?}' not found"; fix "--ha-interface <nic> (see: ip -br link)"
  else ok "virtual IP on interface $HA_IF"; fi
  HA_PRIO=${HA_PRIO:-100}
  [[ "$HA_PRIO" =~ ^[0-9]+$ ]] && [ "$HA_PRIO" -ge 1 ] && [ "$HA_PRIO" -le 254 ] || bad "--ha-priority must be 1-254"
  [[ "$HA_RID" =~ ^[0-9]+$ ]] && [ "$HA_RID" -ge 1 ] && [ "$HA_RID" -le 255 ] || bad "--ha-router-id must be 1-255"
  HA_PASS="${WAF_HA_AUTH_PASS:-${HA_PASS:-}}"
  if [ -z "$HA_PASS" ]; then bad "WAF_HA_AUTH_PASS is not set"; fix "export WAF_HA_AUTH_PASS='<1-8 characters, same on both nodes>' and run with sudo -E"
  elif [ ${#HA_PASS} -gt 8 ]; then bad "WAF_HA_AUTH_PASS is longer than 8 characters (VRRP PASS authentication uses only 8)"
  elif ! printf '%s' "$HA_PASS" | grep -Eq '^[A-Za-z0-9._@%+=-]+$'; then bad "WAF_HA_AUTH_PASS may only contain letters, digits and . _ @ % + = -"
  else ok "VRRP authentication password set"; fi
  for pr in $HA_PEERS; do printf '%s' "$pr" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || bad "--ha-peer $pr is not an IPv4 address"; done
  [ -n "$HA_PEERS" ] && ok "unicast VRRP to $HA_PEERS" || warn "no --ha-peer: VRRP uses multicast 224.0.0.18 — fine on a LAN, blocked in most clouds"
  if [ -n "$BIND" ] && [ "$BIND" = "${HA_VIP%/*}" ]; then
    ok "publishing on the virtual IP only (net.ipv4.ip_nonlocal_bind=1 will be set so the standby can start)"
  fi
fi

# RADIS reachable with this token
if [ -n "$URL" ] && [ -n "$TOKEN" ]; then
  TLS=(); [ "$INSECURE" = 1 ] && TLS+=(-k); [ -n "$CA" ] && TLS+=(--cacert "$CA")
  CODE=$(curl -sS "${TLS[@]}" -o /dev/null -w '%{http_code}' --max-time 10 \
         -H "X-Gateway-Token: $TOKEN" "$URL/api/v1/waf-gateway/version" 2>/tmp/waf-curl.err)
  case "$CODE" in
    200) ok "RADIS at $URL accepts this gateway token";;
    404) CODE=$(curl -sS "${TLS[@]}" -o /dev/null -w '%{http_code}' --max-time 10 -H "X-Gateway-Token: $TOKEN" \
                "$URL/api/v1/waf-gateway/bundle?have=probe" 2>/tmp/waf-curl.err)
         case "$CODE" in 200|304) warn "RADIS at $URL accepts the token but runs a version before 8.8 (no traffic dashboard / logs until it is updated)";;
                         *) bad "RADIS answered HTTP $CODE"; fix "check the URL points at the RADIS console";; esac;;
    401|403) bad "RADIS rejected the token (HTTP $CODE)"; fix "copy the token again from WAF → Gateways (it is shown once; use Rotate to get a new one)";;
    000) bad "cannot reach $URL ($(head -c 160 /tmp/waf-curl.err))"
         fix "check the URL, DNS and that this server may reach RADIS on that port; for an internal CA use --ca, for a lab --insecure";;
    *) bad "RADIS answered HTTP $CODE"; fix "check the URL points at the RADIS console (it must end without /api)";;
  esac
elif [ "$CHECK" = 0 ]; then
  bad "--url and --token are required"; fix "bash setup-waf.sh --url https://<guardlynx>:8000 --token <gateway token>"
fi

echo
if [ "$PROBLEMS" -gt 0 ]; then
  printf '\033[31m%s problem(s) found — fix them and run again.\033[0m\n' "$PROBLEMS"; exit 1
fi
if [ "$CHECK" = 1 ]; then
  [ "$WARNINGS" -gt 0 ] && echo "Pre-flight passed with $WARNINGS warning(s). Nothing was changed (--check)." \
                        || echo "Pre-flight passed. Nothing was changed (--check)."
  exit 0
fi

# ── save the settings (update-gateway.sh and --reuse-config use them) ───────
q() { printf "%q" "$1"; }
$SUDO mkdir -p "$CONF_DIR" && $SUDO chmod 700 "$CONF_DIR"
{
  echo "# RADIS WAF gateway settings — written by setup-waf.sh $(date -u +%FT%TZ); contains the gateway token"
  for v in URL TOKEN HTTP HTTPS BIND CA INSECURE CONTROL_URL NODE_NAME TRUSTED_PROXIES HA_VIP HA_IF HA_PRIO HA_RID HA_PEERS HA_PASS ROLE PP; do
    printf '%s=%s\n' "$v" "$(q "${!v}")"
  done
  printf 'GEOIP=%s\nREQUIRE_GEOIP=%s\nGATEWAY_DIR=%s\nCT=%s\nNET_SUBNET=%s\nWAF_IP=%s\nWAF_EXTERNAL_IF=%s\n' "$(q "${GEO_FILE:-$GEOIP}")" "$REQUIRE_GEOIP" "$(q "$HERE")" "$CT" "$NET_SUBNET" "$WAF_IP" "$(q "$EXT_IF")"
} | $SUDO tee "$CONF_FILE.tmp" >/dev/null && $SUDO chmod 600 "$CONF_FILE.tmp" && $SUDO mv -f "$CONF_FILE.tmp" "$CONF_FILE"
ok "settings saved to $CONF_FILE (root only)"

# ── build and start ─────────────────────────────────────────────────────────
if [ "$SKIP_BUILD" = 0 ]; then
  say "Building the gateway image"
  $CT build -t "$IMAGE" . || { echo "image build failed — see the output above"; exit 1; }
fi

say "Starting the gateway (${BIND:-all addresses}: $HTTP → 80, $HTTPS → 443)"
# 9.15.1: a gateway run by systemd would be started again by its unit while it is replaced here
if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet container-sentinel-waf.service 2>/dev/null; then
  systemctl stop container-sentinel-waf.service >/dev/null 2>&1 || true
fi
$CT rm -f sentinel-waf >/dev/null 2>&1 || true
# dedicated network with a fixed container address (survives rebuilds; see waf-firewall.sh)
if ! $CT network inspect "$NET_NAME" >/dev/null 2>&1; then
  $CT network create --subnet "$NET_SUBNET" "$NET_NAME" >/dev/null || { echo "could not create network $NET_NAME ($NET_SUBNET) — pass --net-subnet with a free range"; exit 1; }
  ok "network $NET_NAME created ($NET_SUBNET)"
fi
PUB=""; [ -n "$BIND" ] && PUB="$BIND:"
if [ -n "$HA_VIP" ] && [ -n "$BIND" ] && [ "$BIND" = "${HA_VIP%/*}" ]; then
  echo "net.ipv4.ip_nonlocal_bind = 1" | $SUDO tee /etc/sysctl.d/90-sentinel-waf.conf >/dev/null
  $SUDO sysctl -q -w net.ipv4.ip_nonlocal_bind=1
fi
EXTRA=()
[ -n "$CA" ] && EXTRA+=(-v "$(realpath "$CA"):/etc/ssl/guardlynx-ca.pem:ro$VOLZ" -e GUARDLYNX_CA=/etc/ssl/guardlynx-ca.pem)
[ "$INSECURE" = 1 ] && EXTRA+=(-e GUARDLYNX_INSECURE=1)
[ -n "$CONTROL_URL" ] && EXTRA+=(-e CONTROL_URL="$CONTROL_URL")
[ -n "$TRUSTED_PROXIES" ] && EXTRA+=(-e WAF_TRUSTED_PROXIES="$TRUSTED_PROXIES")
EXTRA+=(-e WAF_NODE_NAME="${NODE_NAME:-$(hostname -s 2>/dev/null || hostname)}")
# v9.5: role (waf | lb) and this host's primary address (the RADIS LB pair proxies to it / trusts it)
HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
EXTRA+=(-e WAF_ROLE="${ROLE:-waf}" -e WAF_HOST_IP="${HOST_IP:-}")
if [ "${PP:-0}" = 1 ] && [ "${ROLE:-waf}" != lb ]; then
  # behind the RADIS LB pair: PROXY-protocol listeners carry the client address
  EXTRA+=(-p "${PUB}$PP_HTTP:$PP_HTTP" -p "${PUB}$PP_HTTPS:$PP_HTTPS")
fi
[ -n "$GEO_MOUNT" ] && EXTRA+=(-v "$GEO_MOUNT" -e WAF_GEOIP_PATH="$GEO_IN")
if [ -n "$HA_VIP" ]; then
  # read-write since 8.9: the agent leaves priority requests for the host helper there
  $SUDO mkdir -p /var/lib/sentinel-waf-ha
  EXTRA+=(-v "/var/lib/sentinel-waf-ha:/run/sentinel-waf-ha:rw$VOLZ" -e WAF_HA_VIP="${HA_VIP%/*}")
fi
$CT run -d --name sentinel-waf --restart unless-stopped \
  --network "$NET_NAME" --ip "$WAF_IP" \
  -p "${PUB}$HTTP:80" -p "${PUB}$HTTPS:443" \
  -e GUARDLYNX_URL="$URL" -e GATEWAY_TOKEN="$TOKEN" "${EXTRA[@]}" \
  -v sentinel-waf-logs:/var/log/sentinel-waf -v sentinel-waf-state:/var/lib/sentinel-waf \
  "$IMAGE" >/dev/null || { echo "container failed to start — $CT logs sentinel-waf"; exit 1; }
if [ "$CT" = podman ] && [ "$(id -u)" -eq 0 ]; then
  # keep the container across reboots (podman has no daemon to restart it)
  $CT generate systemd --new --name sentinel-waf --files --restart-policy=always >/dev/null 2>&1 \
    && mv -f container-sentinel-waf.service /etc/systemd/system/ 2>/dev/null \
    && systemctl daemon-reload && systemctl enable container-sentinel-waf.service >/dev/null 2>&1 \
    && ok "systemd unit container-sentinel-waf.service enabled (starts the gateway at boot)" || true
fi
# host firewall: let the internet reach the container on the published ports (Podman and
# firewalld/DROP-FORWARD hosts refuse it otherwise) — applied now, at boot and after firewalld reloads
if [ "$FW_UNIT" = 1 ] && [ "$(id -u)" -eq 0 ]; then
  WAF_CONF="$CONF_FILE" WAF_IP="$WAF_IP" WAF_PORTS="$HTTP,$HTTPS${PP:+$( [ "$PP" = 1 ] && echo ",$PP_HTTP,$PP_HTTPS")}" bash "$HERE/waf-firewall.sh" install ${EXT_IF:+--external-if "$EXT_IF"} && ok "host firewall rules for $WAF_IP installed (sentinel-waf-firewall.service)" || warn "waf-firewall.sh failed — run: sudo bash $HERE/waf-firewall.sh install"
fi

# ── v9.0: the CONTAINER must reach RADIS, not just this host ─────────────
# (production 8.9: firewalld dropped the container's outbound traffic for 19 h while
#  `telnet <server> 8000` from the host worked — the gateway never got new sites)
http_code() { # curl's %{http_code} → a real status code, anything else → 000
  local c; c=$(tr -dc '0-9' | tail -c 3)
  if [[ "$c" =~ ^[1-5][0-9][0-9]$ ]]; then printf '%s' "$c"; else printf '000'; fi
}
container_code() { # HTTP code RADIS gives the container (000 = no connection)
  local tls=()
  [ "$INSECURE" = 1 ] && tls+=(-k)
  [ -n "$CA" ] && tls+=(--cacert /etc/ssl/guardlynx-ca.pem)
  $CT exec sentinel-waf curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${tls[@]}" \
      -H "X-Gateway-Token: $TOKEN" "$URL/api/v1/waf-gateway/version" 2>/dev/null | http_code
}
host_code() {
  curl -sS "${TLS[@]}" -o /dev/null -w '%{http_code}' --max-time 5 -H "X-Gateway-Token: $TOKEN" \
       "$URL/api/v1/waf-gateway/version" 2>/dev/null | http_code
}
reach_wait() { # $1 tries, 3 s apart → CC
  local i
  for i in $(seq 1 "$1"); do
    CC=$(container_code); [ "$CC" != 000 ] && return 0
    [ "$i" -lt "$1" ] && sleep "${WAF_REACH_SLEEP:-3}"
  done
  return 1
}
say "Outbound from the container to RADIS"
EGRESS_FAILED=0 CC=000
TLS=(); [ "$INSECURE" = 1 ] && TLS+=(-k); [ -n "$CA" ] && TLS+=(--cacert "$CA")
if reach_wait 10; then
  ok "the gateway container reaches RADIS ($URL answered HTTP $CC)"
else
  HC=$(host_code)
  if [ "$HC" != 000 ] && [ "$(id -u)" -eq 0 ]; then
    warn "this host reaches RADIS (HTTP $HC) but the container does not — applying the container egress rules (waf-firewall.sh apply)"
    WAF_CONF="$CONF_FILE" WAF_IP="$WAF_IP" WAF_PORTS="$HTTP,$HTTPS${PP:+$( [ "$PP" = 1 ] && echo ",$PP_HTTP,$PP_HTTPS")}" bash "$HERE/waf-firewall.sh" apply ${EXT_IF:+--external-if "$EXT_IF"} 2>&1 | sed 's/^/     /'
    reach_wait 5 && ok "the gateway container reaches RADIS now ($URL answered HTTP $CC)"
  fi
  if [ "$CC" = 000 ]; then
    EGRESS_FAILED=1
    printf '   \033[31m✘ the gateway container CANNOT reach RADIS at %s\033[0m\n' "$URL"
    if [ "$HC" != 000 ]; then
      printf '\033[31m     cause: this host reaches RADIS but the container does not — the host firewall drops the\n'
      printf '            container'"'"'s outbound traffic (firewalld zone / FORWARD chain, or Podman'"'"'s NAT rules are gone)\033[0m\n'
      fix "sudo bash $HERE/waf-firewall.sh status   (shows what is missing), then: sudo bash $HERE/waf-firewall.sh install"
    else
      printf '\033[31m     cause: neither this host nor the container reach %s\033[0m\n' "$URL"
      fix "allow the RADIS port from this gateway in the cloud security list / NSG and the RADIS server's firewall; check the URL"
    fi
    echo "     The gateway serves its last configuration, but sites added in the console will NOT reach it until this is fixed."
  fi
fi

say "Verifying"
for _ in $(seq 1 30); do
  sleep 1
  [ "$($CT inspect -f '{{.State.Running}}' sentinel-waf 2>/dev/null)" = true ] || continue
  logs_of | grep -cE "applied configuration|restored the last good|rejected|bundle request failed" >/dev/null && break
done
if [ "$($CT inspect -f '{{.State.Running}}' sentinel-waf 2>/dev/null)" != true ]; then
  echo "the gateway container stopped:"; $CT logs --tail 30 sentinel-waf; exit 1
fi
if $CT exec sentinel-waf curl -fsS -m 3 -o /dev/null http://127.0.0.1:8081/__sentinel/health; then ok "nginx is running in the container"
else warn "nginx does not answer its health check yet — $CT logs sentinel-waf"; fi
if logs_of | grep -c "applied configuration\|restored the last good" >/dev/null; then ok "configuration from RADIS applied"
else warn "no configuration applied yet: $(logs_of | grep -E 'rejected|failed' | tail -1 | cut -c1-200)"; fi
GEO_OK=1
if [ -n "$GEO_IN" ]; then
  GT=$($CT exec sentinel-waf python3 /opt/sentinel/agent.py --geo-test 8.8.8.8 2>&1)
  if printf '%s' "$GT" | grep -c '"ok": true' >/dev/null; then
    ok "GeoIP lookup inside the container works: $(printf '%s' "$GT" | grep -o '"probe": {[^}]*}' | head -1)"
    if $CT exec sentinel-waf grep -q "^geoip2 " /etc/nginx/sentinel-node/http.conf 2>/dev/null; then ok "nginx loads the GeoIP database (/etc/nginx/sentinel-node/http.conf)"
    else warn "the agent has not written the GeoIP include yet — $CT logs sentinel-waf | grep GeoIP"; GEO_OK=0; fi
  else
    GEO_OK=0; printf '   \033[31m✘\033[0m GeoIP lookup inside the container failed: %s\n' "$(printf '%s' "$GT" | tail -1 | cut -c1-300)"
  fi
fi
if [ "$GEO_OK" = 0 ] && [ "$REQUIRE_GEOIP" = 1 ]; then echo "GeoIP is required (--require-geoip) but not working — see above"; exit 1; fi
$CT logs --tail 6 sentinel-waf 2>&1 | sed 's/^/     /'

# ── HA helper on the host (8.9): keepalived control for the console, state sharing ──
if [ -n "$HA_VIP" ] && [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null; then
  install -o root -g root -m 0755 "$HERE/ha/sentinel-waf-ha-helper.sh" /usr/local/sbin/sentinel-waf-ha-helper.sh
  install -o root -g root -m 0644 "$HERE/ha/sentinel-waf-ha.service" /etc/systemd/system/sentinel-waf-ha.service
  systemctl daemon-reload && systemctl enable sentinel-waf-ha.service >/dev/null 2>&1 && systemctl restart sentinel-waf-ha.service \
    && ok "HA helper running (sentinel-waf-ha.service) — the console can move the virtual IP (Failover now / Drain)" \
    || warn "HA helper could not be started: systemctl status sentinel-waf-ha"
fi

# ── keepalived ──────────────────────────────────────────────────────────────
if [ -n "$HA_VIP" ] && [ "$HA_CONFIG" = 1 ]; then
  say "Configuring keepalived (VRRP router id $HA_RID, priority $HA_PRIO)"
  if ! command -v keepalived >/dev/null; then
    if command -v dnf >/dev/null; then $SUDO dnf install -y keepalived >/dev/null
    elif command -v yum >/dev/null; then $SUDO yum install -y keepalived >/dev/null
    elif command -v apt-get >/dev/null; then $SUDO apt-get install -y keepalived >/dev/null
    fi
  fi
  command -v keepalived >/dev/null || { echo "keepalived could not be installed — install it and rerun"; exit 1; }
  $SUDO install -o root -g root -m 0755 "$HERE/ha/sentinel-waf-check.sh" /usr/local/sbin/sentinel-waf-check.sh
  $SUDO install -o root -g root -m 0755 "$HERE/ha/sentinel-waf-notify.sh" /usr/local/sbin/sentinel-waf-notify.sh
  STATE=BACKUP; [ "$HA_PRIO" -ge 150 ] && STATE=MASTER
  KC=$(render_keepalived)
  [ -f /etc/keepalived/keepalived.conf ] && $SUDO cp -a /etc/keepalived/keepalived.conf "/etc/keepalived/keepalived.conf.bak-$(date +%Y%m%d%H%M%S)"
  $SUDO mkdir -p /etc/keepalived
  printf '%s\n' "$KC" | $SUDO tee /etc/keepalived/keepalived.conf.new >/dev/null
  $SUDO chmod 600 /etc/keepalived/keepalived.conf.new
  if $SUDO keepalived -t -f /etc/keepalived/keepalived.conf.new >/tmp/keepalived-t.log 2>&1; then
    $SUDO mv -f /etc/keepalived/keepalived.conf.new /etc/keepalived/keepalived.conf
    ok "keepalived.conf written and validated (keepalived -t)"
  else
    echo "keepalived rejected the generated configuration:"; cat /tmp/keepalived-t.log; exit 1
  fi
  if command -v firewall-cmd >/dev/null && $SUDO firewall-cmd --state >/dev/null 2>&1; then
    if [ "$OPENFW" = 1 ]; then
      $SUDO firewall-cmd --permanent --add-rich-rule='rule protocol value="vrrp" accept' >/dev/null 2>&1
      $SUDO firewall-cmd --reload >/dev/null && ok "VRRP allowed in firewalld"
    else
      warn "firewalld: allow VRRP between the nodes: $SUDO firewall-cmd --permanent --add-rich-rule='rule protocol value=\"vrrp\" accept' && $SUDO firewall-cmd --reload (or rerun with --open-firewall)"
    fi
  fi
  $SUDO systemctl enable keepalived >/dev/null 2>&1
  $SUDO systemctl restart keepalived && ok "keepalived running — this node starts as $STATE (priority $HA_PRIO)"
  [ -x /usr/local/sbin/sentinel-waf-ha-helper.sh ] && $SUDO /usr/local/sbin/sentinel-waf-ha-helper.sh --once >/dev/null 2>&1
  sleep 4
  if ip -4 addr show dev "$HA_IF" | grep -q " ${HA_VIP%/*}/"; then ok "this node holds the virtual IP ${HA_VIP%/*} now"
  else ok "the virtual IP ${HA_VIP%/*} is held by the other node (this node is standby)"; fi
fi

echo
if [ "${EGRESS_FAILED:-0}" = 1 ]; then
  printf '\033[31mThe gateway runs, but its container cannot reach RADIS — see "Outbound from the container" above.\033[0m\n'
  exit 1
fi
echo "Done. The gateway shows as 'online' under WAF → Gateways within ~10 s (version $(cat "$HERE/VERSION" 2>/dev/null || $CT exec sentinel-waf cat /opt/sentinel/VERSION 2>/dev/null))."
echo "Next: in WAF → Proxy, set each hostname to 'Proxied' and point its DNS at ${HA_VIP:+the virtual IP ${HA_VIP%/*} (}this server's public IP${HA_VIP:+)};"
echo "then let your web servers accept traffic only from the gateway's IP. Update later with: sudo bash update-gateway.sh"
