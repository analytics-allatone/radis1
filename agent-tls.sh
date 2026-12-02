#!/usr/bin/env bash
# RADIS 9.26.0 - encrypted connections between the agents and this server (MQTT over TLS, port 8883).
#
#   bash agent-tls.sh status
#   bash agent-tls.sh enable ADDRESS [ADDRESS ...]   # every name / IP agents use to reach this server
#   bash agent-tls.sh renew                          # new server certificate, same CA and names: agents keep working
#   bash agent-tls.sh close-plain [--yes]            # port 1883 (no encryption) only from this machine
#   bash agent-tls.sh open-plain                     # port 1883 from other machines again
#   bash agent-tls.sh disable                        # new agents are installed without encryption again
#
# Run it in the RADIS folder on the RADIS server (Linux, bash, with openssl and docker).
#
# What "enable" does:
#   1. creates a private CA once (src/infra/certs/ca.key + ca.crt, 10 years) and the broker's certificate for
#      the addresses you give (server.key + server.crt, 825 days). KEEP A COPY OF ca.key IN A SAFE PLACE:
#      without it the certificate cannot be renewed and every agent would need the new CA.
#   2. writes src/infra/certs/tls-listener.conf, which switches the broker's TLS listener on (port 8883)
#   3. sets AGENT_MQTT_TLS=true in .env: agents installed from now on use port 8883 and get ca.crt at enrolment
#   4. restarts the broker and RADIS (agents reconnect by themselves) and checks the listener
# Agents installed before stay on port 1883 until you move them: Administration -> Agent updates ->
# Agent connections -> "Switch to encrypted". Only when every agent is encrypted: bash agent-tls.sh close-plain
#
# Not covered: the customers' brokers of SaaS mode (ports 21001 ...) and agents installed by the Kubernetes
# DaemonSet keep their connection without encryption.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
C="src/infra/certs"
PORT=8883
say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok   %s\n' "$*"; }
warn() { printf '   !    %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
[ -f .env ] || die "no .env in $(pwd) - run this in the RADIS folder"
[ -f docker-compose.yml ] || die "no docker-compose.yml in $(pwd) - run this in the RADIS folder"
get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^["'"'"']//' -e 's/["'"'"']$//'; }
put() { if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi; }
host_of() { printf '%s' "$1" | sed -E -e 's#^[a-zA-Z]+://##' -e 's#/.*$##' -e 's#^\[([^]]+)\].*$#\1#' -e 's#:[0-9]+$##'; }
is_ip() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$1" == *:* ]]; }
valid_name() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$ ]]; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "'$t' is required on this server"; done; }

cert_names() {   # the names on the current server certificate, one per line
  [ -f "$C/server.crt" ] || return 0
  openssl x509 -in "$C/server.crt" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' \
    | sed -n -E 's/^[[:space:]]*(DNS|IP Address):(.+)$/\2/p'
}

make_server_cert() {   # make_server_cert name...   (signs with the existing CA)
  local san="" n
  for n in "$@"; do
    if is_ip "$n"; then san="${san:+$san,}IP:$n"; else san="${san:+$san,}DNS:$n"; fi
  done
  local tmp; tmp="$(mktemp -d)" || die "mktemp failed"
  openssl req -newkey rsa:2048 -nodes -keyout "$tmp/server.key" -out "$tmp/server.csr" -subj "/CN=$1" >/dev/null 2>&1 \
    || { rm -rf "$tmp"; die "openssl could not create the server key"; }
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$san" > "$tmp/ext"
  openssl x509 -req -in "$tmp/server.csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial -out "$tmp/server.crt" \
    -days 825 -sha256 -extfile "$tmp/ext" >/dev/null 2>&1 || { rm -rf "$tmp"; die "openssl could not sign the server certificate (is $C/ca.key the key of $C/ca.crt?)"; }
  openssl verify -CAfile "$C/ca.crt" "$tmp/server.crt" >/dev/null 2>&1 || { rm -rf "$tmp"; die "the new certificate does not verify against the CA - nothing was changed"; }
  rm -f "$C/server.key" "$C/server.crt"
  cp "$tmp/server.crt" "$C/server.crt" && cp "$tmp/server.key" "$C/server.key" || { rm -rf "$tmp"; die "could not write to $C"; }
  rm -rf "$tmp"
  chmod 644 "$C/server.crt" "$C/ca.crt"; chmod 600 "$C/server.key" "$C/ca.key"
  # the broker runs as uid 1883 inside its container and must be able to read its key - and nobody else
  if ! docker run --rm -v "$(pwd)/$C:/c" eclipse-mosquitto:2 sh -c 'chown 1883:1883 /c/server.key && chmod 600 /c/server.key' >/dev/null 2>&1; then
    if ! chown 1883:1883 "$C/server.key" 2>/dev/null; then
      chmod 644 "$C/server.key"
      warn "could not hand server.key to the broker's user (uid 1883): it is readable for every user of this server now."
      warn "fix as root:  chown 1883:1883 $(pwd)/$C/server.key && chmod 600 $(pwd)/$C/server.key"
    fi
  fi
}

write_listener() {
  cat > "$C/tls-listener.conf" <<EOF
# written by agent-tls.sh - the broker's encrypted listener for agents (loaded by mosquitto.conf: include_dir)
listener $PORT
protocol mqtt
cafile   /mosquitto/certs/ca.crt
certfile /mosquitto/certs/server.crt
keyfile  /mosquitto/certs/server.key
EOF
  chmod 644 "$C/tls-listener.conf"
}

restart_broker() {
  say "restarting the broker (agents reconnect by themselves within a minute)"
  docker compose restart sentinelmqtt >/dev/null 2>&1 || docker compose up -d sentinelmqtt || die "the broker did not restart: docker compose logs sentinelmqtt"
}

check_listener() {   # 0 when the listener answers with a certificate that verifies against our CA
  local i out
  for i in $(seq 1 20); do
    out="$(echo | openssl s_client -connect "127.0.0.1:$PORT" -CAfile "$C/ca.crt" -verify_return_error 2>&1)"
    case "$out" in *"Verify return code: 0"*) return 0;; esac
    sleep 2
  done
  printf '%s\n' "$out" | tail -5
  return 1
}

fleet() {   # prints the agents' state; exit code of agent_tls_status.py (0 fine, 3 agents online without encryption)
  docker exec radis python agent_tls_status.py 2>/dev/null
}

case "${1:-status}" in
  status)
    need openssl
    echo "new agents:        $([ "$(get AGENT_MQTT_TLS)" = true ] && echo "encrypted, port $PORT" || echo 'without encryption (port 1883)')"
    if [ -f "$C/server.crt" ]; then
      echo "certificate for:   $(cert_names | tr '\n' ' ')"
      echo "certificate until: $(openssl x509 -in "$C/server.crt" -noout -enddate 2>/dev/null | cut -d= -f2)"
      echo "CA until:          $(openssl x509 -in "$C/ca.crt" -noout -enddate 2>/dev/null | cut -d= -f2)"
    else
      echo "certificate:       none - run: bash agent-tls.sh enable ADDRESS"
    fi
    if [ -f "$C/tls-listener.conf" ]; then
      if check_listener >/dev/null 2>&1; then echo "listener $PORT:     answers, certificate verifies"; else echo "listener $PORT:     DOES NOT ANSWER - docker compose logs sentinelmqtt"; fi
    else
      echo "listener $PORT:     off"
    fi
    b="$(get MQTT_PLAIN_BIND)"; echo "port 1883:         $([ "${b:-0.0.0.0}" = 127.0.0.1 ] && echo 'this machine only' || echo 'open to other machines (no encryption)')"
    out="$(fleet)" || true
    if [ -n "$out" ]; then
      printf '%s\n' "$out" | sed -n -e 's/^summary=/agents:            /p' -e 's/^problem=/PROBLEM:           /p' -e '/online without encryption/p'
    else
      echo "agents:            RADIS did not answer (is the container 'radis' running?)"
    fi
    ;;

  enable)
    need openssl docker
    shift
    [ -f "$C/ca.crt" ] && [ ! -f "$C/ca.key" ] && die "$C/ca.crt exists but ca.key is missing: put the CA key back (your safe copy), or move ca.crt away to start with a new CA (every encrypted agent then needs to be moved again)"
    names=()
    add() { local h; h="$(host_of "$1")"; [ -n "$h" ] || return 0; valid_name "$h" || die "'$1' is not a host name or an IP address"; local x; for x in "${names[@]:-}"; do [ "$x" = "$h" ] && return 0; done; names+=("$h"); }
    for a in "$@"; do add "$a"; done
    [ -n "$(get MQTT_PUBLIC_HOST)" ] && add "$(get MQTT_PUBLIC_HOST)"
    [ -n "$(get PUBLIC_BASE_URL)" ] && add "$(get PUBLIC_BASE_URL)"
    while IFS= read -r n; do [ -n "$n" ] && add "$n"; done < <(cert_names)
    ext=0; for n in "${names[@]:-}"; do case "$n" in ""|localhost|127.0.0.1|sentinelmqtt) ;; *) ext=1;; esac; done
    [ "$ext" = 1 ] || die "give the address agents use to reach this server, for example: bash agent-tls.sh enable 192.168.1.50 radis.example.com"
    for n in sentinelmqtt localhost 127.0.0.1; do add "$n"; done
    mkdir -p "$C"
    cp -p .env ".env.before-agent-tls.$(date +%Y%m%d-%H%M%S)"
    if [ ! -f "$C/ca.crt" ]; then
      say "creating the private CA (once)"
      openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes -keyout "$C/ca.key" -out "$C/ca.crt" \
        -subj "/CN=RADIS agent CA $(hostname 2>/dev/null || echo server)" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 \
        || die "openssl could not create the CA (OpenSSL 1.1.1 or newer is needed)"
      chmod 600 "$C/ca.key"
      ok "$C/ca.key  <- keep a copy of this file in a safe place"
    else
      ok "using the existing CA ($C/ca.crt)"
    fi
    say "creating the broker's certificate for: ${names[*]}"
    make_server_cert "${names[@]}"
    write_listener
    put AGENT_MQTT_TLS true
    restart_broker
    if check_listener; then ok "port $PORT answers and its certificate verifies against the CA"
    else die "port $PORT does not answer with a valid certificate. Look at: docker compose logs --tail 30 sentinelmqtt   (AGENT_MQTT_TLS stays true; fix the broker, or run: bash agent-tls.sh disable)"; fi
    say "restarting RADIS so that new agents are installed encrypted"
    docker compose up -d sentinel-api >/dev/null 2>&1 || warn "RADIS did not restart - run: docker compose up -d"
    say "encrypted agent connections are on"
    echo "  1. OPEN IN THE FIREWALL: TCP $PORT (and in the cloud's security list, if this is a cloud server)"
    echo "       firewalld:  sudo firewall-cmd --permanent --add-port=$PORT/tcp && sudo firewall-cmd --reload"
    echo "  2. New agents: generate the install command as before - they connect encrypted."
    echo "  3. Agents installed before: update them to 9.26.0 (Administration -> Agent updates), then"
    echo "       Administration -> Agent updates -> Agent connections -> Switch to encrypted"
    echo "  4. When every agent is encrypted:  bash agent-tls.sh close-plain"
    echo "  Agents must reach this server by one of: ${names[*]}"
    ;;

  renew)
    need openssl docker
    [ -f "$C/ca.key" ] && [ -f "$C/ca.crt" ] || die "no CA in $C - run: bash agent-tls.sh enable ADDRESS"
    mapfile -t names < <(cert_names)
    [ "${#names[@]}" -gt 0 ] || die "the current certificate has no names - run: bash agent-tls.sh enable ADDRESS"
    say "new certificate for: ${names[*]}"
    make_server_cert "${names[@]}"
    restart_broker
    check_listener && ok "port $PORT answers with the new certificate (until $(openssl x509 -in "$C/server.crt" -noout -enddate | cut -d= -f2))" \
      || die "port $PORT does not answer - docker compose logs --tail 30 sentinelmqtt"
    ;;

  close-plain)
    need docker
    [ -f "$C/tls-listener.conf" ] || die "the encrypted listener is off - closing port 1883 would cut every agent off. Run first: bash agent-tls.sh enable ADDRESS"
    out="$(fleet)"; rc=$?
    printf '%s\n' "$out" | sed -n '/online without encryption/p'
    if [ "$rc" = 3 ] && [ "${2:-}" != "--yes" ]; then
      die "the agents above are online WITHOUT encryption and would lose their connection. Move them first (Administration -> Agent updates -> Agent connections), or repeat with --yes to close the port anyway."
    fi
    if [ "$rc" != 0 ] && [ "$rc" != 3 ] && [ "${2:-}" != "--yes" ]; then
      die "could not ask RADIS how the agents are connected (is the container 'radis' running?). Repeat with --yes to close the port without that check."
    fi
    cp -p .env ".env.before-agent-tls.$(date +%Y%m%d-%H%M%S)"
    put MQTT_PLAIN_BIND 127.0.0.1
    say "closing port 1883 for other machines"
    docker compose up -d sentinelmqtt || die "docker compose failed - .env was changed (MQTT_PLAIN_BIND=127.0.0.1); undo with: bash agent-tls.sh open-plain"
    ok "port 1883 answers on this machine only; agents use port $PORT"
    ;;

  open-plain)
    need docker
    put MQTT_PLAIN_BIND 0.0.0.0
    say "opening port 1883 for other machines again (no encryption)"
    docker compose up -d sentinelmqtt || die "docker compose failed"
    ok "port 1883 is reachable from other machines"
    ;;

  disable)
    need docker
    put AGENT_MQTT_TLS false
    say "restarting RADIS"
    docker compose up -d sentinel-api >/dev/null 2>&1 || warn "RADIS did not restart - run: docker compose up -d"
    ok "new agents are installed without encryption again. The listener on $PORT stays on, so agents that are encrypted keep working."
    ;;

  *) sed -n 2,10p "$0"; exit 1;;
esac
