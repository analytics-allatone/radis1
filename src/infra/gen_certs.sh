#!/usr/bin/env bash
# Generates a private CA + broker certificate for the TLS listener.
# Usage: ./gen_certs.sh <broker-public-hostname-or-ip> [days]
set -euo pipefail
HOST="${1:?broker hostname or IP}"; DAYS="${2:-825}"
cd "$(dirname "$0")/certs"
[ -f ca.key ] || openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
    -keyout ca.key -out ca.crt -subj "/CN=Sentinel Private CA"
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=${HOST}"
SAN="DNS:${HOST}"; [[ "$HOST" =~ ^[0-9.]+$ ]] && SAN="IP:${HOST}"
printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\n" "$SAN" > san.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days "$DAYS" -sha256 -extfile san.ext
rm -f server.csr san.ext
chmod 600 server.key ca.key
echo "Done. Distribute ca.crt to agents (MQTT_CA_FILE) and enable listener 8883 in mosquitto.conf."
