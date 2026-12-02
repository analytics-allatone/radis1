#!/bin/sh
# VAPT lab: a deliberately weak and a hardened site behind nginx on the STANDARD ports
# (80/443, so the HTTP->HTTPS check runs too), inside a private network namespace, then
# the scan engine against both. Needs root, nginx, openssl and python3.
#     sudo unshare -n sh src/vapt/tests/lab/ns_run.sh /tmp/vapt-lab
set -e
LAB=$(cd "$(dirname "$0")" && pwd); OUT=${1:-/tmp/vapt-lab}; mkdir -p "$OUT/rogue" "$OUT/wellknown"
cp "$LAB/apps.py" "$OUT/"
python3 "$LAB/gen_certs.py" "$OUT"
# the weak certificate: RSA-1024, SHA-1, expired, wrong name, issued by an untrusted CA
( cd "$OUT/rogue" && : > index.txt && echo 1000 > serial &&
  openssl req -x509 -newkey rsa:2048 -nodes -keyout rogue.key -out rogue.pem -subj "/CN=Rogue Untrusted CA" -days 3650 2>/dev/null &&
  openssl req -newkey rsa:1024 -nodes -keyout ../weak.key -out weak.csr -subj "/CN=wrong.example" 2>/dev/null &&
  printf '[ca]\ndefault_ca=r\n[r]\ndir=.\ndatabase=./index.txt\nserial=./serial\nnew_certs_dir=.\ncertificate=./rogue.pem\nprivate_key=./rogue.key\ndefault_md=sha1\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n[e]\nsubjectAltName=DNS:wrong.example\n' > ca.cnf &&
  openssl ca -batch -config ca.cnf -in weak.csr -out weak.crt -startdate 20240101000000Z -enddate 20241231000000Z -extensions e -notext 2>/dev/null &&
  cat weak.crt rogue.pem > ../weak.pem )
python3 "$LAB/mkconf.py" ns "$OUT" >/dev/null
ip link set lo up
python3 "$OUT/apps.py" weak 18201 >/dev/null 2>&1 & P1=$!
python3 "$OUT/apps.py" good 18202 >/dev/null 2>&1 & P2=$!
python3 -c "import socket,time; s=socket.socket(); s.bind(('127.0.0.2',6379)); s.listen(); time.sleep(600)" >/dev/null 2>&1 & P3=$!
nginx -c "$OUT/nginx-ns.conf"; sleep 1
cd "$OUT"
VAPT_EXTRA_CA_FILE="$OUT/ca.pem" python3 "$LAB/run_engine.py" https://127.0.0.2/ weak-ns.json 1 || true
VAPT_EXTRA_CA_FILE="$OUT/ca.pem" python3 "$LAB/run_engine.py" https://localhost/ good-ns.json 1 || true
nginx -c "$OUT/nginx-ns.conf" -s stop; kill $P1 $P2 $P3
