#!/bin/bash
# RADIS WAF gateway — cloud-init user data for a VM RADIS created in Oracle Cloud.
# It carries only the RADIS address and a ONE-TIME bootstrap code: the installer is
# fetched from RADIS, which hands out the gateway token once in exchange for the code.
# Log: /var/log/guardlynx-bootstrap.log (also in the instance's serial console output).
GL_URL=@GL_URL@
GL_CODE=@GL_CODE@
LOG="${GL_LOG:-/var/log/guardlynx-bootstrap.log}"
WAIT_TRIES="${GL_WAIT_TRIES:-120}"
WAIT_SLEEP="${GL_WAIT_SLEEP:-10}"
exec >>"$LOG" 2>&1
echo "$(date -u +%FT%TZ) RADIS bootstrap (cloud-init) — RADIS at $GL_URL"
# curl is missing on minimal images: install it with whatever package manager the OS has
# (dnf: Oracle Linux / Rocky / AlmaLinux / CentOS Stream; yum: old RHEL; apt-get: Ubuntu / Debian)
if ! command -v curl >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then dnf -y install curl
  elif command -v yum >/dev/null 2>&1; then yum -y install curl
  elif command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q && apt-get install -y -q curl
  fi
  command -v curl >/dev/null 2>&1 || { echo "curl is missing and could not be installed (no dnf / yum / apt-get)"; exit 1; }
fi
INSTALLER=$(mktemp /root/guardlynx-install.XXXXXX 2>/dev/null || mktemp)
i=0
while [ "$i" -lt "$WAIT_TRIES" ]; do
  i=$((i + 1))
  code=$(curl -sS --max-time 20 -o "$INSTALLER" -w '%{http_code}' "$GL_URL/api/v1/waf-cloud/bootstrap.sh?code=$GL_CODE" 2>>"$LOG")
  case "$code" in
    200) echo "$(date -u +%FT%TZ) installer downloaded"; exec bash "$INSTALLER" ;;
    403|404|410) echo "$(date -u +%FT%TZ) RADIS refused the bootstrap code (HTTP $code: expired or already used) — create the node again or use Retry in WAF → Admin"; exit 1 ;;
    *) echo "$(date -u +%FT%TZ) RADIS not reachable yet (HTTP ${code:-none}, attempt $i/$WAIT_TRIES) — check egress / route table / NAT to $GL_URL; retrying in ${WAIT_SLEEP}s" ;;
  esac
  sleep "$WAIT_SLEEP"
done
echo "$(date -u +%FT%TZ) gave up: RADIS at $GL_URL was unreachable from this VM"
exit 1
