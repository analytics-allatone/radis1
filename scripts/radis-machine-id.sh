#!/usr/bin/env bash
# v9.32.0 - compute THIS host's RADIS machine fingerprint and write it where the (containerised) server reads
# it. Run on the server host. Must be byte-for-byte identical to core.licensing.compute_local_fingerprint().
#
#   sudo bash scripts/radis-machine-id.sh            # prints the fingerprint and writes /opt/radis/license/machine
#   sudo bash scripts/radis-machine-id.sh --print    # just print it
#
# Send the printed fingerprint to the vendor; they issue a license bound to it. docker-compose bind-mounts
# /opt/radis/license into the container at /app/license, so the server reads this fingerprint (and the
# license) and it all survives container restarts / recreates.
set -euo pipefail
OUT="${RADIS_DIR:-/opt/radis}/license/machine"
PRINT_ONLY=0; [ "${1:-}" = "--print" ] && PRINT_ONLY=1

# MACs: /sys/class/net/*/address, skip lo/veth*/docker*/br-*/virbr*, skip all-zero, lowercase, unique, sorted
macs=""
for p in /sys/class/net/*/address; do
    [ -e "$p" ] || continue
    iface="$(basename "$(dirname "$p")")"
    case "$iface" in lo|veth*|docker*|br-*|virbr*) continue;; esac
    mac="$(tr '[:upper:]' '[:lower:]' < "$p" | tr -d '[:space:]')"
    [ -n "$mac" ] && [ "$mac" != "00:00:00:00:00:00" ] && macs="$macs$mac
"
done
macs_csv="$(printf '%s' "$macs" | sed '/^$/d' | LC_ALL=C sort -u | paste -sd, -)"

mid=""
for f in /etc/machine-id /var/lib/dbus/machine-id; do
    if [ -s "$f" ]; then mid="$(tr -d '[:space:]' < "$f")"; break; fi
done
uuid=""
[ -r /sys/class/dmi/id/product_uuid ] && uuid="$(tr -d '[:space:]' < /sys/class/dmi/id/product_uuid 2>/dev/null || true)"

blob="mac:${macs_csv}|mid:${mid}|uuid:${uuid}"
fp="$(printf '%s' "$blob" | sha256sum | awk '{print $1}')"

if [ "$PRINT_ONLY" = 1 ]; then
    printf '%s\n' "$fp"
    exit 0
fi
mkdir -p "$(dirname "$OUT")"; chmod 777 "$(dirname "$OUT")" 2>/dev/null || true
printf '%s\n' "$fp" > "$OUT"
echo "machine fingerprint: $fp"
echo "written to: $OUT   (bind-mounted into the container as /app/license/machine)"
echo "Send the fingerprint above to the vendor to get a license bound to this machine."
