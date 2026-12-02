#!/usr/bin/env bash
# RADIS-Agent - complete uninstall for Linux (v9.1, v9.5.5).
# (formerly: GuardLynx agent - this line lets an uninstall command copied before 9.14.0 still recognise the script)
#   sudo bash /etc/sentinel-agent/uninstall.sh        (the installer saves this copy - works offline)
#   The paste-only command that finds the server in .env is in src/scripts/UNINSTALL.md.
# Safe to run twice; keeps going when a step finds nothing. Removes the service, the
# binary, the enrollment (.env), logs, the retry cache and every firewall rule the
# agent created (nftables tables guardlynx_ipblock / guardlynx_ai, iptables chains
# GUARDLYNX_*) and (v9.5.5) the RADIS VPN tunnel the installer set up
# (wg-quick@guardlynx / openvpn-client@guardlynx; wireguard-tools and openvpn stay installed).
# Pass --keep-config to keep /etc/sentinel-agent, the logs and the tunnel profile.
set -u
KEEP=0; for a in "$@"; do [ "$a" = "--keep-config" ] && KEEP=1; done
cd / 2>/dev/null || true     # v9.5.5: never run from inside a folder that is about to be deleted
if [ "$(id -u)" -ne 0 ]; then echo "Run as root:  sudo bash $0"; exit 1; fi
say() { echo "[uninstall] $*"; }

# v9.3.5: started by the agent itself (Remove agent in the console)? Then we are inside the agent service's cgroup
# and step 1's `systemctl stop` would kill this script too. Re-run as a transient systemd unit first.
if [ -z "${GL_UNINSTALL_ESCAPED:-}" ] && [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1 \
   && grep -qE 'sentinel-agent\.service|guardlynx-agent\.service' /proc/self/cgroup 2>/dev/null && [ -f "$0" ]; then
  say "running outside the agent service (systemd-run)"
  exec systemd-run --unit "guardlynx-uninstall-$$" --collect --quiet --setenv=GL_UNINSTALL_ESCAPED=1 \
       /bin/bash "$(readlink -f "$0")" "$@"
fi

# 1. service (systemd, or an old SysV/upstart install)
if command -v systemctl >/dev/null 2>&1; then
  for u in sentinel-agent guardlynx-agent; do
    systemctl stop "$u.service" 2>/dev/null || true
    systemctl disable "$u.service" 2>/dev/null || true
    rm -f "/etc/systemd/system/$u.service" "/usr/lib/systemd/system/$u.service" "/lib/systemd/system/$u.service"
    rm -rf "/etc/systemd/system/$u.service.d"
  done
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed 2>/dev/null || true
  say "service removed"
fi
for f in /etc/init.d/sentinel-agent /etc/init/sentinel-agent.conf; do [ -e "$f" ] && { rm -f "$f"; say "removed $f"; }; done

# 2. any agent process still alive (frozen binary or run from source)
agent_pids() {   # never this script, its parent shell, or anything whose command line mentions uninstall
  pgrep -f '(^|/)(sentinel-agent|linux_agent)( |$)|sentinel-agent-main/agent/main\.py' 2>/dev/null \
    | while read -r p; do
        [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && continue
        tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q 'uninstall' && continue
        echo "$p"
      done
}
for i in 1 2 3 4 5 6; do
  pids=$(agent_pids | tr '\n' ' ')
  [ -z "${pids// /}" ] && break
  say "stopping agent process(es): $pids"
  [ "$i" -lt 4 ] && kill $pids 2>/dev/null || kill -9 $pids 2>/dev/null || true
  sleep 1
done
[ -n "$(agent_pids)" ] && say "WARNING: an agent process is still running" || say "no agent process running"

# 3. firewall rules the agent created (IP blocking, AI policy, software blocking)
if command -v nft >/dev/null 2>&1; then
  for t in guardlynx_ipblock guardlynx_ai guardlynx_swblock; do nft delete table inet "$t" 2>/dev/null && say "nftables table $t removed"; done
fi
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  for c in GUARDLYNX_IPB_IN GUARDLYNX_IPB_OUT GUARDLYNX_AI GUARDLYNX_SW; do
    "$ipt" -S 2>/dev/null | grep -q -- "-N $c\$" || continue
    for hook in INPUT OUTPUT FORWARD; do while "$ipt" -D "$hook" -j "$c" 2>/dev/null; do :; done; done
    "$ipt" -F "$c" 2>/dev/null; "$ipt" -X "$c" 2>/dev/null && say "$ipt chain $c removed"
  done
done

# 3b. v9.5.5: the RADIS VPN tunnel (only when the installer set one up for the agent)
if command -v systemctl >/dev/null 2>&1; then
  for u in wg-quick@guardlynx openvpn-client@guardlynx; do
    if systemctl list-unit-files "$u.service" >/dev/null 2>&1 && { systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u" 2>/dev/null; }; then
      systemctl disable --now "$u" >/dev/null 2>&1 || systemctl stop "$u" 2>/dev/null || true
      say "VPN tunnel $u stopped and disabled"
    fi
  done
fi
command -v ip >/dev/null 2>&1 && ip link show guardlynx >/dev/null 2>&1 && { ip link delete guardlynx 2>/dev/null && say "network interface guardlynx removed"; }
if [ "$KEEP" -eq 0 ]; then
  for f in /etc/wireguard/guardlynx.conf /etc/openvpn/client/guardlynx.conf; do [ -f "$f" ] && { rm -f "$f"; say "removed $f"; }; done
fi

# 4. files
rm -f /usr/local/bin/sentinel-agent /usr/local/bin/linux_agent /usr/local/bin/.env
rm -rf /usr/local/bin/retry_cache /usr/local/bin/sentinel-agent.bak
for d in /opt/sentinel-agent /opt/guardlynx-agent; do [ -d "$d" ] && { rm -rf "$d"; say "removed $d"; }; done
if [ "$KEEP" -eq 1 ]; then
  say "kept /etc/sentinel-agent and /var/log/sentinel-agent (--keep-config)"
else
  rm -rf /etc/sentinel-agent /var/log/sentinel-agent /var/lib/sentinel-agent
  say "config, logs and cache removed"
fi
rm -f /etc/logrotate.d/sentinel-agent /etc/cron.d/sentinel-agent 2>/dev/null

# 5. what is left (should print nothing)
if [ "$KEEP" -eq 1 ]; then   # v9.5.5: the kept config is not a leftover
  left=$(ls -d /usr/local/bin/sentinel-agent /etc/systemd/system/sentinel-agent.service 2>/dev/null || true)
else
  left=$(ls -d /usr/local/bin/sentinel-agent /etc/systemd/system/sentinel-agent.service /etc/sentinel-agent 2>/dev/null || true)
fi
[ -n "$left" ] && say "WARNING: still present: $left" || say "DONE - RADIS-Agent removed from this machine."
say "Now delete the machine on the console's Agents page so its MQTT account is removed."
exit 0
