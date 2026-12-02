#!/bin/sh
# keepalived notify: keepalived calls  <script> INSTANCE|GROUP <name> MASTER|BACKUP|FAULT|STOP <priority>
# The state (and the priority keepalived runs with) is shared with the gateway container
# (/var/lib/sentinel-waf-ha, mounted at /run/sentinel-waf-ha) so the console shows which node
# holds the virtual IP. Installed as /usr/local/sbin/sentinel-waf-notify.sh.
mkdir -p /var/lib/sentinel-waf-ha
printf '%s\n' "$3" > /var/lib/sentinel-waf-ha/state.tmp && mv -f /var/lib/sentinel-waf-ha/state.tmp /var/lib/sentinel-waf-ha/state
[ -n "$4" ] && printf '%s\n' "$4" > /var/lib/sentinel-waf-ha/priority.tmp && mv -f /var/lib/sentinel-waf-ha/priority.tmp /var/lib/sentinel-waf-ha/priority
logger -t sentinel-waf "keepalived: $2 is now $3 (priority $4)" 2>/dev/null || true
exit 0
