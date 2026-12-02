#!/bin/sh
# keepalived health check: the gateway container runs and its nginx answers.
# Installed as /usr/local/sbin/sentinel-waf-check.sh by setup-waf.sh (root-owned, 0755).
# Docker or Podman (Oracle Linux): whichever runs the sentinel-waf container.
CT=docker; command -v docker >/dev/null 2>&1 || CT=podman
exec /usr/bin/env $CT exec sentinel-waf curl -fsS -m 2 -o /dev/null http://127.0.0.1:8081/__sentinel/health
