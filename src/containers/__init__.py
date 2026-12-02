"""v9.4 containers (server side).

  ingest.py      `container_inventory` / `container_stats` events from agents -> containers, container_stats,
                 container_hosts, container_events; raises the CONTAINER-* rules
  rules.py       CONTAINER-RESTART-LOOP, CONTAINER-PRIVILEGED-NEW, CONTAINER-OOM (definitions + raise helper)
  queries.py     list / detail / network / flow map for the console
  daemonset.py   the Kubernetes DaemonSet YAML (node agent) and the per-cluster enrollment token
"""
