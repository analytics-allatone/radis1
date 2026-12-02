"""Containers on the endpoint (v9.4): Docker, Podman, containerd / CRI-O, and the Kubernetes node agent.

  adapters.py     runtime adapters + detection (Docker Engine API, Podman API / CLI, crictl)
  httpunix.py     HTTP/1.1 over a Unix socket / Windows named pipe
  normalize.py    the one container record every adapter produces
  cgroups.py      /proc and cgroup readers: PID -> container, CPU / memory, sockets per network namespace
  attribution.py  adds container_id / container_name / k8s_* to process and network events
  collector.py    inventory (60 s, changes only), stats (30 s), container flows (10 s)
  commands.py     container_list / inspect / processes / logs / action / kill_process
  k8s_node.py     in-cluster identity (cluster, node) and read-only node / pod lookups
"""
