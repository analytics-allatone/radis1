"""Agent releases and one-click upgrades (v9.1).

releases.py   the release catalogue: bundled linux_agent registered at API start,
              Windows exe uploads, sha256, current release per OS, one-time
              download tokens
service.py    upgrade batches + jobs: the background loop that sends `agent_update`
              to at most `concurrency` online agents at a time, consumes the
              agents' progress events, verifies the version they report after the
              restart, stops after N failures, raises AGENT-UPDATE-FAILED
"""
