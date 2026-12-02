"""Events allowlist / suppression (v9.3) — stop known-good activity flooding Events and alerts.

  matcher.py  validation of an entry, compiled matchers (cheap, pure, no DB), the
              import / export line format
  service.py  the cached matcher (reloaded on change), the ingest filter (drop / mute
              before insert), the detection check used by the Sigma batch and
              detections.engine.raise_alert, batched hit counters, preview counts

Where it applies
  * mqtt_consumer flush → `service.filter_ingest`: entries WITHOUT a rule matcher act on
    the event itself (drop: not stored; mute: stored, kept away from every alerting path)
  * Sigma batch (rule_based/sigma_rules/sigma_batch.py) and engine.raise_alert →
    `service.check_detection`: entries WITH a rule matcher act on that rule's detection
    (drop: not stored; mute: stored with security_alerts.muted = true, never notified);
    a detection produced by an event muted at ingest is stored muted as well
"""
