/* The answer of POST /monitor-credentials/test, shown in the form before Save (v9.3):
   connected or not, server version, latency, missing privileges (each with the grant that fixes it), the
   individual checks, and on failure the exact error with a hint. */
import React from "react";

export default function TestResult({ result }) {
  if (!result) return null;
  const ok = !!result.connected;
  const missing = result.missing_privileges || [];
  const tone = !ok ? "bad" : missing.length ? "warn" : "ok";
  return (
    <section className={`mc-test mc-test-${tone}`} data-testid="cred-test-result" role="status" aria-live="polite">
      <header className="mc-test-head">
        <b>{!ok ? "Could not connect" : missing.length ? "Connected - privileges missing" : "Connected"}</b>
        {typeof result.latency_ms === "number" && <span className="mc-test-ms">{result.latency_ms} ms</span>}
      </header>
      {result.server_version && <p className="mc-test-ver">{result.server_version}</p>}
      {!ok && result.error && <pre className="mc-test-err">{result.error}</pre>}
      {!ok && result.hint && <p className="mc-test-hint">{result.hint}</p>}
      {missing.length > 0 && (
        <div className="mc-test-missing">
          <p>Missing for full monitoring:</p>
          <ul>{missing.map((m, i) => <li key={i}><code>{m}</code></li>)}</ul>
        </div>
      )}
      {(result.checks || []).length > 0 && (
        <ul className="mc-test-checks">
          {result.checks.map((c, i) => (
            <li key={i} className={c.ok ? "ok" : "bad"}>
              <span aria-hidden="true">{c.ok ? "✓" : "✗"}</span> <b>{c.name}</b> {c.detail}
            </li>
          ))}
        </ul>
      )}
      {result.tested_at && <p className="cs-sub">Tested from the agent {new Date(result.tested_at).toLocaleString()}{result.tested_by ? ` by ${result.tested_by}` : ""}</p>}
    </section>
  );
}
