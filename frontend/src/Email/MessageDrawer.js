import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuX } from "react-icons/lu";

import api from "../api/api";
import {
  ACTION_BUTTON, DIRECTION_LABEL, KIND_LABEL, VERDICT_LABEL, availableActions, fmtBytes, fmtWhen, scoreTone, verdictTone,
} from "./emailHelpers";
import Drawer from "../components/Drawer/Drawer";

const AUTH_TONE = { pass: "cs-badge-success", fail: "cs-badge-danger", softfail: "cs-badge-warning",
  permerror: "cs-badge-danger", temperror: "cs-badge-warning", none: "", neutral: "" };

export function ScorePill({ score }) {
  return <span className={`em-score em-score-${scoreTone(score)}`} title="Risk score 0–100">{score ?? 0}</span>;
}

/**
 * Full message record. HTML bodies are never rendered: only the extracted plain
 * text is shown, inside <pre>, and links are listed as text with their findings.
 */
export default function MessageDrawer({ id, perms, onClose, onChanged }) {
  const [m, setM] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);
  const [result, setResult] = useState(null);
  const closeRef = useRef(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get(`/email/messages/${id}`, { skipGlobalLoader: true });
      setM(r.data?.data || null);
      setErr(null);
    } catch (e) {
      setErr(e?.response?.data?.detail || e.message);
    }
  }, [id]);

  useEffect(() => { setM(null); setResult(null); load(); }, [load]);
  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const act = async (action) => {
    if (action === "delete" && !window.confirm("Delete this message? Microsoft 365 moves it to Deleted Items and Gmail to Trash, so it stays recoverable.")) return;
    setBusy(action);
    try {
      const r = await api.post(`/email/messages/${id}/action`, { action }, { skipGlobalLoader: true });
      setResult({ ok: r.data?.data?.ok, text: r.data?.data?.detail || r.data?.message });
      await load();
      onChanged?.();
    } catch (e) {
      setResult({ ok: false, text: e?.response?.data?.detail || e.message });
    } finally {
      setBusy(null);
    }
  };

  const auth = m?.auth || {};
  return (
    <Drawer className="wf-drawer wf-drawer-wide em-drawer" label="Message details" onClose={onClose}>
      <div className="cs-row">
        <strong className="em-drawer-title">{m?.subject || (m ? "(no subject)" : "Loading…")}</strong>
        <button type="button" className="cs-btn" ref={closeRef} onClick={onClose} aria-label="Close details"><LuX aria-hidden="true" /></button>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {m && (
        <>
          <div className="em-verdict-row">
            <span className={`cs-badge ${verdictTone(m.verdict)}`}>{VERDICT_LABEL[m.verdict] || m.verdict}</span>
            <ScorePill score={m.score} />
            <span className="cs-sub">action: <strong>{m.action || "—"}</strong> ({m.action_status || "—"})</span>
            {m.quarantine_state !== "none" && <span className="cs-badge cs-badge-warning">{m.quarantine_state}</span>}
            {m.flags?.bec && <span className="cs-badge cs-badge-danger">BEC</span>}
            {m.flags?.spoof && <span className="cs-badge cs-badge-danger">Spoof</span>}
            {m.flags?.allow_listed && <span className="cs-badge cs-badge-success">Allow-listed</span>}
            {m.flags?.block_listed && <span className="cs-badge cs-badge-danger">Block-listed</span>}
          </div>

          {perms?.canAct && availableActions(m).length > 0 && (
            <div className="em-actions" aria-label="Message actions">
              {availableActions(m).map((a) => (
                <button key={a} type="button" disabled={!!busy}
                  className={`cs-btn ${a === "delete" ? "cs-btn-danger" : a.startsWith("release") ? "cs-btn-primary" : ""}`}
                  onClick={() => act(a)}>{busy === a ? "Working…" : ACTION_BUTTON[a]}</button>
              ))}
            </div>
          )}
          {result && <div className={`cs-msg ${result.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{result.text}</div>}
          {m.action_detail && !result && <div className="cs-sub">Last action: {m.action_detail}{m.handled_by ? ` — ${m.handled_by}` : ""}</div>}

          <dl className="em-dl">
            <dt>From</dt><dd>{m.sender_name ? `${m.sender_name} ` : ""}<span className="wf-mono">&lt;{m.sender || "—"}&gt;</span></dd>
            {m.reply_to && <><dt>Reply-To</dt><dd className="wf-mono">{m.reply_to}</dd></>}
            <dt>To</dt><dd className="wf-mono em-wrap">{(m.recipients || []).join(", ") || "—"}</dd>
            <dt>Received</dt><dd>{fmtWhen(m.received_at)}</dd>
            <dt>Direction</dt><dd>{DIRECTION_LABEL[m.direction] || m.direction || "—"}</dd>
            <dt>Source</dt><dd>{m.connector ? `${m.connector.name} (${KIND_LABEL[m.connector.kind]})` : KIND_LABEL[m.connector_kind]} · {m.source}{m.mailbox ? ` · ${m.mailbox}` : ""}{m.folder ? ` · ${m.folder}` : ""}</dd>
            {m.client_ip && <><dt>Sending server</dt><dd className="wf-mono">{m.client_hostname ? `${m.client_hostname} ` : ""}[{m.client_ip}]{m.helo ? ` HELO ${m.helo}` : ""}</dd></>}
            {m.queue_id && <><dt>Queue id</dt><dd className="wf-mono">{m.queue_id}</dd></>}
            {m.status && <><dt>Delivery</dt><dd>{m.status}{m.status_detail ? ` — ${m.status_detail}` : ""}{m.delay_seconds ? ` · delay ${m.delay_seconds}` : ""}</dd></>}
            {m.size_bytes ? <><dt>Size</dt><dd>{fmtBytes(m.size_bytes)}</dd></> : null}
            {m.internet_message_id && <><dt>Message-ID</dt><dd className="wf-mono em-wrap">{m.internet_message_id}</dd></>}
          </dl>

          <h3 className="wf-h3">Why this verdict</h3>
          {(m.reasons || []).length === 0 ? <div className="cs-sub">No risk indicators.</div> : (
            <ul className="em-reasons">
              {m.reasons.map((r, i) => (
                <li key={`${r.code}-${i}`}>
                  <span className={`em-weight ${r.weight > 0 ? "pos" : "neg"}`}>{r.weight > 0 ? `+${r.weight}` : r.weight}</span>
                  <span><strong>{r.label}</strong>{r.detail && <span className="cs-sub em-wrap"> — {r.detail}</span>}</span>
                </li>
              ))}
            </ul>
          )}
          {(m.alerts || []).length > 0 && <div className="cs-sub">Raised to the SOC: {m.alerts.join(", ")}</div>}

          <h3 className="wf-h3">Authentication</h3>
          <div className="em-auth">
            {["spf", "dkim", "dmarc", "compauth"].map((k) => (
              <span key={k} className="em-auth-item">{k.toUpperCase()} <span className={`cs-badge ${AUTH_TONE[auth[k]] ?? ""}`}>{auth[k] || "n/a"}</span></span>
            ))}
          </div>
          {auth.raw && <pre className="cs-pre">{auth.raw}</pre>}

          <h3 className="wf-h3">Links ({(m.urls || []).length})</h3>
          {(m.urls || []).length === 0 ? <div className="cs-sub">No links.</div> : (
            <ul className="em-urls">
              {m.urls.map((u, i) => (
                <li key={`${u.url}-${i}`}>
                  <span className="wf-mono em-wrap">{u.url}</span>
                  {u.text && <span className="cs-sub"> shown as “{u.text}”</span>}
                  {(u.flags || []).map((f) => <span key={f} className="cs-badge cs-badge-warning em-mr">{f}</span>)}
                </li>
              ))}
            </ul>
          )}

          <h3 className="wf-h3">Attachments ({(m.attachments || []).length})</h3>
          {(m.attachments || []).length === 0 ? <div className="cs-sub">No attachments.</div> : (
            <ul className="em-urls">
              {m.attachments.map((a, i) => (
                <li key={`${a.name}-${i}`}>
                  <strong className="em-wrap">{a.name}</strong> <span className="cs-sub">{a.content_type || ""} {a.size ? fmtBytes(a.size) : ""}</span>
                  {(a.flags || []).map((f) => <span key={f} className={`cs-badge ${/executable|double|disguised|password/.test(f) ? "cs-badge-danger" : "cs-badge-warning"} em-mr`}>{f}</span>)}
                </li>
              ))}
            </ul>
          )}

          <details className="em-details">
            <summary>Message text (plain text — HTML is never rendered)</summary>
            <pre className="cs-pre em-body">{m.body_text || m.snippet || "(no body stored — mail-server log records carry the envelope only)"}</pre>
          </details>
          <details className="em-details">
            <summary>Headers ({(m.headers || []).length})</summary>
            {(m.headers || []).length === 0 ? <div className="cs-sub">No headers (envelope-only record).</div> : (
              <table className="cs-table em-compact em-headers">
                <tbody>{m.headers.map(([k, v], i) => <tr key={`${k}-${i}`}><th scope="row">{k}</th><td className="wf-mono em-wrap">{v}</td></tr>)}</tbody>
              </table>
            )}
          </details>
          {m.sender_history && (
            <div className="cs-sub">Sender domain history: {Object.entries(m.sender_history).map(([v, n]) => `${n} ${v}`).join(" · ")}</div>
          )}
        </>
      )}
    </Drawer>
  );
}
