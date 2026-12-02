import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuSearch } from "react-icons/lu";

import api from "../api/api";
import MessageDrawer, { ScorePill } from "./MessageDrawer";
import {
  DIRECTION_LABEL, KIND_LABEL, VERDICTS, VERDICT_LABEL, buildMessageParams, fmtWhen, verdictTone,
} from "./emailHelpers";
import useUrlFilters from "../hooks/useUrlFilters";

const PAGE = 25;
const EMPTY = { verdict: "", direction: "", sender: "", recipient: "", connector_id: "", q: "", hours: "168" };
// the applied filters and page, as query-string keys
const URL_DEFAULTS = { verdict: "", direction: "", sender: "", recipient: "", connector: "", q: "", hours: "168", mpage: 1 };

/** A message filter ({verdict, connector_id, …}) as the URL keys this page reads; "" removes a key. */
export function messageFilterToUrl(f = {}) {
  return {
    verdict: f.verdict || "", direction: f.direction || "", sender: f.sender || "", recipient: f.recipient || "",
    connector: f.connector_id ? String(f.connector_id) : "", q: f.q || "", hours: f.hours ? String(f.hours) : "",
  };
}

export function MessageTable({ items, onOpen, selectable, selected, onToggle, onToggleAll, caption }) {
  const allOn = selectable && items.length > 0 && items.every((m) => selected.has(m.id));
  return (
    <div className="cs-table-wrap">
      <table className="cs-table em-table">
        {caption && <caption className="wf-caption">{caption}</caption>}
        <thead><tr>
          {selectable && <th><input type="checkbox" aria-label="Select all on this page" checked={allOn} onChange={onToggleAll} /></th>}
          <th>Received</th><th>From</th><th>To</th><th>Subject</th><th>Verdict</th><th>Action</th>
        </tr></thead>
        <tbody>
          {items.map((m) => (
            <tr key={m.id} className="em-row">
              {selectable && <td><input type="checkbox" aria-label={`Select message from ${m.sender || "unknown"}`}
                checked={selected.has(m.id)} onChange={() => onToggle(m.id)} /></td>}
              <td className="cs-sub em-nowrap">{fmtWhen(m.received_at)}</td>
              <td className="em-cell"><span title={m.sender || ""}>{m.sender_name || m.sender || "—"}</span>
                {m.sender_name && <div className="cs-sub em-ellipsis">{m.sender}</div>}</td>
              <td className="em-cell em-ellipsis" title={(m.recipients || []).join(", ")}>
                {(m.recipients || [])[0] || "—"}{m.recipient_count > 1 ? <span className="cs-sub"> +{m.recipient_count - 1}</span> : null}</td>
              <td className="em-subject">
                <button type="button" className="em-linkbtn em-subject-btn" onClick={() => onOpen(m.id)}
                  title="Open message details">{m.subject || "(no subject)"}</button>
                {m.top_reason && <div className="cs-sub em-ellipsis">{m.top_reason}</div>}
              </td>
              <td className="em-nowrap"><span className={`cs-badge ${verdictTone(m.verdict)}`}>{VERDICT_LABEL[m.verdict] || m.verdict}</span> <ScorePill score={m.score} /></td>
              <td className="em-nowrap">
                <span className="cs-sub">{m.action || "—"}</span>
                {m.quarantine_state !== "none" && <div><span className="cs-badge cs-badge-warning">{m.quarantine_state}</span></div>}
                {m.action_status === "failed" && <div><span className="cs-badge cs-badge-danger">action failed</span></div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function EmailMessages({ perms }) {
  // what was applied lives in the address: reload, Back and a shared link keep
  // the view; Reset clears it in place. The fields are a draft until Apply.
  const [view, setView, resetView] = useUrlFilters(URL_DEFAULTS);
  const applied = useMemo(() => ({
    verdict: view.verdict, direction: view.direction, sender: view.sender, recipient: view.recipient,
    connector_id: view.connector, q: view.q, hours: view.hours || "168",
  }), [view.verdict, view.direction, view.sender, view.recipient, view.connector, view.q, view.hours]);
  const page = Math.max(1, view.mpage);
  const setPage = (p) => setView({ mpage: p });
  const [form, setForm] = useState(applied);
  useEffect(() => { setForm(applied); }, [applied]);
  const [data, setData] = useState({ total: 0, items: [] });
  const [connectors, setConnectors] = useState([]);
  const [open, setOpen] = useState(null);
  const [err, setErr] = useState(null);
  const [loaded, setLoaded] = useState(false);


  useEffect(() => {
    api.get("/email/connectors", { skipGlobalLoader: true }).then((r) => setConnectors(r.data?.data || [])).catch(() => {});
  }, []);

  const load = useCallback(async () => {
    try {
      const { _at, ...f } = applied;   // eslint-disable-line no-unused-vars
      const r = await api.get("/email/messages", { params: buildMessageParams(f, page, PAGE), skipGlobalLoader: true });
      setData(r.data?.data || { total: 0, items: [] });
      setErr(null);
    } catch (e) {
      setErr(e?.response?.data?.detail || e.message);
    } finally {
      setLoaded(true);
    }
  }, [applied, page]);

  useEffect(() => { load(); }, [load]);

  const submit = (e) => { e.preventDefault(); setView({ ...messageFilterToUrl(form), mpage: 1 }); };
  const reset = () => { setForm(EMPTY); resetView(); };
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const pages = Math.max(1, Math.ceil((data.total || 0) / PAGE));
  const filtered = Object.entries(applied).some(([k, v]) => k !== "hours" && k !== "_at" && v);

  return (
    <div className="em-stack">
      <form className="cs-card em-filters" onSubmit={submit} aria-label="Message filters">
        <div className="em-filter-grid">
          <div className="cs-field"><label htmlFor="em-f-verdict">Verdict</label>
            <select id="em-f-verdict" value={form.verdict} onChange={set("verdict")}>
              <option value="">Any</option>
              <option value="phish,malware">Phishing + malware</option>
              {VERDICTS.map((v) => <option key={v} value={v}>{VERDICT_LABEL[v]}</option>)}
            </select></div>
          <div className="cs-field"><label htmlFor="em-f-dir">Direction</label>
            <select id="em-f-dir" value={form.direction} onChange={set("direction")}>
              <option value="">Any</option>
              {Object.entries(DIRECTION_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></div>
          <div className="cs-field"><label htmlFor="em-f-sender">Sender</label>
            <input id="em-f-sender" value={form.sender} onChange={set("sender")} placeholder="address, name or domain" /></div>
          <div className="cs-field"><label htmlFor="em-f-rcpt">Recipient</label>
            <input id="em-f-rcpt" value={form.recipient} onChange={set("recipient")} placeholder="user@yourdomain" /></div>
          <div className="cs-field"><label htmlFor="em-f-conn">Connector</label>
            <select id="em-f-conn" value={form.connector_id} onChange={set("connector_id")}>
              <option value="">All sources</option>
              {connectors.map((c) => <option key={c.id} value={c.id}>{c.name} ({KIND_LABEL[c.kind]})</option>)}
            </select></div>
          <div className="cs-field"><label htmlFor="em-f-hours">Time</label>
            <select id="em-f-hours" value={form.hours} onChange={set("hours")}>
              <option value="24">Last 24 h</option>
              <option value="168">Last 7 days</option>
              <option value="720">Last 30 days</option>
              <option value="2160">Last 90 days</option>
            </select></div>
          <div className="cs-field em-grow"><label htmlFor="em-f-q">Search</label>
            <input id="em-f-q" value={form.q} onChange={set("q")} placeholder="subject, Message-ID, queue id, client IP" /></div>
        </div>
        <div className="em-actions">
          <button type="submit" className="cs-btn cs-btn-primary"><LuSearch aria-hidden="true" /> Apply filters</button>
          <button type="button" className="cs-btn" onClick={reset}>Reset</button>
          <span className="cs-sub">{(data.total || 0).toLocaleString()} message(s)</span>
        </div>
      </form>

      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {loaded && data.items.length === 0 ? (
        <div className="cs-empty">{filtered
          ? "No messages match these filters."
          : connectors.length
            ? "No messages in this window yet. Microsoft 365 and Gmail connectors poll on their interval (or use Poll now); mail-server records arrive with the mail logs and policy requests."
            : "No mail source connected. Add Microsoft 365, Google Workspace or your mail server under Connectors to start scanning."}</div>
      ) : (
        <MessageTable items={data.items} onOpen={setOpen} />
      )}
      {pages > 1 && (
        <div className="cs-pager">
          <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="Previous page">‹</button>
          {page} / {pages}
          <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label="Next page">›</button>
        </div>
      )}
      {open && <MessageDrawer id={open} perms={perms} onClose={() => setOpen(null)} onChanged={load} />}
    </div>
  );
}
