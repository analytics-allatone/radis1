import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { LuPlus } from "react-icons/lu";

import api from "../api/api";
import { errorText } from "./dbHealthFormat";
import { PairCard, PairForm, ENGINES } from "./DbReplication";
import "./DbReplication.css";

const RANGES = [[6, "6 h"], [24, "24 h"], [168, "7 d"]];

/** Databases → Replication: every DR pair with its state, add / edit / delete (explicit Save / Cancel, in-page delete confirm). */
export default function DbReplicationPage() {
  const [sp, setSp] = useSearchParams();
  const engine = sp.get("engine") || "";
  const hours = Number(sp.get("hours") || 24);
  const [d, setD] = useState(null);
  const [cands, setCands] = useState([]);
  const [err, setErr] = useState(null);
  const [form, setForm] = useState(null);          // null | {} (new) | pair (edit)
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState(null);
  const [del, setDel] = useState(null);
  const setQ = (k, v) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const load = useCallback(() => Promise.all([
    api.get("/db/replication/pairs", { params: engine ? { engine } : {}, skipGlobalLoader: true }),
    api.get("/db/replication/candidates", { skipGlobalLoader: true }),
  ]).then(([p, c]) => { setD(p.data?.data?.pairs || []); setCands(c.data?.data?.instances || []); setErr(null); })
    .catch((e) => setErr(errorText(e))), [engine]);
  useEffect(() => { load(); }, [load]);
  const save = async (body) => {
    setBusy(true); setFormErr(null);
    try {
      if (form?.id) await api.put(`/db/replication/pairs/${form.id}`, body, { skipGlobalLoader: true });
      else await api.post("/db/replication/pairs", body, { skipGlobalLoader: true });
      setForm(null); load();
    } catch (e) { setFormErr(errorText(e)); }
    setBusy(false);
  };
  const remove = async (p) => {
    setBusy(true);
    try { await api.delete(`/db/replication/pairs/${p.id}`, { skipGlobalLoader: true }); setDel(null); load(); } catch (e) { setErr(errorText(e)); }
    setBusy(false);
  };
  return (
    <div className="rp-page">
      <header className="rp-page-head">
        <div><h1 className="rp-title">Primary / DR replication</h1>
          <span className="rp-sub">Oracle Data Guard, PostgreSQL streaming replication, MySQL / MariaDB replication — role, lag, gap and apply state of each DR pair, from the agents' inspectors.</span></div>
        <div className="rp-seg" role="group" aria-label="History range">{RANGES.map(([h, l]) => <button type="button" key={h} aria-pressed={hours === h} onClick={() => setQ("hours", String(h))}>{l}</button>)}</div>
      </header>
      <div className="rp-page-head">
        <label className="rp-sub">Engine{" "}
          <select value={engine} onChange={(e) => setQ("engine", e.target.value)}><option value="">all</option>{ENGINES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
        {!form && <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setForm({}); setFormErr(null); }}><LuPlus aria-hidden="true" /> Add DR pair</button>}
      </div>
      {err && <div className="rt-err" role="alert">{err}</div>}
      {form && <PairForm initial={form.id ? form : null} candidates={cands} onSave={save} onCancel={() => setForm(null)} busy={busy} error={formErr} />}
      {d && d.length === 0 && !form && (
        <div className="rp-empty">No DR pair yet. {cands.length ? `${cands.length} monitored instance(s) report a replication role — ` : "Attach the database credential of the primary and of the standby on the Agents page (agent v9.1+), then "}
          add a pair to get lag thresholds, the history chart and the DB-REPLICATION-LAG / DB-REPLICATION-BROKEN / DB-ROLE-CHANGE alerts.</div>
      )}
      {d?.map((p) => (
        <React.Fragment key={p.id}>
          {del?.id === p.id && (
            <div className="apm-confirm-box" role="alertdialog" aria-label="Confirm delete">
              <b>Delete the pair {p.name}?</b> Its samples stay with the instances; only the pairing and its thresholds go.
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => remove(p)}>Yes, delete</button>
              <button type="button" className="cs-btn" disabled={busy} onClick={() => setDel(null)}>Cancel</button>
            </div>
          )}
          <PairCard p={p} hours={hours} onEdit={(x) => { setForm(x); setFormErr(null); window.scrollTo?.({ top: 0 }); }} onDelete={setDel} />
        </React.Fragment>
      ))}
    </div>
  );
}
