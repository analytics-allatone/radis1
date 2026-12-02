import React, { useCallback, useEffect, useState } from "react";
import { LuTrash2, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";

/*
 * Settings → Sample data: demo rows left by the seeders of earlier versions (SAMPLE
 * firewalls, network devices, demo agents, compliance samples). Super admins pick
 * categories, review exactly what goes, then confirm. Demo WAF sites are listed only.
 */
export default function SampleData() {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [chosen, setChosen] = useState({});
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/admin/sample-data", { skipGlobalLoader: true });
      const d = r.data?.data;
      setData(d);
      setChosen(Object.fromEntries((d?.categories || []).filter((c) => !c.report_only && c.count > 0).map((c) => [c.key, c.selected])));
      setErr(null);
    } catch (e) {
      // 403 = not a super admin: hide the panel entirely
      if (e?.response?.status === 403) setData({ hidden: true });
      else setErr(e?.response?.data?.detail || e.message);
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (!data || data.hidden) return null;
  const cats = data.categories || [];
  const removable = cats.filter((c) => !c.report_only && c.count > 0);
  const keys = Object.keys(chosen).filter((k) => chosen[k]);

  const purge = async () => {
    setBusy(true);
    try {
      const r = await api.post("/admin/sample-data/purge", { categories: keys }, { skipGlobalLoader: true });
      setDone(r.data?.data?.removed || []);
      setConfirming(false);
      await load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    setBusy(false);
  };

  return (
    <section className="cs-card" aria-labelledby="s-sample">
      <div className="cs-row">
        <h2 id="s-sample">Sample data from earlier versions</h2>
        <button type="button" className="cs-btn" onClick={load} aria-label="Check again"><LuRefreshCw aria-hidden="true" /></button>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {done && (
        <div className="cs-msg cs-msg-ok" role="status">
          Removed: {done.map((d) => `${d.label} (${d.count})`).join(", ") || "nothing"}.
        </div>
      )}
      {removable.length === 0 && !cats.some((c) => c.report_only && c.count) ? (
        <p className="cs-sub">No sample data found — everything in this database came from your own devices and agents.</p>
      ) : (
        <>
          <p className="cs-sub">
            Versions before 8.6 filled new installations with demo content. These rows match exactly what those
            demo generators wrote; your own devices, agents and events are not touched.
          </p>
          <ul className="sd-list">
            {cats.filter((c) => c.count > 0).map((c) => (
              <li key={c.key}>
                {c.report_only ? <strong>{c.label}</strong> : (
                  <label>
                    <input type="checkbox" checked={!!chosen[c.key]} disabled={busy}
                      onChange={(e) => { setChosen({ ...chosen, [c.key]: e.target.checked }); setConfirming(false); }} />{" "}
                    <strong>{c.label}</strong> <span className="cs-sub">· {c.count} row(s)</span>
                  </label>
                )}
                <ul className="cs-sub">{(c.detail || []).map((d) => <li key={d}>{d}</li>)}</ul>
              </li>
            ))}
          </ul>
          {removable.length > 0 && (!confirming ? (
            <button type="button" className="cs-btn cs-btn-danger" disabled={!keys.length} onClick={() => setConfirming(true)}>
              <LuTrash2 aria-hidden="true" /> Remove selected…
            </button>
          ) : (
            <div className="cs-msg cs-msg-err" role="alert">
              Remove {keys.length} categor{keys.length === 1 ? "y" : "ies"} permanently? This cannot be undone.{" "}
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={purge}>Yes, remove</button>{" "}
              <button type="button" className="cs-btn" disabled={busy} onClick={() => setConfirming(false)}>Cancel</button>
            </div>
          ))}
        </>
      )}
    </section>
  );
}
