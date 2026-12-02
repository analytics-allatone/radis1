/** "Add to dashboard": pick one of my / shared dashboards (or create a new one), the panel is appended and saved. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, errText } from "./CloudMonParts";

export default function AddToDashboard({ panel, onClose }) {
  const [list, setList] = useState(null);
  const [target, setTarget] = useState("");
  const [name, setName] = useState("");
  const [title, setTitle] = useState(panel.title || "");
  const [err, setErr] = useState(null);
  const [done, setDone] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { api.get("/dashboards", Q).then((r) => setList((r.data?.data?.dashboards || []).filter((d) => d.can_edit))).catch((e) => setErr(errText(e))); }, []);
  const add = async (e) => {
    e.preventDefault(); setBusy(true); setErr(null);
    const id = `p-${Math.random().toString(36).slice(2, 10)}`;
    const p = { ...panel, id, title: title || panel.title };
    try {
      if (target === "new") {
        const r = await api.post("/dashboards", { name: name.trim() || title || "New dashboard", panels: [p], layout: [{ i: id, x: 0, y: 0, w: 6, h: 6 }], refresh: "30s", time_range: { last: "6h" } }, Q);
        setDone(r.data?.data);
      } else {
        const r = await api.get(`/dashboards/${target}`, Q);
        const d = r.data?.data;
        const y = Math.max(0, ...(d.layout || []).map((l) => l.y + l.h));
        const r2 = await api.put(`/dashboards/${target}`, { name: d.name, description: d.description, shared: d.shared, panels: [...(d.panels || []), p], layout: [...(d.layout || []), { i: id, x: 0, y, w: 6, h: 6 }],
          variables: d.variables, refresh: d.refresh, time_range: d.time_range, tags: d.tags, message: `added panel ${p.title}` }, Q);
        setDone(r2.data?.data);
      }
    } catch (x) { setErr(errText(x)); }
    finally { setBusy(false); }
  };
  return (
    <Drawer title="Add to dashboard" onClose={onClose} footer={false}>
      {done ? (
        <div className="cm-form"><div className="cs-msg cs-msg-ok">Panel added to <b>{done.name}</b>.</div>
          <div className="cm-actions"><Link className="cs-btn cs-btn-primary" to={`/app/dashboards?d=${done.id}`}>Open dashboard</Link><button type="button" className="cs-btn" onClick={onClose}>Close</button></div></div>
      ) : (
        <form className="cm-form" onSubmit={add}>
          <div className="cs-field"><label htmlFor="atd-title">Panel title</label><input id="atd-title" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
          <div className="cs-field"><label htmlFor="atd-target">Dashboard</label>
            <select id="atd-target" value={target} onChange={(e) => setTarget(e.target.value)} required>
              <option value="">— choose —</option>
              {(list || []).map((d) => <option key={d.id} value={d.id}>{d.name}{d.shared ? " (shared)" : ""}</option>)}
              <option value="new">+ New dashboard</option>
            </select></div>
          {target === "new" && <div className="cs-field"><label htmlFor="atd-name">New dashboard name</label><input id="atd-name" value={name} onChange={(e) => setName(e.target.value)} required /></div>}
          <div className="cm-note">Query: {panel.query?.source} · {panel.query?.metric}{panel.query?.filters ? ` · ${JSON.stringify(panel.query.filters)}` : ""}</div>
          {err && <div className="cs-msg cs-msg-err">{err}</div>}
          <div className="cm-actions"><button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !target}>Add panel</button><button type="button" className="cs-btn" onClick={onClose}>Cancel</button></div>
        </form>
      )}
    </Drawer>
  );
}
