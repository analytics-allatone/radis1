import React, { useCallback, useEffect, useState } from "react";

import { downloadFile } from "../Console/scheduleFormat";
import { Dialog, Level, Msg, Outcome, Score, Spark } from "./bits";
import { errText, fmtWhen, reportPeople, reportPerson, reports as loadReports } from "./phishApi";

/* v9.23.0 - Reports: the risk score of every person and department, with filters and the exports management and
   auditors ask for. The way the score is calculated is on the page - nobody has to guess what a number means. */
const PAGE = 50;

export default function Reports() {
  const [sum, setSum] = useState(null);
  const [rows, setRows] = useState(null);
  const [total, setTotal] = useState(0);
  const [depts, setDepts] = useState([]);
  const [f, setF] = useState({ q: "", department: "", level: "", repeat: false });
  const [page, setPage] = useState(0);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState("");
  const [person, setPerson] = useState(null);

  useEffect(() => { loadReports().then(setSum).catch((e) => setMsg({ err: errText(e) })); }, []);
  const load = useCallback(() => {
    const params = { limit: PAGE, offset: page * PAGE };
    if (f.q.trim()) params.q = f.q.trim();
    if (f.department) params.department = f.department;
    if (f.level) params.level = f.level;
    if (f.repeat) params.repeat = true;
    return reportPeople(params).then((d) => { setRows(d.items || []); setTotal(d.total || 0); setDepts(d.departments || []); })
      .catch((e) => setMsg({ err: errText(e) }));
  }, [f, page]);
  useEffect(() => { const t = setTimeout(load, 250); return () => clearTimeout(t); }, [load]);   // wait for the typing to stop
  const set = (k, v) => { setF((x) => ({ ...x, [k]: v })); setPage(0); };

  const exportAs = async (format) => {
    setBusy(format); setMsg(null);
    const params = { format };
    if (format === "csv") { if (f.q.trim()) params.q = f.q.trim(); if (f.department) params.department = f.department; if (f.level) params.level = f.level; if (f.repeat) params.repeat = true; }
    try { await downloadFile("/phish/reports/export", `radis-phishing-report.${format}`, params); }
    catch (e) { setMsg({ err: errText(e, "The report could not be downloaded.") }); }
    setBusy("");
  };
  const open = (p) => reportPerson(p.email).then(setPerson).catch((e) => setMsg({ err: errText(e) }));

  const s = sum?.summary;
  const filtered = !!(f.q.trim() || f.department || f.level || f.repeat);
  const pages = Math.max(1, Math.ceil(total / PAGE));
  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Reports</h2>
        <div className="ph-toolbar ph-push">
          <button type="button" className="cs-btn ra-btn-sm" disabled={!!busy || !s?.people} onClick={() => exportAs("pdf")}>{busy === "pdf" ? "Preparing…" : "Executive report (PDF)"}</button>
          <button type="button" className="cs-btn ra-btn-sm" disabled={!!busy || !s?.people} onClick={() => exportAs("xlsx")}>{busy === "xlsx" ? "Preparing…" : "Excel workbook"}</button>
          <button type="button" className="cs-btn ra-btn-sm" disabled={!!busy || !total} onClick={() => exportAs("csv")}>{busy === "csv" ? "Preparing…" : filtered ? "CSV of this list" : "CSV"}</button>
        </div></div>
      <p className="ph-lede cs-sub" style={{ margin: 0 }}>The exports name individual employees. Every download is written to the activity log.</p>
      <Msg m={msg} />

      {s && s.people > 0 && (
        <details className="cs-card ph-method"><summary>How the risk score is calculated</summary>
          <p style={{ marginBottom: 0 }}>{s.method}</p></details>)}

      <div className="cs-card">
        <div className="ph-row"><h2>People <small style={{ color: "var(--muted)", fontWeight: 400 }}>{total} {filtered ? "match" : "measured"}</small></h2></div>
        <div className="ph-toolbar" style={{ margin: "10px 0 14px" }}>
          <input className="ph-input" type="search" aria-label="Search name or e-mail" placeholder="Search name or e-mail" value={f.q} onChange={(e) => set("q", e.target.value)} />
          <select className="ph-select" aria-label="Department" value={f.department} onChange={(e) => set("department", e.target.value)}>
            <option value="">All departments</option>{depts.map((x) => <option key={x} value={x}>{x}</option>)}</select>
          <select className="ph-select" aria-label="Risk level" value={f.level} onChange={(e) => set("level", e.target.value)}>
            <option value="">All risk levels</option><option value="high">High risk</option><option value="medium">Medium risk</option><option value="low">Low risk</option></select>
          <label style={{ display: "inline-flex", gap: 6, alignItems: "center", fontSize: 13 }}>
            <input type="checkbox" checked={f.repeat} onChange={(e) => set("repeat", e.target.checked)} /> Repeat clickers only</label>
        </div>
        {rows === null ? <div className="cs-sub" role="status">Loading…</div>
          : rows.length === 0 ? <div className="cs-empty">{filtered ? "Nobody matches these filters." : "No simulated e-mail has been sent yet. The people report fills in after the first campaign."}</div> : (
            <>
              <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 820 }}>
                <thead><tr><th>Person</th><th>Department</th><th>Risk score</th><th>Level</th><th>Last six</th>
                  <th className="num">Sent</th><th className="num">Clicked</th><th className="num">Would submit</th><th className="num">Reported</th><th>Last result</th></tr></thead>
                <tbody>{rows.map((p) => (
                  <tr key={p.email} className="click" onClick={() => open(p)}>
                    <td><b>{p.name || p.email}</b>{p.name && <div className="cs-sub">{p.email}</div>}{p.repeat_clicker && <div><span className="ph-b medium">Repeat clicker</span></div>}</td>
                    <td>{p.department}</td>
                    <td><Score score={p.score} level={p.level} />{p.change !== null && p.change !== 0 && <div className={`ph-delta ${p.change < 0 ? "good" : "bad"}`}>{p.change > 0 ? "▲" : "▼"} {Math.abs(p.change)}</div>}</td>
                    <td><Level l={p.level} /></td><td><Spark points={p.trend} /></td>
                    <td className="num">{p.simulations}</td><td className="num">{p.clicked}</td><td className="num">{p.submitted}</td><td className="num">{p.reported}</td>
                    <td><Outcome o={p.last_outcome} /><div className="cs-sub">{(p.last_at || "").slice(0, 10)}</div></td>
                  </tr>))}</tbody>
              </table></div>
              {pages > 1 && <div className="ph-row" style={{ marginTop: 12 }}>
                <button type="button" className="cs-btn ra-btn-sm" disabled={page === 0} onClick={() => setPage(page - 1)}>‹ Previous</button>
                <span className="cs-sub">Page {page + 1} of {pages}</span>
                <button type="button" className="cs-btn ra-btn-sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next ›</button></div>}
            </>)}
      </div>

      {sum && (sum.departments || []).length > 0 && (
        <div className="cs-card"><h2>Departments</h2>
          <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 720 }}>
            <thead><tr><th>Department</th><th>Risk score</th><th className="num">People</th><th className="num">High</th><th className="num">Medium</th><th className="num">Low</th>
              <th className="num">Click rate</th><th className="num">Submit rate</th><th className="num">Report rate</th><th className="num">Repeat clickers</th></tr></thead>
            <tbody>{sum.departments.map((x) => (
              <tr key={x.department} className="click" onClick={() => set("department", x.department)}>
                <td><b>{x.department}</b></td><td><Score score={x.score} level={x.level} /></td><td className="num">{x.people}</td>
                <td className="num">{x.high}</td><td className="num">{x.medium}</td><td className="num">{x.low}</td>
                <td className="num">{x.click_rate}%</td><td className="num">{x.submit_rate}%</td><td className="num">{x.report_rate}%</td><td className="num">{x.repeat_clickers}</td></tr>))}</tbody>
          </table></div>
        </div>)}

      {person && (
        <Dialog title={person.name || person.email} onClose={() => setPerson(null)} wide>
          <div className="ph-row" style={{ marginBottom: 12 }}><Score score={person.score} level={person.level} wide /><Level l={person.level} />
            <span className="cs-sub">{person.email} · {person.department}</span></div>
          <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 520 }}>
            <thead><tr><th>Campaign</th><th>Sent</th><th>What they did</th><th className="num">Points</th></tr></thead>
            <tbody>{[...(person.history || [])].reverse().map((h, i) => (
              <tr key={`${h.campaign_id}-${i}`}><td><b>{h.campaign}</b></td><td>{fmtWhen(h.at)}</td>
                <td><Outcome o={h.outcome} />{h.reported && h.outcome !== "reported" && <span className="ph-b ok" style={{ marginLeft: 6 }}>and reported</span>}</td>
                <td className="num">{h.points}</td></tr>))}</tbody>
          </table></div>
          <p className="cs-sub" style={{ marginBottom: 0 }}>The score is the weighted average of the last six, the newest counting most. Reporting an e-mail takes 40 points off.</p>
        </Dialog>)}
    </div>
  );
}
