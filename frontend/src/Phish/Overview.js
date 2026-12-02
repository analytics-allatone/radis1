import React, { useCallback, useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { downloadFile } from "../Console/scheduleFormat";
import { Delta, Level, Msg, SafeNote, Score, StatusChip } from "./bits";
import { errText, fmtWhen, overview, programs as loadPrograms, reports as loadReports } from "./phishApi";
import Readiness from "./Readiness";

/* v9.23.0 - The management dashboard. One score for the organisation, how it moved, who and which departments
   carry the risk, and what is planned next. Every number comes from e-mails RADIS really sent. */
const short = (s, n = 16) => (s && s.length > n ? `${s.slice(0, n - 1)}…` : s || "");

export default function Overview({ onGo, canEdit }) {
  const [d, setD] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState("");
  const load = useCallback(() => Promise.all([loadReports(), overview(), loadPrograms().catch(() => ({ programs: [] }))])
    .then(([r, o, p]) => { setD({ r: r || {}, o: o || {}, p: (p && p.programs) || [] }); setMsg(null); })
    .catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  const exportAs = async (format) => {
    setBusy(format); setMsg(null);
    try { await downloadFile("/phish/reports/export", `radis-phishing-report.${format}`, { format }); }
    catch (e) { setMsg({ err: errText(e, "The report could not be downloaded.") }); }
    setBusy("");
  };
  if (!d) return <div className="ph-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;

  const s = d.r.summary || {};
  const dist = s.distribution || { high: 0, medium: 0, low: 0 };
  const people = s.people || 0;
  const trend = (d.r.trend || []).slice(-10).map((t) => ({ ...t, label: short(t.name) }));
  const depts = (d.r.departments || []).slice(0, 6);
  const top = (d.r.top_people || []).filter((p) => p.score > 0).slice(0, 5);
  const campaigns = d.o.campaigns || d.o.recent || [];
  const scheduled = campaigns.filter((c) => c.status === "scheduled" && c.start_at).sort((a, b) => (a.start_at < b.start_at ? -1 : 1));
  const progs = d.p.filter((p) => p.enabled);
  const none = people === 0;

  return (
    <div className="ph-pane">
      <div className="ph-row">
        <h2 style={{ margin: 0 }}>Security awareness at a glance</h2>
        <div className="ph-toolbar ph-push">
          <button type="button" className="cs-btn ra-btn-sm" disabled={none || !!busy} onClick={() => exportAs("pdf")}>{busy === "pdf" ? "Preparing…" : "Executive report (PDF)"}</button>
          <button type="button" className="cs-btn ra-btn-sm" disabled={none || !!busy} onClick={() => exportAs("xlsx")}>{busy === "xlsx" ? "Preparing…" : "Excel"}</button>
          {canEdit && <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" onClick={() => onGo("campaigns")}>New campaign</button>}
        </div>
      </div>
      <Msg m={msg} />
      <Readiness onGo={onGo} onlyWhenMissing />

      {none ? (
        <div className="cs-card"><h2>No results yet</h2>
          <p className="cs-sub" style={{ margin: 0 }}>The risk score, the trend and the department ranking appear here after the first campaign has been sent.
            Create an audience, then a campaign — the checklist above shows what is still missing.</p></div>
      ) : (
        <>
          <div className="ph-hero">
            <div className={`ph-orgscore ${s.level || ""}`} data-testid="phish-org-score">
              <div className="k">Organisation risk score</div>
              <div className="big"><b>{s.score}</b><span>of 100</span> <Level l={s.level} /></div>
              <div>
                <div className="ph-scale" aria-hidden="true"><span /><span /><span /><i style={{ left: `${Math.max(0, Math.min(100, s.score))}%` }} /></div>
                <div className="ph-scale-lab"><span>0 · low</span><span>20 · medium</span><span>50 · high</span><span>100</span></div>
              </div>
              <div className="cs-sub">Average of {people} people across {s.campaigns} campaign{s.campaigns === 1 ? "" : "s"}. Lower is better.</div>
            </div>
            <div className="ph-kpis tight">
              <div className="ph-kpi"><div className="k">Click rate</div><div className="v">{s.click_rate}%</div>
                <Delta v={s.click_rate_change} unit=" pts" /><div className="s">last campaign vs the one before</div></div>
              <div className="ph-kpi"><div className="k">Would submit a password</div><div className="v bad">{s.submit_rate}%</div>
                <div className="s">pressed Sign in on the practice page</div></div>
              <div className="ph-kpi"><div className="k">Reported as phishing</div><div className="v good">{s.report_rate}%</div>
                <Delta v={s.report_rate_change} unit=" pts" goodWhenDown={false} /><div className="s">{s.reporters} people reported at least once</div></div>
              <div className="ph-kpi"><div className="k">Repeat clickers</div><div className="v">{s.repeat_clickers}</div>
                <div className="s">clicked in two or more simulations</div></div>
            </div>
          </div>

          <div className="ph-cols">
            <div className="cs-card"><h2>Trend across campaigns</h2>
              <div style={{ width: "100%", height: 230 }}>
                <ResponsiveContainer>
                  <LineChart data={trend} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                    <CartesianGrid vertical={false} stroke="var(--border)" />
                    <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted)" }} tickLine={false} axisLine={false} interval="preserveStartEnd" />
                    <YAxis unit="%" tick={{ fontSize: 11, fill: "var(--muted)" }} tickLine={false} axisLine={false} />
                    <Tooltip labelFormatter={(_, pl) => (pl && pl[0] ? pl[0].payload.name : "")}
                      formatter={(v, k) => [`${v}%`, { click_rate: "Clicked", submit_rate: "Would submit", report_rate: "Reported" }[k] || k]}
                      contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 8, color: "var(--text)" }} />
                    <Line type="monotone" dataKey="click_rate" stroke="var(--warning)" strokeWidth={2.5} dot={{ r: 3 }} isAnimationActive={false} />
                    <Line type="monotone" dataKey="submit_rate" stroke="var(--danger)" strokeWidth={2.5} strokeDasharray="6 4" dot={{ r: 3 }} isAnimationActive={false} />
                    <Line type="monotone" dataKey="report_rate" stroke="var(--success)" strokeWidth={2.5} strokeDasharray="2 4" dot={{ r: 3 }} isAnimationActive={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
              <div className="ph-legend"><span><i style={{ borderColor: "var(--warning)" }} /> Clicked</span>
                <span><i className="dash" style={{ borderColor: "var(--danger)" }} /> Would submit</span>
                <span><i className="dot" style={{ borderColor: "var(--success)" }} /> Reported</span>
                {trend.length < 2 && <span>One campaign so far — the trend starts with the second.</span>}</div>
            </div>
            <div className="cs-card"><h2>People by risk level</h2>
              <div className="ph-dist" role="img" aria-label={`${dist.high} high, ${dist.medium} medium, ${dist.low} low risk`}>
                {["high", "medium", "low"].map((k) => (dist[k] ? <i key={k} className={k} style={{ width: `${(dist[k] / people) * 100}%` }} /> : null))}</div>
              <div className="ph-dist-rows">
                {[["high", "High risk", "score 50 or more"], ["medium", "Medium risk", "score 20 to 49"], ["low", "Low risk", "score below 20"]].map(([k, lab, hint]) => (
                  <div key={k}><span className={`ph-dot ${k}`} /> {lab} <span className="cs-sub">{hint}</span><b>{dist[k]}</b></div>))}
              </div>
              <button type="button" className="cs-btn ra-btn-sm" style={{ marginTop: 14 }} onClick={() => onGo("reports")}>Open the people report</button>
            </div>
          </div>

          <div className="ph-cols">
            <div className="cs-card"><div className="ph-row"><h2>Departments, riskiest first</h2></div>
              {depts.length === 0 ? <div className="cs-empty">No department data.</div> : (
                <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 460 }}>
                  <thead><tr><th>Department</th><th>Risk score</th><th className="num">People</th><th className="num">Clicked</th><th className="num">Reported</th></tr></thead>
                  <tbody>{depts.map((x) => (
                    <tr key={x.department}><td><b>{x.department}</b>{x.high > 0 && <div className="cs-sub">{x.high} high risk</div>}</td>
                      <td><Score score={x.score} level={x.level} /></td><td className="num">{x.people}</td>
                      <td className="num">{x.click_rate}%</td><td className="num">{x.report_rate}%</td></tr>))}</tbody>
                </table></div>)}
            </div>
            <div className="cs-card"><div className="ph-row"><h2>People to coach first</h2></div>
              {top.length === 0 ? <div className="cs-empty">Nobody has a risk score above 0.</div> : (
                <div className="ph-rank">{top.map((p) => (
                  <button type="button" key={p.email} onClick={() => onGo("reports")}>
                    <span className="who"><b>{p.name || p.email}</b><span>{p.department} · {p.clicked} click{p.clicked === 1 ? "" : "s"} in {p.simulations}</span></span>
                    <Score score={p.score} level={p.level} />
                  </button>))}</div>)}
            </div>
          </div>
        </>
      )}

      <div className="ph-cols">
        <div className="cs-card"><div className="ph-row"><h2>Recent campaigns</h2>
          <button type="button" className="cs-btn ra-btn-sm ph-push" onClick={() => onGo("campaigns")}>All campaigns</button></div>
          {campaigns.length === 0 ? <div className="cs-empty">No campaign yet.</div> : (
            <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 480 }}>
              <thead><tr><th>Campaign</th><th>Status</th><th className="num">Sent</th><th className="num">Clicked</th><th className="num">Reported</th></tr></thead>
              <tbody>{campaigns.slice(0, 6).map((c) => (
                <tr key={c.id} className="click" onClick={() => onGo("campaigns")}>
                  <td><b>{c.name}</b></td><td><StatusChip s={c.status} /></td>
                  <td className="num">{c.sent || 0}</td><td className="num">{c.click_rate}%</td><td className="num">{c.report_rate}%</td></tr>))}</tbody>
            </table></div>)}
        </div>
        <div className="cs-card"><div className="ph-row"><h2>Coming up</h2>
          <button type="button" className="cs-btn ra-btn-sm ph-push" onClick={() => onGo("programs")}>Programmes</button></div>
          {scheduled.length === 0 && progs.length === 0 ? <div className="cs-empty">Nothing is scheduled. Schedule a campaign, or set up a recurring programme.</div> : (
            <div className="ph-upnext">
              {scheduled.slice(0, 4).map((c) => <div key={`c${c.id}`}><time>{fmtWhen(c.start_at)}</time><b>{c.name}</b><span className="cs-sub">scheduled campaign</span></div>)}
              {progs.slice(0, 4).map((p) => <div key={`p${p.id}`}><time>{fmtWhen(p.next_run_at)}</time><b>{p.name}</b><span className="cs-sub">{p.every_label}</span></div>)}
            </div>)}
        </div>
      </div>

      <SafeNote>
        <b>Credential-safe by design.</b> When a user “logs in” on a simulated page, RADIS records only that a submission
        happened — the characters they typed are discarded in the browser and never sent, stored or logged.
      </SafeNote>
    </div>
  );
}
