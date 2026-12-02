/** Cost tab: month-to-date / forecast / last month by account × category, biggest mover, idle spend, the cost delta
    report (periods, compare-by, filter, "why", export, schedule), CLOUD-COST-SPIKE thresholds, the 12-month trend
    with forecast and the month-over-month delta bars that open that month's report. */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend, Cell, ReferenceLine } from "recharts";
import { LuDownload, LuCalendarClock, LuLayoutDashboard } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, errText, Kpi, Pill, Empty, PALETTE } from "./CloudMonParts";
import { fmtMoney } from "./cloudmonFormat";
import AddToDashboard from "./AddToDashboard";

const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };

function Thresholds({ onClose }) {
  const [t, setT] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  useEffect(() => { api.get("/cloudmon/costs/thresholds", Q).then((r) => setT(r.data?.data)).catch((e) => setErr(errText(e))); }, []);
  const save = async (e) => {
    e.preventDefault(); setErr(null);
    try { const r = await api.put("/cloudmon/costs/thresholds", { default_pct: Number(t.default_pct), default_amount: Number(t.default_amount), overrides: t.overrides }, Q); setT({ ...t, ...r.data?.data }); setMsg(r.data?.message); } catch (x) { setErr(errText(x)); }
  };
  if (!t) return <Drawer title="CLOUD-COST-SPIKE thresholds" onClose={onClose}>{err ? <div className="cs-msg cs-msg-err">{err}</div> : "…"}</Drawer>;
  const ov = t.overrides || [];
  const setOv = (i, k, v) => setT({ ...t, overrides: ov.map((o, j) => (j === i ? { ...o, [k]: v } : o)) });
  return (
    <Drawer title="CLOUD-COST-SPIKE thresholds" onClose={onClose} footer={false}>
      <form className="cm-form" onSubmit={save}>
        <p className="cm-note">Yesterday's cost of an account × service is compared with its 7-day average; the rule fires when both the Δ % and the Δ amount are exceeded. Overrides per account, service or tag win over the defaults.</p>
        <div className="cm-grid-2">
          <div className="cs-field"><label htmlFor="th-pct">Default Δ %</label><input id="th-pct" type="number" min="0" value={t.default_pct} onChange={(e) => setT({ ...t, default_pct: e.target.value })} /></div>
          <div className="cs-field"><label htmlFor="th-amt">Default Δ amount</label><input id="th-amt" type="number" min="0" value={t.default_amount} onChange={(e) => setT({ ...t, default_amount: e.target.value })} /></div>
        </div>
        {ov.map((o, i) => (
          <div className="cm-grid-4" key={i}>
            <select value={o.scope} onChange={(e) => setOv(i, "scope", e.target.value)} aria-label="Scope"><option value="account">account</option><option value="service">service</option><option value="tag">tag (k=v)</option></select>
            <input value={o.match} onChange={(e) => setOv(i, "match", e.target.value)} placeholder="match" aria-label="Match" />
            <input type="number" value={o.pct} onChange={(e) => setOv(i, "pct", e.target.value)} placeholder="Δ %" aria-label="Delta percent" />
            <div className="cm-actions"><input type="number" value={o.amount} onChange={(e) => setOv(i, "amount", e.target.value)} placeholder="Δ amount" aria-label="Delta amount" /><button type="button" className="cs-btn" onClick={() => setT({ ...t, overrides: ov.filter((_, j) => j !== i) })}>×</button></div>
          </div>))}
        <div><button type="button" className="cs-btn" onClick={() => setT({ ...t, overrides: [...ov, { scope: "service", match: "", pct: t.default_pct, amount: 0 }] })}>+ Override</button></div>
        {err && <div className="cs-msg cs-msg-err">{err}</div>}{msg && <div className="cs-msg cs-msg-ok">{msg}</div>}
        <div className="cm-actions"><button type="submit" className="cs-btn cs-btn-primary">Save</button><button type="button" className="cs-btn" onClick={onClose}>Cancel</button></div>
      </form>
    </Drawer>
  );
}

export default function CostTab({ accounts, openResource, canManage }) {
  const [sum, setSum] = useState(null);
  const [period, setPeriod] = useState("month");
  const [by, setBy] = useState("service");
  const [only, setOnly] = useState("all");
  const [minAbs, setMinAbs] = useState(0);
  const [acct, setAcct] = useState("");               // v9.6.6: "" = all cloud accounts
  const [svc, setSvc] = useState("");                 // "" = all services
  const [svcList, setSvcList] = useState([]);
  const [delta, setDelta] = useState(null);
  const [trend, setTrend] = useState(null);
  const [err, setErr] = useState(null);
  const [thr, setThr] = useState(false);
  const [addPanel, setAddPanel] = useState(null);
  useEffect(() => {
    api.get("/cloudmon/costs/summary", Q).then((r) => setSum(r.data?.data)).catch((e) => setErr(errText(e)));
    api.get("/cloudmon/costs/trend", Q).then((r) => setTrend(r.data?.data)).catch(() => {});
  }, []);
  useEffect(() => {
    api.get("/cloudmon/costs/services", { ...Q, params: { account: acct || undefined } }).then((r) => setSvcList(r.data?.data?.services || [])).catch(() => setSvcList([]));
  }, [acct]);
  const loadDelta = useCallback(() => {
    api.get("/cloudmon/costs/delta", { ...Q, params: { period, by, only, min_abs: minAbs || undefined, account: acct || undefined, service: svc || undefined } })
      .then((r) => setDelta(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [period, by, only, minAbs, acct, svc]);
  const exportQs = `period=${encodeURIComponent(period)}&by=${encodeURIComponent(by)}${acct ? `&account=${acct}` : ""}${svc ? `&service=${encodeURIComponent(svc)}` : ""}`;
  const scheduleTo = `/app/policies?tab=reports&new=cloud_cost&by=${encodeURIComponent(by)}&cadence=${period === "1d" ? "daily" : period === "7d" ? "weekly" : "monthly"}`
    + `${acct ? `&account=${acct}` : ""}${svc ? `&services=${encodeURIComponent(svc)}` : ""}`;
  useEffect(() => { loadDelta(); }, [loadDelta]);
  const cur = sum?.currency;
  const m = (v) => fmtMoney(v, cur);
  if (sum && !sum.has_data) {
    return (
      <>
        <Empty>No cost data yet. {accounts.length ? "The cost feed runs once a day after the first sync (OCI Usage API, AWS Cost Explorer, Azure Cost Management, Linode invoices)." : "Connect a cloud account first."}</Empty>
        {sum.no_cost?.map((n) => <div key={n.account} className="cm-explain"><b>{n.account}</b>: {n.why}</div>)}
      </>
    );
  }
  const groups = trend ? Object.keys(trend.series) : [];
  const trendRows = trend ? [...trend.months.map((mo, i) => { const r = { month: mo }; groups.forEach((g) => { r[g] = trend.series[g][i]; }); return r; }),
    ...trend.forecast_months.map((mo, i) => { const r = { month: mo, forecast: true }; groups.forEach((g) => { r[`${g}__f`] = trend.forecast[g]?.[i] ?? null; }); return r; })] : [];
  return (
    <>
      <div className="cm-kpis" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))" }}>
        <Kpi title="Month to date, all accounts" value={m(sum?.total_mtd)} sub={sum ? `forecast ${m(sum.forecast)} · last month ${m(sum.total_last)}${sum.delta_pct != null ? ` (${sum.delta_pct > 0 ? "+" : ""}${sum.delta_pct}%)` : ""}` : ""} />
        <Kpi title="Biggest mover" value={sum?.biggest_mover ? sum.biggest_mover.service : "—"} sub={sum?.biggest_mover ? `${sum.biggest_mover.account} · ${sum.biggest_mover.delta_pct > 0 ? "+" : ""}${sum.biggest_mover.delta_pct}% vs last month (${m(sum.biggest_mover.delta)})${Math.abs(sum.biggest_mover.delta_pct) >= 30 ? " → CLOUD-COST-SPIKE" : ""}` : "needs last month's data"} tone={sum?.biggest_mover?.delta_pct >= 30 ? "warning" : undefined} />
        <Kpi title="Idle spend" value={sum?.idle ? m(sum.idle.cost_mtd) : "—"} sub={sum?.idle ? `${sum.idle.stopped_with_volumes.length} stopped instance(s) with volumes · ${sum.idle.unattached_volumes.length} unattached volume(s) · ${sum.idle.low_cpu.length} under 5% CPU` : ""} />
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {sum && (
        <div className="cs-card"><div className="cm-card-title"><h2 style={{ margin: 0 }}>By account and service — month to date</h2>
          <button type="button" className="cs-btn" onClick={() => setAddPanel({ title: "Daily cost by service", type: "bars", query: { source: "cloud_cost", metric: "amount", agg: "sum", group_by: ["service"], limit: 6 }, options: { unit: "currency", stack: true } })}><LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button></div>
          <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Account</th>{sum.categories.map((c) => <th key={c} className="cm-num">{c}</th>)}<th className="cm-num">Total</th><th className="cm-num">Forecast</th><th className="cm-num">Last month</th></tr></thead>
            <tbody>{sum.accounts.map((a) => (
              <tr key={a.account_id}><td>{a.account}</td>{sum.categories.map((c) => <td key={c} className="cm-num">{a.mtd[c] != null ? m(a.mtd[c]) : "—"}</td>)}<td className="cm-num"><b>{m(a.total_mtd)}</b></td><td className="cm-num">{m(a.forecast)}</td><td className="cm-num">{m(a.total_last)}</td></tr>))}
              {sum.no_cost.map((n) => <tr key={n.account}><td>{n.account}</td><td colSpan={sum.categories.length + 3} className="cm-muted wrap">{n.why}</td></tr>)}
            </tbody></table></div>
          {sum.idle && (sum.idle.unattached_volumes.length > 0 || sum.idle.stopped_with_volumes.length > 0 || sum.idle.low_cpu.length > 0) && (
            <p className="cm-note">Idle: {[
              ...sum.idle.stopped_with_volumes.map((r) => <button type="button" key={`s${r.id}`} className="cm-link" onClick={() => openResource(r.id)}>{r.name} (stopped, volumes attached)</button>),
              ...sum.idle.unattached_volumes.map((r) => <button type="button" key={`u${r.id}`} className="cm-link" onClick={() => openResource(r.id)}>{r.name}{r.size_gb ? ` ${r.size_gb} GB` : ""} (unattached volume)</button>),
              ...sum.idle.low_cpu.map((r) => <button type="button" key={`l${r.id}`} className="cm-link" onClick={() => openResource(r.id)}>{r.name} (under 5% CPU for {r.days} d)</button>),
            ].reduce((acc, x) => (acc.length ? [...acc, " · ", x] : [x]), [])}</p>)}
        </div>
      )}
      <div className="cs-card">
        <div className="cm-toolbar"><h2 style={{ margin: 0 }}>Cost delta report</h2>
          <span className="cm-right">
            <select value={acct} onChange={(e) => { setAcct(e.target.value); setSvc(""); }} aria-label="Cloud account"><option value="">All cloud accounts</option>{accounts.map((a) => <option key={a.id} value={String(a.id)}>{a.name}</option>)}</select>
            <select value={svc} onChange={(e) => setSvc(e.target.value)} aria-label="Service"><option value="">All services</option>{svcList.map((x) => <option key={x.service} value={x.service}>{x.service}</option>)}</select>
            <select value={period.startsWith("month:") ? "month" : period} onChange={(e) => setPeriod(e.target.value)} aria-label="Periods"><option value="1d">Yesterday vs the day before</option><option value="month">This month vs last month</option><option value="7d">Last 7 days vs previous 7 days</option><option value="quarter">This quarter vs last quarter</option></select>
            <select value={by} onChange={(e) => setBy(e.target.value)} aria-label="Compare by"><option value="service">Compare by: service</option><option value="account">account</option><option value="region">region</option><option value="tag:env">tag env</option><option value="tag:team">tag team</option><option value="tag:app">tag app</option><option value="resource">resource</option></select>
            <select value={only} onChange={(e) => setOnly(e.target.value)} aria-label="Show"><option value="all">Show: all</option><option value="increases">only increases</option><option value="new_removed">only new / removed</option></select>
            <input type="number" min="0" value={minAbs} onChange={(e) => setMinAbs(Number(e.target.value))} aria-label="Minimum change" placeholder="min Δ" style={{ width: 90 }} />
            <Link className="cs-btn" to={scheduleTo} title="Daily / weekly / monthly PDF by e-mail, with the account and service chosen here"><LuCalendarClock aria-hidden="true" /> Schedule report</Link>
            <a className="cs-btn" href={`/api/v1/cloudmon/costs/export.csv?${exportQs}`} download><LuDownload aria-hidden="true" /> CSV</a>
            <a className="cs-btn" href={`/api/v1/cloudmon/costs/export.pdf?${exportQs}`} download><LuDownload aria-hidden="true" /> PDF</a>
            {canManage && <button type="button" className="cs-btn" onClick={() => setThr(true)}>CLOUD-COST-SPIKE thresholds</button>}
          </span></div>
        {period.startsWith("month:") && <div className="cm-note">Showing {period.slice(6)} vs the month before — <button type="button" className="cm-link" onClick={() => setPeriod("month")}>back to this month</button>.</div>}
        {delta && (
          <>
            <div className="cm-kpis" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))" }}>
              <Kpi title="Total delta" value={m(delta.totals.delta)} sub={`${m(delta.totals.previous)} → ${m(delta.totals.current)} (normalised) · ${delta.totals.delta_pct != null ? `${delta.totals.delta_pct > 0 ? "+" : ""}${delta.totals.delta_pct}%` : "—"}`} tone={delta.totals.delta > 0 ? "warning" : "success"} />
              <Kpi title="Increases" value={`+${m(delta.totals.increases)}`} sub={`${delta.totals.increases_n} lines`} tone="danger" />
              <Kpi title="Decreases" value={m(delta.totals.decreases)} sub={`${delta.totals.decreases_n} lines · ${delta.totals.removed} removed`} tone="success" />
              <Kpi title="New since last period" value={delta.totals.new} sub={`${m(delta.totals.new_amount)}`} />
            </div>
            {!delta.lines.length ? <Empty>No lines for these periods (needs cost rows in both).</Empty> : (
              <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
                <thead><tr><th>{by.startsWith("tag") ? "Tag" : by[0].toUpperCase() + by.slice(1)}</th><th>Account</th><th className="cm-num">Last period</th><th className="cm-num">This period</th><th className="cm-num">Δ</th><th className="cm-num">Δ %</th><th>Why (from inventory, audit and usage)</th></tr></thead>
                <tbody>{delta.lines.slice(0, 100).map((l, i) => (
                  <tr key={i}><td>{l.resource_row_id ? <button type="button" className="cm-link" onClick={() => openResource(l.resource_row_id)}>{l.resource_name || l.key}</button> : <b>{l.key}</b>}{l.service && by === "resource" ? <span className="cm-muted"> · {l.service}</span> : null}</td>
                    <td>{l.account || "—"}</td><td className="cm-num">{l.status === "new" ? "—" : m(l.previous)}</td><td className="cm-num">{l.status === "removed" ? "—" : m(l.current)}</td>
                    <td className={`cm-num ${l.delta > 0 ? "cm-delta-up" : l.delta < 0 ? "cm-delta-down" : ""}`}>{l.delta > 0 ? "+" : ""}{m(l.delta)}</td>
                    <td className={`cm-num ${l.delta > 0 ? "cm-delta-up" : l.delta < 0 ? "cm-delta-down" : ""}`}>{l.status === "new" ? <Pill tone="info">new</Pill> : l.status === "removed" ? <Pill tone="muted">removed</Pill> : l.delta_pct != null ? `${l.delta_pct > 0 ? "+" : ""}${l.delta_pct}%` : "—"}</td>
                    <td className="wrap">{l.why}</td></tr>))}</tbody></table></div>)}
            <p className="cm-note">Partial periods are normalised ({delta.normalised.current_factor}× for the current period) so the comparison is fair; the raw figures are in the export. Thresholds behind <b>CLOUD-COST-SPIKE</b> (per account, service or tag: Δ % and Δ amount) are set here; the report can be scheduled under Policies → Scheduled reports.</p>
          </>
        )}
      </div>
      {trend?.has_data && (
        <div className="cm-grid-2">
          <div className="cs-card"><h2>Cost trend — 12 months by account, with forecast</h2>
            <ResponsiveContainer width="100%" height={240}><BarChart data={trendRows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} /><XAxis dataKey="month" tick={{ fontSize: 11, fill: "var(--muted)" }} /><YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtMoney(v, trend.currency)} width={70} />
              <Tooltip contentStyle={TIP} formatter={(v, n) => [fmtMoney(v, trend.currency), String(n).replace("__f", " (forecast)")]} /><Legend wrapperStyle={{ fontSize: 11 }} />
              {groups.map((g, i) => <Bar key={g} dataKey={g} stackId="a" fill={PALETTE[i % PALETTE.length]} isAnimationActive={false} />)}
              {groups.map((g, i) => <Bar key={`${g}__f`} dataKey={`${g}__f`} name={`${g} (forecast)`} stackId="a" fill={PALETTE[i % PALETTE.length]} fillOpacity={0.35} isAnimationActive={false} legendType="none" />)}
            </BarChart></ResponsiveContainer>
            <div className="cm-note">Lighter bars = forecast (linear fit; the current month normalised to a full month). Growth {trend.growth_pct_per_month != null ? `${trend.growth_pct_per_month > 0 ? "+" : ""}${trend.growth_pct_per_month}% / month` : "—"}.</div></div>
          <div className="cs-card"><h2>Month-over-month delta, last 12 months</h2>
            <ResponsiveContainer width="100%" height={240}><BarChart data={trend.deltas} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} /><XAxis dataKey="month" tick={{ fontSize: 11, fill: "var(--muted)" }} /><YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtMoney(v, trend.currency)} width={70} />
              <Tooltip contentStyle={TIP} formatter={(v) => [fmtMoney(v, trend.currency), "Δ vs previous month"]} /><ReferenceLine y={0} stroke="var(--border-strong)" />
              <Bar dataKey="delta" isAnimationActive={false} className="cm-bar-btn" onClick={(d) => d?.month && setPeriod(`month:${d.month}`)}>{trend.deltas.map((d, i) => <Cell key={i} fill={(d.delta || 0) >= 0 ? "var(--danger)" : "var(--success)"} cursor="pointer" />)}</Bar>
            </BarChart></ResponsiveContainer>
            <div className="cm-note">Each bar is one month's change versus the previous month; click a bar to open that month's delta report. Red = increase, green = decrease.</div></div>
        </div>
      )}
      {thr && <Thresholds onClose={() => setThr(false)} />}
      {addPanel && <AddToDashboard panel={addPanel} onClose={() => setAddPanel(null)} />}
    </>
  );
}
