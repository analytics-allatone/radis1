/** v9.8.0 - Network tab: bytes received and sent per cloud account (OCI tenancy, AWS account, Azure
    subscription, GCP project, Linode account): totals, average and peak rate, the Internet part (ingress /
    egress) where the account's flow logs give it, the chart over time and the instances that moved most. */
import React, { useEffect, useState } from "react";

import api from "../api/api";
import { Q, errText, Kpi, Empty, SeriesChart, PALETTE } from "./CloudMonParts";
import { fmtBytes, fmtNum, chartRows, PROVIDERS, fmtRate } from "./cloudmonFormat";

const RANGES = [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]];
const at = (iso) => (iso ? new Date(iso).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "");

function Share({ inB, outB, max }) {
  const w = (v) => `${max ? Math.max(v ? 1 : 0, Math.round((100 * v) / max)) : 0}%`;
  return (
    <div className="cm-net-bars" aria-hidden="true">
      <span className="cm-net-bar in" style={{ width: w(inB) }} /><span className="cm-net-bar out" style={{ width: w(outB) }} />
    </div>);
}

export default function NetworkTab({ accounts, openResource }) {
  const [range, setRange] = useState("24h");
  const [account, setAccount] = useState("");
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [open, setOpen] = useState(null);
  useEffect(() => {
    setErr(null);
    api.get("/cloudmon/network", { ...Q, params: { range, account: account || undefined } })
      .then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [range, account]);
  const rows = d?.accounts || [];
  const t = d?.totals;
  const max = Math.max(0, ...rows.map((r) => Math.max(r.in_bytes, r.out_bytes)));
  const chart = d ? chartRows(d.series.buckets, { in: d.series.in, out: d.series.out }) : [];
  const extKnown = t && t.external_accounts > 0;
  return (
    <>
      <div className="cm-toolbar">
        <select value={range} onChange={(e) => setRange(e.target.value)} aria-label="Range">{RANGES.map(([k, l]) => <option key={k} value={k}>Range: {l}</option>)}</select>
        <select value={account} onChange={(e) => setAccount(e.target.value)} aria-label="Account"><option value="">All accounts / tenancies</option>
          {accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
        <span className="cm-muted">Bytes through the network interfaces of all instances of an account, from the provider's own metrics.</span>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {d && !d.has_data && <Empty>{accounts.length ? "No network metric is stored for this range yet. Instance metrics arrive with the collector's next passes (every 5 minutes); an account needs the metrics feed switched on." : "Connect a cloud account first."}</Empty>}
      {t && d.has_data && (
        <div className="cm-kpis">
          <Kpi title="Received (in)" value={fmtBytes(t.in_bytes)} sub={`all instances, ${t.accounts} account${t.accounts === 1 ? "" : "s"}`} />
          <Kpi title="Sent (out)" value={fmtBytes(t.out_bytes)} sub="all instances" />
          <Kpi title="From the Internet (ingress)" value={extKnown ? fmtBytes(t.external_in_bytes) : "—"}
            sub={extKnown ? `${t.external_accounts} of ${t.accounts} account${t.accounts === 1 ? "" : "s"} report it` : "needs flow logs on the account"} />
          <Kpi title="To the Internet (egress)" value={extKnown ? fmtBytes(t.external_out_bytes) : "—"}
            sub={extKnown ? "the traffic providers bill for" : "needs flow logs on the account"} />
        </div>)}
      {d && d.has_data && (<>
        <div className="cs-card"><h2>Network use over time — received and sent{account ? "" : ", all accounts"}</h2>
          <SeriesChart rows={chart} series={[{ key: "in", label: "received (in)", color: PALETTE[0], unit: "bytes" }, { key: "out", label: "sent (out)", color: "#d97706", unit: "bytes" }]} unit="bytes" height={220} />
          <p className="cm-muted">Each point is the bytes of one {d.step_seconds >= 86400 ? "day" : `${d.step_seconds / 3600}-hour`} bucket.</p></div>
        <div className="cs-card">
          <h2>Per account / tenancy</h2>
          <div className="cs-table-wrap">
            <table className="cs-table cm-net-table">
              <thead><tr><th scope="col">Account</th><th scope="col" className="cm-num">Received</th><th scope="col" className="cm-num">Sent</th><th scope="col">Share</th>
                <th scope="col" className="cm-num">Average rate</th><th scope="col" className="cm-num">Peak rate</th>
                <th scope="col" className="cm-num">Internet in</th><th scope="col" className="cm-num">Internet out</th><th scope="col" className="cm-num">Load balancers</th><th scope="col" aria-label="Details" /></tr></thead>
              <tbody>{rows.map((r) => (
                <React.Fragment key={r.account_id}>
                  <tr data-testid={`net-row-${r.account_id}`}>
                    <th scope="row">{r.name}<div className="cm-muted">{PROVIDERS[r.provider] || r.provider_label} · {r.has_data ? `${fmtNum(r.instances)} instance${r.instances === 1 ? "" : "s"}` : "no network metric stored"}</div></th>
                    <td className="cm-num">{r.has_data ? fmtBytes(r.in_bytes) : "—"}</td><td className="cm-num">{r.has_data ? fmtBytes(r.out_bytes) : "—"}</td>
                    <td className="cm-net-share"><Share inB={r.in_bytes} outB={r.out_bytes} max={max} /></td>
                    <td className="cm-num">{r.has_data ? <>{fmtRate(r.avg_in_bps)} in<br />{fmtRate(r.avg_out_bps)} out</> : "—"}</td>
                    <td className="cm-num">{r.has_data ? <>{fmtRate(r.peak_in_bps)} in<div className="cm-muted">{at(r.peak_in_at)}</div>{fmtRate(r.peak_out_bps)} out<div className="cm-muted">{at(r.peak_out_at)}</div></> : "—"}</td>
                    <td className="cm-num">{r.external.source === "none" ? <span className="cm-muted" title={r.external.note}>not known</span> : fmtBytes(r.external.in_bytes)}</td>
                    <td className="cm-num">{r.external.source === "none" ? <span className="cm-muted" title={r.external.note}>not known</span> : fmtBytes(r.external.out_bytes)}</td>
                    <td className="cm-num">{r.lb_bytes ? fmtBytes(r.lb_bytes) : "—"}</td>
                    <td><button type="button" className="cs-btn" aria-expanded={open === r.account_id} onClick={() => setOpen(open === r.account_id ? null : r.account_id)}>{open === r.account_id ? "Hide" : "Details"}</button></td>
                  </tr>
                  {open === r.account_id && (
                    <tr className="cm-net-detail"><td colSpan={10}>
                      <p className="cm-muted"><b>Internet part:</b> {r.external.source === "flow_logs" ? "from flow logs" : r.external.source === "public_interface" ? "from the public interface counters" : "not known"} — {r.external.note}</p>
                      {(r.top || []).length ? (
                        <table className="cs-table">
                          <caption className="cm-muted">Instances that moved most</caption>
                          <thead><tr><th scope="col">Instance</th><th scope="col" className="cm-num">Received</th><th scope="col" className="cm-num">Sent</th></tr></thead>
                          <tbody>{r.top.map((x) => (
                            <tr key={x.resource_id}><th scope="row">{x.id && openResource
                              ? <button type="button" className="cm-link" onClick={() => openResource(x.id)}>{x.name}</button> : x.name}</th>
                              <td className="cm-num">{fmtBytes(x.in_bytes)}</td><td className="cm-num">{fmtBytes(x.out_bytes)}</td></tr>))}</tbody>
                        </table>) : <p className="cm-muted">No instance of this account has a stored network metric in this range.</p>}
                    </td></tr>)}
                </React.Fragment>))}</tbody>
            </table>
          </div>
          <p className="cm-muted">Received / sent = everything through the instances' network interfaces, including traffic between your own machines.
            The Internet columns are filled where it can be told apart: from the account's flow logs (accepted flows between a public and a private
            address), and for Linode from the public interface counters. Rates are bits per second; the peak is the busiest bucket.</p>
        </div>
      </>)}
    </>
  );
}
