import React, { useCallback, useEffect, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { LuX, LuGlobe, LuShieldBan, LuShieldCheck, LuArrowLeft } from "react-icons/lu";

import api from "../api/api";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, directionLabel, resetTargetsCache } from "../Response/BlockOptions";
import SoftwareBlockDialog from "../Response/SoftwareBlockDialog";
import { when } from "../Response/Enforcement";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import { PortLink, PortList } from "../Response/EntityLink";   // v9.3 ports → port drill-down

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

/** Country name for an ISO code when the browser knows it. */
export function countryName(cc) {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(cc) || cc;
  } catch { return cc; }
}

/**
 * CountryDrillDown — everything XDR saw for one country: connections in/out,
 * timeline, agents, processes (→ process drill-down / Block software), remote
 * IPs (→ IP drill-down) with their block state, ports, and Block country:
 * the IPs seen for it go on the blocklist with a direction and scope (the
 * endpoint agents drop them), optionally plus a WAF geo-block.
 */
export default function CountryDrillDown({ cc, minutes = 60, onClose, onPivot, onBack }) {
  const [win, setWin] = useState(minutes);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [mode, setMode] = useState(null);           // null | "block" | "unblock"
  const [opts, setOpts] = useState(DEFAULT_BLOCK);
  const [waf, setWaf] = useState(false);
  const [busy, setBusy] = useState(false);
  const [swFor, setSwFor] = useState(null);

  const load = useCallback(() => {
    setErr(null);
    api.get(`/xdr/country/${encodeURIComponent(cc)}`, { params: { minutes: win }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [cc, win]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape" && !swFor) onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, swFor]);

  const act = async (what) => {
    setBusy(true); setErr(null);
    try {
      const r = what === "block"
        ? await api.post(`/xdr/country/${cc}/block`, { ...blockBody(opts), minutes: win, waf_geo_block: waf }, { skipGlobalLoader: true })
        : await api.post(`/xdr/country/${cc}/unblock`, {}, { skipGlobalLoader: true });
      setMsg(r.data?.message); setMode(null); resetTargetsCache(); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const t = d?.totals;
  const cb = d?.blocked?.country_block;
  const canUnblock = cb?.active || (d?.blocked?.waf_geo_block_sites || []).length > 0;
  const chart = (d?.timeline || []).map((x) => ({ ...x, label: new Date(x.t).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" }) }));
  const unknown = cc === "??";

  return (
    <div className="ipd-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className="ipd" role="dialog" aria-label={`Country ${cc}`}>
        <header className="ipd-head">
          <div className="ipd-id">
            {onBack ? <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
              : <LuGlobe aria-hidden="true" />}
            <div>
              <strong className="ipd-ip">{unknown ? "Unlocated" : `${countryName(cc)} (${cc})`}</strong>
              <span className="ipd-sub">
                <select value={win} onChange={(e) => setWin(Number(e.target.value))} aria-label="Window" className="cdd-win">
                  <option value={15}>15 min</option><option value={60}>1 h</option><option value={360}>6 h</option><option value={1440}>24 h</option>
                </select>
                {cb?.active ? ` · blocked ${directionLabel(cb.direction)} on ${cb.scope_label} (${cb.ips} IPs)` : ""}
                {(d?.blocked?.waf_geo_block_sites || []).length ? ` · WAF geo-block on ${d.blocked.waf_geo_block_sites.length} site(s)` : ""}
              </span>
            </div>
          </div>
          <div className="ipd-actions">
            {!unknown && canUnblock && (
              <button type="button" className="ipd-btn ipd-btn-ok" onClick={() => setMode("unblock")} disabled={busy}>
                <LuShieldCheck aria-hidden="true" /> Unblock</button>
            )}
            {!unknown && (
              <button type="button" className="ipd-btn ipd-btn-danger" onClick={() => { setMode("block"); setOpts(DEFAULT_BLOCK); }} disabled={busy || !d}>
                <LuShieldBan aria-hidden="true" /> Block country</button>
            )}
            <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
          </div>
        </header>

        {mode === "block" && (
          <section className="bo-panel" aria-label="Block country">
            <h4>Block {countryName(cc)}</h4>
            <span className="bo-hint">Endpoints cannot block a whole country's address space. This blocks the
              {" "}<b>{t?.remote_ips || 0}</b> {cc} address(es) seen in this window ({win >= 60 ? `${win / 60} h` : `${win} min`})
              on the agents; addresses already blocked keep their own settings.</span>
            <BlockOptions value={opts} onChange={setOpts} idPrefix="cdd" />
            <label className="xdr-check"><input type="checkbox" checked={waf} onChange={(e) => setWaf(e.target.checked)} />
              Also geo-block {cc} on every protected WAF site (inbound web traffic, whole country)</label>
            <div className="bo-actions">
              <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !blockValid(opts) || (!t?.remote_ips && !waf)}
                onClick={() => act("block")}>{busy ? "Applying…" : "Apply block"}</button>
            </div>
          </section>
        )}
        {mode === "unblock" && (
          <section className="bo-panel" aria-label="Unblock country">
            <h4>Unblock {countryName(cc)}?</h4>
            <span className="bo-hint">Releases the addresses the country block added and removes {cc} from the WAF geo-block lists.
              Addresses you blocked individually stay blocked.</span>
            <div className="bo-actions">
              <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => act("unblock")}>Apply unblock</button>
            </div>
          </section>
        )}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">Collecting {cc}…</div>}

        {d && (
          <>
            <div className="cdd-kpis">
              <div><b className="xdr-in">{t.inbound}</b><span>inbound</span></div>
              <div><b className="xdr-out">{t.outbound}</b><span>outbound</span></div>
              <div><b className={t.denied ? "xdr-deny" : ""}>{t.denied}</b><span>denied</span></div>
              <div><b>{t.remote_ips}</b><span>remote IPs</span></div>
              <div><b>{fmtBytes(t.bytes)}</b><span>bytes</span></div>
            </div>
            {t.events === 0 && <div className="ipd-empty">No located connection to or from {cc} in this window. Endpoint agents
              (network collector) and firewall syslog feed this view.</div>}
            {chart.length > 0 && (
              <section className="ipd-sec">
                <h3>Timeline <span>per {d.bucket_minutes} min</span></h3>
                <ResponsiveContainer width="100%" height={150}>
                  <BarChart data={chart} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--muted)" }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: "var(--muted)" }} />
                    <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
                    <Bar dataKey="inbound" stackId="a" fill="#0ea5b7" />
                    <Bar dataKey="outbound" stackId="a" fill="#8b7cf6" />
                  </BarChart>
                </ResponsiveContainer>
              </section>
            )}

            {d.remote_ips.length > 0 && (
              <section className="ipd-sec">
                <h3>Remote IPs <span>{d.remote_ips.length}</span></h3>
                {d.remote_ips.map((i) => (
                  <div key={i.ip} className="ipd-row">
                    <span className="ipd-row-main">
                      {onPivot ? <button type="button" className="ip-link" onClick={() => onPivot({ type: "ip", ip: i.ip })}>{i.ip}</button> : i.ip}
                      {i.city ? <span className="ipd-sub"> · {i.city}</span> : null}
                      {i.ports.length ? <span className="ipd-sub"> · <PortList ports={i.ports} ip={i.ip} onPivot={onPivot} /></span> : null}
                      {i.agents.length ? <span className="ipd-sub"> · {i.agents.join(", ")}</span> : null}
                      {i.blocked && <span className="enf enf-blocked" title={i.blocked.scope_label}> blocked {directionLabel(i.blocked.direction)}
                        {i.blocked.dropped ? ` · ${i.blocked.dropped} dropped` : ""}</span>}
                    </span>
                    <span className="ipd-sub">in {i.inbound} · out {i.outbound}</span>
                  </div>
                ))}
              </section>
            )}

            {d.agents.length > 0 && (
              <section className="ipd-sec">
                <h3>Agents and firewalls <span>{d.agents.length}</span></h3>
                {d.agents.map((a) => (
                  <div key={`${a.name}-${a.source}`} className="ipd-row">
                    <span className="ipd-chip">{a.source}</span>
                    <span className="ipd-row-main">{a.name} <span className="ipd-sub">· {a.remote_ips} IP(s) · {fmtBytes(a.bytes)}</span></span>
                    <span className="ipd-sub">in {a.inbound} · out {a.outbound} · {when(a.last_seen)}</span>
                  </div>
                ))}
              </section>
            )}

            {d.processes.length > 0 && (
              <section className="ipd-sec">
                <h3>Processes <span>{d.processes.length}</span></h3>
                {d.processes.map((p) => (
                  <div key={`${p.agent_name}-${p.process_name}-${p.direction}`} className="ipd-row">
                    <span className={`ipd-chip ipd-chip-${p.direction === "inbound" ? "in" : "out"}`}>{p.direction}</span>
                    <span className="ipd-row-main">{p.agent_name} → {onPivot ? (
                      <button type="button" className="ipd-link" onClick={() => onPivot({ type: "process", agent_name: p.agent_name,
                        process_name: p.process_name })}>{p.process_name}</button>) : p.process_name}
                      <span className="ipd-sub"> · {p.count}× · ports <PortList ports={p.ports} onPivot={onPivot} /></span></span>
                    <button type="button" className="ipd-link" onClick={() => setSwFor(p)} title="Block this program">
                      <LuShieldBan aria-hidden="true" /> Block software</button>
                  </div>
                ))}
              </section>
            )}

            {d.ports.length > 0 && (
              <section className="ipd-sec">
                <h3>Ports</h3>
                <div className="ipd-fwv">{d.ports.map((p) => <span key={`${p.port}-${p.proto}`} className="ipd-chip">{p.proto || "?"}/<PortLink port={p.port} onPivot={onPivot} /> <b>{p.count}</b></span>)}</div>
              </section>
            )}

            {d.blocked.entries.length > 0 && (
              <section className="ipd-sec">
                <h3>Blocklist entries covering {cc} addresses</h3>
                {d.blocked.entries.map((e) => (
                  <div key={e.entry} className="ipd-row">
                    <span className="enf enf-blocked">{directionLabel(e.direction)}</span>
                    <span className="ipd-row-main">{e.entry} <span className="ipd-sub">· {e.scope_label} · {e.ips} IP(s)</span></span>
                    <span className="ipd-sub">{e.dropped} dropped · since {when(e.since)}</span>
                  </div>
                ))}
              </section>
            )}
          </>
        )}
      </aside>
      {swFor && (
        <SoftwareBlockDialog onClose={() => setSwFor(null)} onDone={(m) => setMsg(m)}
          initial={{ name: swFor.process_name, agent_name: swFor.agent_name, country: cc }} />
      )}
    </div>
  );
}
