/* Active Directory tab: domain overview KPIs, alerts, privileged groups with the diff since the last scan,
   domain controllers (agent, FSMO, replication, logons), logon chart, risky accounts, events with filters
   in the URL. Clicking a user / computer opens the drill-down (?user=). */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { Q, err, hhmm, n, Pill, Kpi, LogonChart, AlertsTable, Pager, SEV_PILL } from "./common";

const CATS = [["", "all categories"], ["account", "account"], ["group", "group"], ["kerberos", "kerberos"], ["object", "object"], ["policy", "policy"], ["dc", "dc"]];
const RISKY_LABEL = [["stale", "stale (> 90 d)"], ["pwd_never_expires", "password never expires"], ["admins_old_password", "admins with old passwords"],
  ["privileged_stale", "privileged and stale"], ["asrep_roastable", "no Kerberos pre-auth"], ["kerberoastable", "SPN on a user"], ["rc4_only", "RC4 only"],
  ["reversible", "reversible encryption"], ["unconstrained_delegation", "unconstrained delegation"], ["locked", "locked out"], ["computers_old_os", "computers on unsupported OS"]];
const FINDING_OF = { stale: "stale", pwd_never_expires: "pwd_never_expires", admins_old_password: "pwd_older_than_year", privileged_stale: "privileged_stale", asrep_roastable: "asrep_roastable",
  kerberoastable: "kerberoastable", rc4_only: "rc4_only", reversible: "reversible_encryption", unconstrained_delegation: "unconstrained_delegation", locked: "locked", computers_old_os: "unsupported_os" };

export function EmptyAd({ summary }) {
  return (
    <div className="cs-empty id-howto">
      <b>No Active Directory data yet.</b> To monitor the domain:
      <ol>
        <li>Install the RADIS-Agent (9.2.1 or newer) on <b>every domain controller</b>; the installer registers it as a service running as LOCAL SYSTEM,
          which reads the Security log and queries the directory without stored credentials.</li>
        <li>Enable the audit subcategories on the Default Domain Controllers Policy: Logon/Logoff, Account Logon (Kerberos authentication and service ticket
          operations, credential validation), Account Management, Policy Change, DS Access → <b>Directory Service Changes</b> (needed for GPO changes 5136/5137/5141).</li>
        <li>The agent sends the first directory snapshot two minutes after start and every 6 hours (or press <b>Scan now</b>). A member server with the RSAT
          ActiveDirectory module and <code>AD_MONITOR=1</code> in its .env can send the snapshot instead (events still come from the DCs).</li>
      </ol>
      {summary?.windows_agents ? <p className="cs-sub">{summary.windows_agents} Windows agent(s) are enrolled; none of them has reported as a domain controller yet.</p> : null}
    </div>
  );
}

function Dcs({ dcs }) {
  if (!dcs?.length) return <p className="cs-sub">No domain controller in the snapshot.</p>;
  const rep = (d) => {
    const r = d.replication || {};
    if (r.state === "fail") return <Pill cls="wo-bad">{r.failing} failing{r.dcdiag_failed?.length ? ` · dcdiag ${r.dcdiag_failed.join(", ")}` : ""}</Pill>;
    if (r.state === "lag") return <Pill cls="wo-warn">{r.behind_min} min behind</Pill>;
    if (r.state === "ok") return <Pill cls="wo-ok">ok</Pill>;
    return <span className="cs-sub">—</span>;
  };
  return (
    <div className="cs-table-wrap">
      <table className="cs-table">
        <thead><tr><th>DC</th><th>Agent</th><th>FSMO</th><th>Replication</th><th>Logons</th></tr></thead>
        <tbody>
          {dcs.map((d) => (
            <tr key={d.name}>
              <td><b>{(d.name || "").split(".")[0]}</b><div className="cs-sub">{d.site}{d.os ? ` · ${d.os}` : ""}{d.read_only ? " · RODC" : ""}{d.gc ? " · GC" : ""}</div></td>
              <td>{d.agent ? <Link to={`/app/agentDetailsCard?agent=${encodeURIComponent(d.agent.agent_name)}`}><Pill cls={d.agent.status === "active" || d.agent.status === "online" ? "wo-ok" : "wo-warn"}>{d.agent.status || "unknown"}</Pill></Link>
                : <Pill cls="wo-warn">no agent</Pill>}</td>
              <td>{(d.fsmo || []).join(", ") || "—"}</td>
              <td>{rep(d)}</td>
              <td>{d.logons != null ? n(d.logons) : "—"}</td>
            </tr>))}
        </tbody>
      </table>
    </div>
  );
}

function Events({ domain, hours, param, f, setF, openUser }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const { page, category, user, computer, event_id, q } = f;
  const load = useCallback(async () => {
    const qs = new URLSearchParams({ hours, page: page || 1, page_size: 50 });
    if (domain) qs.set("domain", domain);
    Object.entries({ category, user, computer, event_id, q }).forEach(([k, v]) => { if (v) qs.set(k, v); });
    try { const r = await api.get(`/identity/ad/events?${qs.toString()}${param}`, Q); setData(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [domain, hours, param, page, category, user, computer, event_id, q]);
  useEffect(() => { load(); }, [load]);
  return (
    <section className="cs-card" aria-labelledby="id-ev">
      <div className="cs-row"><h2 id="id-ev">Events</h2><span className="cs-sub">{data ? `${n(data.total)} in the window` : ""}</span></div>
      <div className="cs-filters">
        <select aria-label="Category" value={f.category} onChange={(e) => setF({ category: e.target.value, page: 1 })}>{CATS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        <input aria-label="User" placeholder="user" value={f.user} onChange={(e) => setF({ user: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="Computer" placeholder="DC" value={f.computer} onChange={(e) => setF({ computer: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="Event ID" placeholder="event id" className="id-narrow" value={f.event_id || ""} onChange={(e) => setF({ event_id: e.target.value ? Number(e.target.value) : 0, page: 1 }, { replace: true })} />
        <input aria-label="Search" placeholder="search" value={f.q} onChange={(e) => setF({ q: e.target.value, page: 1 }, { replace: true })} />
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /></button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {data && data.items.length === 0 && <p className="cs-sub">No AD event matches in this window.</p>}
      {data && data.items.length > 0 && (
        <div className="cs-table-wrap">
          <table className="cs-table id-events">
            <thead><tr><th>When</th><th>ID</th><th>What</th><th>Subject</th><th>Target</th><th>DC</th><th>Source</th></tr></thead>
            <tbody>
              {data.items.map((e) => (
                <tr key={e.id} className={e.severity === "critical" || e.severity === "high" ? "id-row-bad" : ""}>
                  <td className="wo-mono id-when">{hhmm(e.timestamp)}</td>
                  <td className="wo-mono">{e.event_id}</td>
                  <td><Pill cls={SEV_PILL[e.severity] || ""}>{e.category}</Pill> {e.description || e.action}
                    {e.outcome === "failure" && <span className="id-fail"> — {e.detail?.status_text || e.detail?.reason || "failure"}</span>}
                    {e.target_group && <div className="cs-sub">group {e.target_group}{e.privileged ? " (privileged)" : ""}</div>}
                    {e.detail?.gpo && <div className="cs-sub">GPO {e.detail.gpo_guid} · {e.detail.attribute} {e.detail.operation}</div>}
                    {e.detail?.dcsync && <div className="cs-sub">{(e.detail.replication_rights || []).join(", ")}</div>}</td>
                  <td>{e.subject_user ? <button type="button" className="id-link" onClick={() => openUser(e.subject_user)}>{e.subject_user}</button> : "—"}</td>
                  <td className="wo-wrap">{e.target_user ? <button type="button" className="id-link" onClick={() => openUser(e.target_user)}>{e.target_user}</button> : e.target_object || "—"}</td>
                  <td>{(e.computer || "").split(".")[0]}</td>
                  <td className="wo-mono">{e.source_ip || "—"}</td>
                </tr>))}
            </tbody>
          </table>
        </div>)}
      {data && <Pager total={data.total} page={data.page} pageSize={50} setPage={(p) => setF({ page: p })} />}
    </section>
  );
}

function RiskyList({ domain, finding, onClose, openUser }) {
  const [data, setData] = useState(null);
  useEffect(() => {
    let on = true;
    const kind = finding === "unsupported_os" ? "computer" : "user";
    api.get(`/identity/ad/objects?kind=${kind}&finding=${finding}&page_size=200${domain ? `&domain=${encodeURIComponent(domain)}` : ""}`, Q)
      .then((r) => { if (on) setData(r.data?.data); }).catch(() => { if (on) setData({ items: [] }); });
    return () => { on = false; };
  }, [domain, finding]);
  return (
    <div className="id-risky-list">
      <div className="cs-row"><b>{(RISKY_LABEL.find(([k]) => FINDING_OF[k] === finding) || [finding, finding])[1]}</b><button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      {!data && <p className="cs-sub">Loading…</p>}
      {data && data.items.length === 0 && <p className="cs-sub">None in the latest snapshot.</p>}
      {data && data.items.length > 0 && (
        <ul className="id-objlist">{data.items.map((o) => (
          <li key={o.id}><button type="button" className="id-link" onClick={() => openUser(o.name)}>{o.name}</button>
            <span className="cs-sub"> {o.findings.filter((x) => x !== finding).join(", ")}{o.attributes?.last_logon_days != null ? ` · last logon ${o.attributes.last_logon_days} d ago` : ""}{o.attributes?.os ? ` · ${o.attributes.os}` : ""}</span></li>))}</ul>)}
    </div>
  );
}

export default function AdTab({ ov, summary, domain, hours, param, f, setF, openUser, onBlockIp, onAction }) {
  const [risky, setRisky] = useState(null);
  if (!ov) return <p className="cs-sub">Loading…</p>;
  if (!ov.inventory && !(ov.events_by_category || []).length && !(ov.alerts || []).length) return <EmptyAd summary={summary} />;
  const k = ov.kpis || {};
  const r = ov.risky || {};
  const inv = ov.inventory;
  const s = inv?.summary || {};
  return (
    <>
      {!inv && <div className="cs-msg cs-msg-err" role="alert">Events arrive from the domain controllers but no directory snapshot yet — the agent sends one two minutes after start; press Scan now to force it.</div>}
      {inv && Object.keys(inv.errors || {}).length > 0 && (
        <div className="wo-note">Snapshot {hhmm(inv.taken_at)} from {inv.agent_name} ({inv.role}, {inv.source}) with errors: {Object.entries(inv.errors).map(([a, b]) => `${a}: ${String(b).slice(0, 120)}`).join(" · ")}</div>)}
      <div className="id-kpis">
        <Kpi title="Domain controllers" value={n(k.dcs)}>
          <Pill cls="wo-ok">{k.dcs_healthy || 0} healthy</Pill>{k.dcs_failing ? <> <Pill cls="wo-warn">{k.dcs_failing} replication {k.oldest_replication_hours ? `lag ${Math.round(k.oldest_replication_hours * 60)} min` : "problem"}</Pill></> : null}
          {k.dcs_without_agent ? <> <Pill cls="wo-warn">{k.dcs_without_agent} without agent</Pill></> : null}
        </Kpi>
        <Kpi title="Privileged accounts" value={n(k.privileged)}>
          {k.privileged_added ? <span className="id-bad">+{k.privileged_added} since last scan</span> : k.privileged_removed ? <span className="id-ok">−{k.privileged_removed} since last scan</span> : <span>no change since last scan</span>}
          {" · "}Domain Admins {n(k.domain_admins)} · Enterprise Admins {n(k.enterprise_admins)}
        </Kpi>
        <Kpi title={`Lockouts, ${hours} h`} value={n(k.lockouts)} tone={k.lockouts ? "warn" : ""}>
          {k.lockouts_top_user ? <>{k.lockouts_top_count} of them one user: <button type="button" className="id-link" onClick={() => openUser(k.lockouts_top_user)}>{k.lockouts_top_user}</button></> : "no account locked out"}
        </Kpi>
        <Kpi title="Risky accounts" value={n(r.total)} tone={r.total ? "warn" : ""}>
          {[["stale", r.stale], ["pwd_never_expires", r.pwd_never_expires], ["admins_old_password", r.admins_old_password]].filter(([, v]) => v).map(([key, v], i) => (
            <React.Fragment key={key}>{i ? " · " : ""}<button type="button" className="id-link" onClick={() => setRisky(FINDING_OF[key])}>{v} {RISKY_LABEL.find(([kk]) => kk === key)[1]}</button></React.Fragment>))}
          {!r.stale && !r.pwd_never_expires && !r.admins_old_password ? "none of the usual findings" : ""}
        </Kpi>
      </div>
      {risky && <RiskyList domain={ov.domain} finding={risky} onClose={() => setRisky(null)} openUser={openUser} />}
      <div className="id-grid2 id-wide">
        <section className="cs-card" aria-labelledby="id-al">
          <h2 id="id-al">Alerts</h2>
          <AlertsTable alerts={ov.alerts} empty="No AD alert in the window." actions={(a) => {
            const ip = (a.rule_id === "AD-PASSWORD-SPRAY" || a.rule_id === "AD-KERBEROS-PREAUTH-BURST") ? a.entity : null;
            const user = a.rule_id === "AD-BRUTE-FORCE" ? a.entity : a.rule_id === "AD-PRIV-GROUP-CHANGE" || a.rule_id === "AD-NEW-ADMIN" ? (a.entity || "").split(":").pop() : null;
            return (
              <div className="wo-actions">
                {ip && <button type="button" className="cs-btn" onClick={() => onBlockIp(ip)}>Block IP</button>}
                {user && <button type="button" className="cs-btn" onClick={() => openUser(user)}>Trace</button>}
                {a.rule_id === "AD-REPLICATION-FAIL" && <a className="cs-btn" href="#id-dcs">Open DC</a>}
                {a.rule_id === "AD-GPO-CHANGE" && <button type="button" className="cs-btn" onClick={() => setF({ category: "object", q: "gpo", page: 1 })}>Diff</button>}
              </div>);
          }} />
        </section>
        <section className="cs-card" aria-labelledby="id-pg">
          <h2 id="id-pg">Privileged groups — changes since last scan</h2>
          {inv?.diff?.first && <p className="cs-sub">First snapshot: changes appear from the next one on.</p>}
          {!(ov.privileged_groups || []).length ? <p className="cs-sub">No privileged group in the snapshot.</p> : (
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Group</th><th>Members</th><th>Change</th></tr></thead>
                <tbody>{ov.privileged_groups.map((g) => (
                  <tr key={g.name}>
                    <td><button type="button" className="id-link" title={(g.member_names || []).join(", ")} onClick={() => setF({ q: g.name, category: "group", page: 1 })}>{g.name}</button></td>
                    <td>{g.members}</td>
                    <td>{g.added.map((m) => <Pill key={`a${m}`} cls="wo-bad">+ <button type="button" className="id-link-inv" onClick={() => openUser(m)}>{m}</button></Pill>)}
                      {g.removed.map((m) => <Pill key={`r${m}`} cls="wo-ok">− {m}</Pill>)}
                      {!g.added.length && !g.removed.length && <span className="cs-sub">none</span>}</td>
                  </tr>))}</tbody>
              </table>
            </div>)}
          <h2 id="id-dcs" className="id-h2">Domain controllers</h2>
          <Dcs dcs={ov.dcs} />
          {inv && <p className="cs-sub">Snapshot {hhmm(inv.taken_at)} by {inv.agent_name} · {n(s.users?.total)} users, {n(s.computers?.total)} computers, {n(s.groups_total)} groups ·
            krbtgt password {s.krbtgt?.age_days != null ? `${s.krbtgt.age_days} d` : "—"} · policy: min length {s.password_policy?.min_length}, lockout threshold {s.password_policy?.lockout_threshold}
            {(s.password_policy?.findings || []).length ? <span className="id-bad"> · weak: {s.password_policy.findings.join(", ")}</span> : null}</p>}
        </section>
      </div>
      <section className="cs-card" aria-labelledby="id-lg">
        <h2 id="id-lg">Logon activity — all DCs, last {hours} h</h2>
        <LogonChart series={ov.logons} labels={["successful logons", "failures (Kerberos / NTLM / 4625)"]} title="Logon activity" />
      </section>
      <Events domain={ov.domain} hours={hours} param={param} f={f} setF={setF} openUser={openUser} />
    </>
  );
}
