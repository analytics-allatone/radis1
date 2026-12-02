/* Linux (PAM) tab: KPIs, alerts, facilities table, hosts with inventory state, users / sources, the
   events table with filters in the URL, and the per-host inventory with "changed since last scan" and
   the unified diffs of changed PAM / sudoers files. */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { Q, err, hhmm, when, n, Pill, Kpi, LogonChart, AlertsTable, Pager, SEV_PILL } from "./common";

const CATS = [["", "all categories"], ["pam_auth", "authentication"], ["pam_session", "sessions"], ["sudo", "sudo"], ["su", "su"], ["passwd", "password"], ["account", "accounts"], ["config", "configuration"]];

export function EmptyPam({ summary }) {
  return (
    <div className="cs-empty id-howto">
      <b>No Linux PAM data yet.</b> The Linux agent 9.2.1+ tails /var/log/secure or auth.log (journald when neither exists) for every PAM facility and sends a
      snapshot of /etc/pam.d, /etc/security, login.defs, sudoers, authorized_keys and the wtmp / btmp / lastlog view every 6 hours.
      <ol>
        <li>Update the Linux agents to 9.2.1 (Agents → Installation). They must run as root to read /etc/shadow, btmp and other users' authorized_keys.</li>
        <li>Press <b>Scan now</b> to request the first snapshot, or wait 90 seconds after the agent starts.</li>
      </ol>
      {summary?.linux_agents ? <p className="cs-sub">{summary.linux_agents} Linux agent(s) are enrolled; none has sent PAM data yet.</p> : null}
    </div>
  );
}

function Events({ agent, hours, param, f, setF, openUser }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const { page, category, service, user, source_ip, q } = f;
  const load = useCallback(async () => {
    const qs = new URLSearchParams({ hours, page: page || 1, page_size: 50 });
    if (agent) qs.set("agent_name", agent);
    Object.entries({ category, service, user, source_ip, q }).forEach(([k, v]) => { if (v) qs.set(k, v); });
    try { const r = await api.get(`/identity/pam/events?${qs.toString()}${param}`, Q); setData(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [agent, hours, param, page, category, service, user, source_ip, q]);
  useEffect(() => { load(); }, [load]);
  const text = (e) => {
    const d = e.detail || {};
    if (e.category === "sudo") return `${e.subject_user || "?"} → ${e.target_user || "root"}: ${d.command || ""}${d.reason ? ` (${d.reason})` : ""}`;
    if (e.category === "su") return `${e.subject_user || "?"} → ${e.target_user || "?"}`;
    if (e.category === "config") return `${(d.files || []).join(", ")}${(d.new_findings || []).length ? ` — new weak settings: ${d.new_findings.map((x) => x.id).join(", ")}` : ""}`;
    if (e.category === "pam_session") return `${e.action.replace("_", " ")} ${e.target_user || ""}${d.duration_s != null ? ` (${d.duration_s}s)` : ""}`;
    if (e.category === "account") return `${e.action.replace(/_/g, " ")} ${e.target_user || e.target_group || ""}${d.fingerprint ? ` ${d.fingerprint}` : ""}${d.group ? ` (${d.group})` : ""}`;
    return `${e.action.replace(/_/g, " ")} ${e.target_user || ""}${d.method ? ` (${d.method})` : ""}${d.reason ? ` — ${d.reason}` : ""}`;
  };
  return (
    <section className="cs-card" aria-labelledby="id-pev">
      <div className="cs-row"><h2 id="id-pev">Events</h2><span className="cs-sub">{data ? `${n(data.total)} in the window` : ""}</span></div>
      <div className="cs-filters">
        <select aria-label="Category" value={f.category} onChange={(e) => setF({ category: e.target.value, page: 1 })}>{CATS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        <input aria-label="Facility" placeholder="facility (sshd, sudo …)" value={f.service} onChange={(e) => setF({ service: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="User" placeholder="user" value={f.user} onChange={(e) => setF({ user: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="Source IP" placeholder="source IP" value={f.source_ip} onChange={(e) => setF({ source_ip: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="Search" placeholder="search" value={f.q} onChange={(e) => setF({ q: e.target.value, page: 1 }, { replace: true })} />
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /></button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {data && data.items.length === 0 && <p className="cs-sub">No PAM event matches in this window.</p>}
      {data && data.items.length > 0 && (
        <div className="cs-table-wrap">
          <table className="cs-table id-events">
            <thead><tr><th>When</th><th>Host</th><th>Facility</th><th>What</th><th>User</th><th>Source</th></tr></thead>
            <tbody>{data.items.map((e) => (
              <tr key={e.id} className={e.severity === "critical" || e.severity === "high" ? "id-row-bad" : ""}>
                <td className="wo-mono id-when">{hhmm(e.timestamp)}</td>
                <td>{e.computer || e.agent_name}</td>
                <td><Pill cls={SEV_PILL[e.severity] || ""}>{e.service || e.category}</Pill></td>
                <td className="wo-wrap">{text(e)}{e.outcome === "failure" && <span className="id-fail"> — failed</span>}</td>
                <td>{e.target_user ? <button type="button" className="id-link" onClick={() => openUser(e.target_user)}>{e.target_user}</button> : "—"}</td>
                <td className="wo-mono">{e.source_ip || "—"}</td>
              </tr>))}</tbody>
          </table>
        </div>)}
      {data && <Pager total={data.total} page={data.page} pageSize={50} setPage={(p) => setF({ page: p })} />}
    </section>
  );
}

function KeyList({ users }) {
  const entries = Object.entries(users || {});
  if (!entries.length) return <p className="cs-sub">No authorized_keys file found (or not readable).</p>;
  return (
    <ul className="id-objlist">{entries.map(([u, info]) => (
      <li key={u}><b>{u}</b> <span className="cs-sub">{info.path}</span>
        <ul>{(info.keys || []).map((k) => <li key={k.fingerprint} className="wo-mono">{k.type}{k.bits ? ` ${k.bits}` : ""} {k.fingerprint} <span className="cs-sub">{k.comment}{k.options ? ` [${k.options}]` : ""}</span></li>)}</ul></li>))}</ul>
  );
}

export function Inventory({ agent, onClose }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [view, setView] = useState("findings");
  useEffect(() => {
    let on = true;
    api.get(`/identity/pam/inventory/${encodeURIComponent(agent)}`, Q).then((r) => { if (on) setData(r.data?.data); }).catch((e) => { if (on) setError(err(e)); });
    return () => { on = false; };
  }, [agent]);
  if (error) return <div className="cs-msg cs-msg-err" role="alert">{error}</div>;
  if (!data) return <p className="cs-sub">Loading…</p>;
  const L = data.latest;
  if (!L) return <p className="cs-sub">No snapshot from {agent} yet — press Scan now.</p>;
  const diff = L.diff || {};
  const changed = diff.changed;
  const views = [["findings", `Findings (${(L.findings || []).length})`], ["sudoers", `sudoers (${(L.sudoers?.grants || []).length})`], ["keys", `SSH keys (${L.ssh_keys?.total || 0})`],
    ["accounts", "Password aging"], ["logins", "Logins (wtmp / btmp)"], ["config", `Config files (${Object.keys(L.config_hashes || {}).length})`], ["diffs", `Diffs (${(data.config_changes || []).length})`]];
  const prevHash = data.previous?.config_hashes || {};
  return (
    <section className="cs-card id-inv" aria-labelledby="id-inv">
      <div className="cs-row"><h2 id="id-inv">Inventory — {L.host || agent}</h2>
        <span className="cs-sub">snapshot {when(L.taken_at)}{data.previous ? ` · previous ${when(data.previous.taken_at)}` : " · first snapshot"} · {L.os}</span>
        <button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      {changed ? (
        <div className="wo-note">Changed since last scan:
          {(diff.config?.changed || []).length ? ` files ${diff.config.changed.join(", ")};` : ""}{(diff.config?.added || []).length ? ` new files ${diff.config.added.join(", ")};` : ""}
          {(diff.sudoers?.added || []).length ? ` sudo grants +${diff.sudoers.added.map((g) => `${g.who} ${g.spec}`).join(", ")};` : ""}
          {(diff.sudo_groups?.added || []).length ? ` sudo groups +${diff.sudo_groups.added.map((m) => `${m.member} (${m.group})`).join(", ")};` : ""}
          {(diff.ssh_keys?.added || []).length ? ` SSH keys +${diff.ssh_keys.added.map((k) => `${k.user} ${k.fingerprint}`).join(", ")};` : ""}
          {(diff.findings?.added || []).length ? ` new findings ${diff.findings.added.map((x) => x.id).join(", ")};` : ""}
          {(diff.uid0?.added || []).length ? ` UID-0 ${diff.uid0.added.join(", ")}` : ""}
        </div>) : data.previous ? <p className="cs-sub">No change since the previous snapshot.</p> : null}
      <div className="wo-seg" role="tablist" aria-label="Inventory views">{views.map(([v, l]) => <button key={v} type="button" role="tab" aria-selected={view === v} className={`cs-btn id-seg ${view === v ? "active" : ""}`} onClick={() => setView(v)}>{l}</button>)}</div>
      {view === "findings" && ((L.findings || []).length ? (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Severity</th><th>Finding</th><th>File</th><th>Detail</th></tr></thead>
          <tbody>{L.findings.map((x, i) => <tr key={i}><td><Pill cls={SEV_PILL[x.severity] || ""}>{x.severity}</Pill></td><td>{x.id}</td><td className="wo-mono">{x.file}</td><td className="wo-wrap">{x.detail}</td></tr>)}</tbody></table></div>)
        : <p className="cs-sub">No weak setting found.</p>)}
      {view === "sudoers" && (
        <>
          {(L.sudoers?.grants || []).length ? <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Who</th><th>Host</th><th>Spec</th><th>File</th><th /></tr></thead>
            <tbody>{L.sudoers.grants.map((g, i) => <tr key={i} className={g.nopasswd ? "id-row-bad" : ""}><td>{g.who}</td><td>{g.host}</td><td className="wo-mono wo-wrap">{g.spec}</td><td className="wo-mono">{g.file}</td>
              <td>{g.nopasswd ? <Pill cls="wo-bad">NOPASSWD</Pill> : null}{(diff.sudoers?.added || []).some((a) => a.who === g.who && a.spec === g.spec) ? <Pill cls="wo-warn">new</Pill> : null}</td></tr>)}</tbody></table></div>
            : <p className="cs-sub">No sudoers grant readable (the agent needs root).</p>}
          <p className="cs-sub">Sudo groups: {Object.entries(L.sudoers?.groups || {}).map(([g, m]) => `${g}: ${m.join(", ") || "—"}`).join(" · ") || "none"}</p>
        </>)}
      {view === "keys" && <KeyList users={L.ssh_keys?.users} />}
      {view === "accounts" && (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Account</th><th>UID</th><th>Shell</th><th>Last password change</th><th>Max days</th><th>State</th></tr></thead>
          <tbody>{(L.facts?.accounts || []).map((a) => <tr key={a.name}><td>{a.name}</td><td>{a.uid}</td><td className="wo-mono">{a.shell}</td>
            <td>{a.last_password_change_days != null ? `${a.last_password_change_days} d ago` : "—"}</td><td>{a.no_expiry ? <Pill cls="wo-warn">never expires</Pill> : a.max_days ?? "—"}</td>
            <td>{a.locked ? "locked" : a.empty_password ? <Pill cls="wo-bad">empty password</Pill> : a.uid === 0 && a.name !== "root" ? <Pill cls="wo-bad">UID 0</Pill> : "ok"}</td></tr>)}</tbody></table>
          {!L.facts?.shadow_readable && <p className="cs-sub">/etc/shadow not readable by the agent — password aging needs root.</p>}</div>)}
      {view === "logins" && (
        <div className="id-grid2">
          <div><h3 className="id-h3">Last logins (wtmp)</h3>{(L.logins?.last || []).length ? <ul className="id-objlist">{L.logins.last.slice(0, 30).map((r, i) => <li key={i}><b>{r.user}</b> {r.tty} {r.host || ""} <span className="cs-sub">{when(r.at)}{r.still_logged_in ? " · still logged in" : r.duration ? ` · ${r.duration}` : ""}</span></li>)}</ul> : <p className="cs-sub">none ({L.logins?.errors?.last || "no `last` output"})</p>}</div>
          <div><h3 className="id-h3">Failed logins (btmp)</h3>{(L.logins?.failed || []).length ? <ul className="id-objlist">{L.logins.failed.slice(0, 30).map((r, i) => <li key={i}><b>{r.user}</b> {r.tty} {r.host || ""} <span className="cs-sub">{when(r.at)}</span></li>)}</ul> : <p className="cs-sub">none{L.logins?.errors?.lastb ? ` (${L.logins.errors.lastb})` : ""}</p>}
            {(L.logins?.never_logged_in || []).length ? <p className="cs-sub">Never logged in: {L.logins.never_logged_in.slice(0, 40).join(", ")}</p> : null}</div>
        </div>)}
      {view === "config" && (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>File</th><th>Hash</th><th>Since last scan</th></tr></thead>
          <tbody>{Object.entries(L.config_hashes || {}).map(([p, h]) => <tr key={p}><td className="wo-mono">{p}</td><td className="wo-mono">{h.slice(0, 16)}</td>
            <td>{!data.previous ? "—" : !(p in prevHash) ? <Pill cls="wo-warn">new</Pill> : prevHash[p] !== h ? <Pill cls="wo-bad">changed</Pill> : <span className="cs-sub">unchanged</span>}</td></tr>)}</tbody></table>
          {Object.keys(L.config_errors || {}).length ? <p className="cs-sub">Not readable: {Object.entries(L.config_errors).map(([a, b]) => `${a} (${b})`).join(", ")}</p> : null}</div>)}
      {view === "diffs" && ((data.config_changes || []).length ? data.config_changes.map((c) => (
        <div key={c.id} className="id-diff">
          <div className="cs-row"><b>{when(c.timestamp)}</b> <Pill cls={SEV_PILL[c.severity] || ""}>{c.severity}</Pill> <span className="cs-sub">{c.files.join(", ")}</span></div>
          {(c.new_findings || []).length ? <div className="id-bad">New weak settings: {c.new_findings.map((x) => `${x.id} (${x.detail})`).join("; ")}</div> : null}
          {(c.sudoers_added || []).length ? <div className="id-bad">sudo grants added: {c.sudoers_added.map((g) => `${g.who} ${g.host}=${g.spec}`).join("; ")}</div> : null}
          {c.changes.map((ch) => <pre key={ch.path} className="cs-pre id-pre"><b>{ch.path} ({ch.kind}, +{ch.added_lines} −{ch.removed_lines}{ch.truncated ? ", truncated" : ""})</b>{"\n"}{ch.diff}</pre>)}
        </div>)) : <p className="cs-sub">No configuration change recorded for this host.</p>)}
    </section>
  );
}

export default function PamTab({ ov, summary, hours, param, f, setF, openUser, onBlockIp }) {
  if (!ov) return <p className="cs-sub">Loading…</p>;
  if (!(ov.hosts || []).length) return <EmptyPam summary={summary} />;
  const k = ov.kpis || {};
  return (
    <>
      <div className="id-kpis">
        <Kpi title="Linux hosts" value={n(k.hosts)}>{k.hosts_reporting === k.hosts ? "all reporting PAM events" : `${k.hosts_reporting} reporting events in the window · ${k.hosts_inventory} with a snapshot`}</Kpi>
        <Kpi title={`Root logins, ${hours} h`} value={n(k.root_logins)} tone={k.root_new_source ? "warn" : ""}>{k.root_new_source ? <span className="id-bad">{k.root_new_source} from a new source</span> : "no new source"}</Kpi>
        <Kpi title="sudo rule changes" value={n(k.sudo_rule_changes)} tone={k.sudo_rule_changes ? "warn" : ""}>{k.sudo_change_detail || `${n(k.nopasswd)} NOPASSWD rule(s) in the inventories`}</Kpi>
        <Kpi title="New SSH keys" value={n(k.new_ssh_keys)} tone={k.new_ssh_keys ? "warn" : ""}>{k.new_ssh_keys_detail || `${n(k.config_changes)} config change(s) · ${n(k.failures)} failures`}</Kpi>
      </div>
      <div className="id-grid2 id-wide">
        <section className="cs-card" aria-labelledby="id-pal"><h2 id="id-pal">Alerts</h2>
          <AlertsTable alerts={ov.alerts} empty="No PAM alert in the window." actions={(a) => {
            const ip = a.rule_id === "PAM-BRUTE-FORCE" ? (a.entity || "").split("@").pop() : a.rule_id === "PAM-ROOT-NEW-SOURCE" ? a.entity : null;
            const user = (a.rule_id === "PAM-SUDOERS-CHANGE" || a.rule_id === "PAM-SSH-KEY-ADDED" || a.rule_id === "PAM-UID0-ADDED" || a.rule_id === "PAM-OFFHOURS-ADMIN") ? (a.entity || "").split(/[@:]/)[0] : null;
            return (<div className="wo-actions">
              {ip && ip !== "local" && <button type="button" className="cs-btn" onClick={() => onBlockIp(ip)}>Block IP</button>}
              {user && <button type="button" className="cs-btn" onClick={() => openUser(user)}>Trace</button>}
              {a.rule_id === "PAM-CONFIG-CHANGE" && <button type="button" className="cs-btn" onClick={() => setF({ host: a.agent_name })}>Diff</button>}
            </div>);
          }} /></section>
        <section className="cs-card" aria-labelledby="id-fac"><h2 id="id-fac">Facilities — events by type, {hours} h</h2>
          {(ov.facilities || []).length ? (
            <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Facility</th><th>Opened</th><th>Failed</th><th>Hosts</th></tr></thead>
              <tbody>{ov.facilities.map((x) => <tr key={x.facility}><td><button type="button" className="id-link" onClick={() => setF({ service: x.facility, page: 1 })}>{x.facility}</button></td><td>{n(x.opened)}</td>
                <td className={x.failed ? "id-bad" : ""}>{n(x.failed)}</td><td>{x.hosts}</td></tr>)}</tbody></table></div>) : <p className="cs-sub">No PAM event in the window.</p>}
          <h2 className="id-h2">Inventory with diff</h2>
          <p className="cs-sub">/etc/pam.d per host · sudoers · authorized_keys per user · password aging (as chage reports it) · /etc/security limits — each with "changed since last scan" and the unified diff of the file.</p>
          <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Host</th><th>Agent</th><th>Events</th><th>Snapshot</th><th>Findings</th><th>Since last scan</th></tr></thead>
            <tbody>{ov.hosts.map((h) => <tr key={h.agent_name}><td><button type="button" className="id-link" onClick={() => setF({ host: h.agent_name })}>{h.host}</button><div className="cs-sub">{h.os}</div></td>
              <td><Link to={`/app/agentDetailsCard?agent=${encodeURIComponent(h.agent_name)}`}><Pill cls={h.status === "active" || h.status === "online" ? "wo-ok" : "wo-warn"}>{h.status || "?"}</Pill></Link></td>
              <td>{n(h.events)}</td><td>{h.inventory_at ? hhmm(h.inventory_at) : <span className="cs-sub">none</span>}</td>
              <td>{h.findings}{h.by_severity?.critical ? <Pill cls="wo-bad">{h.by_severity.critical} critical</Pill> : null}{h.nopasswd ? <Pill cls="wo-warn">NOPASSWD</Pill> : null}{h.uid0_extra ? <Pill cls="wo-bad">UID 0</Pill> : null}</td>
              <td>{h.changed ? <Pill cls="wo-warn">changed</Pill> : h.inventory_at ? <span className="cs-sub">unchanged</span> : "—"}</td></tr>)}</tbody></table></div>
        </section>
      </div>
      {f.host && <Inventory agent={f.host} onClose={() => setF({ host: "" })} />}
      <section className="cs-card" aria-labelledby="id-ptl"><h2 id="id-ptl">PAM activity, {hours} h</h2><LogonChart series={ov.timeline} labels={["successful", "failures"]} title="PAM activity" />
        <div className="id-grid2">
          <div><h3 className="id-h3">Users</h3><ul className="id-objlist">{(ov.users || []).map((u) => <li key={u.user}><button type="button" className="id-link" onClick={() => openUser(u.user)}>{u.user}</button> <span className="cs-sub">{n(u.events)} events on {u.hosts} host(s){u.failures ? `, ${u.failures} failures` : ""}</span></li>)}</ul></div>
          <div><h3 className="id-h3">Sources</h3><ul className="id-objlist">{(ov.sources || []).map((s) => <li key={s.source_ip}><button type="button" className="id-link wo-mono" onClick={() => setF({ source_ip: s.source_ip, page: 1 })}>{s.source_ip}</button> <span className="cs-sub">{n(s.events)} events, {s.users} user(s), {s.hosts} host(s){s.failures ? `, ${s.failures} failures` : ""}</span>
            {s.failures >= 10 && <button type="button" className="cs-btn id-mini" onClick={() => onBlockIp(s.source_ip)}>Block</button>}</li>)}</ul></div>
        </div></section>
      <Events agent={f.host} hours={hours} param={param} f={f} setF={setF} openUser={openUser} />
    </>
  );
}
