/* v9.28.0 - XDR -> Traffic lists: URL lists and address lists, each allowed or denied, enforced on the agents
   in its scope and - pushed on request - in an Oracle Cloud Network Firewall policy. Real data only:
   GET/POST/PUT/DELETE /response/traffic-lists, the per-agent state comes from each agent's own report. */
import React, { useCallback, useEffect, useState } from "react";
import { LuCloudUpload, LuDownload, LuPlus, LuRefreshCw, LuTrash2 } from "react-icons/lu";
import api from "../api/api";
import { downloadFile } from "../Console/scheduleFormat";
import "../Console/Console.css";
import "./TrafficLists.css";

const Q = { skipGlobalLoader: true };
const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);
const n = (v) => Number(v || 0).toLocaleString("en-US");
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const KIND = (l) => (l.kind === "url" ? "URL list" : l.address_type === "FQDN" ? "Address list (FQDN)" : "Address list (IP)");
const BLANK = { name: "", kind: "url", address_type: null, action: "deny", description: "", entries: "", enabled: true, direction: "outbound", scope: "all",
  scope_groups: [], scope_agents: "", agent_paths: true };
const STATUS = { enforced: ["Enforced", "ok"], pending: ["Waiting for the agent", "busy"], offline: ["Offline - applies on reconnect", "dim"],
  error: ["Firewall problem", "bad"], stale: ["Older list in place", "warn"], partial: ["Partly enforced", "warn"], skipped: ["Skipped", "warn"] };

function Usage({ label, v }) {
  if (!v) return null;
  const full = v.used >= v.max;
  return <span className={`tl-use ${full ? "tl-full" : ""}`}>{label} <b>{n(v.used)}</b> of {n(v.max)}</span>;
}

function Editor({ initial, groups, limits, onSaved, onCancel }) {
  const creating = !initial.id;
  const [f, setF] = useState({ ...BLANK, ...initial, entries: Array.isArray(initial.entries) ? initial.entries.join("\n") : initial.entries || "",
    scope_agents: (initial.scope_agents || []).join ? (initial.scope_agents || []).join("\n") : initial.scope_agents || "", description: initial.description || "" });
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const lines = f.entries.split("\n").filter((x) => x.trim()).length;
  const max = f.kind === "url" ? limits?.per_url_list || 1000 : limits?.per_address_list || 1000;
  const save = async () => {
    setBusy(true); setErr(null);
    const body = { ...f, address_type: f.kind === "address" ? f.address_type || "IP" : null,
      scope_agents: f.scope === "agents" ? f.scope_agents.split(/[\n,]/).map((x) => x.trim()).filter(Boolean) : [],
      scope_groups: f.scope === "groups" ? f.scope_groups : [] };
    try {
      const r = creating ? await api.post("/response/traffic-lists", body, Q) : await api.put(`/response/traffic-lists/${initial.id}`, body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const what = f.kind === "url" ? "URL" : f.address_type === "FQDN" ? "host name" : "address";
  return (
    <div className="tl-editor" role="group" aria-label={creating ? "New list" : `Edit ${initial.name}`}>
      <div className="cs-grid">
        <div className="cs-field"><label htmlFor="tl-name">Name</label>
          <input id="tl-name" value={f.name} onChange={set("name")} maxLength={28} placeholder="Blocked sites" />
          <span className="cs-sub">2 - 28 characters, starts with a letter; letters, digits, spaces, - and _.</span></div>
        {f.kind === "address" && (
          <div className="cs-field"><label htmlFor="tl-type">Holds</label>
            <select id="tl-type" value={f.address_type || "IP"} onChange={set("address_type")} disabled={!creating}>
              <option value="IP">IP addresses and CIDR blocks (IPv4 / IPv6)</option><option value="FQDN">Host names (FQDN)</option></select>
            <span className="cs-sub">A list holds addresses or host names, never both.</span></div>)}
        <div className="cs-field"><label htmlFor="tl-action">Traffic to these is</label>
          <select id="tl-action" value={f.action} onChange={set("action")}><option value="deny">Denied</option><option value="allow">Allowed</option></select>
          <span className="cs-sub">{f.action === "allow" ? "On agents an allow list is an exemption: its entries are taken out of what the deny lists and the IP blocklist drop. It does not deny everything else."
            : "On agents the entries are dropped in the host firewall."}</span></div>
      </div>
      <div className="cs-field"><label htmlFor="tl-entries">{f.kind === "url" ? "URLs" : f.address_type === "FQDN" ? "Host names" : "Addresses"} - one per line <span className={lines > max ? "cl-danger" : ""}>({n(lines)} of {n(max)})</span></label>
        <textarea id="tl-entries" className="tl-entries" rows={10} value={f.entries} onChange={set("entries")} spellCheck={false}
          placeholder={f.kind === "url" ? "www.example.com\n*.example.org\nexample.com/downloads/^" : f.address_type === "FQDN" ? "updates.example.com\napi.example.org" : "203.0.113.7\n203.0.113.0/24\n2001:db8::/32"} />
        <span className="cs-sub">{f.kind === "url" ? "Without http:// or https://. Wildcards: * and ^. On agents a host name is dropped by its addresses, and a wildcard (*.example.com) for the names a machine actually looks up."
          : f.address_type === "FQDN" ? "Full host names, no wildcard. Each agent resolves the name and drops the addresses it gets, again every 10 minutes."
            : "Single IPv4 / IPv6 addresses or CIDR blocks."}</span></div>
      <div className="cs-grid">
        <div className="cs-field"><label htmlFor="tl-scope">Enforced on</label>
          <select id="tl-scope" value={f.scope} onChange={set("scope")}><option value="all">All agents</option><option value="groups">Agent groups</option>
            <option value="agents">Specific agents</option><option value="none">No agent (Oracle Cloud only)</option></select></div>
        {f.scope !== "none" && (
          <div className="cs-field"><label htmlFor="tl-dir">Direction on agents</label>
            <select id="tl-dir" value={f.direction} onChange={set("direction")}><option value="outbound">Outbound - connections the machine opens</option>
              <option value="inbound">Inbound - connections opened to the machine</option><option value="both">Both</option></select></div>)}
        <div className="cs-field"><label htmlFor="tl-desc">Description (optional)</label><input id="tl-desc" value={f.description} onChange={set("description")} maxLength={1000} /></div>
      </div>
      {f.scope === "groups" && (
        <div className="cs-field"><label>Agent groups</label>
          {groups.length === 0 ? <span className="cs-sub">There is no agent group yet (Agents -> Groups).</span> : (
            <div className="cs-tags">{groups.map((g) => (
              <label key={g} className={`cs-tag ${f.scope_groups.includes(g) ? "active" : ""}`}>
                <input type="checkbox" className="tl-hide" checked={f.scope_groups.includes(g)}
                  onChange={(e) => setF({ ...f, scope_groups: e.target.checked ? [...f.scope_groups, g] : f.scope_groups.filter((x) => x !== g) })} />{g}</label>))}</div>)}</div>)}
      {f.scope === "agents" && (
        <div className="cs-field"><label htmlFor="tl-agents">Agent names - one per line</label>
          <textarea id="tl-agents" rows={3} value={f.scope_agents} onChange={set("scope_agents")} spellCheck={false} /></div>)}
      {f.kind === "url" && f.scope !== "none" && (
        <label className="tl-check"><input type="checkbox" checked={f.agent_paths !== false} onChange={set("agent_paths")} /> On agents, block the whole host for a URL with a path
          <span className="cs-sub"> - a host firewall cannot see the path inside HTTPS, so example.com/downloads becomes all of example.com on the agents. Off: such URLs are left to the cloud firewall.</span></label>)}
      <label className="tl-check"><input type="checkbox" checked={f.enabled} onChange={set("enabled")} /> Enabled - an enabled list reaches the agents in its scope as soon as it is saved</label>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="tl-actions">
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={busy || !f.name.trim() || lines === 0}>{busy ? "Saving…" : creating ? `Create the list (${n(lines)} ${what}${lines === 1 ? "" : f.kind === "address" && f.address_type !== "FQDN" ? "es" : "s"})` : "Save changes"}</button>
      </div>
    </div>
  );
}

function CloudPush({ list, onDone }) {
  const [accounts, setAccounts] = useState(null);
  const [account, setAccount] = useState("");
  const [policies, setPolicies] = useState(null);
  const [policy, setPolicy] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [ask, setAsk] = useState(false);
  const [withRule, setWithRule] = useState(true);
  const [res, setRes] = useState(null);
  useEffect(() => { api.get("/response/traffic-lists/cloud/accounts", Q).then((r) => setAccounts(r.data?.data?.accounts || [])).catch((e) => setErr(errText(e))); }, []);
  const load = async () => {
    setBusy(true); setErr(null); setPolicies(null); setPolicy(""); setRes(null);
    try { const r = await api.get("/response/traffic-lists/cloud/policies", { ...Q, params: { account_id: account } }); setPolicies(r.data?.data?.policies || []); }
    catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const chosen = (policies || []).find((p) => p.id === policy);
  const push = async () => {
    setAsk(false); setBusy(true); setErr(null);
    try {
      const r = await api.post(`/response/traffic-lists/${list.id}/cloud-push`, { account_id: Number(account), policy_id: policy, policy_name: chosen?.name, with_rule: withRule }, Q);
      setRes(r.data?.data); onDone();
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <div className="tl-block">
      <b><LuCloudUpload aria-hidden="true" /> Oracle Cloud Network Firewall</b>
      <span className="cs-sub">RADIS writes this list into the firewall policy you choose, under the name <b>{list.name}</b>, and the security rule that {list.action === "deny" ? "drops" : "allows"} its traffic.
        Nothing else in the policy is changed. Oracle does not accept changes to a policy that a firewall is using - push to a clone of it, then associate the firewall with the clone in the Oracle console.</span>
      {accounts && accounts.length === 0 && <div className="cs-empty">No Oracle Cloud account is connected (Administration → Cloud). You can still download the lists as Oracle's import file with Export.</div>}
      {accounts && accounts.length > 0 && (
        <div className="tl-row">
          <div className="cs-field"><label htmlFor="tl-acct">Oracle Cloud account</label>
            <select id="tl-acct" value={account} onChange={(e) => { setAccount(e.target.value); setPolicies(null); setPolicy(""); }}>
              <option value="">Choose…</option>{accounts.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.region})</option>)}</select></div>
          <button type="button" className="cs-btn" disabled={!account || busy} onClick={load}>{busy && !policies ? "Reading…" : "Read the firewall policies"}</button>
          {policies && policies.length > 0 && (
            <div className="cs-field"><label htmlFor="tl-pol">Firewall policy</label>
              <select id="tl-pol" value={policy} onChange={(e) => { setPolicy(e.target.value); setRes(null); }}>
                <option value="">Choose…</option>{policies.map((p) => <option key={p.id} value={p.id}>{p.name}{p.in_use_by.length ? ` - in use by ${p.in_use_by.join(", ")}` : ""}</option>)}</select></div>)}
          {policy && !ask && <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => setAsk(true)}>Push to this policy…</button>}
        </div>)}
      {policies && policies.length === 0 && <div className="cs-empty">This account's compartment has no Network Firewall policy.</div>}
      {chosen && chosen.in_use_by.length > 0 && <div className="cs-msg cs-msg-err" role="note">This policy is in use by {chosen.in_use_by.join(", ")}. Oracle will most likely refuse the change; clone the policy in the Oracle console and push to the clone.</div>}
      {ask && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm push"><span>Write {n(list.count)} {list.count === 1 ? "entry" : "entries"} of "{list.name}" into the policy "{chosen?.name}" in Oracle Cloud?
          <label className="tl-check"><input type="checkbox" checked={withRule} onChange={(e) => setWithRule(e.target.checked)} /> Also write the security rule that {list.action === "deny" ? "drops" : "allows"} this traffic (placed first in the policy). Without it the list is only stored.</label></span>
          <button type="button" className="cs-btn cs-btn-primary" onClick={push}>Push</button><button type="button" className="cs-btn" onClick={() => setAsk(false)}>Cancel</button></div>)}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {res && <div className={`cs-msg ${res.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{res.ok ? `The list was ${res.action} in the policy with ${n(res.entries)} entries.` : `Oracle Cloud did not take the list: ${res.error}`}</div>}
      {res?.rule && <div className={`cs-msg ${res.rule.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{res.rule.ok ? `Security rule "${res.rule.name}" ${res.rule.action}: this traffic is ${list.action === "deny" ? "dropped" : "allowed"} by the policy.` : `The security rule was not written, so the list does not block yet: ${res.rule.error}`}{res.rule.note ? ` Note: ${res.rule.note}.` : ""}</div>}
      {(list.cloud || []).length > 0 && (
        <ul className="tl-hist">{[...list.cloud].reverse().map((h, i) => (
          <li key={i}><span className={`tl-pill ${h.ok ? "ok" : "bad"}`}>{h.ok ? (h.action === "created" ? "Created" : "Updated") : "Failed"}</span> {h.policy} · {h.account} · {when(h.at)} · {h.by}
            {h.ok ? ` · ${n(h.entries)} entries` : <span className="cl-danger"> · {h.error}</span>}
            {h.ok && (h.rule ? (h.rule.ok ? ` · rule ${h.rule.name} ${h.rule.action}` : <span className="cl-danger"> · rule not written: {h.rule.error}</span>) : <span className="cs-sub"> · list only, no rule</span>)}</li>))}</ul>)}
    </div>
  );
}

function Detail({ id, groups, limits, onChanged, onClose }) {
  const [list, setList] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [del, setDel] = useState(false);
  const load = useCallback(async () => {
    try { const r = await api.get(`/response/traffic-lists/${id}`, Q); setList(r.data?.data); setErr(null); } catch (e) { setErr(errText(e)); }
  }, [id]);
  useEffect(() => { load(); }, [load]);
  const remove = async () => {
    try { const r = await api.delete(`/response/traffic-lists/${id}`, Q); onChanged(r.data?.message); onClose(); } catch (e) { setErr(errText(e)); setDel(false); }
  };
  if (err && !list) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!list) return <div className="cs-sub" role="status">Loading the list…</div>;
  const agents = list.agents || [];
  const done = agents.filter((a) => a.status === "enforced").length;
  return (
    <section className="cs-card tl-detail" aria-labelledby="tl-d" data-testid="tl-detail">
      <div className="cs-row"><h2 id="tl-d">{list.name}</h2><span className="cs-sub">{KIND(list)} · {list.action === "deny" ? "denied" : "allowed"} · {n(list.count)} entries</span>
        <span className="tl-right"><button type="button" className="cs-btn" onClick={onClose}>Close</button></span></div>
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <Editor key={list.updated_at} initial={list} groups={groups} limits={limits} onCancel={onClose}
        onSaved={(d, m) => { setMsg(m); onChanged(); load(); }} />

      <div className="tl-block">
        <b>On the agents</b>
        {list.scope === "none" ? <span className="cs-sub">This list is not sent to any agent.</span>
          : !list.enabled ? <span className="cs-sub">The list is switched off: no agent enforces it.</span>
            : <span className="cs-sub">{list.scope_label} · {done} of {agents.length} {agents.length === 1 ? "agent enforces" : "agents enforce"} the current list.</span>}
        {(list.notes || []).length > 0 && (
          <details className="tl-plan tl-wide"><summary>{list.notes.length} {list.notes.length === 1 ? "entry is" : "entries are"} enforced on agents differently from how {list.notes.length === 1 ? "it is" : "they are"} written</summary>
            <ul>{list.notes.map((p) => <li key={p.entry}><code>{p.entry}</code> - {p.note}</li>)}</ul></details>)}
        {(list.plan || []).length > 0 && (
          <details className="tl-plan"><summary>{list.plan.length} {list.plan.length === 1 ? "entry is" : "entries are"} not enforced on agents</summary>
            <ul>{list.plan.map((p) => <li key={p.entry}><code>{p.entry}</code> - {p.why}</li>)}</ul></details>)}
        {list.enabled && list.scope !== "none" && agents.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Agent</th><th>State</th><th>Firewall</th><th>Detail</th></tr></thead>
            <tbody>{agents.map((a) => {
              const [label, cls] = STATUS[a.status] || [a.status, "dim"];
              const doms = Object.entries(a.domains || {});
              return (<tr key={a.agent_name}><td><b>{a.agent_name}</b>{a.group ? <div className="cs-sub">{a.group}</div> : null}</td>
                <td><span className={`tl-pill ${cls}`}>{label}</span></td><td>{a.backend || "unknown"}</td>
                <td className="tl-note">{a.note}{!a.domains_supported && <div className="cl-danger">Agent older than 9.28.0: it enforces the addresses but not the host names. Update it.</div>}
                  {a.patterns_supported === false && <div className="cl-danger">Agent older than 9.29.0: it does not enforce the wildcard entries. Update it.</div>}
                  {doms.map(([d, v]) => <div key={d} className="cs-sub"><code>{d}</code> → {v.error ? <span className="cl-danger">{v.error}</span>
                    : v.pattern ? (Object.keys(v.matches || {}).length ? Object.entries(v.matches).map(([name, addrs]) => `${name} (${addrs.join(", ")})`).join("; ") : "no matching name looked up on this machine yet")
                      : (v.addresses || []).join(", ")}</div>)}</td></tr>);
            })}</tbody></table></div>)}
      </div>

      <CloudPush list={list} onDone={() => { onChanged(); load(); }} />

      <div className="tl-block">
        {!del ? <button type="button" className="cs-btn cs-btn-danger tl-del" onClick={() => setDel(true)}><LuTrash2 aria-hidden="true" /> Delete this list…</button> : (
          <div className="wv-confirm" role="alertdialog" aria-label="Confirm delete"><span>Delete "{list.name}"? The agents stop enforcing it at once. A copy pushed to Oracle Cloud stays there.</span>
            <button type="button" className="cs-btn cs-btn-danger" onClick={remove}>Delete</button><button type="button" className="cs-btn" onClick={() => setDel(false)}>Cancel</button></div>)}
      </div>
    </section>
  );
}

export default function TrafficLists() {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [creating, setCreating] = useState(null);     // null | "url" | "address"
  const [open, setOpen] = useState(null);
  const load = useCallback(async () => {
    try { const r = await api.get("/response/traffic-lists", Q); setData(r.data?.data); setErr(null); } catch (e) { setErr(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const exportFile = async (kind, address_type) => {
    try { await downloadFile("/response/traffic-lists/export", "radis-lists.json", { kind, ...(address_type ? { address_type } : {}) }); } catch (e) { setErr(errText(e)); }
  };
  const lists = data?.lists || [];
  const lim = data?.limits;
  const cloudState = (l) => {
    const h = (l.cloud || [])[l.cloud.length - 1];
    if (!h) return <span className="cs-sub">Not pushed</span>;
    return <span className={`tl-pill ${h.ok ? "ok" : "bad"}`} title={h.ok ? `${h.policy} · ${when(h.at)}` : h.error}>{h.ok ? "In a policy" : "Push failed"}</span>;
  };
  return (
    <div className="tl-page" data-testid="tl-page">
      <section className="cs-card" aria-labelledby="tl-h">
        <div className="cs-row"><h2 id="tl-h">Traffic lists</h2>
          <span className="tl-right">
            <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setCreating("url"); setOpen(null); setMsg(null); }}><LuPlus aria-hidden="true" /> New URL list</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setCreating("address"); setOpen(null); setMsg(null); }}><LuPlus aria-hidden="true" /> New address list</button>
          </span></div>
        <p className="cs-sub">Lists of URLs, addresses or host names that are allowed or denied. Each list is enforced by the agents in its scope, and can be written into an Oracle Cloud Network Firewall policy.
          The limits are Oracle's, so every list fits both.</p>
        {lim && <div className="tl-usage"><Usage label="URL lists" v={lim.url_lists} /><Usage label="URLs" v={lim.urls} /><Usage label="IP addresses" v={lim.ip_addresses} /><Usage label="Host names" v={lim.fqdns} /></div>}
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {creating && (
          <Editor key={creating} initial={{ ...BLANK, kind: creating, address_type: creating === "address" ? "IP" : null }} groups={data?.groups || []} limits={lim}
            onCancel={() => setCreating(null)} onSaved={(d, m) => { setCreating(null); setMsg(m); load(); if (d?.id) setOpen(d.id); }} />)}
        {data && lists.length === 0 && !creating && <div className="cs-empty">No list yet. Create a URL list or an address list to allow or deny traffic to a group of destinations.</div>}
        {lists.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Name</th><th>Kind</th><th>Traffic is</th><th>Entries</th><th>Agents</th><th>Oracle Cloud</th><th>State</th><th aria-label="Open" /></tr></thead>
            <tbody>{lists.map((l) => (
              <tr key={l.id} className={open === l.id ? "tl-open" : ""}>
                <td><b>{l.name}</b>{l.description ? <div className="cs-sub">{l.description}</div> : null}</td>
                <td>{KIND(l)}</td>
                <td><span className={`tl-pill ${l.action === "deny" ? "bad" : "ok"}`}>{l.action === "deny" ? "Denied" : "Allowed"}</span></td>
                <td>{n(l.count)}</td>
                <td>{l.scope_label}{l.scope !== "none" && l.cloud_only > 0 ? <div className="cs-sub">{n(l.on_agents)} of {n(l.count)} entries; {n(l.cloud_only)} need the cloud firewall</div> : null}
                  {l.scope !== "none" ? <div className="cs-sub">{l.direction}</div> : null}</td>
                <td>{cloudState(l)}</td>
                <td>{l.enabled ? "Enabled" : "Off"}</td>
                <td className="tl-act"><button type="button" className="cs-btn" onClick={() => { setOpen(open === l.id ? null : l.id); setCreating(null); }}>{open === l.id ? "Close" : "Open"}</button></td>
              </tr>))}</tbody></table></div>)}
        {lists.length > 0 && (
          <div className="tl-actions tl-export"><span className="cs-sub"><LuDownload aria-hidden="true" /> Export as Oracle's "Import firewall policy components" file:</span>
            <button type="button" className="cs-btn" onClick={() => exportFile("url")} disabled={!lists.some((l) => l.kind === "url")}>URL lists</button>
            <button type="button" className="cs-btn" onClick={() => exportFile("address", "IP")} disabled={!lists.some((l) => l.address_type === "IP")}>IP address lists</button>
            <button type="button" className="cs-btn" onClick={() => exportFile("address", "FQDN")} disabled={!lists.some((l) => l.address_type === "FQDN")}>FQDN address lists</button></div>)}
      </section>
      {open && <Detail key={open} id={open} groups={data?.groups || []} limits={lim} onChanged={(m) => { if (m) setMsg(m); load(); }} onClose={() => setOpen(null)} />}
    </div>
  );
}
