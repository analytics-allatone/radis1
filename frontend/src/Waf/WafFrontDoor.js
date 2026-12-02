/* WAF → Admin → group → Front door (v9.5): how visitors reach the group's WAF nodes and where
   RADIS creates them.
     cloud_lb  a cloud load balancer (Oracle Cloud NLB made by RADIS, or your AWS / Azure / Google Cloud one)
     lb_pair   the RADIS LB pair: two nodes with a virtual IP, TCP + PROXY protocol to the WAF nodes
     dns       DNS only: healthy nodes' public addresses, automatic failover at the DNS provider
     vip       keepalived virtual IP on the WAF nodes (active-passive)
     none      not managed
   Save / Cancel for the settings; Add node / Add LB node ask in the page first (billing, installer). */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuCloud, LuCopy, LuPlay, LuPlus, LuRefreshCw, LuServer, LuShieldCheck } from "react-icons/lu";

import api from "../api/api";
import LinodeTemplateFields from "./LinodeTemplate";

const Q = { skipGlobalLoader: true };
const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);
export const DOOR_HELP = {
  cloud_lb: "A load balancer of your cloud sends visitors to the WAF nodes. Oracle Cloud: RADIS creates the Network Load Balancer (Add node → Automatic). AWS / Azure / Google Cloud / Linode: RADIS creates the VMs and registers them in YOUR load balancer.",
  lb_pair: "Two small RADIS LB nodes share a virtual IP and pass every connection (TLS untouched) to the WAF nodes with the PROXY protocol, so the WAF still sees the client address. Works on any cloud and on-prem. DNS points at the virtual IP.",
  dns: "No load balancer: your hostnames resolve to every healthy WAF node. RADIS checks the nodes every 30 s and removes / re-adds a node's address at your DNS provider (resolvers follow within the TTL).",
  vip: "keepalived on the WAF nodes themselves: one node holds the virtual IP, another takes it over when it fails (active-passive).",
  none: "RADIS does not manage how visitors reach the nodes (your own load balancer or DNS).",
};
const BOOL = new Set(["assign_public_ip", "public_ip", "external_ip", "private_ip", "create_nodebalancer", "proxy_protocol"]);
const LISTS = new Set(["security_group_ids", "target_group_arns", "backend_pool_ids", "network_tags", "config_ids"]);

/** The provider's node template inputs (keys, required marks and help from the API's `fields`). */
export function TemplateFields({ fields, template, onChange, idPrefix = "fd-t", label, provider, accountId }) {
  if (provider === "linode" && accountId) {      // v9.7.2: choices read from the Linode account instead of typed ids
    return <LinodeTemplateFields accountId={accountId} template={template} onChange={onChange} idPrefix={idPrefix} label={label}
      fallback={<TemplateFields fields={fields.filter((x) => x.key !== "proxy_protocol")} template={template} onChange={onChange} idPrefix={idPrefix} label={label} />} />;
  }
  return (
    <div className="wo-grid3" aria-label={label}>
      {fields.filter((x) => x.key !== "proxy_protocol").map((x) => (BOOL.has(x.key)
        ? <label key={x.key} className="wo-check"><input type="checkbox" checked={!!template[x.key]}
          onChange={(e) => onChange({ ...template, [x.key]: e.target.checked })} /> {x.key.replace(/_/g, " ")}</label>
        : <div key={x.key} className="cs-field"><label htmlFor={`${idPrefix}-${x.key}`}>{x.key.replace(/_/g, " ")}{x.required ? " *" : ""}</label>
          <input id={`${idPrefix}-${x.key}`} value={template[x.key] ?? ""} onChange={(e) => onChange({ ...template, [x.key]: e.target.value })} />
          <span className="wo-hint">{x.help}</span></div>))}
    </div>);
}

/** Form values → the template the API validates (checkboxes as booleans, comma lists as arrays). */
export function templateBody(template) {
  const t = {};
  Object.entries(template || {}).forEach(([k, v]) => { t[k] = BOOL.has(k) ? !!v : LISTS.has(k) ? String(v || "").split(/[,\s]+/).filter(Boolean) : v; });
  return t;
}

function toForm(d) {
  const c = d.cloud || {};
  const t = { ...(c.template || {}) };
  Object.keys(t).forEach((k) => { if (Array.isArray(t[k])) t[k] = t[k].join(", "); if (t[k] == null) t[k] = ""; });
  return { front_door: d.front_door || d.effective, provider: c.provider || "", account_id: c.account_id ? String(c.account_id) : "",
    control_url: c.control_url || (typeof window !== "undefined" ? window.location.origin : ""), template: t,
    dns_provider_id: d.dns_provider_id ? String(d.dns_provider_id) : "",
    dns: { enabled: d.dns_failover?.enabled !== false, ttl: d.dns_failover?.ttl ?? 60, fail_checks: d.dns_failover?.fail_checks ?? 2, ok_checks: d.dns_failover?.ok_checks ?? 2 },
    lb: { vip: d.lb_pair?.settings?.vip || "", router_id: d.lb_pair?.settings?.router_id ?? 52, interface: d.lb_pair?.settings?.interface || "" } };
}

/** The PUT body from the form (only the parts that apply to the chosen front door / cloud). */
export function frontDoorBody(f) {
  const body = { front_door: f.front_door };
  if (f.provider) {
    body.cloud = { provider: f.provider, account_id: Number(f.account_id) || null, template: templateBody(f.template), control_url: f.control_url.trim() };
  } else {
    body.cloud = { provider: null };
  }
  if (f.front_door === "dns") {
    body.dns_provider_id = Number(f.dns_provider_id) || 0;
    body.dns_failover = { enabled: !!f.dns.enabled, ttl: Number(f.dns.ttl), fail_checks: Number(f.dns.fail_checks), ok_checks: Number(f.dns.ok_checks) };
  }
  if (f.front_door === "lb_pair") body.lb_pair = { vip: f.lb.vip.trim(), router_id: Number(f.lb.router_id), interface: f.lb.interface.trim() || null };
  return body;
}

function Copy({ text }) {
  const [ok, setOk] = useState(false);
  return (
    <button type="button" className="cs-btn" onClick={async () => {
      try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500); } catch { setOk(false); }
    }}><LuCopy aria-hidden="true" /> {ok ? "Copied" : "Copy"}</button>);
}

export default function WafFrontDoor({ groupId }) {
  const [d, setD] = useState(null);
  const [f, setF] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [ask, setAsk] = useState(null);          // {kind: "nodes" | "lb"}
  const [count, setCount] = useState(1);
  const [prio, setPrio] = useState("primary");
  const [cmd, setCmd] = useState(null);
  const [checks, setChecks] = useState(null);
  const [dry, setDry] = useState(null);

  const load = useCallback(async () => {
    try { const r = await api.get(`/waf/frontdoor/groups/${groupId}`, Q); setD(r.data?.data); setF(toForm(r.data?.data)); setError(null); }
    catch (e) { setError(errText(e)); }
  }, [groupId]);
  useEffect(() => { load(); }, [load]);
  const saved = useMemo(() => (d ? JSON.stringify(frontDoorBody(toForm(d))) : ""), [d]);
  const dirty = !!f && JSON.stringify(frontDoorBody(f)) !== saved;

  const run = async (fn, after) => {
    setBusy(true); setError(null);
    try { const r = await fn(); setMsg(r?.data?.message || null); if (after) after(r); }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const save = (e) => { e.preventDefault(); run(() => api.put(`/waf/frontdoor/groups/${groupId}`, frontDoorBody(f), Q), () => load()); };
  if (!d || !f) return error ? <div className="cs-msg cs-msg-err">{error}</div> : <div className="cs-empty">Loading the front door…</div>;
  const set = (patch) => setF({ ...f, ...patch });
  const fields = f.provider ? d.fields[f.provider] || [] : [];
  const accounts = d.accounts.filter((a) => a.provider === f.provider);
  const lp = d.lb_pair || {};
  const savedCloud = d.cloud?.provider;

  return (
    <form className="wfd" onSubmit={save} aria-label="Front door">
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="cs-card">
        <h3>How visitors reach {d.group.name}</h3>
        <div className="wfd-doors" role="radiogroup" aria-label="Front door">
          {d.front_doors.map((k) => (
            <button key={k} type="button" role="radio" aria-checked={f.front_door === k} className={`wfd-door${f.front_door === k ? " on" : ""}`}
              onClick={() => set({ front_door: k })}>
              <strong>{d.labels[k]}</strong>{d.effective === k && <span className="wo-pill wo-ok">in use</span>}
              <span>{DOOR_HELP[k]}</span>
            </button>))}
        </div>
      </div>

      <div className="cs-card">
        <h3><LuCloud aria-hidden="true" /> Where RADIS creates nodes</h3>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="fd-pv">Cloud</label>
            <select id="fd-pv" value={f.provider} onChange={(e) => set({ provider: e.target.value, account_id: "" })}>
              <option value="">Oracle Cloud or any server (Admin → Add node)</option>
              <option value="aws">AWS</option><option value="azure">Azure</option><option value="gcp">Google Cloud</option><option value="linode">Linode</option>
            </select></div>
          {f.provider && <div className="cs-field"><label htmlFor="fd-acct">{d.provider_labels[f.provider]} account</label>
            <select id="fd-acct" value={f.account_id} onChange={(e) => set({ account_id: e.target.value })}>
              <option value="">— pick (Cloud monitoring → Accounts) —</option>
              {accounts.map((a) => <option key={a.id} value={a.id}>{a.name}{a.last_test_ok === false ? " (last test failed)" : ""}</option>)}
            </select>
            {!accounts.length && <span className="wo-hint">No {d.provider_labels[f.provider]} account yet: add one under Cloud monitoring → Accounts, with the write permissions in UPGRADE-v9.5-waf-ha.md.</span>}</div>}
          {f.provider && <div className="cs-field"><label htmlFor="fd-url">RADIS address the VMs reach</label>
            <input id="fd-url" value={f.control_url} onChange={(e) => set({ control_url: e.target.value })} placeholder="https://guardlynx.example.com" /></div>}
        </div>
        {f.provider && <TemplateFields fields={fields} template={f.template} onChange={(t) => set({ template: t })}
          provider={f.provider} accountId={f.account_id} label={`${d.provider_labels[f.provider]} node template`} />}
        {f.provider === "linode" && !f.account_id && <p className="cs-sub">Pick the Linode account first: regions, plans, images, firewalls and NodeBalancers are read from it.</p>}
        {d.cloud?.nodebalancer?.created_by_guardlynx && (
          <div className="cs-msg" role="status">NodeBalancer <b>{d.cloud.nodebalancer.label}</b> was created by RADIS: point your DNS at{" "}
            <span className="wo-mono">{d.cloud.nodebalancer.ipv4 || d.cloud.nodebalancer.hostname}</span>. Linode bills it until you delete it in Linode's Cloud Manager.</div>)}
        {savedCloud && !dirty && (
          <div className="wo-actions">
            <button type="button" className="cs-btn" disabled={busy} onClick={() => run(() => api.post(`/waf/frontdoor/groups/${groupId}/test`, {}, Q), (r) => setChecks(r.data?.data?.checks))}>
              <LuShieldCheck aria-hidden="true" /> Test the template</button>
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => setAsk({ kind: "nodes" })}><LuPlus aria-hidden="true" /> Add node</button>
          </div>)}
        {checks && <ul className="wfd-checks">{checks.map((c, i) => <li key={i} className={`wfd-${c.level}`}>{c.level}: {c.message}{c.fix ? ` — ${c.fix}` : ""}</li>)}</ul>}
        {ask?.kind === "nodes" && <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
          <span>Create {count} {d.provider_labels[savedCloud]} VM(s) for {d.group.name}? {d.provider_labels[savedCloud]} bills them until they are removed; they join your load balancer once their gateway serves the group's sites.</span>
          <select aria-label="Nodes to add" value={count} onChange={(e) => setCount(Number(e.target.value))}>{[1, 2, 3, 4].map((n) => <option key={n} value={n}>+{n}</option>)}</select>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy}
            onClick={() => run(() => api.post(`/waf/frontdoor/groups/${groupId}/nodes`, { count, confirm: true }, Q), () => { setAsk(null); load(); })}>Create</button>
          <button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button></div>}
      </div>

      {f.front_door === "lb_pair" && (
        <div className="cs-card">
          <h3><LuServer aria-hidden="true" /> RADIS LB pair</h3>
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="fd-vip">Virtual IP *</label><input id="fd-vip" value={f.lb.vip} onChange={(e) => set({ lb: { ...f.lb, vip: e.target.value } })} placeholder="10.0.0.100" />
              <span className="wo-hint">A free address in the LB nodes' subnet; DNS points at it (on a public cloud: a reserved / secondary IP the nodes may move).</span></div>
            <div className="cs-field"><label htmlFor="fd-rid">VRRP router id</label><input id="fd-rid" type="number" min={1} max={255} value={f.lb.router_id} onChange={(e) => set({ lb: { ...f.lb, router_id: e.target.value } })} />
              <span className="wo-hint">Must differ from the WAF nodes' ({d.group.mode === "active_passive" ? "active-passive group" : "51 by default"}).</span></div>
            <div className="cs-field"><label htmlFor="fd-if">Interface</label><input id="fd-if" value={f.lb.interface} onChange={(e) => set({ lb: { ...f.lb, interface: e.target.value } })} placeholder="default route NIC" /></div>
          </div>
          {d.effective === "lb_pair" && (<>
            <div className="cs-table-wrap"><table className="cs-table" aria-label="LB nodes">
              <thead><tr><th>LB node</th><th>Address</th><th>State</th><th>VRRP</th></tr></thead>
              <tbody>{(lp.lb_nodes || []).map((n) => <tr key={n.id}><td>{n.name}</td><td>{n.address || "—"}</td>
                <td><span className={`wo-pill ${n.online ? "wo-ok" : "wo-warn"}`}>{n.online ? "online" : n.job_state === "waiting" ? "waiting for the installer" : "offline"}</span></td><td>{n.ha_state || "—"}</td></tr>)}
                {!(lp.lb_nodes || []).length && <tr><td colSpan={4} className="cs-empty">No LB node yet — add the primary, then the backup.</td></tr>}</tbody></table></div>
            {(lp.lb_nodes || []).length < 2 && !dirty && <div className="wo-actions">
              <select aria-label="LB node role" value={prio} onChange={(e) => setPrio(e.target.value)}><option value="primary">primary (priority 150)</option><option value="backup">backup (priority 100)</option></select>
              <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => run(() => api.post(`/waf/frontdoor/groups/${groupId}/lb-nodes`, { priority: prio, control_url: window.location.origin }, Q), (r) => { setCmd(r.data?.data); load(); })}>
                <LuPlus aria-hidden="true" /> Add LB node</button></div>}
            {cmd && <div className="wfd-cmd"><p>Run on the LB server — bash, as root; the same VRRP password (1-8 characters) on both LB nodes; valid {cmd.expires_hours} h:</p>
              <pre>{cmd.command}</pre><Copy text={cmd.command} /></div>}
            <h4>WAF nodes behind it</h4>
            {!(lp.upstreams || []).length && <p className="cs-empty">No WAF node in the group yet — add nodes (above, or WAF → Admin → Add node); the LB pair balances to them once they serve the group's sites.</p>}
            <ul className="wfd-ups">{(lp.upstreams || []).map((u) => <li key={u.id}><span className={`wo-pill ${u.serving ? "wo-ok" : "wo-warn"}`}>{u.serving ? "in rotation" : u.why}</span> {u.name} {u.ip ? `· ${u.ip}:8080 / 8443` : ""}</li>)}</ul>
            {lp.proxy_protocol && <p className="cs-sub">The WAF nodes trust the client address in the PROXY header only from {lp.proxy_protocol.from.join(", ")}. Re-run setup on existing WAF nodes with --proxy-protocol: <code>sudo bash setup-waf.sh --reuse-config --proxy-protocol</code> (bash, in /opt/guardlynx-waf/gateway).</p>}
          </>)}
        </div>)}

      {f.front_door === "dns" && (
        <div className="cs-card">
          <h3>DNS failover</h3>
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="fd-dns">DNS provider *</label>
              <select id="fd-dns" value={f.dns_provider_id} onChange={(e) => set({ dns_provider_id: e.target.value })}>
                <option value="">— pick (WAF → Proxy → DNS providers) —</option>
                {d.dns_providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind}{p.kind === "manual" ? ": alerts only" : ""})</option>)}</select></div>
            <div className="cs-field"><label htmlFor="fd-ttl">Record TTL (s)</label><input id="fd-ttl" type="number" min={1} max={86400} value={f.dns.ttl} onChange={(e) => set({ dns: { ...f.dns, ttl: e.target.value } })} /></div>
            <div className="cs-field"><label htmlFor="fd-fc">Remove after failed checks</label><input id="fd-fc" type="number" min={1} max={10} value={f.dns.fail_checks} onChange={(e) => set({ dns: { ...f.dns, fail_checks: e.target.value } })} />
              <span className="wo-hint">One check every 30 s.</span></div>
            <div className="cs-field"><label htmlFor="fd-oc">Re-add after good checks</label><input id="fd-oc" type="number" min={1} max={10} value={f.dns.ok_checks} onChange={(e) => set({ dns: { ...f.dns, ok_checks: e.target.value } })} /></div>
          </div>
          <label className="wo-check"><input type="checkbox" checked={f.dns.enabled} onChange={(e) => set({ dns: { ...f.dns, enabled: e.target.checked } })} /> Automatic failover on</label>
          {d.effective === "dns" && !dirty && <div className="wo-actions">
            <button type="button" className="cs-btn" disabled={busy} onClick={() => run(() => api.post(`/waf/frontdoor/groups/${groupId}/dns/check`, {}, Q), (r) => setDry(r.data?.data))}>
              <LuPlay aria-hidden="true" /> Check now (dry run)</button></div>}
          {(dry || d.dns_state) && <div className="wfd-dns">
            <p>Addresses in DNS: <b>{((dry || d.dns_state).addresses || []).join(", ") || "—"}</b>{d.dns_state?.last_check ? <span className="cs-sub"> · last check {new Date(d.dns_state.last_check).toLocaleString("en-IN")}</span> : null}</p>
            {dry && <ul className="wfd-ups">{dry.members.map((m) => <li key={m.id}><span className={`wo-pill ${m.healthy ? "wo-ok" : "wo-warn"}`}>{m.why}</span> {m.name} {m.ips.join(", ")}</li>)}</ul>}
            {dry?.error && <p className="cs-msg cs-msg-err">{dry.error}</p>}
          </div>}
        </div>)}

      {d.jobs.length > 0 && <div className="cs-card">
        <div className="cs-row"><h3>Node jobs</h3><button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button></div>
        <div className="cs-table-wrap"><table className="cs-table" aria-label="Node jobs"><thead><tr><th>Node</th><th>Cloud</th><th>State</th><th>Address</th></tr></thead>
          <tbody>{d.jobs.map((j) => <tr key={j.id}><td>{j.gateway_name}{j.role === "lb" ? " (LB)" : ""}</td><td>{d.provider_labels[j.provider] || j.provider}</td>
            <td><span className={`wo-pill ${j.state === "done" ? "wo-ok" : j.state === "failed" ? "wo-err" : "wo-info"}`}>{j.state}</span> <span className="cs-sub">{j.step}</span>{j.error && <div className="cs-sub wfd-error">{j.error}</div>}</td>
            <td>{j.private_ip || "—"}{j.public_ip ? ` · ${j.public_ip}` : ""}</td></tr>)}</tbody></table></div>
      </div>}

      <div className="wo-actions wfd-save">
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !dirty}>Save</button>
        <button type="button" className="cs-btn" disabled={busy || !dirty} onClick={() => setF(toForm(d))}>Cancel</button>
        {dirty && <span className="wo-hint">Unsaved changes.</span>}
      </div>
    </form>
  );
}
