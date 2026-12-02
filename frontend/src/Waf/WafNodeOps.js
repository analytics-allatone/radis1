import React, { useCallback, useEffect, useState } from "react";
import { LuRotateCw, LuScrollText } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import "./WafNodeOps.css";

/* v9.13.0 - WAF gateway node operations.
   NodeRestart: which route a restart takes, the acknowledgement, the outcome.
   NodeRemote:  containers, a container's log, inspect and journalctl of the host over SSH (read-only),
                and how the console reaches the host (SSH access).
   Nothing is sent before the button is pressed; a restart needs the tick box. */

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "the request failed";
const at = (v) => (v ? new Date(v).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");
const OUT_TONE = { back: "wo-ok", stopped: "wo-ok", sent: "wo-warn", not_back: "wo-bad", not_stopped: "wo-bad", failed: "wo-bad", superseded: "" };
const ROUTE_NAME = { sync: "Through the gateway (nginx and the gateway program)", cloud: "Through the cloud (the virtual machine)", ssh: "Over SSH (the container)" };
const q = { skipGlobalLoader: true };

function Copy({ text, label = "Copy" }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); } catch (e) { setDone(false); }
  };
  return <button type="button" className="cs-btn wn-copy" onClick={copy}>{done ? "Copied" : label}</button>;
}

export function RestartList({ rows }) {
  if (!rows || rows.length === 0) return null;
  return (
    <ul className="wn-restarts" aria-label="Restarts asked from the console">
      {rows.map((r) => (
        <li key={r.id} data-testid={`wn-restart-${r.id}`}>
          <div><b>{r.gateway_name}</b> <span className={`wo-pill ${OUT_TONE[r.state] || ""}`}>{r.outcome}</span></div>
          <div className="cs-sub">{at(r.requested_at)} - {r.what || "restart"} by {r.actor} - {r.route_label}{r.last_healthy ? " - it was the last healthy node of its group" : ""}</div>
          <div className="cs-sub">Before: {r.status_before}{r.error_before ? ` - last error: ${r.error_before.slice(0, 200)}` : ""}</div>
          {r.error && <div className="cs-sub wf-danger wo-wrap">{r.error}</div>}
        </li>))}
    </ul>);
}

const ACTION_NAME = { restart: "Restart", stop: "Stop", start: "Start" };

export function NodeRestart({ node, onClose, onDone, initialAction = "restart" }) {
  const [action, setAction] = useState(initialAction);   // v9.14: restart | stop | start
  const [hard, setHard] = useState(false);               // v9.14: forced
  const [plan, setPlan] = useState(null);
  const [route, setRoute] = useState(null);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [sent, setSent] = useState(null);
  const [hist, setHist] = useState([]);

  const history = useCallback(() => api.get("/waf/admin/restarts", { params: { node_id: node.id, limit: 5 }, ...q })
    .then((r) => setHist(Array.isArray(r.data?.data) ? r.data.data : [])).catch(() => {}), [node.id]);

  useEffect(() => {
    let live = true;
    setPlan(null); setAck(false); setErr(null);
    api.get(`/waf/admin/nodes/${node.id}/restart-plan`, { params: { action, hard: action === "start" ? false : hard }, ...q })
      .then((r) => { if (live) { setPlan(r.data?.data || null); setRoute(r.data?.data?.chosen || null); } })
      .catch((e) => { if (live) setErr(errText(e)); });
    return () => { live = false; };
  }, [node.id, action, hard]);
  useEffect(() => { history(); }, [history]);

  const waiting = hist.some((h) => h.state === "sent");
  useEffect(() => {
    if (!waiting) return undefined;
    const t = setInterval(history, 5000);
    return () => clearInterval(t);
  }, [waiting, history]);

  const go = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post(`/waf/admin/nodes/${node.id}/restart`, { acknowledged: action === "start" ? true : ack, route, action, hard: action === "start" ? false : hard }, q);
      setSent(r.data?.message || "Sent.");
      setAck(false);
      await history();
      if (onDone) onDone();
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };

  const usable = (plan?.routes || []).filter((r) => r.available);
  const name = ACTION_NAME[action];
  const needAck = action !== "start";
  return (
    <Drawer className="wo-drawer" title={`Restart, stop or start ${node.name}`} subtitle={plan ? `now ${plan.node.status}${plan.group ? ` - group ${plan.group.name}` : ""}` : ""} onClose={onClose} closeOnScrim={false} width="xl">
      <div className="wn-body" data-testid="wn-restart">
        <div className="wn-pickrow">
          <div className="wn-seg" role="group" aria-label="What to do">
            {Object.entries(ACTION_NAME).map(([k, l]) => (
              <button key={k} type="button" className={action === k ? "on" : ""} aria-pressed={action === k} disabled={busy}
                onClick={() => { setAction(k); setSent(null); }}>{l}</button>))}
          </div>
          {action !== "start" && (
            <div className="wn-seg" role="group" aria-label="How">
              <button type="button" className={!hard ? "on" : ""} aria-pressed={!hard} disabled={busy} onClick={() => setHard(false)}
                title="Requests in progress may finish; the system shuts down cleanly">Soft</button>
              <button type="button" className={hard ? "on" : ""} aria-pressed={hard} disabled={busy} onClick={() => setHard(true)}
                title="At once: requests in progress are cut, no clean shutdown">Hard</button>
            </div>)}
        </div>
        {action !== "start" && <p className="cs-sub">{hard ? "Hard: at once. Requests in progress are cut and nothing waits for a clean shutdown. For a node that hangs."
          : "Soft: requests in progress may finish and the system shuts down cleanly. Use this unless the node hangs."}</p>}
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {sent && <div className="cs-msg cs-msg-ok" role="status">{sent} This page shows below how it ended.</div>}
        {!plan && !err && <div className="cs-sub" role="status">Looking at how this node can be reached...</div>}
        {plan && (<>
          {plan.node.last_error && <p className="cs-sub wo-wrap">Its last error: <span className="wf-danger">{plan.node.last_error.slice(0, 300)}</span></p>}
          {plan.refuse && <div className="cs-msg cs-msg-err" role="alert">Not possible: {plan.refuse}.</div>}
          {!plan.refuse && (<>
            <h4 className="wn-h">How it is done</h4>
            <div className="wn-routes" role="radiogroup" aria-label="Route">
              {plan.routes.map((r) => (
                <label key={r.route} className={`wn-route ${r.available ? "" : "off"} ${route === r.route ? "on" : ""}`}>
                  <input type="radio" name="wn-route" value={r.route} checked={route === r.route} disabled={!r.available || busy}
                    onChange={() => { setRoute(r.route); setAck(false); }} />
                  <span><b>{ROUTE_NAME[r.route]}</b>{plan.chosen === r.route ? <span className="wo-pill wo-ok wn-rec">suggested</span> : null}
                    <span className="cs-sub wn-block">{r.available ? r.does : `Not possible: ${r.why_not}.`}</span></span>
                </label>))}
            </div>
            {usable.length === 0 && (
              <div className="cs-msg cs-msg-err" role="alert">The console cannot {action} this node by any route{action !== "start" && " in this way"}. Run the commands below on the gateway host,
                or set up SSH access (Host logs) so the console can do it next time.</div>)}
            {usable.length > 0 && (
              <div className={`wn-ack ${plan.last_healthy ? "danger" : ""}`}>
                {needAck ? (
                  <label className="wn-check"><input type="checkbox" checked={ack} disabled={busy} onChange={(e) => setAck(e.target.checked)} />
                    <span>{plan.acknowledge}</span></label>)
                  : <span>Start {node.name}? Starting interrupts nothing; the node serves again once it reports to the console.</span>}
                <div className="wn-btns">
                  <button type="button" className={`cs-btn ${needAck ? "cs-btn-danger" : "cs-btn-primary"}`} disabled={(needAck && !ack) || !route || busy} onClick={go}>
                    <LuRotateCw aria-hidden="true" /> {busy ? "Sending..." : `${hard && needAck ? "Hard " + name.toLowerCase() : name} ${node.name} now`}</button>
                  <button type="button" className="cs-btn" disabled={busy} onClick={onClose}>Cancel</button>
                </div>
              </div>)}
          </>)}
          <h4 className="wn-h">On the gateway host itself</h4>
          <p className="cs-sub">{plan.console_note}</p>
          <pre className="wn-pre" tabIndex={0}>{plan.host_commands}</pre>
          <Copy text={plan.host_commands} label="Copy the commands" />
        </>)}
        {hist.length > 0 && (<><h4 className="wn-h">Restarts, stops and starts of this node</h4><RestartList rows={hist} /></>)}
      </div>
    </Drawer>);
}

function Access({ node, info, onSaved }) {
  const a = info.access;
  const [f, setF] = useState({ host: a?.host || info.suggested_host || "", port: a?.port || 22, username: a?.username || "guardlynx",
    use_sudo: a ? a.use_sudo : true, container: a?.container || "sentinel-waf", ssh_key_id: a?.ssh_key_id || 0 });
  const akey = JSON.stringify(a || null);
  useEffect(() => {                                // what the server stored replaces the form (after Save, or the one-step setup)
    const x = JSON.parse(akey);
    if (x) setF({ host: x.host, port: x.port, username: x.username, use_sudo: x.use_sudo, container: x.container, ssh_key_id: x.ssh_key_id || 0 });
  }, [akey]);
  const usable = (info.keys || []).filter((k) => k.has_private_key);
  const withKey = Number(f.ssh_key_id) > 0;
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [forget, setForget] = useState(false);
  const [remove, setRemove] = useState(false);
  const call = async (fn, ok) => {
    setBusy(true); setMsg(null);
    try { const r = await fn(); const d = r.data?.data || {};
      if (d.ok === false) setMsg({ ok: false, text: d.error || d.note || "the test failed" });
      else setMsg({ ok: true, text: typeof ok === "function" ? ok(d) : ok });
      await onSaved();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const dirty = !a || a.host !== f.host.trim() || Number(a.port) !== Number(f.port) || a.username !== f.username.trim() || a.use_sudo !== f.use_sudo || a.container !== f.container.trim() || Number(a.ssh_key_id || 0) !== Number(f.ssh_key_id || 0);
  return (
    <div className="wn-access">
      {!info.library && <div className="cs-msg cs-msg-err" role="alert">The SSH library (asyncssh) is not installed on the RADIS server, so the console cannot connect to hosts: pip install asyncssh, then restart the server.</div>}
      <p className="cs-sub">The console signs in to the host and runs only its fixed commands: the listed read-only ones, the container restart
        when you press Restart, and the update when you press Update. It never opens a shell.</p>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      {!a && info.creation_key && (
        <div className="wn-ack" role="group" aria-label="Creation key">
          <span>This machine was created with the SSH key <b>{info.creation_key.name}</b>, whose private key is stored. One step sets the access up
            ({info.suggested_user}@{info.suggested_host || "its address"}) and tests it; nothing has to be run on the host.</span>
          <div className="wn-btns"><button type="button" className="cs-btn cs-btn-primary" disabled={busy}
            onClick={() => call(() => api.post(`/waf/admin/nodes/${node.id}/access/creation-key`, {}, q), (d) => `Signed in with ${d.key?.name}. Host key ${d.host_key_fingerprint} stored now.`)}>{busy ? "Working..." : "Set up with the creation key"}</button></div>
        </div>)}
      {!a && !info.creation_key && (info.attached_without_private || []).length > 0 && (
        <p className="cs-sub">This machine was created with the SSH key {info.attached_without_private.join(", ")}. Add its private key under Administration, Cloud &amp; SSH keys
          and the console signs in with it - nothing has to be run on the host.</p>)}
      <div className="cs-field"><label htmlFor="wn-key">Sign in with</label>
        <select id="wn-key" value={f.ssh_key_id} disabled={busy} onChange={(e) => {
          const id = Number(e.target.value);
          setF({ ...f, ssh_key_id: id, username: id && f.username === "guardlynx" ? (info.suggested_user || "opc") : (!id && f.username === "root" ? "guardlynx" : f.username) });
        }}>
          <option value={0}>the console's own key (the host is prepared once with the lines below)</option>
          {usable.map((k) => <option key={k.id} value={k.id}>{k.name}{k.attached ? " - attached when this machine was created" : ""}</option>)}
        </select>
        {usable.length === 0 && <span className="cs-sub">To sign in with the key that was attached when the machine was created, add its private key under Administration, Cloud &amp; SSH keys.</span>}</div>
      <div className="wn-grid">
        <div className="cs-field"><label htmlFor="wn-host">Host (address the console can reach)</label>
          <input id="wn-host" value={f.host} disabled={busy} onChange={(e) => setF({ ...f, host: e.target.value })} placeholder="203.0.113.7" /></div>
        <div className="cs-field"><label htmlFor="wn-port">Port</label>
          <input id="wn-port" type="number" min="1" max="65535" value={f.port} disabled={busy} onChange={(e) => setF({ ...f, port: e.target.value })} /></div>
        <div className="cs-field"><label htmlFor="wn-user">User on the host</label>
          <input id="wn-user" value={f.username} disabled={busy} onChange={(e) => setF({ ...f, username: e.target.value })} /></div>
        <div className="cs-field"><label htmlFor="wn-cont">Gateway container</label>
          <input id="wn-cont" value={f.container} disabled={busy} onChange={(e) => setF({ ...f, container: e.target.value })} /></div>
      </div>
      <label className="wn-check"><input type="checkbox" checked={f.use_sudo} disabled={busy} onChange={(e) => setF({ ...f, use_sudo: e.target.checked })} />
        <span>use sudo for the container tool and journalctl (needed with podman as installed by setup-waf.sh; untick when the user is in the docker group)</span></label>
      <div className="wn-btns">
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !dirty || !f.host.trim() || !f.username.trim()}
          onClick={() => call(() => api.put(`/waf/admin/nodes/${node.id}/access`, { ...f, host: f.host.trim(), username: f.username.trim(), container: f.container.trim(), port: Number(f.port), ssh_key_id: Number(f.ssh_key_id) || null }, q), withKey ? "Saved. Press Test." : "Saved. Put the key on the host (below), then press Test.")}>Save</button>
        <button type="button" className="cs-btn" disabled={busy || !a || dirty}
          onClick={() => call(() => api.post(`/waf/admin/nodes/${node.id}/access/test`, {}, q), (d) => `Connected. ${d.runtime ? `${d.runtime} holds the gateway container.` : ""} Host key ${d.host_key_fingerprint}${d.host_key_first_seen ? " stored now" : " matches the stored one"}.`)}>{busy ? "Working..." : "Test"}</button>
        {a && !remove && <button type="button" className="cs-btn" disabled={busy} onClick={() => setRemove(true)}>Remove access</button>}
      </div>
      {remove && (
        <div className="wn-ack" role="group" aria-label="Remove SSH access">
          <span>Remove the stored SSH access of {node.name}? The console can then no longer read its containers or restart it over SSH. The key on the host is not touched.</span>
          <div className="wn-btns"><button type="button" className="cs-btn cs-btn-danger" disabled={busy}
            onClick={() => { setRemove(false); call(() => api.delete(`/waf/admin/nodes/${node.id}/access`, q), "SSH access removed."); }}>Remove</button>
            <button type="button" className="cs-btn" onClick={() => setRemove(false)}>Cancel</button></div>
        </div>)}
      {a && (
        <dl className="wn-dl">
          <dt>State</dt><dd>{a.ready ? <span className="wo-pill wo-ok">ready</span> : <span className="wo-pill wo-warn">not tested</span>}
            {a.last_test_at ? ` last Test ${at(a.last_test_at)}` : ""}</dd>
          {a.last_test_error && (<><dt>Last Test</dt><dd className="wf-danger wo-wrap">{a.last_test_error}</dd></>)}
          <dt>Container tool</dt><dd>{a.runtime || "found by Test"}</dd>
          <dt>Host key</dt><dd className="wo-mono wo-wrap">{a.host_key_fingerprint || "stored at the first Test"}{a.host_key_at ? ` (since ${at(a.host_key_at)})` : ""}
            {a.host_key_fingerprint && !forget && <> <button type="button" className="cs-btn wn-copy" disabled={busy} onClick={() => setForget(true)}>Forget the host key</button></>}</dd>
        </dl>)}
      {forget && (
        <div className="wn-ack danger" role="group" aria-label="Forget the host key">
          <span>Only when the host was reinstalled or its SSH key was changed on purpose. If it was not, a changed key means something else answers at this address.</span>
          <div className="wn-btns"><button type="button" className="cs-btn cs-btn-danger" disabled={busy}
            onClick={() => { setForget(false); call(() => api.post(`/waf/admin/nodes/${node.id}/access/forget-host-key`, { acknowledged: true }, q), "Host key forgotten. Press Test to store the key the host presents now."); }}>The host was reinstalled - forget its key</button>
            <button type="button" className="cs-btn" onClick={() => setForget(false)}>Cancel</button></div>
        </div>)}
      {withKey ? (
        <p className="cs-sub">With this key nothing has to be prepared on the host: the user is the one the key was given to when the machine was created
          (opc on Oracle Linux, ubuntu on Ubuntu, root on Linode). Save, then Test.</p>
      ) : info.identity ? (<>
        <h4 className="wn-h">Once, on the gateway host</h4>
        <p className="cs-sub">These lines create the user, let the console's key in, and allow that user exactly: list containers, read a container's log,
          inspect, restart the gateway container, and read the journal. Console key {info.identity.fingerprint}.</p>
        <pre className="wn-pre" tabIndex={0}>{info.setup}</pre>
        <Copy text={info.setup || ""} label="Copy the lines" />
      </>) : <p className="cs-sub">The console's key is created when you press Save; the lines to run on the host appear here then.</p>}
    </div>);
}

const TABS = [["ps", "Containers"], ["logs", "Container log"], ["inspect", "Inspect"], ["journal", "System journal"], ["access", "SSH access"]];

export function NodeRemote({ node, onClose }) {
  const [info, setInfo] = useState(null);
  const [tab, setTab] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState(null);
  const [container, setContainer] = useState("");
  const [unit, setUnit] = useState("sentinel-waf-ha");
  const [tail, setTail] = useState(200);
  const [names, setNames] = useState([]);

  const loadInfo = useCallback(async () => {
    try {
      const r = await api.get(`/waf/admin/nodes/${node.id}/access`, q);
      const d = r.data?.data || null;
      setInfo(d);
      setContainer((c) => c || d?.access?.container || "sentinel-waf");
      return d;
    } catch (e) { setErr(errText(e)); return null; }
  }, [node.id]);

  const run = useCallback(async (action, extra = {}) => {
    setBusy(true); setOut(null); setErr(null);
    try {
      const r = await api.post(`/waf/admin/nodes/${node.id}/remote`, { action, ...extra }, q);
      const d = r.data?.data || {};
      setOut(d);
      if (action === "ps" && d.ok) setNames((d.containers || []).map((c) => c.name));
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  }, [node.id]);

  useEffect(() => {
    loadInfo().then((d) => {
      if (d?.access?.ready) { setTab("ps"); run("ps"); } else setTab("access");
    });
  }, [loadInfo, run]);

  const ready = !!info?.access?.ready;
  const pick = (t) => { setTab(t); setOut(null); setErr(null); if (t === "ps" && ready) run("ps"); };
  const fetchNow = () => (tab === "logs" ? run("logs", { container, tail: Number(tail) }) : tab === "inspect" ? run("inspect", { container })
    : tab === "journal" ? run("journal", { unit, tail: Number(tail) }) : run("ps"));

  return (
    <Drawer className="wo-drawer" title={`Logs and containers - ${node.name}`} onClose={onClose} closeOnScrim={false} width="xl"
      subtitle={info?.access ? `${info.access.username}@${info.access.host}${info.access.runtime ? ` - ${info.access.runtime}` : ""} - read-only` : "over SSH from the console - read-only"}>
      <div className="wn-body" data-testid="wn-remote">
        <div className="wn-tabs" role="tablist" aria-label="What to read">
          {TABS.map(([k, l]) => <button key={k} type="button" role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""}
            disabled={k !== "access" && !ready} onClick={() => pick(k)}>{l}</button>)}
        </div>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {!info && !err && <div className="cs-sub" role="status">Loading...</div>}
        {info && !ready && tab !== "access" && <div className="cs-empty">SSH access to this host is not set up yet: open SSH access.</div>}
        {info && tab === "access" && <Access node={node} info={info} onSaved={loadInfo} />}
        {info && ready && tab && tab !== "access" && (<>
          <div className="wn-bar">
            {(tab === "logs" || tab === "inspect") && (
              <div className="cs-field"><label htmlFor="wn-c">Container</label>
                {names.length > 0 ? <select id="wn-c" value={container} onChange={(e) => setContainer(e.target.value)}>
                  {[...new Set([container, ...names])].filter(Boolean).map((n) => <option key={n} value={n}>{n}</option>)}</select>
                  : <input id="wn-c" value={container} onChange={(e) => setContainer(e.target.value)} />}</div>)}
            {tab === "journal" && (
              <div className="cs-field"><label htmlFor="wn-u">Unit</label>
                <input id="wn-u" list="wn-units" value={unit} onChange={(e) => setUnit(e.target.value)} />
                <datalist id="wn-units">{(info.units || []).map((u) => <option key={u} value={u} />)}</datalist></div>)}
            {(tab === "logs" || tab === "journal") && (
              <div className="cs-field"><label htmlFor="wn-t">Last lines</label>
                <select id="wn-t" value={tail} onChange={(e) => setTail(e.target.value)}>{[50, 200, 500, 1000, 2000].map((n) => <option key={n} value={n}>{n}</option>)}</select></div>)}
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={fetchNow}>{busy ? "Reading from the host..." : tab === "ps" ? "Refresh" : "Read"}</button>
          </div>
          {out && out.ok === false && <div className="cs-msg cs-msg-err" role="alert">{out.error}</div>}
          {out?.ok && out.action === "ps" && (out.containers.length === 0 ? <div className="cs-empty">The container tool lists no container on this host.</div> : (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>Container</th><th>Image</th><th>Status</th><th aria-label="actions" /></tr></thead>
              <tbody>{out.containers.map((c) => (
                <tr key={c.name}><td><b>{c.name}</b></td><td className="wo-mono wo-wrap">{c.image}</td>
                  <td><span className={`wo-pill ${/^up/i.test(c.status) ? (/unhealthy/i.test(c.status) ? "wo-warn" : "wo-ok") : "wo-bad"}`}>{c.status}</span></td>
                  <td><div className="wo-actions"><button type="button" className="cs-btn" aria-label={`Log of ${c.name}`}
                    onClick={() => { setContainer(c.name); setTab("logs"); run("logs", { container: c.name, tail: Number(tail) }); }}>Log</button>
                    <button type="button" className="cs-btn" aria-label={`Inspect ${c.name}`}
                      onClick={() => { setContainer(c.name); setTab("inspect"); run("inspect", { container: c.name }); }}>Inspect</button></div></td></tr>))}</tbody>
            </table></div>))}
          {out?.ok && (out.action === "logs" || out.action === "journal") && (<>
            <p className="cs-sub">{out.lines} line(s) of {out.target} on {out.host}{out.truncated ? " (the oldest part was cut: ask for fewer lines)" : ""}. Values that look like secrets are shown as ***.</p>
            {out.text ? <pre className="wn-pre wn-log" tabIndex={0}>{out.text}</pre> : <div className="cs-empty">Nothing was written in this range.</div>}
            {out.text && <Copy text={out.text} label="Copy" />}
          </>)}
          {out?.ok && out.action === "inspect" && (<>
            {out.summary && (
              <dl className="wn-dl">
                <dt>State</dt><dd>{out.summary.status}{out.summary.health ? ` - health ${out.summary.health}` : ""}{out.summary.oom_killed ? " - ended for lack of memory (OOM)" : ""}</dd>
                <dt>Started</dt><dd>{out.summary.started_at}</dd>
                <dt>Restarts</dt><dd>{out.summary.restart_count ?? "not reported"}{out.summary.restart_policy ? ` - policy ${out.summary.restart_policy}` : ""}</dd>
                {out.summary.exit_code ? (<><dt>Last exit code</dt><dd>{out.summary.exit_code}{out.summary.error ? ` - ${out.summary.error}` : ""}</dd></>) : null}
                <dt>Image</dt><dd className="wo-mono wo-wrap">{out.summary.image}</dd>
                <dt>Network</dt><dd>{out.summary.network_mode}</dd>
                <dt>Environment</dt><dd className="wo-mono wo-wrap">{(out.summary.env || []).map((e) => <div key={e}>{e}</div>)}</dd>
                <dt>Mounts</dt><dd className="wo-mono wo-wrap">{(out.summary.mounts || []).map((m) => <div key={m}>{m}</div>)}</dd>
              </dl>)}
            <details><summary>The whole document (secrets shown as ***)</summary><pre className="wn-pre wn-log" tabIndex={0}>{out.json}</pre></details>
          </>)}
        </>)}
      </div>
    </Drawer>);
}

export function NodeOpsButtons({ node, onRestart, onRemote }) {
  return (<>
    <button type="button" className="cs-btn" aria-label={`Restart ${node.name}`} title="Restart, stop or start this node" onClick={() => onRestart(node)}><LuRotateCw aria-hidden="true" /> Restart / stop</button>
    <button type="button" className="cs-btn" aria-label={`Logs and containers of ${node.name}`} onClick={() => onRemote(node)}><LuScrollText aria-hidden="true" /> Host logs</button>
  </>);
}

/* v9.15 - update the chosen gateway nodes, one after the other. */
const UP_TONE = { done: "wo-ok", running: "wo-warn", waiting: "", failed: "wo-bad", skipped: "", not_started: "" };
const UP_NAME = { done: "updated", running: "updating now", waiting: "waiting", failed: "failed", skipped: "skipped", not_started: "not started" };
const JOB_NAME = { running: "running", done: "finished", failed: "stopped at a failed node", stopped: "stopped", interrupted: "interrupted by a server restart" };

export function GatewayUpdates({ onChanged }) {
  const [d, setD] = useState(null);
  const [sel, setSel] = useState([]);              // node ids, in the order they were ticked = the order of the update
  const [ack, setAck] = useState(false);
  const [last, setLast] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [openLog, setOpenLog] = useState(null);
  const load = useCallback(() => api.get("/waf/admin/gateway-updates", q)
    .then((r) => { const x = r.data?.data; setD(x && Array.isArray(x.nodes) ? x : null); }).catch((e) => setMsg({ ok: false, text: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  const running = !!d?.running;
  useEffect(() => {
    if (!running) return undefined;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [running, load]);
  const wasRunning = React.useRef(false);
  useEffect(() => { if (wasRunning.current && !running && onChanged) onChanged(); wasRunning.current = running; }, [running, onChanged]);
  if (!d) return msg ? <div className="cs-msg cs-msg-err" role="alert">{msg.text}</div> : null;
  const by = Object.fromEntries(d.nodes.map((n) => [n.id, n]));
  const can = d.nodes.filter((n) => n.can_update);
  const outdated = d.nodes.filter((n) => n.needs_update);
  const picked = sel.filter((i) => by[i]?.can_update);
  const needLast = picked.some((i) => by[i].last_healthy);
  const toggle = (id) => { setSel((x) => (x.includes(id) ? x.filter((i) => i !== id) : [...x, id])); setAck(false); setMsg(null); };
  const start = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post("/waf/admin/gateway-updates", { node_ids: picked, acknowledged: true, allow_last: needLast && last }, q);
      setMsg({ ok: true, text: r.data?.message || "Started." }); setSel([]); setAck(false); setLast(false);
      await load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const setup = async (n) => {                    // v9.15.1: SSH access in one step, with the key the machine was created with
    setBusy(true); setMsg(null);
    try {
      const r = await api.post(`/waf/admin/nodes/${n.id}/access/creation-key`, {}, q);
      const x = r.data?.data || {};
      setMsg(x.ok === false ? { ok: false, text: `${n.name}: ${x.error || x.note || "the test did not succeed"}` } : { ok: true, text: `${n.name}: ${r.data?.message}` });
      await load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const stop = async () => {
    setBusy(true);
    try { const r = await api.post(`/waf/admin/gateway-updates/${d.job.id}/stop`, {}, q); setMsg({ ok: true, text: r.data?.message }); await load(); }
    catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const j = d.job;
  return (
    <div className="cs-card wn-up" data-testid="wn-updates">
      <div className="wn-up-head">
        <h2>Update gateways</h2>
        <span className="cs-sub">This server offers gateway {d.latest_version || "(no package)"}. {outdated.length === 0 ? "Every node is on it." : `${outdated.length} node(s) run an older version.`}</span>
      </div>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      {!running && (<>
        <p className="cs-sub">Tick the nodes to update. They are updated one after the other, in the order you tick them: the console starts the update on
          the host over SSH, waits until that node reports the new version, and only then starts the next. A node that fails stops the rest; its own update rolls back by itself.</p>
        <ul className="wn-up-list">
          {d.nodes.map((n) => {
            const pos = picked.indexOf(n.id);
            return (
              <li key={n.id} className={pos >= 0 ? "on" : ""}>
                <label className="wn-check">
                  <input type="checkbox" checked={pos >= 0} disabled={busy || !n.can_update} onChange={() => toggle(n.id)} aria-label={`Update ${n.name}`} />
                  <span><b>{n.name}</b> <span className="cs-sub">{n.version || "version not known"}{n.group ? ` - group ${n.group}` : ""} - {n.status}</span>
                    {pos >= 0 && <span className="wo-pill wo-ok wn-rec">{pos + 1}{pos === 0 ? " - first" : ""}</span>}
                    {n.can_update && n.last_healthy && <span className="wo-pill wo-warn wn-rec">only healthy node of its group</span>}
                    {!n.can_update && <span className="cs-sub wn-block">Cannot be updated from here: {n.why_not}.</span>}</span>
                </label>
                {n.creation_key && <button type="button" className="cs-btn wn-copy" disabled={busy} aria-label={`Set up ${n.name} with the creation key`} onClick={() => setup(n)}>Set up with the creation key</button>}
              </li>);
          })}
        </ul>
        {can.length > 0 && (
          <div className="wn-btns">
            <button type="button" className="cs-btn" disabled={busy} onClick={() => { setSel(can.filter((n) => !n.last_healthy).map((n) => n.id)); setAck(false); }}>Tick every node that can be updated</button>
            {sel.length > 0 && <button type="button" className="cs-btn" disabled={busy} onClick={() => { setSel([]); setAck(false); }}>Clear</button>}
          </div>)}
        {picked.length > 0 && (
          <div className={`wn-ack ${needLast ? "danger" : ""}`}>
            <span>Order: {picked.map((i) => by[i].name).join(" , then ")}.</span>
            {needLast && (
              <label className="wn-check"><input type="checkbox" checked={last} disabled={busy} onChange={(e) => setLast(e.target.checked)} />
                <span>{picked.filter((i) => by[i].last_healthy).map((i) => by[i].name).join(", ")} is the only healthy node of its group: while it restarts NOTHING serves that group's sites. Update it anyway.</span></label>)}
            <label className="wn-check"><input type="checkbox" checked={ack} disabled={busy} onChange={(e) => setAck(e.target.checked)} />
              <span>Each node restarts for 10 to 30 seconds while it is updated and drops the connections it is serving; the other nodes of its group serve meanwhile. I want to update {picked.length === 1 ? "this node" : `these ${picked.length} nodes`} now.</span></label>
            <div className="wn-btns">
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !ack || (needLast && !last)} onClick={start}>{busy ? "Starting..." : `Update ${picked.length} node(s) to ${d.latest_version}`}</button>
              <button type="button" className="cs-btn" disabled={busy} onClick={() => { setSel([]); setAck(false); }}>Cancel</button>
            </div>
          </div>)}
      </>)}
      {j && (
        <div className="wn-up-job" role="group" aria-label="Update job">
          <h3 className="wn-h">{running ? "Updating now" : "Last update"} - {JOB_NAME[j.state] || j.state} - {j.done} of {j.total} updated to {j.target_version} <span className="cs-sub">by {j.actor}, {at(j.created_at)}</span></h3>
          <ol className="wn-up-steps">
            {j.nodes.map((n) => (
              <li key={n.id} data-testid={`wn-up-node-${n.id}`}>
                <div><b>{n.name}</b> <span className={`wo-pill ${UP_TONE[n.state] || ""}`}>{UP_NAME[n.state] || n.state}</span>
                  <span className="cs-sub"> {n.from || "?"}{n.to ? ` to ${n.to}` : ""}</span></div>
                {n.message && <div className={`cs-sub wo-wrap ${n.state === "failed" ? "wf-danger" : ""}`}>{n.message}</div>}
                {n.log && (<>
                  <button type="button" className="cs-btn wn-copy" aria-expanded={openLog === n.id} onClick={() => setOpenLog(openLog === n.id ? null : n.id)}>{openLog === n.id ? "Hide the output" : "Show the output of the update"}</button>
                  {openLog === n.id && <pre className="wn-pre wn-log" tabIndex={0}>{n.log}</pre>}
                </>)}
              </li>))}
          </ol>
          {running && (
            <div className="wn-btns">
              <button type="button" className="cs-btn" disabled={busy || j.stop_requested} onClick={stop}>{j.stop_requested ? "Stops after the node in progress" : "Stop after the node in progress"}</button>
            </div>)}
        </div>)}
    </div>);
}
