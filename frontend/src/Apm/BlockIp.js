import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { LuShieldBan, LuX } from "react-icons/lu";

import api from "../api/api";
import { fmtNum } from "./apmFormat";

/*
 * v9.16.1 - "Block this address", opened by a click on a request's client IP.
 * Nothing is blocked until Block is pressed. The block is the console's own (Response -> Blocking): a deny entry on the
 * WAF gateways' sites and / or a firewall rule on machines with an agent. WebLogic itself is not changed: behind a web
 * server it never sees the visitor's connection, so the places that can stop the visitor are in front of it.
 */
const TERMS = [["1", "1 hour"], ["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["", "until I release it"]];
const Q = { skipGlobalLoader: true };
const when = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "");

export default function BlockIp({ ip, request, onClose }) {
  const [st, setSt] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [onSites, setOnSites] = useState(true);
  const [scope, setScope] = useState("agents");
  const [term, setTerm] = useState("24");
  const [reason, setReason] = useState(request?.path ? `APM: ${request.method || ""} ${request.path}`.slice(0, 180) : "APM: blocked from a request");
  const [sure, setSure] = useState(false);
  const closeRef = useRef(null);

  const load = useCallback(() => api.get("/apm/client-block", { params: { ip }, ...Q })
    .then((r) => {
      const d = r.data?.data; setSt(d); setErr(null);
      if (d && !(d.seen_by?.web || []).length) setScope((s) => (s === "agents" ? "none" : s));
      if (d && !d.waf_sites) setOnSites(false);
    })
    .catch((e) => setErr(e?.response?.data?.detail || e.message)), [ip]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { closeRef.current?.focus(); }, []);
  // Esc closes this box only - not the page under it (the APM page listens for Esc on the window)
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") { e.stopImmediatePropagation(); onClose(); } };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [onClose]);

  const webAgents = [...new Set((st?.seen_by?.web || []).map((w) => w.agent_name))];
  const risky = !!st && (st.private || (st.own_machines || []).length > 0);
  const nothing = !onSites && scope === "none";
  const block = async () => {
    setBusy(true); setErr(null); setMsg(null);
    try {
      const r = await api.post("/response/block", {
        ip, reason: reason.trim() || undefined, deny_on_sites: onSites, direction: "inbound", scope,
        ...(scope === "agents" ? { scope_agents: webAgents } : {}), ...(term ? { expires_hours: Number(term) } : {}),
      }, Q);
      setMsg(r.data?.message || `${ip} blocked`);
      await load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    setBusy(false);
  };
  const release = async () => {
    setBusy(true); setErr(null); setMsg(null);
    try {
      const r = await api.post("/response/unblock", { ip }, Q);
      setMsg(r.data?.message || `${ip} released`);
      await load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    setBusy(false);
  };
  // the box is drawn outside the table, but React still passes its events to the table row that opened it
  const stop = (e) => e.stopPropagation();
  const b = st?.block;

  return createPortal(
    <div className="apm-blockwrap" onClick={(e) => { stop(e); if (e.target === e.currentTarget) onClose(); }}
      onKeyDown={stop}>
      <div className="apm-blockbox cs-card" role="dialog" aria-modal="true" aria-labelledby="apm-block-title">
        <div className="apm-blockhead">
          <h2 id="apm-block-title"><LuShieldBan aria-hidden="true" /> Block the address <code className="apm-mono">{ip}</code></h2>
          <button type="button" className="apm-close" ref={closeRef} onClick={onClose} aria-label="Close this box"><LuX aria-hidden="true" /></button>
        </div>
        {!st && !err && <div className="cs-sub" role="status">Looking up this address…</div>}
        {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {st && (<>
          <p className="cs-sub" data-testid="block-seen">
            Last {st.window_hours} h: {(st.seen_by.web || []).length
              ? (st.seen_by.web || []).map((w) => `${fmtNum(w.requests)} sampled request(s) in the ${w.server} log of ${w.agent_name}`).join("; ")
              : "in no web server's access log as the client"}
            {st.seen_by.gateway_requests ? `; ${fmtNum(st.seen_by.gateway_requests)} request(s) through the WAF gateways` : ""}.
          </p>
          {st.blocked && (
            <div className="apm-range" data-testid="block-state">
              <span><b>This address is blocked now.</b>{" "}
                {b ? <>By {b.created_by || "the console"}{b.reason ? ` - ${b.reason}` : ""}; firewall rule on {b.scope === "all" ? "every machine with an agent"
                  : b.scope === "agents" ? (b.scope_agents || []).join(", ") || "selected machines" : b.scope === "groups" ? "selected groups" : "no machine"}
                  {b.expires_at ? `; ends ${when(b.expires_at)}` : "; until released"}.</> : null}
                {(st.denied_on_sites || []).length ? ` Denied on the site(s) ${st.denied_on_sites.map((x) => x.hostname).join(", ")}.` : ""}</span>
              <button type="button" className="cs-btn" disabled={busy} onClick={release}>Release the block</button>
            </div>)}
          {(st.own_machines || []).length > 0 && (
            <div className="cs-msg cs-msg-err" data-testid="block-own">This address belongs to <b>{st.own_machines.map((m) => m.host_name || m.agent_name).join(", ")}</b>, a machine
              with a RADIS agent. Blocking it cuts that machine off from the others.</div>)}
          {st.private && !(st.own_machines || []).length && (
            <div className="cs-msg cs-msg-warn" data-testid="block-private">This is an address inside your own network. It may be a load balancer or a proxy: blocking it blocks
              everyone who comes through it.</div>)}
          <fieldset className="apm-blockform" disabled={busy}>
            <legend>{st.blocked ? "Change the block" : "Where to block it"}</legend>
            <label className="apm-check"><input type="checkbox" checked={onSites} disabled={!st.waf_sites} onChange={(e) => setOnSites(e.target.checked)} />
              <span>On the WAF gateways - add it to the deny list of {st.waf_sites ? `the ${st.waf_sites} protected site(s)` : "protected sites (there are none)"}</span></label>
            <div role="radiogroup" aria-label="Firewall on machines" className="apm-blockradios">
              <label className="apm-check"><input type="radio" name="apm-block-scope" checked={scope === "agents"} disabled={!webAgents.length} onChange={() => setScope("agents")} />
                <span>Firewall of the web server machine(s) that saw it{webAgents.length ? `: ${webAgents.join(", ")}` : " (none saw it)"}</span></label>
              <label className="apm-check"><input type="radio" name="apm-block-scope" checked={scope === "all"} onChange={() => setScope("all")} />
                <span>Firewall of every machine with an agent</span></label>
              <label className="apm-check"><input type="radio" name="apm-block-scope" checked={scope === "none"} onChange={() => setScope("none")} />
                <span>No machine firewall</span></label>
            </div>
            <label className="apm-blockrow"><span>For how long</span>
              <select value={term} onChange={(e) => setTerm(e.target.value)} aria-label="For how long">
                {TERMS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
            <label className="apm-blockrow"><span>Reason (kept in the audit log)</span>
              <input type="text" value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} aria-label="Reason" /></label>
            {risky && <label className="apm-check"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />
              <span>I have read the warning above and want to block this address</span></label>}
          </fieldset>
          <p className="cs-sub">Incoming connections from the address are dropped. A machine's firewall stops it only where the visitor connects to that machine directly;
            behind a load balancer or the WAF gateway, the gateway's deny list is what stops it. <b>WebLogic itself is not changed</b>: behind a web server it sees the
            web server as its client, never the visitor, so the block is placed in front of it. Every block and release is in the audit log and under Response → Blocking.</p>
          <div className="cs-filters apm-blockactions">
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy || nothing || (risky && !sure)} onClick={block}>
              {busy ? "Working…" : st.blocked ? "Save the block" : "Block this address"}</button>
            <button type="button" className="cs-btn" onClick={onClose}>{msg ? "Close" : "Cancel"}</button>
            {nothing && <span className="cs-sub">Choose at least one place.</span>}
          </div>
        </>)}
      </div>
    </div>, document.body);
}
