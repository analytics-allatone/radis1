/* User / computer drill-down (?user=): account facts from the latest snapshot, groups, one timeline of AD + PAM +
   Entra, Linux access, Entra facts, open alerts, and the Disable / Enable / Unlock / Reset password actions that run
   on a domain controller through the RADIS-Agent — confirmed in the page, admin / analyst gated, audited. */
import React, { useCallback, useEffect, useState } from "react";
import { LuUserX, LuUserCheck, LuKeyRound, LuLockOpen, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { Q, err, hhmm, when, n, Pill, HoursPicker, AlertsTable, Confirm } from "./common";

const DOT = { ad: "id-dot-ad", pam: "id-dot-pam", entra: "id-dot-entra" };
const SRC = { ad: "AD", pam: "PAM", entra: "Entra" };

export default function UserDrilldown({ user, domain, hours, setHours, param, onDone, canAct, canAdmin, onBlockIp }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [pw, setPw] = useState("");
  const [must, setMust] = useState(true);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const load = useCallback(async () => {
    const qs = new URLSearchParams({ hours });
    if (domain) qs.set("domain", domain);
    try { const r = await api.get(`/identity/entity/${encodeURIComponent(user)}?${qs.toString()}${param}`, Q); setData(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [user, domain, hours, param]);
  useEffect(() => { load(); }, [load]);
  const run = async (action) => {
    setBusy(true); setMsg(null); setError(null);
    const body = { user: data?.object?.name || user, action, domain: data?.domain || domain || undefined };
    if (action === "reset_password") { body.new_password = pw; body.must_change = must; }
    try { const r = await api.post("/identity/ad/action", body, Q); setMsg(r.data?.message); setConfirm(null); setPw(""); load(); onDone?.(); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  if (error && !data) return <div className="cs-msg cs-msg-err" role="alert">{error}</div>;
  if (!data) return <p className="cs-sub">Loading…</p>;
  const o = data.object;
  const a = o?.attributes || {};
  const risky = (o?.findings || []).filter((f) => f !== "privileged");
  const isComputer = o?.kind === "computer";
  const ent = data.entra || {};
  return (
    <>
      <div className="cs-row id-userhead">
        <h2 className="id-username">{o?.name || data.name}</h2>
        {o && (risky.length ? <Pill cls="wo-warn">risky</Pill> : <Pill cls="wo-ok">no finding</Pill>)}
        {(o?.findings || []).includes("privileged") && <Pill cls="wo-bad">privileged</Pill>}
        {ent.risky && <Pill cls="wo-bad">Entra risk {ent.risky.riskLevel}</Pill>}
        <span className="cs-sub">{o ? `${o.kind} in ${data.domain || "the domain"}` : "not in the latest directory snapshot"}
          {a.pwd_age_days != null ? ` · last password change ${a.pwd_age_days} d ago` : ""}{data.groups?.length ? ` · member of ${data.groups.length} privileged group(s)` : ""}</span>
        <span className="id-spacer" />
        <HoursPicker hours={hours} setHours={setHours} />
        {canAct && o && !isComputer && (
          <span className="wo-actions">
            {a.enabled !== false
              ? <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm("disable")}><LuUserX aria-hidden="true" /> Disable account</button>
              : <button type="button" className="cs-btn" onClick={() => setConfirm("enable")}><LuUserCheck aria-hidden="true" /> Enable account</button>}
            {(a.locked || (o.findings || []).includes("locked")) && <button type="button" className="cs-btn" onClick={() => setConfirm("unlock")}><LuLockOpen aria-hidden="true" /> Unlock</button>}
            {canAdmin && <button type="button" className="cs-btn" onClick={() => setConfirm("reset_password")}><LuKeyRound aria-hidden="true" /> Reset password</button>}
          </span>)}
        <button type="button" className="cs-btn" onClick={load} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && confirm !== "reset_password" && (
        <Confirm text={`${confirm === "disable" ? "Disable" : confirm === "enable" ? "Enable" : "Unlock"} the AD account ${o.name}? The command runs on a domain controller through the RADIS-Agent and is audited.`}
          action={busy ? "Working…" : confirm === "disable" ? "Disable" : confirm === "enable" ? "Enable" : "Unlock"} danger={confirm === "disable"} onYes={() => !busy && run(confirm)} onNo={() => setConfirm(null)} />)}
      {confirm === "reset_password" && (
        <Confirm text={`Reset the password of ${o.name} on a domain controller (audited):`} action={busy ? "Working…" : "Reset password"} onYes={() => !busy && pw.length >= 12 && run("reset_password")} onNo={() => setConfirm(null)}>
          <input type="password" aria-label="New password" className="wo-mono" placeholder="new password (12+ characters)" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
          <label className="wo-check"><input type="checkbox" checked={must} onChange={(e) => setMust(e.target.checked)} /> must change at next logon</label>
        </Confirm>)}
      <div className="id-grid2">
        <section className="cs-card" aria-labelledby="id-tl"><h2 id="id-tl">Timeline — AD + PAM + Entra together</h2>
          {!data.timeline.length ? <p className="cs-sub">No event for {data.sam} in the window.</p> : (
            <ul className="id-timeline">{data.timeline.map((t, i) => (
              <li key={i}><span className="wo-mono">{hhmm(t.ts)}</span><span className={`id-dot ${DOT[t.source]} ${t.severity === "critical" || t.severity === "high" ? "bad" : t.severity === "medium" ? "warn" : t.outcome === "failure" ? "warn" : "ok"}`} aria-hidden="true" />
                <span><b>{SRC[t.source]}{t.where ? ` ${String(t.where).split(".")[0]}` : ""}:</b> {t.text}{t.role === "subject" && t.source !== "entra" ? <span className="cs-sub"> (as actor)</span> : null}
                  {t.source === "entra" && t.detail?.ip ? <span className="cs-sub"> · {t.detail.ip}</span> : null}
                  {(t.source === "ad" && t.detail?.source_ip && onBlockIp) ? <button type="button" className="cs-btn id-mini" onClick={() => onBlockIp(t.detail.source_ip)}>Block {t.detail.source_ip}</button> : null}</span></li>))}</ul>)}
        </section>
        <section className="cs-card" aria-labelledby="id-facts"><h2 id="id-facts">Account facts</h2>
          <div className="cs-table-wrap"><table className="cs-table id-facts"><tbody>
            <tr><td className="cs-sub">{isComputer ? "Computer" : "SAM"}</td><td className="wo-mono">{o?.name || data.sam}{data.domain ? ` / ${data.sam}@${data.domain}` : ""}</td></tr>
            {o && <tr><td className="cs-sub">Enabled</td><td>{a.enabled === false ? <Pill cls="wo-warn">disabled</Pill> : "yes"}{a.locked ? <Pill cls="wo-bad">locked out</Pill> : null}{a.pwd_expired ? " · password expired" : ""}{a.last_logon_days != null ? ` · last logon ${a.last_logon_days} d ago` : ""}</td></tr>}
            {o && !isComputer && <tr><td className="cs-sub">Findings</td><td>{risky.length ? risky.map((f) => <Pill key={f} cls="wo-warn">{f.replace(/_/g, " ")}</Pill>) : "none"}</td></tr>}
            {o && isComputer && <tr><td className="cs-sub">OS</td><td>{a.os} {a.os_version}{(o.findings || []).length ? <Pill cls="wo-warn">{o.findings.join(", ")}</Pill> : null}</td></tr>}
            <tr><td className="cs-sub">Privileged groups</td><td>{data.groups?.length ? data.groups.join(", ") : "none"}{a.spn?.length ? <div className="cs-sub">SPN: {a.spn.join(", ")}</div> : null}</td></tr>
            <tr><td className="cs-sub">Logon workstations</td><td>{data.workstations?.length ? data.workstations.map((w) => w.terminal || w.source).filter(Boolean).slice(0, 6).join(", ") : "none seen on the DCs (30 d)"}</td></tr>
            <tr><td className="cs-sub">Linux access</td><td>{data.linux?.length ? data.linux.map((l) => `${l.host}${l.sudo ? " (sudo)" : ""}${l.ssh_keys ? ` (${l.ssh_keys} key${l.ssh_keys > 1 ? "s" : ""})` : ""}`).join(", ") : "no Linux account found in the PAM snapshots"}</td></tr>
            <tr><td className="cs-sub">Entra</td><td>{ent.signins != null || ent.roles ? <>{ent.mfa_registered === true ? "MFA registered" : ent.mfa_registered === false ? <span className="id-bad">no MFA</span> : "MFA unknown"} · {n(ent.signins)} sign-in(s) in the window{ent.roles?.length ? ` · roles: ${ent.roles.join(", ")}` : ""}{ent.risky ? ` · risk level ${ent.risky.riskLevel} (${ent.risky.riskState})` : ""}</> : "no Entra connector"}</td></tr>
            <tr><td className="cs-sub">Open alerts</td><td>{data.alerts?.length || 0}</td></tr>
          </tbody></table></div>
          <p className="cs-sub">Disable / reset run on a domain controller through the RADIS-Agent, with in-page confirmation and audit.{data.inventory_at ? ` Facts from the snapshot of ${when(data.inventory_at)}.` : ""}</p>
          {data.alerts?.length ? <AlertsTable alerts={data.alerts} /> : null}
        </section>
      </div>
    </>
  );
}

