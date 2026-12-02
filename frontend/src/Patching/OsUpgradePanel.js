/* OS version upgrade (v9.3, admin only, two steps - never one click).
   1. Pre-check: leapp preupgrade (Oracle Linux / RHEL / Alma / Rocky 7->8, 8->9), do-release-upgrade -c (Ubuntu),
      Windows: the feature update Windows Update offers, or setup.exe /compat scanonly from an ISO path.
   2. Upgrade: only when that agent's pre-check passed within 24 h, a snapshot / backup is acknowledged and the
      admin types the host name. The machine is offline for a long time; the job verifies the new OS version. */
import React, { useCallback, useEffect, useRef, useState } from "react";

import { errText, osUpgradeStatus, startOsCheck, startOsUpgrade, hostnameMatches, when, osLabel, checkTone, REBOOT_POLICIES, isLive, osName, reveal } from "./patchJobs";
import { Pill } from "./PatchJobsPanel";
import "./Patching.css";

const RISKS = {
  linux: [
    "The machine is offline for the whole upgrade: leapp reboots into a special initramfs and upgrades every package (typically 30-90 minutes, longer on slow disks).",
    "Packages that do not exist in the new release (third-party repositories, old kernels, custom RPMs) are removed or left behind; services built on them may not start.",
    "A failed upgrade can leave the machine unbootable - you then need the console of the VM / server (Oracle Cloud serial console, iLO, ...) or the snapshot.",
    "Database and application vendors (Oracle Database, WebLogic, Forms & Reports) certify specific OS versions: check before upgrading.",
  ],
  windows: [
    "The machine restarts several times and is offline for 1-2 hours; signed-in users lose unsaved work.",
    "Windows rolls back by itself when the upgrade fails (another hour offline); drivers or applications incompatible with the new version can block or break it.",
    "Some settings, drivers and line-of-business applications need attention after a feature update.",
  ],
};

export function UpgradeConfirm({ row, onDone, onCancel }) {
  const [typed, setTyped] = useState("");
  const [ack, setAck] = useState(false);
  const [r, setR] = useState({ policy: "always", delay_minutes: 5 });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const expected = row.host_name || row.agent_name;
  const ok = hostnameMatches(typed, expected) && ack;
  const go = async () => {
    setBusy(true); setError(null);
    try {
      const d = await startOsUpgrade({ agent_name: row.agent_name, confirm_hostname: typed.trim(), acknowledge_backup: ack,
        reboot: { policy: r.policy, delay_minutes: Number(r.delay_minutes) || 0 } });
      onDone(d?.message);
    } catch (e) { setError(errText(e)); setBusy(false); }
  };
  return (
    <div className="pj-confirm" role="alertdialog" aria-label={`Confirm OS upgrade of ${row.agent_name}`}>
      <b>Upgrade {row.agent_name} from {row.os_name}{row.os_version && !String(row.os_name || "").includes(row.os_version) ? ` ${row.os_version}` : ""} to {row.check?.target || "the next version"}</b>
      {error && <div className="cp-error" role="alert">{error}</div>}
      <span>What can go wrong:</span>
      <ul>{(RISKS[row.os] || RISKS.linux).map((x) => <li key={x}>{x}</li>)}</ul>
      <div className="pj-warn">Take a VM snapshot or a backup of this machine first (the Backup feature, or your hypervisor / Oracle Cloud boot-volume backup) - it is the
        only fast way back if the upgrade fails.</div>
      <label className="pj-check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> A snapshot / backup of {expected} was taken and I can restore it</label>
      <div className="pj-grid">
        <label className="pj-field" htmlFor={`pj-up-pol-${row.agent_name}`}>Reboot
          <select id={`pj-up-pol-${row.agent_name}`} value={r.policy} onChange={(e) => setR({ ...r, policy: e.target.value })}>
            {REBOOT_POLICIES.map(([k, l]) => <option key={k} value={k}>{k === "never" ? "Never - the upgrade waits for a manual restart" : l}</option>)}
          </select>
        </label>
        {r.policy !== "never" && (
          <label className="pj-field" htmlFor={`pj-up-d-${row.agent_name}`}>Delay (minutes)
            <input id={`pj-up-d-${row.agent_name}`} type="number" min="0" max="1440" value={r.delay_minutes} onChange={(e) => setR({ ...r, delay_minutes: e.target.value })} />
          </label>)}
        <label className="pj-field" htmlFor={`pj-up-host-${row.agent_name}`} style={{ gridColumn: "1 / -1" }}>Type the host name <code>{expected}</code> to confirm
          <input id={`pj-up-host-${row.agent_name}`} value={typed} autoComplete="off" onChange={(e) => setTyped(e.target.value)} />
        </label>
      </div>
      <div className="pj-actions">
        <button type="button" className="cp-btn" onClick={go} disabled={!ok || busy}>{busy ? "Starting..." : `Upgrade ${row.agent_name}`}</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
    </div>
  );
}

function CheckForm({ row, onDone, onCancel }) {
  const [method, setMethod] = useState("auto");
  const [iso, setIso] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const go = async () => {
    setBusy(true); setError(null);
    try {
      const body = { agents: [row.agent_name], method };
      if (method === "iso") body.iso_path = iso.trim();
      if (target.trim()) body.target = target.trim();
      const d = await startOsCheck(body);
      onDone(d?.message);
    } catch (e) { setError(errText(e)); setBusy(false); }
  };
  return (
    <div className="pj-confirm pj-confirm-calm" aria-label={`Pre-check ${row.agent_name}`}>
      <b>Step 1 - pre-check {row.agent_name}</b>
      {error && <div className="cp-error" role="alert">{error}</div>}
      {row.os === "windows" ? (
        <>
          <div className="pj-radios" role="radiogroup" aria-label="Source">
            {[["auto", "Feature update offered by Windows Update"], ["iso", "setup.exe from an ISO / folder on the machine"]].map(([k, l]) => (
              <label key={k} className={`pj-radio ${method === k ? "is-on" : ""}`}><input type="radio" name={`pj-m-${row.agent_name}`} checked={method === k} onChange={() => setMethod(k)} /> {l}</label>))}
          </div>
          {method === "iso" && (
            <label className="pj-field" htmlFor={`pj-iso-${row.agent_name}`}>Path on the Windows machine (an .iso is mounted; a folder or setup.exe works too)
              <input id={`pj-iso-${row.agent_name}`} value={iso} onChange={(e) => setIso(e.target.value)} placeholder="D:\\ISO\\Win11_25H2_English_x64.iso" />
            </label>)}
          <span className="pj-hint">{method === "iso" ? "Runs setup.exe /auto upgrade /quiet /noreboot /compat scanonly - nothing is installed." : "Searches the Upgrades category of Windows Update - nothing is installed."}</span>
        </>
      ) : (
        <>
          <label className="pj-field" htmlFor={`pj-tg-${row.agent_name}`}>Target version for leapp (optional, e.g. 9.4)
            <input id={`pj-tg-${row.agent_name}`} value={target} onChange={(e) => setTarget(e.target.value)} placeholder="default of leapp" />
          </label>
          <span className="pj-hint">Oracle Linux / RHEL / Alma / Rocky: installs leapp-upgrade from the vendor repository when missing and runs <code>leapp preupgrade</code> (no change to the
            installed system). Ubuntu: <code>do-release-upgrade -c</code>. Other distributions are not supported.</span>
        </>)}
      <div className="pj-actions">
        <button type="button" className="cp-btn" onClick={go} disabled={busy || (method === "iso" && !iso.trim())}>{busy ? "Starting..." : "Run pre-check"}</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
    </div>
  );
}

function CheckDetail({ c }) {
  const rep = c.report || {};
  return (
    <div aria-label="Pre-check result">
      {c.error && <div className="cp-error">{c.error}</div>}
      {(rep.inhibitors || []).length > 0 && (
        <>
          <b>Inhibitors ({rep.inhibitors.length})</b>
          <ul className="pj-inhibitors">{rep.inhibitors.map((i, n) => (
            <li key={n}><b>{i.title}</b>{i.summary && <span className="cp-cell-sub">{i.summary}</span>}
              {(i.hints || []).map((h, k) => <div key={k} className="pj-hint">{h}</div>)}
              {(i.commands || []).map((cmd, k) => <div key={k} className="pj-cmd"><span className="pj-cmd-shell">Linux - bash as root:</span><code>{cmd}</code></div>)}
            </li>))}</ul>
        </>)}
      {(rep.high || []).length > 0 && (
        <details><summary>{rep.high.length} high-severity finding(s) (not blocking)</summary>
          <ul className="pj-inhibitors">{rep.high.map((i, n) => <li key={n}><b>{i.title}</b><span className="cp-cell-sub">{i.summary}</span></li>)}</ul></details>)}
      {(c.blockers || []).filter((b) => !(rep.inhibitors || []).some((i) => i.title === b)).length > 0 && (
        <ul className="pj-inhibitors">{c.blockers.filter((b) => !(rep.inhibitors || []).some((i) => i.title === b)).map((b) => <li key={b}>{b}</li>)}</ul>)}
      {(c.compat || []).length > 0 && (
        <ul className="pj-inhibitors">{c.compat.map((x, n) => <li key={n}><b>{x.kind}: {x.name}</b> {x.title || x.message}</li>)}</ul>)}
      {(c.prechecks || []).length > 0 && (
        <ul className="pj-checks cp-mt-sm">{c.prechecks.map((x) => <li key={x.id}><span className={`cp-badge cp-badge-${checkTone(x.status)}`}>{x.status}</span> <span><b>{x.label}</b> - {x.detail}</span></li>)}</ul>)}
    </div>
  );
}

export default function OsUpgradePanel({ canAdmin, refreshKey, onOpenBatch }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [open, setOpen] = useState(null);       // {agent, mode: check | upgrade | detail}
  const timer = useRef(null);
  const load = useCallback(async () => {
    try { setData(await osUpgradeStatus()); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load, refreshKey]);
  const live = (data?.agents || []).some((a) => (a.check && isLive(a.check.state)) || (a.upgrade && isLive(a.upgrade.state)));
  useEffect(() => {
    clearInterval(timer.current);
    if (!live) return undefined;
    timer.current = setInterval(load, 5000);
    return () => clearInterval(timer.current);
  }, [live, load]);
  const done = (m) => { setOpen(null); setMsg(m); load(); };
  const rows = (data?.agents || []).filter((a) => a.os === "windows" || a.os === "linux");
  return (
    <div aria-label="OS upgrade">
      <p className="cp-lede">Upgrade the operating system version in two steps: a pre-check that changes nothing, then - within 24 h of a passed pre-check - the upgrade,
        confirmed by typing the host name. macOS is not supported.</p>
      {error && <div className="cp-error" role="alert">{error}</div>}
      {msg && <div className="cp-notice" role="status">{msg}</div>}
      {data && !rows.length && <div className="cp-empty">No Windows or Linux agent enrolled.</div>}
      {rows.length > 0 && (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="OS upgrade per agent">
            <thead><tr><th>Agent</th><th>OS now</th><th>Pre-check</th><th>Upgrade</th><th aria-label="Actions" /></tr></thead>
            <tbody>{rows.map((a) => {
              const c = a.check;
              const u = a.upgrade;
              const isOpen = open && open.agent === a.agent_name;
              return (
                <React.Fragment key={a.agent_name}>
                  <tr className={isOpen ? "pj-row-open" : ""}>
                    <td><div className="cp-cell-title">{a.agent_name}</div><div className="cp-cell-sub">{a.host_name || ""}{a.online ? "" : " - offline"}</div></td>
                    <td className="cp-cell-wrap">{a.os_name || osLabel(a.os)}{a.os_version && !String(a.os_name || "").includes(a.os_version) ? ` ${a.os_version}` : ""}{a.os_build ? <div className="cp-cell-sub">{a.os_build}</div> : null}</td>
                    <td className="cp-cell-wrap">{!c ? <span className="cp-cell-sub">not run</span> : (
                      <>
                        {isLive(c.state) ? <Pill state={c.state} /> : c.passed ? <span className="pj-pill pj-pill-success">passed</span> : <span className="pj-pill pj-pill-danger">blocked</span>}
                        {c.target && <div className="cp-cell-sub">target {c.target}</div>}
                        {!isLive(c.state) && <div className="cp-cell-sub">{when(c.finished_at)}{c.valid_until ? ` - valid until ${when(c.valid_until)}` : ""}</div>}
                        {!c.passed && !isLive(c.state) && (c.blockers || []).length > 0 && <div className="cp-cell-sub cp-text-danger">{c.blockers.length} blocker(s)</div>}
                      </>)}</td>
                    <td className="cp-cell-wrap">{!u ? <span className="cp-cell-sub">-</span> : (
                      <>
                        <Pill state={u.state} />
                        {u.state === "rebooting" && <div className="cp-cell-sub cp-text-warning">offline while the upgrade runs - verified when the agent returns</div>}
                        {u.os_after && !isLive(u.state) && <div className="cp-cell-sub">now {osName(u.os_after.name, u.os_after.version)}</div>}
                        {u.error && <div className="cp-cell-sub cp-text-danger">{u.error}</div>}
                        <button type="button" className="cp-btn cp-btn-ghost" style={{ padding: "0 4px" }} onClick={() => onOpenBatch && onOpenBatch(u.batch_id)}>job #{u.job_id}</button>
                      </>)}</td>
                    <td className="cp-cell-actions"><div className="pj-actions">
                      {c && !isLive(c.state) && <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setOpen(isOpen && open.mode === "detail" ? null : { agent: a.agent_name, mode: "detail" })}>Details</button>}
                      {canAdmin && <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setOpen({ agent: a.agent_name, mode: "check" })} disabled={!!(c && isLive(c.state)) || !!(u && isLive(u.state))}>Pre-check</button>}
                      {canAdmin && <button type="button" className="cp-btn" onClick={() => setOpen({ agent: a.agent_name, mode: "upgrade" })} disabled={!a.can_upgrade} title={a.why}>Upgrade...</button>}
                    </div>{!a.can_upgrade && canAdmin && <div className="cp-cell-sub">{a.why}</div>}</td>
                  </tr>
                </React.Fragment>);
            })}</tbody>
          </table>
        </div>)}
      {open && (() => {
        const a = rows.find((x) => x.agent_name === open.agent);
        if (!a) return null;
        return (
          <div className="cp-mt-sm" ref={reveal} aria-label={`${a.agent_name} - ${open.mode}`}>
            {open.mode === "detail" && a.check && <div className="pj-block"><h3>Pre-check of {a.agent_name}</h3><CheckDetail c={a.check} /></div>}
            {open.mode === "check" && <CheckForm row={a} onDone={done} onCancel={() => setOpen(null)} />}
            {open.mode === "upgrade" && <UpgradeConfirm row={a} onDone={done} onCancel={() => setOpen(null)} />}
          </div>);
      })()}
    </div>
  );
}
