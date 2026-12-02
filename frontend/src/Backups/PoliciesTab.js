/* Backups → Policies (v9.3): what (a database service on an agent, application-server paths, RADIS itself), where
   (destination), when (schedule + timezone or cron, run window, previewed by the server), keep (last N / N days),
   options (compression, AES-256-GCM shown-once key, manifest, part size, threads). Backup now, edit, in-page delete.
   v9.6.0: backup type (full every time / full then incremental, a new full every N days), continuous log backup for a
   restore to any second (where the method can), the ransomware threshold of file backups; the list shows the mode,
   a frozen retention (ransomware suspected) with Release (in-page confirm) and Restore. */
import React, { useCallback, useEffect, useState } from "react";
import { LuPencil, LuTrash2, LuPlay, LuKeyRound, LuDownload, LuCopy, LuCalendarClock, LuTriangleAlert, LuHistory, LuLayers, LuRotateCcw, LuShieldAlert } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, KIND_LABEL, whatText, keepText, when, stateLabel, stateClass, browserTz, timezones, saveText, copy, shellFor, capsOf, modeText, typeLabel } from "./backup";

const lines = (s) => String(s || "").split(/\r?\n|,/).map((x) => x.trim()).filter(Boolean);

/** The encryption key, shown once after it was created. In-page dialog (no window.confirm). */
export function KeyDialog({ info, onClose }) {
  const [saved, setSaved] = useState(false);
  const [note, setNote] = useState(null);
  const text = `# RADIS backup key - policy ${info.policyName} (#${info.policyId}), key id ${info.keyId}\nGLXKEY1:${info.key}\n`;
  return (
    <div className="bk-key" role="alertdialog" aria-label="Encryption key">
      <h3><LuKeyRound aria-hidden="true" /> Encryption key for “{info.policyName}” - shown only now</h3>
      <p>{info.warning}</p>
      <pre className="cs-pre bk-pre" aria-label="Key">{info.key}</pre>
      <p className="cs-sub">Key id {info.keyId}. Decrypt with <code>tools/backup-decrypt.py decrypt --key-file policy-{info.policyId}.key …</code></p>
      <div className="wo-actions">
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => { saveText(text, `policy-${info.policyId}.key`); setSaved(true); }}><LuDownload aria-hidden="true" /> Download key file</button>
        <button type="button" className="cs-btn" onClick={async () => setNote((await copy(info.key)) ? "copied" : "could not copy - select the text")}><LuCopy aria-hidden="true" /> Copy</button>
        <button type="button" className="cs-btn" onClick={onClose}>{saved ? "Done" : "I saved the key"}</button>
        {note && <span className="cs-sub" role="status">{note}</span>}
      </div>
    </div>
  );
}

function SchedulePart({ f, setF }) {
  const [prev, setPrev] = useState(null);
  const [perr, setPerr] = useState(null);
  const s = f.schedule;
  const setS = (k) => (e) => setF({ ...f, schedule: { ...s, [k]: e.target.value } });
  const sched = useCallback(() => {
    const o = { mode: s.mode, timezone: s.timezone || "UTC" };
    if (s.mode === "hourly") Object.assign(o, { every: Number(s.every) || 1, minute: Number(s.minute) || 0 });
    if (["daily", "weekly", "monthly"].includes(s.mode)) o.time = s.time;
    if (s.mode === "weekly") o.weekdays = s.weekdays || [];
    if (s.mode === "monthly") o.day = Number(s.day) || 1;
    if (s.mode === "cron") o.cron = s.cron;
    return o;
  }, [s]);
  useEffect(() => {
    if (s.mode === "manual") { setPrev(null); setPerr(null); return undefined; }
    const t = setTimeout(() => {
      const w = f.win_start && f.win_end ? { start: f.win_start, end: f.win_end } : null;
      api.post("/backups/schedule/preview", { schedule: sched(), run_window: w, count: 3 }, Q)
        .then((r) => { setPrev(r.data?.data); setPerr(null); }).catch((e) => { setPrev(null); setPerr(err(e)); });
    }, 300);
    return () => clearTimeout(t);
  }, [sched, s.mode, f.win_start, f.win_end]);
  const day = (d) => setF({ ...f, schedule: { ...s, weekdays: (s.weekdays || []).includes(d) ? s.weekdays.filter((x) => x !== d) : [...(s.weekdays || []), d] } });
  return (
    <fieldset className="bk-fieldset"><legend><LuCalendarClock aria-hidden="true" /> When</legend>
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor="bp-mode">Schedule</label>
          <select id="bp-mode" value={s.mode} onChange={setS("mode")}>
            <option value="manual">Manual only (Backup now)</option><option value="hourly">Hourly</option><option value="daily">Daily</option>
            <option value="weekly">Weekly</option><option value="monthly">Monthly</option><option value="cron">Cron expression</option></select></div>
        {s.mode !== "manual" && (
          <div className="cs-field"><label htmlFor="bp-tz">Timezone</label>
            <input id="bp-tz" list="bp-tzs" value={s.timezone || ""} onChange={setS("timezone")} className="wo-mono" />
            <datalist id="bp-tzs">{timezones().map((z) => <option key={z} value={z} />)}</datalist></div>)}
        {s.mode === "hourly" && <>
          <div className="cs-field"><label htmlFor="bp-every">Every (hours)</label><input id="bp-every" type="number" min="1" max="23" value={s.every || 1} onChange={setS("every")} /></div>
          <div className="cs-field"><label htmlFor="bp-min">At minute</label><input id="bp-min" type="number" min="0" max="59" value={s.minute || 0} onChange={setS("minute")} /></div></>}
        {["daily", "weekly", "monthly"].includes(s.mode) && (
          <div className="cs-field"><label htmlFor="bp-time">At (24 h)</label><input id="bp-time" type="time" value={s.time || "02:00"} onChange={setS("time")} /></div>)}
        {s.mode === "monthly" && (
          <div className="cs-field"><label htmlFor="bp-day">Day of month (31 = last day)</label><input id="bp-day" type="number" min="1" max="31" value={s.day || 1} onChange={setS("day")} /></div>)}
        {s.mode === "cron" && (
          <div className="cs-field"><label htmlFor="bp-cron">Cron (min hour day month weekday)</label><input id="bp-cron" value={s.cron || ""} onChange={setS("cron")} className="wo-mono" placeholder="30 2 * * 1-5" /></div>)}
      </div>
      {s.mode === "weekly" && (
        <div className="bk-choices" role="group" aria-label="Weekdays">
          {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((n, i) => (
            <label key={n} className="wo-check"><input type="checkbox" checked={(s.weekdays || []).includes(i)} onChange={() => day(i)} /> {n}</label>))}
        </div>)}
      {s.mode !== "manual" && (
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="bp-ws">Run window from (optional)</label><input id="bp-ws" type="time" value={f.win_start || ""} onChange={(e) => setF({ ...f, win_start: e.target.value })} /></div>
          <div className="cs-field"><label htmlFor="bp-we">until</label><input id="bp-we" type="time" value={f.win_end || ""} onChange={(e) => setF({ ...f, win_end: e.target.value })} /></div>
        </div>)}
      {perr && <div className="cs-msg cs-msg-err" role="alert">{perr}</div>}
      {prev && (
        <p className="wo-hint" aria-label="Next runs"><b>{prev.description}.</b> Next: {prev.next.map((n) => `${new Date(n.utc).toLocaleString()}${n.in_window ? "" : " (outside the window - waits)"}`).join(" · ")}</p>)}
    </fieldset>
  );
}

const DEFAULT_OPTS = { compression: "gzip", level: 6, encrypt: false, manifest: true, part_size_mb: 64, upload_threads: 2, url_ttl_minutes: 120,
  mode: "full", full_every_days: 7, pitr: false, log_every_minutes: 5, ransomware_threshold: 30 };

/** v9.6.0: full every time or full + incremental, continuous log backup, ransomware threshold - what the method allows. */
function TypePart({ f, setF, cap }) {
  const o = f.options;
  const setO = (k, v) => setF({ ...f, options: { ...o, [k]: v } });
  if (f.kind === "guardlynx") return null;
  return (
    <fieldset className="bk-fieldset"><legend><LuLayers aria-hidden="true" /> Backup type</legend>
      <div className="bk-choices" role="radiogroup" aria-label="Backup type">
        <button type="button" role="radio" aria-checked={o.mode !== "incremental" || !cap.incremental} className="cs-btn" onClick={() => setO("mode", "full")}>Full backup every time</button>
        <button type="button" role="radio" aria-checked={o.mode === "incremental" && !!cap.incremental} className="cs-btn" disabled={!cap.incremental}
          onClick={() => setO("mode", "incremental")}>Full first, then incremental</button>
      </div>
      {cap.note && <p className="wo-hint">{cap.note}</p>}
      {o.mode === "incremental" && cap.incremental && (
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="bp-fe">New full backup every (days)</label><input id="bp-fe" type="number" min="1" max="365" value={o.full_every_days} onChange={(e) => setO("full_every_days", e.target.value)} /></div>
          {f.kind === "app" && <div className="cs-field"><label htmlFor="bp-rt">Ransomware alarm when this % of files changed</label><input id="bp-rt" type="number" min="5" max="100" value={o.ransomware_threshold} onChange={(e) => setO("ransomware_threshold", e.target.value)} /></div>}
        </div>)}
      {o.mode === "incremental" && cap.incremental && f.kind === "app" && <p className="wo-hint">Each incremental backup is checked for ransomware: many files changed at once, ransomware file extensions, ransom notes, text files that look encrypted. On a hit RADIS raises BACKUP-RANSOMWARE and stops deleting older backups until you release it.</p>}
      {cap.pitr && <>
        <label className="wo-check"><input type="checkbox" checked={!!o.pitr} onChange={(e) => setO("pitr", e.target.checked)} /> Continuous log backup - restore to any second</label>
        {o.pitr && <div className="wo-grid3"><div className="cs-field"><label htmlFor="bp-le">Log backup every (minutes)</label><input id="bp-le" type="number" min="1" max="1440" value={o.log_every_minutes} onChange={(e) => setO("log_every_minutes", e.target.value)} /></div></div>}
        {o.pitr && f.engine === "postgresql" && <p className="wo-hint">Needs wal_level = replica and max_wal_senders of 2 or more (the defaults). RADIS creates a replication slot; PostgreSQL keeps WAL until the agent has copied it (limit it with max_slot_wal_keep_size).</p>}
        {o.pitr && (f.engine === "mysql" || f.engine === "mariadb") && <p className="wo-hint">Needs binary logging (log_bin and server_id in the server configuration). The backup user needs RELOAD, PROCESS, LOCK TABLES, REPLICATION CLIENT (MariaDB: BINLOG MONITOR) and REPLICATION SLAVE.</p>}
        {o.pitr && f.engine === "oracle" && <p className="wo-hint">The database must run in ARCHIVELOG mode. Restore of Oracle backups is done with RMAN by hand.</p>}
      </>}
    </fieldset>
  );
}

export function PolicyForm({ initial, catalog, destinations, onSaved, onClose }) {
  const editing = !!initial?.id;
  const src = initial?.source || {};
  const [f, setF] = useState(() => ({
    name: initial?.name || "", kind: initial?.kind || "database", agent_name: initial?.agent_name || "", destination_id: initial?.destination_id || destinations[0]?.id || "",
    enabled: initial ? !!initial.enabled : true, keep_last: initial?.keep_last ?? 7, keep_days: initial?.keep_days ?? "",
    schedule: { mode: "manual", timezone: browserTz(), time: "02:00", weekdays: [0], day: 1, every: 1, minute: 0, ...(initial?.schedule || {}) },
    win_start: initial?.run_window?.start || "", win_end: initial?.run_window?.end || "",
    options: { ...DEFAULT_OPTS, ...(initial?.options || {}) },
    engine: src.engine || "", method: src.method || "", service_name: src.service_name || "", databases: (src.databases || []).join(", "),
    schemas: (src.schemas || []).join(", "), expdp_mode: src.expdp_mode || "full", oracle_sid: src.oracle_sid || "", oracle_home: src.oracle_home || "",
    oracle_os_user: src.oracle_os_user || "", oracle_directory: src.oracle_directory || "", oracle_directory_path: src.oracle_directory_path || "",
    staging_dir: src.staging_dir || "", min_free_gb: src.min_free_gb ?? "", tool_path: src.tool_path || "",
    preset: src.preset || "custom", paths: (src.paths || []).join("\n"), excludes: (src.excludes || []).join("\n"),
    quiesce_before: src.quiesce_before || "", quiesce_after: src.quiesce_after || "",
    include: src.include || catalog?.guardlynx_items || ["database", "env", "compose", "certs", "mosquitto", "vpn"],
    backup_user: "", backup_password: "", clear_backup_credential: false,
  }));
  const [agents, setAgents] = useState([]);
  const [services, setServices] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const setO = (k) => (e) => setF({ ...f, options: { ...f.options, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value } });
  useEffect(() => { api.get("/backups/agents", Q).then((r) => setAgents(r.data?.data || [])).catch(() => setAgents([])); }, []);
  useEffect(() => {
    if (f.kind !== "database" || !f.agent_name) { setServices(null); return; }
    api.get("/backups/sources", { ...Q, params: { agent_name: f.agent_name } }).then((r) => setServices(r.data?.data?.services || [])).catch(() => setServices([]));
  }, [f.kind, f.agent_name]);
  const agent = agents.find((a) => a.agent_name === f.agent_name);
  const osKey = agent?.os_key;
  const methods = ((catalog?.engines || []).find((e) => e.engine === f.engine) || {}).methods || [];
  const presets = catalog?.app_presets || [];
  const pickService = (e) => {
    const s = (services || []).find((x) => x.service_name === e.target.value);
    setF({ ...f, service_name: e.target.value, engine: s?.engine || "", method: s ? (s.methods || [])[0] : "" });
  };
  const pickPreset = (e) => {
    const p = presets.find((x) => x.id === e.target.value) || {};
    const paths = (osKey === "windows" ? p.windows : p.linux) || [];
    setF({ ...f, preset: e.target.value, paths: paths.join("\n") || f.paths, excludes: (p.excludes || []).join("\n") });
  };
  const toggleInc = (k) => setF({ ...f, include: f.include.includes(k) ? f.include.filter((x) => x !== k) : [...f.include, k] });
  const cap = capsOf(catalog, f.kind, f.engine, f.method);
  const save = async (e) => {
    e.preventDefault(); setError(null); setBusy(true);
    let source = {};
    const common = {};
    ["staging_dir", "tool_path"].forEach((k) => { if (f[k]) common[k] = f[k]; });
    if (f.min_free_gb !== "" && f.min_free_gb != null) common.min_free_gb = Number(f.min_free_gb);
    if (f.kind === "database") {
      source = { ...common, engine: f.engine, method: f.method, service_name: f.service_name, databases: lines(f.databases) };
      if (f.engine === "oracle") Object.assign(source, { oracle_sid: f.oracle_sid, oracle_home: f.oracle_home, oracle_os_user: f.oracle_os_user,
        oracle_directory: f.oracle_directory, oracle_directory_path: f.oracle_directory_path, expdp_mode: f.expdp_mode, schemas: lines(f.schemas) });
    } else if (f.kind === "app") {
      source = { ...common, preset: f.preset, paths: lines(f.paths.replace(/,/g, "\n")), excludes: lines(f.excludes),
        quiesce_before: f.quiesce_before, quiesce_after: f.quiesce_after };
    } else source = { include: f.include };
    const s = f.schedule;
    const schedule = { mode: s.mode, timezone: s.timezone || "UTC" };
    if (s.mode === "hourly") Object.assign(schedule, { every: Number(s.every) || 1, minute: Number(s.minute) || 0 });
    if (["daily", "weekly", "monthly"].includes(s.mode)) schedule.time = s.time;
    if (s.mode === "weekly") schedule.weekdays = s.weekdays;
    if (s.mode === "monthly") schedule.day = Number(s.day) || 1;
    if (s.mode === "cron") schedule.cron = s.cron;
    const o = f.options;
    const body = { name: f.name.trim(), kind: f.kind, agent_name: f.kind === "guardlynx" ? null : f.agent_name, destination_id: Number(f.destination_id),
      enabled: !!f.enabled, source, schedule, run_window: f.win_start && f.win_end ? { start: f.win_start, end: f.win_end } : null,
      keep_last: f.keep_last === "" ? null : Number(f.keep_last), keep_days: f.keep_days === "" ? null : Number(f.keep_days),
      options: { compression: o.compression, level: Number(o.level), encrypt: !!o.encrypt, manifest: !!o.manifest, part_size_mb: Number(o.part_size_mb),
        upload_threads: Number(o.upload_threads), url_ttl_minutes: Number(o.url_ttl_minutes),
        mode: cap.incremental && o.mode === "incremental" ? "incremental" : "full", full_every_days: Number(o.full_every_days) || 7,
        pitr: !!(cap.pitr && o.pitr), log_every_minutes: Number(o.log_every_minutes) || 5, ransomware_threshold: Number(o.ransomware_threshold) || 30 } };
    if (f.backup_user) { body.backup_user = f.backup_user; body.backup_password = f.backup_password; }
    if (f.clear_backup_credential) body.clear_backup_credential = true;
    try {
      const r = editing ? await api.patch(`/backups/policies/${initial.id}`, body, Q) : await api.post("/backups/policies", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={editing ? "Edit backup policy" : "New backup policy"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Backup policy">
        <h2>{editing ? `Edit ${initial.name}` : "New backup policy"}</h2>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="bk-choices" role="radiogroup" aria-label="What to back up">
          {Object.entries(KIND_LABEL).map(([k, l]) => <button type="button" key={k} role="radio" aria-checked={f.kind === k} className="cs-btn" onClick={() => setF({ ...f, kind: k })}>{l}</button>)}
        </div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="bp-name">Name</label><input id="bp-name" required value={f.name} onChange={set("name")} placeholder="ERP database nightly" /></div>
          <div className="cs-field"><label htmlFor="bp-dest">Destination</label>
            <select id="bp-dest" required value={f.destination_id} onChange={set("destination_id")}><option value="">Choose…</option>
              {destinations.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.provider} {d.bucket})</option>)}</select></div>
          {f.kind !== "guardlynx" && (
            <div className="cs-field"><label htmlFor="bp-agent">Agent</label>
              <select id="bp-agent" required value={f.agent_name} onChange={(e) => setF({ ...f, agent_name: e.target.value, service_name: "", engine: "", method: "" })}>
                <option value="">Choose…</option>
                {agents.map((a) => <option key={a.agent_name} value={a.agent_name}>{a.agent_name} · {a.os_key === "windows" ? "Windows" : "Linux"}{a.online ? "" : " · offline"}{a.supports_backup === false ? ` · v${a.agent_version} (needs 9.3)` : ""}</option>)}
              </select>
              {agent && agent.supports_backup === false && <span className="cs-sub bk-warn">This agent runs {agent.agent_version}: backups need agent 9.3 (Administration → Agent updates).</span>}</div>)}
        </div>
        {f.kind === "database" && (
          <fieldset className="bk-fieldset"><legend>Database</legend>
            {f.agent_name && services && services.length === 0 && <div className="cs-msg cs-msg-warn" role="note">No database credential on {f.agent_name}. Add the database on the Agents page (full view → Add credential) first - the backup uses the credential the agent's inspector holds.</div>}
            <div className="wo-grid3">
              <div className="cs-field"><label htmlFor="bp-svc">Service</label>
                <select id="bp-svc" required value={f.service_name} onChange={pickService}><option value="">{f.agent_name ? "Choose…" : "pick the agent first"}</option>
                  {(services || []).map((s) => <option key={s.service_name} value={s.service_name}>{s.service_name} ({s.engine} {s.host}:{s.port || ""})</option>)}
                  {f.service_name && !(services || []).some((s) => s.service_name === f.service_name) && <option value={f.service_name}>{f.service_name}</option>}</select></div>
              <div className="cs-field"><label htmlFor="bp-method">Method</label>
                <select id="bp-method" required value={f.method} onChange={set("method")}><option value="">Choose…</option>
                  {methods.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}</select></div>
              {f.engine !== "oracle" && <div className="cs-field"><label htmlFor="bp-dbs">Databases (blank = the credential's)</label><input id="bp-dbs" value={f.databases} onChange={set("databases")} className="wo-mono" placeholder="orders, crm" /></div>}
            </div>
            {f.engine === "oracle" && (
              <div className="wo-grid3">
                <div className="cs-field"><label htmlFor="bp-sid">ORACLE_SID</label><input id="bp-sid" value={f.oracle_sid} onChange={set("oracle_sid")} className="wo-mono" required={f.method === "rman"} /></div>
                <div className="cs-field"><label htmlFor="bp-oh">ORACLE_HOME (blank = agent environment)</label><input id="bp-oh" value={f.oracle_home} onChange={set("oracle_home")} className="wo-mono" /></div>
                {f.method === "rman" && <div className="cs-field"><label htmlFor="bp-osu">OS user for RMAN (Linux)</label><input id="bp-osu" value={f.oracle_os_user} onChange={set("oracle_os_user")} className="wo-mono" placeholder="oracle" /></div>}
                {f.method === "expdp" && <>
                  <div className="cs-field"><label htmlFor="bp-xm">Data Pump</label><select id="bp-xm" value={f.expdp_mode} onChange={set("expdp_mode")}><option value="full">Full database</option><option value="schemas">Schemas</option></select></div>
                  {f.expdp_mode === "schemas" && <div className="cs-field"><label htmlFor="bp-sch">Schemas</label><input id="bp-sch" value={f.schemas} onChange={set("schemas")} className="wo-mono" placeholder="HR, SALES" /></div>}
                  <div className="cs-field"><label htmlFor="bp-dir">DIRECTORY object</label><input id="bp-dir" value={f.oracle_directory} onChange={set("oracle_directory")} className="wo-mono" placeholder="DATA_PUMP_DIR" /></div>
                  <div className="cs-field"><label htmlFor="bp-dirp">Its path on this server (blank = read from the DB)</label><input id="bp-dirp" value={f.oracle_directory_path} onChange={set("oracle_directory_path")} className="wo-mono" /></div></>}
              </div>)}
            {f.method === "rman" && <p className="wo-hint">RMAN connects with OS authentication (<code>rman target /</code>): on Linux the agent runs it as the oracle OS user (runuser); on Windows the agent's account (LocalSystem) must be in ORA_DBA. The database must be in ARCHIVELOG mode.</p>}
            {f.method === "pg_basebackup" && <p className="wo-hint">pg_basebackup needs a user with the REPLICATION attribute and a <code>replication</code> line in pg_hba.conf for this agent's address.</p>}
            {f.method === "mariabackup" && <p className="wo-hint">mariabackup copies the data files: the agent must run on the database server itself.</p>}
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="bp-bu">Dedicated backup user (optional)</label><input id="bp-bu" value={f.backup_user} onChange={set("backup_user")} autoComplete="off"
                placeholder={initial?.backup_credential_hint || "blank = the monitoring credential"} /></div>
              <div className="cs-field"><label htmlFor="bp-bpw">Its password</label><input id="bp-bpw" type="password" value={f.backup_password} onChange={set("backup_password")} autoComplete="new-password" /></div>
            </div>
            {initial?.has_backup_credential && <label className="wo-check"><input type="checkbox" checked={f.clear_backup_credential} onChange={set("clear_backup_credential")} /> Remove the stored backup user ({initial.backup_credential_hint})</label>}
          </fieldset>)}
        {f.kind === "app" && (
          <fieldset className="bk-fieldset"><legend>Application server</legend>
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="bp-preset">Preset</label>
                <select id="bp-preset" value={f.preset} onChange={pickPreset}>
                  {presets.filter((p) => !(p.id === "iis" && osKey === "linux")).map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}</select></div>
            </div>
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="bp-paths">Paths (one per line, absolute{osKey ? `, ${osKey === "windows" ? "D:\\…" : "/…"}` : ""})</label><textarea id="bp-paths" required value={f.paths} onChange={set("paths")} aria-describedby="bp-paths-h" />
                <span id="bp-paths-h" className="cs-sub">A folder is backed up with everything in it. Wildcards are allowed: {osKey === "linux" ? "/srv/app/*  /srv/*/conf  /opt/app/*.war" : "C:\\Projects\\gateway\\*  D:\\apps\\*\\conf  D:\\deploy\\*.war"} (agent 9.7.0 or newer).</span></div>
              <div className="cs-field"><label htmlFor="bp-ex">Exclude patterns (one per line)</label><textarea id="bp-ex" value={f.excludes} onChange={set("excludes")} placeholder="logs/*&#10;*.tmp" /></div>
              <div className="cs-field"><label htmlFor="bp-qb">Quiesce before (optional, {shellFor(osKey)})</label><input id="bp-qb" value={f.quiesce_before} onChange={set("quiesce_before")} className="wo-mono" /></div>
              <div className="cs-field"><label htmlFor="bp-qa">Resume after (optional, same shell)</label><input id="bp-qa" value={f.quiesce_after} onChange={set("quiesce_after")} className="wo-mono" /></div>
            </div>
            <p className="wo-hint">Linux agents write a .tar.gz, Windows agents a .zip. The IIS preset also runs <code>appcmd add backup</code> and includes that backup.</p>
          </fieldset>)}
        {f.kind === "guardlynx" && (
          <fieldset className="bk-fieldset"><legend>RADIS itself (runs on this server)</legend>
            <div className="bk-choices" role="group" aria-label="Include">
              {(catalog?.guardlynx_items || ["database", "env", "compose", "certs", "mosquitto", "vpn"]).map((k) => (
                <label key={k} className="wo-check"><input type="checkbox" checked={f.include.includes(k)} onChange={() => toggleInc(k)} /> {k === "env" ? ".env" : k}</label>))}
            </div>
            <p className="wo-hint">pg_dump -Fc of RADIS's database plus .env, docker-compose.yml, certificates, mosquitto.conf and the VPN folder. WAF gateway and VPN connection settings are in the database.</p>
            {f.include.includes("env") && !f.options.encrypt && <div className="cs-msg cs-msg-warn" role="note"><LuTriangleAlert aria-hidden="true" /> .env holds CRED_ENC_KEY, the JWT secret and the database / MQTT passwords - turn on encryption below.</div>}
          </fieldset>)}
        {f.kind !== "guardlynx" && (
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="bp-st">Staging folder on the agent (blank = default)</label><input id="bp-st" value={f.staging_dir} onChange={set("staging_dir")} className="wo-mono"
              placeholder={osKey === "windows" ? "C:\\ProgramData\\GuardLynx\\backup-staging" : "/var/tmp/guardlynx-backup"} /></div>
            <div className="cs-field"><label htmlFor="bp-mf">Minimum free GB (blank = estimated)</label><input id="bp-mf" type="number" min="0" step="0.1" value={f.min_free_gb} onChange={set("min_free_gb")} /></div>
            {f.kind === "database" && <div className="cs-field"><label htmlFor="bp-tp">Tool folder (blank = found automatically)</label><input id="bp-tp" value={f.tool_path} onChange={set("tool_path")} className="wo-mono" /></div>}
          </div>)}
        <TypePart f={f} setF={setF} cap={cap} />
        <SchedulePart f={f} setF={setF} />
        <fieldset className="bk-fieldset"><legend>Keep and options</legend>
          {f.options.mode === "incremental" && cap.incremental && <p className="wo-hint">A full backup is kept as long as an incremental or log backup that needs it is kept: old backups are removed in whole chains (a full backup with everything after it).</p>}
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="bp-kl">Keep the last N backups</label><input id="bp-kl" type="number" min="1" value={f.keep_last} onChange={set("keep_last")} /></div>
            <div className="cs-field"><label htmlFor="bp-kd">and / or everything younger than (days)</label><input id="bp-kd" type="number" min="1" value={f.keep_days} onChange={set("keep_days")} /></div>
            <div className="cs-field"><label htmlFor="bp-cmp">Compression</label><select id="bp-cmp" value={f.options.compression} onChange={setO("compression")}><option value="gzip">gzip</option><option value="none">none</option></select></div>
            <div className="cs-field"><label htmlFor="bp-ps">Part size (MB)</label><input id="bp-ps" type="number" min="5" max="4096" value={f.options.part_size_mb} onChange={setO("part_size_mb")} /></div>
            <div className="cs-field"><label htmlFor="bp-th">Upload threads</label><input id="bp-th" type="number" min="1" max="8" value={f.options.upload_threads} onChange={setO("upload_threads")} /></div>
            <div className="cs-field"><label htmlFor="bp-ttl">Signed URL lifetime (min)</label><input id="bp-ttl" type="number" min="5" max="720" value={f.options.url_ttl_minutes} onChange={setO("url_ttl_minutes")} /></div>
          </div>
          <label className="wo-check"><input type="checkbox" checked={!!f.options.encrypt} onChange={setO("encrypt")} /> Encrypt before upload (AES-256-GCM, key shown once)</label>
          {f.options.encrypt && !initial?.options?.encrypt && <p className="wo-hint bk-warn">The key is shown once after Save - download it. Losing it (together with this server or its CRED_ENC_KEY) makes the encrypted backups unreadable.</p>}
          <label className="wo-check"><input type="checkbox" checked={!!f.options.manifest} onChange={setO("manifest")} /> Write a checksum manifest next to each backup</label>
          <label className="wo-check"><input type="checkbox" checked={!!f.enabled} onChange={set("enabled")} /> Enabled (scheduled runs happen)</label>
        </fieldset>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

export default function PoliciesTab({ policies, destinations, catalog, reload, onMsg, openHistory, openRestore, newOpen, setNewOpen }) {
  const [edit, setEdit] = useState(null);
  const [release, setRelease] = useState(null);
  const doRelease = async (p) => {
    setRelease(null);
    try { const r = await api.post(`/backups/policies/${p.id}/release-freeze`, {}, Q); onMsg(r.data?.message); reload(); } catch (e) { onMsg(null, err(e)); }
  };
  const [confirm, setConfirm] = useState(null);
  const [key, setKey] = useState(null);
  const [busy, setBusy] = useState(null);
  const runNow = async (p) => {
    setBusy(p.id);
    try { const r = await api.post(`/backups/policies/${p.id}/run`, {}, Q); onMsg(r.data?.message); reload(); openHistory(p.id, r.data?.data?.id); }
    catch (e) { onMsg(null, err(e)); } finally { setBusy(null); }
  };
  const rotate = async (p) => {
    try { const r = await api.post(`/backups/policies/${p.id}/rotate-key`, {}, Q); const d = r.data?.data;
      setKey({ key: d.encryption_key, keyId: d.encryption_key_id, warning: d.encryption_key_warning, policyId: p.id, policyName: p.name }); reload(); }
    catch (e) { onMsg(null, err(e)); }
  };
  const remove = async (p) => {
    setConfirm(null);
    try { const r = await api.delete(`/backups/policies/${p.id}`, Q); onMsg(r.data?.message); reload(); } catch (e) { onMsg(null, err(e)); }
  };
  const saved = (d, m) => {
    setEdit(null); setNewOpen(false); onMsg(m); reload();
    if (d?.encryption_key) setKey({ key: d.encryption_key, keyId: d.encryption_key_id, warning: d.encryption_key_warning, policyId: d.id, policyName: d.name });
  };
  return (
    <section className="cs-card" aria-labelledby="bk-pol">
      <div className="cs-row"><h2 id="bk-pol">Policies</h2><span className="cs-sub">{policies ? `${policies.length} polic${policies.length === 1 ? "y" : "ies"}` : ""}</span></div>
      {key && <KeyDialog info={key} onClose={() => setKey(null)} />}
      {release && (
        <div className="wv-confirm" role="alertdialog" aria-label="Release the retention freeze">
          <span>Release the retention freeze of <b>{release.name}</b>? Backup #{release.protect?.run_id} showed ransomware signals: {release.protect?.reason}. After the release the next backup deletes older backups by the policy's rule again. Release only after the machine was checked and, if it was hit, restored from a backup taken before #{release.protect?.run_id}.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => doRelease(release)}>Release</button>
          <button type="button" className="cs-btn" onClick={() => setRelease(null)}>Cancel</button>
        </div>)}
      {confirm && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm delete">
          <span>Delete policy <b>{confirm.name}</b>? Its schedule stops; the run history and the backups in the bucket stay.{confirm.options?.encrypt ? " Its encryption keys are deleted too - download them first if old backups must stay readable." : ""}</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(confirm)}>Delete</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button>
        </div>)}
      {policies && policies.length === 0 && (
        <div className="cs-empty bk-howto"><b>No backup policy yet.</b> {destinations.length ? "Create one" : "Add a destination first, then create a policy"}: a database on an agent
          (it needs the database's credential on the Agents page and agent 9.3), an application server's folders (WebLogic, Tomcat, nginx, Apache, IIS
          or your own paths), or RADIS itself. Each policy runs on a schedule or with <b>Backup now</b>.</div>)}
      {policies && policies.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table bk-table">
          <thead><tr><th>Policy</th><th>What</th><th>Where</th><th>When</th><th>Last run</th><th aria-label="actions" /></tr></thead>
          <tbody>{policies.map((p) => (
            <tr key={p.id}>
              <td><b>{p.name}</b>{!p.enabled && <span className="bk-pill bk-dim"> disabled</span>}<div className="cs-sub">{KIND_LABEL[p.kind]}{p.agent_name ? ` · ${p.agent_name}` : ""}</div></td>
              <td className="bk-wrap">{whatText(p)}{p.kind !== "guardlynx" && <div className="cs-sub">{modeText(p)}</div>}
                {p.options?.encrypt && <div className="cs-sub"><LuKeyRound aria-hidden="true" /> encrypted · key {p.encryption_key_id}</div>}
                {p.agent_too_old && <div className="bk-frozen" role="note"><LuTriangleAlert aria-hidden="true" /> Agent {p.agent_version} takes full backups only - update it to 9.6.0 (Administration → Agent updates)</div>}
                {p.protect?.frozen && <div className="bk-frozen" role="note"><LuShieldAlert aria-hidden="true" /> Ransomware suspected (backup #{p.protect.run_id}) - retention frozen, nothing is deleted</div>}</td>
              <td>{p.destination ? `${p.destination.name}` : "—"}<div className="cs-sub">keep {keepText(p)}</div></td>
              <td>{p.schedule_text}{p.run_window ? <div className="cs-sub">window {p.run_window.start}-{p.run_window.end}</div> : null}
                {p.next_run_at && <div className="cs-sub">next {when(p.next_run_at)}</div>}</td>
              <td>{p.last_run ? <><span className={`bk-pill ${stateClass(p.last_run.state)}`}>{stateLabel(p.last_run.state)}</span> <span className="cs-sub">{typeLabel(p.last_run.backup_type).toLowerCase()}</span><div className="cs-sub">{when(p.last_run.created_at)}</div></> : <span className="cs-sub">never</span>}
                <div className="cs-sub">last success {p.last_success_at ? when(p.last_success_at) : "never"}</div></td>
              <td><div className="wo-actions">
                <button type="button" className="cs-btn cs-btn-primary" onClick={() => runNow(p)} disabled={busy === p.id} aria-label={`Backup now ${p.name}`}><LuPlay aria-hidden="true" /> Backup now</button>
                <button type="button" className="cs-btn" onClick={() => openHistory(p.id)} aria-label={`History of ${p.name}`}><LuHistory aria-hidden="true" /> History</button>
                {p.capabilities?.restore && <button type="button" className="cs-btn" onClick={() => openRestore(p.id)} aria-label={`Restore ${p.name}`}><LuRotateCcw aria-hidden="true" /> Restore</button>}
                {p.protect?.frozen && <button type="button" className="cs-btn" onClick={() => setRelease(p)} aria-label={`Release retention of ${p.name}`}><LuShieldAlert aria-hidden="true" /> Release</button>}
                <button type="button" className="cs-btn" onClick={() => setEdit(p)} aria-label={`Edit ${p.name}`}><LuPencil aria-hidden="true" /> Edit</button>
                {p.options?.encrypt && <button type="button" className="cs-btn" onClick={() => rotate(p)} aria-label={`New key for ${p.name}`}><LuKeyRound aria-hidden="true" /> New key</button>}
                <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(p)} aria-label={`Delete ${p.name}`}><LuTrash2 aria-hidden="true" /> Delete</button>
              </div></td>
            </tr>))}</tbody>
        </table></div>)}
      {(newOpen || edit) && <PolicyForm initial={edit} catalog={catalog} destinations={destinations} onSaved={saved} onClose={() => { setEdit(null); setNewOpen(false); }} />}
    </section>
  );
}
