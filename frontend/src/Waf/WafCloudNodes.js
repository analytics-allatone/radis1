/* WAF → Admin (v9.0): adding gateway nodes — two equal paths everywhere (Enable HA, Add node,
   automatic scaling):
     * Automatic in Oracle Cloud — RADIS creates the VM (cloud-init with a one-time code), waits until
       the gateway reports, and puts an OCI Network Load Balancer in front (active-active). Needs an account
       under Cloud & SSH keys; without one the option is shown disabled with a link explaining it.
     * Manual on my own server — any cloud, on-prem, VMware, an existing VM: a one-line installer
       (one-time code) and the setup-waf.sh command.
   Both are tracked as node jobs with a step timeline, Retry and Remove node. */
import React, { useEffect, useState } from "react";
import { LuCloud, LuServer, LuCircleCheck, LuCircleAlert, LuCircleX, LuRotateCcw, LuTrash2, LuChevronDown, LuChevronRight,
  LuKeyRound, LuGlobe } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import Drawer from "../components/Drawer/Drawer";
import { useLookup } from "../Cloud/CloudPage";
import ImagePicker from "../Cloud/ImagePicker";
import "../Cloud/Cloud.css";

const Q = { skipGlobalLoader: true };
export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => `${(x.loc || []).slice(-1)[0] || ""}: ${x.msg}`).join("; ");
  return d || e?.message || String(e);
};
const dur = (s) => (s == null ? "" : s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);
export const EXPIRY = [[2, "2 hours"], [24, "24 hours"], [72, "3 days"], [168, "7 days"]];
const STATE_TONE = { running: "wo-info wo-spin", waiting: "wo-warn", failed: "wo-bad", remove_failed: "wo-bad", done: "wo-ok",
  removing: "wo-warn wo-spin", removed: "" };
const STATE_LABEL = { running: "in progress", waiting: "waiting", failed: "failed", remove_failed: "removal failed", done: "done",
  removing: "removing", removed: "removed" };

export function CopyLine({ label, text, note }) {
  const [ok, setOk] = useState(false);
  return (
    <div className="cs-field">
      <div className="cs-row"><label>{label}</label>
        <button type="button" className="wo-copy" onClick={async () => { if (await copyText(text)) { setOk(true); setTimeout(() => setOk(false), 1200); } }}>
          {ok ? "copied" : "copy"}</button></div>
      <pre className="wo-pre">{text}</pre>
      {note && <span className="wo-hint">{note}</span>}
    </div>
  );
}

export function InstallerCopy({ installer }) {
  if (!installer) return null;
  return <CopyLine label="One-line installer (recommended) — run on the new server" text={installer.command}
    note={`One-time code, valid until ${new Date(installer.expires_at).toLocaleString()}. Installs Podman if missing, fetches this node's token and runs `
      + "setup-waf.sh. If curl answers 404 the code is used or expired — Regenerate it under Node jobs."} />;
}

/* ── the two ways ──────────────────────────────────────────────────────────── */
export function MethodChoice({ method, onChange, cloud }) {
  const hasAccount = (cloud?.accounts_count || 0) > 0;
  return (
    <div className="cs-field">
      <label id="cl-method-l">How should the node(s) be created?</label>
      <div className="cl-methods" role="radiogroup" aria-labelledby="cl-method-l">
        <button type="button" role="radio" aria-checked={method === "automatic"} className="cl-method" disabled={!hasAccount}
          onClick={() => onChange("automatic")}>
          <b><LuCloud aria-hidden="true" /> Automatic in Oracle Cloud</b>
          <span>RADIS creates the VM(s), installs the gateway and puts an OCI Network Load Balancer in front — both nodes serve,
            a failed node drops out by health check. DNS points at the load balancer.</span>
          {!hasAccount && <span>Needs an Oracle Cloud API key: <a href="/app/cloud">add one under Cloud &amp; SSH keys</a>.</span>}
        </button>
        <button type="button" role="radio" aria-checked={method === "manual"} className="cl-method" onClick={() => onChange("manual")}>
          <b><LuServer aria-hidden="true" /> Manual on my own server</b>
          <span>Any server — another cloud, on-prem, VMware, an existing VM (in case there is no Oracle Cloud). You get a one-line installer
            and the setup-waf.sh command.</span>
        </button>
      </div>
    </div>
  );
}

/* ── automatic: spec form with live Oracle Cloud lookups ───────────────────── */
export function initialAuto(cloud) {
  const acct = (cloud?.accounts || []).find((a) => a.last_test_ok) || (cloud?.accounts || [])[0];
  const d = acct?.defaults || {};
  return { account_id: acct ? String(acct.id) : "", count: 1, availability_domain: d.availability_domain || "", subnet_id: d.subnet_id || "",
    shape: d.shape || "", ocpus: d.ocpus ?? "", memory_gb: d.memory_gb ?? "", image_id: d.image_id || "", boot_volume_gb: d.boot_volume_gb ?? "",
    assign_public_ip: d.assign_public_ip ?? true, nlb: true, nlb_subnet_id: d.nlb_subnet_id || "",
    ssh_key_ids: (cloud?.ssh_keys || []).filter((k) => k.add_to_gateways).map((k) => k.id),
    control_url: d.control_url || cloud?.control_url || "" };
}

export function autoBody(f) {
  const num = (v) => (v === "" || v == null ? null : Number(v));
  return { account_id: Number(f.account_id), count: Number(f.count) || 1, availability_domain: f.availability_domain, subnet_id: f.subnet_id,
    shape: f.shape, ocpus: num(f.ocpus), memory_gb: num(f.memory_gb), image_id: f.image_id, boot_volume_gb: num(f.boot_volume_gb),
    assign_public_ip: !!f.assign_public_ip, nlb: !!f.nlb, nlb_subnet_id: f.nlb_subnet_id || null, ssh_key_ids: f.ssh_key_ids,
    control_url: (f.control_url || "").trim() || null };
}

export function existingBody(rows) {
  return rows.filter((r) => r.include).map((r) => ({ node_id: r.node_id, instance_ocid: r.instance_ocid || null, private_ip: (r.private_ip || "").trim() || null }));
}

export function AutoFields({ cloud, f, setF, existing, setExisting, hasLb, groupId }) {
  const aid = f.account_id ? Number(f.account_id) : null;
  const ads = useLookup(aid, "availability-domains");
  const subnets = useLookup(aid, "subnets");
  const shapes = useLookup(aid, "shapes", { availability_domain: f.availability_domain || undefined }, !!f.availability_domain);
  const [imgErr, setImgErr] = useState(null);
  const showExisting = !hasLb && f.nlb && existing && existing.length > 0;
  const insts = useLookup(aid, "instances", null, !!showExisting);
  const [pf, setPf] = useState(null);
  const [pfBusy, setPfBusy] = useState(false);
  const shape = (shapes.data || []).find((s) => s.shape === f.shape);
  const set = (k) => (e) => { setPf(null); setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value }); };
  const pickAccount = (e) => {
    const a = (cloud.accounts || []).find((x) => String(x.id) === e.target.value);
    setPf(null);
    setF({ ...initialAuto({ ...cloud, accounts: a ? [a] : [] }), count: f.count, ssh_key_ids: f.ssh_key_ids });
  };
  const check = async () => {
    setPfBusy(true); setPf(null);
    try { const r = await api.post("/waf-cloud/preflight", { ...autoBody(f), group_id: groupId || null }, Q); setPf(r.data?.data); }
    catch (x) { setPf({ ok: false, checks: [{ check: "request", level: "error", message: errText(x) }] }); }
    finally { setPfBusy(false); }
  };
  const lookErr = ads.error || subnets.error || shapes.error || imgErr;
  const toggleKey = (id) => setF({ ...f, ssh_key_ids: f.ssh_key_ids.includes(id) ? f.ssh_key_ids.filter((x) => x !== id) : [...f.ssh_key_ids, id] });
  return (
    <div className="wo-form" role="group" aria-label="Automatic node settings">
      {lookErr && <div className="cs-msg cs-msg-err" role="alert">Oracle Cloud: {lookErr}</div>}
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor="au-acct">Oracle Cloud account</label>
          <select id="au-acct" value={f.account_id} onChange={pickAccount}>
            {(cloud.accounts || []).map((a) => <option key={a.id} value={a.id}>{a.name} ({a.region}){a.last_test_ok ? "" : " — not tested"}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="au-count">New nodes</label>
          <select id="au-count" value={f.count} onChange={set("count")}>{[1, 2, 3].map((n) => <option key={n} value={n}>{n}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="au-ad">Availability domain</label>
          <select id="au-ad" value={f.availability_domain} onChange={set("availability_domain")}>
            <option value="">{ads.loading ? "loading…" : "— choose —"}</option>
            {(ads.data || []).map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="au-shape">Shape</label>
          <select id="au-shape" value={f.shape} onChange={set("shape")} disabled={!f.availability_domain}>
            <option value="">{shapes.loading ? "loading…" : "— choose —"}</option>
            {f.shape && !(shapes.data || []).some((s) => s.shape === f.shape) && <option value={f.shape}>{f.shape}</option>}
            {(shapes.data || []).map((s) => <option key={s.shape} value={s.shape}>{s.shape}{s.flexible ? " (flexible)" : ""}</option>)}</select></div>
        {(shape?.flexible || (!shape && String(f.shape).endsWith(".Flex"))) && <>
          <div className="cs-field"><label htmlFor="au-ocpu">OCPUs</label>
            <input id="au-ocpu" type="number" min={shape?.ocpus_min || 1} max={shape?.ocpus_max || 64} value={f.ocpus} onChange={set("ocpus")} /></div>
          <div className="cs-field"><label htmlFor="au-mem">Memory (GB)</label>
            <input id="au-mem" type="number" min={shape?.memory_min_gb || 1} max={shape?.memory_max_gb || 1024} value={f.memory_gb} onChange={set("memory_gb")} /></div>
        </>}
        <ImagePicker accountId={aid} shape={f.shape} value={f.image_id} onChange={(image_id) => { setPf(null); setF({ ...f, image_id }); }}
          idPrefix="au" onError={setImgErr} />
        <div className="cs-field"><label htmlFor="au-subnet">Subnet</label>
          <select id="au-subnet" value={f.subnet_id} onChange={set("subnet_id")}>
            <option value="">{subnets.loading ? "loading…" : "— choose —"}</option>
            {(subnets.data || []).map((s) => <option key={s.id} value={s.id}>{s.vcn} / {s.name} {s.cidr} ({s.public ? "public" : "private"})</option>)}</select></div>
        <div className="cs-field"><label htmlFor="au-boot">Boot volume GB</label>
          <input id="au-boot" type="number" min="50" max="2048" value={f.boot_volume_gb} onChange={set("boot_volume_gb")} placeholder="image default" /></div>
      </div>
      <label className="wo-check"><input type="checkbox" checked={!!f.assign_public_ip} onChange={set("assign_public_ip")} /> Assign a public IP to each new VM</label>
      <div className="cs-field"><label><LuKeyRound aria-hidden="true" /> SSH keys added to the VM(s)</label>
        <div className="cl-keys">
          {(cloud.ssh_keys || []).map((k) => <label key={k.id} className="wo-check"><input type="checkbox" checked={f.ssh_key_ids.includes(k.id)} onChange={() => toggleKey(k.id)} />
            {k.name} <span className="cs-sub wo-mono">{k.fingerprint}</span></label>)}
          {(cloud.ssh_keys || []).length === 0 && <span className="wo-hint">No SSH key stored — <a href="/app/cloud">add one under Cloud &amp; SSH keys</a> to be able to log in.</span>}
        </div></div>
      {!hasLb ? (<>
        <label className="wo-check"><input type="checkbox" checked={!!f.nlb} onChange={set("nlb")} /> Put an OCI Network Load Balancer in front (public, TCP 80/443, client IP preserved)</label>
        {f.nlb && <div className="cs-field"><label htmlFor="au-nlbsub">Load balancer subnet (public)</label>
          <select id="au-nlbsub" value={f.nlb_subnet_id} onChange={set("nlb_subnet_id")}>
            <option value="">same as the nodes</option>
            {(subnets.data || []).filter((s) => s.public).map((s) => <option key={s.id} value={s.id}>{s.vcn} / {s.name} {s.cidr}</option>)}</select></div>}
      </>) : <p className="wo-hint">The group's load balancer gets the new node(s) as backends once they report.</p>}
      {showExisting && (
        <div className="cs-field"><label>Existing gateway node(s) behind the load balancer — pick each one's OCI instance or type its private IP</label>
          {existing.map((r, i) => (
            <div key={r.node_id} className="cl-existing">
              <label className="wo-check"><input type="checkbox" checked={r.include} onChange={(e) => setExisting(existing.map((x, j) => (j === i ? { ...x, include: e.target.checked } : x)))} /> {r.name}</label>
              <select aria-label={`${r.name} OCI instance`} value={r.instance_ocid} disabled={!r.include}
                onChange={(e) => { const it = (insts.data || []).find((x) => x.id === e.target.value);
                  setExisting(existing.map((x, j) => (j === i ? { ...x, instance_ocid: e.target.value, private_ip: it?.private_ip || x.private_ip } : x))); }}>
                <option value="">{insts.loading ? "loading instances…" : "— OCI instance —"}</option>
                {(insts.data || []).map((it) => <option key={it.id} value={it.id}>{it.name} — {it.private_ip || "no IP"}</option>)}</select>
              <input aria-label={`${r.name} private IP`} value={r.private_ip} disabled={!r.include} placeholder="private IP"
                onChange={(e) => setExisting(existing.map((x, j) => (j === i ? { ...x, private_ip: e.target.value } : x)))} />
            </div>))}
        </div>)}
      <div className="cs-field"><label htmlFor="au-url">RADIS address the new VMs call</label>
        <input id="au-url" className="wo-mono" value={f.control_url} onChange={set("control_url")} />
        <span className="wo-hint">Must be reachable from the VM (public IP of RADIS, or a private IP routed into the VCN) — not localhost.</span></div>
      <div className="wo-actions"><button type="button" className="cs-btn" onClick={check} disabled={pfBusy || !f.subnet_id || !f.shape || !f.image_id || !f.availability_domain}>
        {pfBusy ? "Checking…" : "Check in Oracle Cloud"}</button></div>
      {pf && <PreflightResult result={pf} />}
    </div>
  );
}

export function PreflightResult({ result }) {
  const Icon = { ok: LuCircleCheck, warn: LuCircleAlert, error: LuCircleX };
  return (
    <div className={`cs-msg ${result.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">
      <b>{result.ok ? "Preflight passed — nothing is created until you confirm." : "Preflight found problems — fix them first:"}</b>
      <ul className="cl-checks">{(result.checks || []).map((c, i) => { const I = Icon[c.level] || LuCircleAlert; return (
        <li key={`${c.check}-${i}`} className={c.level}><I aria-hidden="true" /><span>{c.message}{c.fix && <span className="fix">fix: {c.fix}</span>}</span></li>); })}</ul>
    </div>
  );
}

/* ── node jobs ─────────────────────────────────────────────────────────────── */
function JobRow({ job, onAction, busy }) {
  const [open, setOpen] = useState(job.state === "failed" || job.state === "remove_failed");
  const cur = job.steps.find((s) => s.status === "current" || s.status === "failed");
  return (
    <div className={`cl-job ${job.state}`} role="group" aria-label={`node job ${job.gateway.name}`}>
      <div className="cl-job-head">
        <b>{job.gateway.name}</b>
        <span className={`wo-pill ${job.mode === "automatic" ? "wo-info" : ""}`}>{job.mode === "automatic" ? "Oracle Cloud" : "manual"}{job.autoscale ? " · autoscale" : ""}</span>
        <span className={`wo-pill ${STATE_TONE[job.state] || ""}`}>{STATE_LABEL[job.state] || job.state}</span>
        <span className="cs-sub">{job.group.name} · {dur(job.elapsed_s)}{cur && job.step_elapsed_s != null ? ` · ${cur.label} for ${dur(job.step_elapsed_s)}` : ""}</span>
      </div>
      <ol className="cl-steps" aria-label="steps">{job.steps.map((s) => <li key={s.step} className={s.status}>{s.label}</li>)}</ol>
      {job.error && <div className="cl-error" role="alert">{job.error}</div>}
      <div className="cs-sub">{[job.private_ip && `private ${job.private_ip}`, job.public_ip && `public ${job.public_ip}`, job.shape,
        job.installer && job.mode === "manual" && `installer code ${job.installer.state}${job.installer.state === "valid" ? ` until ${new Date(job.installer.expires_at).toLocaleString()}` : ""}`,
        job.phase && `installer phase ${job.phase}`].filter(Boolean).join(" · ")}</div>
      <div className="wo-actions">
        <button type="button" className="cs-btn" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? <LuChevronDown aria-hidden="true" /> : <LuChevronRight aria-hidden="true" />} Timeline</button>
        {job.actions.retry && <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => onAction("retry", job)}><LuRotateCcw aria-hidden="true" /> Retry</button>}
        {job.actions.regenerate && <button type="button" className="cs-btn" disabled={busy} onClick={() => onAction("regenerate", job)}>Regenerate installer</button>}
        {job.actions.remove && <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => onAction("remove", job)}><LuTrash2 aria-hidden="true" /> Remove node</button>}
        {job.actions.dismiss && <button type="button" className="cs-btn" disabled={busy} onClick={() => onAction("dismiss", job)}>Dismiss</button>}
      </div>
      {open && <ul className="cl-timeline" aria-label={`timeline ${job.gateway.name}`}>{job.timeline.map((t, i) => (
        <li key={`${t.ts}-${i}`} className={t.ok === false ? "bad" : ""}><time>{new Date(t.ts).toLocaleString()}</time>
          <span>{t.message}{t.repeat ? ` (×${t.repeat})` : ""}</span></li>))}</ul>}
    </div>
  );
}

export function JobsPanel({ jobs, onChanged, setMsg, setError, confirmBox }) {
  const [busy, setBusy] = useState(false);
  const [regen, setRegen] = useState(null);     // {job, hours, result}
  const act = async (kind, job) => {
    if (kind === "remove") {
      confirmBox({ text: job.mode === "automatic"
        ? `Remove ${job.gateway.name}? It leaves the load balancer, its VM is terminated in Oracle Cloud (boot volume deleted) and the gateway is unregistered.`
        : `Remove ${job.gateway.name}? It leaves the load balancer and the gateway is unregistered; the server itself keeps the container — stop it there (podman rm -f sentinel-waf).`,
      action: "Remove node", run: () => go(() => api.post(`/waf-cloud/jobs/${job.id}/remove`, {}, Q)) });
      return;
    }
    if (kind === "regenerate") { setRegen({ job, hours: 24, result: null }); return; }
    if (kind === "retry") go(() => api.post(`/waf-cloud/jobs/${job.id}/retry`, {}, Q));
    if (kind === "dismiss") go(() => api.delete(`/waf-cloud/jobs/${job.id}`, Q));
  };
  const go = async (fn) => {
    setBusy(true);
    try { const r = await fn(); setMsg(r?.data?.message); setError(null); onChanged(); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const doRegen = async () => {
    try { const r = await api.post(`/waf-cloud/jobs/${regen.job.id}/installer`, { hours: Number(regen.hours) }, Q); setRegen({ ...regen, result: r.data?.data }); onChanged(); }
    catch (e) { setError(errText(e)); }
  };
  return (
    <div className="cl-jobs">
      {jobs.length === 0 && <div className="cs-empty">No node is being added. “Enable HA” or a group's “Add node” starts one — automatically in Oracle Cloud or with the
        one-line installer on your own server — and its steps show here.</div>}
      {jobs.map((j) => <JobRow key={j.id} job={j} onAction={act} busy={busy} />)}
      {regen && (
        <Drawer className="wo-drawer" label={`New installer ${regen.job.gateway.name}`} onClose={() => setRegen(null)} closeOnScrim={false}>
          <h2>New one-line installer — {regen.job.gateway.name}</h2>
          <p className="wo-hint">The previous code stops working. If this node already runs, using the new installer issues a new token (the old one stops).</p>
          {!regen.result ? (<>
            <div className="cs-field"><label htmlFor="rg-hours">Valid for</label>
              <select id="rg-hours" value={regen.hours} onChange={(e) => setRegen({ ...regen, hours: e.target.value })}>
                {EXPIRY.map(([h, l]) => <option key={h} value={h}>{l}</option>)}</select></div>
            <div className="wo-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={doRegen}>Generate</button>
              <button type="button" className="cs-btn" onClick={() => setRegen(null)}>Cancel</button></div>
          </>) : (<>
            <div className="wo-secret"><InstallerCopy installer={regen.result} /></div>
            <div className="wo-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={() => setRegen(null)}>Done</button></div>
          </>)}
        </Drawer>)}
    </div>
  );
}

/* ── the group's load balancer ─────────────────────────────────────────────── */
export function LbDrawer({ lb, group, onChanged, onClose }) {
  const [plan, setPlan] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setPlan(null); }, [lb?.public_ip]);
  const preview = async () => {
    setError(null); setBusy(true);
    try { const r = await api.post(`/waf-cloud/groups/${group.id}/lb/dns/plan`, { ttl: 300 }, Q); setPlan(r.data?.data); } catch (e) { setError(errText(e)); }
    finally { setBusy(false); }
  };
  const apply = async () => {
    setBusy(true);
    try { const r = await api.post(`/waf-cloud/groups/${group.id}/lb/dns/apply`, { ttl: 300, plan_hash: plan.plan_hash }, Q); setMsg(r.data?.message); setPlan(null); }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const del = async () => {
    setConfirm(false);
    try { const r = await api.delete(`/waf-cloud/groups/${group.id}/lb`, Q); onChanged(r.data?.message); } catch (e) { setError(errText(e)); }
  };
  return (
    <Drawer className="wo-drawer" label={`Load balancer ${group.name}`} onClose={onClose} closeOnScrim={false} width="xl">
      <h2><LuGlobe aria-hidden="true" /> Network Load Balancer — {group.name}</h2>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      <div className="cl-lb">
        <div className="cs-row"><span className="cl-lb-ip">{lb.public_ip || "no public IP yet"}</span>
          <span className={`wo-pill ${lb.state === "ACTIVE" ? "wo-ok" : lb.state === "FAILED" ? "wo-bad" : "wo-warn wo-spin"}`}>{lb.state}</span></div>
        {lb.dns_hint && <p className="wo-hint"><b>{lb.dns_hint}</b></p>}
        {lb.last_error && <div className="cl-error">{lb.last_error}</div>}
        <table className="cs-table"><thead><tr><th>Backend</th><th>Gateway</th><th>State</th></tr></thead>
          <tbody>{(lb.backends || []).map((b) => <tr key={b.ip}><td className="wo-mono">{b.ip}</td><td>{b.gateway || "—"}</td><td>{b.state}</td></tr>)}</tbody></table>
        <span className="cs-sub">TCP 80 and 443, five-tuple hashing, client IP preserved, TCP health check every 10 s.</span>
      </div>
      {group.dns_provider_id && lb.public_ip ? (
        <div className="wo-actions"><button type="button" className="cs-btn" disabled={busy} onClick={preview}>Point DNS at the load balancer — preview</button></div>
      ) : lb.public_ip && <p className="wo-hint">Change the hostnames' A records at your DNS provider to {lb.public_ip}, or link an API DNS provider under “Scaling &amp; DNS”.</p>}
      {plan && (
        <div className="wo-dns">
          <b>{plan.changes.length ? `${plan.changes.length} record change(s) at ${plan.provider.name}` : "DNS already points at the load balancer"}</b>
          {plan.warnings.map((w) => <span key={w} className="wo-hint">{w}</span>)}
          {plan.changes.length > 0 && <table><thead><tr><th>Record</th><th>Before</th><th>After</th></tr></thead>
            <tbody>{plan.changes.map((c) => <tr key={`${c.name}-${c.type}`}><td className="wo-mono">{c.type} {c.name}</td>
              <td className="wo-mono">{c.before.join(", ") || "—"}</td><td className="wo-mono">{c.after.join(", ") || "(removed)"}</td></tr>)}</tbody></table>}
          {!plan.provider.manual && plan.changes.length > 0 && <div className="wo-actions"><button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={apply}>Apply at {plan.provider.name}</button>
            <button type="button" className="cs-btn" onClick={() => setPlan(null)}>Cancel</button></div>}
        </div>)}
      {confirm ? (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
          <span>Delete the load balancer in Oracle Cloud? Traffic to {lb.public_ip || "it"} stops — move DNS to the gateways first. The gateways keep running.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={del}>Delete load balancer</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
        </div>
      ) : <div className="wo-actions"><button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(true)}><LuTrash2 aria-hidden="true" /> Delete load balancer</button></div>}
    </Drawer>
  );
}
