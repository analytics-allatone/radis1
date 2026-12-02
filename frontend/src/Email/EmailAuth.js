import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { LuArrowLeft, LuCopy, LuPlus, LuRefreshCw, LuUpload } from "react-icons/lu";

import api from "../api/api";
import "./EmailAuth.css";

/* v9.25.0 - E-mail authentication: SPF, DKIM and DMARC of your sending domains, the DMARC reports receivers send
   back (who is sending as you), the sending report (delivered / spam / refused) and a placement test.
   Everything shown comes from public DNS, from stored reports or from your mail connectors - nothing is invented. */
const errText = (e) => e?.response?.data?.detail || e?.message || "Something went wrong.";
const get = (url, params) => api.get(url, { params, skipGlobalLoader: true }).then((r) => r.data?.data);
const send = (method, url, body, cfg) => api[method](url, body, cfg).then((r) => ({ data: r.data?.data, message: r.data?.message }));
const num = (n) => (typeof n === "number" ? n.toLocaleString() : "—");
const pct = (n) => (n === null || n === undefined ? "—" : `${n}%`);
const when = (v) => (v ? new Date(v).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "never");

export const STATUS = {
  ok: ["ok", "Valid"], weak: ["warn", "Weak"], error: ["bad", "Broken"], missing: ["bad", "Missing"], unknown: ["mute", "Not found"],
  monitor: ["warn", "Monitoring"], partial: ["warn", "Partly enforced"],
};
export const KIND = {
  authorised: ["ok", "Authorised", "Everything from this address passes DMARC."],
  partly: ["warn", "Partly passing", "Some mail from this address passes and some fails. If it is yours, check that every system behind it signs with DKIM."],
  yours: ["warn", "Yours, needs fixing", "It authenticates as your domain but does not pass DMARC. Add it to SPF or sign with your domain's DKIM key."],
  forwarded: ["mute", "Forwarded", "The receiver said this mail was forwarded or came through a mailing list. Usually harmless."],
  unknown: ["bad", "Unknown sender", "Nothing ties this address to you. If it is not a service you use, it is someone sending as your domain."],
};
const STAGE_HELP = ["No DMARC record: nothing stops mail forged in your name.", "Monitoring (p=none): forged mail is reported but still delivered.",
  "Quarantine: forged mail goes to the spam folder.", "Reject: forged mail is refused."];

const Chip = ({ tone, children, title }) => <span className={`ea-chip ${tone}`} title={title}>{children}</span>;
const StatusChip = ({ label, s }) => { const [tone, text] = STATUS[s] || ["mute", "Not checked"]; return <Chip tone={tone}>{label} · {text}</Chip>; };
const Grade = ({ g, big }) => <span className={`ea-grade g-${(g || "x").toLowerCase()}${big ? " big" : ""}`} title={g ? `Grade ${g}` : "Not graded"}>{g || "?"}</span>;
const Msg = ({ m }) => (!m ? null : m.err ? <div className="cs-msg cs-msg-err" role="alert">{m.err}</div> : <div className="cs-msg cs-msg-ok" role="status">{m.ok}</div>);

function Ladder({ stage }) {
  return (
    <ol className="ea-ladder" aria-label={`DMARC enforcement: ${STAGE_HELP[stage ?? 0]}`}>
      {["None", "Monitoring", "Quarantine", "Reject"].map((l, i) => (
        <li key={l} className={stage === null || stage === undefined ? "" : i < stage ? "done" : i === stage ? `now s${i}` : ""} title={STAGE_HELP[i]}>{l}</li>))}
    </ol>
  );
}

function Dialog({ title, onClose, children, wide }) {
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", k);
    return () => document.removeEventListener("keydown", k);
  }, [onClose]);
  return createPortal(
    <div className="ea-pop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`ea-dialog${wide ? " wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}><h2>{title}</h2>{children}</div>
    </div>, document.body);
}

function CopyBtn({ text, label = "Copy" }) {
  const [done, setDone] = useState(false);
  const copy = () => {
    const ok = () => { setDone(true); setTimeout(() => setDone(false), 1800); };
    try { navigator.clipboard.writeText(text).then(ok).catch(() => {}); } catch (e) { /* the value stays selectable */ }
  };
  return <button type="button" className="cs-btn ra-btn-sm" onClick={copy}><LuCopy aria-hidden="true" /> {done ? "Copied" : label}</button>;
}

const selectorsOf = (text) => text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);

/* ─────────────────────────────── the list ─────────────────────────────── */
export default function EmailAuth({ perms }) {
  const [rows, setRows] = useState(null);
  const [open, setOpen] = useState(null);       // id of the domain shown in detail
  const [msg, setMsg] = useState(null);
  const [dlg, setDlg] = useState(null);         // "add" | "upload"
  const load = useCallback(() => get("/email/auth/domains").then((d) => setRows(d?.domains || [])).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);

  if (open) return <DomainDetail id={open} perms={perms} onBack={(m) => { setOpen(null); if (m) setMsg({ ok: m }); load(); }} />;

  return (
    <div className="em-stack ea">
      <div className="cs-row">
        <p className="cs-sub ea-lede">SPF, DKIM and DMARC tell every mail provider which mail is really yours. Set up correctly, they stop others from
          sending as your domain, keep your own mail out of spam, and send you daily reports about everyone using your domain.</p>
        {perms.canAct && <div className="ea-btns">
          <button type="button" className="cs-btn" onClick={() => setDlg("upload")} disabled={!rows || rows.length === 0}
            title={rows && rows.length === 0 ? "Add your domain first" : undefined}><LuUpload aria-hidden="true" /> Upload DMARC reports</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDlg("add")}><LuPlus aria-hidden="true" /> Add domain</button>
        </div>}
      </div>
      <Msg m={msg} />
      <details className="cs-card ea-what">
        <summary>What SPF, DKIM and DMARC do</summary>
        <div className="ea-three">
          <div><h4>SPF</h4><p>A DNS record that lists the servers allowed to send mail for your domain. Receivers check the sending server against it.</p></div>
          <div><h4>DKIM</h4><p>A signature your mail system adds to every message. Receivers verify it with a public key in your DNS, so they know the mail is yours and was not changed.</p></div>
          <div><h4>DMARC</h4><p>Your instruction for mail that fails both: deliver it, put it in spam, or refuse it — and the address where receivers send daily reports.</p></div>
        </div>
      </details>

      {rows === null ? <div className="cs-sub" role="status">Loading…</div>
        : rows.length === 0 ? (
          <div className="cs-empty">No domain yet. {perms.canAct ? "Add the domain you send e-mail from (the part after @). RADIS reads its public DNS records at once; nothing is changed anywhere." : ""}</div>)
          : <div className="ea-grid">{rows.map((d) => <DomainCard key={d.id} d={d} onOpen={() => setOpen(d.id)} />)}</div>}

      <ReportsMailbox perms={perms} />

      {dlg === "add" && <AddDomain onClose={() => setDlg(null)} onDone={(d, m) => { setDlg(null); setMsg({ ok: m }); load(); setOpen(d.id); }} />}
      {dlg === "upload" && <UploadReports onClose={() => { setDlg(null); load(); }} />}
    </div>
  );
}

function DomainCard({ d, onOpen }) {
  const t = d.traffic || {};
  return (
    <button type="button" className="cs-card ea-dom" onClick={onOpen} aria-label={`Open ${d.domain}`}>
      <div className="ea-dom-head"><Grade g={d.grade} /><div><h3>{d.domain}</h3>
        <span className={`ea-prot ${d.protected ? "ok" : "bad"}`}>{d.resolvable === false ? "Not found in DNS" : d.protected ? "Protected against spoofing" : "Can be spoofed"}</span></div></div>
      <div className="ea-chips"><StatusChip label="SPF" s={d.spf} /><StatusChip label="DKIM" s={d.dkim} /><StatusChip label="DMARC" s={d.dmarc} /></div>
      <Ladder stage={d.stage} />
      <p className="ea-traffic">{t.messages ? <><b>{num(t.messages)}</b> messages in 30 days · <b>{pct(t.pass_pct)}</b> pass DMARC
        {t.failing_sources > 0 && <> · <span className="ea-bad">{t.failing_sources} failing sender{t.failing_sources === 1 ? "" : "s"}</span></>}</> : "No DMARC reports stored yet."}</p>
      {d.next_step && <p className="ea-next"><span>Next step</span>{d.next_step}</p>}
      <span className="cs-sub ea-checked">Checked {when(d.checked_at)}</span>
    </button>
  );
}

function AddDomain({ onClose, onDone }) {
  const [domain, setDomain] = useState("");
  const [sel, setSel] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const save = () => {
    if (!domain.trim()) { setErr("Enter your domain, for example yourcompany.com."); return; }
    setBusy(true); setErr(null);
    send("post", "/email/auth/domains", { domain: domain.trim(), dkim_selectors: selectorsOf(sel) })
      .then((r) => onDone(r.data, r.message)).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title="Add a sending domain" onClose={onClose}>
      <div className="ea-field"><label htmlFor="ea-dom">Domain</label>
        <input id="ea-dom" className="ea-input" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="yourcompany.com" autoFocus
          onKeyDown={(e) => { if (e.key === "Enter") save(); }} />
        <div className="hint">The part after @ in the addresses you send from. Add subdomains you send from (for example news.yourcompany.com) separately.</div></div>
      <div className="ea-field"><label htmlFor="ea-sel">DKIM selectors (optional)</label>
        <input id="ea-sel" className="ea-input" value={sel} onChange={(e) => setSel(e.target.value)} placeholder="selector1, selector2" />
        <div className="hint">RADIS tries the usual names by itself. If your mail system uses its own, it is the <code>s=</code> value in the DKIM-Signature header of a mail you sent.</div></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ea-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Checking DNS…" : "Add and check"}</button></div>
    </Dialog>
  );
}

const STATE_LABEL = { imported: ["ok", "Stored"], duplicate: ["mute", "Already stored"], skipped: ["warn", "Domain not monitored"], error: ["bad", "Not readable"] };

function UploadReports({ onClose }) {
  const [files, setFiles] = useState([]);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  const upload = () => {
    if (!files.length) { setErr("Choose the report files first."); return; }
    const fd = new FormData();
    files.forEach((f) => fd.append("files", f));
    setBusy(true); setErr(null);
    send("post", "/email/auth/reports/upload", fd, { headers: { "Content-Type": "multipart/form-data" } })
      .then((r) => setRes(r)).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title="Upload DMARC reports" onClose={onClose} wide>
      {!res ? <>
        <p className="cs-sub">Receivers such as Google, Microsoft and Yahoo e-mail one report a day to the <code>rua</code> address in your DMARC record, as an attachment
          ending in <code>.xml</code>, <code>.xml.gz</code> or <code>.zip</code>. Save those attachments and choose them here — many at once is fine.</p>
        <div className="ea-field"><label htmlFor="ea-files">Report files</label>
          <input id="ea-files" type="file" multiple accept=".xml,.gz,.zip" onChange={(e) => setFiles(Array.from(e.target.files || []))} />
          <div className="hint">{files.length ? `${files.length} file${files.length === 1 ? "" : "s"} chosen.` : "Up to 200 files, 25 MB each."} A report is stored only for a domain you monitor here.</div></div>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        <div className="ea-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={upload}>{busy ? "Uploading…" : "Upload"}</button></div>
      </> : <>
        <div className="cs-msg cs-msg-ok" role="status">{res.message}</div>
        <div className="cs-table-wrap ea-scroll"><table className="cs-table"><thead><tr><th>File</th><th>Result</th><th>Domain</th><th>From</th><th className="ea-num">Messages</th></tr></thead>
          <tbody>{res.data.results.map((r, i) => { const [tone, label] = STATE_LABEL[r.state] || ["mute", r.state]; return (
            <tr key={i}><td>{r.file}</td><td><Chip tone={tone}>{label}</Chip>{r.error && <div className="cs-sub">{r.error}</div>}</td>
              <td>{r.domain || "—"}</td><td>{r.org || "—"}</td><td className="ea-num">{r.messages === undefined ? "—" : num(r.messages)}</td></tr>); })}</tbody></table></div>
        <div className="ea-acts"><button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Done</button></div>
      </>}
    </Dialog>
  );
}

/* ─────────────────────────────── reports mailbox ─────────────────────────────── */
function ReportsMailbox({ perms }) {
  const [s, setS] = useState(null);
  const [f, setF] = useState({ connector_id: "", mailbox: "" });
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState("");
  const [ask, setAsk] = useState(false);
  const take = (d) => { setS(d); setF({ connector_id: d.connector_id || "", mailbox: d.mailbox || "" }); };
  useEffect(() => { get("/email/auth/settings").then(take).catch(() => {}); }, []);
  if (!s) return null;
  const m365 = s.connectors.filter((c) => c.kind === "m365");
  const dirty = String(f.connector_id || "") !== String(s.connector_id || "") || f.mailbox.trim().toLowerCase() !== (s.mailbox || "");
  const run = (what, p) => { setBusy(what); setMsg(null); p.then((r) => { take(r.data.settings || r.data); setMsg({ ok: r.message }); }).catch((e) => { setMsg({ err: errText(e) }); get("/email/auth/settings").then(setS).catch(() => {}); }).finally(() => setBusy("")); };
  const save = () => run("save", send("put", "/email/auth/settings", { connector_id: Number(f.connector_id) || null, mailbox: f.mailbox.trim() }));
  const off = () => { setAsk(false); run("off", send("put", "/email/auth/settings", { connector_id: null, mailbox: "" })); };
  return (
    <div className="cs-card ea-box">
      <h3>Reports mailbox</h3>
      <p className="cs-sub">Instead of uploading by hand, let RADIS read the mailbox your DMARC reports arrive in (the <code>rua</code> address). It reads the inbox every hour
        through a Microsoft 365 mail connector and stores the reports attached to the e-mails. It only reads; no e-mail is moved or deleted.</p>
      {m365.length === 0 ? <div className="cs-msg cs-msg-warn">No Microsoft 365 mail connector is set up (Connectors tab). Until then, use Upload DMARC reports.</div> : <>
        <div className="ea-two">
          <div className="ea-field"><label htmlFor="ea-mb-conn">Mail connector</label>
            <select id="ea-mb-conn" className="ea-input" value={f.connector_id} disabled={!perms.canAdmin} onChange={(e) => setF({ ...f, connector_id: e.target.value })}>
              <option value="">Choose…</option>{m365.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></div>
          <div className="ea-field"><label htmlFor="ea-mb-addr">Mailbox address</label>
            <input id="ea-mb-addr" className="ea-input" value={f.mailbox} disabled={!perms.canAdmin} onChange={(e) => setF({ ...f, mailbox: e.target.value })} placeholder="dmarc-reports@yourcompany.com" /></div>
        </div>
        {s.mailbox && <p className="cs-sub ea-last">Last read {when(s.last_check_at)}.{s.last_note ? ` ${s.last_note}` : ""}</p>}
        {s.last_error && <div className="cs-msg cs-msg-err" role="alert">The mailbox could not be read: {s.last_error}</div>}
        <Msg m={msg} />
        {perms.canAdmin ? <div className="ea-acts left">
          <button type="button" className="cs-btn cs-btn-primary" disabled={!dirty || !!busy} onClick={save}>{busy === "save" ? "Saving…" : "Save"}</button>
          {dirty && <button type="button" className="cs-btn" onClick={() => setF({ connector_id: s.connector_id || "", mailbox: s.mailbox || "" })}>Cancel</button>}
          {s.mailbox && !dirty && <button type="button" className="cs-btn" disabled={!!busy} onClick={() => run("check", send("post", "/email/auth/mailbox/check"))}>{busy === "check" ? "Reading…" : "Check now"}</button>}
          {s.mailbox && !dirty && <button type="button" className="cs-btn cs-btn-danger" disabled={!!busy} onClick={() => setAsk(true)}>Switch off</button>}
        </div> : <p className="cs-sub">Only an administrator can change the reports mailbox.</p>}
      </>}
      {ask && <Dialog title="Stop reading the reports mailbox?" onClose={() => setAsk(false)}>
        <p>RADIS will no longer read <b>{s.mailbox}</b>. Reports already stored are kept, and you can still upload reports by hand.</p>
        <div className="ea-acts"><button type="button" className="cs-btn" onClick={() => setAsk(false)}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" onClick={off}>Switch off</button></div></Dialog>}
    </div>
  );
}

/* ─────────────────────────────── one domain ─────────────────────────────── */
const VIEWS = [["setup", "Records & next steps"], ["senders", "Who sends as you"], ["sending", "Sending report"], ["reports", "Reports"]];

function DomainDetail({ id, perms, onBack }) {
  const [d, setD] = useState(null);
  const [days, setDays] = useState(30);
  const [view, setView] = useState("setup");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [ask, setAsk] = useState(null);         // "delete" | "selectors"
  const load = useCallback(() => get(`/email/auth/domains/${id}`, { days }).then(setD).catch((e) => setMsg({ err: errText(e) })), [id, days]);
  useEffect(() => { load(); }, [load]);
  const check = () => { setBusy(true); setMsg(null); send("post", `/email/auth/domains/${id}/check`).then((r) => { setMsg({ ok: r.message }); return load(); }).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(false)); };
  const remove = () => { setAsk(null); send("delete", `/email/auth/domains/${id}`).then((r) => onBack(r.message)).catch((e) => setMsg({ err: errText(e) })); };

  if (!d) return <div className="em-stack ea"><button type="button" className="cs-btn ea-back" onClick={() => onBack()}><LuArrowLeft aria-hidden="true" /> All domains</button><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;
  const c = d.check || {};
  return (
    <div className="em-stack ea">
      <div className="cs-row">
        <button type="button" className="cs-btn ea-back" onClick={() => onBack()}><LuArrowLeft aria-hidden="true" /> All domains</button>
        <div className="ea-btns">
          <select aria-label="Period of the reports" className="ea-input ea-days" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option></select>
          {perms.canAct && <button type="button" className="cs-btn" onClick={() => setAsk("selectors")}>DKIM selectors</button>}
          {perms.canAct && <button type="button" className="cs-btn" disabled={busy} onClick={check}><LuRefreshCw aria-hidden="true" /> {busy ? "Checking…" : "Check DNS now"}</button>}
          {perms.canAdmin && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setAsk("delete")}>Delete</button>}
        </div>
      </div>
      <div className="cs-card ea-hero">
        <Grade g={d.grade} big />
        <div className="ea-hero-main"><h2>{d.domain}</h2>
          <span className={`ea-prot ${d.protected ? "ok" : "bad"}`}>{d.resolvable === false ? "Not found in DNS" : d.protected ? "Protected against spoofing" : "Can be spoofed: DMARC does not yet stop forged mail"}</span>
          <div className="ea-chips"><StatusChip label="SPF" s={d.spf} /><StatusChip label="DKIM" s={d.dkim} /><StatusChip label="DMARC" s={d.dmarc} /></div>
          <span className="cs-sub">Checked {when(d.checked_at)}{d.changed_at ? ` · records last changed ${when(d.changed_at)}` : ""}{d.score !== null && d.score !== undefined ? ` · score ${d.score} of 100` : ""}</span></div>
        <div className="ea-hero-ladder"><span className="cs-sub">DMARC enforcement</span><Ladder stage={d.stage} /><span className="cs-sub">{STAGE_HELP[d.stage ?? 0]}</span></div>
      </div>
      <Msg m={msg} />
      <div className="ea-tabs" role="tablist" aria-label="Domain views">
        {VIEWS.map(([k, l]) => <button key={k} type="button" role="tab" aria-selected={view === k} className={`ea-tab ${view === k ? "active" : ""}`} onClick={() => setView(k)}>{l}</button>)}
      </div>
      {view === "setup" && <Setup c={c} />}
      {view === "senders" && <Senders d={d} />}
      {view === "sending" && <Sending d={d} perms={perms} />}
      {view === "reports" && <Reports id={id} />}

      {ask === "delete" && <Dialog title={`Stop monitoring ${d.domain}?`} onClose={() => setAsk(null)}>
        <p>The domain and its {num(d.summary?.reports)} stored DMARC report{d.summary?.reports === 1 ? "" : "s"} in this period (and all older ones) are deleted from RADIS. Nothing changes in your DNS.</p>
        <div className="ea-acts"><button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" onClick={remove}>Delete domain and reports</button></div></Dialog>}
      {ask === "selectors" && <Selectors d={d} onClose={() => setAsk(null)} onSaved={(m) => { setAsk(null); setMsg({ ok: m }); load(); }} />}
    </div>
  );
}

function Selectors({ d, onClose, onSaved }) {
  const [text, setText] = useState((d.dkim_selectors || []).join(", "));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const save = () => { setBusy(true); setErr(null); send("put", `/email/auth/domains/${d.id}`, { dkim_selectors: selectorsOf(text) }).then((r) => onSaved(r.message)).catch((e) => setErr(errText(e))).finally(() => setBusy(false)); };
  return (
    <Dialog title="DKIM selectors to check" onClose={onClose}>
      <div className="ea-field"><label htmlFor="ea-sel2">Selector names</label>
        <input id="ea-sel2" className="ea-input" value={text} onChange={(e) => setText(e.target.value)} placeholder="selector1, selector2" autoFocus />
        <div className="hint">Separate names with commas. RADIS also tries the usual names and every selector that receivers named in your DMARC reports.</div></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ea-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Checking…" : "Save and check"}</button></div>
    </Dialog>
  );
}

/* ── Records & next steps ── */
const LEVEL = { critical: ["bad", "Fix now"], warn: ["warn", "Improve"], info: ["mute", "Note"] };

function Record({ r }) {
  return (
    <div className="ea-rec">
      <dl><dt>Type</dt><dd>{r.type}</dd><dt>Host / name</dt><dd><code>{r.host}</code></dd><dt>Value</dt><dd><code className="ea-val">{r.value}</code></dd></dl>
      <div className="ea-acts left"><CopyBtn text={r.value} label="Copy value" /><CopyBtn text={r.host} label="Copy host" /></div>
    </div>
  );
}

function SpfTree({ n, top }) {
  return (
    <li><div className="ea-tree-row"><b>{top ? n.domain : `include ${n.domain}`}</b>
      {n.error ? <Chip tone="bad">{n.error}</Chip> : <span className="cs-sub">{n.lookups} lookup{n.lookups === 1 ? "" : "s"}</span>}</div>
      {n.record && !top && <code className="ea-val">{n.record}</code>}
      {n.children?.length > 0 && <ul>{n.children.map((c, i) => <SpfTree key={`${c.domain}-${i}`} n={c} />)}</ul>}</li>
  );
}

function Setup({ c }) {
  const spf = c.spf || {}, dkim = c.dkim || {}, dmarc = c.dmarc || {};
  const steps = c.steps || [], issues = c.issues || [];
  const over = spf.lookups > spf.limit;
  return (
    <div className="em-stack">
      <div className="cs-card ea-box">
        <h3>Next steps</h3>
        {steps.length === 0 ? <div className="cs-msg cs-msg-ok">Nothing to do. SPF and DKIM are in place and DMARC refuses forged mail. Keep reading the reports: a new sending service needs SPF or DKIM before it can pass.</div>
          : <ol className="ea-steps">{steps.map((s, i) => (
            <li key={i}><h4>{s.title}</h4><p>{s.why}</p>{s.record && <Record r={s.record} />}{s.note && <p className="cs-sub">{s.note}</p>}</li>))}</ol>}
        {steps.some((s) => s.record) && <p className="cs-sub">Publish records at your DNS provider (where the domain's name servers are). RADIS never changes DNS. After publishing, press Check DNS now; a change can take up to an hour to be visible.</p>}
      </div>

      {issues.length > 0 && <div className="cs-card ea-box"><h3>Findings</h3>
        <ul className="ea-issues">{issues.map((i, k) => { const [tone, label] = LEVEL[i.level] || LEVEL.info; return (
          <li key={k}><Chip tone={tone}>{label}</Chip><div><b>{i.title}</b><p>{i.detail}</p></div></li>); })}</ul></div>}

      <div className="ea-cols">
        <div className="cs-card ea-box"><h3>SPF <StatusChip label="SPF" s={spf.status} /></h3>
          {spf.record ? <>
            <code className="ea-val">{spf.record}</code>
            <div className="ea-meter" role="img" aria-label={`${spf.lookups} of ${spf.limit} DNS lookups used`}>
              <div className="trk"><i className={over ? "bad" : spf.lookups >= 8 ? "warn" : "ok"} style={{ width: `${Math.min(100, (spf.lookups / spf.limit) * 100)}%` }} /></div>
              <span><b>{spf.lookups}</b> of {spf.limit} DNS lookups{over ? " — over the limit" : ""}</span></div>
            {spf.tree && <ul className="ea-tree"><SpfTree n={spf.tree} top /></ul>}
          </> : <p className="cs-sub">{spf.status === "unknown" ? "The record could not be read." : "No SPF record is published."}</p>}
        </div>
        <div className="cs-card ea-box"><h3>DKIM <StatusChip label="DKIM" s={dkim.status} /></h3>
          {(dkim.selectors || []).length === 0 ? <p className="cs-sub">No key found on the {dkim.tried || 0} selector names tried. Add your selector with the DKIM selectors button.</p>
            : <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Selector</th><th>Key</th><th>State</th></tr></thead>
              <tbody>{dkim.selectors.map((s) => (
                <tr key={s.selector}><td><code>{s.selector}</code></td><td>{s.found && s.bits ? `${s.key_type === "ed25519" ? "Ed25519" : "RSA"} ${s.bits} bit` : "—"}</td>
                  <td>{!s.found ? <Chip tone="warn">{s.problem}</Chip> : s.problem ? <Chip tone="bad">{s.problem}</Chip> : s.testing ? <Chip tone="warn">Test mode</Chip> : <Chip tone="ok">Valid</Chip>}</td></tr>))}</tbody></table></div>}
        </div>
        <div className="cs-card ea-box"><h3>DMARC <StatusChip label="DMARC" s={dmarc.status} /></h3>
          {dmarc.record ? <>
            <code className="ea-val">{dmarc.record}</code>
            {dmarc.inherited_from && <p className="cs-sub">Inherited from {dmarc.inherited_from}: this subdomain has no DMARC record of its own.</p>}
            <dl className="ea-dl"><dt>Policy</dt><dd>{dmarc.policy || "invalid"}{dmarc.pct < 100 ? ` (${dmarc.pct}% of mail)` : ""}</dd>
              <dt>Subdomains</dt><dd>{dmarc.subdomain_policy || "same as the policy"}</dd>
              <dt>Reports go to</dt><dd>{(dmarc.rua || []).join(", ") || "nobody"}</dd>
              <dt>Alignment</dt><dd>SPF {dmarc.aspf === "s" ? "strict" : "relaxed"} · DKIM {dmarc.adkim === "s" ? "strict" : "relaxed"}</dd></dl>
          </> : <p className="cs-sub">{dmarc.status === "unknown" ? "The record could not be read." : `No DMARC record at ${dmarc.host || "_dmarc"}.`}</p>}
          {(c.mx || []).length > 0 && <p className="cs-sub">Mail for this domain is received by: {c.mx.join(", ")}</p>}
        </div>
      </div>
    </div>
  );
}

/* ── Who sends as you ── */
function Kpis({ items }) {
  return <div className="ea-kpis">{items.map(([k, v, s, tone]) => <div className="cs-card ea-kpi" key={k}><span className="k">{k}</span><span className={`v ${tone || ""}`}>{v}</span>{s && <span className="s">{s}</span>}</div>)}</div>;
}

function NoReports() {
  return <div className="cs-empty">No DMARC reports for this domain in this period. Reports start one to two days after the DMARC record has a <code>rua</code> address.
    Upload the report attachments from that mailbox (All domains → Upload DMARC reports) or set the reports mailbox so RADIS reads them itself.</div>;
}

function Trend({ rows }) {
  const max = Math.max(1, ...rows.map((r) => r.passed + r.failed));
  return (
    <div className="ea-trend" role="img" aria-label="Messages per day: passed and failed DMARC">
      {rows.map((r) => (
        <div className="col" key={r.day} title={`${r.day}: ${num(r.passed)} passed, ${num(r.failed)} failed`}>
          <div className="bar"><i className="bad" style={{ height: `${(r.failed / max) * 100}%` }} /><i className="ok" style={{ height: `${(r.passed / max) * 100}%` }} /></div>
          <span>{r.day.slice(5)}</span></div>))}
    </div>
  );
}

function Senders({ d }) {
  const s = d.summary || {};
  const [only, setOnly] = useState("all");
  if (!s.messages) return <NoReports />;
  const rows = (d.sources || []).filter((x) => only === "all" || x.failed > 0);
  return (
    <div className="em-stack">
      <Kpis items={[["Messages reported", num(s.messages), `${s.reports} report${s.reports === 1 ? "" : "s"} from ${s.reporters} provider${s.reporters === 1 ? "" : "s"}`],
        ["Pass DMARC", pct(s.pass_pct), `${num(s.failed)} failed`, s.pass_pct >= 98 ? "ok" : s.pass_pct >= 90 ? "warn" : "bad"],
        ["SPF aligned", pct(s.spf_pct)], ["DKIM aligned", pct(s.dkim_pct)],
        ["Sending addresses", num(s.sources), s.failing_sources ? `${s.failing_sources} with failures` : "none failing", s.failing_sources ? "bad" : "ok"]]} />
      {d.trend?.length > 1 && <div className="cs-card ea-box"><h3>Messages per day</h3><Trend rows={d.trend} />
        <div className="ea-legend"><span><i className="ok" /> passed DMARC</span><span><i className="bad" /> failed DMARC</span></div></div>}
      <div className="cs-card ea-box">
        <div className="cs-row"><h3>Sending addresses</h3>
          <select aria-label="Which senders" className="ea-input ea-days" value={only} onChange={(e) => setOnly(e.target.value)}>
            <option value="all">All senders</option><option value="failing">Only with failures</option></select></div>
        <p className="cs-sub">Every address that sent mail with {d.domain} in the From line, as receivers reported it. "Aligned" means the check passed for your own domain, which is what DMARC needs.
          {d.truncated ? " This period holds more report lines than are shown; the busiest are included." : ""}</p>
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Sender</th><th>What it is</th><th className="ea-num">Messages</th><th className="ea-num">Pass</th><th>SPF</th><th>DKIM</th><th>Receivers did</th></tr></thead>
          <tbody>{rows.length === 0 ? <tr><td colSpan={7} className="cs-sub">No sender with failures in this period.</td></tr> : rows.map((x) => { const [tone, label, tip] = KIND[x.kind] || KIND.unknown; return (
            <tr key={x.ip}><td><b>{x.host || x.ip}</b>{x.host && <div className="cs-sub">{x.ip}</div>}</td>
              <td><Chip tone={tone} title={tip}>{label}</Chip></td>
              <td className="ea-num">{num(x.messages)}</td><td className="ea-num">{pct(x.pass_pct)}</td>
              <td>{x.spf_aligned === x.messages ? "aligned" : x.spf_aligned ? "partly" : "not aligned"}{x.spf_domains[0] && <div className="cs-sub">{x.spf_domains.join(", ")}</div>}</td>
              <td>{x.dkim_aligned === x.messages ? "aligned" : x.dkim_aligned ? "partly" : "not aligned"}{x.dkim_domains[0] && <div className="cs-sub">{x.dkim_domains.join(", ")}</div>}</td>
              <td>{[x.delivered && `${num(x.delivered)} delivered`, x.quarantined && `${num(x.quarantined)} to spam`, x.rejected && `${num(x.rejected)} refused`].filter(Boolean).join(" · ")}</td></tr>); })}</tbody></table></div>
      </div>
    </div>
  );
}

/* ── Sending report ── */
function Split({ a, b, c }) {
  const t = Math.max(1, a + b + c);
  return <div className="ea-split" aria-hidden="true"><i className="ok" style={{ width: `${(a / t) * 100}%` }} /><i className="warn" style={{ width: `${(b / t) * 100}%` }} /><i className="bad" style={{ width: `${(c / t) * 100}%` }} /></div>;
}

function Sending({ d, perms }) {
  const s = d.summary || {}, del = d.delivery || { receivers: [], mail_server: {} };
  const ms = del.mail_server || {};
  return (
    <div className="em-stack">
      {s.messages ? <>
        <Kpis items={[["Delivered", num(s.delivered), pct(Math.round((1000 * s.delivered) / s.messages) / 10), "ok"],
          ["Sent to spam", num(s.quarantined), "quarantined by the receiver's DMARC check", s.quarantined ? "warn" : ""],
          ["Refused", num(s.rejected), "rejected by the receiver's DMARC check", s.rejected ? "bad" : ""]]} />
        <div className="cs-card ea-box"><h3>By receiving provider</h3>
          <p className="cs-sub">What each provider did with mail showing {d.domain} in the From line — yours and anyone else's. It is the provider's DMARC decision:
            mail it delivered can still be put in a person's junk folder by its content filter, which no provider reports. Use the placement test below for that.</p>
          <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Provider</th><th className="ea-num">Messages</th><th className="ea-num">Delivered</th><th className="ea-num">To spam</th><th className="ea-num">Refused</th><th>Share</th><th className="ea-num">Pass DMARC</th></tr></thead>
            <tbody>{del.receivers.map((r) => (
              <tr key={r.receiver}><td><b>{r.receiver}</b></td><td className="ea-num">{num(r.messages)}</td><td className="ea-num">{num(r.delivered)}</td>
                <td className="ea-num">{num(r.quarantined)}</td><td className="ea-num">{num(r.rejected)}</td>
                <td><Split a={r.delivered} b={r.quarantined} c={r.rejected} /></td><td className="ea-num">{pct(r.pass_pct)}</td></tr>))}</tbody></table></div>
          <div className="ea-legend"><span><i className="ok" /> delivered</span><span><i className="warn" /> to spam</span><span><i className="bad" /> refused</span></div>
        </div>
      </> : <NoReports />}

      <div className="cs-card ea-box"><h3>Your own mail server</h3>
        {ms.messages ? <>
          <p className="cs-sub">Outbound mail from {d.domain} as logged by your mail server (mail-server connector), in this period.</p>
          <Kpis items={[["Sent", num(ms.messages)], ["Accepted by the other side", num(ms.accepted), pct(ms.accepted_pct), "ok"],
            ["Bounced or refused", num(ms.bounced + ms.rejected), null, ms.bounced + ms.rejected ? "bad" : ""], ["Still waiting", num(ms.deferred), "deferred", ms.deferred ? "warn" : ""]]} />
          {ms.problems?.length > 0 && <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>When</th><th>To</th><th>Result</th><th>What the other server said</th></tr></thead>
            <tbody>{ms.problems.map((p, i) => <tr key={i}><td>{when(p.at)}</td><td>{p.to || "—"}</td><td><Chip tone={p.status === "deferred" ? "warn" : "bad"}>{p.status}</Chip></td><td>{p.detail || "—"}</td></tr>)}</tbody></table></div>}
        </> : <p className="cs-sub">No outbound mail from {d.domain} was logged in this period. This part fills in when your own mail server (Postfix, Exchange) sends its logs to RADIS through a
          mail-server connector. Mail sent through Microsoft 365 or Google Workspace does not appear here; those providers do not hand out per-message delivery logs to RADIS.</p>}
      </div>

      <Placement d={d} perms={perms} />
    </div>
  );
}

const RES = (v) => (v ? <Chip tone={v === "pass" ? "ok" : v === "none" ? "mute" : "bad"}>{v}</Chip> : <Chip tone="mute">not stated</Chip>);

function Placement({ d, perms }) {
  const [conns, setConns] = useState(null);     // null until loaded, so the "needs a connector" note never flashes
  const [f, setF] = useState({ connector_id: "", mailbox: "" });
  const [t, setT] = useState(null);
  const [past, setPast] = useState([]);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState(null);
  const [note, setNote] = useState(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    get("/email/auth/settings").then((s) => alive.current && setConns(s.connectors || [])).catch(() => {});
    get(`/email/auth/domains/${d.id}/tests`).then((r) => alive.current && setPast(r.tests || [])).catch(() => {});
    return () => { alive.current = false; };
  }, [d.id]);
  const conn = (conns || []).find((c) => String(c.id) === String(f.connector_id));
  const start = () => {
    if (!f.connector_id || !f.mailbox.trim()) { setErr("Choose a mail connector and the mailbox the test mail will go to."); return; }
    setBusy("start"); setErr(null); setNote(null);
    send("post", `/email/auth/domains/${d.id}/tests`, { connector_id: Number(f.connector_id), mailbox: f.mailbox.trim() })
      .then((r) => setT(r.data)).catch((e) => setErr(errText(e))).finally(() => setBusy(""));
  };
  const look = () => {
    setBusy("look"); setErr(null); setNote(null);
    get(`/email/auth/tests/${t.id}`).then((r) => { setT(r); if (r.error) setErr(`The mailbox could not be searched: ${r.error}`); else if (!r.result) setNote("Not there yet. Mail can take a minute or two to arrive; check again."); })
      .catch((e) => setErr(errText(e))).finally(() => setBusy(""));
  };
  const r = t?.result;
  return (
    <div className="cs-card ea-box"><h3>Placement test: inbox or junk?</h3>
      <p className="cs-sub">Send one ordinary e-mail from {d.domain} to a mailbox that RADIS can read, and RADIS tells you whether it landed in the inbox or in junk, and what that
        provider decided about SPF, DKIM and DMARC. RADIS sends nothing itself. Choose a mailbox at a different mail provider than the one you send from, because mail inside one organisation skips these checks.</p>
      {conns === null ? <div className="cs-sub" role="status">Loading…</div> : conns.length === 0 ? <div className="cs-msg cs-msg-warn">This needs a Microsoft 365 or Google Workspace mail connector (Connectors tab) that can read the mailbox you send to.</div>
        : !t ? (perms.canAct ? <>
          <div className="ea-two">
            <div className="ea-field"><label htmlFor="ea-pt-conn">Mail connector that reads the mailbox</label>
              <select id="ea-pt-conn" className="ea-input" value={f.connector_id} onChange={(e) => setF({ ...f, connector_id: e.target.value })}>
                <option value="">Choose…</option>{conns.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.kind === "m365" ? "Microsoft 365" : "Google Workspace"})</option>)}</select></div>
            <div className="ea-field"><label htmlFor="ea-pt-mb">Mailbox to send the test to</label>
              <input id="ea-pt-mb" className="ea-input" list="ea-pt-list" value={f.mailbox} onChange={(e) => setF({ ...f, mailbox: e.target.value })} placeholder="someone@otherdomain.com" />
              <datalist id="ea-pt-list">{(conn?.mailboxes || []).map((m) => <option key={m} value={m} />)}</datalist></div>
          </div>
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
          <div className="ea-acts left"><button type="button" className="cs-btn cs-btn-primary" disabled={!!busy} onClick={start}>{busy ? "Starting…" : "Start a test"}</button></div>
        </> : <p className="cs-sub">Your role can read results but not start a test.</p>)
          : !r ? <>
            <ol className="ea-steps plain">
              <li><h4>Send an e-mail from an address at {d.domain}</h4><p>Use the system you want to test (your mail client, your newsletter tool, your application).</p></li>
              <li><h4>To <code>{t.mailbox}</code>, with this code anywhere in the subject</h4><div className="ea-code"><code>{t.code}</code><CopyBtn text={t.code} label="Copy code" /></div></li>
              <li><h4>Wait a minute, then press Check</h4></li>
            </ol>
            {note && <div className="cs-msg cs-msg-warn" role="status">{note}</div>}
            {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
            <div className="ea-acts left"><button type="button" className="cs-btn cs-btn-primary" disabled={!!busy} onClick={look}>{busy ? "Looking…" : "Check"}</button>
              <button type="button" className="cs-btn" onClick={() => { setT(null); setNote(null); setErr(null); }}>Cancel test</button></div>
          </> : <>
            <div className={`ea-result ${r.placement === "inbox" ? "ok" : "bad"}`} role="status">
              <b>{r.placement === "inbox" ? "Delivered to the inbox" : "Landed in junk / spam"}</b>
              <span>at {r.provider}, mailbox {t.mailbox}, received {when(r.received_at)}, from {r.from || "unknown"}</span></div>
            {!r.from_matches && <div className="cs-msg cs-msg-warn">The mail came from {r.from || "another address"}, not from {d.domain}. The result below is for that sender.</div>}
            <dl className="ea-dl"><dt>SPF</dt><dd>{RES(r.spf)}</dd><dt>DKIM</dt><dd>{RES(r.dkim)}</dd><dt>DMARC</dt><dd>{RES(r.dmarc)}</dd></dl>
            {r.raw && <details><summary className="cs-sub">What the provider wrote (Authentication-Results)</summary><code className="ea-val">{r.raw}</code></details>}
            {r.placement === "junk" && <p className="cs-sub">{r.dmarc === "pass" ? "Authentication passed, so the provider's content or reputation filter moved it: look at the wording, links and how new the sending address is."
              : "Authentication did not pass. Fix the failing check first (Records & next steps), then test again."}</p>}
            <div className="ea-acts left"><button type="button" className="cs-btn" onClick={() => { setPast([t, ...past]); setT(null); }}>Run another test</button></div>
          </>}
      {!t && past.filter((p) => p.result).length > 0 && <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Earlier tests</th><th>Mailbox</th><th>Landed in</th><th>SPF</th><th>DKIM</th><th>DMARC</th></tr></thead>
        <tbody>{past.filter((p) => p.result).map((p) => <tr key={p.id}><td>{when(p.found_at)}</td><td>{p.mailbox}</td>
          <td><Chip tone={p.result.placement === "inbox" ? "ok" : "bad"}>{p.result.placement === "inbox" ? "Inbox" : "Junk"}</Chip></td><td>{RES(p.result.spf)}</td><td>{RES(p.result.dkim)}</td><td>{RES(p.result.dmarc)}</td></tr>)}</tbody></table></div>}
    </div>
  );
}

/* ── Reports ── */
function Reports({ id }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => { get("/email/auth/reports", { domain_id: id, limit: 200 }).then((d) => setRows(d.reports || [])).catch((e) => setErr(errText(e))); }, [id]);
  if (err) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (rows === null) return <div className="cs-sub" role="status">Loading…</div>;
  if (rows.length === 0) return <NoReports />;
  return (
    <div className="cs-card ea-box"><h3>Stored reports</h3><p className="cs-sub">The newest 200 aggregate reports for this domain.</p>
      <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Period</th><th>From</th><th>Domain</th><th className="ea-num">Messages</th><th className="ea-num">Passed</th><th>Policy seen</th><th>Came by</th></tr></thead>
        <tbody>{rows.map((r) => <tr key={r.id}><td>{new Date(r.begin_at).toLocaleDateString([], { dateStyle: "medium" })}</td><td><b>{r.receiver}</b></td><td>{r.domain}</td>
          <td className="ea-num">{num(r.messages)}</td><td className="ea-num">{num(r.passed)}</td><td>{r.policy?.p || "—"}</td><td>{r.source === "mailbox" ? "Reports mailbox" : "Upload"}</td></tr>)}</tbody></table></div>
    </div>
  );
}
