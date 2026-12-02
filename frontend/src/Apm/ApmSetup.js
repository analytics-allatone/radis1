import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuCheck, LuCopy, LuWrench } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "./ApmBits";
import { fmtNum, fmtWhen } from "./apmFormat";
import { ConfigureNow, ConfigureHistory, ConfigureOther } from "./ApmConfigure";

const STATE_BADGE = { red: ["needs setup", "cs-badge-danger"], amber: ["partial", "cs-badge-warning"],
  green: ["ok", "cs-badge-success"], grey: ["waiting", ""] };
const FAMILIES = [["rhel", "Oracle Linux / RHEL"], ["debian", "Debian / Ubuntu"], ["windows", "Windows"]];
const KIND = { web: "Web server", app: "App server", db: "Database", waf: "WAF gateway", forms: "Oracle Forms & Reports" };

/** A code block with its own Copy button. */
export function Snippet({ code, label }) {
  const [done, setDone] = useState(false);
  if (!code) return null;
  return (
    <div className="apm-snippet">
      <pre>{code}</pre>
      <button type="button" className="apm-mini-btn" aria-label={`Copy ${label || "snippet"}`}
        onClick={async () => { if (await copyText(code)) { setDone(true); setTimeout(() => setDone(false), 1500); } }}>
        {done ? <><LuCheck aria-hidden="true" /> Copied</> : <><LuCopy aria-hidden="true" /> Copy</>}
      </button>
    </div>
  );
}

export function Guide({ guide }) {
  if (!guide) return null;
  return (
    <div className="apm-guide">
      <p className="cs-sub">{guide.purpose}</p>
      <ol className="apm-steps">
        {guide.steps.map((s) => (
          <li key={s.title}>
            <h4>{s.title}</h4>
            {s.where && <div className="where">Where: {s.where}</div>}
            {s.text && <p className="cs-sub" style={{ margin: "2px 0 0", whiteSpace: "pre-wrap" }}>{s.text}</p>}
            <Snippet code={s.code} label={s.title} />
          </li>
        ))}
      </ol>
      <div className="apm-confirm"><b>How to confirm: </b>{guide.confirm}</div>
    </div>
  );
}

function Current({ c }) {
  const cur = c.current || {};
  if (c.kind === "web") {
    return (
      <div>
        <h4 className="apm-section-title">What it records now</h4>
        <dl className="apm-kv" style={{ marginTop: 8 }}>
          <dt>Access log</dt><dd>{cur.log_path}</dd>
          <dt>Log format</dt><dd>{cur.format || "—"}{cur.format === "auto" ? " (not found in the configuration — read heuristically)" : ""}</dd>
          {cur.config_file && <><dt>Configured in</dt><dd>{cur.config_file} · {cur.context || "http"} {"{ }"}{cur.site ? ` · server_name ${cur.site}` : ""}</dd></>}
          {cur.directive && <><dt>Directive</dt><dd>{cur.directive}</dd></>}
          {cur.conf_path && <><dt>Main config</dt><dd>{cur.conf_path}</dd></>}
          <dt>Host</dt><dd>{cur.os_name}{cur.version ? ` · ${c.engine} ${cur.version}` : ""}</dd>
          {cur.lines != null && <><dt>Lines read</dt><dd>{fmtNum(cur.lines)} ({fmtNum(cur.parsed)} parsed)</dd></>}
        </dl>
        <ul className="apm-fields" aria-label="Logged fields" style={{ marginTop: 8 }}>
          {(cur.fields || []).map((f) => (
            <li key={f.var}><span className={f.present ? "ok" : "no"} aria-label={f.present ? "logged" : "missing"}>{f.present ? "✓" : "✗"}</span>
              <code>{f.var}</code><span className="cs-sub">{f.purpose}{f.required ? "" : " (optional)"}</span></li>
          ))}
        </ul>
        {cur.format_def && <details style={{ marginTop: 8 }}><summary className="cs-sub">Current log_format text</summary>
          <pre className="apm-code">{cur.format_def}</pre></details>}
      </div>
    );
  }
  if (c.kind === "db") {
    return (
      <div>
        <h4 className="apm-section-title">What it records now</h4>
        <dl className="apm-kv" style={{ marginTop: 8 }}>
          <dt>Service</dt><dd>{cur.service_name}</dd>
          <dt>Monitoring user</dt><dd>{cur.user || "— (reported by agents v8.8+)"}</dd>
          {cur.dbname && <><dt>Database</dt><dd>{cur.dbname}</dd></>}
          <dt>Collector says</dt><dd>{cur.detail || "—"}</dd>
        </dl>
      </div>
    );
  }
  if (c.kind === "forms") {
    return (
      <div>
        <h4 className="apm-section-title">What it records now</h4>
        <dl className="apm-kv" style={{ marginTop: 8 }}>
          <dt>Collector says</dt><dd>{cur.detail || "—"}</dd>
          <dt>Host</dt><dd>{cur.os_name}</dd>
        </dl>
      </div>
    );
  }
  if (c.kind === "app") {
    return (
      <div>
        <h4 className="apm-section-title">What it records now</h4>
        <dl className="apm-kv" style={{ marginTop: 8 }}>
          <dt>App access log</dt><dd>{cur.access_logs?.length ? cur.access_logs.join(", ") : "none found (no app_ms)"}</dd>
          <dt>Web upstream timing</dt><dd>{cur.web_upstream_timing ? "yes — app time from the web server's upstream_response_time" : "no"}</dd>
          {(cur.logs || []).length > 0 && <><dt>Logs read</dt><dd>{cur.logs.map((l) => `${l.path} (${l.status})`).join(", ")}</dd></>}
        </dl>
      </div>
    );
  }
  return (
    <div>
      <h4 className="apm-section-title">What it records now</h4>
      <dl className="apm-kv" style={{ marginTop: 8 }}>
        <dt>Requests (24 h)</dt><dd>{fmtNum(cur.gateway_requests_24h)}</dd>
        <dt>Joined with a web log</dt><dd>{fmtNum(cur.joined_24h)}</dd>
        <dt>Last seen</dt><dd>{fmtWhen(cur.last_seen)}</dd>
      </dl>
    </div>
  );
}

function ComponentCard({ c, open, flash, onChanged }) {
  const [st, cls] = STATE_BADGE[c.state] || ["", ""];
  return (
    <details className={`apm-setup-card${flash ? " flash" : ""}`} id={c.anchor} data-state={c.state} open={open}>
      <summary>
        <span className="t">{c.title}<small>{KIND[c.kind]} · {c.subtitle}</small></span>
        <span className={`cs-badge ${cls}`}>{st}</span>
        {c.status && c.status !== "ok" && <span className="cs-sub">status: {c.status}</span>}
      </summary>
      <div className="apm-setup-body">
        {c.hint && <div className="apm-hopfix" data-state="untimed"><span>{c.hint}</span></div>}
        {c.container && (
          <div className="apm-container-note" role="note">
            <strong>Runs in a {c.container.kubernetes ? "Kubernetes pod" : "container"}: {c.container.label}</strong>
            <span>{c.container.image ? `image ${c.container.image} · ` : ""}{c.container.runtime || "container runtime"} ·
              {c.container.via === "file" ? ` access log is the file ${c.container.log_path} inside the container` : ` access log goes to the container's output (${c.container.log_path})`}.
              {" "}{c.configure?.what}.</span>
          </div>
        )}
        {c.configure?.supported && (
          <div className="apm-configure-bar">
            <ConfigureNow c={c} onDone={onChanged} />
            <span className="cs-sub">{c.configure.what}. The agent shows the exact diff first; the file is backed up before any change.</span>
          </div>
        )}
        <div className="apm-setup-grid">
          <Current c={c} />
          <div>
            <h4 className="apm-section-title">What to change{c.state === "green" ? " (already done — for reference)" : ""}</h4>
            <Guide guide={c.guide} />
          </div>
        </div>
      </div>
    </details>
  );
}

function Reference({ reference, focus }) {
  const [fam, setFam] = useState("rhel");
  const groups = useMemo(() => {
    const out = {};
    (reference || []).forEach((r) => { (out[r.group] = out[r.group] || []).push(r); });
    return Object.entries(out);
  }, [reference]);
  return (
    <div className="cs-card">
      <h2>All components <small>reference — the same steps for components not detected yet</small></h2>
      <div className="apm-seg" role="group" aria-label="Operating system">
        {FAMILIES.map(([k, l]) => <button type="button" key={k} aria-pressed={fam === k} onClick={() => setFam(k)}>{l}</button>)}
      </div>
      {groups.map(([group, items]) => (
        <section key={group} aria-label={group}>
          <h3 className="apm-section-title" style={{ margin: "12px 0 6px" }}>{group}</h3>
          <div className="apm-hints">
            {items.map((r) => (
              <details key={r.engine} className={`apm-setup-card${focus === `setup-ref-${r.engine}` ? " flash" : ""}`}
                id={`setup-ref-${r.engine}`} open={focus === `setup-ref-${r.engine}`}>
                <summary><span className="t">{r.title}</span></summary>
                <div className="apm-setup-body"><Guide guide={r.variants[fam]} /></div>
              </details>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}

/** APM → Setup: every detected component with what it records now and the exact change. */
export default function ApmSetup({ agent, focus, tick }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [changed, setChanged] = useState(0);
  const scrolled = useRef(null);
  useEffect(() => {
    api.get("/apm/setup", { params: agent ? { agent } : {}, skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [agent, tick, changed]);
  useEffect(() => {
    if (!d || !focus || scrolled.current === focus) return;
    const el = document.getElementById(focus);
    if (el) {
      scrolled.current = focus;
      if (typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "start", behavior: "smooth" });
    }
  }, [d, focus]);
  const comps = d?.components || [];
  const sum = d?.summary || {};
  return (
    <div className="apm-view">
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      <div className="cs-card">
        <h2><span><LuWrench aria-hidden="true" /> Setup guide</span>
          <small>what each component records now, what to add, where, how to reload, how to confirm</small></h2>
        <div className="apm-setup-sum" role="status">
          {!d ? <span className="cs-sub">Loading…</span> : comps.length === 0
            ? <span className="cs-sub">No component reported yet. Install the RADIS-Agent (v8.8+) on the web, app and database
              servers; each one appears here with what it records and the exact changes. The reference below covers every
              supported component.</span>
            : <>
              {sum.red > 0 && <span className="cs-badge cs-badge-danger">{sum.red} need setup</span>}
              {sum.amber > 0 && <span className="cs-badge cs-badge-warning">{sum.amber} partial</span>}
              {sum.grey > 0 && <span className="cs-badge">{sum.grey} waiting for data</span>}
              {sum.green > 0 && <span className="cs-badge cs-badge-success">{sum.green} ok</span>}
              <span className="cs-sub">Statuses come from the agents' latest reports; a change shows here within about 5 minutes.</span>
            </>}
        </div>
      </div>
      {comps.length > 0 && (
        <div className="apm-hints">
          {comps.map((c) => <ComponentCard key={c.id} c={c} open={focus ? focus === c.anchor : c.state === "red"}
            flash={focus === c.anchor} onChanged={() => setChanged((n) => n + 1)} />)}
        </div>
      )}
      {d && <ConfigureOther agents={d.agents} servers={d.configure_servers} agent={agent} onDone={() => setChanged((n) => n + 1)} />}
      {d && <ConfigureHistory agent={agent} tick={changed} />}
      {d && <Reference reference={d.reference} focus={focus} />}
    </div>
  );
}
