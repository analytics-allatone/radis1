/*
 * What an Events row offers (v9.3): its drill-down and "Allowlist…" /
 * "Disable this rule on…".
 *
 *   <RowMenu alert onPick={(start) => …} />   the ⋯ menu on every row
 *   <AllowlistFlow alert start onClose … />   drill-down drawer → entry drawer
 *
 * The flow asks GET /events/allowlist/draft?alert_id= once: it returns the
 * detection, its rule (title, false positives), the raw event behind it (when
 * still stored) and the pre-filled entry (rule + image path + SHA-256 + this
 * agent). The entry drawer then counts what it would have matched before Save.
 */
import { useNavigate } from "react-router-dom";
import React, { useEffect, useRef, useState } from "react";
import { LuGitBranch, LuEllipsis, LuShieldCheck, LuBan, LuInfo, LuEyeOff } from "react-icons/lu";

import api from "../../api/api";
import Drawer from "../../components/Drawer/Drawer";
import AllowlistDrawer from "./AllowlistDrawer";
import { Q, errText, when, fmt } from "./allowlistFormat";
import "../../Console/Console.css";
import "./Allowlist.css";

export function RowMenu({ alert, onPick }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const esc = (e) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", away); document.removeEventListener("keydown", esc); };
  }, [open]);
  const navigate = useNavigate();
  const pick = (start) => { setOpen(false); onPick(start); };
  const what = alert.detail || alert.rule_id || "this event";
  return (
    <div className="alw-menu" ref={ref}>
      <button type="button" className="alw-menu-btn" aria-haspopup="menu" aria-expanded={open}
        aria-label={`Actions for ${what}`} title="Details, allowlist, disable rule" onClick={() => setOpen((v) => !v)}>
        <LuEllipsis aria-hidden="true" />
      </button>
      {open && (
        <ul className="alw-menu-list" role="menu" aria-label={`Actions for ${what}`}>
          <li role="none"><button type="button" role="menuitem" onClick={() => pick("detail")}><LuInfo aria-hidden="true" /> Details</button></li>
          {alert.id && <li role="none"><button type="button" role="menuitem" onClick={() => { setOpen(false); navigate(`/app/xdr/storyline/${alert.id}`); }}><LuGitBranch aria-hidden="true" /> Storyline</button></li>}
          <li role="none"><button type="button" role="menuitem" onClick={() => pick("allowlist")}><LuShieldCheck aria-hidden="true" /> Allowlist…</button></li>
          {alert.rule_id && (
            <li role="none"><button type="button" role="menuitem" onClick={() => pick("rule")}><LuBan aria-hidden="true" /> Disable this rule on…</button></li>
          )}
        </ul>
      )}
    </div>
  );
}

/** The entry "Disable this rule on…" starts from: the rule only, on this agent. */
export function ruleDisableDraft(alert, ctx) {
  const title = (ctx && ctx.rule && (ctx.rule.title || ctx.rule.name)) || alert.detail || alert.rule_id;
  return {
    name: `Disable “${title}”${alert.agent_name ? ` on ${alert.agent_name}` : ""}`.slice(0, 255),
    reason: "", kind: "rule_disable", action: "mute",
    scope: alert.agent_name ? "agents" : "all", scope_agents: alert.agent_name ? [alert.agent_name] : [],
    matchers: { rule: [alert.rule_id] },
  };
}

function Detail({ alert, ctx, error, onClose, go, onOpenEntry }) {
  const a = (ctx && ctx.alert) || alert;
  const ev = ctx && ctx.event;
  return (
    <Drawer title={a.detail || a.rule_id || "Detection"} subtitle={`${a.agent_name || "—"}${a.agent_ip ? ` · ${a.agent_ip}` : ""}`}
      onClose={onClose} width="wide" className="alw-drawer"
      footer={(
        <>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => go("allowlist")} disabled={!ctx}><LuShieldCheck aria-hidden="true" /> Allowlist…</button>
          {a.rule_id && <button type="button" className="cs-btn" onClick={() => go("rule")} disabled={!ctx}><LuBan aria-hidden="true" /> Disable this rule on…</button>}
        </>
      )}>
      {a.muted && (
        <p className="cs-msg alw-muted-note">
          <LuEyeOff aria-hidden="true" /> Muted by allowlist entry #{a.allowlist_id} — stored, hidden from Events, never notified.
          {onOpenEntry && a.allowlist_id && <> <button type="button" className="alw-link" onClick={() => onOpenEntry(a.allowlist_id)}>Open the entry</button></>}
        </p>
      )}
      <dl className="alw-kv">
        <dt>Rule</dt><dd className="alw-mono">{a.rule_id}</dd>
        {ctx && ctx.rule && <><dt>Rule title</dt><dd>{ctx.rule.title || ctx.rule.name}{ctx.rule.kind === "engine" ? " (detection engine)" : " (Sigma)"}</dd></>}
        {ctx && ctx.rule && ctx.rule.description && <><dt>What it looks for</dt><dd>{ctx.rule.description}</dd></>}
        {ctx && ctx.rule && ctx.rule.falsepositives && <><dt>Known false positives</dt><dd>{[].concat(ctx.rule.falsepositives).join("; ")}</dd></>}
        <dt>Category</dt><dd>{a.category || "—"}</dd>
        <dt>Severity</dt><dd>{a.severity_label || a.severity}</dd>
        <dt>On</dt><dd className="alw-mono">{a.entity || "—"}</dd>
        <dt>Occurrences</dt><dd>{fmt(a.event_count)} · {when(a.first_seen)} → {when(a.last_seen)}</dd>
        {a.technique && <><dt>Technique</dt><dd>{a.technique}</dd></>}
      </dl>
      <h3 className="alw-h3">The event behind it</h3>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {!ctx && !error && <p className="cs-sub">Loading…</p>}
      {ctx && !ev && <p className="cs-sub">Not in the event tables any more (retention) or this detection is not built from one event (a windowed rule).</p>}
      {ev && (
        <dl className="alw-kv">
          {Object.entries(ev).filter(([k]) => k !== "category" && k !== "agent_name").map(([k, v]) => (
            <React.Fragment key={k}><dt>{k}</dt><dd className="alw-mono">{Array.isArray(v) ? v.join(", ") : String(v)}</dd></React.Fragment>
          ))}
        </dl>
      )}
    </Drawer>
  );
}

export function AllowlistFlow({ alert, start = "detail", onClose, onSaved, onOpenEntry }) {
  const [step, setStep] = useState(start);
  const [ctx, setCtx] = useState(null);
  const [options, setOptions] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let live = true;
    Promise.all([
      api.get("/events/allowlist/draft", { ...Q, params: { alert_id: alert.id } }),
      api.get("/events/allowlist/options", Q),
    ]).then(([d, o]) => {
      if (!live) return;
      setCtx(d.data && d.data.data);
      setOptions(o.data && o.data.data);
    }).catch((e) => live && setError(errText(e)));
    return () => { live = false; };
  }, [alert.id]);

  if (step === "detail" || error || !ctx || !options) {
    if (step !== "detail" && !error && (!ctx || !options)) {
      return (
        <Drawer title="Reading the detection…" onClose={onClose} width="xl" className="alw-drawer">
          <p className="cs-sub">Reading the detection, its rule and the event behind it to pre-fill the {step === "rule" ? "rule exception" : "allowlist entry"}…</p>
        </Drawer>
      );
    }
    return <Detail alert={alert} ctx={ctx} error={error} onClose={onClose} go={setStep} onOpenEntry={onOpenEntry} />;
  }
  return (
    <AllowlistDrawer mode={step === "rule" ? "rule" : "event"} options={options} context={ctx}
      initial={step === "rule" ? ruleDisableDraft(alert, ctx) : ctx.draft}
      onClose={onClose} onSaved={onSaved} />
  );
}
