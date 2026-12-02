/* "Server address the agents will use" (v9.3) — the dropdown at the top of the Installation page.

   Candidates come from GET /agents/install/addresses: PUBLIC_BASE_URL, MQTT_PUBLIC_HOST, the address this
   browser used, the server's interfaces (container addresses flagged), the names on the MQTT TLS certificate
   and the addresses an admin saved. Each is checked server-side (on the certificate? resolves?) and the page
   warns about the selected one. "Add address..." saves a new one (Save / Cancel); saved ones can be made the
   default or removed (in-page confirm). The selection lives in the URL (?server=), owned by the parent. */
import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import { err } from "../Cloud/CloudPage";

const Q = { skipGlobalLoader: true };

function sourceText(c) {
  const parts = (c.sources || []).map((s) => (s.source === "saved" && c.label ? `Saved: ${c.label}` : s.label));
  return parts.join(", ");
}

function optionText(c) {
  const tags = [];
  if (c.is_default) tags.push("default");
  if (c.container) tags.push("container IP");
  else if (c.loopback) tags.push("loopback");
  else if (c.private) tags.push("private");
  if (c.on_cert === true) tags.push("on MQTT cert");
  if (c.on_cert === false) tags.push("not on MQTT cert");
  if (c.resolves === false) tags.push("does not resolve");
  return `${c.value}  -  ${sourceText(c)}${tags.length ? `  [${tags.join(", ")}]` : ""}`;
}

export default function ServerAddressPicker({ value, onChange }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [adding, setAdding] = useState(null);           // {value, label, is_default} while the form is open
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState(null);
  const [confirmRemove, setConfirmRemove] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const r = await api.get("/agents/install/addresses", Q);
      const d = r?.data?.data || null;
      setData(d);
      return d;
    } catch (e) {
      setError(err(e));
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let alive = true;
    load().then((d) => {
      if (alive && d && !value && d.recommended) onChange(d.recommended, { replace: true });
    });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load]);

  const items = data?.items || [];
  const selected = items.find((c) => c.value === value) || null;
  const saved = items.filter((c) => c.saved_id);
  const detected = items.filter((c) => !c.saved_id);

  const save = async (e) => {
    e.preventDefault();
    if (!adding?.value?.trim()) { setFormError("Enter a host name or an IP address."); return; }
    setBusy(true);
    setFormError(null);
    try {
      const r = await api.post("/agents/install/addresses", { value: adding.value.trim(), label: adding.label || null,
        is_default: !!adding.is_default }, Q);
      const v = r?.data?.data?.value;
      setAdding(null);
      setMsg(`${v} saved.`);
      await load();
      if (v) onChange(v);
    } catch (e2) {
      setFormError(err(e2));
    } finally {
      setBusy(false);
    }
  };

  const makeDefault = async (c) => {
    setBusy(true);
    try {
      await api.post(`/agents/install/addresses/${c.saved_id}/default`, {}, Q);
      setMsg(`${c.value} is now the default.`);
      await load();
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };

  const remove = async (c) => {
    setBusy(true);
    try {
      await api.delete(`/agents/install/addresses/${c.saved_id}`, Q);
      setConfirmRemove(null);
      setMsg(`${c.value} removed from the saved addresses.`);
      const d = await load();
      if (value === c.value && d?.recommended) onChange(d.recommended);
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };

  return (
    <div className="form-section ic-server" data-testid="server-address-picker">
      <label className="form-label" htmlFor="ic-server-select">
        <span className="label-title">Server address the agents will use *</span>
        <span className="label-hint">Agents download the installer from it, enrol there and connect MQTT to it. Pick an
          address every machine you install can reach.</span>
      </label>
      {loading && !data && <p className="cs-sub">Finding this server's addresses...</p>}
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {data && (
        <div className="ic-server-row">
          <select id="ic-server-select" className="form-input ic-server-select" value={value || ""}
            onChange={(e) => onChange(e.target.value)} disabled={busy}>
            {!value && <option value="">Choose an address</option>}
            {value && !selected && <option value={value}>{value}  -  from the link (not detected on this server)</option>}
            {saved.length > 0 && (
              <optgroup label="Saved addresses">
                {saved.map((c) => <option key={c.value} value={c.value}>{optionText(c)}</option>)}
              </optgroup>)}
            {detected.length > 0 && (
              <optgroup label="Detected on this server">
                {detected.map((c) => <option key={c.value} value={c.value}>{optionText(c)}</option>)}
              </optgroup>)}
          </select>
          <button type="button" className="cs-btn" onClick={() => { setAdding({ value: "", label: "", is_default: false }); setFormError(null); setMsg(null); }}
            disabled={!!adding || busy}>Add address...</button>
        </div>
      )}
      {data && items.length === 0 && (
        <p className="cs-sub">No address detected. Set PUBLIC_BASE_URL or MQTT_PUBLIC_HOST in the server's .env, or add one here.</p>
      )}

      {adding && (
        <form className="ic-add" onSubmit={save} aria-label="Add a server address">
          <div className="ic-add-grid">
            <div className="cs-field">
              <label htmlFor="ic-add-value">Host name or IP address</label>
              <input id="ic-add-value" value={adding.value} autoFocus placeholder="siem.example.com or 203.0.113.10"
                onChange={(e) => setAdding({ ...adding, value: e.target.value })} disabled={busy} />
            </div>
            <div className="cs-field">
              <label htmlFor="ic-add-label">Label (optional)</label>
              <input id="ic-add-label" value={adding.label} placeholder="Office LAN"
                onChange={(e) => setAdding({ ...adding, label: e.target.value })} disabled={busy} />
            </div>
          </div>
          <label className="ic-check"><input type="checkbox" checked={adding.is_default}
            onChange={(e) => setAdding({ ...adding, is_default: e.target.checked })} disabled={busy} /> Preselect it for everyone (default)</label>
          {formError && <div className="cs-msg cs-msg-err" role="alert">{formError}</div>}
          <div className="ic-actions">
            <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cs-btn" onClick={() => { setAdding(null); setFormError(null); }} disabled={busy}>Cancel</button>
          </div>
        </form>
      )}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      {selected && (
        <div className="ic-server-facts" data-testid="server-facts">
          <ul className="ic-chips">
            <li className={`ic-chip ${selected.on_cert === true ? "ok" : selected.on_cert === false ? "bad" : "na"}`}>
              MQTT TLS certificate: {selected.on_cert === true ? "matches" : selected.on_cert === false ? "does not match" : "not known"}
            </li>
            <li className={`ic-chip ${selected.resolves === false ? "bad" : selected.resolves ? "ok" : "na"}`}>
              DNS: {selected.kind === "ip" ? "IP address" : selected.resolves ? `resolves to ${(selected.resolved_to || []).join(", ")}` : "does not resolve from the server"}
            </li>
            <li className={`ic-chip ${selected.container || selected.loopback ? "bad" : selected.private ? "warn" : "ok"}`}>
              {selected.container ? "Container address" : selected.loopback ? "Loopback" : selected.private ? "Private network" : "Public / routable"}
            </li>
          </ul>
          <p className="cs-sub">Found as: {sourceText(selected)}</p>
          {(selected.warnings || []).map((w, i) => <div key={i} className="cs-msg cs-msg-warn" role="note">{w}</div>)}
          {selected.saved_id && (
            <div className="ic-actions">
              {!selected.is_default && <button type="button" className="cs-btn" onClick={() => makeDefault(selected)} disabled={busy}>Make default</button>}
              {confirmRemove === selected.value ? (
                <span className="ic-confirm" role="group" aria-label="Confirm removal">
                  Remove {selected.value} from the saved addresses? Installed agents keep it.
                  <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(selected)} disabled={busy}>Remove</button>
                  <button type="button" className="cs-btn" onClick={() => setConfirmRemove(null)} disabled={busy}>Cancel</button>
                </span>
              ) : (
                <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmRemove(selected.value)} disabled={busy}>Remove saved address</button>
              )}
            </div>
          )}
          {data?.certificate && !data.certificate.found && (
            <p className="cs-sub">MQTT TLS certificate not found ({data.certificate.error}). Agents use {data.mqtt?.tls ? "TLS" : "plain MQTT"} on port {data.mqtt?.port}.</p>
          )}
        </div>
      )}
    </div>
  );
}
