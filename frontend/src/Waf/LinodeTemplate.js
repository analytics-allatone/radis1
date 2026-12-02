/* v9.7.2 - the Linode node template without typing ids: region, plan, image, firewall and NodeBalancer are
   read from the chosen Linode account; the SSH key is picked from the account's keys or from a file; the
   NodeBalancer is created by RADIS unless an existing one is chosen. Falls back to the plain inputs
   when the account's lists cannot be read (the reason is shown). */
import React, { useEffect, useRef, useState } from "react";

import api from "../api/api";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);
const KEY_RE = /^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?$/;
const gb = (mb) => (mb ? `${Math.round(mb / 1024)} GB` : "");

/** What the lists suggest for an empty template: first region with the Metadata service, the 2 vCPU / 4 GB plan,
 *  Ubuntu 24.04, and a NodeBalancer made by RADIS. Only fills what is empty. */
export function linodeDefaults(template, o) {
  const t = { ...template };
  const region = (o.regions || []).find((r) => r.metadata && r.ok !== false);
  if (!t.region && region) t.region = region.id;
  if (!t.type && (o.types || []).length) t.type = ((o.types.find((x) => x.id === "g6-standard-2")) || o.types[0]).id;
  if (!t.image && (o.images || []).length) t.image = ((o.images.find((x) => x.id === "linode/ubuntu24.04")) || o.images[0]).id;
  if (!t.nodebalancer_id && t.create_nodebalancer === undefined) t.create_nodebalancer = true;
  return t;
}

export default function LinodeTemplateFields({ accountId, template, onChange, idPrefix = "ln", label, fallback }) {
  const [o, setO] = useState(null);
  const [err, setErr] = useState(null);
  const [keyMsg, setKeyMsg] = useState(null);
  const fileRef = useRef(null);
  const tRef = useRef(template);
  tRef.current = template;

  useEffect(() => {
    let live = true;
    setO(null); setErr(null);
    api.get("/waf/frontdoor/cloud-options", { params: { account_id: accountId }, skipGlobalLoader: true })
      .then((r) => {
        if (!live) return;
        const d = r.data?.data || {};
        if (!d.supported || !(d.regions || []).length) { setErr((d.errors && d.errors.regions) || "Linode returned no region list for this account."); return; }
        setO(d);
        const next = linodeDefaults(tRef.current || {}, d);
        if (JSON.stringify(next) !== JSON.stringify(tRef.current || {})) onChange(next);
      })
      .catch((e) => { if (live) setErr(errText(e)); });
    return () => { live = false; };
  }, [accountId]);   // eslint-disable-line react-hooks/exhaustive-deps

  if (err) {
    return (<>
      <div className="cs-msg cs-msg-warn" role="status">The lists of this Linode account could not be read ({err}). Type the values instead; the token needs
        Linodes: Read/Write and NodeBalancers: Read/Write.</div>
      {fallback}
    </>);
  }
  if (!o) return <div className="cs-sub" role="status">Reading regions, plans, images, firewalls and NodeBalancers from Linode...</div>;

  const t = template || {};
  const set = (p) => onChange({ ...t, ...p });
  const id = (k) => `${idPrefix}-${k}`;
  const nbs = (o.nodebalancers || []).filter((n) => !t.region || n.region === t.region);
  const lbMode = t.nodebalancer_id ? "existing" : t.create_nodebalancer ? "create" : "none";
  const pickNb = (nid) => {
    const nb = (o.nodebalancers || []).find((n) => n.id === nid);
    const cfg = (nb?.configs || []).filter((c) => c.port === 80 || c.port === 443).map((c) => c.id);
    set({ nodebalancer_id: nid, config_ids: cfg.join(","), create_nodebalancer: false });
  };
  const chosenNb = (o.nodebalancers || []).find((n) => n.id === String(t.nodebalancer_id || ""));
  const readKey = (file) => {
    setKeyMsg(null);
    if (!file) return;
    if (file.size > 16384) { setKeyMsg("That file is too large for a public key. Choose the .pub file."); return; }
    const r = new FileReader();
    r.onload = () => {
      const text = String(r.result || "").trim().split(/\r?\n/)[0].trim();
      if (/PRIVATE KEY/.test(String(r.result || ""))) { setKeyMsg("That is a private key. Choose the public key: the file that ends in .pub."); return; }
      if (!KEY_RE.test(text)) { setKeyMsg("That file does not hold an OpenSSH public key (it should start with ssh-ed25519 or ssh-rsa)."); return; }
      set({ ssh_public_key: text });
      setKeyMsg(`Key read from ${file.name}.`);
    };
    r.onerror = () => setKeyMsg("The file could not be read.");
    r.readAsText(file);
  };
  const region = (o.regions || []).find((r) => r.id === t.region);
  const errs = Object.entries(o.errors || {});

  return (
    <div className="ln-form" aria-label={label}>
      {errs.length > 0 && <div className="cs-msg cs-msg-warn" role="status">Not every list could be read: {errs.map(([k, v]) => `${k.replace(/_/g, " ")} (${v})`).join("; ")}.</div>}
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor={id("region")}>Region *</label>
          <select id={id("region")} value={t.region || ""} onChange={(e) => set({ region: e.target.value, ...(t.nodebalancer_id ? { nodebalancer_id: "", config_ids: "", create_nodebalancer: true } : {}) })}>
            <option value="">- choose -</option>
            {(o.regions || []).map((r) => <option key={r.id} value={r.id} disabled={!r.metadata}>{r.label} ({r.id}){r.metadata ? "" : " - no Metadata service"}</option>)}
          </select>
          {region && !region.nodebalancers && <span className="wo-hint">This region has no NodeBalancers.</span>}</div>
        <div className="cs-field"><label htmlFor={id("type")}>Plan *</label>
          <select id={id("type")} value={t.type || ""} onChange={(e) => set({ type: e.target.value })}>
            <option value="">- choose -</option>
            {(o.types || []).map((x) => <option key={x.id} value={x.id}>{x.label} - {x.vcpus} vCPU, {gb(x.memory_mb)}{x.monthly ? `, $${x.monthly} a month` : ""}</option>)}
          </select><span className="wo-hint">Plans with at least 2 vCPU and 4 GB.</span></div>
        <div className="cs-field"><label htmlFor={id("image")}>Image *</label>
          <select id={id("image")} value={t.image || ""} onChange={(e) => set({ image: e.target.value })}>
            <option value="">- choose -</option>
            {(o.images || []).map((x) => <option key={x.id} value={x.id}>{x.label}{x.public ? "" : " (your image)"}</option>)}
          </select><span className="wo-hint">Images that support cloud-init.</span></div>
        <div className="cs-field"><label htmlFor={id("fw")}>Cloud Firewall</label>
          <select id={id("fw")} value={t.firewall_id || ""} onChange={(e) => set({ firewall_id: e.target.value })}>
            <option value="">none</option>
            {(o.firewalls || []).map((x) => <option key={x.id} value={x.id}>{x.label}{x.enabled ? "" : " (disabled)"}</option>)}
          </select><span className="wo-hint">It must allow 80 and 443 in{lbMode === "create" ? ", and 8080 and 8443 from 192.168.255.0/24 (the NodeBalancer)" : ""}.</span></div>
      </div>

      <fieldset className="ln-box">
        <legend>SSH key for root (optional)</legend>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor={id("keysel")}>A key of this Linode account</label>
            <select id={id("keysel")} value={(o.ssh_keys || []).some((k) => k.ssh_key === t.ssh_public_key) ? t.ssh_public_key : ""}
              onChange={(e) => { setKeyMsg(null); set({ ssh_public_key: e.target.value }); }}>
              <option value="">{(o.ssh_keys || []).length ? "- none of them -" : "no key stored in the account"}</option>
              {(o.ssh_keys || []).map((k) => <option key={k.ssh_key} value={k.ssh_key}>{k.label}</option>)}
            </select></div>
          <div className="cs-field"><label htmlFor={id("keyfile")}>Or a public key file from this computer</label>
            <input id={id("keyfile")} ref={fileRef} type="file" accept=".pub,.txt,text/plain" onChange={(e) => readKey(e.target.files?.[0])} />
            <span className="wo-hint">The file that ends in .pub (for example id_ed25519.pub). Never the private key.</span></div>
          <div className="cs-field"><label htmlFor={id("key")}>Public key</label>
            <textarea id={id("key")} rows={2} className="wo-mono" value={t.ssh_public_key || ""} spellCheck={false}
              onChange={(e) => { setKeyMsg(null); set({ ssh_public_key: e.target.value.trim() }); }} />
            {t.ssh_public_key ? <button type="button" className="apm-mini-btn" onClick={() => { set({ ssh_public_key: "" }); setKeyMsg(null); if (fileRef.current) fileRef.current.value = ""; }}>Remove the key</button>
              : <span className="wo-hint">Without a key nobody can log in to the node.</span>}</div>
        </div>
        {keyMsg && <p className="cs-sub" role="status">{keyMsg}</p>}
      </fieldset>

      <fieldset className="ln-box">
        <legend>Load balancer (NodeBalancer)</legend>
        <div className="ln-radios" role="radiogroup" aria-label="NodeBalancer">
          <label className="wo-check"><input type="radio" name={id("lb")} checked={lbMode === "create"}
            onChange={() => set({ create_nodebalancer: true, nodebalancer_id: "", config_ids: "" })} /> RADIS creates it (ports 80 and 443)</label>
          <label className="wo-check"><input type="radio" name={id("lb")} checked={lbMode === "existing"} disabled={!nbs.length}
            onChange={() => pickNb(nbs[0].id)} /> Use one of this account{nbs.length ? "" : " (none in this region)"}</label>
          <label className="wo-check"><input type="radio" name={id("lb")} checked={lbMode === "none"}
            onChange={() => set({ create_nodebalancer: false, nodebalancer_id: "", config_ids: "" })} /> None</label>
        </div>
        {lbMode === "create" && <p className="cs-sub">Created in {t.region || "the chosen region"} when you save, with one port for HTTP (80) and one for HTTPS (443).
          It passes the visitor's address to the nodes (PROXY protocol), and every node RADIS creates is added to both ports.
          Its address is shown after saving: point your DNS at it. Linode bills a NodeBalancer monthly.</p>}
        {lbMode === "existing" && (
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor={id("nb")}>NodeBalancer</label>
              <select id={id("nb")} value={String(t.nodebalancer_id || "")} onChange={(e) => pickNb(e.target.value)}>
                {!chosenNb && <option value={String(t.nodebalancer_id || "")}>{t.nodebalancer_id} (not in this region's list)</option>}
                {nbs.map((n) => <option key={n.id} value={n.id}>{n.label} - {n.ipv4 || n.hostname}</option>)}
              </select></div>
            <div className="cs-field"><label htmlFor={id("cfg")}>Its ports</label>
              <input id={id("cfg")} readOnly value={chosenNb ? (chosenNb.configs || []).filter((c) => String(t.config_ids || "").split(/[,\s]+/).includes(c.id)).map((c) => `${c.port} (${c.protocol})`).join(", ") || "no port 80 / 443 on it" : String(t.config_ids || "")} />
              <span className="wo-hint">{chosenNb && !(chosenNb.configs || []).some((c) => c.port === 80 || c.port === 443)
                ? "This NodeBalancer has no port 80 or 443 yet: add them in Linode, or let RADIS create one."
                : "The nodes are added to its port 80 and 443. The visitor's address reaches the nodes only if its ports send PROXY protocol and the nodes expect it; a NodeBalancer RADIS creates is set up that way."}</span></div>
          </div>)}
        {lbMode === "none" && <p className="cs-sub">The nodes get public addresses only. Choose this with the DNS-only or LB-pair front door.</p>}
      </fieldset>
    </div>);
}
