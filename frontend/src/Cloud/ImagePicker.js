import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuFileCheck, LuExternalLink } from "react-icons/lu";

import api from "../api/api";

/*
 * ImagePicker (v9.1) — "OS" dropdown (family: Oracle Linux 9 / 8, Ubuntu 24.04 / 22.04,
 * …, custom images, Marketplace CentOS Stream / Rocky Linux / AlmaLinux) then the image
 * version, read live from GET /cloud/accounts/{id}/images?shape=. A Marketplace image whose
 * terms are not accepted for the compartment shows the EULA / Oracle terms links and an
 * "Accept terms" button (POST …/images/subscribe) — the VM cannot be launched before that.
 * Controlled: `value` is the image OCID, `onChange(imageId)`.
 */
const Q = { skipGlobalLoader: true };
const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};

export function familyOf(families, imageId) {
  return (families || []).find((f) => f.images.some((i) => i.id === imageId)) || null;
}

export default function ImagePicker({ accountId, shape, value, onChange, idPrefix = "img", disabled, onError }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [familyKey, setFamilyKey] = useState("");
  const [terms, setTerms] = useState(null);          // {listing_id, version, eula_link, oracle_terms_of_use_link}
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const enabled = !!accountId && !!shape;

  const load = useCallback(async () => {
    if (!enabled) { setData(null); return; }
    setLoading(true); setError(null);
    try {
      const r = await api.get(`/cloud/accounts/${accountId}/images`, { ...Q, params: { shape } });
      setData(r.data?.data || { families: [], images: [] });
    } catch (e) { setError(errText(e)); setData(null); onError?.(errText(e)); }
    finally { setLoading(false); }
  }, [accountId, shape, enabled, onError]);
  useEffect(() => { load(); }, [load]);

  const families = useMemo(() => (data?.families || []).map((f, i) => ({ ...f, key: `${f.source}:${f.listing_id || f.label}:${i}` })), [data]);
  // keep the OS dropdown on the family of the chosen image (account default, earlier choice)
  useEffect(() => {
    if (!families.length) return;
    const fam = families.find((f) => f.images.some((i) => i.id === value));
    if (fam) setFamilyKey(fam.key);
    else if (!familyKey || !families.some((f) => f.key === familyKey)) setFamilyKey(families.find((f) => f.supported)?.key || families[0].key);
  }, [families, value]);   // eslint-disable-line react-hooks/exhaustive-deps

  const fam = families.find((f) => f.key === familyKey) || null;
  const img = fam?.images.find((i) => i.id === value) || null;
  const unknown = value && !families.some((f) => f.images.some((i) => i.id === value));
  const needsTerms = img && img.source === "marketplace" && !img.subscribed;

  const pickFamily = (e) => {
    const f = families.find((x) => x.key === e.target.value);
    setFamilyKey(e.target.value); setTerms(null); setMsg(null);
    onChange(f?.images?.[0]?.id || "");
  };
  const showTerms = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.get(`/cloud/accounts/${accountId}/images/agreements`, { ...Q, params: { listing_id: img.listing_id, version: img.version } });
      setTerms(r.data?.data);
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const accept = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post(`/cloud/accounts/${accountId}/images/subscribe`, { listing_id: img.listing_id, version: img.version }, Q);
      setMsg(r.data?.message || "terms accepted"); setTerms(null);
      await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };

  return (
    <>
      <div className="cs-field"><label htmlFor={`${idPrefix}-os`}>Operating system</label>
        <select id={`${idPrefix}-os`} value={familyKey} onChange={pickFamily} disabled={disabled || !enabled || !families.length}>
          {!enabled && <option value="">choose the shape first</option>}
          {enabled && loading && !families.length && <option value="">loading…</option>}
          {enabled && !loading && !families.length && <option value="">{error ? "could not load images" : "no image for this shape"}</option>}
          {families.map((f) => (
            <option key={f.key} value={f.key} disabled={!f.supported}>
              {f.label}{f.source === "marketplace" ? " — Marketplace" : f.source === "custom" ? "" : ""}{!f.supported ? " (cannot run the gateway)" : ""}
            </option>))}
        </select></div>
      <div className="cs-field"><label htmlFor={`${idPrefix}-image`}>Image version</label>
        <select id={`${idPrefix}-image`} value={value || ""} onChange={(e) => { setTerms(null); setMsg(null); onChange(e.target.value); }}
          disabled={disabled || !enabled || !fam}>
          {(!fam || !value) && <option value="">{!enabled ? "choose the shape first" : loading && !fam ? "loading…" : "— choose —"}</option>}
          {unknown && <option value={value}>current image ({String(value).slice(-12)})</option>}
          {(fam?.images || []).map((i) => (
            <option key={i.id} value={i.id}>{i.name}{i.source === "marketplace" && !i.subscribed ? " — terms not accepted" : ""}</option>))}
        </select></div>
      {(fam || error || data?.note || msg) && (
        <div className="cs-field cl-image-note" style={{ gridColumn: "1 / -1" }}>
          {error && <span className="wo-hint cl-danger" role="alert">{error}</span>}
          {msg && <span className="wo-hint cl-ok" role="status">{msg}</span>}
          {fam?.source === "marketplace" && (
            <span className="wo-hint">Marketplace image by {fam.publisher || "its publisher"}{fam.summary ? ` — ${fam.summary}` : ""}.
              {needsTerms ? " Its terms must be accepted for this compartment before a VM can be launched from it." : img ? " Terms accepted — ready to launch." : ""}</span>
          )}
          {fam && fam.source !== "marketplace" && fam.images.length > 1 && <span className="wo-hint">Newest build first; the gateway installer works on any of them.</span>}
          {needsTerms && (
            <div className="cl-terms" role="group" aria-label="Marketplace terms">
              {!terms && <button type="button" className="cs-btn" disabled={busy || disabled} onClick={showTerms}>Show the terms</button>}
              {terms && (
                <>
                  <span className="wo-hint">Accepting subscribes the compartment to <b>{img.name}</b> under these agreements:</span>
                  <span className="cl-terms-links">
                    {terms.eula_link && <a href={terms.eula_link} target="_blank" rel="noreferrer"><LuExternalLink aria-hidden="true" /> Publisher EULA</a>}
                    {terms.oracle_terms_of_use_link && <a href={terms.oracle_terms_of_use_link} target="_blank" rel="noreferrer"><LuExternalLink aria-hidden="true" /> Oracle terms of use</a>}
                  </span>
                  <button type="button" className="cs-btn cs-btn-primary" disabled={busy || disabled} onClick={accept}>
                    <LuFileCheck aria-hidden="true" /> {busy ? "Accepting…" : "Accept the terms and subscribe"}</button>
                </>
              )}
            </div>
          )}
          {data?.note && <span className="wo-hint">{data.note}</span>}
        </div>
      )}
    </>
  );
}
