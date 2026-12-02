import React from "react";

import { countryName } from "./ListEditor";

/*
 * Country display for the WAF views: flag + English name + ISO code, the same
 * names the geo-block editor uses (Intl.DisplayNames). Events without a country
 * come from the API as null (or "unknown" in grouped lists) and show "Unknown"
 * with a tooltip saying why — never "??".
 */

export const UNKNOWN_COUNTRY = "unknown";
const DEFAULT_REASON = "No country for this address: the gateway has no GeoLite2 database and the server lookup "
  + "has no answer yet, or the address is private / reserved.";

export function isUnknownCountry(code) {
  return !code || !/^[A-Za-z]{2}$/.test(String(code));
}

export function countryFlag(code) {
  if (isUnknownCountry(code)) return "";
  return String(code).toUpperCase().replace(/./g, (c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65));
}

export function countryText(code) {
  if (isUnknownCountry(code)) return "Unknown";
  const cc = String(code).toUpperCase();
  const n = countryName(cc);
  return n && n !== cc ? `${n} (${cc})` : cc;
}

/** <CountryLabel code="IN" /> → 🇮🇳 India (IN); null / "unknown" → Unknown (with the reason as tooltip) */
export function CountryLabel({ code, reason, compact = false }) {
  if (isUnknownCountry(code)) {
    return (
      <span className="wf-country wf-country-unknown" title={reason || DEFAULT_REASON}>
        <span aria-hidden="true">🌐</span> Unknown
      </span>
    );
  }
  const cc = String(code).toUpperCase();
  const name = countryName(cc);
  return (
    <span className="wf-country" title={`${name} (${cc})`}>
      <span aria-hidden="true">{countryFlag(cc)}</span> {compact ? cc : (name && name !== cc ? `${name} (${cc})` : cc)}
    </span>
  );
}
