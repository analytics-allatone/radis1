/* global BigInt */
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { LuX, LuUpload, LuDownload, LuListChecks, LuPencilLine } from "react-icons/lu";

import "./ListEditor.css";

/*
 * ListEditor — edit a list of IP addresses / CIDR ranges, countries, domains,
 * programs or paths.
 *
 * Two ways to edit the same list:
 *  - chips: type or paste one value or many, press Enter or "Add", remove a chip;
 *  - v9.1 multi-line text ("Edit as text"): a textarea where every line (or comma /
 *    semicolon / space-separated token) is one entry — paste from Excel, import a
 *    .txt / .csv (first column), ranges such as 10.0.0.1-10.0.0.50 become CIDRs,
 *    every line is validated live (bad lines highlighted, with the reason), duplicates
 *    and overlaps (a /24 inside a /16) are shown, "142 entries, 3 invalid" counter,
 *    export as text — and the list is only sent on Save.
 *
 * `ListTextArea` is the controlled text editor on its own (bulk-block dialogs use it
 * with their own Apply button); `MultiLineEditor` adds Save / Cancel.
 */

// ISO 3166-1 alpha-2 (+ XK, used by GeoLite2) — same list as the server
export const COUNTRY_CODES = (
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS " +
  "BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE " +
  "EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM " +
  "HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC " +
  "LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA " +
  "NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
  "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO " +
  "TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW"
).split(" ");

let regionNames = null;
export function countryName(code) {
  try {
    regionNames = regionNames || new Intl.DisplayNames(["en"], { type: "region" });
    const n = regionNames.of(code);
    return n && n !== code ? n : code;
  } catch {
    return code;
  }
}

export const splitValues = (text) =>
  String(text || "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const DOMAIN = /^(?=.{1,253}$)(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const PROGRAM = /^[^\\/:*?"<>|]{1,255}$/;

// ── IP arithmetic (BigInt) ──────────────────────────────────────────────────
function v4ToBig(s) {
  return s.split(".").reduce((a, o) => (a << 8n) + BigInt(o), 0n);
}
function bigToV4(b) {
  return [24n, 16n, 8n, 0n].map((sh) => String((b >> sh) & 255n)).join(".");
}
/** IPv6 text → BigInt, or null. Accepts ::, embedded IPv4 and upper case. */
function v6ToBig(s) {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(":")) return null;
  let t = s;
  if (t.includes(".")) {                        // embedded IPv4 in the last 32 bits
    const i = t.lastIndexOf(":");
    const v4 = t.slice(i + 1);
    if (!V4.test(v4)) return null;
    const b = v4ToBig(v4);
    t = `${t.slice(0, i + 1)}${(b >> 16n).toString(16)}:${(b & 0xffffn).toString(16)}`;
  }
  const parts = t.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  if (parts.length === 1 && head.length !== 8) return null;
  if (parts.length === 2 && head.length + tail.length > 7) return null;
  const groups = [...head, ...new Array(8 - head.length - tail.length).fill("0"), ...tail];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g, 16)), 0n);
}
/** BigInt → compressed lower-case IPv6 (the same form the server stores). */
function bigToV6(b) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((b >> BigInt(i * 16)) & 0xffffn));
  let best = -1, bestLen = 0, cur = -1, curLen = 0;
  g.forEach((x, i) => {
    if (x === 0) { if (cur < 0) { cur = i; curLen = 0; } curLen++; if (curLen > bestLen) { best = cur; bestLen = curLen; } }
    else cur = -1;
  });
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, best).join(":"), right = hex.slice(best + bestLen).join(":");
  return `${left}::${right}`;
}
function parseIp(s) {
  if (V4.test(s)) return { v: 4, n: v4ToBig(s), bits: 32 };
  const b = v6ToBig(s);
  return b === null ? null : { v: 6, n: b, bits: 128 };
}
const fmt = (ip, n) => (ip.v === 4 ? bigToV4(n) : bigToV6(n));
function netOf(ip, prefix) {
  const mask = prefix === 0 ? 0n : ((1n << BigInt(ip.bits)) - 1n) ^ ((1n << BigInt(ip.bits - prefix)) - 1n);
  return ip.n & mask;
}

/** Normalise an IP or CIDR; returns null when invalid. Single hosts lose /32 or /128;
 *  a CIDR is returned with its network address (10.0.0.9/24 → 10.0.0.0/24). */
export function normAddr(raw) {
  const s = String(raw || "").trim();
  const [addr, prefix, extra] = s.split("/");
  if (extra !== undefined || !addr) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  if (prefix === undefined) return fmt(ip, ip.n);
  if (!/^\d{1,3}$/.test(prefix)) return null;
  const p = Number(prefix);
  if (p < 0 || p > ip.bits) return null;
  return p === ip.bits ? fmt(ip, ip.n) : `${fmt(ip, netOf(ip, p))}/${p}`;
}

/** `10.0.0.1-10.0.0.50` or `10.0.0.1-50` → the CIDRs covering exactly that range; null when not a range. */
export function expandRange(raw) {
  let s = String(raw || "").trim().replace(/\s*-\s*/, "-");
  const short = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3})$/);
  if (short) s = `${short[1]}-${short[1].split(".").slice(0, 3).join(".")}.${short[2]}`;
  const i = s.indexOf("-");
  if (i < 0) return null;
  const lo = parseIp(s.slice(0, i)), hi = parseIp(s.slice(i + 1));
  if (!lo || !hi || lo.v !== hi.v || hi.n < lo.n) return null;
  const out = [];
  let cur = lo.n;
  while (cur <= hi.n) {
    let bits = 0;
    while (bits < lo.bits) {
      const size = 1n << BigInt(bits + 1);
      if (cur % size !== 0n || cur + size - 1n > hi.n) break;
      bits++;
    }
    const prefix = lo.bits - bits;
    out.push(prefix === lo.bits ? fmt(lo, cur) : `${fmt(lo, cur)}/${prefix}`);
    cur += 1n << BigInt(bits);
  }
  return out;
}

/** One token → one or more canonical addresses (plain, CIDR or range), or null. */
export function normAddrs(raw) {
  const s = String(raw || "").trim();
  if (s.includes("-")) return expandRange(s);
  const a = normAddr(s);
  return a ? [a] : null;
}

/** Country code from "IN", "in" or "India"; null when unknown. */
export function normCountry(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  const up = s.toUpperCase();
  if (COUNTRY_CODES.includes(up)) return up;
  const hit = COUNTRY_CODES.find((c) => countryName(c).toLowerCase() === s.toLowerCase());
  return hit || null;
}

export function normDomain(raw) {
  const s = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
  return DOMAIN.test(s) ? s : null;
}

/** Program identity: a file name (anydesk.exe), a full path, or a sha256 — kept as typed (trimmed). */
export function normProgram(raw) {
  const s = String(raw || "").trim().replace(/^"|"$/g, "");
  if (!s) return null;
  if (/^[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  if (/[\\/]/.test(s)) return s;
  return PROGRAM.test(s) && s !== "." && s !== ".." ? s : null;
}

const NORMALISE = {
  ip: normAddrs,
  country: normCountry,
  domain: normDomain,
  program: normProgram,
  sha256: (s) => (SHA256.test(String(s).trim().toLowerCase()) ? String(s).trim().toLowerCase() : null),
  path: (s) => (s.startsWith("/") ? s : null),
  text: (s) => s || null,
};
export const WHY = {
  ip: "not a valid IP address, CIDR or range (e.g. 203.0.113.7, 10.0.0.0/8, 10.0.0.1-10.0.0.50, 2001:db8::/32)",
  country: "not a known country (use a code like IN or a name like India)",
  domain: "not a domain name (e.g. example.com or *.example.com)",
  program: "not a program name, path or SHA-256 (e.g. anydesk.exe, C:\\Tools\\x.exe, /usr/bin/x, 64 hex characters)",
  sha256: "not a SHA-256 (64 hex characters)",
  path: "paths must start with /",
  text: "empty",
};
/** Kinds whose entries may contain spaces: one entry per line, or split on , ; only. */
const SPACEY = new Set(["country", "program", "path", "text"]);
export const PLACEHOLDER = {
  ip: "203.0.113.7\n198.51.100.0/24\n10.0.0.1-10.0.0.50   # one entry per line, ranges become CIDRs",
  country: "IN\nUnited States\nRU",
  domain: "example.com\n*.corp.example",
  program: "anydesk.exe\nC:\\Users\\Public\\tool.exe\n/usr/bin/miner\n<sha256>",
  sha256: "64 hex characters per line",
  path: "/admin\n/wp-login.php",
  text: "one entry per line",
};

function splitLine(line, kind) {
  const s = String(line || "").replace(/(^|\s)#.*$/, "").trim();
  if (!s) return [];
  if (SPACEY.has(kind)) return s.split(/[,;]+/).map((x) => x.trim()).filter(Boolean);
  // "10.0.0.1 - 10.0.0.50" (Excel) is one range token
  return s.replace(/(?<=[0-9a-fA-F.:])\s+-\s+(?=[0-9a-fA-F.:])/g, "-").split(/[\s,;]+/).filter(Boolean);
}

/** Parse pasted text into {valid: [...normalised, unique, not already present], invalid: [...raw]}. */
export function parseEntries(text, kind, existing = []) {
  const fn = NORMALISE[kind] || NORMALISE.text;
  const seen = new Set(existing);
  const valid = [], invalid = [];
  const parts = String(text || "").split(/\n/).flatMap((ln) => splitLine(ln, kind));
  for (const p of parts) {
    const got = fn(p);
    const vals = got == null ? null : Array.isArray(got) ? got : [got];
    if (!vals) invalid.push(p);
    else for (const v of vals) if (!seen.has(v)) { seen.add(v); valid.push(v); }
  }
  return { valid, invalid };
}

/** Entries already covered by a wider CIDR of the same list: Map(narrow → wider). */
export function findOverlaps(values) {
  const nets = [];
  for (const c of values) {
    const [a, p] = String(c).split("/");
    const ip = parseIp(a);
    if (!ip) continue;
    const prefix = p === undefined ? ip.bits : Number(p);
    nets.push({ c, v: ip.v, start: netOf(ip, prefix), prefix, bits: ip.bits });
  }
  const out = new Map();
  for (const v of [4, 6]) {
    const g = nets.filter((n) => n.v === v).sort((x, y) => (x.start < y.start ? -1 : x.start > y.start ? 1 : x.prefix - y.prefix));
    const stack = [];
    const inside = (n, w) => w.prefix <= n.prefix && ((n.start >> BigInt(n.bits - w.prefix)) === (w.start >> BigInt(w.bits - w.prefix)));
    for (const n of g) {
      while (stack.length && !inside(n, stack[stack.length - 1])) stack.pop();
      const top = stack[stack.length - 1];
      if (top && !(top.start === n.start && top.prefix === n.prefix)) out.set(n.c, top.c);
      stack.push(n);
    }
  }
  return out;
}

/**
 * Parse a whole text block line by line (the multi-line editor).
 * Returns { lines: [{no, raw, tokens: [{raw, values, error, duplicate, overlap}], bad}], values, stats }.
 * `existing` values count as duplicates when `dedupeAgainst` is given.
 */
export function parseText(text, kind, opts = {}) {
  const fn = NORMALISE[kind] || NORMALISE.text;
  const seen = new Set(opts.dedupeAgainst || []);
  const values = [];
  const lines = String(text || "").split(/\r?\n/).map((raw, i) => {
    const tokens = splitLine(raw, kind).map((tok) => {
      const got = fn(tok);
      const vals = got == null ? null : Array.isArray(got) ? got : [got];
      if (!vals) return { raw: tok, values: [], error: WHY[kind] || WHY.text, duplicate: false };
      const fresh = vals.filter((v) => !seen.has(v));
      fresh.forEach((v) => { seen.add(v); values.push(v); });
      return { raw: tok, values: fresh, error: null, duplicate: fresh.length === 0 };
    });
    return { no: i + 1, raw, tokens, bad: tokens.some((t) => t.error), dup: tokens.some((t) => t.duplicate) };
  });
  const overlaps = kind === "ip" ? findOverlaps(values) : new Map();
  let overlapCount = 0;
  for (const ln of lines) {
    for (const t of ln.tokens) {
      const by = t.values.map((v) => overlaps.get(v)).find(Boolean);
      t.overlap = by || null;
      if (by) overlapCount++;
    }
    ln.overlap = ln.tokens.some((t) => t.overlap);
  }
  const stats = {
    entries: values.length,
    invalid: lines.reduce((n, l) => n + l.tokens.filter((t) => t.error).length, 0),
    duplicates: lines.reduce((n, l) => n + l.tokens.filter((t) => t.duplicate).length, 0),
    overlaps: overlapCount,
    lines: lines.filter((l) => l.tokens.length).length,
  };
  return { lines, values, stats };
}

/** The first column of a .csv / .tsv (comma, semicolon or tab separated), or whole .txt lines. */
export function importText(name, content) {
  const txt = String(content || "").replace(/^\uFEFF/, "");
  if (!/\.(csv|tsv)$/i.test(name || "")) return txt;
  return txt.split(/\r?\n/).map((ln) => {
    const cell = ln.split(/[\t;,]/)[0] || "";
    return cell.trim().replace(/^"|"$/g, "");
  }).filter(Boolean).join("\n");
}

export function exportText(values, filename) {
  const blob = new Blob([values.join("\n") + (values.length ? "\n" : "")], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename || "list.txt";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function statsLabel(st) {
  const bits = [`${st.entries} ${st.entries === 1 ? "entry" : "entries"}`];
  if (st.invalid) bits.push(`${st.invalid} invalid`);
  if (st.duplicates) bits.push(`${st.duplicates} duplicate${st.duplicates === 1 ? "" : "s"}`);
  if (st.overlaps) bits.push(`${st.overlaps} overlap${st.overlaps === 1 ? "" : "s"}`);
  return bits.join(", ");
}

/* ── the controlled multi-line text editor ─────────────────────────────── */
export function ListTextArea({ kind = "ip", text, onText, onParsed, label, id: idProp, rows = 10, disabled, dedupeAgainst, hint, exportName }) {
  const autoId = useId();
  const id = idProp || autoId;
  const taRef = useRef(null);
  const backRef = useRef(null);
  const fileRef = useRef(null);
  const parsed = useMemo(() => parseText(text, kind, { dedupeAgainst }), [text, kind, dedupeAgainst]);
  const onParsedRef = useRef(onParsed);
  onParsedRef.current = onParsed;
  useEffect(() => { onParsedRef.current?.(parsed); }, [parsed]);

  const problems = useMemo(() => {
    const out = [];
    for (const ln of parsed.lines) {
      for (const t of ln.tokens) {
        if (t.error) out.push({ no: ln.no, raw: t.raw, kind: "bad", why: t.error });
        else if (t.duplicate) out.push({ no: ln.no, raw: t.raw, kind: "dup", why: "duplicate — already in the list" });
        else if (t.overlap) out.push({ no: ln.no, raw: t.raw, kind: "overlap", why: `already covered by ${t.overlap}` });
      }
    }
    return out;
  }, [parsed]);

  const jump = (no) => {
    const ta = taRef.current;
    if (!ta) return;
    const lines = String(text || "").split("\n");
    const start = lines.slice(0, no - 1).reduce((n, l) => n + l.length + 1, 0);
    ta.focus();
    ta.setSelectionRange(start, start + (lines[no - 1] || "").length);
    const lh = parseFloat(getComputedStyle(ta).lineHeight) || 20;
    ta.scrollTop = Math.max(0, (no - 3) * lh);
  };
  const syncScroll = () => { if (backRef.current && taRef.current) { backRef.current.scrollTop = taRef.current.scrollTop; backRef.current.scrollLeft = taRef.current.scrollLeft; } };
  const pick = (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onload = () => {
      const add = importText(f.name, r.result);
      onText(text && !/\n$/.test(text) ? `${text}\n${add}` : `${text || ""}${add}`);
    };
    r.readAsText(f);
    e.target.value = "";
  };
  const dropLines = (pred) => onText(parsed.lines.filter((l) => !pred(l)).map((l) => l.raw).join("\n"));
  const st = parsed.stats;

  return (
    <div className="lt" aria-disabled={disabled || undefined}>
      <div className="lt-head">
        {label && <label className="le-label" htmlFor={id}>{label}</label>}
        <span className={`lt-count ${st.invalid ? "lt-count-bad" : ""}`} aria-live="polite" data-testid="lt-count">{statsLabel(st)}</span>
        <div className="lt-tools">
          <button type="button" className="cs-btn" disabled={disabled} onClick={() => fileRef.current?.click()} title="Add the lines of a .txt or the first column of a .csv">
            <LuUpload aria-hidden="true" /> Import file</button>
          <input ref={fileRef} type="file" accept=".txt,.csv,.tsv,.lst,text/plain,text/csv" className="lt-file" aria-label={`${label || "list"} import file`} onChange={pick} />
          <button type="button" className="cs-btn" disabled={!parsed.values.length} onClick={() => exportText(parsed.values, exportName || `${(label || kind).replace(/[^\w.-]+/g, "-").toLowerCase()}.txt`)}>
            <LuDownload aria-hidden="true" /> Export</button>
        </div>
      </div>
      <div className="lt-box">
        <pre ref={backRef} className="lt-back" aria-hidden="true" data-testid="lt-back">
          {parsed.lines.map((l) => (
            <span key={l.no} className={`lt-line ${l.bad ? "lt-line-bad" : l.dup ? "lt-line-dup" : l.overlap ? "lt-line-overlap" : ""}`}>{l.raw || " "}</span>
          ))}
        </pre>
        <textarea ref={taRef} id={id} className="lt-area" value={text} rows={rows} disabled={disabled} spellCheck={false}
          autoComplete="off" autoCorrect="off" autoCapitalize="off" wrap="off"
          placeholder={PLACEHOLDER[kind] || PLACEHOLDER.text} aria-invalid={st.invalid ? true : undefined}
          aria-describedby={problems.length ? `${id}-problems` : undefined}
          onChange={(e) => onText(e.target.value)} onScroll={syncScroll} />
      </div>
      {hint && <div className="cs-sub le-hint">{hint}</div>}
      {problems.length > 0 && (
        <div className="lt-problems" id={`${id}-problems`} role="region" aria-label="Problems in the list">
          <div className="lt-problems-head">
            <span>{st.invalid ? <b>{st.invalid} invalid line{st.invalid === 1 ? "" : "s"}</b> : "No invalid line"}
              {st.duplicates ? ` · ${st.duplicates} duplicate${st.duplicates === 1 ? "" : "s"}` : ""}
              {st.overlaps ? ` · ${st.overlaps} covered by a wider range` : ""}</span>
            <span className="lt-problems-actions">
              {st.invalid > 0 && <button type="button" className="cs-btn" disabled={disabled} onClick={() => dropLines((l) => l.bad)}>Remove invalid lines</button>}
              {(st.duplicates > 0 || st.overlaps > 0) && <button type="button" className="cs-btn" disabled={disabled}
                onClick={() => dropLines((l) => l.tokens.length > 0 && l.tokens.every((t) => t.duplicate || t.overlap))}>Remove duplicates &amp; covered</button>}
            </span>
          </div>
          <ul className="lt-problem-list">
            {problems.slice(0, 200).map((p, i) => (
              <li key={i} className={`lt-problem lt-problem-${p.kind}`}>
                <button type="button" className="lt-jump" onClick={() => jump(p.no)} aria-label={`Go to line ${p.no}`} title={`Go to line ${p.no}`}>line {p.no}</button>
                <code>{p.raw}</code> <span>— {p.why}</span>
              </li>
            ))}
            {problems.length > 200 && <li className="cs-sub">… and {problems.length - 200} more</li>}
          </ul>
        </div>
      )}
    </div>
  );
}

/* ── text editor with Save / Cancel ────────────────────────────────────── */
export function MultiLineEditor({ kind = "ip", values = [], onSave, onCancel, label, hint, disabled, saveLabel = "Save", rows = 10 }) {
  const [text, setText] = useState(() => values.join("\n"));
  const [parsed, setParsed] = useState(() => parseText(values.join("\n"), kind));
  const changed = text !== values.join("\n");
  const canSave = !parsed.stats.invalid && !disabled;
  return (
    <div className="le-ml" role="group" aria-label={label ? `${label} as text` : "List as text"}>
      <ListTextArea kind={kind} text={text} onText={setText} onParsed={setParsed} label={label} hint={hint} disabled={disabled} rows={rows} />
      <div className="le-ml-actions">
        <span className="cs-sub le-ml-state">
          {parsed.stats.invalid ? "Fix or remove the invalid lines before saving." : changed ? "Not saved yet." : "No change."}
        </span>
        <button type="button" className="cs-btn" onClick={onCancel}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={!canSave} onClick={() => onSave(parsed.values)}>
          {saveLabel}{parsed.values.length ? ` (${parsed.values.length})` : ""}</button>
      </div>
    </div>
  );
}

/* ── chips + "Edit as text" ────────────────────────────────────────────── */
export default function ListEditor({ kind = "ip", values = [], onChange, label, placeholder, hint, disabled, multiline = true }) {
  const id = useId();
  const [text, setText] = useState("");
  const [error, setError] = useState(null);
  const [asText, setAsText] = useState(false);
  const listId = `${id}-countries`;
  const countries = useMemo(
    () => (kind === "country" ? COUNTRY_CODES.map((c) => ({ c, n: countryName(c) })) : []),
    [kind]);

  const add = (raw = text) => {
    const { valid, invalid } = parseEntries(raw, kind, values);
    if (valid.length) onChange([...values, ...valid]);
    setText(invalid.join(SPACEY.has(kind) ? ", " : " "));
    setError(invalid.length ? `${invalid.join(", ")} — ${WHY[kind] || WHY.text}` : null);
  };
  const remove = (v) => onChange(values.filter((x) => x !== v));

  if (asText) {
    return (
      <div className="le" aria-disabled={disabled || undefined}>
        <MultiLineEditor kind={kind} values={values} label={label} hint={hint} disabled={disabled}
          onCancel={() => setAsText(false)} onSave={(v) => { onChange(v); setAsText(false); setError(null); }} />
      </div>
    );
  }
  const many = values.length > 60;
  return (
    <div className="le" aria-disabled={disabled || undefined}>
      <div className="le-head">
        {label && <label className="le-label" htmlFor={id}>{label}
          <span className="cs-sub"> · {values.length} {values.length === 1 ? "entry" : "entries"}</span></label>}
        {multiline && (
          <button type="button" className="cs-btn le-astext" disabled={disabled} onClick={() => setAsText(true)}
            title="Edit the whole list as text: one entry per line, paste from Excel, import a file">
            <LuPencilLine aria-hidden="true" /> Edit as text</button>
        )}
      </div>
      <ul className="le-chips" aria-label={label ? `${label} entries` : "entries"}>
        {(many ? values.slice(0, 60) : values).map((v) => (
          <li key={v} className="le-chip">
            <span className="le-chip-v">{v}</span>
            {kind === "country" && <span className="le-chip-n">{countryName(v)}</span>}
            <button type="button" className="le-chip-x" aria-label={`Remove ${v}`} title={`Remove ${v}`}
              disabled={disabled} onClick={() => remove(v)}><LuX aria-hidden="true" /></button>
          </li>
        ))}
        {many && <li className="le-more cs-sub"><LuListChecks aria-hidden="true" /> … and {values.length - 60} more — use <b>Edit as text</b> to see and change them all</li>}
        {values.length === 0 && <li className="le-empty cs-sub">None yet</li>}
      </ul>
      <div className="le-input">
        <input id={id} value={text} disabled={disabled} list={kind === "country" ? listId : undefined}
          placeholder={placeholder || (kind === "ip" ? "203.0.113.7, 10.0.0.0/8, 10.0.0.1-10.0.0.50 …" : kind === "country" ? "IN, United States …"
            : kind === "domain" ? "example.com, *.corp.example …" : kind === "program" ? "anydesk.exe, C:\\Tools\\x.exe, sha256 …" : "")}
          aria-invalid={error ? true : undefined}
          onChange={(e) => { setText(e.target.value); setError(null); }}
          onKeyDown={(e) => {
            if (e.key === "Enter") { e.preventDefault(); add(); }
          }}
          onPaste={(e) => {
            const t = e.clipboardData?.getData("text");
            if (t && /[\s,;]/.test(t.trim())) { e.preventDefault(); add(`${text} ${t}`); }
          }} />
        <button type="button" className="cs-btn" disabled={disabled || !text.trim()} onClick={() => add()}>Add</button>
        {values.length > 0 && (
          <button type="button" className="cs-btn le-clear" disabled={disabled} onClick={() => onChange([])}>Clear all</button>
        )}
      </div>
      {kind === "country" && (
        <datalist id={listId}>
          {countries.map(({ c, n }) => <option key={c} value={c}>{n}</option>)}
        </datalist>
      )}
      {error && <div className="le-err" role="alert">{error}</div>}
      {hint && !error && <div className="cs-sub le-hint">{hint}</div>}
    </div>
  );
}
