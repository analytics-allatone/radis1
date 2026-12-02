/**
 * useUrlFilters — a page's filters, kept in the query string.
 *
 * Why: a filter held only in component state is lost on reload, cannot be
 * shared as a link, and Back leaves the page instead of stepping back to the
 * previous filter view. Kept in the URL, all three work, and "reset" is just
 * removing the keys — the page stays where it is, nothing reloads.
 *
 *   const [f, setF, resetF] = useUrlFilters({ hours: 24, severity: "", page: 1 });
 *   setF({ severity: "4", page: 1 });   // one history entry
 *   resetF();                           // back to the defaults, same page
 *
 * Values are typed after their default (number, boolean, string). A value equal
 * to its default is left out of the URL, so a page opened plainly has a clean
 * address. Changes push a history entry (Back returns to the previous view);
 * pass { replace: true } for keystroke-level changes such as a search box.
 *
 * Inside the desktop mode several pages share one URL, so <UrlStateScope
 * prefix="waf."> namespaces their keys.
 */
import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import { useInRouterContext, useLocation, useNavigate } from "react-router-dom";

export const UrlStateScope = createContext("");

function coerce(raw, def) {
  if (typeof def === "number") {
    const n = Number(raw);
    return raw === "" || Number.isNaN(n) ? def : n;
  }
  if (typeof def === "boolean") return raw === "1" || raw === "true";
  return raw;
}

function encode(v) {
  if (typeof v === "boolean") return v ? "1" : "0";
  return String(v);
}

/** Pure: read `defaults`' keys out of a search string. */
export function readFilters(search, defaults, prefix = "") {
  const sp = new URLSearchParams(search);
  const out = {};
  Object.keys(defaults).forEach((k) => {
    const raw = sp.get(prefix + k);
    out[k] = raw === null ? defaults[k] : coerce(raw, defaults[k]);
  });
  return out;
}

/** Pure: apply a patch to a search string; returns the new search ("" or "?…"). */
export function writeFilters(search, patch, defaults, prefix = "") {
  const sp = new URLSearchParams(search);
  Object.entries(patch).forEach(([k, raw]) => {
    const key = prefix + k;
    const def = Object.prototype.hasOwnProperty.call(defaults, k) ? defaults[k] : undefined;
    const v = typeof def === "number" && typeof raw === "string" && raw !== "" && !Number.isNaN(Number(raw))
      ? Number(raw) : raw;
    if (v === undefined || v === null || v === def || (def === undefined && v === "")) sp.delete(key);
    else sp.set(key, encode(v));
  });
  const s = sp.toString();
  return s ? `?${s}` : "";
}

function useRouterFilters(defaults, options = {}) {
  const prefix = useContext(UrlStateScope);
  const location = useLocation();
  const navigate = useNavigate();

  // Defaults are usually an inline literal; key the memo on their content.
  const defaultsKey = JSON.stringify(defaults);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const defs = useMemo(() => defaults, [defaultsKey]);

  // Several setters in one handler must build on each other, not on the
  // search string of the last render.
  const latest = useRef(location.search);
  latest.current = location.search;

  const values = useMemo(() => readFilters(location.search, defs, prefix), [location.search, defs, prefix]);

  const commit = useCallback((nextSearch, replace) => {
    if (nextSearch === latest.current || (nextSearch === "" && latest.current === "?")) return;
    latest.current = nextSearch;
    navigate({ pathname: location.pathname, search: nextSearch, hash: location.hash },
      { replace: !!replace, state: location.state });
  }, [navigate, location.pathname, location.hash, location.state]);

  const set = useCallback((patch, opts = {}) => {
    const p = typeof patch === "function" ? patch(readFilters(latest.current, defs, prefix)) : patch;
    commit(writeFilters(latest.current, p, defs, prefix), opts.replace ?? options.replace);
  }, [commit, defs, prefix, options.replace]);

  const reset = useCallback((opts = {}) => {
    const clear = Object.fromEntries(Object.keys(defs).map((k) => [k, undefined]));
    commit(writeFilters(latest.current, clear, defs, prefix), opts.replace ?? options.replace);
  }, [commit, defs, prefix, options.replace]);

  const isDefault = useMemo(
    () => Object.keys(defs).every((k) => values[k] === defs[k]),
    [values, defs]);

  return [values, set, reset, isDefault];
}

/** Outside a router (a component rendered on its own, e.g. in a unit test) the
    same API keeps the values in component state. */
function useMemoryFilters(defaults, options = {}) {
  const defaultsKey = JSON.stringify(defaults);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const defs = useMemo(() => defaults, [defaultsKey]);
  const [search, setSearch] = useState("");
  const latest = useRef(search);
  latest.current = search;
  const values = useMemo(() => readFilters(search, defs), [search, defs]);
  const set = useCallback((patch) => {
    const p = typeof patch === "function" ? patch(readFilters(latest.current, defs)) : patch;
    latest.current = writeFilters(latest.current, p, defs);
    setSearch(latest.current);
  }, [defs]);
  const reset = useCallback(() => { latest.current = ""; setSearch(""); }, []);
  const isDefault = useMemo(() => Object.keys(defs).every((k) => values[k] === defs[k]), [values, defs]);
  return [values, set, reset, isDefault];
}

export default function useUrlFilters(defaults, options = {}) {
  // constant for a component's lifetime, so the same hooks run every render
  const impl = useInRouterContext() ? useRouterFilters : useMemoryFilters;
  return impl(defaults, options);
}
