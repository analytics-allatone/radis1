import React, { useCallback, useEffect, useState } from "react";
import { LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import MessageDrawer from "./MessageDrawer";
import { MessageTable } from "./EmailMessages";
import useUrlFilters from "../hooks/useUrlFilters";

const PAGE = 50;

export default function EmailQuarantine({ perms }) {
  const [data, setData] = useState({ total: 0, items: [] });
  // the applied search and page live in the address (reload / Back keep them)
  const [view, setView] = useUrlFilters({ qq: "", qpage: 1 });
  const query = view.qq;
  const page = Math.max(1, view.qpage);
  const setPage = (p) => setView({ qpage: p });
  const [q, setQ] = useState(query);
  useEffect(() => { setQ(query); }, [query]);
  const [selected, setSelected] = useState(() => new Set());
  const [open, setOpen] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/email/quarantine", { params: { page, page_size: PAGE, ...(query ? { q: query } : {}) }, skipGlobalLoader: true });
      const d = r.data?.data || { total: 0, items: [] };
      setData(d);
      setSelected((s) => new Set([...s].filter((id) => d.items.some((m) => m.id === id))));
    } catch (e) {
      setMsg({ ok: false, text: e?.response?.data?.detail || e.message });
    } finally {
      setLoaded(true);
    }
  }, [page, query]);

  useEffect(() => { load(); }, [load]);

  const toggle = (id) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const toggleAll = () => setSelected((s) => (data.items.every((m) => s.has(m.id)) ? new Set() : new Set(data.items.map((m) => m.id))));

  const bulk = async (action) => {
    const ids = [...selected];
    if (!ids.length) return;
    const verb = { release: "Release", release_allow: "Release and allow the senders of", delete: "Delete" }[action];
    if (!window.confirm(`${verb} ${ids.length} message(s)?`)) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post("/email/quarantine/bulk", { ids, action }, { skipGlobalLoader: true });
      const d = r.data?.data || {};
      const failed = (d.results || []).filter((x) => !x.ok);
      const manual = (d.results || []).filter((x) => x.status === "manual");
      setMsg({
        ok: !failed.length,
        text: `${r.data?.message}.` + (failed.length ? ` ${failed.length} failed: ${failed[0].detail}` : "")
          + (manual.length ? ` ${manual.length} need a command on the mail server: ${manual.map((x) => x.detail).join("; ")}` : ""),
      });
      setSelected(new Set());
      await load();
    } catch (e) {
      setMsg({ ok: false, text: e?.response?.data?.detail || e.message });
    } finally {
      setBusy(false);
    }
  };

  const pages = Math.max(1, Math.ceil((data.total || 0) / PAGE));
  return (
    <div className="em-stack">
      <div className="cs-row">
        <form className="cs-filters" onSubmit={(e) => { e.preventDefault(); setView({ qq: q.trim(), qpage: 1 }); }} role="search">
          <label htmlFor="em-q-search" className="em-sr">Search quarantine</label>
          <input id="em-q-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="subject, sender, queue id" />
          <button type="submit" className="cs-btn">Search</button>
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </form>
        <span className="cs-sub">{(data.total || 0).toLocaleString()} held</span>
      </div>

      {perms?.canAct && (
        <div className="cs-card em-bulkbar" aria-label="Bulk actions">
          <span className="cs-sub">{selected.size ? `${selected.size} selected` : "Select messages to act on them"}</span>
          <div className="em-actions">
            <button type="button" className="cs-btn cs-btn-primary" disabled={!selected.size || busy} onClick={() => bulk("release")}>Release</button>
            <button type="button" className="cs-btn" disabled={!selected.size || busy} onClick={() => bulk("release_allow")}>Release &amp; allow sender</button>
            <button type="button" className="cs-btn cs-btn-danger" disabled={!selected.size || busy} onClick={() => bulk("delete")}>Delete</button>
          </div>
        </div>
      )}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}

      {loaded && data.items.length === 0 ? (
        <div className="cs-empty">{query ? "Nothing in quarantine matches." : "Quarantine is empty. Messages land here when policy says quarantine (Microsoft 365 folder “RADIS Quarantine”, Gmail label “GuardLynx-Quarantine”, or the Postfix hold queue)."}</div>
      ) : (
        <MessageTable items={data.items} onOpen={setOpen} selectable={perms?.canAct} selected={selected}
          onToggle={toggle} onToggleAll={toggleAll} />
      )}
      {pages > 1 && (
        <div className="cs-pager">
          <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="Previous page">‹</button>
          {page} / {pages}
          <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label="Next page">›</button>
        </div>
      )}
      {open && <MessageDrawer id={open} perms={perms} onClose={() => setOpen(null)} onChanged={load} />}
    </div>
  );
}
