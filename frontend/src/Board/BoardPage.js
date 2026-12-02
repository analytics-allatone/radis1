import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { WidthProvider, Responsive } from "react-grid-layout";
import "react-grid-layout/css/styles.css";
import "react-resizable/css/styles.css";
import { LuPlus, LuPencil, LuCheck, LuRotateCcw, LuRefreshCw, LuX, LuGripVertical, LuMagnet } from "react-icons/lu";

import api from "../api/api";
import {
  COLS, ROW_HEIGHT, defaultBoard, sanitizeBoard, addWidget, removeWidget, updateWidgetSettings,
  applyLayout, toLayout, widgetMeta, groupedCatalogue,
} from "./boardModel";
import { RENDERERS } from "./widgets";
import "./BoardPage.css";
import Drawer from "../components/Drawer/Drawer";
import TimeZoneSelect from "../components/TimeZone/TimeZoneSelect";
import { formatDateTime, useTimeZone } from "../utils/timezone";

const GridLayout = WidthProvider(Responsive);
const LOCAL_KEY = "sentinel-board-home";
const REFRESH_MS = 60_000;

function readLocal() {
  try { return sanitizeBoard(JSON.parse(localStorage.getItem(LOCAL_KEY))); } catch { return null; }
}
function writeLocal(board) {
  try { localStorage.setItem(LOCAL_KEY, JSON.stringify(board)); } catch { /* storage refused */ }
}

/* ── one widget frame ─────────────────────────────────────────────────────── */

function Widget({ widget, data, editing, onRemove, onSettings }) {
  const meta = widgetMeta(widget.type);
  const Renderer = RENDERERS[widget.type];
  return (
    <div className="wb-widget-inner">
      <div className={`wb-widget-head ${editing ? "is-editing" : ""}`}>
        {editing && <LuGripVertical className="wb-drag-handle" aria-hidden="true" />}
        <span className="wb-widget-title">{widget.settings?.title || meta.title}</span>
        {editing && (
          <button type="button" className="wb-icon-btn" aria-label={`Remove ${meta.title}`} onClick={() => onRemove(widget.i)}>
            <LuX aria-hidden="true" />
          </button>
        )}
      </div>
      <div className="wb-widget-body">
        {Renderer ? <Renderer data={data} widget={widget} editing={editing} onSettings={(p) => onSettings(widget.i, p)} />
          : <div className="wb-empty">Unknown widget “{widget.type}”</div>}
      </div>
    </div>
  );
}

/* ── add-widget drawer ────────────────────────────────────────────────────── */

function Catalogue({ onAdd, onClose }) {
  const groups = groupedCatalogue();
  return (
    <Drawer className="wb-drawer" label="Add a widget" onClose={onClose}>
      <div className="wb-drawer-head">
        <strong>Add widget</strong>
        <button type="button" className="wb-icon-btn" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button>
      </div>
      {Object.entries(groups).map(([group, items]) => (
        <div key={group} className="wb-drawer-group">
          <div className="wb-drawer-group-title">{group}</div>
          {items.map((it) => (
            <button type="button" key={it.type} className="wb-drawer-item" onClick={() => onAdd(it.type)}>
              <span>{it.title}</span>
              <span className="wb-drawer-size">{it.w}×{it.h}</span>
            </button>
          ))}
        </div>
      ))}
    </Drawer>
  );
}

/* ── page ─────────────────────────────────────────────────────────────────── */

export default function BoardPage() {
  const [board, setBoard] = useState(() => readLocal() || defaultBoard());
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [gravity, setGravity] = useState(false);     // false = zero gravity (free placement)
  const [saveState, setSaveState] = useState("idle"); // idle | saving | saved | local
  const saveTimer = useRef(null);
  const loadedFromServer = useRef(false);

  // layout from server (falls back to local copy / default)
  useEffect(() => {
    let alive = true;
    api.get("/me/dashboard", { params: { board: "home" }, skipGlobalLoader: true })
      .then((res) => {
        if (!alive) return;
        const b = sanitizeBoard(res.data?.data);
        if (b) { setBoard(b); writeLocal(b); }
        loadedFromServer.current = true;
      })
      .catch(() => { /* keep local/default */ });
    return () => { alive = false; };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get("/overview/summary", { params: { hours: board.settings?.hours || 24 }, skipGlobalLoader: true });
      setData(res.data?.data || null);
      setError(null);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  }, [board.settings?.hours]);

  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);

  // persist (debounced) to server + local
  const persist = useCallback((next) => {
    writeLocal(next);
    setSaveState("saving");
    clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(async () => {
      try {
        await api.put("/me/dashboard", next, { params: { board: "home" }, skipGlobalLoader: true });
        setSaveState("saved");
      } catch {
        setSaveState("local");
      }
    }, 600);
  }, []);

  const update = useCallback((fn) => {
    setBoard((prev) => { const next = fn(prev); persist(next); return next; });
  }, [persist]);

  const onLayoutChange = useCallback((layout) => {
    if (!editing) return;
    update((b) => applyLayout(b, layout));
  }, [editing, update]);

  const layouts = useMemo(() => ({ lg: toLayout(board), md: toLayout(board), sm: toLayout(board).map((l) => ({ ...l, w: Math.min(l.w, 6) })), xs: toLayout(board).map((l) => ({ ...l, x: 0, w: 4 })) }), [board]);

  // destructive: confirmed in the page, not with a browser dialog
  const [confirmReset, setConfirmReset] = useState(false);
  const reset = () => setConfirmReset(true);
  useTimeZone(); // re-render every timestamp when the display zone changes

  return (
    <div className="wb-page">
      <header className="wb-head">
        <div>
          <h1>Overview</h1>
          <p className="wb-lede">
            {data?.generated_at ? `Updated ${formatDateTime(data.generated_at, { mode: "time" })}` : "Loading…"}
            {" · "}{board.widgets.length} widgets
            {" · "}{saveState === "saving" ? "saving…" : saveState === "saved" ? "layout saved" : saveState === "local" ? "saved on this device only" : ""}
          </p>
        </div>
        <div className="wb-actions">
          <TimeZoneSelect compact id="wb-tz" />
          <label className="wb-select">
            <span>Window</span>
            <select value={board.settings?.hours || 24} onChange={(e) => update((b) => ({ ...b, settings: { ...b.settings, hours: Number(e.target.value) } }))}>
              <option value={1}>1 h</option><option value={6}>6 h</option><option value={24}>24 h</option>
              <option value={72}>3 d</option><option value={168}>7 d</option>
            </select>
          </label>
          <button type="button" className="wb-btn wb-btn-ghost" onClick={load} disabled={loading} title="Refresh data">
            <LuRefreshCw aria-hidden="true" /> Refresh
          </button>
          {editing && (
            <>
              <button type="button" className={`wb-btn wb-btn-ghost ${gravity ? "is-active" : ""}`} onClick={() => setGravity((g) => !g)}
                title={gravity ? "Gravity on: widgets float up to fill gaps" : "Zero gravity: widgets stay where you drop them"}>
                <LuMagnet aria-hidden="true" /> {gravity ? "Gravity" : "Zero gravity"}
              </button>
              <button type="button" className="wb-btn wb-btn-ghost" onClick={() => setDrawer(true)}><LuPlus aria-hidden="true" /> Add widget</button>
              <button type="button" className="wb-btn wb-btn-ghost" onClick={reset}><LuRotateCcw aria-hidden="true" /> Reset</button>
            </>
          )}
          <button type="button" className={`wb-btn ${editing ? "wb-btn-primary" : ""}`} onClick={() => { setEditing((e) => !e); setDrawer(false); }}>
            {editing ? <><LuCheck aria-hidden="true" /> Done</> : <><LuPencil aria-hidden="true" /> Customise</>}
          </button>
        </div>
      </header>

      {error && <div className="wb-error" role="alert">Could not load overview: {String(error)}</div>}
      {confirmReset && (
        <div className="wb-confirm" role="alertdialog" aria-labelledby="wb-confirm-t">
          <span id="wb-confirm-t">Reset this board to the default layout? Your widgets and their placement are replaced.</span>
          <button type="button" className="wb-btn wb-btn-ghost" onClick={() => setConfirmReset(false)}>Cancel</button>
          <button type="button" className="wb-btn wb-btn-danger"
            onClick={() => { update(() => defaultBoard()); setConfirmReset(false); }}>Reset board</button>
        </div>
      )}
      {editing && <div className="wb-hint">Drag by the handle, resize from the corner. {gravity ? "Gravity is on — widgets float upward." : "Zero gravity — widgets stay exactly where you place them."}</div>}

      <GridLayout
        className={`wb-grid ${editing ? "is-editing" : ""}`}
        layouts={layouts}
        breakpoints={{ lg: 1100, md: 900, sm: 640, xs: 0 }}
        cols={{ lg: COLS, md: COLS, sm: 6, xs: 4 }}
        rowHeight={ROW_HEIGHT}
        margin={[14, 14]}
        containerPadding={[0, 0]}
        compactType={gravity ? "vertical" : null}
        preventCollision={!gravity}
        isDraggable={editing}
        isResizable={editing}
        draggableHandle=".wb-drag-handle"
        onLayoutChange={onLayoutChange}
      >
        {board.widgets.map((w) => (
          <div key={w.i} className="wb-widget">
            <Widget widget={w} data={data} editing={editing}
              onRemove={(id) => update((b) => removeWidget(b, id))}
              onSettings={(id, patch) => update((b) => updateWidgetSettings(b, id, patch))} />
          </div>
        ))}
      </GridLayout>

      {drawer && <Catalogue onClose={() => setDrawer(false)} onAdd={(type) => { update((b) => addWidget(b, type)); setDrawer(false); }} />}
    </div>
  );
}
