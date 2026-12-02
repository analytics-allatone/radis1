/*
 * ZoomCanvas (v9.5) — an infinite pan / zoom surface.
 *
 *   <ZoomCanvas label="Desktop" grid toolbar contentWidth="100%">…</ZoomCanvas>
 *
 * v9.5.5: the mouse wheel scrolls (vertical; shift+wheel horizontal) like any page; Ctrl / Cmd + wheel and a
 * trackpad pinch zoom around the pointer. A scrollable list inside the canvas keeps the wheel while it can still
 * scroll. (wheel="zoom" restores the old behaviour: plain wheel zooms.) Drag pans from
 * anywhere (a drag never also clicks what it started on), two fingers pinch-zoom on touch screens,
 * and the keyboard works when the canvas has focus: + / − zoom, 0 back to 100 %, F fits, arrows pan.
 * The grid behind folds by powers of two so it keeps its density at any scale. The toolbar shows the
 * zoom and has Zoom out / Zoom in / 100 % / Fit. Children are laid out at 100 % (contentWidth wide)
 * and scaled — they stay real DOM: buttons, links and text selection keep working.
 */
import React, { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from "react";
import { LuMinus, LuPlus, LuScan } from "react-icons/lu";

import { fitView, gridSpacing, pct, pinch, wheelFactor, zoomAt } from "./zoomMath";
import "./ZoomCanvas.css";

const DRAG_PX = 4;
const isField = (el) => !!(el && el.closest && el.closest("input, textarea, select, [contenteditable='true'], [data-zc-nodrag]"));

/** True when an element between the wheel target and the canvas can still scroll in the wheel's direction. */
export function innerScroller(target, root, e) {
  for (let n = target; n && n !== root && n.nodeType === 1; n = n.parentElement) {
    const cs = window.getComputedStyle(n);
    const dy = e.deltaY || 0;
    const dx = e.deltaX || 0;
    if (dy && /(auto|scroll)/.test(cs.overflowY) && n.scrollHeight > n.clientHeight + 1) {
      if ((dy > 0 && n.scrollTop + n.clientHeight < n.scrollHeight - 1) || (dy < 0 && n.scrollTop > 0)) return true;
    }
    if (dx && /(auto|scroll)/.test(cs.overflowX) && n.scrollWidth > n.clientWidth + 1) {
      if ((dx > 0 && n.scrollLeft + n.clientWidth < n.scrollWidth - 1) || (dx < 0 && n.scrollLeft > 0)) return true;
    }
  }
  return false;
}

const ZoomCanvas = forwardRef(function ZoomCanvas({
  children, label = "Canvas", className = "", grid = true, toolbar = true, initial = null, contentWidth = "100%",
  contentStyle, onViewChange, fitOnMount = false, toolbarExtra = null, fitBox = null, wheel = "scroll",
}, ref) {
  const box = useRef(null);
  const layer = useRef(null);
  const [view, setView] = useState(initial || { x: 0, y: 0, k: 1 });
  const viewRef = useRef(view);
  viewRef.current = view;
  const ptrs = useRef(new Map());
  const drag = useRef(null);
  const suppressClick = useRef(false);

  const apply = useCallback((next) => {
    viewRef.current = next;
    setView(next);
    if (onViewChange) onViewChange(next);
  }, [onViewChange]);

  const center = () => {
    const r = box.current ? box.current.getBoundingClientRect() : { width: 0, height: 0 };
    return { x: r.width / 2, y: r.height / 2 };
  };
  const zoomBy = useCallback((f) => { const c = center(); apply(zoomAt(viewRef.current, f, c.x, c.y)); }, [apply]);
  const reset = useCallback(() => apply({ x: 0, y: 0, k: 1 }), [apply]);
  const fit = useCallback(() => {
    if (!box.current || !layer.current) return;
    const r = box.current.getBoundingClientRect();
    const w = layer.current.scrollWidth || layer.current.offsetWidth;
    const h = layer.current.scrollHeight || layer.current.offsetHeight;
    // fitBox: the part of the content worth fitting (a graph's nodes), in content pixels
    apply(fitView(fitBox || { x: 0, y: 0, w, h }, r.width, r.height, 24));
  }, [apply, fitBox]);
  useImperativeHandle(ref, () => ({ zoomBy, reset, fit, setView: apply, get view() { return viewRef.current; } }), [zoomBy, reset, fit, apply]);

  useEffect(() => { if (fitOnMount) { const t = setTimeout(fit, 30); return () => clearTimeout(t); } return undefined; }, [fitOnMount, fit]);

  // wheel: non-passive so the page does not scroll underneath
  useEffect(() => {
    const el = box.current;
    if (!el) return undefined;
    const onWheel = (e) => {
      if (isField(e.target)) return;
      const r = el.getBoundingClientRect();
      const v = viewRef.current;
      const zoom = e.ctrlKey || e.metaKey || wheel === "zoom";
      if (!zoom && innerScroller(e.target, el, e)) return;          // a list inside the canvas scrolls itself
      e.preventDefault();
      if (zoom && !(wheel === "zoom" && e.shiftKey && !e.ctrlKey)) {
        apply(zoomAt(v, wheelFactor(e), e.clientX - r.left, e.clientY - r.top));
        return;
      }
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? r.height : 1;   // lines / pages -> pixels
      let dx = (e.deltaX || 0) * unit;
      let dy = (e.deltaY || 0) * unit;
      if (e.shiftKey && !dx) { dx = dy; dy = 0; }
      const lay = layer.current;
      const h = lay ? (lay.scrollHeight || lay.offsetHeight) * v.k : 0;
      const w = lay ? (lay.scrollWidth || lay.offsetWidth) * v.k : 0;
      const clamp = (val, size, view) => Math.min(Math.max(val, Math.min(0, view - size) - 80), 80);
      apply({ ...v, x: clamp(v.x - dx, w, r.width), y: clamp(v.y - dy, h, r.height) });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [apply, wheel]);

  const local = (e) => {
    const r = box.current.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };
  const onPointerDown = (e) => {
    if (e.button !== undefined && e.button !== 0 && e.pointerType === "mouse") return;
    if (isField(e.target) || (e.target.closest && e.target.closest(".zc-toolbar"))) return;
    ptrs.current.set(e.pointerId, local(e));
    suppressClick.current = false;
    if (ptrs.current.size === 1) drag.current = { start: local(e), view: viewRef.current, moved: false, id: e.pointerId };
    else drag.current = { pinch: [...ptrs.current.values()], view: viewRef.current, moved: true };
  };
  const onPointerMove = (e) => {
    if (!ptrs.current.has(e.pointerId) || !drag.current) return;
    ptrs.current.set(e.pointerId, local(e));
    const d = drag.current;
    if (d.pinch && ptrs.current.size >= 2) {
      const [a1, b1] = [...ptrs.current.values()];
      const [a0, b0] = d.pinch;
      apply(pinch(d.view, a0, b0, a1, b1));
      suppressClick.current = true;
      return;
    }
    const p = local(e);
    const dx = p.x - d.start.x;
    const dy = p.y - d.start.y;
    if (!d.moved && Math.hypot(dx, dy) < DRAG_PX) return;
    if (!d.moved) {
      d.moved = true;
      try { box.current.setPointerCapture(e.pointerId); } catch { /* not supported */ }
    }
    suppressClick.current = true;
    apply({ ...d.view, x: d.view.x + dx, y: d.view.y + dy });
  };
  const onPointerUp = (e) => {
    ptrs.current.delete(e.pointerId);
    try { box.current.releasePointerCapture(e.pointerId); } catch { /* not captured */ }
    if (ptrs.current.size === 0) drag.current = null;
    else if (ptrs.current.size === 1) {
      const [id, p] = [...ptrs.current.entries()][0];
      drag.current = { start: p, view: viewRef.current, moved: true, id };
    }
  };
  // a drag must not also click the icon / node it started on
  const onClickCapture = (e) => {
    if (suppressClick.current) { e.stopPropagation(); e.preventDefault(); suppressClick.current = false; }
  };
  const onKeyDown = (e) => {
    if (isField(e.target) || e.altKey || e.metaKey || e.ctrlKey) return;
    const v = viewRef.current;
    const step = 60;
    const map = {
      "+": () => zoomBy(1.25), "=": () => zoomBy(1.25), "-": () => zoomBy(0.8), _: () => zoomBy(0.8), 0: reset, f: fit, F: fit,
      ArrowLeft: () => apply({ ...v, x: v.x + step }), ArrowRight: () => apply({ ...v, x: v.x - step }),
      ArrowUp: () => apply({ ...v, y: v.y + step }), ArrowDown: () => apply({ ...v, y: v.y - step }),
    };
    if (e.target !== box.current && e.key.startsWith("Arrow")) return;   // arrows inside a focused button stay with it
    const fn = map[e.key];
    if (fn) { e.preventDefault(); fn(); }
  };

  const g = gridSpacing(view.k);
  const style = grid ? {
    backgroundSize: `${g.size}px ${g.size}px, ${g.size / 4}px ${g.size / 4}px`,
    backgroundPosition: `${view.x}px ${view.y}px, ${view.x}px ${view.y}px`,
  } : undefined;
  return (
    <div ref={box} className={`zc ${grid ? "zc-grid" : ""} ${className}`} style={style} tabIndex={0} role="group"
      aria-label={wheel === "zoom" ? `${label} — drag to pan, wheel or pinch to zoom, + − 0 F keys`
        : `${label} — wheel or drag to move, Ctrl + wheel or pinch to zoom, + − 0 F keys`} aria-roledescription="zoomable canvas"
      onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={onPointerUp} onPointerCancel={onPointerUp}
      onClickCapture={onClickCapture} onKeyDown={onKeyDown} data-zoom={view.k.toFixed(4)}>
      <div ref={layer} className="zc-layer" style={{ width: contentWidth, transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})`, ...contentStyle }}>
        {children}
      </div>
      {toolbar && (
        <div className="zc-toolbar" role="toolbar" aria-label={`${label} zoom`}>
          <button type="button" onClick={() => zoomBy(0.8)} aria-label="Zoom out" title="Zoom out (−)"><LuMinus aria-hidden="true" /></button>
          <button type="button" className="zc-pct" onClick={reset} title="Back to 100 % (0)" aria-label={`Zoom ${pct(view.k)} — back to 100 %`}>{pct(view.k)}</button>
          <button type="button" onClick={() => zoomBy(1.25)} aria-label="Zoom in" title="Zoom in (+)"><LuPlus aria-hidden="true" /></button>
          <button type="button" onClick={fit} aria-label="Fit to screen" title="Fit (F)"><LuScan aria-hidden="true" /></button>
          {toolbarExtra}
        </div>
      )}
    </div>
  );
});

export default ZoomCanvas;
