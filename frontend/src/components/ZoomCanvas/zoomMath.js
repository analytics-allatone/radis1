/*
 * zoomMath (v9.5) — the arithmetic of <ZoomCanvas>: a view is {x, y, k} (translate x / y in screen
 * pixels, then scale k), so a canvas point p appears on screen at (x + k·px, y + k·py).
 * Pure functions, unit-tested.
 */

/* "Infinite": the only bounds are where floating point and the browser's compositor stop being
   precise. 1/10 000 … 10 000 is far past anything a reader needs, in both directions. */
export const MIN_K = 1e-4;
export const MAX_K = 1e4;

export const clampK = (k, min = MIN_K, max = MAX_K) => Math.min(max, Math.max(min, Number.isFinite(k) ? k : 1));

/** Zoom by `factor` keeping the screen point (px, py) fixed. */
export function zoomAt(view, factor, px, py, min = MIN_K, max = MAX_K) {
  const k = clampK(view.k * factor, min, max);
  const f = k / view.k;
  return { x: px - (px - view.x) * f, y: py - (py - view.y) * f, k };
}

/** The wheel delta (pixels, lines or pages) as a zoom factor; trackpad pinch arrives as ctrl+wheel. */
export function wheelFactor(e) {
  const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1;
  const d = (e.deltaY || 0) * unit;
  // a trackpad pinch arrives as ctrl + small deltas (faster); Ctrl / Cmd + a mouse wheel notch (about 100) stays gentle
  const speed = (e.ctrlKey || e.metaKey) && Math.abs(d) < 40 ? 0.01 : 0.0018;
  return Math.exp(-Math.max(-600, Math.min(600, d)) * speed);
}

/**
 * The background grid spacing on screen for scale k: base·k folded into [base, 2·base) by powers of
 * two, so the grid keeps a readable density at any zoom (the "infinite" grid). `level` is the power
 * of two used, for a second, finer grid.
 */
export function gridSpacing(k, base = 24) {
  const s = base * k;
  if (!(s > 0) || !Number.isFinite(s)) return { size: base, level: 0 };
  const level = Math.floor(Math.log2(s / base));
  return { size: s / 2 ** level, level };
}

/** A view that shows the box {x, y, w, h} (canvas units) centred in a viewport w×h with a margin. */
export function fitView(box, vw, vh, margin = 32, min = MIN_K, max = MAX_K) {
  if (!box || !(box.w > 0) || !(box.h > 0) || !(vw > 0) || !(vh > 0)) return { x: 0, y: 0, k: 1 };
  const k = clampK(Math.min((vw - 2 * margin) / box.w, (vh - 2 * margin) / box.h), min, max);
  return { x: (vw - box.w * k) / 2 - box.x * k, y: (vh - box.h * k) / 2 - box.y * k, k };
}

/** A two-finger gesture: the view after the fingers moved from (a0, b0) to (a1, b1). */
export function pinch(view, a0, b0, a1, b1, min = MIN_K, max = MAX_K) {
  const d0 = Math.hypot(b0.x - a0.x, b0.y - a0.y) || 1;
  const d1 = Math.hypot(b1.x - a1.x, b1.y - a1.y) || 1;
  const m0 = { x: (a0.x + b0.x) / 2, y: (a0.y + b0.y) / 2 };
  const m1 = { x: (a1.x + b1.x) / 2, y: (a1.y + b1.y) / 2 };
  const z = zoomAt(view, d1 / d0, m0.x, m0.y, min, max);
  return { ...z, x: z.x + (m1.x - m0.x), y: z.y + (m1.y - m0.y) };
}

export const pct = (k) => (k >= 100 ? `${Math.round(k)}×` : k >= 0.995 ? `${Math.round(k * 100)}%` : `${+(k * 100).toPrecision(2)}%`);
