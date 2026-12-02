/**
 * Flame graph (icicle: callers on top, callees below) for APM code-level profiling (v9.6.2).
 *
 *   <FlameGraph tree={{name, value, self, children}} search="" onPick={(name) => …} />
 *
 * Width = share of thread time. Click a frame to zoom into it (its callers stay as full-width
 * rows above), "Reset zoom" goes back. `search` highlights the frames whose name contains the
 * text and reports how much of the time they cover. Frames narrower than a pixel are not drawn.
 */
import React, { useMemo, useState } from "react";
import { LuZoomOut } from "react-icons/lu";

export const fmtDur = (ms) => {
  if (ms == null) return "—";
  const v = Number(ms);
  if (v === 0) return "0 ms";
  if (v < 1) return `${v.toFixed(2)} ms`;
  if (v < 1000) return `${Math.round(v)} ms`;
  const s = v / 1000;
  if (s < 60) return `${s.toFixed(s < 10 ? 2 : 1)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s - m * 60)} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
};
export const pct = (a, b, d = 1) => (b ? `${((100 * a) / b).toFixed(d)}%` : "—");

const ROW = 20;
const MAX_DEPTH = 70;
const MIN_W = 0.0012;          // of the full width

/** a stable colour class per package / file, so the same code has the same colour everywhere */
export function colorClass(name) {
  const m = /\(([^)]+)\)$/.exec(name);
  let group = m ? m[1] : name.includes(".") ? name.slice(0, name.lastIndexOf(".")) : name;
  if (name.startsWith("[") || name.startsWith("(")) group = "special";
  let h = 0;
  for (let i = 0; i < group.length; i += 1) h = (h * 31 + group.charCodeAt(i)) % 9973;
  return `pf-c${h % 6}`;
}

/** node at a path of child indexes (null when the tree changed under the zoom) */
function nodeAt(tree, path) {
  let n = tree;
  for (const i of path) {
    n = n?.children?.[i];
    if (!n) return null;
  }
  return n;
}

/** time covered by frames matching the search (a match inside a match is not counted twice) */
export function matchedTime(node, q) {
  if (!q) return 0;
  if (node.name.toLowerCase().includes(q)) return node.value;
  return (node.children || []).reduce((a, c) => a + matchedTime(c, q), 0);
}

export default function FlameGraph({ tree, search = "", onPick }) {
  const [path, setPath] = useState([]);
  const q = search.trim().toLowerCase();
  const focus = useMemo(() => nodeAt(tree, path) || tree, [tree, path]);
  const total = tree?.value || 0;

  const { boxes, depth, hidden } = useMemo(() => {
    const out = [];
    let maxDepth = 0;
    let cut = false;
    if (!tree || !total) return { boxes: out, depth: 0, hidden: false };
    // the callers of the zoomed frame: one full-width row each
    let n = tree;
    const anc = [];
    for (let i = 0; i < path.length; i += 1) {
      const c = n.children?.[path[i]];
      if (!c) break;
      anc.push({ node: c, path: path.slice(0, i + 1) });
      n = c;
    }
    anc.slice(0, -1).forEach((a, d) => out.push({ node: a.node, x: 0, w: 1, d, path: a.path, anc: true }));
    const base = Math.max(0, anc.length - 1);
    const root = anc.length ? anc[anc.length - 1] : null;
    const walk = (node, x, w, d, p) => {
      if (d - base > MAX_DEPTH) { cut = true; return; }
      out.push({ node, x, w, d, path: p });
      if (d > maxDepth) maxDepth = d;
      let cx = x;
      (node.children || []).forEach((c, i) => {
        const cw = node.value ? (w * c.value) / node.value : 0;
        if (cw >= MIN_W) walk(c, cx, cw, d + 1, [...p, i]);
        cx += cw;
      });
    };
    if (root) walk(root.node, 0, 1, base, root.path);
    else {
      let cx = 0;
      (tree.children || []).forEach((c, i) => {
        const cw = c.value / total;
        if (cw >= MIN_W) walk(c, cx, cw, 0, [i]);
        cx += cw;
      });
    }
    return { boxes: out, depth: maxDepth + 1, hidden: cut };
  }, [tree, total, path]);

  if (!tree || !total) return <div className="cs-empty">No samples in this profile.</div>;
  const hit = q ? matchedTime(focus === tree ? tree : focus, q) : 0;
  const scope = focus.value || total;

  return (
    <div className="pf-flame-wrap">
      <div className="pf-flame-bar">
        {path.length > 0 ? (
          <>
            <button type="button" className="cs-btn" onClick={() => setPath([])}><LuZoomOut aria-hidden="true" /> Reset zoom</button>
            <span className="cs-sub">Zoomed into <strong>{focus.name}</strong> — {fmtDur(focus.value)}, {pct(focus.value, total)} of the profile</span>
          </>
        ) : <span className="cs-sub">Callers on top, callees below; width = share of thread time. Click a frame to zoom.</span>}
        {q && <span className="pf-match" role="status">“{search.trim()}”: {pct(hit, scope)} of {path.length ? "this frame" : "the profile"} ({fmtDur(hit)})</span>}
      </div>
      <div className="pf-flame" style={{ height: depth * ROW }} role="group" aria-label="Flame graph">
        {boxes.map((b) => {
          const match = q && b.node.name.toLowerCase().includes(q);
          const label = `${b.node.name} — ${fmtDur(b.node.value)} (${pct(b.node.value, total)}), self ${fmtDur(b.node.self)}`;
          return (
            <button type="button" key={b.path.join(".")} className={`pf-box ${colorClass(b.node.name)} ${b.anc ? "pf-anc" : ""} ${q ? (match ? "pf-hit" : "pf-dim") : ""}`}
              style={{ left: `${b.x * 100}%`, width: `${b.w * 100}%`, top: b.d * ROW }} title={label} aria-label={label}
              onClick={() => { setPath(b.path); onPick?.(b.node.name); }}>
              {b.w > 0.025 ? b.node.name : ""}
            </button>
          );
        })}
      </div>
      {hidden && <div className="cs-sub">Frames deeper than {MAX_DEPTH} levels are not drawn; zoom into a frame to see below it.</div>}
    </div>
  );
}
