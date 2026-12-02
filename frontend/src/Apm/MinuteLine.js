import React from "react";
import { CartesianGrid, Legend, Line, LineChart, ReferenceArea, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

/* v9.14 - a line chart with one point per minute (per `step` seconds for windows over a day).
   A click on a point - or a choice in the list under it, for the keyboard - calls onPick(index).
   points: [{t: ISO time, ...values}]; lines: [{key, name, color}]. */
const TIP = { background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12, color: "var(--text)" };
const at = (t) => new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
const hm = (t) => new Date(t).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });

/* v9.16.1: `mark` = [first index, last index] of the selected time, drawn as a band on the chart; `syncId` makes the charts
   of one page show the same moment when the pointer is on any of them; `domain` fixes the value axis (0..100 for percent). */
export default function MinuteLine({ title, points, lines, step = 60, onPick, format = (v) => String(v), height = 200, pickLabel = "see the requests of that minute", empty = "Nothing in this window.",
  mark = null, syncId, domain }) {
  const data = (points || []).map((p, i) => ({ ...p, i, x: hm(p.t) }));
  const m0 = mark && data[mark[0]] ? mark[0] : null;
  const m1 = m0 !== null && data[mark[1]] ? mark[1] : m0;
  const every = step === 60 ? "one point per minute" : `one point per ${Math.round(step / 60)} minutes`;
  return (
    <figure className="apm-ml">
      <figcaption className="cs-sub">{title} - {every}{onPick ? `; click a point to ${pickLabel}` : ""}</figcaption>
      {data.length === 0 ? <div className="cs-empty">{empty}</div> : (
        <ResponsiveContainer width="100%" height={height}>
          <LineChart data={data} syncId={syncId} margin={{ top: 8, right: 12, bottom: 0, left: 0 }} style={onPick ? { cursor: "pointer" } : undefined}
            onClick={(e) => { const i = e?.activePayload?.[0]?.payload?.i ?? e?.activeTooltipIndex; if (onPick && i != null) onPick(Number(i)); }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="i" type="category" tickFormatter={(i) => (data[i] ? data[i].x : "")} tick={{ fontSize: 11, fill: "var(--muted)" }} interval="preserveStartEnd" minTickGap={40} />
            <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={format} width={56} domain={domain} />
            {m0 !== null && m1 > m0 && <ReferenceArea x1={m0} x2={m1} fill="var(--accent)" fillOpacity={0.14} stroke="var(--accent)" strokeOpacity={0.5} />}
            {m0 !== null && m1 === m0 && <ReferenceLine x={m0} stroke="var(--accent)" strokeWidth={2} />}
            <Tooltip contentStyle={TIP} formatter={(v) => format(v)} labelFormatter={(_, pl) => (pl && pl[0] ? at(pl[0].payload.t) : "")} />
            {lines.length > 1 && <Legend wrapperStyle={{ fontSize: 12 }} />}
            {lines.map((l) => (
              <Line key={l.key} type="linear" dataKey={l.key} name={l.name} stroke={l.color} strokeWidth={1.6} dot={data.length <= 90 ? { r: 2 } : false}
                activeDot={{ r: 5 }} isAnimationActive={false} connectNulls={false} strokeDasharray={l.dash} />))}
          </LineChart>
        </ResponsiveContainer>)}
      {onPick && data.length > 0 && (
        <div className="apm-pointbar" role="group" aria-label={`${title}: open one point`}>
          <span className="cs-sub">Or pick the time:</span>
          <select aria-label={`${title}: time`} value="" onChange={(e) => { if (e.target.value !== "") onPick(Number(e.target.value)); }}>
            <option value="">time...</option>
            {data.map((p) => <option key={p.i} value={p.i}>{at(p.t)}{lines[0] && p[lines[0].key] != null ? ` - ${format(p[lines[0].key])}` : ""}</option>)}
          </select>
        </div>)}
    </figure>);
}
