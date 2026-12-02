/**
 * The start menu: every app, in the sidebar's sections and groups, with a
 * search box. Each row launches its app; the pin toggles whether the app sits
 * on the taskbar permanently, the eye whether its icon shows on the wallpaper.
 */
import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuSearch, LuPin, LuPinOff, LuEye, LuEyeOff, LuExternalLink, LuPanelsTopLeft, LuPaintbrush } from "react-icons/lu";

import { searchApps } from "./catalogue";

function AppRow({ app, running, pinned, shown, onLaunch, onPin, onShow }) {
  const Icon = app.icon;
  return (
    <li className={`dsk-sm-row ${running ? "running" : ""}`}>
      <button type="button" className="dsk-sm-launch" onClick={() => onLaunch(app)}
        aria-label={`Open ${app.label}`}
        title={app.embeddable ? `Open ${app.label}` : `${app.label} opens in the console`}>
        <span className="dsk-sm-glyph" style={{ "--tone": app.tone }}><Icon aria-hidden="true" /></span>
        <span className="dsk-sm-text">
          <span className="dsk-sm-label">{app.label}</span>
          {app.groupLabel && <span className="dsk-sm-sub">{app.groupLabel}</span>}
        </span>
        {!app.embeddable && <LuExternalLink className="dsk-sm-ext" aria-hidden="true" />}
        {running && <i className="dsk-sm-dot" aria-hidden="true" />}
      </button>
      <button type="button" className={`dsk-sm-tog ${pinned ? "on" : ""}`} onClick={() => onPin(app.id)}
        aria-pressed={pinned} title={pinned ? "Unpin from taskbar" : "Pin to taskbar"}
        aria-label={`${pinned ? "Unpin" : "Pin"} ${app.label}`}>
        {pinned ? <LuPin aria-hidden="true" /> : <LuPinOff aria-hidden="true" />}
      </button>
      <button type="button" className={`dsk-sm-tog ${shown ? "on" : ""}`} onClick={() => onShow(app.id)}
        aria-pressed={shown} title={shown ? "Hide from desktop" : "Show on desktop"}
        aria-label={`${shown ? "Hide" : "Show"} ${app.label} on desktop`}>
        {shown ? <LuEye aria-hidden="true" /> : <LuEyeOff aria-hidden="true" />}
      </button>
    </li>
  );
}

export default function StartMenu({ catalogue, running, pinned, icons, onLaunch, onPin, onShow, onClose, onPersonalize, onConsole }) {
  const [q, setQ] = useState("");
  const input = useRef(null);
  useEffect(() => { input.current?.focus(); }, []);

  const hits = useMemo(() => (q.trim() ? searchApps(catalogue, q) : null), [catalogue, q]);
  const rowProps = (app) => ({
    app, running: running.includes(app.id), pinned: pinned.includes(app.id), shown: icons.includes(app.id),
    onLaunch: (a) => { onLaunch(a); onClose(); }, onPin, onShow,
  });

  return (
    <div className="dsk-sm" role="dialog" aria-label="Start menu"
      onKeyDown={(e) => {
        if (e.key === "Escape") { e.stopPropagation(); onClose(); }
        if (e.key === "Enter" && hits && hits.length && e.target === input.current) { onLaunch(hits[0]); onClose(); }
      }}>
      <label className="dsk-sm-search">
        <LuSearch aria-hidden="true" />
        <input ref={input} type="search" value={q} onChange={(e) => setQ(e.target.value)}
          placeholder="Search apps…" aria-label="Search apps" />
      </label>

      <div className="dsk-sm-body">
        {hits ? (
          <section className="dsk-sm-section">
            <h3>{hits.length ? `${hits.length} result${hits.length === 1 ? "" : "s"}` : "No app matches"}</h3>
            <ul>{hits.map((a) => <AppRow key={a.id} {...rowProps(a)} />)}</ul>
          </section>
        ) : catalogue.sections.map((s) => (
          <section className="dsk-sm-section" key={s.title}>
            <h3>{s.title}</h3>
            <ul>
              {s.entries.map((e) => (e.group ? (
                <li key={e.id} className="dsk-sm-group">
                  <span className="dsk-sm-group-title">{React.createElement(e.icon, { "aria-hidden": true })} {e.label}</span>
                  <ul>{e.apps.map((a) => <AppRow key={a.id} {...rowProps(a)} />)}</ul>
                </li>
              ) : <AppRow key={e.id} {...rowProps(e)} />))}
            </ul>
          </section>
        ))}
      </div>

      <footer className="dsk-sm-foot">
        <button type="button" onClick={() => { onPersonalize(); onClose(); }}>
          <LuPaintbrush aria-hidden="true" /> Personalize
        </button>
        <button type="button" onClick={onConsole}>
          <LuPanelsTopLeft aria-hidden="true" /> Classic console
        </button>
      </footer>
    </div>
  );
}
