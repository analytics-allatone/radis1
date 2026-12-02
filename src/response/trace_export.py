"""
response/trace_export.py — a saved trace (response_traces) as PDF, CSV, JSON or HTML (v9.3).

Every format carries the same sections, built once by `sections()`:

    summary    key / value facts (entity, agent, who traced it and when, live or why not, counts)
    tree       process tree: parents, the traced process, children (live snapshot, else stored)
    network    one row per remote address (hits, bytes, denied, ports, processes, country, block)
    files      file events (when, action, path, user, size, sha256, agent)
    processes  for an address trace: the processes on agents that talked to it
    timeline   every event, newest first

CSV is a ZIP of one CSV per section (`summary.csv`, `tree.csv`, `network.csv`, `files.csv`,
`processes.csv` for address traces, `timeline.csv`) — each section keeps its own columns, which
a single CSV with a section column cannot do without mostly empty cells. The PDF uses the same
reportlab stack as the compliance / identity reports; it lists at most PDF_TIMELINE_ROWS
timeline events and says so when it cut (the CSV / JSON exports carry everything).
"""
from __future__ import annotations

import csv
import html
import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Optional
from xml.sax.saxutils import escape

PDF_TIMELINE_ROWS = 1500
FORMATS = ("pdf", "csv", "json", "html")


def _s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return ", ".join(_s(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, default=str, ensure_ascii=False)
    return str(v)


TIME_FIELDS = {"ts", "first_seen", "last_seen", "Traced at", "First seen", "Last seen"}


def _when(v) -> str:
    """ISO timestamp -> '2026-11-06 09:08:07 UTC' for people (PDF / HTML); anything else unchanged."""
    if not isinstance(v, str) or len(v) < 19 or v[4] != "-" or v[10] != "T":
        return _s(v)
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return v
    if d.tzinfo is not None:
        d = d.astimezone(timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S UTC")


def _bytes(n) -> str:
    try:
        v = float(n or 0)
    except (TypeError, ValueError):
        return ""
    for u in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or u == "TB":
            return f"{v:.0f} {u}" if u == "B" or v >= 100 else f"{v:.1f} {u}"
        v /= 1024
    return ""


def entity_of(t: dict) -> str:
    if t.get("kind") == "ip":
        return t.get("ip") or (t.get("header") or {}).get("ip") or "address"
    h = t.get("header") or {}
    name = h.get("process_name") or t.get("process_name") or (f"pid {t.get('pid')}" if t.get("pid") else "process")
    return name


def file_name(t: dict, ext: str) -> str:
    ent = "".join(c if c.isalnum() or c in ".-" else "_" for c in entity_of(t))[:60]
    return f"trace-{t.get('id') or 'new'}-{ent}.{ext}"


def _tree_rows(t: dict) -> list[dict]:
    snap = t.get("snapshot") or {}
    inst = next((i for i in (snap.get("instances") or []) if not i.get("error")), None)
    rows: list[dict] = []
    if inst:
        parents = list(reversed((inst.get("tree") or {}).get("parents") or []))
        for depth, p in enumerate(parents):
            rows.append({"role": "parent", "depth": depth, "pid": p.get("pid"), "name": p.get("name"), "user": p.get("user"),
                         "path": p.get("path"), "source": "live"})
        rows.append({"role": "traced", "depth": len(parents), "pid": inst.get("pid"), "name": inst.get("name"),
                     "user": inst.get("user"), "path": inst.get("path"), "source": "live"})

        def kids(children, depth):
            for c in children or []:
                rows.append({"role": "child", "depth": depth, "pid": c.get("pid"), "name": c.get("name"), "user": c.get("user"),
                             "path": c.get("path"), "source": "live"})
                kids(c.get("children"), depth + 1)
        kids((inst.get("tree") or {}).get("children"), len(parents) + 1)
        return rows
    st = t.get("stored_tree") or {}
    h = t.get("header") or {}
    for p in st.get("parents") or []:
        rows.append({"role": "parent", "depth": 0, "pid": p.get("pid"), "name": p.get("name"), "user": None, "path": None,
                     "source": "stored"})
    if t.get("kind") != "ip" and (st.get("parents") or st.get("children") or h.get("pids")):
        rows.append({"role": "traced", "depth": 1, "pid": ", ".join(str(x) for x in h.get("pids") or []) or t.get("pid"),
                     "name": h.get("process_name"), "user": ", ".join(h.get("users") or []), "path": (h.get("paths") or [None])[0],
                     "source": "stored"})
    for c in st.get("children") or []:
        rows.append({"role": "child", "depth": 2, "pid": c.get("pid"), "name": c.get("name"), "user": c.get("user"),
                     "path": c.get("path"), "source": "stored"})
    return rows


def sections(t: dict) -> dict:
    """The export content of a trace (trace_json shape) as {section: (columns, rows)} + summary."""
    h = t.get("header") or {}
    is_ip = t.get("kind") == "ip"
    counts = t.get("counts") or {}
    summary = [
        ("Trace", f"#{t.get('id')}" if t.get("id") else "not saved"),
        ("Kind", "address" if is_ip else "process"),
        ("Entity", entity_of(t)),
    ]
    if is_ip:
        summary += [("Location", ", ".join(x for x in (h.get("city"), h.get("country")) if x) or "unknown"),
                    ("Agents that talked to it", ", ".join(h.get("agents") or []) or "none"),
                    ("Blocked", (f"{h['blocked'].get('direction')} on {h['blocked'].get('scope_label')} ({h['blocked'].get('entry')})"
                                 if h.get("blocked") else "no"))]
    else:
        summary += [("Agent", t.get("agent_name") or h.get("agent_name") or ""),
                    ("PID", h.get("live_pid") or t.get("pid") or ", ".join(str(x) for x in h.get("pids") or [])),
                    ("User", h.get("live_user") or ", ".join(h.get("users") or [])),
                    ("Path", h.get("live_path") or ", ".join(h.get("paths") or [])),
                    ("SHA-256", h.get("live_sha256") or ", ".join(h.get("sha256") or [])),
                    ("Command line", h.get("live_cmdline") or h.get("cmdline") or "")]
    summary += [
        ("Traced by", t.get("created_by") or ""),
        ("Traced at", t.get("created_at") or ""),
        ("History window", f"{t.get('hours')} h" if t.get("hours") else ""),
        ("Live snapshot", "yes" if t.get("live") else f"no — {t.get('live_error') or 'history only'}"),
        ("First seen", h.get("first_seen") or ""), ("Last seen", h.get("last_seen") or ""),
        ("Events", str(len(t.get("timeline") or []))),
        ("Events by type", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"),
        ("Remote addresses", str(len(t.get("network") or []))), ("File events", str(len(t.get("files") or []))),
    ]
    tree_cols = ["role", "depth", "pid", "name", "user", "path", "source"]
    net_cols = ["ip", "country", "city", "hits", "bytes_out", "bytes_in", "denied", "ports", "processes", "agents", "directions",
                "dns_names", "first_seen", "last_seen", "blocked"]
    net_rows = [{**{k: n.get(k) for k in net_cols},
                 "blocked": (f"{n['blocked'].get('direction')} ({n['blocked'].get('entry')}, {n['blocked'].get('scope_label')})"
                             if n.get("blocked") else "")} for n in t.get("network") or []]
    file_cols = ["ts", "action", "path", "old_path", "user", "size", "sha256", "agent_name", "note"]
    file_rows = [{k: f.get(k) for k in file_cols} for f in t.get("files") or []]
    proc_cols = ["agent_name", "process_name", "process_executable", "pid", "user", "events", "denied", "first_seen", "last_seen"]
    proc_rows = [{k: p.get(k) for k in proc_cols} for p in t.get("processes") or []]
    tl_cols = ["ts", "type", "title", "agent_name", "user", "pid", "process_name", "path", "remote_ip", "remote_port",
               "direction", "action", "live", "detail"]
    known = set(tl_cols) | {"cmdline", "note"}
    tl_rows = []
    for e in t.get("timeline") or []:
        extra = {k: v for k, v in e.items() if k not in known and v not in (None, "", [], {})}
        tl_rows.append({**{k: e.get(k) for k in tl_cols if k != "detail"},
                        "detail": "; ".join(x for x in [e.get("cmdline"), e.get("note"),
                                                         json.dumps(extra, default=str, ensure_ascii=False) if extra else None] if x)})
    out = {"summary": (["field", "value"], [{"field": a, "value": b} for a, b in summary]),
           "tree": (tree_cols, _tree_rows(t)),
           "network": (net_cols, net_rows),
           "files": (file_cols, file_rows)}
    if is_ip:
        out["processes"] = (proc_cols, proc_rows)
    out["timeline"] = (tl_cols, tl_rows)
    return out


# ── CSV (zip of one file per section) ────────────────────────────────────
def build_csv_zip(t: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, (cols, rows) in sections(t).items():
            s = io.StringIO()
            w = csv.writer(s)
            w.writerow(cols)
            for r in rows:
                w.writerow([_s(r.get(c)) for c in cols])
            # BOM so Excel opens UTF-8 (paths, user names) correctly
            z.writestr(f"{name}.csv", "﻿" + s.getvalue())
    return buf.getvalue()


def build_json(t: dict) -> bytes:
    return json.dumps(t, indent=2, default=str, ensure_ascii=False).encode("utf-8")


# ── HTML (one self-contained page) ───────────────────────────────────────
def build_html(t: dict) -> bytes:
    title = f"Trace of {entity_of(t)}" + (f" on {t.get('agent_name')}" if t.get("agent_name") else "")
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(title)}</title>",
             "<style>body{font:13px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#1f2328;margin:24px}"
             "h1{font-size:20px;color:#0C447C}h2{font-size:15px;color:#0C447C;margin-top:22px}"
             "table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid #d3d1c7;padding:3px 6px;"
             "text-align:left;vertical-align:top;font-size:12px}th{background:#0C447C;color:#fff}"
             "tr:nth-child(even) td{background:#f5f7fa}code{font-family:ui-monospace,Consolas,monospace}</style></head><body>",
             f"<h1>{html.escape(title)}</h1><p>RADIS trace export, generated "
             f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC.</p>"]
    for name, (cols, rows) in sections(t).items():
        parts.append(f"<h2>{html.escape(name.title())} ({len(rows)})</h2>")
        if not rows:
            parts.append("<p>None.</p>")
            continue
        parts.append("<table><thead><tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in cols) + "</tr></thead><tbody>")
        for r in rows:
            parts.append("<tr>" + "".join(f"<td>{html.escape(_when(r.get(c)) if c in TIME_FIELDS or r.get('field') in TIME_FIELDS else _s(r.get(c)))}</td>"
                                          for c in cols) + "</tr>")
        parts.append("</tbody></table>")
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")


# ── PDF ──────────────────────────────────────────────────────────────────
def build_pdf(t: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    NAVY, SLATE, MUTED, LINE = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7"))
    RED = colors.HexColor("#A32D2D")
    ss = getSampleStyleSheet()
    st = {"title": ParagraphStyle("t", parent=ss["Title"], fontSize=18, textColor=NAVY, leading=22, alignment=0),
          "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9, textColor=MUTED, leading=12),
          "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, textColor=NAVY, spaceBefore=10, spaceAfter=4),
          "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=8.6, textColor=SLATE, leading=11.5, spaceAfter=3),
          "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7, textColor=SLATE, leading=8.8, wordWrap="CJK"),
          "cellh": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7, textColor=colors.white, leading=8.8)}
    sec = sections(t)
    title = f"Trace of {entity_of(t)}" + (f" on {t.get('agent_name')}" if t.get("agent_name") else "")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")

    def C(v, col=None, limit=400):
        txt = escape(_s(v)[:limit])
        return Paragraph(f'<font color="{col.hexval()}">{txt}</font>' if col else txt, st["cell"])

    def table(head, rows, widths):
        data = [[Paragraph(f"<b>{escape(h)}</b>", st["cellh"]) for h in head]] + rows
        tb = Table(data, colWidths=widths, repeatRows=1)
        tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("GRID", (0, 0), (-1, -1), 0.3, LINE),
                                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
                                ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
        return tb

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(14 * mm, 8 * mm, f"RADIS - {title[:110]} - generated {generated} UTC")
        canvas.drawRightString(283 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    W = 269 * mm
    el = [Paragraph(escape(title), st["title"]),
          Paragraph(escape(f"Generated {generated} UTC from trace #{t.get('id')} (traced {_when(t.get('created_at')) or '?'} by "
                           f"{t.get('created_by') or '?'})."), st["sub"]), Spacer(1, 6)]

    el.append(Paragraph("Summary", st["h2"]))
    el.append(table(["Field", "Value"], [[C(r["field"]), C(_when(r["value"]) if r["field"] in TIME_FIELDS else r["value"], limit=1200)]
                                         for r in sec["summary"][1]], [48 * mm, W - 48 * mm]))

    tree = sec["tree"][1]
    el.append(Paragraph(f"Process tree ({len(tree)})", st["h2"]))
    if tree:
        el.append(table(["Role", "PID", "Name", "User", "Path", "Source"],
                        [[C(("    " * int(r["depth"] or 0)) + r["role"]), C(r["pid"]), C(r["name"]), C(r["user"]), C(r["path"]), C(r["source"])]
                         for r in tree], [30 * mm, 22 * mm, 40 * mm, 34 * mm, W - 146 * mm, 20 * mm]))
    else:
        el.append(Paragraph("No process tree (an address trace, or no parent / child recorded).", st["body"]))

    net = sec["network"][1]
    el.append(Paragraph(f"Network ({len(net)} remote addresses)", st["h2"]))
    if net:
        el.append(table(["Remote IP", "Location", "Hits", "Out / in", "Denied", "Ports", "Processes @ agents", "Last seen", "Blocked"],
                        [[C(n["ip"]), C(", ".join(x for x in (n.get("city"), n.get("country")) if x) or "-"), C(n["hits"]),
                          C(f"{_bytes(n.get('bytes_out'))} / {_bytes(n.get('bytes_in'))}"),
                          C(n["denied"], RED if n.get("denied") else None), C(n["ports"]),
                          C(f"{_s(n.get('processes'))} @ {_s(n.get('agents'))}"), C(_when(n.get("last_seen"))),
                          C(n.get("blocked") or "-", RED if n.get("blocked") else None)] for n in net[:800]],
                        [30 * mm, 28 * mm, 14 * mm, 28 * mm, 14 * mm, 28 * mm, W - 214 * mm, 34 * mm, 38 * mm]))
    else:
        el.append(Paragraph("No remote address in the window.", st["body"]))

    files = sec["files"][1]
    el.append(Paragraph(f"Files ({len(files)})", st["h2"]))
    if files:
        el.append(table(["When", "Action", "Path", "User", "Size", "SHA-256", "Agent"],
                        [[C(_when(f.get("ts"))), C(f.get("action")), C(f.get("path")), C(f.get("user")), C(_bytes(f.get("size")) if f.get("size") is not None else ""),
                          C((f.get("sha256") or "")[:16]), C(f.get("agent_name"))] for f in files[:800]],
                        [34 * mm, 18 * mm, W - 166 * mm, 26 * mm, 16 * mm, 32 * mm, 40 * mm]))
    else:
        el.append(Paragraph("No file events in the window.", st["body"]))

    if "processes" in sec:
        procs = sec["processes"][1]
        el.append(Paragraph(f"Processes that talked to it ({len(procs)})", st["h2"]))
        if procs:
            el.append(table(["Agent", "Process", "Executable", "PID", "User", "Events", "Denied", "Last seen"],
                            [[C(p["agent_name"]), C(p["process_name"]), C(p["process_executable"]), C(p["pid"]), C(p["user"]),
                              C(p["events"]), C(p["denied"]), C(_when(p["last_seen"]))] for p in procs],
                            [34 * mm, 32 * mm, W - 184 * mm, 16 * mm, 26 * mm, 16 * mm, 16 * mm, 34 * mm]))

    tl = sec["timeline"][1]
    el.append(Paragraph(f"Timeline ({len(tl)} events)", st["h2"]))
    if len(tl) > PDF_TIMELINE_ROWS:
        el.append(Paragraph(f"The first {PDF_TIMELINE_ROWS} of {len(tl)} events (newest first). The CSV and JSON exports "
                            f"carry all of them.", st["body"]))
    if tl:
        el.append(table(["When", "Type", "Event", "Agent", "User", "PID", "Detail"],
                        [[C(_when(e.get("ts"))), C(e.get("type")), C(e.get("title")), C(e.get("agent_name")), C(e.get("user")), C(e.get("pid")),
                          C(e.get("detail"), limit=300)] for e in tl[:PDF_TIMELINE_ROWS]],
                        [34 * mm, 16 * mm, 80 * mm, 30 * mm, 22 * mm, 14 * mm, W - 196 * mm]))
    else:
        el.append(Paragraph("No events.", st["body"]))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm, topMargin=12 * mm,
                            bottomMargin=14 * mm, title=title, author="RADIS")
    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def render(t: dict, fmt: str) -> tuple[bytes, str, str]:
    """(content, media type, file name) for one format. Raises ValueError for an unknown format."""
    fmt = (fmt or "").lower()
    if fmt == "pdf":
        return build_pdf(t), "application/pdf", file_name(t, "pdf")
    if fmt == "csv":
        return build_csv_zip(t), "application/zip", file_name(t, "csv.zip")
    if fmt == "json":
        return build_json(t), "application/json", file_name(t, "json")
    if fmt == "html":
        return build_html(t), "text/html; charset=utf-8", file_name(t, "html")
    raise ValueError(f"format must be one of {', '.join(FORMATS)}")


def media_type(fmt: str) -> Optional[str]:
    return {"pdf": "application/pdf", "csv": "application/zip", "json": "application/json", "html": "text/html"}.get(fmt)
