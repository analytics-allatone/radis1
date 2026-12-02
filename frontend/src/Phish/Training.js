import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg } from "./bits";
import {
  assignTraining, createLesson, deleteLesson, errText, fmtWhen, lesson as loadLesson, REASON_LABEL, remindTraining, saveLesson,
  senders as loadSenders, TOPIC_LABEL, TRAIN_LABEL, training as loadTraining,
} from "./phishApi";

/* v9.24.0 - Training: who was given which lesson, who finished it, who is late - and the lesson library.
   A lesson is assigned by itself when a person clicks a simulation; it can also be assigned by hand. */
const PAGE = 50;
const CHIP = { open: "a", overdue: "critical", completed: "ok" };
const blankQ = () => ({ q: "", options: ["", ""], answer: 0, why: "" });
const blankLesson = () => ({ title: "", topic: "general", summary: "", minutes: 3, body_html: "", questions: [blankQ()] });

export default function Training({ canEdit }) {
  const [d, setD] = useState(null);
  const [f, setF] = useState({ status: "", q: "" });
  const [page, setPage] = useState(0);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(0);            // the assignment being reminded
  const [assign, setAssign] = useState(false);
  const [edit, setEdit] = useState(null);         // the lesson in the editor
  const [view, setView] = useState(null);         // the lesson being read
  const [ask, setAsk] = useState(null);           // the lesson about to be deleted

  const load = useCallback(() => {
    const params = { limit: PAGE, offset: page * PAGE };
    if (f.status) params.status = f.status;
    if (f.q.trim()) params.q = f.q.trim();
    return loadTraining(params).then(setD).catch((e) => setMsg({ err: errText(e) }));
  }, [f, page]);
  useEffect(() => { const t = setTimeout(load, 250); return () => clearTimeout(t); }, [load]);
  const set = (k, v) => { setF((x) => ({ ...x, [k]: v })); setPage(0); };

  const remind = (row) => {
    setBusy(row.id); setMsg(null);
    remindTraining(row.id).then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(0));
  };
  const openLesson = (l, editing) => loadLesson(l.id).then((x) => (editing ? setEdit(x) : setView(x))).catch((e) => setMsg({ err: errText(e) }));
  const remove = () => { const l = ask; setAsk(null); deleteLesson(l.id).then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => setMsg({ err: errText(e) })); };

  const s = d?.summary;
  const filtered = !!(f.status || f.q.trim());
  const pages = Math.max(1, Math.ceil((d?.total || 0) / PAGE));
  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Training</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={() => setAssign(true)}>＋ Assign a lesson</button>}</div>
      <p className="ph-lede cs-sub" style={{ margin: 0 }}>A person who clicks a simulation is given a short lesson with a few questions, on what they fell for.
        People who do not finish are reminded by e-mail. The settings for this are under Settings.</p>
      <Msg m={msg} />

      {s && (
        <div className="ph-kpis tight">
          <div className="ph-kpi"><div className="k">Lessons assigned</div><div className="v">{s.assigned}</div><div className="s">to {s.people} {s.people === 1 ? "person" : "people"}</div></div>
          <div className="ph-kpi"><div className="k">Completed</div><div className="v good">{s.completion_rate}%</div><div className="s">{s.completed} of {s.assigned}</div></div>
          <div className="ph-kpi"><div className="k">Open</div><div className="v">{s.open}</div><div className="s">still inside their time</div></div>
          <div className="ph-kpi"><div className="k">Overdue</div><div className={`v${s.overdue ? " bad" : ""}`}>{s.overdue}</div><div className="s">past the due date</div></div>
        </div>)}

      <div className="cs-card">
        <div className="ph-row"><h2>Assignments {d && <small style={{ color: "var(--muted)", fontWeight: 400 }}>{d.total} {filtered ? "match" : "in all"}</small>}</h2></div>
        <div className="ph-toolbar" style={{ margin: "10px 0 14px" }}>
          <input className="ph-input" type="search" aria-label="Search name or e-mail" placeholder="Search name or e-mail" value={f.q} onChange={(e) => set("q", e.target.value)} />
          <select className="ph-select" aria-label="Status" value={f.status} onChange={(e) => set("status", e.target.value)}>
            <option value="">Every status</option><option value="open">Open</option><option value="overdue">Overdue</option><option value="completed">Completed</option></select>
        </div>
        {d === null ? <div className="cs-sub" role="status">Loading…</div>
          : d.items.length === 0 ? <div className="cs-empty">{filtered ? "No assignment matches these filters." : "No lesson has been assigned yet. The first one is assigned when somebody clicks a simulation."}</div> : (
            <>
              <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 860 }}>
                <thead><tr><th>Person</th><th>Lesson</th><th>Why</th><th>Status</th><th>Assigned</th><th>Due</th><th className="num">Score</th><th className="num">Reminders</th>{canEdit && <th />}</tr></thead>
                <tbody>{d.items.map((t) => (
                  <tr key={t.id}>
                    <td><b>{t.name || t.email}</b>{t.name && <div className="cs-sub">{t.email}</div>}{t.department && <div className="cs-sub">{t.department}</div>}</td>
                    <td>{t.lesson}</td><td>{REASON_LABEL[t.reason] || t.reason}</td>
                    <td><span className={`ph-b ${CHIP[t.status] || "n"}`}>{TRAIN_LABEL[t.status] || t.status}</span>
                      {t.completed_at && <div className="cs-sub">{fmtWhen(t.completed_at)}</div>}</td>
                    <td>{fmtWhen(t.assigned_at)}</td><td>{fmtWhen(t.due_at)}</td>
                    <td className="num">{t.score === null || t.score === undefined ? "—" : `${t.score}%`}{t.attempts > 1 && <div className="cs-sub">{t.attempts} tries</div>}</td>
                    <td className="num">{t.reminders_sent}{t.last_reminder_error && <div className="ph-err-line" role="alert">Last one was not sent: {t.last_reminder_error}</div>}</td>
                    {canEdit && <td>{t.status !== "completed" && <button type="button" className="cs-btn ra-btn-sm" disabled={busy === t.id} onClick={() => remind(t)}>{busy === t.id ? "Sending…" : "Remind"}</button>}</td>}
                  </tr>))}</tbody>
              </table></div>
              {pages > 1 && <div className="ph-row" style={{ marginTop: 12 }}>
                <button type="button" className="cs-btn ra-btn-sm" disabled={page === 0} onClick={() => setPage(page - 1)}>‹ Previous</button>
                <span className="cs-sub">Page {page + 1} of {pages}</span>
                <button type="button" className="cs-btn ra-btn-sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next ›</button></div>}
            </>)}
      </div>

      <div className="cs-card">
        <div className="ph-row"><h2>Lesson library</h2>
          {canEdit && <button type="button" className="cs-btn ra-btn-sm ph-push" onClick={() => setEdit(blankLesson())}>＋ New lesson</button>}</div>
        <p className="cs-sub">A clicker gets the lesson for what they fell for. If you write your own lesson for a topic, it is used instead of the built-in one.</p>
        <div className="ph-list">{(d?.lessons || []).map((l) => (
          <div className="ph-lrow" key={l.id}>
            <div className="ic" aria-hidden="true">📘</div>
            <div className="meta"><h3>{l.title} <span className="ph-b a">{TOPIC_LABEL[l.topic] || l.topic}</span>{l.builtin ? <span className="ph-b n">Built in</span> : <span className="ph-b ok">Yours</span>}</h3>
              <p>{l.summary}</p><p>About {l.minutes} min · {l.questions_count} question{l.questions_count === 1 ? "" : "s"}, {l.needed} right to pass</p></div>
            <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
              <button type="button" className="cs-btn ra-btn-sm" onClick={() => openLesson(l, false)}>Read</button>
              {canEdit && !l.builtin && <button type="button" className="cs-btn ra-btn-sm" onClick={() => openLesson(l, true)}>Edit</button>}
              {canEdit && !l.builtin && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk(l)}>Delete</button>}
            </div>
          </div>))}</div>
      </div>

      {assign && <Assign lessons={d?.lessons || []} onClose={() => setAssign(false)} onDone={(m) => { setAssign(false); setMsg({ ok: m }); load(); }} />}
      {edit && <EditLesson l={edit} onClose={() => setEdit(null)} onSaved={(m) => { setEdit(null); setMsg({ ok: m }); load(); }} />}
      {view && (
        <Dialog title={view.title} onClose={() => setView(null)} wide>
          <p className="cs-sub">{view.summary}</p>
          {/* shown in a sandboxed frame: lesson HTML can never run script in the console */}
          <iframe className="ph-lesson" title="Lesson text" sandbox="" srcDoc={`<body style="font:14px/1.6 system-ui,sans-serif;margin:12px;color:#16233b;background:#fff">${view.body_html || ""}</body>`} />
          <h3 style={{ margin: "14px 0 6px", fontSize: 14 }}>Questions</h3>
          <ol className="ph-qlist">{(view.questions || []).map((q, i) => (
            <li key={i}><b>{q.q}</b>
              <ul>{q.options.map((o, j) => <li key={j} className={j === q.answer ? "right" : ""}>{o}{j === q.answer ? " ✓" : ""}</li>)}</ul>
              {q.why && <div className="cs-sub">{q.why}</div>}</li>))}</ol>
          <div className="ph-acts"><button type="button" className="cs-btn" onClick={() => setView(null)}>Close</button></div>
        </Dialog>)}
      {ask && (
        <Dialog title={`Delete “${ask.title}”?`} onClose={() => setAsk(null)}>
          <p>The lesson is removed from the library. Results of people who already finished it are kept.</p>
          <div className="ph-acts"><button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={remove}>Delete lesson</button></div>
        </Dialog>)}
    </div>
  );
}

function Assign({ lessons, onClose, onDone }) {
  const [email, setEmail] = useState("");
  const [lessonId, setLessonId] = useState(lessons[0]?.id || "");
  const [acct, setAcct] = useState("");
  const [accts, setAccts] = useState([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  useEffect(() => { loadSenders().then((d) => { setAccts(d.senders || []); if ((d.senders || []).length === 1) setAcct(d.senders[0].id); }).catch(() => {}); }, []);
  const save = () => {
    if (!email.trim()) { setErr("Enter the person's e-mail address."); return; }
    if (!lessonId) { setErr("Choose a lesson."); return; }
    setBusy(true); setErr(null);
    assignTraining({ email: email.trim(), lesson_id: Number(lessonId), account_id: acct ? Number(acct) : null })
      .then((r) => onDone(r.message)).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title="Assign a lesson" onClose={onClose}>
      <div className="ph-field"><label htmlFor="as-email">E-mail address</label>
        <input id="as-email" className="ph-input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="priya.sharma@yourcompany.com" autoFocus />
        <div className="hint">Only an address inside your verified domains.</div></div>
      <div className="ph-field"><label htmlFor="as-lesson">Lesson</label>
        <select id="as-lesson" className="ph-select" value={lessonId} onChange={(e) => setLessonId(e.target.value)}>
          {lessons.map((l) => <option key={l.id} value={l.id}>{l.title}</option>)}</select></div>
      <div className="ph-field"><label htmlFor="as-acct">Send reminders from</label>
        <select id="as-acct" className="ph-select" value={acct} onChange={(e) => setAcct(e.target.value)}>
          <option value="">No account — no reminder e-mails</option>{accts.map((a) => <option key={a.id} value={a.id}>{a.label} · {a.identifier}</option>)}</select>
        <div className="hint">Nothing is sent now. After assigning, use Remind to send the link, or let the automatic reminders do it.</div></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Assigning…" : "Assign lesson"}</button></div>
    </Dialog>
  );
}

function EditLesson({ l, onClose, onSaved }) {
  const [f, setF] = useState({ ...l, summary: l.summary || "", questions: (l.questions || []).length ? l.questions : [blankQ()] });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const setQ = (i, patch) => set("questions", f.questions.map((q, n) => (n === i ? { ...q, ...patch } : q)));
  const save = () => {
    if (!f.title.trim()) { setErr("Give the lesson a title."); return; }
    setBusy(true); setErr(null);
    const body = { title: f.title.trim(), topic: f.topic, summary: f.summary, minutes: Number(f.minutes) || 3, body_html: f.body_html,
      questions: f.questions.map((q) => ({ q: q.q, options: q.options, answer: q.answer, why: q.why })) };
    (f.id ? saveLesson(f.id, body) : createLesson(body)).then((r) => onSaved(r.message)).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title={f.id ? "Edit lesson" : "New lesson"} onClose={onClose} wide>
      <div className="ph-two">
        <div className="ph-field"><label htmlFor="le-title">Title</label><input id="le-title" className="ph-input" value={f.title} onChange={(e) => set("title", e.target.value)} placeholder="How we pay supplier invoices" autoFocus /></div>
        <div className="ph-field"><label htmlFor="le-topic">Given to people who fell for</label>
          <select id="le-topic" className="ph-select" value={f.topic} onChange={(e) => set("topic", e.target.value)}>
            {Object.entries(TOPIC_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
      </div>
      <div className="ph-two">
        <div className="ph-field"><label htmlFor="le-sum">One-line summary</label><input id="le-sum" className="ph-input" value={f.summary} onChange={(e) => set("summary", e.target.value)} /></div>
        <div className="ph-field"><label htmlFor="le-min">Minutes it takes</label><input id="le-min" className="ph-input" type="number" min="1" max="60" value={f.minutes} onChange={(e) => set("minutes", e.target.value)} /></div>
      </div>
      <div className="ph-field"><label htmlFor="le-body">Lesson text (HTML)</label>
        <textarea id="le-body" className="ph-area" value={f.body_html} onChange={(e) => set("body_html", e.target.value)} placeholder="<p>What to look for…</p>" /></div>
      <div className="ph-field"><label>Questions</label>
        {f.questions.map((q, i) => (
          <div className="ph-qedit" key={i}>
            <div className="ph-row"><b>Question {i + 1}</b>
              {f.questions.length > 1 && <button type="button" className="cs-btn ra-btn-sm ph-push" onClick={() => set("questions", f.questions.filter((_, n) => n !== i))}>Remove</button>}</div>
            <input className="ph-input" aria-label={`Question ${i + 1}`} value={q.q} onChange={(e) => setQ(i, { q: e.target.value })} placeholder="What do you do when…" />
            {q.options.map((o, j) => (
              <div className="ph-row" key={j} style={{ gap: 8 }}>
                <input type="radio" name={`right-${i}`} aria-label={`Option ${j + 1} of question ${i + 1} is the right answer`} checked={q.answer === j} onChange={() => setQ(i, { answer: j })} />
                <input className="ph-input" aria-label={`Option ${j + 1} of question ${i + 1}`} value={o} onChange={(e) => setQ(i, { options: q.options.map((x, n) => (n === j ? e.target.value : x)) })} placeholder={`Option ${j + 1}`} />
                {q.options.length > 2 && <button type="button" className="cs-btn ra-btn-sm" aria-label={`Remove option ${j + 1} of question ${i + 1}`}
                  onClick={() => setQ(i, { options: q.options.filter((_, n) => n !== j), answer: q.answer === j ? 0 : q.answer > j ? q.answer - 1 : q.answer })}>✕</button>}
              </div>))}
            <div className="ph-row" style={{ gap: 8 }}>
              {q.options.length < 6 && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setQ(i, { options: [...q.options, ""] })}>＋ Option</button>}
              <span className="cs-sub">Mark the right answer with the round button.</span></div>
            <input className="ph-input" aria-label={`Explanation of question ${i + 1}`} value={q.why} onChange={(e) => setQ(i, { why: e.target.value })} placeholder="Shown after answering: why this is right" />
          </div>))}
        {f.questions.length < 12 && <div><button type="button" className="cs-btn ra-btn-sm" onClick={() => set("questions", [...f.questions, blankQ()])}>＋ Question</button></div>}
        <div className="hint">A person passes with {Math.max(1, Math.ceil(0.6 * f.questions.length))} of {f.questions.length} right, and can try again.</div></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save lesson"}</button></div>
    </Dialog>
  );
}
