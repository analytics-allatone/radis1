"""v9.24.0 - Training and follow-up for the phishing simulation.

  lessons        short lessons with a quiz. Four are built in (sign-in pages, links, attachments, general); an
                 organisation can write its own.
  assignments    a person who clicks (or presses Sign in on the practice page) gets the lesson that fits what they
                 fell for. The lesson opens from a link without a login, like the tracked link; the quiz is graded
                 on the server and the assignment is complete when it is passed.
  reminders      people who have not finished are reminded by e-mail every few days, a limited number of times.
  manager notice (off by default) the manager of a person who clicked in two or more simulations is told once, in
                 neutral words, so they can help.

Everything here goes to the organisation's own people only: an address outside the verified domains is never
mailed. The lesson page posts quiz answers and nothing else; nothing typed on a simulated sign-in page exists to
be shown, stored or sent.
"""
from __future__ import annotations

import html as _html
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select

from models.phish_model import (PhishCampaigns, PhishLessons, PhishManagerNotices, PhishRecipients, PhishTargets,
                                PhishTemplates, PhishTraining)
from phish import service as S

UTC = timezone.utc
PASS_SHARE = 0.6                 # share of the questions that must be right (2 of 3, 3 of 4, 3 of 5)
NOTICE_EVERY_DAYS = 30
REPEAT_CLICKS = 2
TOPICS = ("credential", "link", "attachment", "general")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

BUILTIN_LESSONS = [
    dict(title="Spot a fake sign-in page", topic="credential", minutes=3,
         summary="How to tell a real sign-in page from a copy, and what to do after typing a password on one.",
         body_html=("<p>A fake sign-in page is the most common way passwords are stolen. The page looks right; the address does not.</p>"
                    "<h3>Three checks before you type a password</h3><ul>"
                    "<li><b>Read the address bar, right to left.</b> The part just before the first single slash is who you are talking to. "
                    "<code>login.yourcompany.com</code> is your company. <code>yourcompany.com.account-verify.net</code> is <i>account-verify.net</i>.</li>"
                    "<li><b>Ask how you got here.</b> A sign-in page you reached from an e-mail link deserves a second look. Open the site from your bookmark instead.</li>"
                    "<li><b>Let your password manager decide.</b> It fills passwords only on the real address. If it stays empty, stop.</li></ul>"
                    "<h3>If you already typed your password</h3><ul>"
                    "<li>Change it right away, from the real site.</li><li>Tell the security team. Reporting quickly is what limits the damage; nobody is blamed for reporting.</li></ul>"),
         questions=[
             {"q": "Which address belongs to your company, if your company is example.com?",
              "options": ["example.com.secure-login.net/signin", "login.example.com/signin", "example-com.signin.co/login"], "answer": 1,
              "why": "The name right before the first single slash decides: login.example.com is part of example.com. The other two belong to secure-login.net and signin.co."},
             {"q": "Your password manager does not offer to fill in your password on a sign-in page. What does that most likely mean?",
              "options": ["The password manager is broken", "The page is not the real site it saved the password for", "The site wants a new password"], "answer": 1,
              "why": "A password manager matches the exact address. Staying empty is its way of saying this is a different site."},
             {"q": "You realise you typed your password on a page you now distrust. What is the best next step?",
              "options": ["Wait and see if anything happens", "Change the password from the real site and tell the security team", "Delete the e-mail so nobody notices"], "answer": 1,
              "why": "A stolen password is used within minutes. Changing it and reporting is what stops the attacker."}]),
    dict(title="Check the link before you click", topic="link", minutes=3,
         summary="Where a link really goes, how urgency is used against you, and how to report a suspicious e-mail.",
         body_html=("<p>A phishing e-mail needs one thing from you: a click. It gets it by hurrying you.</p>"
                    "<h3>Before you click</h3><ul>"
                    "<li><b>Hover over the link</b> (on a phone: press and hold). The address that appears is where it really goes; the blue text can say anything.</li>"
                    "<li><b>Notice the hurry.</b> “Within 24 hours”, “your account will be closed”, “final notice” are there to stop you thinking.</li>"
                    "<li><b>Check who sent it.</b> The display name is free text. Look at the address behind it.</li>"
                    "<li><b>Unexpected?</b> A parcel you did not order or a document nobody mentioned is a reason to ask the sender another way.</li></ul>"
                    "<h3>What to do instead</h3><ul><li>Go to the site yourself, from a bookmark or by typing the address.</li>"
                    "<li>Report the e-mail. One report protects everybody who received the same message.</li></ul>"),
         questions=[
             {"q": "The text of a link says “https://portal.example.com”. How do you find out where it really leads?",
              "options": ["The text is the address, so it leads there", "Hover over it (or press and hold on a phone) and read the address shown", "Click it and look at the page"], "answer": 1,
              "why": "The visible text and the real destination are two different things. Hovering shows the real one without opening it."},
             {"q": "An e-mail says your mailbox will be deleted in two hours unless you confirm now. What is this pressure for?",
              "options": ["It shows the message is important", "To make you act before you check", "IT always gives two hours"], "answer": 1,
              "why": "Urgency is the most common sign of phishing. Real administrators do not delete mailboxes on a two-hour notice by e-mail."},
             {"q": "You received an e-mail that looks suspicious. What helps your colleagues most?",
              "options": ["Deleting it quietly", "Forwarding it to your team to warn them", "Reporting it to the security team"], "answer": 2,
              "why": "A report lets the security team remove the same e-mail from every mailbox. Forwarding spreads the link."}]),
    dict(title="Think before you open an attachment", topic="attachment", minutes=3,
         summary="Which attachments are risky, what “Enable content” really does, and how to check with the sender.",
         body_html=("<p>An attachment can run a program on your computer. Most attacks through attachments need you to allow one more thing after opening.</p>"
                    "<h3>What to watch for</h3><ul>"
                    "<li><b>“Enable content” or “Enable editing”.</b> A document that asks for this to be readable is asking to run a program. Do not allow it.</li>"
                    "<li><b>Unusual file types.</b> <code>.zip</code>, <code>.iso</code>, <code>.html</code>, <code>.exe</code>, <code>.js</code>, or a file with two endings such as <code>invoice.pdf.exe</code>.</li>"
                    "<li><b>A password in the e-mail</b> for a locked archive. The lock keeps the mail scanner out, not strangers.</li>"
                    "<li><b>An invoice or scan you did not expect.</b></li></ul>"
                    "<h3>When in doubt</h3><ul><li>Ask the sender by phone or chat, not by replying to the e-mail.</li><li>Report it; do not open it “just to see”.</li></ul>"),
         questions=[
             {"q": "A document opens blurred and says “Enable content to view”. What does pressing the button do?",
              "options": ["It only removes the blur", "It allows a program inside the document to run", "It downloads a newer viewer"], "answer": 1,
              "why": "The blur is a picture made to get you to press the button. The button lets a macro, a small program, run on your computer."},
             {"q": "An e-mail carries a locked ZIP file and gives the password in the text. Why would an attacker do that?",
              "options": ["To keep the file confidential", "So the mail scanner cannot look inside", "Because ZIP files need passwords"], "answer": 1,
              "why": "Scanners cannot open a locked archive. A password sent next to the file protects it from nobody but the scanner."},
             {"q": "A supplier you know sends an unexpected invoice as an attachment. How do you check it?",
              "options": ["Reply to the e-mail and ask", "Call or message the supplier using a contact you already have", "Open it; you know the supplier"], "answer": 1,
              "why": "If the supplier's mailbox is taken over, the attacker answers your reply. A known phone number or chat is a channel the attacker does not control."}]),
    dict(title="Phishing in five minutes", topic="general", minutes=5,
         summary="The whole picture in one short lesson: how phishing works, the signs, and why reporting matters.",
         body_html=("<p>Phishing is a message that pretends to be from someone you trust, to get a click, a password or a payment.</p>"
                    "<h3>The usual signs</h3><ul><li>Hurry or threat.</li><li>A link or attachment you did not expect.</li>"
                    "<li>A sender address that is almost right.</li><li>A request to sign in, pay, or share a code.</li></ul>"
                    "<h3>Three habits that stop most of it</h3><ul><li>Open sites from your bookmarks, not from e-mail links.</li>"
                    "<li>Never share a sign-in code that was sent to you. Nobody legitimate asks for it.</li>"
                    "<li>Report what looks wrong, even if you already clicked. Early reports are how attacks are stopped.</li></ul>"),
         questions=[
             {"q": "Someone calls, says they are from IT, and asks you to read out the code that was just sent to your phone. What do you do?",
              "options": ["Read it out; IT needs it", "Refuse and report the call", "Ask them to send another code"], "answer": 1,
              "why": "The code is the second half of your sign-in. Whoever has it is you. IT never needs it."},
             {"q": "Which sender address deserves the most suspicion for a message from “Microsoft 365”?",
              "options": ["no-reply@microsoft.com", "security@micros0ft-support.com", "A colleague forwarding a Microsoft notice"], "answer": 1,
              "why": "A zero in place of an o and an added word make a different domain that only looks familiar."},
             {"q": "You clicked a link, the page looked wrong, and you closed it. Is it still worth reporting?",
              "options": ["No, nothing happened", "Yes, right away", "Only if your computer becomes slow"], "answer": 1,
              "why": "The security team can check what the page did and warn others. Waiting for symptoms gives the attacker time."},
             {"q": "What is the safest way to reach your bank's website?",
              "options": ["The link in the bank's e-mail", "A bookmark you made, or typing the address", "The first search result"], "answer": 1,
              "why": "Your own bookmark cannot be forged by an e-mail or a paid search result."}]),
]


def clean_questions(raw) -> list[dict]:
    """Checked quiz questions; ValueError says in words what is wrong."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("a lesson needs at least one question")
    if len(raw) > 12:
        raise ValueError("a lesson can have at most 12 questions")
    out = []
    for n, q in enumerate(raw, 1):
        if not isinstance(q, dict):
            raise ValueError(f"question {n} is not readable")
        text = str(q.get("q") or "").strip()
        opts = [str(o).strip() for o in (q.get("options") or []) if str(o).strip()]
        if not text:
            raise ValueError(f"question {n} has no text")
        if not 2 <= len(opts) <= 6:
            raise ValueError(f"question {n} needs 2 to 6 answer options")
        try:
            ans = int(q.get("answer"))
        except (TypeError, ValueError):
            raise ValueError(f"question {n}: mark which option is right") from None
        if not 0 <= ans < len(opts):
            raise ValueError(f"question {n}: the right answer must be one of its options")
        out.append({"q": text[:500], "options": [o[:300] for o in opts], "answer": ans, "why": str(q.get("why") or "").strip()[:600]})
    return out


def needed(n: int) -> int:
    return max(1, math.ceil(PASS_SHARE * n))


def grade(lesson: PhishLessons, answers) -> dict:
    qs = lesson.questions or []
    answers = answers if isinstance(answers, list) else []
    marks = []
    for i, q in enumerate(qs):
        try:
            given = int(answers[i])
        except (IndexError, TypeError, ValueError):
            given = None
        marks.append({"right": given == q.get("answer"), "answer": q.get("answer"), "why": q.get("why") or ""})
    right = sum(1 for m in marks if m["right"])
    return {"right": right, "total": len(qs), "needed": needed(len(qs)), "score": round(100 * right / len(qs)) if qs else 0,
            "passed": bool(qs) and right >= needed(len(qs)), "marks": marks}


async def ensure_lessons(db) -> None:
    have = {t for (t,) in (await db.execute(select(PhishLessons.title).where(PhishLessons.builtin.is_(True)))).all()}
    for spec in BUILTIN_LESSONS:
        if spec["title"] not in have:
            db.add(PhishLessons(**spec, builtin=True, created_by="system"))
    await db.commit()


async def pick_lesson(db, topic: Optional[str]) -> Optional[PhishLessons]:
    """The lesson for what the person fell for: the organisation's own lesson on that topic first, then the
    built-in one, then the general lesson."""
    await ensure_lessons(db)
    rows = (await db.execute(select(PhishLessons).order_by(PhishLessons.builtin.asc(), PhishLessons.id.desc()))).scalars().all()
    for want in (topic, "general"):
        for l in rows:
            if l.topic == want:
                return l
    return rows[0] if rows else None


def lesson_view(l: PhishLessons, full: bool = False) -> dict:
    out = {"id": l.id, "title": l.title, "topic": l.topic, "summary": l.summary, "minutes": l.minutes, "builtin": bool(l.builtin),
           "questions_count": len(l.questions or []), "needed": needed(len(l.questions or []))}
    if full:
        out.update({"body_html": l.body_html, "questions": l.questions or []})
    return out


# ── assignments ──────────────────────────────────────────────────────────────
async def assign_for_target(db, target: PhishTargets, reason: str) -> Optional[PhishTraining]:
    """Give the clicker their lesson (once per simulated e-mail). `reason` clicked | submitted; a later submit
    upgrades the reason. Nothing when training is switched off or the campaign opted out."""
    st = await S.get_settings(db)
    campaign = await db.get(PhishCampaigns, target.campaign_id)
    if not st.training_enabled or not campaign or not campaign.auto_train:
        return None
    row = (await db.execute(select(PhishTraining).where(PhishTraining.target_id == target.id))).scalars().first()
    if row:
        if reason == "submitted" and row.reason == "clicked":
            row.reason = "submitted"
            await db.commit()
        return row
    tmpl = await db.get(PhishTemplates, campaign.template_id) if campaign.template_id else None
    lesson = await pick_lesson(db, tmpl.category if tmpl else None)
    if not lesson:
        return None
    now = datetime.now(UTC)
    row = PhishTraining(token=secrets.token_urlsafe(18), email=target.email.lower(), name=f"{target.first_name or ''} {target.last_name or ''}".strip() or None,
                        department=target.department, lesson_id=lesson.id, campaign_id=campaign.id, target_id=target.id, account_id=campaign.account_id,
                        reason=reason, assigned_by="automatic", assigned_at=now, due_at=now + timedelta(days=max(1, int(st.training_due_days or 7))))
    db.add(row)
    await db.commit()
    await queue_manager_notice(db, target, campaign)
    return row


async def assign_manual(db, email: str, lesson_id: int, account_id: Optional[int], who: str) -> PhishTraining:
    """Assign a lesson to one person by hand. Only to an address inside the verified domains."""
    st = await S.get_settings(db)
    email = (email or "").strip().lower()
    if not S.is_internal(email, st.verified_domains or []):
        raise ValueError(f"{email or 'that address'} is not in your verified domains - a lesson can only be assigned to your own people")
    lesson = await db.get(PhishLessons, lesson_id)
    if not lesson:
        raise ValueError("that lesson does not exist")
    open_same = (await db.execute(select(PhishTraining).where(PhishTraining.email == email, PhishTraining.lesson_id == lesson_id,
                                                              PhishTraining.completed_at.is_(None)))).scalars().first()
    if open_same:
        raise ValueError(f"{email} already has this lesson open")
    rec = (await db.execute(select(PhishRecipients).where(func.lower(PhishRecipients.email) == email).order_by(PhishRecipients.id.desc()))).scalars().first()
    now = datetime.now(UTC)
    row = PhishTraining(token=secrets.token_urlsafe(18), email=email, name=(f"{rec.first_name or ''} {rec.last_name or ''}".strip() or None) if rec else None,
                        department=rec.department if rec else None, lesson_id=lesson.id, account_id=account_id, reason="manual", assigned_by=who,
                        assigned_at=now, due_at=now + timedelta(days=max(1, int(st.training_due_days or 7))))
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row


def status_of(t: PhishTraining, now: Optional[datetime] = None) -> str:
    now = now or datetime.now(UTC)
    if t.completed_at:
        return "completed"
    due = t.due_at if (t.due_at is None or t.due_at.tzinfo) else t.due_at.replace(tzinfo=UTC)
    return "overdue" if due and due < now else "open"


def link_of(base: str, t: PhishTraining) -> str:
    return f"{(base or '').rstrip('/')}/p/t/{t.token}"


async def overview(db, status: str = "", q: str = "", limit: int = 100, offset: int = 0) -> dict:
    await ensure_lessons(db)
    now = datetime.now(UTC)
    rows = (await db.execute(select(PhishTraining).order_by(PhishTraining.assigned_at.desc()))).scalars().all()
    lessons = {l.id: l for l in (await db.execute(select(PhishLessons))).scalars().all()}
    base = (await S.get_settings(db)).public_base_url
    items = []
    for t in rows:
        l = lessons.get(t.lesson_id)
        items.append({"id": t.id, "email": t.email, "name": t.name, "department": t.department, "lesson_id": t.lesson_id,
                      "lesson": l.title if l else "deleted lesson", "reason": t.reason, "status": status_of(t, now),
                      "assigned_at": t.assigned_at.isoformat() if t.assigned_at else None, "due_at": t.due_at.isoformat() if t.due_at else None,
                      "opened_at": t.opened_at.isoformat() if t.opened_at else None,
                      "completed_at": t.completed_at.isoformat() if t.completed_at else None, "score": t.score, "attempts": t.attempts or 0,
                      "reminders_sent": t.reminders_sent or 0, "last_reminder_error": t.last_reminder_error, "link": link_of(base, t) if base else None})
    counts = {k: sum(1 for i in items if i["status"] == k) for k in ("open", "overdue", "completed")}
    total = len(items)
    q = (q or "").strip().lower()
    shown = [i for i in items if (not status or i["status"] == status) and (not q or q in i["email"] or q in (i["name"] or "").lower())]
    return {"summary": {"assigned": total, **counts, "completion_rate": round(100.0 * counts["completed"] / total, 1) if total else 0.0,
                        "people": len({i["email"] for i in items})},
            "total": len(shown), "items": shown[offset:offset + limit],
            "lessons": [lesson_view(l) for l in sorted(lessons.values(), key=lambda x: (not x.builtin, x.title))]}


# ── the lesson page (public, opened from a link) ─────────────────────────────
PAGE_CSS = ("body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;background:#f1f4f9;color:#16233b;line-height:1.55}"
            ".wrap{max-width:680px;margin:0 auto;padding:22px 16px 48px}.card{background:#fff;border:1px solid #d8e0ec;border-radius:12px;padding:22px;margin-bottom:16px}"
            "h1{font-size:22px;margin:0 0 4px;line-height:1.25}h2{font-size:16px;margin:0 0 10px}h3{font-size:15px;margin:18px 0 6px}"
            ".tag{display:inline-block;background:#e6f0ff;color:#1f5fd1;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600;margin-bottom:8px}"
            ".muted{color:#55657f;font-size:13px}code{background:#eef2f8;border-radius:4px;padding:1px 5px;font-size:13px;overflow-wrap:anywhere}"
            "fieldset{border:0;padding:0;margin:0 0 18px}legend{font-weight:600;margin-bottom:8px;padding:0}"
            "label.o{display:flex;gap:10px;align-items:flex-start;padding:9px 11px;border:1px solid #d8e0ec;border-radius:8px;margin-bottom:6px;cursor:pointer}"
            "label.o:hover{border-color:#1f5fd1}label.o input{margin-top:3px}label.o.right{border-color:#1e7a4c;background:#e9f6ee}label.o.wrong{border-color:#b4382a;background:#fbeceb}"
            ".why{font-size:13px;margin:2px 0 0;padding:8px 11px;border-left:3px solid #1f5fd1;background:#f3f7ff;border-radius:0 6px 6px 0}"
            "button{background:#0f2447;color:#fff;border:0;border-radius:8px;padding:11px 18px;font-size:15px;font-weight:600;cursor:pointer}button:disabled{opacity:.55;cursor:default}"
            ".res{font-weight:600;padding:12px 14px;border-radius:8px;margin-top:14px}.res.ok{background:#e9f6ee;color:#17603a}.res.no{background:#fff3d6;color:#7a4f00}"
            "@media (prefers-color-scheme:dark){body{background:#0d1a33;color:#e6edf8}.card{background:#17284e;border-color:#2a3d66}.muted{color:#a9b8d3}"
            "code{background:#22345a}label.o{border-color:#34496f}label.o.right{background:#173d2c}label.o.wrong{background:#4a2420}.why{background:#1d3768}"
            ".tag{background:#1d3768;color:#93bbff}button{background:#e6edf8;color:#0b1426}.res.ok{background:#173d2c;color:#8fe0b3}.res.no{background:#4a3a12;color:#ffd98a}}")


def _shell(title: str, inner: str) -> str:
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<meta name='robots' content='noindex'><title>{_html.escape(title)}</title><style>{PAGE_CSS}</style></head>"
            f"<body><div class='wrap'>{inner}</div></body></html>")


def render_lesson(t: PhishTraining, lesson: PhishLessons, base_url: str) -> str:
    """The lesson and its quiz. The quiz posts the chosen option numbers and nothing else."""
    qs = lesson.questions or []
    post = f"{(base_url or '').rstrip('/')}/p/t/{t.token}"
    head = (f"<div class='card'><span class='tag'>Security awareness · about {int(lesson.minutes or 3)} minutes</span>"
            f"<h1>{_html.escape(lesson.title)}</h1>"
            + (f"<p class='muted'>{_html.escape(lesson.summary)}</p>" if lesson.summary else "") + f"{lesson.body_html}</div>")
    if t.completed_at:
        return _shell(lesson.title, head + f"<div class='card'><div class='res ok'>You have completed this lesson ({int(t.score or 0)}%). Thank you.</div></div>")
    items = []
    for i, q in enumerate(qs):
        opts = "".join(f"<label class='o' data-q='{i}' data-o='{j}'><input type='radio' name='q{i}' value='{j}'> <span>{_html.escape(str(o))}</span></label>"
                       for j, o in enumerate(q.get("options") or []))
        items.append(f"<fieldset><legend>{i + 1}. {_html.escape(str(q.get('q') or ''))}</legend>{opts}<div class='why' id='w{i}' hidden></div></fieldset>")
    quiz = (f"<div class='card'><h2>Check yourself</h2><p class='muted'>{len(qs)} question{'s' if len(qs) != 1 else ''}; "
            f"{needed(len(qs))} right to complete the lesson. You can try again.</p>"
            f"<form id='quiz'>{''.join(items)}<button type='submit' id='go'>Check my answers</button></form>"
            f"<div id='res' class='res' hidden role='status'></div></div>")
    script = ("<script>(function(){var f=document.getElementById('quiz'),n=" + str(len(qs)) + ",go=document.getElementById('go'),res=document.getElementById('res');"
              "f.addEventListener('submit',function(e){e.preventDefault();var a=[];for(var i=0;i<n;i++){var c=f.querySelector('input[name=q'+i+']:checked');a.push(c?Number(c.value):null);}"
              "if(a.indexOf(null)>=0){res.hidden=false;res.className='res no';res.textContent='Please answer every question.';return;}"
              "go.disabled=true;fetch(" + json.dumps(post) + ",{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({answers:a})})"
              ".then(function(r){return r.json();}).then(function(j){var d=j.data||{};"
              "(d.marks||[]).forEach(function(m,i){var w=document.getElementById('w'+i);w.hidden=false;w.textContent=(m.right?'Right. ':'Not quite. ')+(m.why||'');"
              "f.querySelectorAll('label[data-q=\"'+i+'\"]').forEach(function(l){l.classList.remove('right','wrong');"
              "if(Number(l.dataset.o)===m.answer)l.classList.add('right');else if(l.querySelector('input').checked)l.classList.add('wrong');});});"
              "res.hidden=false;if(d.passed){res.className='res ok';res.textContent='Lesson completed: '+d.right+' of '+d.total+' right. Thank you - you can close this page.';"
              "f.querySelectorAll('input').forEach(function(x){x.disabled=true;});}"
              "else{res.className='res no';res.textContent=d.right+' of '+d.total+' right; '+d.needed+' are needed. Read the notes under each question and try again.';go.disabled=false;}})"
              ".catch(function(){res.hidden=false;res.className='res no';res.textContent='Your answers could not be sent. Check your connection and try again.';go.disabled=false;});});})();</script>")
    return _shell(lesson.title, head + quiz + script)


async def open_lesson(db, token: str):
    t = (await db.execute(select(PhishTraining).where(PhishTraining.token == token))).scalars().first()
    if not t:
        return None, None
    lesson = await db.get(PhishLessons, t.lesson_id)
    if lesson and not t.opened_at:
        t.opened_at = datetime.now(UTC)
        await db.commit()
    return t, lesson


async def submit_quiz(db, token: str, answers) -> Optional[dict]:
    t = (await db.execute(select(PhishTraining).where(PhishTraining.token == token))).scalars().first()
    lesson = await db.get(PhishLessons, t.lesson_id) if t else None
    if not t or not lesson:
        return None
    res = grade(lesson, answers)
    if not t.completed_at:
        t.attempts = (t.attempts or 0) + 1
        t.score = max(int(t.score or 0), res["score"])
        if res["passed"]:
            t.completed_at = datetime.now(UTC)
        await db.commit()
        if res["passed"] and t.target_id:
            tgt = await db.get(PhishTargets, t.target_id)
            if tgt is not None:
                await S._record(db, tgt.token, "trained")
    return res


# ── reminders ────────────────────────────────────────────────────────────────
def reminder_mail(t: PhishTraining, lesson: PhishLessons, link: str, overdue: bool) -> tuple[str, str]:
    name = (t.name or "").split(" ")[0] or "there"
    subject = f"Reminder: your security lesson “{lesson.title}”" + (" is overdue" if overdue else "")
    body = (f"<div style='font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#16233b;line-height:1.55;max-width:560px'>"
            f"<p>Hi {_html.escape(name)},</p>"
            f"<p>You have a short security awareness lesson waiting: <b>{_html.escape(lesson.title)}</b> (about {int(lesson.minutes or 3)} minutes, "
            f"with {len(lesson.questions or [])} questions at the end).</p>"
            f"<p><a href='{_html.escape(link)}' style='display:inline-block;background:#0f2447;color:#ffffff;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:bold'>Open the lesson</a></p>"
            f"<p style='color:#55657f;font-size:12.5px'>This message is from your organisation's security awareness programme (RADIS). The link opens the lesson directly; "
            f"it never asks for your password.</p></div>")
    return subject, body


async def send_reminders(db, now: Optional[datetime] = None, cap: int = 100) -> dict:
    """Remind the people whose lesson is still open: every `reminder_days`, at most `reminder_max` times, never to
    an address outside the verified domains. {sent, failed, skipped}."""
    now = now or datetime.now(UTC)
    st = await S.get_settings(db)
    out = {"sent": 0, "failed": 0, "skipped": 0}
    if not st.training_enabled or not int(st.reminder_max or 0) or not st.public_base_url:
        return out
    every = timedelta(days=max(1, int(st.reminder_days or 3)))
    rows = (await db.execute(select(PhishTraining).where(PhishTraining.completed_at.is_(None))
                             .where(PhishTraining.reminders_sent < int(st.reminder_max)).order_by(PhishTraining.id).limit(2000))).scalars().all()
    for t in rows:
        last = t.last_reminder_at or t.assigned_at
        last = last if (last is None or last.tzinfo) else last.replace(tzinfo=UTC)
        if last and now - last < every:
            continue
        if out["sent"] + out["failed"] >= cap:
            break
        if not S.is_internal(t.email, st.verified_domains or []):
            out["skipped"] += 1
            continue
        lesson = await db.get(PhishLessons, t.lesson_id)
        if not lesson:
            out["skipped"] += 1
            continue
        try:
            send, creds, _acct = await S.mailer(db, t.account_id)
            subject, body = reminder_mail(t, lesson, link_of(st.public_base_url, t), status_of(t, now) == "overdue")
            await send(creds, t.email, subject, body, "Security Awareness", {"X-RADIS-Training": "1"})
            t.reminders_sent, t.last_reminder_at, t.last_reminder_error = (t.reminders_sent or 0) + 1, now, None
            out["sent"] += 1
        except Exception as e:                                       # noqa: BLE001
            # counted as a reminder so a broken account is not retried on every pass; the reason is kept and shown
            t.reminders_sent, t.last_reminder_at, t.last_reminder_error = (t.reminders_sent or 0) + 1, now, S.send_reason(e)[:500]
            out["failed"] += 1
        await db.commit()
    return out


async def remind_now(db, training_id: int) -> dict:
    """One reminder, sent now because a person asked for it. {"ok": True} or {"error": reason}."""
    t = await db.get(PhishTraining, training_id)
    if not t:
        return {"error": "That assignment does not exist."}
    if t.completed_at:
        return {"error": "This lesson is already completed."}
    st = await S.get_settings(db)
    if not st.public_base_url:
        return {"error": "No public base URL is set (Phishing simulation > Settings), so the lesson link would not open."}
    if not S.is_internal(t.email, st.verified_domains or []):
        return {"error": f"{t.email} is no longer in your verified domains."}
    lesson = await db.get(PhishLessons, t.lesson_id)
    try:
        send, creds, _acct = await S.mailer(db, t.account_id)
        subject, body = reminder_mail(t, lesson, link_of(st.public_base_url, t), status_of(t) == "overdue")
        await send(creds, t.email, subject, body, "Security Awareness", {"X-RADIS-Training": "1"})
    except Exception as e:                                           # noqa: BLE001
        t.last_reminder_error = S.send_reason(e)[:500]
        await db.commit()
        return {"error": t.last_reminder_error}
    t.reminders_sent, t.last_reminder_at, t.last_reminder_error = (t.reminders_sent or 0) + 1, datetime.now(UTC), None
    await db.commit()
    return {"ok": True, "to": t.email}


# ── manager notice ───────────────────────────────────────────────────────────
async def queue_manager_notice(db, target: PhishTargets, campaign: PhishCampaigns) -> bool:
    """Queue a notice to the manager of a person who has now clicked in REPEAT_CLICKS or more simulations. Only
    when the setting is on, the manager is a named internal address other than the person, and that manager was
    not told about this person in the last NOTICE_EVERY_DAYS. The scheduler sends it."""
    st = await S.get_settings(db)
    if not st.notify_managers:
        return False
    email = target.email.lower()
    clicks = (await db.execute(select(func.count(PhishTargets.id)).where(func.lower(PhishTargets.email) == email)
                               .where(PhishTargets.status == "sent").where(PhishTargets.clicked.is_(True)))).scalar() or 0
    if clicks < REPEAT_CLICKS:
        return False
    rec = (await db.execute(select(PhishRecipients).where(func.lower(PhishRecipients.email) == email)
                            .where(PhishRecipients.manager.isnot(None)).order_by(PhishRecipients.id.desc()))).scalars().first()
    manager = (rec.manager or "").strip().lower() if rec else ""
    if not _EMAIL.match(manager) or manager == email or not S.is_internal(manager, st.verified_domains or []):
        return False
    since = datetime.now(UTC) - timedelta(days=NOTICE_EVERY_DAYS)
    recent = (await db.execute(select(PhishManagerNotices.id).where(PhishManagerNotices.email == email, PhishManagerNotices.manager == manager,
                                                                    PhishManagerNotices.created_at >= since))).first()
    if recent:
        return False
    db.add(PhishManagerNotices(email=email, manager=manager, clicks=int(clicks), campaign_id=campaign.id, account_id=campaign.account_id, status="queued"))
    await db.commit()
    return True


def manager_mail(person: str, clicks: int) -> tuple[str, str]:
    subject = "Security awareness: a member of your team may need support"
    body = (f"<div style='font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#16233b;line-height:1.55;max-width:560px'>"
            f"<p>Hello,</p><p>In the organisation's phishing exercises, <b>{_html.escape(person)}</b> has clicked the practice link in "
            f"{int(clicks)} simulated e-mails. A short lesson has been assigned to them.</p>"
            f"<p>This is not a disciplinary record. Simulated e-mails are made to be convincing, and most people click one at some point. "
            f"A brief, supportive conversation about checking links and reporting suspicious e-mail helps more than anything else.</p>"
            f"<p style='color:#55657f;font-size:12.5px'>Sent by your organisation's security awareness programme (RADIS). No password was captured: "
            f"the exercises never read, send or store what a person types.</p></div>")
    return subject, body


async def send_manager_notices(db, cap: int = 50) -> dict:
    out = {"sent": 0, "failed": 0}
    st = await S.get_settings(db)
    rows = (await db.execute(select(PhishManagerNotices).where(PhishManagerNotices.status == "queued").order_by(PhishManagerNotices.id).limit(cap))).scalars().all()
    for n in rows:
        if not st.notify_managers or not S.is_internal(n.manager, st.verified_domains or []):
            n.status, n.error = "failed", "manager notices were switched off, or the manager is no longer in the verified domains"
            await db.commit()
            continue
        try:
            send, creds, _acct = await S.mailer(db, n.account_id)
            subject, body = manager_mail(n.email, n.clicks)
            await send(creds, n.manager, subject, body, "Security Awareness", {"X-RADIS-Training": "1"})
            n.status, n.sent_at, n.error = "sent", datetime.now(UTC), None
            out["sent"] += 1
        except Exception as e:                                       # noqa: BLE001
            n.status, n.error = "failed", S.send_reason(e)[:500]
            out["failed"] += 1
        await db.commit()
    return out
