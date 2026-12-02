"""Tiny tolerant HTML scanner (stdlib html.parser): links, GET forms, sub-resources."""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

ACTIVE_TAGS = {("script", "src"), ("iframe", "src"), ("frame", "src"), ("object", "data"),
               ("embed", "src")}
PASSIVE_TAGS = {("img", "src"), ("audio", "src"), ("video", "src"), ("source", "src"), ("video", "poster")}


@dataclass
class Form:
    method: str
    action: str
    inputs: list = field(default_factory=list)       # names of text-like inputs
    has_password: bool = False


@dataclass
class Page:
    title: str = ""
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    resources: list = field(default_factory=list)    # (kind 'active'|'passive', tag, url)
    meta_refresh: str = ""


class _P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._form: Form | None = None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a" and a.get("href"):
            self.page.links.append(a["href"].strip())
        elif t == "form":
            self._form = Form(method=(a.get("method") or "get").lower(), action=a.get("action", ""))
            self.page.forms.append(self._form)
        elif t in ("input", "textarea", "select") and self._form is not None:
            typ = (a.get("type") or "text").lower()
            if typ == "password":
                self._form.has_password = True
            textlike = t != "input" or typ in ("text", "search", "email", "url", "tel", "number", "hidden")
            if a.get("name") and textlike:
                self._form.inputs.append(a["name"])
        elif t == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel:
                self.page.resources.append(("active", "link[stylesheet]", a["href"].strip()))
            elif rel in ("preload", "modulepreload") and a.get("as") in ("script", "style"):
                self.page.resources.append(("active", f"link[{rel}]", a["href"].strip()))
        elif t == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.page.meta_refresh = a.get("content", "")
        elif t == "title":
            self._in_title = True
        for (tg, at) in ACTIVE_TAGS:
            if t == tg and a.get(at):
                self.page.resources.append(("active", tg, a[at].strip()))
        for (tg, at) in PASSIVE_TAGS:
            if t == tg and a.get(at):
                self.page.resources.append(("passive", tg, a[at].strip()))

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._form = None
        elif tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.page.title) < 200:
            self.page.title += data


def parse(html: str) -> Page:
    p = _P()
    try:
        p.feed(html[:500_000])
        p.close()
    except Exception:  # noqa: BLE001 — broken markup: keep what was parsed
        pass
    p.page.title = p.page.title.strip()
    return p.page
