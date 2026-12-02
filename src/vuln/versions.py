"""Version comparison (v9.3) — rpm EVR, dpkg and a conservative generic order.

Every compare returns -1 / 0 / 1, or None when a version cannot be judged: the
matcher never reports a finding it cannot prove (a wrong match is worse than none).

rpm:    rpmvercmp() as in rpm's lib/rpmvercmp.c — alternating alpha / numeric segments,
        numeric > alpha, leading zeros ignored, '~' sorts before anything (pre-release),
        '^' sorts after the base version but before any other addition; EVR compares
        epoch numerically first, then version, then release.
dpkg:   Debian Policy §5.6.12 — [epoch:]upstream[-revision]; the non-digit parts compare
        with '~' before everything, then the end of the part, then letters, then other
        characters; digit parts compare numerically.
generic (Windows programs, NVD ranges): dotted numeric parts compared numerically, trailing
        zeros ignored (1.2 == 1.2.0); a letter suffix such as 1.1.1w compares after 1.1.1;
        pre-release words (alpha, beta, rc, pre, preview, dev) sort before the release.
"""
from __future__ import annotations

import re
from typing import Optional


# ═════════════════════════════════════ rpm ═════════════════════════════════════
def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        # skip separators (anything not alnum, ~ or ^)
        while i < la and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < lb and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        # tilde: sorts before everything, even the end
        if (i < la and a[i] == "~") or (j < lb and b[j] == "~"):
            if not (i < la and a[i] == "~"):
                return 1
            if not (j < lb and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        # caret: like tilde but sorts after the end of the other string
        if (i < la and a[i] == "^") or (j < lb and b[j] == "^"):
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (i < la and j < lb):
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < la and a[i].isdigit():
                i += 1
            while j < lb and b[j].isdigit():
                j += 1
            isnum = True
        else:
            while i < la and a[i].isalpha():
                i += 1
            while j < lb and b[j].isalpha():
                j += 1
            isnum = False
        sa, sb = a[si:i], b[sj:j]
        if not sb:                       # segments of different types: numeric is newer
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def parse_evr(s: str) -> tuple[int, str, str]:
    """'[epoch:]version[-release]' -> (epoch, version, release)."""
    s = (s or "").strip()
    epoch = 0
    if ":" in s:
        e, _, s = s.partition(":")
        try:
            epoch = int(e or 0)
        except ValueError:
            epoch = 0
    ver, _, rel = s.rpartition("-") if "-" in s else (s, "", "")
    return epoch, ver, rel


def rpm_compare(a: str, b: str) -> Optional[int]:
    if not a or not b:
        return None
    ea, va, ra = parse_evr(a)
    eb, vb, rb = parse_evr(b)
    if ea != eb:
        return 1 if ea > eb else -1
    c = rpmvercmp(va, vb)
    if c:
        return c
    if not ra or not rb:                 # a version without release matches any release of it
        return 0
    return rpmvercmp(ra, rb)


# ═════════════════════════════════════ dpkg ════════════════════════════════════
def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return 1 if ac > bc else -1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_compare(a: str, b: str) -> Optional[int]:
    if not a or not b:
        return None

    def split(v):
        v = v.strip()
        epoch = 0
        if ":" in v:
            e, _, v = v.partition(":")
            if not e.isdigit():
                return None
            epoch = int(e)
        up, _, rev = v.rpartition("-") if "-" in v else (v, "", "")
        return epoch, up, rev

    pa, pb = split(a), split(b)
    if pa is None or pb is None:
        return None
    if pa[0] != pb[0]:
        return 1 if pa[0] > pb[0] else -1
    c = _dpkg_part(pa[1], pb[1])
    if c:
        return c
    return _dpkg_part(pa[2], pb[2])


# ════════════════════════════════════ generic ══════════════════════════════════
PRE = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "preview": -2, "dev": -5, "rc": -1}
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def _tokens(v: str) -> Optional[list]:
    v = (v or "").strip().lower()
    if not v or not v[0].isdigit():
        return None
    toks = []
    for t in _TOKEN.findall(v):
        toks.append((0, int(t)) if t.isdigit() else ((-1, PRE[t]) if t in PRE else (1, t)))
    return toks


def generic_compare(a: str, b: str) -> Optional[int]:
    ta, tb = _tokens(a), _tokens(b)
    if ta is None or tb is None:
        return None
    n = max(len(ta), len(tb))
    for k in range(n):
        x = ta[k] if k < len(ta) else (0, 0)
        y = tb[k] if k < len(tb) else (0, 0)
        if x == y:
            continue
        if x[0] != y[0]:
            # numeric vs pre-release / suffix: pre-release (−1) < number/end (0) < letter suffix (1)
            return 1 if x[0] > y[0] else -1
        return 1 if x[1] > y[1] else -1
    return 0


def compare(kind: str, a: str, b: str) -> Optional[int]:
    """kind: rpm | dpkg | generic."""
    try:
        if kind == "rpm":
            return rpm_compare(a, b)
        if kind == "dpkg":
            return dpkg_compare(a, b)
        return generic_compare(a, b)
    except Exception:                                    # noqa: BLE001 — unjudgeable = no match
        return None


def in_osv_range(kind: str, version: str, events: list) -> tuple[Optional[bool], Optional[str]]:
    """OSV `IncludedInRanges` for one ECOSYSTEM range (schema 'Evaluation' pseudocode):
    returns (affected?, fixed version that applies or None). None when a version could not be compared."""
    vulnerable, fixed_at = False, None
    keyed = []
    for e in events or []:
        for k in ("introduced", "fixed", "last_affected", "limit"):
            if k in e:
                keyed.append((k, str(e[k])))
    limits = [v for k, v in keyed if k == "limit"]
    if limits:
        ok = False
        for lim in limits:
            if lim == "*" or "*" in lim:
                ok = True
                break
            c = compare(kind, version, lim)
            if c is None:
                return None, None
            if c < 0:
                ok = True
        if not ok:
            return False, None

    # events are in timeline order (recommended by the schema); evaluated as listed, like the pseudocode
    for k, v in keyed:
        if k == "introduced":
            c = 1 if v == "0" else compare(kind, version, v)
            if c is None:
                return None, None
            if c >= 0:
                vulnerable = True
                fixed_at = None
        elif k == "fixed":
            c = compare(kind, version, v)
            if c is None:
                return None, None
            if c >= 0:
                vulnerable = False
            elif vulnerable and fixed_at is None:
                fixed_at = v
        elif k == "last_affected":
            c = compare(kind, version, v)
            if c is None:
                return None, None
            if c > 0:
                vulnerable = False
    return vulnerable, (fixed_at if vulnerable else None)
