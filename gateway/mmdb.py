#!/usr/bin/env python3
"""Minimal MaxMind DB (.mmdb) reader — standard library only.

Used by the gateway agent and setup-waf.sh to prove that a GeoIP database is
usable before nginx loads it: reads the metadata (database type, build date),
looks addresses up, and works out where the country code lives in the records
(GeoLite2/GeoIP2 Country and City and DB-IP lite use `country.iso_code`; some
redistributed databases use a flat `country_code`).

    python3 mmdb.py /path/GeoLite2-Country.mmdb [ip ...]     → JSON report
"""
from __future__ import annotations

import ipaddress
import json
import os
import struct
import sys
import time

MARKER = b"\xab\xcd\xefMaxMind.com"
# addresses with stable, well-known locations (plus the MaxMind test-data ranges)
PROBE_IPS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "81.2.69.142", "2.125.160.216", "89.160.20.112",
             "216.160.83.56", "2001:4860:4860::8888"]
NAMES = ("GeoLite2-Country.mmdb", "GeoLite2-City.mmdb", "GeoIP2-Country.mmdb", "GeoIP2-City.mmdb",
         "dbip-country-lite.mmdb", "dbip-country.mmdb", "dbip-city-lite.mmdb", "dbip-city.mmdb")


class MMDBError(Exception):
    pass


class Reader:
    def __init__(self, path: str):
        with open(path, "rb") as f:
            self.buf = f.read()
        i = self.buf.rfind(MARKER, max(0, len(self.buf) - 128 * 1024))
        if i < 0:
            raise MMDBError("not a MaxMind DB file (metadata marker missing)")
        self.meta, _ = self._decode(i + len(MARKER), i + len(MARKER))
        if not isinstance(self.meta, dict):
            raise MMDBError("metadata is not a map")
        try:
            self.node_count = int(self.meta["node_count"])
            self.record_size = int(self.meta["record_size"])
            self.ip_version = int(self.meta["ip_version"])
        except (KeyError, TypeError, ValueError) as e:
            raise MMDBError(f"metadata incomplete: {e}") from e
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"unsupported record size {self.record_size}")
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_bytes * self.node_count
        self.data_start = self.tree_size + 16
        if self.data_start > len(self.buf):
            raise MMDBError("file is truncated")
        self._v4_start = None

    # ── search tree ───────────────────────────────────────────────────────
    def _record(self, node: int, bit: int) -> int:
        o = node * self.node_bytes
        b = self.buf
        if self.record_size == 24:
            o += 3 * bit
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            if bit == 0:
                return ((b[o + 3] & 0xF0) << 20) | (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
            return ((b[o + 3] & 0x0F) << 24) | (b[o + 4] << 16) | (b[o + 5] << 8) | b[o + 6]
        return struct.unpack(">I", b[o + 4 * bit:o + 4 * bit + 4])[0]

    def _ipv4_start(self) -> int:
        if self._v4_start is None:
            node = 0
            if self.ip_version == 6:
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._record(node, 0)
            self._v4_start = node
        return self._v4_start

    def lookup(self, ip: str):
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self.ip_version == 4:
            return None
        packed = addr.packed
        node = self._ipv4_start() if addr.version == 4 else 0
        bits = len(packed) * 8
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (packed[i >> 3] >> (7 - (i & 7))) & 1)
        if node == self.node_count:
            return None
        if node > self.node_count:
            return self._resolve(node)
        raise MMDBError("invalid search tree")

    def _resolve(self, record: int):
        off = record - self.node_count - 16 + self.data_start
        if off >= len(self.buf):
            raise MMDBError("data pointer outside the file")
        return self._decode(off, self.data_start)[0]

    def first_record(self, max_nodes: int = 200000):
        """Depth-first walk to the first data record (for sparse test databases)."""
        stack, seen = [0], 0
        while stack and seen < max_nodes:
            node = stack.pop()
            seen += 1
            for bit in (1, 0):
                r = self._record(node, bit)
                if r > self.node_count:
                    return self._resolve(r)
                if r < self.node_count:
                    stack.append(r)
        return None

    # ── data section ──────────────────────────────────────────────────────
    def _decode(self, off: int, base: int):
        b = self.buf
        ctrl = b[off]
        off += 1
        typ = ctrl >> 5
        if typ == 1:                                     # pointer
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                p = (vvv << 8) | b[off]; off += 1
            elif ss == 1:
                p = ((vvv << 16) | (b[off] << 8) | b[off + 1]) + 2048; off += 2
            elif ss == 2:
                p = ((vvv << 24) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]) + 526336; off += 3
            else:
                p = struct.unpack(">I", b[off:off + 4])[0]; off += 4
            val, _ = self._decode(base + p, base)
            return val, off
        if typ == 0:                                     # extended type
            typ = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size >= 29:
            if size == 29:
                size = 29 + b[off]; off += 1
            elif size == 30:
                size = 285 + ((b[off] << 8) | b[off + 1]); off += 2
            else:
                size = 65821 + ((b[off] << 16) | (b[off + 1] << 8) | b[off + 2]); off += 3
        if typ == 2:
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if typ == 3:
            return struct.unpack(">d", b[off:off + 8])[0], off + 8
        if typ == 4:
            return bytes(b[off:off + size]), off + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], "big") if size else 0, off + size
        if typ == 8:
            v = int.from_bytes(b[off:off + size], "big") if size else 0
            if size == 4 and v & 0x80000000:
                v -= 1 << 32
            return v, off + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                out[k] = v
            return out, off
        if typ == 11:
            out = []
            for _ in range(size):
                v, off = self._decode(off, base)
                out.append(v)
            return out, off
        if typ == 14:
            return bool(size), off
        if typ == 15:
            return struct.unpack(">f", b[off:off + 4])[0], off + 4
        raise MMDBError(f"unsupported data type {typ}")


def country_schema(rec) -> list[str] | None:
    """Where the ISO country code lives in a record (nginx geoip2 path)."""
    if not isinstance(rec, dict):
        return None
    for top in ("country", "registered_country"):
        c = rec.get(top)
        if isinstance(c, dict) and isinstance(c.get("iso_code"), str):
            return [top, "iso_code"]
    if isinstance(rec.get("country_code"), str):
        return ["country_code"]
    return None


def city_schema(rec) -> list[str] | None:
    """Where the English city name lives (GeoLite2/GeoIP2 City: city.names.en; DB-IP city lite: city)."""
    if not isinstance(rec, dict):
        return None
    c = rec.get("city")
    if isinstance(c, dict) and isinstance(c.get("names"), dict) and isinstance(c["names"].get("en"), str):
        return ["city", "names", "en"]
    if isinstance(c, str):
        return ["city"]
    return None


def asn_schema(rec) -> dict | None:
    """ASN number + organisation paths (GeoLite2-ASN, DB-IP ASN lite)."""
    if not isinstance(rec, dict):
        return None
    if "autonomous_system_number" in rec:
        return {"number": ["autonomous_system_number"], "org": ["autonomous_system_organization"]}
    if "asn" in rec:                                           # some DB-IP redistributions
        return {"number": ["asn"], "org": ["organization"] if "organization" in rec else ["org"]}
    return None


def value_at(rec, path):
    cur = rec
    for k in path or []:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


KINDS = ("country", "city", "asn")
KIND_NAMES = {
    "country": ("GeoLite2-Country.mmdb", "GeoIP2-Country.mmdb", "dbip-country-lite.mmdb", "dbip-country.mmdb"),
    "city": ("GeoLite2-City.mmdb", "GeoIP2-City.mmdb", "dbip-city-lite.mmdb", "dbip-city.mmdb"),
    "asn": ("GeoLite2-ASN.mmdb", "GeoIP2-ISP.mmdb", "dbip-asn-lite.mmdb", "dbip-asn.mmdb"),
}


def kind_of(path: str, meta: dict, rec) -> str | None:
    """asn | city | country from the database type and a sample record."""
    t = str((meta or {}).get("database_type") or "").lower()
    base = os.path.basename(path).lower()
    if asn_schema(rec) or "asn" in t or "-isp" in t or "asn" in base:
        return "asn" if (asn_schema(rec) or not country_schema(rec)) else "country"
    if city_schema(rec) or "city" in t:
        return "city"
    if country_schema(rec):
        return "country"
    return None


def country_of(rec, schema) -> str | None:
    cur = rec
    for k in schema or []:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur if isinstance(cur, str) else None


def inspect(path: str, ips=None) -> dict:
    """{ok, file, kind (country|city|asn), type, build_epoch, build_date, ip_version, schema
    (country code path), city_schema, asn_schema, probe (ip → country code, or "AS<n> <org>"
    for an ASN database), city_probe (ip → city name), error}. A country/city database is
    ok when a country code can be read; an ASN database when the AS number can."""
    out = {"ok": False, "file": path, "kind": None, "type": None, "build_epoch": None, "build_date": None,
           "schema": None, "city_schema": None, "asn_schema": None, "probe": {}, "city_probe": {}, "error": None,
           "size": None}
    try:
        out["size"] = os.path.getsize(path)
        r = Reader(path)
        out["type"] = str(r.meta.get("database_type") or "")[:80]
        ep = r.meta.get("build_epoch")
        if isinstance(ep, int):
            out["build_epoch"] = ep
            out["build_date"] = time.strftime("%Y-%m-%d", time.gmtime(ep))
        out["ip_version"] = r.ip_version
        schema = cschema = aschema = None
        sample = None
        for ip in list(ips or []) + PROBE_IPS:
            try:
                rec = r.lookup(ip)
            except ValueError:
                continue
            if rec is None:
                continue
            sample = sample or rec
            schema = schema or country_schema(rec)
            cschema = cschema or city_schema(rec)
            aschema = aschema or asn_schema(rec)
            if ips and ip in ips or len(out["probe"]) < 3:
                if aschema and not schema:
                    n, o = value_at(rec, aschema["number"]), value_at(rec, aschema["org"])
                    out["probe"][ip] = (f"AS{n}" + (f" {o}" if o else "")) if n is not None else None
                else:
                    out["probe"][ip] = country_of(rec, schema) if schema else None
                    c = value_at(rec, cschema) if cschema else None
                    if isinstance(c, str):
                        out["city_probe"][ip] = c
        if not (schema or aschema):
            first = r.first_record()
            sample = sample or first
            schema, cschema, aschema = country_schema(first), city_schema(first), asn_schema(first)
        out["kind"] = kind_of(path, r.meta, sample)
        if out["kind"] == "asn":
            out["asn_schema"] = aschema
            out["ok"] = bool(aschema)
            if not aschema:
                out["error"] = "no AS number in the records"
            return out
        if not schema:
            out["error"] = "no country code in the records (an ISP database?)"
            return out
        out["schema"] = schema
        out["city_schema"] = cschema
        out["ok"] = True
    except FileNotFoundError:
        out["error"] = "file not found"
    except PermissionError:
        out["error"] = "permission denied (SELinux label or file mode?)"
    except (MMDBError, IndexError, struct.error, UnicodeDecodeError) as e:
        out["error"] = f"unreadable: {e}"
    return out


def find(paths) -> str | None:
    """First usable database among files / directories (directories searched by
    preferred name, then any *.mmdb)."""
    for p in paths:
        if not p:
            continue
        if os.path.isfile(p):
            return p
        if os.path.isdir(p):
            for n in NAMES:
                if os.path.isfile(os.path.join(p, n)):
                    return os.path.join(p, n)
            for n in sorted(os.listdir(p)):
                if n.endswith(".mmdb") and os.path.isfile(os.path.join(p, n)):
                    return os.path.join(p, n)
    return None


def _candidates(paths) -> list[str]:
    """Every *.mmdb file in the given files / directories (a file also brings the other
    databases of its folder: setup-waf.sh mounts /u01/.../geoip/GeoLite2-Country.mmdb,
    and the customer keeps City and ASN next to it)."""
    out: list[str] = []
    for p in paths:
        if not p:
            continue
        dirs = []
        if os.path.isfile(p):
            out.append(p)
            dirs.append(os.path.dirname(p))
        elif os.path.isdir(p):
            dirs.append(p)
        for d in dirs:
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for n in names:
                f = os.path.join(d, n)
                if n.lower().endswith(".mmdb") and os.path.isfile(f) and f not in out:
                    out.append(f)
    return out


def find_all(paths) -> dict:
    """{country: report|None, city: report|None, asn: report|None} — the best usable
    database of each kind (preferred file names first, then whatever inspect() says it
    is). A City database also answers the country when no Country database exists; the
    caller decides. Reports are inspect() results."""
    found: dict = {"country": None, "city": None, "asn": None}
    files = _candidates(paths)
    ranked: dict = {k: [] for k in KINDS}
    for f in files:
        rep = inspect(f)
        if not rep["ok"] or rep["kind"] not in KINDS:
            continue
        pref = KIND_NAMES[rep["kind"]]
        base = os.path.basename(f)
        rank = pref.index(base) if base in pref else len(pref)
        ranked[rep["kind"]].append((rank, -(rep.get("build_epoch") or 0), f, rep))
    for k in KINDS:
        if ranked[k]:
            found[k] = sorted(ranked[k], key=lambda x: (x[0], x[1], x[2]))[0][3]
    return found


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    if os.path.isdir(sys.argv[1]):
        print(json.dumps(find_all([sys.argv[1]]), indent=1))
        sys.exit(0)
    rep = inspect(sys.argv[1], sys.argv[2:])
    print(json.dumps(rep, indent=1))
    sys.exit(0 if rep["ok"] else 1)
