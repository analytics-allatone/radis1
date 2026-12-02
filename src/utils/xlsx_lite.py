"""A small .xlsx reader and writer with the standard library only (v9.23.0).

The server image carries no Excel library, so an uploaded .xlsx could not be read and reports could only be
CSV. An .xlsx file is a zip of XML parts; the two things RADIS needs are simple:

    read_rows(data)   -> the cell values of the first worksheet as rows of strings (None for an empty cell)
    write(sheets)     -> bytes of a workbook: {"Sheet name": [[cell, ...], ...]}; the first row of each sheet is
                         a bold header, numbers stay numbers, everything else is text

Not supported (and not needed here): formulas are read as their cached value, dates are read as Excel's serial
number, styles other than the bold header are not written.
"""
from __future__ import annotations

import io
import re
import zipfile
from typing import Iterable, Optional
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
      "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
      "p": "http://schemas.openxmlformats.org/package/2006/relationships"}
MAX_UNZIPPED = 200 * 1024 * 1024        # refuse a zip bomb


class XlsxError(ValueError):
    """The file is not a workbook this reader understands; the message says why in words."""


def _col_index(ref: str) -> int:
    n = 0
    for ch in ref:
        if ch.isalpha():
            n = n * 26 + (ord(ch.upper()) - 64)
        else:
            break
    return n - 1


def _text(node) -> str:
    return "".join(t.text or "" for t in node.iter("{%s}t" % NS["m"]))


def read_rows(data: bytes, max_rows: int = 200_000) -> list[list[Optional[str]]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise XlsxError("this is not an .xlsx file (an old .xls file must be saved as .xlsx or .csv first)") from None
    with z:
        if sum(i.file_size for i in z.infolist()) > MAX_UNZIPPED:
            raise XlsxError("the workbook is too large")
        names = set(z.namelist())
        if "xl/workbook.xml" not in names:
            raise XlsxError("this is not an Excel workbook")
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            shared = [_text(si) for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS)]
        # the first sheet in workbook order
        wb = ET.fromstring(z.read("xl/workbook.xml"))
        first = wb.find("m:sheets/m:sheet", NS)
        path = "xl/worksheets/sheet1.xml"
        if first is not None and "xl/_rels/workbook.xml.rels" in names:
            rid = first.get("{%s}id" % NS["r"])
            for rel in ET.fromstring(z.read("xl/_rels/workbook.xml.rels")).findall("p:Relationship", NS):
                if rel.get("Id") == rid:
                    target = rel.get("Target") or ""
                    path = target.lstrip("/") if target.startswith("/") else "xl/" + target
        if path not in names:
            raise XlsxError("the workbook has no readable worksheet")
        rows: list[list[Optional[str]]] = []
        for row in ET.fromstring(z.read(path)).iter("{%s}row" % NS["m"]):
            out: list[Optional[str]] = []
            for c in row.findall("m:c", NS):
                i = _col_index(c.get("r") or "") if c.get("r") else len(out)
                while len(out) < i:
                    out.append(None)
                kind, v = c.get("t"), c.find("m:v", NS)
                if kind == "inlineStr":
                    val = _text(c)
                elif v is None or v.text is None:
                    val = None
                elif kind == "s":
                    try:
                        val = shared[int(v.text)]
                    except (ValueError, IndexError):
                        val = None
                elif kind == "b":
                    val = "TRUE" if v.text == "1" else "FALSE"
                else:
                    val = v.text
                    if re.fullmatch(r"-?\d+\.0+", val or ""):
                        val = val.split(".")[0]
                if i < len(out):
                    out[i] = val
                else:
                    out.append(val)
            rows.append(out)
            if len(rows) >= max_rows:
                break
        return rows


def _col_name(i: int) -> str:
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sheet_xml(rows: Iterable[Iterable]) -> str:
    out, widths = [], {}
    for r, row in enumerate(rows):
        cells = []
        for c, v in enumerate(row):
            if v is None or v == "":
                continue
            ref = f"{_col_name(c)}{r + 1}"
            style = ' s="1"' if r == 0 else ""
            if isinstance(v, bool):
                v = "yes" if v else "no"
            if isinstance(v, (int, float)) and r > 0:
                cells.append(f'<c r="{ref}"{style}><v>{v}</v></c>')
                w = len(str(v))
            else:
                text = _BAD.sub("", str(v))
                # a cell starting with = + - @ would be run as a formula by Excel: keep it text (CSV injection)
                cells.append(f'<c r="{ref}"{style} t="inlineStr"><is><t xml:space="preserve">{escape(text)}</t></is></c>')
                w = len(text)
            widths[c] = max(widths.get(c, 8), min(w + 2, 60))
        out.append(f'<row r="{r + 1}">{"".join(cells)}</row>')
    cols = "".join(f'<col min="{c + 1}" max="{c + 1}" width="{w}" customWidth="1"/>' for c, w in sorted(widths.items()))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{NS["m"]}"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" '
            'activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
            + (f"<cols>{cols}</cols>" if cols else "") + f'<sheetData>{"".join(out)}</sheetData></worksheet>')


def write(sheets: dict) -> bytes:
    names = [re.sub(r"[\[\]\*\?/\\:]", " ", str(n))[:31] or f"Sheet{i + 1}" for i, n in enumerate(sheets)]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                             for i in range(len(names))) + "</Types>")
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   f'<Relationships xmlns="{NS["p"]}"><Relationship Id="rId1" '
                   'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   f'<workbook xmlns="{NS["m"]}" xmlns:r="{NS["r"]}"><sheets>'
                   + "".join(f'<sheet name="{escape(n, {chr(34): "&quot;"})}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, n in enumerate(names))
                   + "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   f'<Relationships xmlns="{NS["p"]}">'
                   + "".join(f'<Relationship Id="rId{i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                             f'Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(names)))
                   + f'<Relationship Id="rId{len(names) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
                   "</Relationships>")
        z.writestr("xl/styles.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   f'<styleSheet xmlns="{NS["m"]}"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
                   '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
                   '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
                   '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
                   '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
                   '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
                   '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
                   '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        for i, rows in enumerate(sheets.values()):
            z.writestr(f"xl/worksheets/sheet{i + 1}.xml", _sheet_xml(rows))
    return buf.getvalue()
