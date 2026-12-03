#!/usr/bin/env python3 -I
"""Walk a 3GPP .docx (stdlib only): yields paragraphs and tables in document order.

Used by extract_29244_model.py; run directly to dump the text:  python3 -I tools/docx_text.py file.docx > out.txt
Never commit the output (the specification text is not vendored)."""
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _text(el):
    """Text of a paragraph or cell element; w:tab and w:br become a space, w:noBreakHyphen a hyphen."""
    out = []
    for n in el.iter():
        if n.tag == W + "t":
            out.append(n.text or "")
        elif n.tag in (W + "tab", W + "br"):
            out.append(" ")
        elif n.tag == W + "noBreakHyphen":
            out.append("-")
    return "".join(out)


def _style(p):
    ppr = p.find(W + "pPr")
    if ppr is not None:
        st = ppr.find(W + "pStyle")
        if st is not None:
            return st.get(W + "val")
    return ""


def _table(tbl):
    """Rows of cells; a cell is {'text', 'span' (gridSpan), 'vmerge' (None | 'restart' | 'continue')}."""
    rows = []
    for tr in tbl.findall(W + "tr"):
        row = []
        for tc in tr.findall(W + "tc"):
            pr = tc.find(W + "tcPr")
            span, vm = 1, None
            if pr is not None:
                gs = pr.find(W + "gridSpan")
                if gs is not None:
                    span = int(gs.get(W + "val"))
                v = pr.find(W + "vMerge")
                if v is not None:
                    vm = v.get(W + "val") or "continue"
            paras = [_text(p).strip() for p in tc.iter(W + "p")]
            row.append({"text": " ".join(x for x in paras if x), "span": span, "vmerge": vm})
        rows.append(row)
    return rows


def blocks(path):
    """Yield ('p', style, text) and ('t', rows) in document order."""
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    body = root.find(W + "body")
    for el in body:
        if el.tag == W + "p":
            t = _text(el).strip()
            if t:
                yield ("p", _style(el), t)
        elif el.tag == W + "tbl":
            yield ("t", _table(el))


if __name__ == "__main__":
    for b in blocks(sys.argv[1]):
        if b[0] == "p":
            print(f"[{b[1]}] {b[2]}")
        else:
            for r in b[1]:
                print("  | " + " | ".join(c["text"] + (f" <span {c['span']}>" if c["span"] > 1 else "") for c in r))
