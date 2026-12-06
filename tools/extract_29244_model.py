#!/usr/bin/env python3 -I
"""Extract the structure tables of 3GPP TS 29.244 into specs/model/*.json (stdlib only).

    python3 -I tools/extract_29244_model.py <29244-k10.docx> <out-dir> [--check]

Produces (all deterministic, sorted by document order; the explanatory text of the spec is NOT copied except the short
"Condition / Comment" column, which is only searched for multiplicity and "See Table x" and never stored):

  message_types.json   Table 7.3-1   [{type, name, appl:{sxa,sxb,sxc,n4,n4mb}}]
  ie_types.json        Table 8.1.2-1 [{type, name, ref, fixed_octets}]
  features.json        Tables 8.2.25-1 (UP Function Features) and 8.2.58-1 (CP Function Features): {"up": [...], "cp": [...]} of
                       {octet, bit, name, interfaces:[sxa,...], mo} (the description text is not stored)
  tables.json          Tables 7.4.x / 7.5.x: every message table and every grouped-IE table
                       [{id, idx, caption, kind: message|grouped, message (type), ie_type + ie_name (grouped), same_as?,
                         rows:[{name, p, cont, ie_type (label), ie (resolved IE type value), see, multi, notes, appl}]}]
                       `multi` is a heuristic on the Condition/Comment text ("Several IEs with the same IE type may be present");
                       `cont` marks a further line of the previous row (same IE, other presence/interfaces).

--check re-extracts and compares with the files already in <out-dir> (exit 1 on a difference).
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx_text import blocks  # noqa: E402

# The spec leaves a presence cell blank; the comment of the row ("This IE shall be present if ...") makes it Conditional.
PRESENCE_FIXES = {("7.5.4.1-1", "RAT Type"): "C"}
# The Appl. columns of a row that contradict the specification itself: Table 7.5.2.3-1 (Create FAR) marks the Redundant Transmission
# Forwarding Parameters for no interface, while its comment says "This IE shall be present when the Apply Action requests the packets
# to be duplicated for redundant transmission and the Forwarding Parameters IE is included", clause 5.2.3.1 ("by setting the DFRT flag and
# by provisioning the Redundant Transmission Forwarding Parameters IE") says the CP function provisions it, and the Update FAR table
# (7.5.4.3-1) has it on N4. The interfaces named here are set to applicable.
APPL_FIXES = {("7.5.2.3-1", "Redundant Transmission Forwarding Parameters"): ["n4"]}
# Rows that are repeatable although the comment has none of the phrases of MULTI: the comment of the Update form says "this IE shall contain
# the list of all the URR IDs / QER IDs to be associated to the PDR / to this access", and the Create form of the same IE says "Several IEs
# within the same IE type may be present to represent a list of URRs / QERs". The Update URR says of the Additional Monitoring Time "The CP
# function shall provide the full set of Additional Monitoring Times IE(s)", as the Create URR has several of them.
MULTI_FIXES = {
    ("7.5.4.4-1", "Additional Monitoring Time"),
    ("7.5.4.2-1", "URR ID"),
    ("7.5.4.2-1", "QER ID"),
    ("7.5.4.16-2", "URR ID"),
}
# A row whose label names one IE type but whose own grouped table has another: the Packet Rate Status Report row of the Session Modification
# Response (Table 7.5.5.1-1) says just "Packet Rate Status Report", which is IE type 252 (Table 7.5.7.1-2, the Deletion Response), but its
# grouped table 7.5.5.4-1 is "Packet Rate Status Report IE within PFCP Session Modification Response", IE Type = 264, and Table 8.1.2-1 has
# that IE type with the same name. As for the Usage Report (78, 79, 80) the Modification Response has an IE type of its own.
IE_FIXES = {("7.5.5.1-1", "Packet Rate Status Report"): 264}
IFACES = ["sxa", "sxb", "sxc", "n4", "n4mb"]
# phrases of the "Condition / Comment" column that say the IE may occur several times in the same parent
MULTI = re.compile(
    r"several\s+ie[s]?\b|multiple\s+ie[s]?\b|more\s+than\s+one\s+ie\b|may\s+be\s+present\s+(several|multiple)\s+times"
    r"|(several|multiple)\s+(such\s+)?(ie|instance)s?\s+(with|within|of)|one\s+or\s+more\s+ie\b|several\s+times"
    # "Two IEs with the same IE type ...", "Up to two IEs with the same IE type may be present", "This IE may be present up to 16 times",
    # "One IE with this type shall be included per PDR ID reported"
    r"|\btwo\s+ies\s+with\s+the\s+same\s+ie\s+type|\bup\s+to\s+(two|\d+)\s+ies\b|\bpresent\s+up\s+to\s+\d+\s+times\b"
    r"|\bone\s+ie\s+with\s+this\s+type\s+shall\s+be\s+included\s+per\b",
    re.I,
)


def norm(s):
    s = s.replace(" ", " ").replace("‑", "-").replace("–", "-").replace("’", "'")
    return re.sub(r"\s+", " ", s).strip()


def mark(cell):
    """Applicability cell: X, -, or several of them (a flags IE listed per flag): applicable if any token is X."""
    toks = cell.split()
    if any(t not in ("X", "-") for t in toks):
        raise ValueError(f"unexpected applicability mark {cell!r}")
    return "X" in toks


def first_sentence(t, limit=160):
    t = norm(t)
    m = re.match(r"(.+?[.;])(\s|$)", t)
    return (m.group(1) if m else t)[:limit]


def parse_message_types(rows):
    out = []
    for r in rows:
        c = [x["text"] for x in r]
        if len(c) == 7 and re.fullmatch(r"\d+", c[0]):
            out.append({"type": int(c[0]), "name": norm(c[1]), "appl": {k: mark(v) for k, v in zip(IFACES, c[2:])}})
        elif len(c) >= 2 and re.fullmatch(r"\d+", c[0]) and c[1].startswith("Reserved"):
            out.append({"type": int(c[0]), "name": "Reserved", "appl": {k: False for k in IFACES}})
    return out


def parse_ie_types(rows):
    out = []
    for r in rows:
        c = [x["text"] for x in r]
        if len(c) >= 2 and re.fullmatch(r"\d+", c[0]):
            out.append({"type": int(c[0]), "name": norm(c[1]), "ref": norm(c[2]) if len(c) > 2 else "",
                        "fixed_octets": norm(c[3]) if len(c) > 3 else ""})
    return out


def parse_ie_table(caption, rows, anomalies):
    tid = re.match(r"Table (7\.[45]\.[\d.]+-\d+)\.?:\s*(.*)", caption)
    table = {"id": tid.group(1), "caption": norm(tid.group(2)), "kind": "message", "message": None, "ie_type": None, "rows": []}
    # header: the row whose first cell is "Information elements"; the next row names the interfaces
    start = None
    for i, r in enumerate(rows):
        t = r[0]["text"].lower()
        m = ROW_IE.match(norm(r[-1]["text"])) if len(r) >= 2 and r[0]["text"].lower().startswith("octet") else None
        if m:
            table["kind"] = "grouped"
            table["ie_type"] = int(m.group(2))
            table["ie_name"] = norm(m.group(1))
        if t.startswith("information elements"):
            start = i + 2
            break
    if start is None:
        anomalies.append((table["id"], "no header row"))
        return table
    for r in rows[start:]:
        c = [norm(x["text"]) for x in r]
        same = re.match(r"Same IEs and requirements as defined in Table (7\.[\d.]+-\d+)", c[0]) if c else None
        if same:
            table["same_as"] = same.group(1)
            continue
        if len(r) == 1 or (len(r) >= 1 and r[0]["span"] >= 5):
            continue  # NOTE rows
        if len(c) != 9:
            anomalies.append((table["id"], f"row with {len(c)} cells: {c[:3]}"))
            continue
        name, p, comment = c[0], c[1], c[2]
        cont = r[0]["vmerge"] == "continue" or (name == "" and table["rows"])
        if cont:  # same IE, a further line for it (other presence / interfaces): inherit name and IE type
            name = table["rows"][-1]["name"]
            if not c[8]:
                c[8] = table["rows"][-1]["ie_type"]
        elif not c[8]:
            c[8] = name  # blank "IE Type" cell: the IE type is the IE itself
        if p == "" and (table["id"], name) in PRESENCE_FIXES:
            p = PRESENCE_FIXES[(table["id"], name)]  # the spec leaves the cell blank
        if p not in ("M", "C", "O", "CO", "C/O"):
            anomalies.append((table["id"], f"presence {p!r} in row {name!r}"))
        try:
            appl = {k: mark(v) for k, v in zip(IFACES, c[3:8])}
        except ValueError as e:
            anomalies.append((table["id"], f"{e} in row {name!r}"))
            continue
        for k in APPL_FIXES.get((table["id"], name), []):
            appl[k] = True
        note = re.findall(r"\(NOTE\s*(\d+)\)", comment)
        table["rows"].append({"name": name, "p": p, "cont": cont, "ie_type": c[8], "appl": appl,
                              "see": sorted(set(re.findall(r"Table (7\.[\d.]+-\d+)", comment))),
                              "multi": bool(MULTI.search(comment)) or (table["id"], name) in MULTI_FIXES,
                              "notes": sorted(set(note))})
    return table


# Table 7.3-1 spells message type 17 "Modifcation"
MSG_TYPO = {"PFCP Session Set Modifcation Response": "PFCP Session Set Modification Response"}


# the octet row of a grouped IE table: "Create PDR IE Type = 1(decimal)", "Update Traffic Endpoint Type = 129 (decimal)",
# "Direct Reporting Information = 295 (decimal)"
ROW_IE = re.compile(r"(.+?)\s*(?:IE\s+)?(?:Type\s*)?=\s*(\d+)\s*\(?\s*decimal", re.I)


def key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def base_key(name):
    """Name without a context suffix: '(Session Modification Response)', ' IE within ...', ' in GTP-U Path QoS Report'."""
    n = re.sub(r"\(.*?\)", "", name)
    n = re.split(r"\s+(?:IE\s+)?(?:within|in)\s+", n, maxsplit=1)[0]
    return key(n)


# IE type labels in the tables that differ from Table 8.1.2-1 beyond case/punctuation/context (typos in the spec), by label
ALIASES = {
    "Redundant Transmission Detection Parameters": "Redundant Transmission Parameters",
    "DNN": "APN/DNN",
    "MAC Addressed Detected": "MAC Addresses Detected",
}


class Resolver:
    def __init__(self, ies):
        self.by_key, self.by_base, self.by_table = {}, {}, {}
        self.names = {}
        for i in ies:
            if i["name"] in ("Reserved", "Spare") or i["name"].startswith("Void"):
                continue
            self.names[i["type"]] = i["name"]
            self.by_key.setdefault(key(i["name"]), []).append(i["type"])
            self.by_base.setdefault(base_key(i["name"]), []).append(i["type"])
            for t in re.findall(r"Table (7\.[\d.]+-\d+)", i["ref"]):
                self.by_table[t] = i["type"]
        self.by_name = {n: t for t, n in self.names.items()}

    def resolve(self, label, see, table, name=""):
        """IE type value for a row label (falling back to the row's own name); `see` are the tables the row's comment
        points to (that pins a grouped IE)."""
        found = self._resolve(ALIASES.get(label, label), see, table)
        if found is None and name and name != label:
            found = self._resolve(ALIASES.get(name, name), see, table)
        return found

    def _resolve(self, label, see, table):
        for t in see:
            if t in self.by_table and key(self.names[self.by_table[t]]).startswith(base_key(label)[:12]):
                return self.by_table[t]
        k = key(label)
        if k in self.by_key and len(self.by_key[k]) == 1:
            return self.by_key[k][0]
        cands = self.by_base.get(base_key(label), [])
        if len(cands) == 1:
            return cands[0]
        if len(cands) > 1:  # same IE in several messages: the table's message picks the one whose suffix names it
            ctx = key(table["caption"])
            hit = [c for c in cands if key(re.sub(r"^.*?\((.*)\).*$|^.*?\s(?:within|in)\s+(.*)$", r"\1\2", self.names[c])) in ctx
                   and key(self.names[c]) != base_key(label)]
            if len(hit) == 1:
                return hit[0]
        return None


def parse_features(rows):
    out = []
    for r in rows:
        c = [norm(x["text"]) for x in r]
        m = re.fullmatch(r"(\d+)/(\d)", c[0]) if c else None
        if not m or len(c) < 4:
            continue
        ifs = [i.strip().lower().replace("-", "") for i in re.split(r"[,/]", c[2]) if i.strip()]
        out.append({"octet": int(m.group(1)), "bit": int(m.group(2)), "name": c[1], "interfaces": ifs, "mo": c[3].split()[0]})
    return out


def extract(path):
    anomalies = []
    msg_rows = ie_rows = None
    feats = {}
    tables = []
    cur = None
    for b in blocks(path):
        if b[0] == "p":
            cur = re.sub(r"^T (?=Table)", "", norm(b[2])) if b[1] == "TH" else None
            continue
        if cur is None:
            continue
        if cur.startswith("Table 7.3-1:"):
            msg_rows = b[1]
        elif cur.startswith("Table 8.2.25-1:"):
            feats["up"] = parse_features(b[1])
        elif cur.startswith("Table 8.2.58-1:"):
            feats["cp"] = parse_features(b[1])
        elif cur.startswith("Table 8.1.2-1:"):
            ie_rows = b[1]
        elif re.match(r"Table 7\.[45]\.[\d.]+-\d+\.?:", cur):
            tables.append(parse_ie_table(cur, b[1], anomalies))
        cur = None
    msgs, ies = parse_message_types(msg_rows), parse_ie_types(ie_rows)
    res = Resolver(ies)
    bykey = {key(re.sub(r"^PFCP\s+", "", MSG_TYPO.get(m["name"], m["name"]))): m for m in msgs}
    for m in msgs:
        m["name"] = MSG_TYPO.get(m["name"], m["name"])
    for idx, t in enumerate(tables):
        t["idx"] = idx
        if t["kind"] == "message":
            mm = re.match(r"Information Elements in (?:a |an )?(?:PFCP )?(.+)$", t["caption"])
            if mm:  # a message's own table
                m = bykey.get(key(mm.group(1)))
                if m is None:
                    anomalies.append((t["id"], f"message table of unknown message {mm.group(1)!r}"))
                else:
                    t["message"] = m["type"]
            else:  # a grouped IE whose table has no "IE Type = n" row: the IE table points at it
                t["kind"] = "grouped"
                t["ie_type"] = res.by_table.get(t["id"])
                if t["ie_type"] is None:
                    anomalies.append((t["id"], "grouped IE table that Table 8.1.2-1 does not reference"))
        if t["kind"] == "grouped" and "ie_name" not in t and t["ie_type"] is not None:
            t["ie_name"] = res.names[t["ie_type"]]
    for t in tables:
        for r in t["rows"]:
            r["ie"] = IE_FIXES.get((t["id"], r["name"])) or res.resolve(r["ie_type"], r["see"], t, r["name"])
    return msgs, ies, tables, anomalies, feats


def verify(msgs, ies, tables, anomalies):
    errs = []
    real_msgs = [m for m in msgs if m["name"] != "Reserved"]
    if len(real_msgs) != 25:
        errs.append(f"expected 25 message types, got {len(real_msgs)}")
    named = [i for i in ies if i["name"] not in ("Reserved", "Spare") and not i["name"].startswith("Void")]
    if len(named) != 406:
        errs.append(f"expected 406 defined IE types, got {len(named)}")
    if [i["type"] for i in ies] != list(range(len(ies))):
        errs.append("IE type values are not 0..n contiguous")
    for t in tables:
        for r in t["rows"]:
            if r["ie"] is None:
                errs.append(f"{t['id']}: row {r['name']!r} (label {r['ie_type']!r}) matches no single IE type")
    defined = {i["type"] for i in ies}
    grouped = {t["ie_type"] for t in tables if t["kind"] == "grouped"}
    for i in ies:
        if re.search(r"Table 7\.", i["ref"]) and i["type"] not in grouped:
            errs.append(f"IE type {i['type']} {i['name']!r} points to {i['ref']!r} but no table was extracted for it")
    for t in tables:
        if t["kind"] == "grouped" and t["ie_type"] not in defined:
            errs.append(f"{t['id']}: grouped IE type {t['ie_type']} is not in Table 8.1.2-1")
    have = sorted(t["message"] for t in tables if t["kind"] == "message")
    want = sorted(m["type"] for m in real_msgs if m["type"] != 11)  # the Version Not Supported Response carries no IEs
    if have != want:
        errs.append(f"message tables {have} do not cover the message types {want}")
    for t in tables:
        if not t["rows"] and "same_as" not in t:
            errs.append(f"{t['id']}: table without rows")
        if "same_as" in t and t["same_as"] not in {x["id"] for x in tables}:
            errs.append(f"{t['id']}: 'same as' unknown table {t['same_as']}")
    for a in anomalies:
        errs.append(f"anomaly {a}")
    return errs


def verify_features(feats):
    errs = []
    for k, rows in feats.items():
        seen = set()
        for f in rows:
            if (f["octet"], f["bit"]) in seen or not 1 <= f["bit"] <= 8 or f["octet"] < 5:
                errs.append(f"feature table {k}: bad or duplicate {f['octet']}/{f['bit']}")
            seen.add((f["octet"], f["bit"]))
            if not f["interfaces"] or any(i not in ("sxa", "sxb", "sxc", "n4", "n4mb") for i in f["interfaces"]):
                errs.append(f"feature table {k}: interfaces of {f['name']}: {f['interfaces']}")
    if set(feats) != {"up", "cp"}:
        errs.append("feature tables 8.2.25-1 / 8.2.58-1 not found")
    return errs


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        sys.exit(2)
    docx, out = args
    msgs, ies, tables, anomalies, feats = extract(docx)
    errs = verify(msgs, ies, tables, anomalies) + verify_features(feats)
    for e in errs:
        print("ERROR:", e)
    files = {"message_types.json": msgs, "ie_types.json": ies, "tables.json": tables, "features.json": feats}
    if "--check" in sys.argv:
        bad = 0
        for n, d in files.items():
            cur = open(os.path.join(out, n), encoding="utf8").read() if os.path.exists(os.path.join(out, n)) else ""
            if cur != json.dumps(d, indent=1, ensure_ascii=False) + "\n":
                print("DIFFERS:", n)
                bad += 1
        sys.exit(1 if bad or errs else 0)
    if errs:
        sys.exit(1)
    os.makedirs(out, exist_ok=True)
    toml = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--toml=")]
    if toml:
        sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
        lines = ["# Pinned inputs and outputs of tools/extract_29244_model.py (rewritten by it with --toml=<this file>).",
                 "# The Word document is not vendored: download it, check the hash, and run the tool to regenerate specs/model/.", "",
                 "[spec]", 'title = "3GPP TS 29.244, Interface between the Control Plane and the User Plane nodes; Stage 3"',
                 'release = "Rel-20"', 'version = "20.1.0"', 'file = "29244-k10.docx"',
                 'source = "https://www.3gpp.org/ftp/Specs/archive/29_series/29.244/"',
                 f'sha256 = "{sha(open(docx, "rb").read())}"', "", "[model]  # SHA-256 of the committed files in specs/model/"]
        for n, d in files.items():
            lines.append(f'"{n}" = "{sha((json.dumps(d, indent=1, ensure_ascii=False) + chr(10)).encode("utf8"))}"')
        open(toml[0], "w", encoding="utf8").write("\n".join(lines) + "\n")
    for n, d in files.items():
        with open(os.path.join(out, n), "w", encoding="utf8") as f:
            f.write(json.dumps(d, indent=1, ensure_ascii=False) + "\n")
    print(f"{len(msgs)} message rows, {len(ies)} IE types, {len(tables)} tables "
          f"({sum(t['kind'] == 'message' for t in tables)} message, {sum(t['kind'] == 'grouped' for t in tables)} grouped), "
          f"{sum(len(t['rows']) for t in tables)} rows")
    for n in files:
        print(n, hashlib.sha256(open(os.path.join(out, n), "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
