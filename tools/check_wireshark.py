#!/usr/bin/env python3
"""Have Wireshark's PFCP dissector check a capture, and compare what it sees with an independent reading of the octets.

    python3 -I tools/check_wireshark.py [CAPTURE.pcap ...]

Without arguments it builds the capture of `cargo run -p onwai-pfcp --example dump_pcap` (every datagram that two `Node`s exchange in a
simulated PDU session) and checks that. `tshark` (Wireshark 4 or later) has to be on the PATH; the script exits with 77 and a message if
it is not (so that CI hosts without it skip the check).

For every capture it checks that
  * the dissector reports nothing malformed and no expert info of severity warning or error;
  * the message types, sequence numbers, SEIDs (header and F-SEID IEs) and the IE types (grouped IEs included, in document order) that Wireshark sees are the
    ones a 40-line reading of TS 29.244 clause 7.2 and 8.1 in this script finds in the datagrams (the script knows which IE types are
    grouped from `specs/model/tables.json`).
Only the standard library is used.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def grouped_types():
    with open(os.path.join(ROOT, "specs", "model", "tables.json")) as f:
        tables = json.load(f)
    return {t["ie_type"] if isinstance(t["ie_type"], int) else None for t in tables if t["kind"] == "grouped"} - {None}


def payloads(pcap):
    """The UDP payloads (port 8805) of a classic pcap with Ethernet frames, via tshark so that pcapng works too."""
    out = subprocess.run(
        ["tshark", "-r", pcap, "-T", "fields", "-e", "frame.number", "-e", "udp.payload", "-Y", "udp.port == 8805"],
        check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        n, _, hexdata = line.partition("\t")
        yield int(n), bytes.fromhex(hexdata.replace(":", ""))


def read_ies(buf, grouped, found, seids):
    """Append the IE types in document order; the SEIDs of F-SEID IEs (type 57: flags, then 8 octets) go to `seids` (Wireshark has one
    field `pfcp.seid` for them and for the header)."""
    pos = 0
    while pos < len(buf):
        t = int.from_bytes(buf[pos:pos + 2], "big")
        n = int.from_bytes(buf[pos + 2:pos + 4], "big")
        found.append(t)
        if t == 57:
            seids.append(int.from_bytes(buf[pos + 5:pos + 13], "big"))
        if t in grouped:
            read_ies(buf[pos + 4:pos + 4 + n], grouped, found, seids)
        pos += 4 + n


def expected(data, grouped):
    """(message types, sequence numbers, SEIDs, IE types) of one UDP payload, bundled messages included (clause 7.2.1A)."""
    types, seqs, seids, ies = [], [], [], []
    pos = 0
    while pos < len(data):
        flags = data[pos]
        s = flags & 1
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        end = pos + 4 + length
        types.append(data[pos + 1])
        h = pos + 4
        if s:
            seids.append(int.from_bytes(data[h:h + 8], "big"))
            h += 8
        seqs.append(int.from_bytes(data[h:h + 3], "big"))
        read_ies(data[h + 4:end], grouped, ies, seids)
        pos = end
    return types, seqs, seids, ies


def check(pcap):
    grouped = grouped_types()
    problems = []
    js = json.loads(subprocess.run(["tshark", "-r", pcap, "-T", "json"], check=True, capture_output=True, text=True).stdout)

    def walk(o, frame):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "_ws.malformed" or k.startswith("_ws.malformed"):
                    problems.append(f"frame {frame}: malformed: {str(v)[:120]}")
                if k == "_ws.expert" or k.startswith("_ws.expert"):
                    text = json.dumps(v)
                    if any(f'"{s}"' in text for s in ("Warning", "Error")):
                        problems.append(f"frame {frame}: expert info: {text[:200]}")
                walk(v, frame)
        elif isinstance(o, list):
            for x in o:
                walk(x, frame)

    for pkt in js:
        frame = pkt["_source"]["layers"]["frame"]["frame.number"]
        # a real capture holds other protocols too (GTP-U, HTTP/2, NGAP): only the frames Wireshark reads as PFCP are judged
        if "pfcp" not in pkt["_source"]["layers"]:
            continue
        walk(pkt["_source"]["layers"], frame)

    def fields(name):
        out = subprocess.run(
            ["tshark", "-r", pcap, "-T", "fields", "-e", "frame.number", "-e", name, "-E", "occurrence=a", "-E", "separator=;",
             "-Y", "pfcp"], check=True, capture_output=True, text=True).stdout
        res = {}
        for line in out.splitlines():
            n, _, v = line.partition(";")
            res[int(n)] = [x for x in v.split(",") if x != ""]
        return res

    seen = {k: fields(f"pfcp.{k}") for k in ("msg_type", "seqno", "seid", "ie_type")}
    count = 0
    for frame, data in payloads(pcap):
        types, seqs, seids, ies = expected(data, grouped)
        mine = {"msg_type": [str(x) for x in types], "seqno": [str(x) for x in seqs], "ie_type": [str(x) for x in ies]}
        count += len(types)
        for k, v in mine.items():
            if [int(x) for x in seen[k].get(frame, [])] != [int(x) for x in v]:
                problems.append(f"frame {frame}: {k}: wireshark {seen[k].get(frame)} / octets {v}")
        theirs = [int(x, 0) for x in seen["seid"].get(frame, [])]
        if theirs != seids:
            problems.append(f"frame {frame}: seid: wireshark {theirs} / octets {seids}")
    return count, problems


# values that the capture of `dump_pcap` carries, by Wireshark field: the dissector has to read what the library wrote
BUILTIN_VALUES = {
    "pfcp.f_teid.teid": {0x0100_0001},
    "pfcp.outer_hdr_creation.teid": {0xABCD},
    "pfcp.volume_threshold.tovol": {10_000_000},
    "pfcp.volume_measurement.tovol": {4096},
    "pfcp.volume_measurement.ulvol": {1024},
    "pfcp.volume_measurement.dlvol": {3072},
    "pfcp.metric": {40, 10},
    "pfcp.mp": {2},  # the message priority of the modification request
}


def check_values(pcap):
    problems = []
    for field, want in BUILTIN_VALUES.items():
        out = subprocess.run(["tshark", "-r", pcap, "-T", "fields", "-e", field, "-E", "occurrence=a", "-E", "separator=,"],
                             check=True, capture_output=True, text=True).stdout
        got = {1 if t == "True" else 0 if t == "False" else int(t, 0) for t in re.findall(r"0x[0-9a-fA-F]+|\d+|True|False", out)}
        if not want <= got:
            problems.append(f"{field}: wireshark reads {sorted(got)}, the library wrote {sorted(want)}")
    return problems


def main():
    if shutil.which("tshark") is None:
        print("tshark not found: skipped")
        return 77
    pcaps = sys.argv[1:]
    tmp = None
    if not pcaps:
        tmp = tempfile.mkdtemp()
        out = os.path.join(tmp, "sim.pcap")
        subprocess.run(["cargo", "run", "-q", "-p", "onwai-pfcp", "--example", "dump_pcap", "--", out], cwd=ROOT, check=True)
        pcaps = [out]
    status = 0
    for p in pcaps:
        count, problems = check(p)
        if tmp:
            problems += check_values(p)
        print(f"{p}: {count} PFCP messages, {len(problems)} problems")
        for line in problems:
            print("  " + line)
            status = 1
    if tmp:
        shutil.rmtree(tmp)
    return status


if __name__ == "__main__":
    sys.exit(main())
