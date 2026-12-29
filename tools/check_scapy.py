#!/usr/bin/env python3
"""Have scapy's PFCP layer read what this library wrote: every message must parse, and scapy must rebuild exactly the same octets.

    PYTHONPATH=<dir with scapy unzipped> python3 tools/check_scapy.py [CAPTURE.pcap ...]

Without arguments it builds the capture of `cargo run -p onwai-pfcp --example dump_pcap`. IEs that scapy has no class for are listed
(scapy 2.8.0 knows about 160 IE types, TS 29.244 has 400) but do not fail the check; a message that scapy parses and builds differently
does. Exit status 77 if scapy is not importable. (scapy is GPL-2.0: it is only run, never copied; see `tools/gen_scapy_vectors.py`.)
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    from scapy.all import UDP, rdpcap
    from scapy.contrib.pfcp import PFCP
except ImportError:
    print("scapy not importable (set PYTHONPATH to an unzipped scapy wheel): skipped")
    sys.exit(77)


def unknown_ies(layer):
    found = []
    while layer is not None and layer.__class__.__name__ != "NoPayload":
        if layer.__class__.__name__ in ("IE_NotImplemented", "Raw"):
            found.append(int(getattr(layer, "ietype", 0)))
        for ie in getattr(layer, "IE_list", None) or []:
            found += unknown_ies(ie)
        layer = layer.payload
    return found


def check(pcap):
    problems, unknown, count = [], set(), 0
    for n, pkt in enumerate(rdpcap(pcap), 1):
        # a real capture holds other protocols too: only the UDP datagrams of port 8805 are PFCP
        if UDP not in pkt or 8805 not in (pkt[UDP].sport, pkt[UDP].dport):
            continue
        data = bytes(pkt[UDP].payload)
        pos = 0
        while pos < len(data):  # bundled messages (clause 6.5): scapy does not split them
            end = pos + 4 + int.from_bytes(data[pos + 2:pos + 4], "big")
            message = data[pos:end]
            pos = end
            count += 1
            parsed = PFCP(message)
            unknown.update(unknown_ies(parsed))
            if bytes(parsed) != message:
                problems.append(f"frame {n}: scapy rebuilds message type {message[1]} differently")
    return count, problems, unknown


def main():
    pcaps, tmp = sys.argv[1:], None
    if not pcaps:
        tmp = tempfile.mkdtemp()
        out = os.path.join(tmp, "sim.pcap")
        subprocess.run(["cargo", "run", "-q", "-p", "onwai-pfcp", "--example", "dump_pcap", "--", out], cwd=ROOT, check=True)
        pcaps = [out]
    status = 0
    for p in pcaps:
        count, problems, unknown = check(p)
        print(f"{p}: {count} messages, {len(problems)} problems; IE types scapy has no class for: {sorted(unknown)}")
        for line in problems:
            print("  " + line)
            status = 1
    if tmp:
        shutil.rmtree(tmp)
    return status


if __name__ == "__main__":
    sys.exit(main())
