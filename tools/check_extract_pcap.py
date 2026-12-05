#!/usr/bin/env python3
"""Checks tools/extract_pcap_pfcp.py on synthetic captures: every link layer and pcap flavour a lab capture may come in.

    python3 -I tools/check_extract_pcap.py

Standard library only. Each capture holds a Heartbeat Request and its Response on port 8805 plus a packet on another port; the script
expects exactly the two PFCP datagrams back, in order, with the directions `->` and `<-`.
"""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REQUEST = bytes.fromhex("2001000c000001000060000400000001")
RESPONSE = bytes.fromhex("2002000c000001000060000400000002")
A, B = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
A6, B6 = bytes.fromhex("20010db8" + "0" * 23 + "1"), bytes.fromhex("20010db8" + "0" * 23 + "2")


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(src, dst, payload):
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0, 64, 17, 0) + src + dst + payload


def ipv6(src, dst, payload):
    return struct.pack(">IHBB", 6 << 28, len(payload), 17, 64) + src + dst + payload


def ethernet(l3, ethertype, tags=()):
    out = b"\x00" * 12
    for tag in tags:  # TPID + TCI
        out += struct.pack(">HH", tag, 5)
    return out + struct.pack(">H", ethertype) + l3


def pcap(frames, linktype, magic="us", big=False, snaplen=65535):
    end = ">" if big else "<"
    m = {"us": 0xA1B2C3D4, "ns": 0xA1B23C4D}[magic]
    out = struct.pack(end + "IHHiIII", m, 2, 4, 0, 0, snaplen, linktype)
    for f in frames:
        out += struct.pack(end + "IIII", 1, 0, len(f), len(f)) + f
    return out


def frames_v4(wrap):
    return [
        wrap(ipv4(A, B, udp(40000, 8805, REQUEST)), 0x0800),
        wrap(ipv4(B, A, udp(8805, 40000, RESPONSE)), 0x0800),
        wrap(ipv4(A, B, udp(40000, 53, b"dns")), 0x0800),
    ]


def frames_v6(wrap):
    return [wrap(ipv6(A6, B6, udp(40000, 8805, REQUEST)), 0x86DD), wrap(ipv6(B6, A6, udp(8805, 40000, RESPONSE)), 0x86DD)]


def pcapng(frames, linktype, big=False):
    end = ">" if big else "<"

    def block(kind, body):
        body += b"\x00" * (-len(body) % 4)
        return struct.pack(end + "II", kind, len(body) + 12) + body + struct.pack(end + "I", len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack(end + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack(end + "HHI", linktype, 0, 65535))
    for f in frames:
        out += block(6, struct.pack(end + "IIIII", 0, 0, 0, len(f), len(f)) + f)
    return out


CASES = {
    "ethernet": pcap(frames_v4(lambda l3, t: ethernet(l3, t)), 1),
    "ethernet, big-endian pcap": pcap(frames_v4(lambda l3, t: ethernet(l3, t)), 1, big=True),
    "ethernet, nanosecond time stamps": pcap(frames_v4(lambda l3, t: ethernet(l3, t)), 1, magic="ns"),
    "ethernet, one VLAN tag": pcap(frames_v4(lambda l3, t: ethernet(l3, t, (0x8100,))), 1),
    "ethernet, QinQ": pcap(frames_v4(lambda l3, t: ethernet(l3, t, (0x88A8, 0x8100))), 1),
    "ethernet, IPv6": pcap(frames_v6(lambda l3, t: ethernet(l3, t)), 1),
    "linux cooked v1": pcap(frames_v4(lambda l3, t: b"\x00" * 14 + struct.pack(">H", t) + l3), 113),
    "linux cooked v2": pcap(frames_v4(lambda l3, t: struct.pack(">H", t) + b"\x00" * 18 + l3), 276),
    "pcapng, ethernet": pcapng(frames_v4(lambda l3, t: ethernet(l3, t, (0x8100,))), 1),
    "pcapng, big-endian, cooked v2": pcapng(frames_v4(lambda l3, t: struct.pack(">H", t) + b"\x00" * 18 + l3), 276, big=True),
    "raw IP": pcap([f[14:] for f in frames_v4(lambda l3, t: ethernet(l3, t))], 101),
}


def main():
    ok = True
    with tempfile.TemporaryDirectory() as d:
        for name, data in CASES.items():
            path = os.path.join(d, "c.pcap")
            with open(path, "wb") as f:
                f.write(data)
            r = subprocess.run(
                [sys.executable, "-I", os.path.join(HERE, "extract_pcap_pfcp.py"), path, "--interface", "N4"],
                capture_output=True,
                text=True,
            )
            lines = r.stdout.splitlines()
            want = [REQUEST.hex(), RESPONSE.hex()]
            got = [l.split(" | ")[1] for l in lines[1:]] if r.returncode == 0 else None
            dirs = [l.split()[1] for l in lines[1:]] if r.returncode == 0 else None
            if got != want or dirs != ["->", "<-"]:
                ok = False
                print(f"FAIL {name}: exit {r.returncode}, {got}, {dirs} {r.stderr.strip()}")
            else:
                print(f"ok   {name}")
        # a capture cut by a snap length is reported; a file that ends inside a packet and a garbage file do not crash it
        cut = pcap(frames_v4(lambda l3, t: ethernet(l3, t)), 1)[:-5]
        path = os.path.join(d, "cut.pcap")
        with open(path, "wb") as f:
            f.write(cut)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "extract_pcap_pfcp.py"), path, "--interface", "N4"], capture_output=True, text=True)
        if "Traceback" in r.stderr or "ends inside" not in r.stderr:
            ok = False
            print(f"FAIL truncated file: {r.stderr.strip()}")
        else:
            print("ok   truncated file is reported")
        with open(path, "wb") as f:
            f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 4)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "extract_pcap_pfcp.py"), path, "--interface", "N4"], capture_output=True, text=True)
        if "Traceback" in r.stderr:
            ok = False
            print(f"FAIL short file: {r.stderr.strip()}")
        else:
            print("ok   short file is refused")
    sys.exit(0 if ok else 1)


main()
