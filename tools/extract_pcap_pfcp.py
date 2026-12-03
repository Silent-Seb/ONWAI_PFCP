#!/usr/bin/env python3
"""Extract the PFCP datagrams of a capture as hex, one per line, for crates/pfcp-msg/tests/captures/*.txt.

    python3 -I tools/extract_pcap_pfcp.py CAPTURE.pcap --interface N4 [--replace OLD_IP=NEW_IP ...] [--replace-text OLD=NEW ...] > crates/pfcp-msg/tests/captures/NAME.txt

Standard library only. Reads classic pcap (Ethernet, Linux cooked v1/v2, raw IP; save a pcapng with `editcap -F pcap`), IPv4 and IPv6,
UDP datagrams with source or destination port 8805. Fragmented IP packets are skipped (and reported). The first line of the output is
`# interface: N4` (Sxa, Sxb, Sxc, N4 or N4mb): the reference point whose tables the messages follow, which a capture does not say.
Each other line is `<frame> <direction> | <hex of the UDP payload>`; the direction is `->` for the sender of the first datagram and
`<-` for the other. A datagram may hold several bundled messages (clause 6.5).

`--replace OLD=NEW` swaps an IP address (4 or 16 octets) inside the payloads, e.g. a public address for an RFC 5737 documentation
address; addresses in PFCP are fixed-size fields (Node ID, F-SEID, F-TEID, UE IP Address, ...), so the encoding stays valid.
`--replace-text OLD=NEW` does the same for an ASCII string of equal length (an APN, a URL). The script fails if an address or string
is not found, so a typo cannot go unnoticed. The ASCII strings of 4 or more characters that remain in the payloads are listed on
stderr: read them before committing a capture (operator names, subscriber identifiers, product names).
"""
import ipaddress
import re
import struct
import sys

PFCP_PORT = 8805


def packets(data):
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        end = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        end = ">"
    else:
        sys.exit("not a classic pcap file (pcapng is not supported: save as pcap)")
    linktype = struct.unpack(end + "I", data[20:24])[0]
    pos, n = 24, 0
    while pos + 16 <= len(data):
        _, _, incl, _ = struct.unpack(end + "IIII", data[pos : pos + 16])
        n += 1
        yield n, linktype, data[pos + 16 : pos + 16 + incl]
        pos += 16 + incl


def udp_payload(linktype, pkt, frame):
    """(source address, payload) of a UDP datagram on port 8805, else None."""
    ethertype = None
    if linktype == 1:  # Ethernet
        ethertype, pkt = pkt[12:14], pkt[14:]
    elif linktype == 113:  # Linux cooked v1
        ethertype, pkt = pkt[14:16], pkt[16:]
    elif linktype == 276:  # Linux cooked v2
        ethertype, pkt = pkt[0:2], pkt[20:]
    elif linktype == 101:  # raw IP
        ethertype = b"\x08\x00" if pkt[0] >> 4 == 4 else b"\x86\xdd"
    else:
        sys.exit(f"unsupported link type {linktype}")
    if ethertype == b"\x08\x00":
        ihl = (pkt[0] & 0xF) * 4
        if pkt[9] != 17:
            return None
        if struct.unpack(">H", pkt[6:8])[0] & 0x3FFF:  # more fragments or an offset
            print(f"# frame {frame}: fragmented IP packet skipped", file=sys.stderr)
            return None
        src, udp = pkt[12:16], pkt[ihl:struct.unpack(">H", pkt[2:4])[0]]
    elif ethertype == b"\x86\xdd":
        if pkt[6] != 17:  # next header: extension headers are not followed
            return None
        src, udp = pkt[8:24], pkt[40 : 40 + struct.unpack(">H", pkt[4:6])[0]]
    else:
        return None
    sport, dport, length = struct.unpack(">HHH", udp[:6])
    if PFCP_PORT not in (sport, dport):
        return None
    return src, udp[8:length]


def main(argv):
    replace, files, interface = [], [], None
    it = iter(argv)
    for a in it:
        if a == "--interface":
            interface = next(it)
        elif a == "--replace":
            old, new = next(it).split("=")
            o, n = ipaddress.ip_address(old).packed, ipaddress.ip_address(new).packed
            if len(o) != len(n):
                sys.exit("--replace needs two addresses of the same family")
            replace.append((o, n, old))
        elif a == "--replace-text":
            old, new = next(it).split("=")
            if len(old) != len(new):
                sys.exit("--replace-text needs strings of equal length")
            replace.append((old.encode("ascii"), new.encode("ascii"), old))
        else:
            files.append(a)
    if len(files) != 1 or interface not in ("Sxa", "Sxb", "Sxc", "N4", "N4mb"):
        sys.exit(__doc__)
    data = open(files[0], "rb").read()
    found = []
    for frame, linktype, pkt in packets(data):
        parsed = udp_payload(linktype, pkt, frame)
        if parsed is not None:
            found.append((frame, *parsed))
    if not found:
        sys.exit("no PFCP datagrams found")
    first = found[0][1]
    used = {old: 0 for _, _, old in replace}
    lines = [f"# interface: {interface}"]
    texts = set()
    for frame, src, payload in found:
        for a, b, old in replace:
            used[old] += payload.count(a)
            payload = payload.replace(a, b)
        texts.update(m.decode("ascii") for m in re.findall(rb"[ -~]{4,}", payload))
        lines.append(f"{frame} {'->' if src == first else '<-'} | {payload.hex()}")
    for old, n in used.items():
        if n == 0:
            sys.exit(f"{old} does not occur in any datagram")
        print(f"# {old}: replaced {n} time(s)", file=sys.stderr)
    if texts:
        print("# ASCII strings left in the payloads (review them): " + ", ".join(sorted(texts)), file=sys.stderr)
    print("\n".join(lines))


main(sys.argv[1:])
