#!/usr/bin/env python3
"""Extract the PFCP datagrams of a capture as hex, one per line, for crates/pfcp-msg/tests/captures/*.txt.

    python3 -I tools/extract_pcap_pfcp.py CAPTURE.pcap --interface N4 [--replace OLD_IP=NEW_IP ...] [--replace-text OLD=NEW ...] > crates/pfcp-msg/tests/captures/NAME.txt

Standard library only. Reads pcap and pcapng (Ethernet with or without VLAN tags, Linux cooked v1/v2, raw IP; microsecond or nanosecond time stamps), IPv4 and IPv6,
UDP datagrams with source or destination port 8805. Fragmented IP packets are skipped (and reported). The first line of the output is
`# interface: N4` (Sxa, Sxb, Sxc, N4, N4mb or SxaSxb): the reference point whose tables the messages follow, which a capture does not say.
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


def pcapng_packets(data):
    """The packets of a pcapng file: Enhanced and Simple Packet Blocks, with the link type of their interface."""
    if len(data) < 12 or data[8:12] not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        sys.exit("a pcapng file without a valid section header")
    end = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    interfaces, pos, n = [], 0, 0
    while pos + 12 <= len(data):
        kind, length = struct.unpack(end + "II", data[pos : pos + 8])
        if length < 12 or length % 4 or pos + length > len(data):
            print(f"# the file ends or is damaged at octet {pos}", file=sys.stderr)
            return
        body = data[pos + 8 : pos + length - 4]
        if kind == 0x0A0D0D0A:  # a new section: its interfaces start again
            interfaces = []
        elif kind == 1:  # Interface Description Block: link type, reserved, snap length
            interfaces.append(struct.unpack(end + "HHI", body[:8])[0])
        elif kind == 6 and len(body) >= 20:  # Enhanced Packet Block
            interface, _, _, caplen, orig = struct.unpack(end + "IIIII", body[:20])
            n += 1
            pkt = body[20 : 20 + caplen]
            if caplen < orig:
                print(f"# frame {n}: captured {caplen} of {orig} octets (snap length): the PFCP message may be cut", file=sys.stderr)
            if interface < len(interfaces):
                yield n, interfaces[interface], pkt
        elif kind == 3 and interfaces:  # Simple Packet Block: always the first interface
            n += 1
            orig = struct.unpack(end + "I", body[:4])[0]
            yield n, interfaces[0], body[4 : 4 + orig]
        pos += length


def packets(data):
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from pcapng_packets(data)
        return
    # microsecond (a1b2c3d4) and nanosecond (a1b23c4d) time stamps, either byte order; only the packet headers are read
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        sys.exit("not a pcap or pcapng file")
    if len(data) < 24:
        sys.exit("the file is shorter than a pcap header")
    linktype = struct.unpack(end + "I", data[20:24])[0]
    pos, n = 24, 0
    while pos + 16 <= len(data):
        _, _, incl, orig = struct.unpack(end + "IIII", data[pos : pos + 16])
        n += 1
        pkt = data[pos + 16 : pos + 16 + incl]
        if len(pkt) < incl:
            print(f"# frame {n}: the file ends inside this packet", file=sys.stderr)
        elif incl < orig:
            print(f"# frame {n}: captured {incl} of {orig} octets (snap length): the PFCP message may be cut", file=sys.stderr)
        yield n, linktype, pkt
        pos += 16 + incl


def udp_payload(linktype, pkt, frame):
    """(source address, payload) of a UDP datagram on port 8805, else None."""
    ethertype = None
    if linktype == 1:  # Ethernet, with any 802.1Q / 802.1ad tags in front of the type
        ethertype, pkt = pkt[12:14], pkt[14:]
        while ethertype in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
            ethertype, pkt = pkt[2:4], pkt[4:]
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
    if len(files) != 1 or interface not in ("Sxa", "Sxb", "Sxc", "N4", "N4mb", "SxaSxb"):
        sys.exit(__doc__)
    data = open(files[0], "rb").read()
    found = []
    for frame, linktype, pkt in packets(data):
        try:
            parsed = udp_payload(linktype, pkt, frame)
        except (struct.error, IndexError):
            print(f"# frame {frame}: too short to be an IP/UDP packet, skipped", file=sys.stderr)
            continue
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
