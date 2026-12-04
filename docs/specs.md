# Specifications used, and what is (not) in the local folder

Local folder: `/home/sebastian/workspace/specs/TS_spec/` (not vendored here; see `NOTICE.md`). Convert a document with
`python3 -I tools/docx_text.py <file.docx>` (step 1) into the git-ignored `/specs-text/` or a scratch directory; never commit extracted text.

| Spec | File | Status | Used for |
|---|---|---|---|
| **TS 29.244 v20.1.0 (Rel-20, 2026-09)** | `29244-k10.docx` | present | the protocol: everything |
| TS 23.214 | `23214-j00.docx` | present | EPC CUPS stage 2: Sxa/Sxb/Sxc roles, SGW-C/U, PGW-C/U, TDF-C/U |
| TS 23.501, 23.502, 23.503 | `2350x-k30.docx` | present | 5GS stage 2: N4, SMF/UPF behaviour, PCC rules |
| TS 29.274, 29.281 | `29274-k00.docx`, `29281-j20.docx` | present | F-TEID interface types, EBI, bearer QoS; GTP-U headers and extension headers |
| TS 24.193 (ATSSS), 24.501 | `24193-k10.docx`, `24501-k10/` | present | ATSSS rule semantics behind the MAR/steering IEs |
| TS 23.007 Restoration procedures | `23007-j20.docx` | downloaded 2026-12-03 | PFCP path failure, restart, restoration (29.244 §5.8, 5.10A); clause 19A (Recovery Time Stamp in Heartbeat, Source IP Address behind a NAT, Session Establishment Request) is implemented in `onwai-pfcp` |
| TS 23.527 5GS restoration | `23527-k00.docx` | downloaded 2026-12-03 | N4 path failure and UPF restart for 5GC |
| TS 23.003 Numbering, addressing | `23003-k10.docx` | downloaded 2026-12-03 | FQDN node IDs, APN/DNN formats, MCC/MNC |
| TS 38.415 PDU session UP protocol | `38415-j10.docx` | downloaded 2026-12-03 | QFI/RQI/PPI, PDU-set information |
| TS 29.571 Common data types | `29571-k10.docx` | downloaded 2026-12-03 | S-NSSAI, DNN and similar encodings reused by IEs |
| TS 29.212, 29.213 | `29212-k00.docx`, `29213-j30.docx` | downloaded 2026-12-03 | QCI, ARP, GBR/MBR semantics for 4G QERs |
| TS 23.401 | `23401-k10.docx` | downloaded 2026-12-03 | EPS bearer model for the 4G helper |
| RFC 768, 791, 1035, 2474, 4656, 5357, 5905, 8200, 8762 | `rfc/rfcNNN.txt` | downloaded 2026-12-03 | UDP/IP headers, DNS names, DSCP, NTP timestamps, TWAMP/OWAMP/STAMP |
| TS 29.303 (DNS UP selection), 29.564 (Nupf), 32.255 / 32.299 (charging), 33.127 (LI) | - | not present | out of scope or only referenced; rules from them are marked **verify** |
| Other references of 29.244 clause 2 (RFC 4006, 2865, 3162, 7542, 826, 4861, 2661, 2868, 8803, 8684, RTP/QUIC drafts, IEEE 802.1Q/3/AS) | - | not present | only the field *formats* inside 29.244's own IE clauses are used; behaviour of those protocols is not implemented |

Notes:
- Some archive zips hold a spreadsheet or YAML beside the document (TS 29.571 has `TS29571_CommonData.yaml`); only the `.docx` is kept.
- A rule taken from a document that is not local is marked **verify** in code docs and in the README.
- The Rel-20 versions above were the latest in the 3GPP archive on 2026-12-03.
