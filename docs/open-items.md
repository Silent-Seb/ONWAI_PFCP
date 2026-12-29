# Open items

What is known to be unfinished or undecided, so that a later review starts here. An item leaves this list when it is fixed (say
which commit) or when a decision is recorded. Last reviewed: 2026-12-30, after the review rounds up to commit `72a241f`.

## Needs a real trace (the four **verify** points)

The specification is ambiguous about the octets of these IEs. The code implements one reading (the IE documentation says which) and
decodes leniently. A capture that holds one of these IEs from a real implementation settles it; add it as described in
[`testing.md`](testing.md#real-traces). The lab capture used so far (a real SMF and UPF on N4, not in the repository) has none of them.

| IE | Where | The question |
|---|---|---|
| Redirect Information, address type 5 ("Port") | `crates/pfcp-ie/src/forwarding.rs` | Is the length field of the Redirect Server Address present when the address "shall not be present"? Decoding accepts both; encoding writes a zero length, then the port. |
| IP Address and Port Number Replacement | `crates/pfcp-ie/src/forwarding.rs` | One flag octet or two ("5 to 6", Table 8.1.2-1 gives two fixed octets)? Octet 6 is read as spare, written as 0. |
| L2TP User Authentication, Proxy Authen ID | `crates/pfcp-ie/src/l2tp.rs` | One octet (the figure) or two (the RFC 2661 attribute it is encoded as)? The figure is followed. |
| PMF Address Information | `crates/pfcp-ie/src/atsss.rs` | Are the two ports present when only the MAC flag is set? Here not (13 octets); Wireshark 4.6.9 reads them. A peer that sends them would be misread without an error. |

## Permanent limits of a stateless codec

These need to know what the peer already holds. They are the application's job and are documented as such; there is no session store
(decision of 2026-12-03).

* **Update-form "only if changed" rules.** "... shall be present if it needs to be changed" and "the IEs which do not need to be
  modified shall not be included" (Tables 7.5.4.2-1, 7.5.4.3-1, 7.5.4.5-1, 7.5.4.13-1 and the other Update tables). A missing IE cannot be told
  from an unchanged one.
* **PDI QFI exclusion** (Table 7.5.2.2-2): "QFI shall not be present if Traffic Endpoint ID is present and the QFI(s) are included in
  the Traffic Endpoint". Decidable only where the Traffic Endpoint is in the same message (a Session Establishment Request with its
  Create Traffic Endpoint); not done even for that case yet. **Possible next step:** a same-message cross-check; the case of an endpoint
  created in an earlier message stays with the application.
* **Rules that depend on negotiated features or earlier messages**, for example PFD Contents with several values (PFDE feature), the
  CP F-SEID and Node ID of an SMF that takes a session over, PDU Set Importance for N6-unmarked PDUs, Source Interface Type given both
  at a Traffic Endpoint and in its PDRs (Table 7.5.2.7-1 NOTE 4), the Packet Delay Thresholds condition ("reporting is required upon
  reaching a delay threshold"), the RTP Payload Type against the RTP Payload Format.

## Specification inconsistencies we follow as written

* **Update Traffic Endpoint, Local F-TEID** is applicable on Sxa and N4 but not Sxb (Table 7.5.4.13-1), while Create Traffic Endpoint
  has Sxb (Table 7.5.2.7-1). The note on the row ties the F-TEID change to an SGW-C after a TAU (Sxa), so the omission may be intended;
  no text decides. On Sxb it is reported as `NotOnThisInterface` and delivered. Settle with a later TS 29.244 version, a change request
  or a PGW-C/PGW-U trace.
* **Peer UP Restart Report**: its child Remote GTP-U Peer is applicable on N4mb beyond its parent.
* **Header Handling Control information**: "present if the Reference is not present" is ambiguous for the sub-IEs.
* **Notification Correlation ID** is marked mandatory while the text says "if available".
* **Create FAR, Forwarding Parameters for FORW**: the table says "shall be present when the Apply Action requests the packets to be
  forwarded", a real SMF and UPF do without it, so it is **not** enforced (see the comment in `validate.rs`).
* **RTP Payload Information**: the row says several instances may be present, NOTE 2 says only one may be provisioned in this release.
  Not enforced.

## Tooling and process

* CI results are read with `gh run list`; the `gh` token must be valid (`gh auth login`). It was invalid between 2026-12-29 and 2026-12-30.
* `cargo deny` can turn red without a code change when an advisory is published (RUSTSEC-2026-0650 did, for `serde_json`): run it
  before a push. Two licence allowances in `deny.toml` (`Zlib`, `BSD-3-Clause`) are unused and only produce warnings.
* The scapy oracle is not vendored: unzip the wheel (sha256 in `tools/gen_scapy_vectors.py`) into a scratch folder to regenerate
  `crates/pfcp-msg/tests/vectors/scapy.txt`.
* The real capture used for hand verification is never committed, nor hex or text derived from it.
