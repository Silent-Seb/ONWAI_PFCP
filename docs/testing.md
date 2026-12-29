# How the library is checked

A codec that is only tested against itself can be wrong in a consistent way. These layers say how each is avoided; the last section says
what is *not* covered.

| Layer | Where | What it proves |
|---|---|---|
| Hand vectors from the figures of TS 29.244 | `crates/pfcp-ie/tests/step3..6.rs`, `crates/pfcp-wire` unit tests | each leaf IE and the header decode the octets that the clause's figure shows (written by hand, not by our encoder) |
| Spec-model checks | `crates/pfcp-ie/tests/model.rs`, `crates/xtask/tests/` | type values, names, feature bits and message/IE tables agree with the specification tables |
| Round trips | `crates/pfcp-ie/tests/model.rs`, `crates/pfcp-msg/tests/generated.rs` | every IE and message, fully populated or random, decodes and re-encodes to the same octets; no panic on damaged input |
| **scapy vectors** | `crates/pfcp-msg/tests/vectors.rs`, `vectors/scapy.txt` | messages **built by scapy's PFCP layer** (an independent implementation) decode here without findings, mean what they were built to mean, and the IEs we would send are exactly the IEs received |
| **Wireshark** | `tools/check_wireshark.py` | Wireshark's PFCP dissector (4.6.9) reads everything the library writes in a whole simulated session: nothing malformed, no expert warning, the same message types, sequence numbers, SEIDs and IE types (grouped IEs included) as an independent reading of the octets, and the same values (TEIDs, volumes, metrics, message priority) |
| **scapy as reader** | `tools/check_scapy.py` | scapy parses everything the library writes and rebuilds the same octets (it has no class for S-NSSAI, IE type 257, and shows it as raw) |
| **Property tests** | `crates/pfcp-wire/tests/props.rs`, `crates/pfcp-ie/tests/props.rs`, `crates/pfcp-msg/tests/props.rs` (proptest) | every combination of the header flags S, MP and FO with any type, SEID, priority and sequence number survives encoding; spare bits do not matter; any octets are read without a panic and the TLV layer returns the octets it read; for every implemented IE type, random, damaged, cut and extended values are read without a panic and decode-encode is a fixed point; messages **built from the tables** (every type, every reference point, mandatory IEs always, grouped IEs filled from their own tables) are delivered with no findings and encode to the same octets; damaged, cut, extended and bundled ones never panic and what is delivered is a fixed point; a message type is judged by the interface alone (clauses 7.6.4, 7.6.5) |
| **Fuzzing** | `fuzz/` (cargo-fuzz, nightly), [`fuzz/README.md`](../fuzz/README.md) | four targets (`decode_message`, `decode_ie`, `roundtrip`, `node_datagrams`) check the same properties with coverage-guided input, the last one on the sans-IO node with scripted datagrams and time; CI runs each for a minute, a release gets five |
| Capture regression | `crates/pfcp-msg/tests/captures.rs`, `tests/captures/*.txt` | every captured datagram decodes and loses nothing; the library's own capture also has no findings and re-encodes byte for byte |
| Behaviour | `crates/onwai-pfcp/tests/`, `crates/onwai-pfcp-udp/tests/` | procedures with a simulated clock and lossy network; the same on real sockets |

## Running the oracles

```text
python3 -I tools/check_wireshark.py                      # needs tshark; builds the capture itself (exit 77: no tshark)
PYTHONPATH=<unzipped scapy> python3 tools/check_scapy.py # needs scapy 2.8.0 (the PyPI wheel unzipped; the host has no pip)
PYTHONPATH=<unzipped scapy> python3 tools/gen_scapy_vectors.py > crates/pfcp-msg/tests/vectors/scapy.txt
cargo run -p onwai-pfcp --example dump_pcap -- out.pcap  # the library's own capture
cargo run -p pfcp-msg --example decode_capture -- crates/pfcp-msg/tests/captures/sim_n4.txt
```

CI runs `check_wireshark.py` (it installs `tshark`); scapy is only needed to *regenerate* vectors, and the vectors are committed.
scapy is GPL-2.0: it is run, its output (octets) is committed, no code is copied.

## What the oracles found

* **scapy 2.8.0 numbers PDN Type from 0** (`0 = IPv4`); Table 8.2.79-1 starts at 1. The generator writes the number, and the finding is
  noted in `tools/gen_scapy_vectors.py`. The library follows the specification.
* **Wireshark reuses `pfcp.seid`** for the header and for F-SEID IEs, and `pfcp.mp` holds the message *priority*, not the flag; the check
  script knows both.
* No defect of this library was found by either oracle: all 26 messages of the simulated session and all 16 scapy messages pass.
  (Earlier layers did find things: `Bitmap` equality, in step 11; Precedence and QER not existing on Sxa.)

## What a review with Wireshark on every IE found

One valid value of each of the 284 leaf IE types, one per message, was shown to Wireshark 4.6.9 (a throwaway script, not part of the repository).
Most of the 101 flagged samples were Wireshark having no decoder for the IE, or the random extension octets of the samples. Left over:

* **PMF Address Information (230), MAC flag only**: we read no ports (the text says they come with an IP address), Wireshark reads both ports. Marked **verify**
  in the IE documentation; a real trace decides.
* **Link-Specific Multipath IP Address (229)** and **Reporting Thresholds (348)**: Wireshark decodes our octets to the values we expect for 229 and then calls the IE
  malformed, and does not decode 348 (it labels two of its bits differently from the figure, which we follow). Not treated as ours.
* Outer Header Creation with the "Low Layer SSM and C-TEID" bit and an address bit (a random combination): Wireshark expects the address, we follow the clause that
  removes it. Also not a defect found.

The same review fixed three things in the library: requests that wait for the application's answer are now forgotten after `response_cache_ttl` and when their
association ends; `Snssai::new` refuses an SD above 24 bits instead of dropping its high bits; the PMF doubt above is documented.

## A spot check of the later additions with Wireshark

The messages that came after the full-capture check were shown to Wireshark 4.6.9 once (a throwaway example and `text2pcap`, not kept): the Sxc Session Establishment Request of `profile::tdf` (UE IP Address with the
S/D flag clear in the uplink PDR and set in the downlink PDR, Application ID, MBR 1000/8000 kbps, Reporting Triggers Start and Stop of Traffic), a PFD Management Response with the cause "Request partially accepted", a Session
Set Modification Request with its Alternative SMF IP Address, and an Association Update Request with SARR and a Graceful Release Period of 10 minutes. Nothing was malformed and every value was the one built; the only note was
Wireshark's own "IE not decoded yet" for PFD Partial Failure Information (IE type 397, beyond its table). The SMF Set ID and Alternative SMF IP Address of the Association Setup are in `dump_pcap` and so in the
capture that `tools/check_wireshark.py` checks.

## What fuzzing and property tests found

* **A truncated message was judged differently from a complete one** (found by `node_datagrams` in its first minute): when the Length field
  of a message promised more octets than the datagram had, `receive` answered with Cause 68 by looking only at the header, so a PFD
  Management Request on Sxa (a type that does not exist there, clause 7.6.5) or a message of an unknown type (clause 7.6.4) was answered
  instead of dropped, and the node sent a response that its own receiver refuses. Fixed in `receive`; the test is in
  `crates/pfcp-msg/tests/message.rs`.
* **Two properties were too strong, and were corrected rather than the code** (`roundtrip`): a message the lenient decoder delivers can
  hold a value that the specification forbids (an Outer Header Creation with no description bit), which strict encoding refuses by design;
  and findings come out in another order after a re-encode, because IEs are written in the order of the tables. Both relaxations are
  written into the target and into `fuzz/README.md`.
* The property tests found nothing in the codecs (the strong one, messages built from the tables are delivered without findings and encode to
  the same octets, passed at the first run after the generator of the test itself was fixed: a mandatory member of a nested grouped IE
  must be generated whatever the depth).

## What reading the specification against the code found

Oracles and fuzzers compare the library with other programs and with itself; they cannot find a rule that nobody wrote down. Reading clauses of TS 29.244 and TS 23.007 against `onwai-pfcp`
and writing a failing test first found, among others (the CHANGELOG has the full list):

* **Lenient decoding turned into data loss.** A malformed `Application ID's PFDs` IE was dropped as "absent", so a PFD Management Request with only that IE deleted every stored PFD and was answered with
  success; a mandatory repeatable IE that was cut off (the only Create PDR) was dropped and the request delivered without it. Both are now refusals with Cause 68 or 69 (clauses 7.6.7, 7.6.8, 5.42).
* **Rules in the stage 2 and the general clauses that no procedure text repeats:** the Recovery Time Stamp of a Session Establishment Request and the Source IP Address of a Heartbeat (TS 23.007
  clause 19A), a graceful shutdown announced by the UP function (clause 5.8.2), the other SMFs of an SMF set (clause 5.22.2), matching a response on the UDP port (clause 6.4), no message priority in
  a node related header (Figure 7.2.2.2-1), RESPS before a Session Set Modification (clause 7.4.7.1).
* **Things a spec cannot say:** `Duration::MAX` as "never" panicked, a request whose association ended was dropped without a word, the response to a dropped future was lost, garbage datagrams filled the
  event queue, the scope id of a link-local IPv6 peer was dropped, every datagram scanned the whole response cache.

Each has a test that fails without the fix; none of them was found by scapy, Wireshark, the property tests or the fuzzers, which is why those are not the whole verification.

## Real traces

There is **one lab capture** (a real SMF and UPF on N4: association setup, a session establishment with two PDRs and two FARs, a
modification; 6 PFCP messages), supplied by the user and kept **outside the repository**, so the tests do not run it. By hand it was
run through `decode_capture`, `tools/check_wireshark.py` and `tools/check_scapy.py`: the library reports nothing but the IE 116 that
the release of the sender still had in the Association Setup Response (removed from the specification, kept and written back),
Wireshark reads no malformed message and scapy rebuilds every message octet for octet. It also showed that a rule we had added
(Forwarding Parameters required for FORW) rejects traffic that is in use, which is why it is gone, and that real senders set the spare
bits of the Node ID (the library ignores them, so a re-encoded message is not byte-identical in those bits). It holds none of the
cases of the **verify** points below. Apart from it, no public PFCP capture could be found (the Wireshark sample captures page has none; the dissector's own test
suite builds its traffic with scapy), so every oracle above is a *library* oracle, not a field one. More captures of 4G CUPS (Sxa/Sxb) and
5G N4 from a lab are the missing piece, and especially for the points marked **verify** in the IE documentation (Redirect Information
"Port" form, IP Address and Port Number Replacement flag octets, L2TP Proxy Authen ID width, and whether PMF Address Information
has its ports when only the MAC flag is set), which the specification leaves ambiguous and only a real implementation settles. To add one:

```text
# pcap or pcapng; VLAN tags are followed
python3 -I tools/extract_pcap_pfcp.py in.pcap --interface N4 \
    --replace 203.0.113.7=192.0.2.1 --replace-text internetx=internet > crates/pfcp-msg/tests/captures/NAME.txt
cargo test -p pfcp-msg --test captures                    # decodes, loses nothing
cargo run -p pfcp-msg --example decode_capture -- crates/pfcp-msg/tests/captures/NAME.txt
python3 -I tools/check_wireshark.py in.pcap               # does Wireshark agree on its structure
```

The extract script lists the ASCII strings that remain in the payloads: read them before committing (operator names, subscriber
identifiers, product names; the repository never names other 5G core projects, say "other public traces").
