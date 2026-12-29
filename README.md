# ONWAI_PFCP

A Rust library for **PFCP, the Packet Forwarding Control Protocol**: the interface between the control plane and the user plane of the
**4G EPC with CUPS** (Sxa SGW-C↔SGW-U, Sxb PGW-C↔PGW-U, Sxc TDF-C↔TDF-U) and of the **5G core** (N4 SMF↔UPF, N4mb for multicast/broadcast),
written from **3GPP TS 29.244 Rel-20 v20.1.0**. One codec serves all of them; the interface is a runtime profile.

> **Status: all 15 steps of the plan are done** and in the repository (not published to crates.io: version 0.0.1, `publish = false`). The library has been checked against
> hand vectors, scapy's PFCP layer, Wireshark's dissector, property tests and fuzzing, and, by hand, against one lab capture of a real SMF and UPF on N4 (6 messages, not in the repository), but **not against field
> traffic that holds the cases of the four ambiguous points** ([`docs/testing.md`](docs/testing.md)). Rules taken from specifications that are not in the local folder are marked **verify**; see [`docs/specs.md`](docs/specs.md). What is still open is tracked in [`docs/open-items.md`](docs/open-items.md).

**It is a library, not a network function.** It does not forward packets, does not store PDR/FAR/QER/URR state and has no UPF or SMF logic. You plug it into
an SMF, UPF, SGW-C/U, PGW-C/U, TDF or into a test tool, and you keep ownership of session state and of what the rules mean.

---

## What it is

| Layer | Content | Spec |
|---|---|---|
| **Wire** | PFCP header (node and session forms, SEID, 24-bit sequence number, MP/FO flags), TLV reader/writer, vendor-specific IEs, raw/unknown IE preservation, message bundling | TS 29.244 §7.1, 7.2, 8.1 |
| **IEs** | the leaf IEs, hand-written: Cause, Node ID, F-SEID, F-TEID, UE IP Address, SDF Filter, Outer Header Creation, Apply Action, Volume/Time thresholds and quotas, Usage Report triggers, ATSSS, QoS monitoring, MBS, TSC/TSN, XR/PDU-set, ... | §8.2 |
| **Messages** | all 25 message types and every grouped IE (123 tables), generated from the spec tables with presence (M/C/O), multiplicity and per-interface applicability | §7.3-7.5 |
| **Error handling** | version-not-supported, invalid length, unknown message, missing mandatory IE, malformed IE, IE not applicable on this interface, with the Cause the spec asks for | §7.6 |
| **Procedures** | sans-IO node logic: association setup/update/release, heartbeat and restart detection (Recovery Time Stamp), node report, session set deletion/modification, PFD management, reliable delivery (T1/N1), load and overload control with throttling | §6.2-6.5, §5.8, Annex A |
| **Session plumbing** | session establishment/modification/deletion/report: header SEID rules, request/response matching; builders for the usual message content of 4G (bearer sessions on Sxa and Sxb) and 5G (PDU session, UL CL, reports; QFI) | §6.3, §5.x |
| **Transport** | tokio UDP endpoint (port 8805 by default), CP and UP roles, request futures per peer address and an event stream; heartbeats and retransmissions run in the node on tokio's clock | §4 |
| **Examples** | `smf_sim` ↔ `upf_sim` and `sgwc_sim` ↔ `sgwu_sim` on loopback, run by CI | this repo |

**Not included:** a UPF/SMF/SGW/PGW, a session or rule store, packet forwarding, GTP-U or GTPv2-C (see TS 29.281, 29.274), DNS-based UP/CP selection
(TS 29.303, Annex B), NAS/NGAP/S1AP (NGAP: ONWAI_ngap), SCTP (ONWAI_sctp), charging (Gy/Rf/Nchf), the HTTP/SBI side of the SMF. **N16a** (Annex D, PFCP session messages between SMF and I-SMF in the binary part of an HTTP multipart
message): the codec reads and writes those session messages with the N4 tables (the Annex says the rest of the specification applies and gives no
columns of its own); the HTTP transport, the DNAI marking of UL CL/BP versus PSA2 and the rule that no node related messages and no Load/Overload
Control Information cross N16a are the caller's. Rel-20 features such as
SCONE, XR or abnormal-traffic mitigation get **codecs**, not behaviour.

Where this README and a specification disagree, **the specification wins**. The specifications are not vendored (see `NOTICE.md`). The code is
written from the specifications, not translated from another implementation.

## 4G and 5G in one library

PFCP is one protocol with one IE space. The spec's tables have an *Applicability* column per reference point, which the generator turns into an `Interface` profile.

| Reference point | Nodes | Generation | `Interface` |
|---|---|---|---|
| Sxa | SGW-C ↔ SGW-U | 4G CUPS | `Sxa` |
| Sxb | PGW-C ↔ PGW-U | 4G CUPS | `Sxb` |
| Sxa/Sxb combined | SGW-C+PGW-C ↔ SGW-U+PGW-U | 4G CUPS | `SxaSxb` (one association; a message or IE is accepted if Sxa or Sxb defines it, a mandatory IE is required where both do) |
| Sxc | TDF-C ↔ TDF-U | 4G CUPS | `Sxc` |
| N4 | SMF ↔ UPF | 5G | `N4` |
| N4mb | MB-SMF ↔ MB-UPF | 5G MBS | `N4mb` |

Typical choices: an SMF talks `N4`; a combined SMF+PGW-C talks `N4` toward a UPF and `Sxb` toward a PGW-U, and the same codec handles both; `Interface::applies(ie_type)` tells you whether an
IE may legally appear on that reference point, and decoding with an interface reports IEs that do not belong. Thin helper modules `profile::eps` and `profile::fivegs` build the usual
message content (4G bearer-oriented, 5G PDU-session and QFI-oriented); they only assemble message types and own no state.

## Repository structure

```
ONWAI_PFCP/
  README.md            this file: use, structure, checklist
  CLAUDE.md            rules of the repo
  CHANGELOG.md  CONTRIBUTING.md  NOTICE.md  LICENSE  deny.toml  rust-toolchain.toml  rustfmt.toml
  Cargo.toml           workspace (edition 2024, unsafe forbidden)
  .github/workflows/   ci.yml: fmt, clippy, tests, xtask check, examples, Wireshark check, simulators, rustdoc -D warnings, fuzz smoke, cargo-deny
  specs/model/         committed, hash-pinned JSON extracted from TS 29.244 (structure tables only); never edited by hand
  codegen/             spec-source.toml: the pinned docx and the hashes of the model files
  tools/               extract_29244_model.py, check_readme_examples.py, run_simulators.sh, the scapy and Wireshark checks, pcap extraction
  crates/
    pfcp-wire/         Reader/Writer, header, TLV, sequence numbers, RawIe, vendor-specific IEs, bundling
    pfcp-ie/           the 284 hand-written leaf IEs
    pfcp-msg/          GENERATED messages and grouped IEs, Body enum, Interface; Message, receive() (clause 7.6), validation
    onwai-pfcp/        sans-IO node: association, heartbeat, retransmission, load/overload, session plumbing, profile::{eps, fivegs}
    onwai-pfcp-udp/    tokio UDP endpoint and the simulators (smf_sim/upf_sim, sgwc_sim/sgwu_sim)
    xtask/             cargo xtask gen | check (the generator)
  fuzz/                cargo-fuzz targets (own workspace, nightly)
  docs/                architecture.md, procedures.md, testing.md, open-items.md, specs.md, spec-model.md, ie-coverage.md (generated)
```

**Design in four rules.** (1) The generator reads the *regular* tables of the specification (which IEs a message or grouped IE carries, M/C/O, repeatable or not, per-interface X marks, the
IE type and message type tables) and emits the Rust types; the 284 leaf IEs (406 defined types, 121 of them grouped, and one placeholder, 381 "Can be used") with octet/bit layouts are written by hand because their tables vary too much to parse. (2) Anything not decoded
is kept as a raw TLV and re-encoded byte-identical, so the library round-trips at every step of the plan. (3) The protocol core is sans-IO: it takes bytes and `Instant`s and returns actions, so every
procedure and timer is tested deterministically; only `onwai-pfcp-udp` owns sockets and tasks. (4) Mandatory presence is a type-level fact where the interface makes it so; the rest is reported as findings.

## Using it

The code below is excerpted from files that CI builds and runs: [`crates/pfcp-msg/examples/n4_session_establishment.rs`](crates/pfcp-msg/examples/n4_session_establishment.rs)
for the codec and [`crates/onwai-pfcp-udp/examples/common/mod.rs`](crates/onwai-pfcp-udp/examples/common/mod.rs) for the node and the transport.
`python3 -I tools/check_readme_examples.py` (a CI step) fails if a block here is not an excerpt of its file; a `// ...` line marks a gap.

**1. The codec, no I/O** (`pfcp-msg`). *Build a request (SMF side, N4):*
<!-- from: crates/pfcp-msg/examples/n4_session_establishment.rs -->
```rust
    let smf_node = NodeId::Ipv4("192.0.2.10".parse().unwrap());
    let cp_f_seid = Fseid {
        seid: Seid(0x1001),
        ipv4: Some("192.0.2.10".parse().unwrap()),
        ipv6: None,
    };
    let mut req = SessionEstablishmentRequest::new(smf_node, cp_f_seid);

    let mut pdi = Pdi::new(SourceInterface::ACCESS);
    pdi.local_f_teid = Some(Fteid::Choose {
        ipv4: true,
        ipv6: false,
        choose_id: None,
    }); // the UPF allocates the TEID
    let mut pdr = CreatePdr::new(PdrId(1), pdi);
    pdr.precedence = Some(Precedence(255));
    pdr.outer_header_removal = Some(OuterHeaderRemoval::new(
        OuterHeaderRemovalDescription::GTPU_UDP_IPV4,
    ));
    pdr.far_id = Some(FarId(1));
    req.create_pdr.push(pdr);

    let mut far = CreateFar::new(FarId(1), ApplyAction::new().with(ApplyAction::FORW));
    let mut fwd = ForwardingParameters::new();
    fwd.destination_interface = Some(DestinationInterface::CORE);
    fwd.network_instance = Some(NetworkInstance::from_dotted("internet").unwrap());
    far.forwarding_parameters = Some(fwd);
    req.create_far.push(far);

    // the Session Establishment Request carries SEID 0: the UPF's SEID is not known yet (clause 7.2.2.4.2)
    let msg = Message::session(
        Seid(0),
        SeqNo::new(1).unwrap(),
        Body::SessionEstablishmentRequest(req),
    );
    let datagram = msg.encode_for(Interface::N4).expect("a valid N4 message");
```

*Receive a datagram (UPF side) and apply clause 7.6:* `receive` takes a UDP payload apart (bundles included) and returns one `Received` per message.
<!-- from: crates/pfcp-msg/examples/n4_session_establishment.rs -->
```rust
    for received in receive(&datagram, Interface::N4) {
        match received {
            Received::Delivered(d) => {
                let Body::SessionEstablishmentRequest(r) = &d.message.body else {
                    unreachable!()
                };
                println!(
                    "UPF got {} from {:?}: {} PDR, {} FAR, {} findings",
                    d.message.body.name(),
                    r.node_id,
                    r.create_pdr.len(),
                    r.create_far.len(),
                    d.findings.len()
                );
            }
            other => println!("UPF: {other:?}"),
        }
    }
```

*Answer a request that cannot be used* (here: no Create PDR, which N4 requires). `BadRequest::response` builds the response with the Cause and the Offending IE the clause asks for;
`Received::VersionNotSupported` and `Received::BadResponse` have their own handling (`Message::version_not_supported`; stop retransmitting).
<!-- from: crates/pfcp-msg/examples/n4_session_establishment.rs -->
```rust
    // --- a broken request: the same message without any Create PDR (mandatory on every interface) ---
    let mut broken = msg.clone();
    if let Body::SessionEstablishmentRequest(r) = &mut broken.body {
        r.create_pdr.clear();
    }
    let datagram = broken.encode().unwrap();
    if let Some(Received::BadRequest(bad)) = receive(&datagram, Interface::N4).into_iter().next() {
        println!(
            "UPF rejects: Cause {:?}, offending IE type {:?}",
            bad.cause, bad.offending_ie
        );
        let upf_node = NodeId::Ipv4("192.0.2.20".parse().unwrap());
        let own_ies = vec![upf_node.to_raw().unwrap()];
        if let Some(Ok(reply)) = bad.response(own_ies, Some(Seid(0x1001))) {
            println!(
                "UPF answers {} with Cause {:?}",
                reply.body.name(),
                reply.cause()
            );
        }
    }
}
```

Pass `Interface::Sxa`, `Sxb`, `Sxc`, `N4` or `N4mb` to `receive`, `encode_for` and `check`; the same types serve 4G and 5G. A node that serves several (an SMF+PGW-C)
keeps one `Interface` per association. *Vendor-specific and unknown IEs* are `RawIe`s in the `extra` list of the message or grouped IE they arrived in, and are written back unchanged.

**2. Message content for a session** (`onwai-pfcp::profile`): builders that assemble the usual PDR/FAR/QER/URR sets for a 5G PDU session (`profile::fivegs`) or a 4G bearer
(`profile::eps`), checked against the tables of their reference point. They own no state; `SessionIds` applies the SEID rules of clause 7.2.2.4.2.
<!-- from: crates/onwai-pfcp-udp/examples/common/mod.rs -->
```rust
let (establish, update) = match interface {
    Interface::Sxa => (
        Body::SessionEstablishmentRequest(eps::sxa_session_establishment(&eps::SgwBearer {
            sgw_c_node_id: node_id,
            sgw_c_f_seid: f_seid,
            s1u_local: rules::choose_teid(true, false),
            s5u_local: rules::choose_teid(true, false),
            pgw: Tunnel::new(0x5000_0001, "192.0.2.50".parse().unwrap()),
            enb: None,
        })),
        Body::SessionModificationRequest(eps::downlink_tunnel_update(gnb)),
    ),
    _ => (
        Body::SessionEstablishmentRequest(
            fivegs::pdu_session_establishment(&fivegs::PduSession {
                smf_node_id: node_id,
                smf_f_seid: f_seid,
                dnn: "internet",
                pdn_type: PdnType::IPV4,
                ue_ip: rules::ue_ipv4_choose(),
                s_nssai: Some(Snssai::new(1, Some(0x010203)).expect("a valid S-NSSAI")),
                qfi: 9,
                n3_local: rules::choose_teid(true, false),
                gnb: None,
                session_ambr_kbps: Some((100_000, 200_000)),
                volume_threshold: Some(10_000_000),
            })
            .expect("valid DNN"),
        ),
        Body::SessionModificationRequest(fivegs::gnb_tunnel_update(gnb)),
    ),
};
```

**3. On the network** (`onwai-pfcp-udp`). `Endpoint::bind` starts a `Node` on a UDP socket; requests are futures that end with the response (T1/N1 retransmission, duplicate
handling, heartbeats, restart detection and throttling are the node's); whatever the peer sends that needs the application arrives from `next_event`.
<!-- from: crates/onwai-pfcp-udp/examples/common/mod.rs -->
```rust
let cfg = config(onwai_pfcp::Role::ControlPlane, interface, bind, 8805);
let mut ep = Endpoint::bind(bind, cfg).await.expect("bind");
// ...
let info = cp.setup_association(up).await?;
// ...
let response = cp
    .send_session_request(up.ip(), ids.request(establish))
    .await?;
let Body::SessionEstablishmentResponse(r) = &response.body else {
    return Err(Error::Closed);
};
ids.learn_from_response(r);
// ...
// the UP function now reports downlink data
let mut reported = false;
while let Some(event) = cp.next_event().await {
    if let Event::Session {
        id: Some(id),
        delivered,
        ..
    } = event
        && let Body::SessionReportRequest(r) = &delivered.message.body
    {
        reported = r.report_type.contains(ReportType::DLDR);
        cp.respond_session(
            id,
            ids.response_seid(),
            Body::SessionReportResponse(onwai_pfcp::msg::SessionReportResponse::new(
                Cause::REQUEST_ACCEPTED,
            )),
        )
        .await?;
        break;
    }
}
// ...
cp.release_association(up.ip()).await?;
```

Try it with the simulators, which run on 127.0.0.1 to .4 port 8805; the second command exits 0 if the whole session ran through:

```text
cargo run -p onwai-pfcp-udp --example upf_sim &      # N4, UPF at 127.0.0.2
cargo run -p onwai-pfcp-udp --example smf_sim        # association, PDU session, modification, DL data notification, deletion, release
tools/run_simulators.sh                              # both pairs (N4, and sgwc_sim / sgwu_sim on Sxa), as in CI
```

Without a network, the node is driven by hand: `Node::handle_datagram(now, from, bytes)`, `handle_timeout(now)`, `poll_timeout()` and `poll_output()` (see
[`docs/procedures.md`](docs/procedures.md) and `crates/onwai-pfcp/tests/`); the clock is whatever `Instant` you pass.

## Error handling

Clause 7.6 of the specification is followed: a header with an unsupported version yields a *Version Not Supported* response, an invalid length or unknown message type is dropped or answered as the
clause says, a missing mandatory IE is reported with Cause 66 and the offending IE, a malformed IE with Cause 68. Besides mandatory presence, malformed length/flags and interface applicability, the rules that need no state are checked too, in `crates/pfcp-msg/src/validate.rs`: the IEs that a Cause alone makes conditional (UP F-SEID, Offending IE, Failed Rule ID, Partial Failure Information; when sending), a response that rejects the request carries only the Cause (and Node ID, Offending IE, Load/Overload Control Information, Failed Rule ID), IEs that exclude each other, "at least one of" groups, a trigger and the IE it requires in the same group (RTP, MBS, forwarding policy, Duplicating Parameters, NW-TT Port Number), a Node Report Type or Report Type flag and its report, predefined rule IDs in Create/Update FAR, URR and QER, the Traffic Endpoint ID of a PDI against the IEs it replaces, the Weight, Priority and Threshold Values of a Create MAR against its Steering Mode, the one protocol bit of the N6 delay measurement protocol the SMF names, and the tables that limit the instances of an IE (16 MAC addresses, two UE IP address Pool Identities, two MPQUIC Address Informations, two Access Availability Informations), the QAURR flag against the Query URR IE of a Session Modification Request, the Measurement Period of a periodic GTP-U path, N6 delay or QoS monitoring report, the Reporting Thresholds of event triggered QoS monitoring, the Forwarding Parameters of a FAR that forwards, the Start and End Time of a Usage Report, and an SDF Filter next to an Ethernet Packet Filter. A rule is reported as a missing conditional IE (Cause 67) or as a `FindingKind` and `encode_for` refuses it; a required IE is demanded only on an interface where the table applies it.
**Permanent limits** (documented, not bugs): the other conditional presence rules ("this IE shall be present if ...") and logical errors need session state or a sibling IE of another table; your application reports them.

## Timers and defaults

T1, N1 and the heartbeat interval are implementation-specific in TS 29.244 §6.4 and §6.2.2; they are configuration. TS 23.007 clause 20 says a peer is detected as unavailable by "a series of" Heartbeat Requests without a response
"within a period of time" and gives no numbers, so the defaults are ours (**verify** against your operator's practice): T1 = 3 s, N1 = 3 (a request is sent at most 1 + N1 times, so it fails `(1 + N1) × T1` = 12 s after the first transmission), heartbeat every
30 s, path failure after 1 Heartbeat Request that used up its retransmissions (`HeartbeatConfig::miss_limit`), responses kept 30 s for retransmitted requests.

## Where the rules come from

TS 29.244 v20.1.0 (local); related documents and their status are in [`docs/specs.md`](docs/specs.md). PFCP has no formal grammar to generate a foreign codec from, so the
oracles are other implementations (scapy's PFCP layer, Wireshark's dissector) and hand-built vectors from the specification's figures: [`docs/testing.md`](docs/testing.md) lists the layers
and what they found. One lab capture of a real SMF and UPF on N4 (6 PFCP messages, kept outside the repository) decodes with nothing but the removed IE 116 reported, and Wireshark and scapy agree with it; it does not hold the cases of the four **verify** points, so real field captures that do are still wanted; the way to add one is in that document.

## Building and testing

```sh
export PATH=$HOME/.cargo/bin:$PATH
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo xtask check          # from step 7: generated code is up to date
cargo deny check           # licences, advisories, sources
```
Rust 1.100.0 (pinned in `rust-toolchain.toml`; it is also the minimum supported version, `rust-version` in `Cargo.toml`, so CI's build is the MSRV build).
Property tests (`proptest`) run with `cargo test`. Fuzzing needs nightly and `cargo-fuzz`: [`fuzz/README.md`](fuzz/README.md). Tests need only loopback networking. The spec Word document is needed only to regenerate `specs/model/` (step 1).

## API stability

Version 0.0.1 is pre-alpha and not published, but the enums that grew with the specification and with the procedures (`Event`, `NodeError`, `Failure`, `SetupFailure`, `DownReason`, `Dropped`, `RequestKind`,
`Error`, `Interface`, `Received`, `Discard`, `WireError`, `IeError`, ...) and the structs `Config` and `AssociationInfo` are `#[non_exhaustive]`: match them with a `_` arm and build a `Config` with
`Config::new`. Adding a variant or a field is then not a breaking change; the CHANGELOG still lists it under **Changed**. The enums of the specification's own tables (`Body`, `MessageType` constants, the IE types)
are generated from them and follow the specification version in `codegen/spec-source.toml`.

## Limits and risks

- About 406 IE types is large. The order of the steps keeps the library round-tripping throughout via raw TLVs, and every leaf IE is checked against its own clause.
- Conditional presence that depends on state (what the request asked for, what the peer supports) is out of reach of a stateless codec; the stateless conditions are checked (see Error handling).
- **Builders cover common shapes only.** `profile::eps` has the Sxa and Sxb bearer sessions, `profile::tdf` the Sxc session of a TDF-U (application detection, optional rate limit and start/stop of traffic reports; **verify** the URR triggers your operator needs), and there are no feature defaults for an SGW-U, PGW-U or
  TDF-U; `profile::fivegs` has the PDU session, the gNB tunnel update, an UL CL branch and the reports. Every message, grouped IE and IE type can be built by hand from the
  generated types (`crates/onwai-pfcp/tests/profiles.rs` does it for ATSSS steering and an MBS session on N4mb); the builders are a convenience, not the whole API.
- **What bounds the state.** PFCP has no authentication of its own: any source address that sends a valid Association Setup would get an association, and every request
  that is answered is kept to answer its retransmissions. The node therefore caps the number of associations (`Config::max_associations`, default 1024: one more peer is
  answered with Cause 75 and reported as `Event::AssociationRefused`) and of cached responses (`Config::max_cached_responses`, default 10 000: the oldest entry is dropped, so a
  retransmission of its request is processed again), and bounds the age of what it keeps (cached responses and requests waiting for the application's answer, both by
  `response_cache_ttl`; a peer's pending requests end with its association). The defaults are ours. A cap is not authentication: a flood of Association Setups from forged
  addresses can still fill the table and keep real peers out, so run it where only your own nodes can reach port 8805 (network separation or IPsec, outside this library).
  The PFDs a UP function stores (`Config::max_pfd_applications`, default 10 000 applications; a request beyond it is answered with Cause 75 and changes nothing) and the requests waiting for the application's answer (`Config::max_deferred_requests`, default 10 000, beyond it Cause 75 and `Dropped::Busy`; they also expire with `response_cache_ttl`) are capped too. The event queue of `onwai-pfcp-udp` is capped as well: from 4096 waiting events the ones about discarded datagrams, findings, duplicates and state the node holds (PFDs, load) are dropped, from 65 536 every event, all counted (`Endpoint::dropped_events`, `set_event_limits`); drain the queue and read what you missed with `with_node`.
- **Source address of a response.** Clause 4.3.3 wants a response to leave with the destination address of its request as source address. A socket bound to the wildcard address (`0.0.0.0`, `[::]`) lets the system choose it, which differs on a host with several addresses (reading the request's destination address needs `IP_PKTINFO`, which needs `unsafe`, forbidden here). Use `Endpoint::bind_all(&[addr1, addr2, ...], cfg)`: one socket per address, and the response and every later message to a peer leave from the socket that peer's last datagram came in on.
- No real PFCP capture from a field implementation is in the repository: scapy and Wireshark are independent readers and writers, but not the field. Real 4G CUPS and 5G N4 captures from your lab are the best remaining check ([`docs/testing.md`](docs/testing.md)).

## Implementation checklist (one commit per step; tick as they land)

- [x] **0. Bootstrap**: specs downloaded (TS 23.007, 23.527, 23.003, 38.415, 29.571, 29.212, 29.213, 23.401, nine RFCs), workspace, toolchain, CI, deny, LICENSE/NOTICE, `docs/specs.md`, this README, `CLAUDE.md`.
- [x] **1. Spec model extraction**: `tools/extract_29244_model.py` (stdlib only, `python3 -I`) turns the docx into `specs/model/*.json`: Table 7.3-1 (25 messages), Table 8.1.2-1 (409 IE type values, 406 defined) and the 147 message and grouped-IE tables (24 message tables, 123 grouped IE tables, 918 rows) with presence M/C/O, a multiplicity flag, the resolved IE type of each row and the Sxa/Sxb/Sxc/N4/N4mb marks. It fails unless every row resolves to exactly one IE type, every message (except 11, which has no IEs) has its table and every IE type that points at a table has one. Hashes pinned in `codegen/spec-source.toml`; `crates/xtask/tests/spec_model.rs` checks them and the invariants. Details and the spec's own typos that the tool works around: [`docs/spec-model.md`](docs/spec-model.md).
- [x] **2. `pfcp-wire`**: dependency-free; `Reader`/`Writer` (bounds-checked big-endian, length-patched IEs), `Header` (node form 8 octets and session form 16 octets, SEID, 24-bit `SeqNo`, MP `Priority`, FO flag; Length checked against the datagram), `Datagram::parse` (one or several bundled messages, keeps the good messages before a bad one), `encode_bundle` (sets FO, refuses node messages), `RawIe`/`IeRef`/`IeIter`/`parse_ies` (3GPP and vendor-specific IEs with Enterprise ID; unknown IEs re-encode byte-identical), `RawMessage`, and `WireError` whose variants map onto clauses 7.6.2, 7.6.3 and 7.6.7. 21 tests, with vectors written octet by octet from the spec figures, all flag combinations, every prefix and every one-bit flip of a message (no panic).
- [x] **3. Leaf IEs A, identity/node/association/session** (`pfcp-ie`, 46 IE types plus the two feature bitmaps' 101 named bits): the `Ie` trait (`TYPE`, `NAME`, `decode_value`/`encode_value`, `validate`, `decode`/`encode`/`to_raw`), `IeError` (length errors separate from invalid values, for Causes 68 and 69), and policy: lenient decode (spare bits ignored, extension octets skipped), strict encode (`validate`, spare bits 0). Done: Cause (every value of Table 8.2.1-1), Node ID, F-SEID (V6 = bit 1, V4 = bit 2), F-TEID (assigned / CHOOSE / CHOOSE ID as two enum arms, so the forbidden flag mixes cannot be built), FQ-CSID (incl. the null-length "remove all" form), Recovery Time Stamp and Time Stamp (NTP seconds with era handling), UP/CP Function Features (all 90 + 11 bits of Rel-20, unnamed bits and later octets kept), the nine `PFCP..-Flags`/OCI/Association-Release/Node-Report-Type flag IEs, Remote GTP-U Peer, Sequence Number, Metric, Timer, Graceful Release Period, the seven rule IDs (with the predefined bit) and Failed Rule ID, Offending IE (+ Information), SMF Set ID, Alternative SMF / CP PFCP Entity / CP IP addresses, UE IP address Pool Identity, Group ID, Vendor-Specific Node Report Type, 5GS User Plane Node ID, 3GPP Interface Type, and, pulled forward from steps 4-5 because the above embed them, Destination Interface and Network Instance. FQDNs are strict DNS label form (a dotted string is rejected, clause 8.2.38 NOTE 1). Tests: 18 hand-vector tests, plus `tests/model.rs` which checks the feature bit lists against `specs/model/features.json` and every implemented IE's type value and name against Table 8.1.2-1. The load/overload control IEs of the original list are grouped IEs (step 7); Session Set has no leaf IE.
- [x] **4. Leaf IEs B, packet detection** (`pfcp-ie`, 46 more IE types, 92 in total; `pfcp_ie::IMPLEMENTED` lists them and `tests/model.rs` checks each type value and name against Table 8.1.2-1): Source Interface (its own table: value 4 is "5G VN Internal" here, "LI Function" in Destination Interface), Precedence, SDF Filter (flow description, ToS, SPI, flow label, bidirectional ID and the (S)RTP multiplexed media instances), Application ID and Instance ID, **UE IP Address** (V4/V6 and CHOOSE as `UeAddr::Address | Choose` per family, prefix delegation or prefix length as one enum, so the contradictory flag mixes the clause forbids cannot be built and are errors when received), Outer Header Removal (+ GTP-U extension header deletion), QFI, Traffic Endpoint ID, PDN Type, IP version, Activate/Deactivate Predefined Rules and Predefined Rules Name, Activation/Deactivation Time, Framed-Route / -Routing / -IPv6-Route, IP Multicast Address (any / single / range), Source IP Address, Number of UE IP Addresses, Local Ingress Tunnel; Ethernet: MAC address (single or range, source and destination), C-TAG / S-TAG (the PFCP layout, which differs from IEEE 802.1Q), Ethertype, Ethernet Filter ID and Properties, Ethernet PDU Session Information, MAC Addresses Detected / Removed, Ethernet Inactivity Timer, User ID; TSC/TSN: Create Bridge/Router Info, Port Number, NW-TT Port Number, the two management containers, Requested Clock Drift Information, Time Domain Number, the time-offset and rateRatio thresholds and measurements (signed), Configured Time Domain. Not done from the original list because the clauses belong with other IEs: Flow Information (92, with Application Detection, step 6), S-NSSAI / NF Instance ID (step 5/6). 11 hand-vector tests in `tests/step4.rs`.
- [x] **5. Leaf IEs C, forwarding and QoS** (`pfcp-ie`, 89 more IE types, 181 in total): **forwarding:** Apply Action (with the clause's one-primary-action rules checked on encode), Outer Header Creation (description bits with the TEID/address/port/tag fields checked against them, incl. N19/N6 indications and Low Layer SSM), Redirect Information, Forwarding Policy, Header Enrichment, Proxying, Packet Replication and Detection Carry-On, IP Address and Port Number Replacement, DNS Query/Response Filter, Mapped N6 IP Address, N6 Routing Information, On-path N6 Connection Information, Packet Inspection functionality, the ten Header Handling IEs, Data Network Access Identifier; **QoS:** Gate Status, MBR / GBR (40-bit kbps), QER Correlation ID, Transport Level Marking (+ Indications), Packet Rate and Packet Rate Status, DL Flow Level Marking, RQI, Averaging Window, Paging Policy Indicator, QER Control Indications, QER Indications, PDU Set Importance (+ N6-unmarked), DSCP to PPI Mapping, and the abnormal-traffic IEs (Mitigation Actions, Node Level Rule ID, Abnormal Traffic Pattern ID); **buffering:** Downlink Data Service Information, notification delay, DL Buffering Duration / Suggested Packet Count, Suggested Buffering Packets Count, DL Data Packets Size, MT-EDT / MT-SDT control, Extended DL Buffering Notification Policy, Data Status; **ATSSS:** Steering Functionality / Mode / Mode Indicator, Weight, Priority, MPTCP and MPQUIC control and address information, ATSSS-LL control and information, PMF control and address, Link-Specific Multipath IP Address, Multipath Applicable Indication, Thresholds, Access Availability (requested and reported), Transport Mode; **L2TP:** User Authentication, LNS Address, Tunnel Preference, Calling / Called Number, Session Indications, DNS and NBNS server addresses, Maximum Receive Unit, Tunnel Password; **session level:** RAT Type, RDS configuration, S-NSSAI, HPLMN S-NSSAI, NF Instance ID. Three spots where the clause is ambiguous are marked **verify** in the rustdoc and decoded tolerantly: the Port-only form of Redirect Information, the flag octets of IP Address and Port Number Replacement ("5 to 6"), and the width of the L2TP Proxy Authen ID. 15 hand-vector tests in `tests/step5.rs`.
- [x] **6. Leaf IEs D, usage, reporting, monitoring and the rest** (`pfcp-ie`, 103 more IE types: **284 leaf IEs, every non-grouped IE type of Table 8.1.2-1**; type 381 "Can be used" is a placeholder row and gets no codec). **Usage:** Volume/Time/Event thresholds and quotas and their subsequent forms, Monitoring Time, Inactivity Detection Time, Reporting Triggers and Usage Report Trigger (all bits of octets 5 to 7), Report Type, Measurement Method / Period / Information, Volume and Duration Measurement, Time of First/Last Packet, Start/End Time, Quota Holding / Validity Time, Dropped DL Traffic Threshold, Linked and Aggregated URR ID, Usage Information, UR-SEQN, Time Quota Mechanism, User Plane Inactivity Timer, Multiplier, Query URR Reference, Additional Usage Reports Information, Number of Reports, Validity Timer, PFD contents (incl. the nested additional lists), Flow Information, APN/DNN, Trace Information (with a `Plmn` helper), Event Notification URI, Notification Correlation ID, Reporting Flags. **Monitoring:** QoS monitoring (delays, report trigger, requested monitoring, frequency, thresholds, minimum wait time, measurement, reporting thresholds and suggestion), N6 delay measurement (protocols, information, endpoint address and port, failure, control ID, reporting type) with the STAMP/OWAMP/TWAMP security IEs (keys print redacted), UE Level Measurements Configuration. **XR / MBS / media:** traffic parameter threshold, DL/UL periodicity, N6 jitter, MBS session identifier, multicast transport information (typed address octets), N4mb flags, RTP media IEs, MoQ IEs, SCONE Throughput Advice, SMF Change Reason and the opaque containers (Metadata, TL-Container, URI, Binding Indication). **Checks:** 10 hand-vector tests in `tests/step6.rs`; `tests/model.rs` now also proves that *every defined non-grouped IE type has a codec*, and a registry-wide property test feeds 400 pseudo-random values to each of the 284 codecs through `pfcp_ie::roundtrip_value`: no panic, and decode-then-encode is a fixed point. The generated `docs/ie-coverage.md` (leaf and grouped) arrives with step 7.
- [x] **7. Generator**: `cargo xtask gen` turns `specs/model/` into `crates/pfcp-msg/src/generated/` (about 17 000 lines, committed) and `docs/ie-coverage.md`; `cargo xtask check` (also a test and a CI step) fails if a committed file differs from what the generator makes today. What is generated: one struct per message (25, including the header-only Version Not Supported Response) and per grouped IE (121 types from 123 tables; the two IE types defined by two tables, Session Report and Direct Reporting Information, are merged), a `Body` enum over all messages, `MessageType` and `IeType` constants with names, `MESSAGES` / `GROUPED` tables of `FieldSpec` (IE type, presence, repeatable, per-interface applicability), and `roundtrip_group` / `roundtrip_message` entry points. **Field rules:** a plain value if the row is mandatory on **every** interface and not repeatable (56 fields), `Vec` if the IE may repeat (the specification has no multiplicity column; the Condition/Comment text is read for "several IEs..."), `Option` otherwise: 116 mandatory rows are `Option` because they are not applicable on all five reference points (e.g. Precedence on Sxa), so `FieldSpec` carries the truth per interface and step 8 validates against it. Rows of the same IE type in one table (the FQ-CSID of five node types, the two F-TEIDs of Created PDR) become one `Vec` field. **Decoding** (`Grouped::decode_ies`) sorts the IEs into fields in any order; a missing or malformed *plain* field is a `MsgError` that names the offending IE and maps to Cause 66, 68 or 69; everything else is a `Finding` (malformed optional IE treated as absent, repeated IE, IE not defined here) and the IE is **kept** in `extra`, so relaying loses nothing. **Encoding** writes the table order, then `extra`. Tests (`crates/pfcp-msg/tests/generated.rs`) build every message and grouped IE fully populated from `pfcp_ie::sample_value`, decode, encode and compare octet for octet, and cover missing, unknown, repeated and malformed IEs and typed construction.
- [x] **8. Message layer and clause 7.6** (`pfcp-msg`): `Message { header, body }` with `node()` / `session()` constructors, `encode()` (header length computed, SEID flag must fit the type, table order, `extra` last), `encode_for(Interface)` (refuses a message the interface does not have, mandatory IEs of that interface missing, IEs the tables do not define for it), `encode_bundle`, `Message::version_not_supported`. **`receive(buf, interface) -> Vec<Received>`** applies clause 7.6 to a UDP payload, one outcome per message (bundled messages are independent, clause 6.5): `Delivered` (message, `findings`, `notes`, the exact `raw` octets), `BadRequest` (Cause 66 / 67 / 68 / 69 and the Offending IE; `BadRequest::response(own_ies, seid)` builds the response, `None` for the Heartbeat Request which clause 7.6 exempts), `BadResponse` (stop retransmitting, tell the application), `RejectedResponse` (a response with a rejecting Cause that, as clause 7.2.3.2 allows, lacks the other mandatory IEs: kept raw), `VersionNotSupported { version, seq }`, `Discarded` (too short, unknown message type, message not defined on this interface). **Interface validation** (`check_message_ies`, `Check`): mandatory IEs are checked per reference point at any depth, on the raw IE list, so an IE that is mandatory on N4 and absent on Sxa (Precedence in Create PDR) is required on N4 only; a mandatory part of a conditional grouped IE that is present gives Cause 67, not 66. Tests (`tests/message.rs`, 17) include every message type fully populated going through `receive` and `encode` byte-identical on every interface, and 3000 damaged or random datagrams (no panic). Runnable example: `cargo run -p pfcp-msg --example n4_session_establishment`. **Not checked** (needs state or the peer's role): conditional presence, message direction, association state. IEs not defined for the interface are reported in `findings`, not removed.
- [x] **9. Procedures A, node** (`onwai-pfcp`, [`docs/procedures.md`](docs/procedures.md)): the sans-IO `Node` (`handle_datagram`, `handle_timeout`, `poll_timeout`, `poll_output`; no sockets, no clock) with `Config { role, interface, node_id, recovery_time_stamp, features, heartbeat, ... }`. **Heartbeat** answered from anyone, sent to associated peers every interval, misses counted, path failure after `miss_limit`; **restart detection** from the Recovery Time Stamp of Heartbeats (larger = restarted, association deleted; smaller = stale, dropped; the stamp of Association Setup is ignored as TS 23.007 clause 19A says); **Association Setup** (CP- and UP-initiated, overwrite of an existing association with PSREI, refusal of UP-initiated setups by a CP function, timeout, Version Not Supported), **Update** (features replaced, Node ID checked, release request / graceful release period / URSS passed on, local release when the grace period runs out), **Release**; **PFD Management** (`PfdStore`); **Node Report**, **Session Set Deletion / Modification** delivered as events with a `RequestId` that the application answers with `Node::respond`; session related messages without association answered with Cause 72 (clause 5.8.3), with one delivered as `Event::Session`; wrong-direction messages dropped (clause 7.6.5); malformed requests answered per clause 7.6. 55 tests by now (14 at this step) on a simulated two-node network with a simulated clock, including 4000 damaged datagrams. (Retransmission, duplicate detection and load/overload came with step 10.)
- [x] **10. Procedures B, reliability and load** (`onwai-pfcp`, [`docs/procedures.md`](docs/procedures.md)): **T1/N1 retransmission** of every request with identical octets (`Config::t1` 3 s, `n1` 3, both configurable; a Heartbeat Request is one of these and a miss means its retransmissions ran out; `HeartbeatConfig::timeout` and `Config::response_timeout` are gone); **duplicate requests** answered from a response cache with the same octets, not processed twice, a retransmission of a request the application still owes is dropped, and a request with the same sequence number but other content (restarted peer) is new; **session requests** through the same queue (`Node::send_session_request`, `SessionRequest`, `Event::Response { kind: Session(type) }`), message priority in the MP header field copied into the response, **bundling** (`send_session_requests`, only if both sides announced BUNDL, split at `max_bundle_len`); **Load Control** (`LoadAdvertiser`, `Node::set_load`, per-peer `PeerLoad` with sequence-number collation incl. wrap-around, `Event::LoadUpdated`) and **Overload Control** (reduction metric, period of validity as a timer in `poll_timeout`, AOCI, `OverloadUpdated` / `OverloadEnded`) with **"Loss" throttling** from Annex A.1 and message prioritization by `Class` (`Priority` / `Normal` / `Low`; deterministic share-out instead of a random draw, reproduces the 50/50 → 20% / 0% example; `NodeError::Throttled`). 13 tests in `crates/onwai-pfcp/tests/reliability.rs` with a lossy simulated network (lost first transmissions, N1 exhausted after `(1+n1)·t1`, duplicate and deferred duplicates, bundles and their split, load/overload lifecycle, Annex A.1 mix, spill-over to higher classes) plus unit tests of the timer and serial-number helpers. Limits: the overload information is attached to the sending peer, not to the UP F-SEID address of the session; T1/N1 defaults are ours.
- [x] **11. Session procedures and 4G/5G builders** (`onwai-pfcp`, [`docs/procedures.md`](docs/procedures.md)): `SessionIds` (the SEID rules of clause 7.2.2.4.2: 0 in the Session Establishment Request, the receiver's SEID otherwise, learned from the F-SEIDs), `Node::respond_session` (answers a delivered session request with an application-built response: type checked, sequence number and priority copied, checked for the interface, cached for retransmissions, Load/Overload Control Information attached), session responses matched to requests (`Event::Response { kind: Session(type) }`); `profile::rules`, `profile::eps` (Sxa SGW-U bearer with buffering until the eNodeB tunnel is known, Sxb PGW-U bearer with APN, UE address, QER and volume URR, downlink tunnel update, deletion) and `profile::fivegs` (PDU session establishment with PDR/FAR/QER/URR, gNB tunnel update, UL CL branch, final and periodic usage reports, DL data notification). 11 tests (7 at this step) in `crates/onwai-pfcp/tests/profiles.rs`: every message is validated against its own reference point's tables (found this way: Precedence and QER do not exist on Sxa, an N4mb session needs a PDR and a FAR), decodes without findings and re-encodes byte-identical; ATSSS (MAR, MPTCP) and MBS (N4mb PLLSSM) spot checks; a whole PDU session on two nodes (establishment, N3 tunnel update, DL data notification, deletion with the final usage report, retransmission answered from the cache). Also: `Bitmap` equality now ignores trailing zero octets (a built flag IE equals the same IE decoded and padded). Limits: the builders cover the common bearer / PDU session shapes, anything else is built with the generated structs; the session and rule store stays with the application.
- [x] **12. `onwai-pfcp-udp`** (tokio): `Endpoint` owns a UDP socket (IPv4 or IPv6) and a `Node` on a task and runs its loop on tokio's clock. **Futures** for the requests (`setup_association`, `setup_association_with`, `release_association`, `update_association`, `provision_pfds`, `send_node_report`, `delete_session_set`, `send_session_request`) end with the response `Message` or an `Error` (`TimedOut` after `(1+N1)·T1`, `Rejected`, `Unusable`, `Node(Throttled | NoAssociation | ...)`, `Closed`); an **event stream** (`next_event`) for what no future consumed (requests of the peer with a `RequestId`, `PeerRestarted`, `PathFailure`, `LoadUpdated`, ...), answered with `respond` / `respond_session`; `with_node` runs a closure on the node (load advertising, association table, ...); `Impairment` drops datagrams. Heartbeats, T1/N1, duplicates, restart detection, throttling and bundling are the node's. **Simulators** (`crates/onwai-pfcp-udp/examples/`): `smf_sim` / `upf_sim` (N4) and `sgwc_sim` / `sgwu_sim` (Sxa) share `examples/common/mod.rs` (a UP function that allocates TEIDs, answers sessions, reports downlink data, returns a final usage report; a CP function that runs association, establishment, modification, downlink data notification, deletion, release) and run on 127.0.0.1-4:8805; `tools/run_simulators.sh` runs both pairs and is a CI step. 6 loopback tests (`tests/loopback.rs`): a PDU session on N4, a bearer on Sxa, a session on IPv6 `::1` (skipped without IPv6), lost datagrams (the first two datagrams to the UPF and the first establishment response are dropped: the requests are retransmitted and processed once), a peer that never answers (`TimedOut`, no association → refused), a restarted peer detected from its Heartbeat. Also: `Event::RequestFailed` carries the request's sequence number. Limits: the event queue is bounded only for noise events (see Limits; drain it); one endpoint is one interface and role; a peer is its IP address, so two peers on one IP address are not told apart.
- [x] **13. Verification against independent sources** ([`docs/testing.md`](docs/testing.md)): (a) **scapy's PFCP layer as an encoder oracle**: `tools/gen_scapy_vectors.py` builds 16 messages (node procedures, a 5G PDU session with PDR/FAR/QER/URR on N4, an Sxa bearer, reports with Load/Overload Control Information and message priority, a deletion with usage report, a rejection), committed as `crates/pfcp-msg/tests/vectors/scapy.txt`; `tests/vectors.rs` checks that they decode without findings, mean what they were built to mean, and that the IEs we would send are exactly the IEs received. (b) **Wireshark 4.6.9 as a decoder oracle**: `cargo run -p onwai-pfcp --example dump_pcap` writes every datagram of a simulated session (association, heartbeats, PFD management, a PDU session, bundled requests, a retransmission after a lost response, node report, release) to a pcap; `tools/check_wireshark.py` has `tshark` decode it and compares message types, sequence numbers, SEIDs, the IE types (grouped IEs, document order) and chosen values with an independent reading of the octets: 26 messages, nothing malformed, no expert warnings, no differences (a CI step). (c) `tools/check_scapy.py`: scapy reads the same capture and rebuilds identical octets. (d) the capture workflow: `tools/extract_pcap_pfcp.py` (pcap to hex, with address and text neutralising and a listing of the strings left), `crates/pfcp-msg/examples/decode_capture.rs`, and `tests/captures.rs` which runs every `tests/captures/*.txt` (decodes, loses nothing, the library's own `sim_n4.txt` also has no findings and re-encodes byte for byte). **Findings:** none in this library; scapy numbers PDN Type from 0 (the specification from 1). **Not done:** real field traces (none could be found publicly; the points marked **verify** need them): ask for lab captures of 4G CUPS and 5G N4.
- [x] **14. Hardening** ([`docs/testing.md`](docs/testing.md), [`fuzz/README.md`](fuzz/README.md)): four cargo-fuzz targets: `decode_message` (`receive` on all five reference points), `decode_ie` (every implemented leaf IE, lenient and strict, and the TLV layer), `roundtrip` (what is delivered and can be encoded is a fixed point; bundles) and `node_datagrams` (the sans-IO node under scripted datagrams, time and answers; nothing it sends is refused by its own receiver), seeded by `cargo run -p pfcp-msg --example fuzz_seeds`; clean five-minute run of each. Property tests (proptest) for the header in every flag combination, the TLV layer, every leaf IE with damaged and cut values, and messages built from the tables for every type and reference point. CI: a one-minute fuzz smoke job, `cargo deny`, docs with `-D warnings`; MSRV = the pinned 1.100.0. One defect found and fixed: a truncated message was not judged by its type (clauses 7.6.4/7.6.5).
- [x] **15. Housekeeping**: README rewritten to the state of the code, its code blocks excerpted from the examples and checked by `tools/check_readme_examples.py` (CI step); `docs/architecture.md`; crate-level docs without plan wording; crate metadata (repository, keywords, categories, descriptions); CHANGELOG, CONTRIBUTING and NOTICE brought up to date.
