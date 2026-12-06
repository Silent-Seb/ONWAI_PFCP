# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the
project is pre-alpha and not published to crates.io (`publish = false`), so there are no releases yet and the version stays at 0.0.1.

## [Unreleased]

### Added
- **Step 0, bootstrap:** Cargo workspace (edition 2024, `unsafe` forbidden, clippy `all`), pinned toolchain 1.100.0, `cargo xtask` alias
  (stub), CI (fmt, clippy, tests, rustdoc, cargo-deny), README with the plan and the checklist, `docs/specs.md`. Specifications downloaded
  into the local spec folder: TS 23.007, 23.527, 23.003, 38.415, 29.571, 29.212, 29.213, 23.401 and RFC 768/791/1035/2474/4656/5357/5905/8200/8762.
- **Step 1, spec model:** `tools/extract_29244_model.py` extracts the structure tables of TS 29.244 v20.1.0 into `specs/model/` (25 message types,
  406 defined IE types, 147 message / grouped-IE tables, 918 rows, per-interface applicability, resolved IE type per row); SHA-256 of the
  inputs and outputs pinned in `codegen/spec-source.toml` and checked by `crates/xtask/tests/spec_model.rs`.
- **Step 2, `pfcp-wire`:** header (node and session forms, SEID, 24-bit sequence number, MP priority, FO flag), `Datagram` splitting with bundling
  (clauses 6.5, 7.2.1A), TLV information elements including vendor-specific ones, `RawIe` for anything not understood, `WireError` mapped to clause 7.6.
- **Step 3, `pfcp-ie` (identity, node, association):** the `Ie` trait and `IeError`, the flag/feature `Bitmap` machinery, and 46 leaf IEs (Cause,
  Node ID, F-SEID, F-TEID, FQ-CSID, timestamps, UP/CP Function Features with all Rel-20 bits, the `PFCP..-Flags` IEs, Remote GTP-U Peer, timers, rule IDs,
  Failed Rule ID, SMF/CP addresses, ...). `tools/extract_29244_model.py` also writes `specs/model/features.json` (Tables 8.2.25-1, 8.2.58-1).
- **Step 4, `pfcp-ie` (packet detection, Ethernet, TSC):** 46 more leaf IEs, 92 in total (SDF Filter, UE IP Address, Outer Header Removal, QFI,
  MAC address, C-TAG/S-TAG, User ID, IP Multicast Address, Local Ingress Tunnel, TSN time/rate IEs, ...); `pfcp_ie::IMPLEMENTED` registry checked
  against Table 8.1.2-1; `int_ie!`, `bytes_ie!`, `ntp_ie!` macros.
- **Step 5, `pfcp-ie` (forwarding, QoS, buffering, ATSSS, L2TP):** 89 more leaf IEs, 181 in total (Apply Action, Outer Header Creation, Redirect
  Information, MBR/GBR, Packet Rate, header handling, MPTCP/MPQUIC/PMF, L2TP, RAT Type, S-NSSAI, ...); `bits_ie!` macro; IP replacement, Redirect and
  L2TP authentication have documented **verify** points.
- **Step 6, `pfcp-ie` (usage, monitoring, XR, MBS, media):** the last 103 leaf IEs; 284 in total, every non-grouped IE type of Table 8.1.2-1.
  `pfcp_ie::roundtrip_value` and a property test over all codecs (no panic, normalisation is idempotent); secret-bearing IEs redact `Debug`.
- **Step 7, generator and `pfcp-msg`:** `cargo xtask gen | check` generates 25 message structs, 121 grouped-IE structs, `Body`, `MessageType`/`IeType`,
  field tables with per-interface applicability and `docs/ie-coverage.md` from `specs/model`; decode sorts IEs into fields and keeps what it does not use
  (`extra`, `Finding`s), a missing or malformed plain field is a `MsgError` naming the offending IE. `pfcp_ie::sample_value` and `strict_value` for tests.
- **Step 8, message layer:** `Message`, `receive()` (clause 7.6 for a datagram: version, length, unknown and unexpected messages, missing and malformed IEs,
  bundling), `BadRequest::response`, per-interface validation of mandatory IEs (`check_message_ies`, `Message::encode_for`), `Header::decode_prefix` in
  `pfcp-wire`, and the `n4_session_establishment` example.
- **Step 9, `onwai-pfcp` (node procedures):** the sans-IO `Node`: heartbeat with miss counting and path failure, restart detection from the Recovery Time
  Stamp, Association Setup / Update / Release (both initiators), PFD Management with a `PfdStore`, Node Report and Session Set Deletion / Modification as
  deferred requests (`Node::respond`), Cause 72 for session messages without association, direction checks; `docs/procedures.md`.
- **Step 10, `onwai-pfcp` (reliability and load):** T1/N1 retransmission with identical octets for every request (heartbeats included; `Config::t1`, `n1`),
  a response cache that answers retransmitted requests again without processing them twice (`Event::DuplicateRequest`), session requests through the same
  queue (`Node::send_session_request`, message priority in the header, bundling when both sides announced BUNDL), Load Control and Overload Control
  (`LoadAdvertiser`, `PeerLoad`, new events) and the "Loss" throttling of Annex A.1 with message prioritization (`Class`, `NodeError::Throttled`).
  **Changed:** `Config::response_timeout` and `HeartbeatConfig::timeout` are replaced by `t1` / `n1`; `HeartbeatConfig::miss_limit` now counts Heartbeat
  Requests that used up their retransmissions (default 1).
- **Step 11, `onwai-pfcp` (session procedures, 4G/5G builders):** `SessionIds` (SEID rules), `Node::respond_session`, session responses matched to their requests,
  and the state-free message builders `profile::rules`, `profile::eps` (Sxa, Sxb) and `profile::fivegs` (N4: PDU session, UL CL, reports), each validated against the
  tables of its own reference point. **Changed:** `pfcp_ie::Bitmap` equality and hash ignore trailing zero octets.
- **Step 12, `onwai-pfcp-udp`:** the tokio `Endpoint` (futures for requests, event stream, `with_node`, `Impairment` for lost datagrams) and the simulators `smf_sim` / `upf_sim`
  (N4) and `sgwc_sim` / `sgwu_sim` (Sxa); `tools/run_simulators.sh` and a CI step run them against each other; 6 loopback tests incl. retransmission with dropped datagrams, restart
  detection and IPv6. **Changed:** `onwai_pfcp::Event::RequestFailed` has a `seq` field.
- **Step 13, verification:** scapy-built vectors (`tools/gen_scapy_vectors.py`, `tests/vectors.rs`), Wireshark and scapy checks of the library's own capture (`dump_pcap`,
  `tools/check_wireshark.py`, `tools/check_scapy.py`; the first is a CI step), the capture workflow (`tools/extract_pcap_pfcp.py`, `decode_capture`, `tests/captures.rs`) and
  `docs/testing.md`.
- **Step 14, hardening:** `fuzz/` with four cargo-fuzz targets (`decode_message`, `decode_ie`, `roundtrip`, `node_datagrams`) and `pfcp-msg`'s `fuzz_seeds` example for the corpus;
  property tests (proptest, dev-dependency only) in `pfcp-wire`, `pfcp-ie` and `pfcp-msg`; a `fuzz-smoke` CI job (one minute per target). **Fixed:** `receive` answered a
  message whose Length promised more octets than the datagram held with Cause 68 even if its type is unknown or not defined on the reference point (clauses 7.6.4, 7.6.5); such a
  message is now dropped like any other of that type, and a node no longer sends a response its own receiver refuses.
- **Step 15, housekeeping:** README rewritten to the state of the code (status, structure, usage) with code blocks that are excerpts of the examples and a checker
  (`tools/check_readme_examples.py`, CI step); `docs/architecture.md`; crate-level documentation without plan wording ("step N"); workspace metadata (repository,
  keywords, categories) and crate descriptions; CONTRIBUTING (documentation rules) and NOTICE (tools that were run, not included).
- **Review fixes (after step 15):** a request that an `Event` delivered with a `RequestId` and that the application never answers is forgotten `response_cache_ttl` after it
  arrived, and when its peer's association ends (it stayed in memory for good before); `respond` / `respond_session` then return `NodeError::UnknownRequest`.
  **Changed:** `Snssai::new` returns a `Result` and refuses an SD above 24 bits (the high bits were dropped silently). PMF Address Information (MAC-only form) is marked
  **verify**. README "Limits" says that the number of associations and cached responses is not capped.
- **Limits on state:** `Config::max_associations` (default 1024) and `Config::max_cached_responses` (default 10 000), both ours, `usize::MAX` = no cap. An Association Setup Request
  from one peer too many is answered with Cause 75 and reported as `Event::AssociationRefused`; a peer that already has an association replaces it and is never refused;
  our own setup towards one more peer fails with `NodeError::AssociationLimit` (`SetupFailure::LimitReached` if the limit is reached while setups are under way); the response
  cache drops the entry kept longest when it is full (`Node::cached_responses`). The `node_datagrams` fuzz target runs with small limits. **Changed:** new `Config` fields,
  `Event::AssociationRefused`, `SetupFailure::LimitReached` and `NodeError::AssociationLimit` (matches on these enums need a new arm).
- **Fixed (`onwai-pfcp-udp`), dual stack:** an endpoint on a socket bound to `[::]` could not send to an IPv4 peer (the send failed unseen and the request timed out) and
  recorded the IPv4 peers that reached it as `::ffff:a.b.c.d`. IPv4 peers are now mapped when sent to and turned back into IPv4 addresses when received.
- **Documentation corrected:** the README and `profile` docs no longer suggest EBI helpers, an Sxc builder or per-peer handles that do not exist; a "Builders cover common shapes only" limit
  lists what the builders do not do. `NtpTimestamp::from_unix_secs` no longer overflows near `u64::MAX`.
- **Association Update with URSS (clause 6.2.7.3):** a CP function that gets an Association Update Request with the URSS flag, with EPFAR supported by both sides, now answers and then
  releases the association at once (it used to leave that to the application); a UP function can release by itself when `Config::urss_release_timer` (default `None`) runs out after
  it sent URSS. **Changed:** new `DownReason::UrssTimerExpired`, new `Config::urss_release_timer`.
- **Fixed (`onwai-pfcp-udp`), dropped futures:** when the future of a request (`setup_association`, `update_association`, `send_session_request`, ...) was dropped before the answer came,
  the answer was thrown away although the node had processed it (an association that came up was never reported). It now reaches `Endpoint::next_event`, and waiters of dropped futures are forgotten.
- **Fixed (`onwai-pfcp`), requests of an association that ends:** the requests still waiting for a response when the association with their peer ended (path failure, restart of the peer,
  release, URSS or grace timer) were dropped without a word, so a future waiting for one never ended. Each now ends with `Event::RequestFailed { failure: Failure::AssociationEnded }`
  (`Error::AssociationEnded` in `onwai-pfcp-udp`); an Association Setup under way is kept, it is how the association is made again. A response is also matched to its request by message
  type, not only by peer and sequence number: a response of another type is `Dropped::UnexpectedResponse` and the request keeps waiting (clause 7.6.5). **Changed:** new `Failure` variant and
  new `Error` variant (matches need an arm).
- **`onwai-pfcp-udp`:** when the socket fails with an unexpected error the futures still waiting end with `Error::Io` (they ended with `Error::Closed` and the cause was lost). The README and
  the crate docs say that the source address of a response is chosen by the kernel (clause 4.3.3 asks for the request's destination address; only a difference on multihomed hosts with a wildcard socket).
- **Fixed (`onwai-pfcp`), huge durations:** `Duration::MAX` (or any value that does not fit an `Instant`) as `t1`, `response_cache_ttl`, `heartbeat.interval`, `urss_release_timer` or a graceful release
  period panicked ("overflow when adding duration to instant"); such a time is now far in the future (the usual way to say "never").
- **`onwai-pfcp-udp`, event queue:** garbage datagrams could fill the memory through `Event::Discarded` when the application did not read its events. Past 4096 waiting events, the events that only report
  discarded datagrams, findings and duplicate requests are dropped and counted (`Endpoint::dropped_events`); all others are still queued.
- **Restart detection from Session Establishment Requests (TS 23.007 clause 19A):** the optional Recovery Time Stamp of a Session Establishment Request is now compared with the stored one of the peer
  (the entity of the CP F-SEID address), as that clause says (it was only read from Heartbeats): an older stamp drops the request (`Discarded(StaleRecoveryTimeStamp)`), a newer one reports `PeerRestarted`,
  deletes the association and answers Cause 72.
- **Heartbeat behind a NAT device (TS 23.007 clause 19A):** a Heartbeat Request with a Source IP Address IE now has its Recovery Time Stamp compared with the one stored for that address instead of the
  datagram's source address (the response still goes to the datagram's source). The node does not send the IE itself.
- **Graceful shutdown of a UP function (clause 5.8.2):** a CP function that got an Association Update Request with the SARR flag now refuses to send a Session Establishment Request to that UP function
  (`NodeError::PeerShuttingDown`); the other session requests still go out. **Changed:** new `NodeError` variant.
- **SMF sets (clause 5.22.2):** on N4 and N4mb the addresses in the Alternative SMF IP Address IEs of an Association Setup or Update Request now belong to the association of the sender, so a UP function takes
  requests (updates, releases, session requests) from the other SMFs of the set instead of answering Cause 72 (an address that leads to another association stays with that one; at most 64 addresses).
- **Fixed (`onwai-pfcp`), message priority:** an error response to a node related request (Cause 66, 68, 72, ...) copied the request's message priority into its header, although the header of a node related
  message has no priority (MP = 0, Figure 7.2.2.2-1). Only session related responses copy it now (clause 6.2.4.5.2).
- **Recovery Time Stamp in Session Establishment Requests (clause 6.3.2.2):** `Node::send_session_request` of a CP function fills in its own Recovery Time Stamp when the request has none (not on N4mb, where the IE
  does not exist), so the UP function can tell from the request that the CP function restarted (TS 23.007 clause 19A).
- **Responses are matched on the UDP port too (clause 6.4):** a response now has to come from the port its request was sent to (clause 4.2.3), as well as from the peer's IP address with the right sequence number
  and message type; otherwise it is `Discarded(UnexpectedResponse)`. `Config::match_response_port` (default `true`) switches the port check off for a peer that answers from another port. **Changed:** new `Config` field.
- **SMF set information (clauses 5.22.2, 5.22.3):** `Config::smf_set_id` and `Config::alternative_smf_ips` are sent by a CP function on N4 / N4mb in its Association Setup Request and Response (they could only be added
  to the request by hand); `AssociationInfo::smf_set_id` and `alternative_smf_ips` keep what the peer sent in a setup (request or response) or update. **Changed:** new `Config` and `AssociationInfo` fields.
- **Combined Sxa/Sxb (`Interface::SxaSxb`):** the README promised one association for a combined SGW-C+PGW-C and SGW-U+PGW-U, but a node had one `Interface`, and neither Sxa nor Sxb contains the other
  (Sxa has the BAR, Sxb has PFD management and the QER/URR content). The new variant accepts what Sxa or Sxb defines and requires a mandatory IE only where both define it. **Changed:**
  `Interface::index()` is replaced by `applies_in` / `applies_everywhere_in` (the combined interface has no single position); `Interface::ALL` still lists the five reference points; new enum variant. The
  fuzz targets run it too.
- **More limits (ours):** `Config::max_pfd_applications` (default 10 000: a PFD Management Request beyond it is answered with Cause 75 and changes nothing) and `Config::max_deferred_requests` (default 10 000: one more
  request that waits for the application is answered with Cause 75, `Dropped::Busy`). A response is also kept at least `(1 + n1) × t1` of our own whatever `response_cache_ttl` says, so a short setting cannot make
  a retransmission of ours be processed twice. **Changed:** new `Config` fields, new `Dropped` variant.
- **Fixed (`pfcp-msg`, `onwai-pfcp`), malformed mandatory IEs:** a mandatory IE (mandatory all the way from the message) that was there but could not be decoded was dropped as if absent when it was a repeatable one
  (a Session Establishment Request whose only Create PDR is cut off was delivered with no PDR). `receive` now rejects such a message with Cause 68 or 69 and the IE type (clauses 7.6.7, 7.6.8). An IE inside an optional
  or conditional grouped IE stays "absent", as clause 7.2.3.2 makes it optional or conditional for the receiver.
- **Fixed (`onwai-pfcp`), PFD Management:** an Application ID's PFDs IE that could not be decoded was taken as absent, so a request with only that IE deleted **every** stored PFD and was answered with success; one whose PFD
  context lost its PFD Contents was stored empty. Such an application is now a failure: the request is refused as a whole (Cause 68/69 with Offending IE 58) or, if the CP and UP functions both announced
  **PAPFD**, the other applications are stored and the response is "Request partially accepted" with a PFD Partial Failure Information per failed application (clause 5.42; it was not implemented).
- **`onwai-pfcp-udp`:** the endpoint lacked what the node has: `setup_association_with` (add to the setup request: SMF set, UE IP address pools, ...), `modify_session_set` (Session Set Modification) and
  `send_session_requests` (bundled session requests, one outcome per request). **Fixed (`onwai-pfcp`):** `Node::modify_session_set` refuses a UP function that did not announce RESPS, which clause 7.4.7.1 requires
  (`NodeError::FeatureNotSupported`, new variant).
- **Fixed, link-local IPv6 peers:** the address of a peer was rebuilt from its IP address and port, which dropped the scope id of an `fe80::` address (the interface); requests to such a peer then failed to be sent
  unseen. The node and `onwai-pfcp-udp` keep the whole socket address now (only the port is replaced where the peer's PFCP port is meant).
- **Performance (`onwai-pfcp`):** every datagram scanned the whole response cache and the list of requests waiting for the application (up to 10 000 entries each) to find expired ones, and every response stored in a full
  cache scanned it again to find the oldest. They are now kept in the order of their expiry: a datagram looks for expired entries at most every 100 ms and the work is proportional to what is removed. An expired
  entry is still never used (the lookup checks its time). `tests/loopback.rs` runs 2000 concurrent session requests.
- **Sxc builder:** `profile::tdf` (`TdfSession`, `sxc_session_establishment`) builds the Session Establishment Request of a TDF-C: an uplink and a downlink PDR for the UE address (or none, for unsolicited application
  reporting), the application to detect, forwarding FARs, an optional rate-limiting QER and a URR for the start and stop of traffic. Checked against the Sxc tables in `tests/profiles.rs`.
- **Event queue of `onwai-pfcp-udp` bounded:** a peer that sets up its association again and again (nothing authenticates the datagram) filled the unbounded queue with `AssociationUp` events. From 4096 waiting events on, the events
  that only report something thrown away or state that the node holds (discarded datagrams, findings, duplicates, PFD, load and overload updates, send failures) are dropped, from 65 536 on every event; `Endpoint::dropped_events` counts
  them and `Endpoint::set_event_limits` changes the limits.
- **Source address of responses (clause 4.3.3):** `Endpoint::bind_all` / `from_sockets` run one node on one socket per local address; a response, and every later message to the same peer, leaves from the socket the peer's
  last datagram came in on, so its source address is the destination address of the request (a wildcard socket leaves the choice to the system). `Endpoint::local_addrs` lists the addresses.
- **API stability:** the enums that grew again and again are `#[non_exhaustive]` now (`Event`, `DownReason`, `SetupFailure`, `Failure`, `NodeError`, `Dropped`, `RequestKind`, `Inclusion` in `onwai-pfcp`; `Error` in `onwai-pfcp-udp`;
  `Interface`, `Received`, `Discard`, `Note`, `SendError`, `MsgErrorKind`, `FindingKind` in `pfcp-msg`; `WireError`; `IeError`) and so are the structs `Config` and `AssociationInfo`: a later variant or field no longer breaks the code
  that uses them, but a `match` on them needs a `_` arm and a `Config` is made with `Config::new` and field assignments (as before). **Changed:** new `onwai_pfcp_udp::Error::Failed(String)` for a failure that the endpoint does not know.
- **UE IP address usage reporting (clause 5.21.3.2):** a CP function with the UIAUR feature keeps the UE IP Address Usage Information that a UP function sends in an Association Update Request or Response: the latest report per
  network instance, pool and S-NSSAI, one with a smaller or equal sequence number than the stored one is ignored, and a report is forgotten when its validity timer runs out (`Event::UeIpUsageUpdated` / `UeIpUsageExpired`,
  `Node::ue_ip_usage`, `onwai_pfcp::UeIpUsage`). Before, the application got the raw request and had to do the collation itself.
- **The setup message of the peer is kept (`AssociationInfo::setup`):** what a UP function says in its Association Setup Request or Response besides its features (UPF Instance ID, UE IP address pool information, operator
  configurable UPF capabilities, packet inspection capabilities, STAMP/TWAMP settings) reached the application nowhere when the CP function was the one that set the association up (`AssociationUp` carries the features only).
  **Changed:** new `AssociationInfo` field and `onwai_pfcp::SetupMessage`.
- **UPF capabilities replaced by updates (clause 6.2.7.3.2):** a CP function "shall replace any earlier stored Packet Inspection functionalities ... and Operator Configurable UPF Capabilities" by those of an Association Update;
  `AssociationInfo::capabilities` (`UpfCapabilities`) keeps them, with the UPF Instance ID, the UE IP address pools and the N6 delay measurement protocols, set by the setup message and replaced part by part by an update request or
  response. **Changed:** new `AssociationInfo` field.
- **Fixed (`pfcp-msg`), null-length grouped IEs:** the specification removes what was provisioned by sending the IE with a null length (clause 5.2.1; the Clock Drift, GTP-U Path QoS and N6 Delay Measurement control
  information of an Association Update, the Redundant Transmission Forwarding Parameters of a FAR). `receive` and `encode_for` took such an empty group for one whose mandatory IEs are missing and refused it with Cause
  66/67; it is accepted now for these four IEs (it decodes to a group with nothing in it); an empty Update FAR and the like are still refused. **Added (`onwai-pfcp`):** `AssociationInfo::control` (`CpControl`) keeps the clock drift and GTP-U path QoS control information of the CP function, replaced by each update that carries it and
  emptied by a null-length IE (clauses 5.24.5, 5.26.4). **Changed:** new `AssociationInfo` field.
- **N6 delay measurement control information (clause 5.33.8.2):** an instance with only its N6 Delay Measurement Control Information ID is how the SMF stops the measurements of that instance; `receive` and `encode_for`
  refused it for its missing mandatory IEs, and now accept it. `AssociationInfo::control.n6_delay` keeps the instances per ID: replaced by an update that names the ID with more IEs, stopped by one with only the ID or by a null
  length for all, the others untouched.
- **Header Handling Reporting Control Info (clause 5.41.2):** like the N6 delay measurement instances it is deleted by providing only its ID; the check of mandatory IEs refused that form (Event Notification URI missing) and now accepts it.
- **Removal with a null length inside Update rules (clause 5.2.1):** "updating the Rule including the IEs to be removed with a null length": a grouped IE with a null length inside an Update URR, Update FAR, Update PDR, ... is a
  removal, and the check of mandatory IEs no longer reports its mandatory parts as missing (the same empty IE inside a Create rule still does).
- **Key ID and Shared Secret (clause 8.2.276):** the Key ID has at most 80 octets; the encoder now refuses a longer one (the decoder stays lenient).
- **Value ranges on encode (clauses 8.2.235, 8.2.282, 8.2.284):** RTP Header Extension ID and Node Level Rule ID are 1 to 255 and the PSI value of PDU Set Importance for N6-unmarked PDUs is 1 to 15; the encoder now refuses 0 (and 16 and above), the decoder stays lenient.
- **"At least one bit shall be set" on encode:** Measurement Information (8.2.68), Requested QoS Monitoring (8.2.167), Reporting Frequency (8.2.168), Packet Delay Thresholds (8.2.169), QoS Monitoring Measurement (8.2.171), Reporting Thresholds (8.2.240) and Measurement Reporting Type (8.2.262) are refused with no bit set, and Steering Mode Indicator (8.2.197) with ALBI and UEAI both set. Decoding stays lenient. A probe of every IE with an all-zero flag octet found these.
- **Association Release Request without an association (clause 6.2.8.3):** "The UP function always accepts a PFCP Association Release Request". A request from a peer the node has no association with was answered with Cause 72 (that cause is for session related messages, clause 5.8.3), so a CP function whose UP function had lost the association kept its own for ever; it is now accepted.
- **Heartbeat Request with a missing or malformed Recovery Time Stamp (clauses 6.2.2.2, 7.6.6):** clause 7.6 exempts a Heartbeat Request from the error responses (a Heartbeat Response has no Cause), but 6.2.2.2 says it "shall reply with a Heartbeat Response" to a Heartbeat Request at any time. The node dropped such a request, so the peer counted a miss and could declare a path failure towards a node that was alive; it now answers with a Heartbeat Response (and takes the request as proof that the path works). Such a request cannot take part in the restart detection.
- Tests: a malformed repetition of a mandatory IE, also inside a mandatory group, is ignored and only the first counts (clause 7.6.10).
- **README, N16a (Annex D):** says how the Annex D session messages relate to the codec (N4 tables, transport and the Annex's own rules are the caller's); it was not mentioned before.
- **Partial acceptance needs PSUCC (clauses 5.2.9, 6.3.2.3, 6.3.3.3):** `respond_session` answered a Session Establishment or Modification Request with Cause "Request partially accepted" whatever the CP function had announced. "If the CP function ... does not support the PSUCC feature, the UP function shall reject" the request, so such a response is now refused with `NodeError::FeatureNotSupported { feature: "PSUCC" }` (the request stays open and can still be rejected).
- **docs/procedures.md, MPAS:** says that keeping the PFCP sessions while another association of the SMF set remains (clauses 6.2.8.x) and not using the Enhanced Association Release then (clause 5.18) are the caller's, as the node keeps no sessions and does not track the SMF set's other associations.
- **Release preparation and URSS need EPFAR on both sides (clauses 5.18, 6.2.7.2.1, 6.2.7.3.1):** `update_association` sent the URSS flag or the PARPS flag whatever was announced; the specification allows them only "when both the CP function and the UP function support the EPFAR feature". It now refuses them with `NodeError::FeatureNotSupported { feature: "EPFAR" }`. The receiving side is unchanged (a CP function still ignores a URSS from a peer without EPFAR); its tests now build that request by hand.
- **Null-length IE inside an Update rule is not "malformed" (clauses 5.2.1, 5.6.3):** a URR ID or QER ID with length 0 in an Update PDR (and any other IE with a null length inside an "Update ..." grouped IE) is the specified way to remove what it provisioned. The decoder kept it correctly (typed field empty, the IE in `extra`, written back byte-identical) but reported it as `FindingKind::Malformed`; it is now `FindingKind::NullLength`. Nothing else changes: mandatory-IE checks already treated it as a removal.
- **A T1 of zero (clause 6.4):** `Config::t1` below 1 ms is raised to 1 ms by `Node::new`. With T1 = 0 and a large N1 every retransmission of a request was due at the same instant, so `poll_timeout` never moved on and a driver loop sent datagrams without pause; now the clock advances (about one transmission per millisecond at the most).
- **A heartbeat interval of zero (clause 6.2.2):** `HeartbeatConfig::interval` below 1 ms is raised to 1 ms by `Node::new`. With an interval of 0 a node probed again the instant a Heartbeat Response arrived, so two nodes answered each other at one instant for ever (5000 datagrams at +0 ns in a probe) and a driver loop never advanced the clock. Also the doc comment of `MIN_T1` had been mixed up with that of `PRUNE_EVERY`.
- **PDN Type and UE IP Address in the session builders:** `fivegs::pdu_session_establishment` and `eps::sxb_session_establishment` accepted an IPv6 session with an IPv4 UE address (and the reverse), and an Ethernet or Non-IP session with a UE IP Address, so the SMF/PGW-C sent a request that contradicts itself. `rules::check_pdn_type` now refuses them (IPv4: IPv4 address only; IPv6: IPv6 only; IPv4v6: at least one; other types: not for these builders).
- **Forged and unusable peer addresses:** a datagram from a multicast, unspecified or IPv4 limited broadcast source address was answered (the answer went to that address: reflection) and made an association with that "peer"; it is now dropped (`Dropped::BadSource`). `Node::setup_association` to such an address, or to UDP port 0, now fails with `NodeError::InvalidPeer` instead of queueing a request that can never be delivered and retransmitting it N1 times.
- **Fuzz target `node_datagrams`:** it now also sets T1, the heartbeat interval and N1 to their degenerate values, jumps the clock ahead by ten years, and sends Session Set Deletion Requests and PFD provisioning (120 s clean). Removed a dead variable from the FQ-CSID encoder.
- **Six IEs that the tables allow several times were modelled as single (found by reading the Condition/Comment column against the model):** the multiplicity rule of `tools/extract_29244_model.py` knew "Several IEs with the same IE type" but not "Two IEs with the same IE type", "Up to two IEs", "may be present up to 16 times" or "One IE with this type shall be included per PDR ID". Affected, now `Vec`: UE IP address Pool Identity in Create PDR (the IPv4 and the IPv6 pool, Table 7.5.2.2-1), MAC address in Ethernet Packet Filter (up to 16, 7.5.2.2-3), MPQUIC Address Information in MPQUIC Parameters (7.5.3.7-5), Access Availability Information in the Session Modification Request (7.5.4.1-1) and in Access Availability Report (7.5.8.6-2), Downlink Data Service Information in Downlink Data Report (one per PDR ID, 7.5.8.2-1). A valid message with the second instance used to be decoded with a `Repeated` finding and the instance left in `extra`. `specs/model/tables.json` was regenerated by the tool and the code with `cargo xtask gen`; **API change:** these fields are `Vec` now (`profile::fivegs::downlink_data_notification` adapted).
- **Fixed octets of Table 8.1.2-1 as an oracle:** a test now checks that no value the encoder accepts is shorter than the number of fixed octets the table gives for its IE (253 IEs, 3000 patterned values each). It found three encoders that accepted an empty list: MAC Addresses Detected and Removed with no MAC address (7 fixed octets: the number and one address) and DSCP to PPI Mapping Information with no DSCP value (2 fixed octets). They are refused on encode now. The FQ-CSID is exempt (its null-length form is a removal).
- **IEs that exclude each other (Table 7.5.2.3-2):** "When this IE [Extended Transport Level Marking] is present, the Transport Level Marking IE shall not be present" was not checked. A Forwarding Parameters IE that has both is now reported with the new `FindingKind::ExcludedBy(383)` on receive (nothing is removed) and refused by `encode_for` (`SendError::NotApplicable`). The only other "shall not" between two IEs of one table (RTT and packet loss rate in the Threshold Values of the Redundant steering mode) depends on the steering mode and is not checked.
- **Text formats of three IEs are checked on encode:** the Event Notification URI and the URI IEs (clauses 8.2.202, 8.2.244: "formatted according to RFC 3986") now refuse an empty value, spaces, control characters, non-ASCII octets, characters that RFC 3986 does not allow and a percent sign without two hexadecimal digits; the Metadata IE (clause 8.2.219: "base64-encoded characters", TS 29.571 clause 5.5.2) refuses text that is not padded standard-alphabet base64. Decoding still takes any octets. New `text_ie!` macro for such IEs.
- **User ID:** the IMSI, IMEI and MSISDN fields are checked on encode as TBCD digits (TS 29.274 clauses 8.3, 8.10, 8.11): digits 0 to 9, the filler `1111` only in the last half octet, IMSI and MSISDN 1 to 15 digits, IMEI 15 or IMEISV 16 digits. They were accepted as any octets. SUPI, GPSI, PEI and NAI stay unchecked.
- **Trace Information and APN/DNN:** the PLMN of the Trace Information is checked on encode as TS 24.008 clause 10.5.1.4 codes it (decimal digits, the filler only as the third MNC digit); the APN/DNN IE (clause 8.2.117: "follows TS 23.003 clause 9.1", NOTE: "not encoded as a dotted string") must be in DNS label form. Both were accepted as any octets.
- **"Fixed" IEs are exactly their length when sent:** the same test now checks that the 38 IEs that Table 8.1.2-1 calls Fixed encode to exactly their fixed number of octets. Five flag IEs kept (and re-sent) octets beyond their defined ones: PDU Set Importance, Security Mode (STAMP), Expedited Transfer Indication, Session Reflector Mode (STAMP) and Transport Level Marking Indications. A received value with more octets is still decoded and kept; sending it is refused.
- **"Either ... or ... shall be present" (two notes of the tables):** an N6 Delay Measurement Report (Table 7.4.5.1.8-1) with neither the N6 Delay Measurement Information nor the N6 Delay Measurement Failure Information, and a Traffic Parameter Measurement Control Information (Table 7.5.2.9-5) with neither a Measurement Period nor a Traffic Parameter Threshold, are now reported as a conditional IE missing (Cause 67, the first of the two as the missing one) by `check_message_ies`, so `receive` answers the request and `encode_for` refuses to send it. Both IEs are conditional in their tables, so nothing was checked before.
- **(S)RTP multiplexed media identification (clause 8.2.5):** an instance in an SDF Filter is now refused on encode unless it has one of the three forms of the clause: for (S)RTCP only (RTCP Packet Type and at least one of SSRC and Media Identification Tag), for (S)RTP only (Payload Type) or for both (SSRC and/or Media Identification Tag). An empty instance, one with only an RTCP Packet Type, and one with both a Payload Type and an RTCP Packet Type were accepted.
- **Percentages (clauses 8.2.34, 8.2.126, 8.2.196):** Metric (load, overload reduction and UE IP address usage metrics), Weight and the
  Thresholds Packet Loss Rate are refused above 100 when sent; the receiver reads such a value as 0, so sending it was a defect. Decoding still
  keeps the received octet.
- **Apply Action companion flags (clause 8.2.26):** DUPL is refused with IPMA, IPMD or the MBS flags alone, EDRT without FORW and DDPN without
  DROP or BUFF when sent (the "may be set with / if" sentences; the old check let DUPL accompany any flag).
- **PFD Contents (clause 8.2.39):** a Domain Name Protocol without a Domain Name is refused when sent (bit 5 says the Domain Name fields "shall also be present").
- **Transport Level Marking, Ethernet PDU Session Information (clauses 8.2.12, 8.2.102):** the mask must be 0xFC and ETHI must be 1 when sent.
- **Rejections carry only the Cause (clause 7.2.3.2):** a response whose Cause rejects the request and that carries any other IE than the Node ID,
  Offending IE and (session related) Load/Overload Control Information and Failed Rule ID is refused by `encode_for` and reported as `FindingKind::InRejection`
  on receipt; IEs the table makes mandatory stay allowed. The UP F-SEID of a rejected Session Establishment Response in a test was the example.
- **Conditional IEs the Cause decides (clause 7.5.3.1 and the response tables):** `encode_for` refuses a response lacking the UP F-SEID with Cause 1
  (Session Establishment Response), the Offending IE with Cause 66 to 69, the Failed Rule ID with Cause 73 and the (PFD) Partial Failure Information with
  Cause 3; `check_cause_conditions` is the function. A received response without them is still delivered (the other conditional IEs need state).
- **Companion IEs of a trigger in the same group (Tables 7.5.2.2-8, 7.5.2.2-9, 7.5.2.3-1, 7.5.2.3-2):** the RTP Header Extension ID with the Type, the RTP
  Payload Type with the Payload Format, the MBS Multicast / Add MBS Unicast Parameters of a Create FAR with Apply Action FSSM / MBSU and the Forwarding Policy
  with a Destination Interface of SGi-LAN / N6-LAN are now reported missing (Cause 67), at receipt and when sending. New
  `OuterHeaderCreation::low_layer_ssm_and_c_teid()` (description 6/3); the N4mb MBS example now carries the MBS Multicast Parameters it needs.
- **Report flags need their reports (Tables 7.4.5.1.1-1, 7.5.8.1-1):** a Node Report Request whose Node Report Type announces a user plane path
  failure / recovery, clock drift, GTP-U path QoS, peer restart, vendor-specific or N6 delay report, and a Session Report Request whose Report Type announces a
  downlink data, usage, error indication, TSC management or session report, is reported as missing that report (Cause 67), when received and when sent.
  The committed own capture `sim_n4.txt` was regenerated from the current `dump_pcap` (it was older than the association setup IEs it now carries, and
  its Node Report had the UPFR flag without the report).
- **A Create or Update FAR, URR or QER has a dynamic ID (clause 5.2.1):** "If the CP function activates the traffic handling policies by including predefined FAR/URR/QER ID(s), i.e. where bit 8 is set to "1", then Create/Update FAR/URR/QER IE(s) that shares the same ID shall not be present." A rule IE whose ID has bit 8 set is now reported with the new `FindingKind::PredefinedIdInRule` on receive (nothing is removed) and refused by `encode_for` (`SendError::NotApplicable`). A PDR may still refer to a predefined ID.
- **Duplication and port management companions (Tables 7.5.2.3-1, 7.5.4.18-x, 7.5.8.x):** a Create FAR whose Apply Action has DUPL, on Sxa or Sxb, without Duplicating Parameters ("shall be present when the Apply Action requests the packets to be duplicated"), and a TSC Management Information IE (modification request, modification response, report request) with a Port Management Information Container but no NW-TT Port Number ("When PMIC IE is present, this IE shall contain the related NW-TT Port Number") are now reported as a missing conditional IE (Cause 67) on receive and refused by `encode_for`. The Create FAR table lists the Redundant Transmission Forwarding Parameters for no interface (an inconsistency with Update FAR, which has N4), so its "shall be present" is not checked there. A required IE is only demanded on an interface where the table applies it.
- **Simulators, arguments:** `smf_sim`, `upf_sim`, `sgwc_sim` and `sgwu_sim` took `--help` (or any wrong argument) for an address and died with a panic and a backtrace hint. They now print their usage and exit 0 for `--help` / `-h` and 2 for an argument that is not a socket address or port.
- **Examples `decode_capture`, `dump_pcap`, `fuzz_seeds`:** a missing argument, an unreadable file or a missing interface ended in a panic; they print a one-line message and exit 2 (1 for an unreadable file).
- **`decode_capture` on a damaged file:** an odd or non-hex payload, a line without ` | ` or an unknown interface panicked and lost the rest of the capture; the line is now reported with its number and skipped (exit 1 at the end), and `SxaSxb` is accepted as an interface name.
- **`tools/extract_pcap_pfcp.py` and real lab captures:** an Ethernet frame with a VLAN tag (802.1Q, QinQ) was skipped, so a VLAN capture ended in "no PFCP datagrams found"; a pcap with nanosecond time stamps was refused as "not a classic pcap"; a packet cut by the snap length or a file that ended inside a packet gave a silently short or missing message, and a short packet raised a traceback. VLAN tags are followed, **pcapng files are read directly** (Wireshark's default format; no `editcap` step any more), both time stamp resolutions are read, cut packets are reported on stderr, short ones skipped, and `SxaSxb` is accepted as an interface. `tools/check_extract_pcap.py` (new, CI step) builds eleven synthetic captures (Ethernet, VLAN, QinQ, IPv6, cooked v1/v2, raw IP, pcapng, big-endian, nanosecond) and checks the output.
