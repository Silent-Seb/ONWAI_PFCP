# Architecture

## Crates and what flows between them

```
 UDP payload ──► pfcp-wire ──► pfcp-ie ──► pfcp-msg ──► onwai-pfcp ──► onwai-pfcp-udp ──► application
 (bytes)        header, TLV    leaf IEs   messages,     sans-IO Node    tokio socket,      (SMF, UPF, SGW-C/U,
                bundling                  grouped IEs,  (no clock,      futures, events    PGW-C/U, TDF, a test tool)
                                          clause 7.6    no socket)
```

| Crate | Knows | Does not know |
|---|---|---|
| `pfcp-wire` | the octets: header (S/MP/FO, SEID, 24-bit sequence number, priority), TLV, vendor-specific IEs, bundling, `Reader`/`Writer` | what a message or an IE means |
| `pfcp-ie` | the value of each of the 284 leaf IEs (Table 8.1.2-1, clause 8.2), `Ie` trait, `IMPLEMENTED` registry | which message carries it |
| `pfcp-msg` | which IEs a message or grouped IE has (M/C/O, repeatable, per-interface applicability), `Message`, `Body`, `receive()` (clause 7.6), `Interface` | state, time, sockets |
| `onwai-pfcp` | the procedures of clause 6: association, heartbeat, restart detection, T1/N1, duplicates, load/overload, SEID rules, 4G/5G builders | sockets, the clock (it is handed `Instant`s) |
| `onwai-pfcp-udp` | UDP, tokio tasks and timers, `Endpoint` futures and event stream, simulators | what the procedures decide |
| `xtask` | the generator that writes `pfcp-msg/src/generated/` and `docs/ie-coverage.md` | |

`pfcp-msg` is the only place where messages exist as Rust types. `onwai-pfcp` and `onwai-pfcp-udp` re-export it (`onwai_pfcp::msg`).

## Decisions that shape the code

1. **One codec, an `Interface` profile.** PFCP has one IE space; the tables' Appl. columns (Sxa, Sxb, Sxc, N4, N4mb) are data (`FieldSpec::appl`, `MessageSpec::appl`).
   `receive(buf, interface)` and `Message::encode_for(interface)` apply them; `Message::encode()` does not.
2. **Lenient in, strict out.** Decoding ignores spare bits and extension octets and keeps what it cannot use (`extra`, `RawIe`); encoding validates (`Ie::validate`)
   and writes spare bits as 0 and IEs in table order. A message that was delivered can therefore fail to encode (a value the specification forbids): its octets
   are in `Delivered::raw`.
3. **Nothing is lost.** IEs not defined here, repeated, unexpected or malformed-but-optional stay in the `extra` list of their message or grouped IE and are written back.
   Findings (clauses 7.6.8-7.6.10) are returned, never logged.
4. **Generated structure, hand-written leaves.** The regular tables become Rust types (`cargo xtask gen`, from `specs/model/`, hash-pinned); the layouts of leaf IEs are
   written by hand, each with a doc comment quoting its clause and a vector from the figure. `cargo xtask check` keeps generated files honest.
5. **Sans-IO core.** `Node::handle_datagram(now, from, bytes)`, `handle_timeout(now)`, `poll_timeout()`, `poll_output()`. All timers (T1, N1, heartbeat, response cache,
   overload validity) are derived from the `Instant`s given, so procedure tests use a simulated clock and a simulated network (`crates/onwai-pfcp/tests/`).
6. **State stays with the application.** The library keeps association state, pending requests, a response cache and peer load information. It keeps no PFCP session or
   rule state and forwards no packets.

## Receiving a datagram (what `receive` and the node do)

1. `Datagram::parse` cuts the payload into messages along their Length fields (bundles: FO flag) and finds length problems.
2. Per message: unsupported version, too short, unknown type, type not defined on the interface, trailing octets, IE framing, mandatory IEs missing, typed decode
   (clause 7.6; the result is one `Received` variant per message).
3. The node (`handle_datagram`) then applies the procedures: answers heartbeats, matches responses to queued requests (peer IP + sequence number), detects duplicates
   and restarts, delivers node reports and session messages as `Event`s, and queues its own answers as `Output::Send`.

## Where to change what

| To ... | Change | Then |
|---|---|---|
| add or fix a leaf IE | `crates/pfcp-ie/src/*.rs`, the `registry!` list in `lib.rs` | `cargo xtask gen` if the Rust type name changed; add a vector from the clause's figure |
| change a message/grouped-IE field, presence or applicability | `crates/xtask` or `tools/extract_29244_model.py`, never the model by hand | `cargo xtask gen`, commit generated files and `docs/ie-coverage.md` |
| add a procedure | `crates/onwai-pfcp/src/node.rs` (+ `docs/procedures.md`) | a test with the simulated clock in `crates/onwai-pfcp/tests/` |
| change what the transport does | `crates/onwai-pfcp-udp/src/endpoint.rs` | a loopback test in `crates/onwai-pfcp-udp/tests/` |
| find a decoding or state-machine bug | `fuzz/` (see its README) | keep the crashing input as a unit test |

## Limits

Conditional presence that needs session state ("shall be present if the request asked ...") and logical errors are not checked (the conditions that need none are; see the README, Error handling); associations are identified by the peer's IP address (responses are also matched on its UDP port); overload information
is attached to the sending peer, not to a UP F-SEID address; T1/N1/heartbeat defaults are ours; Rel-20 features such as SCONE, XR and abnormal-traffic mitigation have codecs but no
behaviour; the number of associations and of cached responses is capped (`Config::max_associations`, `max_cached_responses`; the defaults are ours) the stored PFD applications and the requests waiting for the application are too (`max_pfd_applications`, `max_deferred_requests`), and the event queue of `onwai-pfcp-udp` drops its noise events past 4096 waiting ones and every event past 65 536. See also [`testing.md`](testing.md) for what the verification does not cover.
