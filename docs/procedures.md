# Node procedures (`onwai-pfcp`)

`onwai_pfcp::Node` is a sans-IO state machine for the node related procedures of TS 29.244 clause 6.2. You feed it datagrams and the time,
it hands back datagrams to send and events.

```rust
let mut node = Node::new(Config::new(Role::ControlPlane, Interface::N4, my_node_id, my_start_time));
node.setup_association(now, "192.0.2.20:8805".parse()?)?;       // CP-initiated (clause 6.2.6.2)
loop {
    while let Some(out) = node.poll_output() {                   // everything the node wants done
        match out {
            Output::Send { to, data } => socket.send_to(&data, to)?,
            Output::Event(e) => handle(e),
        }
    }
    // wait for a datagram or for `node.poll_timeout()`, then:
    node.handle_datagram(now, from, &bytes);                      // or
    node.handle_timeout(now);
}
```

| Procedure | Clause | Who sends | What the node does | Events |
|---|---|---|---|---|
| Heartbeat | 6.2.2, TS 23.007 19A / 20 | both | answers every request (even from unknown peers, and one whose Recovery Time Stamp is missing or malformed, which only skips the restart detection); probes associated peers every `heartbeat.interval`; a request that stayed unanswered through its T1/N1 retransmissions is a miss; `miss_limit` (default 1) misses in a row delete the association | `PathFailure`, `AssociationDown(PathFailure)` |
| Restart detection | TS 23.007 19A | - | stores the peer's Recovery Time Stamp from its first Heartbeat; larger = restarted (association deleted), smaller = stale message (dropped, not answered); the stamp of Association Setup messages is ignored; a Heartbeat Request with a **Source IP Address** IE (NAT device in between) carries the stamp of that address, not of the datagram's source (we do not send the IE); the optional stamp of a **Session Establishment Request** (owner: the entity of the CP F-SEID address) (a CP function's `send_session_request` fills in its own when the request has none, except on N4mb) is compared the same way: older = dropped, newer = the peer restarted without setting the association up again, the association is deleted and the request gets Cause 72 | `PeerRestarted`, `AssociationDown(PeerRestarted)`, `Discarded(StaleRecoveryTimeStamp)` |
| PFD Management | 6.2.5, 5.42 | UP | stores the PFDs per Application ID (`PfdStore`); an Application ID's PFDs IE that cannot be decoded, or has a PFD context without its PFD Contents, is a **failed application**: the whole request is refused (Cause 68 or 69, Offending IE 58, nothing stored) unless the CP and UP functions both announced **PAPFD**, then the others are stored and the response is Cause 3 with a PFD Partial Failure Information per failed application (an IE whose Application ID cannot be read cannot be reported: refused) | `PfdsUpdated` |
| Association Setup | 6.2.6 | CP (always), UP (optional) | stores the peer's Node ID and features, answers with ours; a setup for a known Node ID overwrites the association and sets PSREI if retention was asked; a CP function may refuse UP-initiated setups; on N4 / N4mb the **Alternative SMF IP Address** IEs of a setup or update request name the other SMFs of the SMF set, whose requests are then taken as coming from this association (clause 5.22.2); the SMF Set ID and those addresses are kept in `AssociationInfo`, `AssociationInfo::control` keeps the clock drift and GTP-U path QoS control information of a CP function, replaced by each update that carries it and emptied by an IE with a null length (and the N6 delay measurement control information kept per instance ID: replaced by an instance with the same ID, stopped by an instance with only its ID, all stopped by a null length, clause 5.33.8.2); `AssociationInfo::capabilities` holds the UPF's instance ID, UE IP address pools, N6 delay measurement protocols, operator configurable capabilities and packet inspection capabilities, each part replaced by an update that carries it (clause 6.2.7.3.2), and the peer's whole setup message is kept (`AssociationInfo::setup`: UPF Instance ID, UE IP address pools, operator configurable capabilities, packet inspection, ...); a CP function sends `Config::smf_set_id` and `Config::alternative_smf_ips` in its setup request and response | `AssociationUp`, `AssociationSetupFailed` |
| Association Update | 6.2.7 | both | the Node ID must match the association (else Cause 72); stored features are replaced; release request, graceful period and PARPS are passed on; **URSS** (all non-zero usage reports sent, EPFAR on both sides) makes a CP function answer and then release the association at once (clause 6.2.7.3.2); an update with **SARR** (the UP function will shut down gracefully) makes a CP function refuse new Session Establishment Requests to it (`NodeError::PeerShuttingDown`, clause 5.8.2) | `AssociationUpdated`, then `AssociationDown(ReleasedByUs)`; the UP function releases locally when a graceful release period it asked for runs out (`AssociationDown(GracefulReleaseExpired)`) or, after sending URSS with `Config::urss_release_timer` set, when that timer runs out (`UrssTimerExpired`) |
| UE IP address usage | 5.21.3.2 | CP (feature UIAUR in `Config::cp_features`) | the UE IP Address Usage Information IEs of an Association Update Request or Response are kept per network instance, pool and S-NSSAI while their validity timer runs; a report with a smaller or equal sequence number than the stored one is ignored; expired ones are forgotten (a UP function sends them with `update_association` and its own sequence numbers) | `UeIpUsageUpdated`, `UeIpUsageExpired`, `Node::ue_ip_usage` |
| Association Release | 6.2.8 | CP | the UP function always accepts and deletes the association (also a request from a peer it has no association with: success, not Cause 72); the CP function deletes it on a successful response | `AssociationDown(ReleasedByPeer / ReleasedByUs)` |
| PFD Management | 6.2.5 | CP | the UP function replaces the stored PFDs of every application named in the request, an empty request deletes all (`Node::pfds()`) | `PfdsUpdated` |
| Node Report | 6.2.9 | UP | delivered to the application | `NodeReport { id }`, answer with `Node::respond` |
| Session Set Deletion / Modification | 7.4.6, 7.4.7 | both / CP | delivered to the application, which deletes or moves the sessions | `SessionSetDeletion { id }`, `SessionSetModification { id }` |
| Session related messages | 5.8.3 | - | without association: answered with Cause 72 "No established PFCP Association"; with one: requests are delivered (step 11 builds the answers), responses are matched to the request we sent | `Session { id }`, `Response { kind: Session(type) }` |

Rules that apply to every message: a datagram whose source address cannot be a peer (unspecified, multicast, the IPv4 limited broadcast address; a forged source, and an answer would go to many hosts) is dropped without an answer (`Discarded(BadSource)`), and `setup_association` refuses such an address and UDP port 0 (`NodeError::InvalidPeer`); a message that makes no sense in its direction (clause 7.6.5) is dropped (`Discarded(Direction)`); a
datagram of another PFCP version is answered with a Version Not Supported Response (7.6.2); malformed requests are answered as clause 7.6
says (see `pfcp_msg::receive`); responses are matched to requests by peer IP address, UDP port, sequence number and message type (the type after the request's; a Version Not Supported
Response fits any request), others are dropped (`Discarded(UnexpectedResponse)`). When the association with a peer ends (path failure, restart,
release, graceful-release or URSS timer) every request still waiting for its response ends with `Event::RequestFailed` and
`Failure::AssociationEnded`; an Association Setup under way is kept.

## Reliability (step 10)

**Retransmission (clause 6.4).** Every request we send is queued with its sequence number (unique per node, 24 bits). `Config::t1` (default
3 s) after the last transmission the node sends the **same octets** again, up to `Config::n1` (default 3) times; `poll_timeout` reports the
next T1. When T1 runs out after the last retransmission the transfer is unsuccessful: `RequestFailed(TimedOut)` (`AssociationSetupFailed(TimedOut)`
for an Association Setup, a miss for a Heartbeat), so a request is on the wire for at most `(1 + n1) × t1`. The specification leaves T1 and N1
to the implementation; the defaults are ours (**verify** against operator practice). The response is matched on peer IP address, UDP port (`Config::match_response_port`, default on) and sequence
number; a duplicated response finds no pending request and is dropped (`Discarded(UnexpectedResponse)`).

**Duplicate requests.** The response to every request is kept for `Config::response_cache_ttl` (default 30 s, keep it above `(1 + n1) × t1` of
the peers) under (peer address and port, sequence number, request type). The same request again gets the same response octets
(`DuplicateRequest { answered: true }`) and is not processed twice; while the application still owes the answer the retransmission is dropped
(`answered: false`). The kept request is compared with the new one: a *different* request with the same sequence number (a peer that restarted
and counts from 1 again) is processed. The cache is pruned whenever the node is called; it adds no timer to `poll_timeout`.

**MPAS (clause 5.22.3) and the release rules (caller's duty).** With several associations between a UPF and the SMFs of one SMF set, the specification keeps the PFCP sessions
when one association is released unless it is the last one of the set (clauses 6.2.8.1 to 6.2.8.3) and forbids the Enhanced PFCP Association Release (clause 5.18) in the same
case. The node keeps no sessions, so the first rule is the application's (it sees `AssociationDown` and `Node::associations`); the second is also left to the caller: the node
sends the release preparation and URSS flags it is told to send and does not look at the other associations of the SMF set.

**Limits on state.** `Config::max_associations` (default 1024) caps the associations: an Association Setup Request from a peer that would be one more gets the
response with Cause 75 "No resources available" and the application gets `Event::AssociationRefused`; a peer that already has an association (same IP address or Node ID)
replaces it and is never refused; our own `setup_association` towards one more peer fails at once with `NodeError::AssociationLimit` (through the endpoint:
`Error::Node(..)`), and if several setups were under way and the limit is reached before an answer comes, the answer ends in `AssociationSetupFailed(LimitReached)`.
`Config::max_cached_responses` (default 10 000) caps the response cache: when it is full the entry kept longest is dropped, and a retransmission of that request is then
processed again as if it were new (`Node::cached_responses` shows the number). `usize::MAX` switches a cap off. The defaults are ours. The PFD store and the requests waiting for the application are capped too (`max_pfd_applications`, `max_deferred_requests`: Cause 75, `Dropped::Busy`); the endpoint's event queue only
drops noise events (discarded datagrams, findings, duplicates, PFD and load updates) past 4096 waiting ones and every event past 65 536.

**Requests the application owes an answer to.** A request delivered with a `RequestId` (Node Report, Session Set Deletion/Modification, session requests) is kept
until the application answers it, for at most `response_cache_ttl` after it arrived (the peer has stopped retransmitting by then) and not beyond the end of the
peer's association. `respond` / `respond_session` after that return `NodeError::UnknownRequest`. Without this a request that nobody answers would stay in memory.

**Session requests, priority, bundling.** `Node::send_session_request(now, peer, SessionRequest::new(seid, body).priority(p).class(c))` sends a
Session Establishment, Modification or Deletion Request (CP role) or a Session Report Request (UP role) through the same queue. `priority` sets
the MP flag and the message priority of the header (clause 7.2.2.4.1); a response copies the priority of its request (clause 6.2.4.5.2). Several
requests to one peer go through `send_session_requests`: if both sides announced BUNDL (clauses 8.2.25 and 8.2.58) they travel in as few UDP
payloads as `max_bundle_len` (default 1400) allows, otherwise one by one. Each has its own sequence number and is retransmitted alone (clause
6.5, note 3), so the FO flag of the first transmission is not part of what is repeated.

## Session procedures and the 4G/5G builders (step 11)

The node does not keep sessions; it carries their messages. For a PFCP session the application keeps a `SessionIds { local, remote }`:

| Message | SEID in the header | Where the SEIDs come from |
|---|---|---|
| Session Establishment Request (CP to UP) | **0** (clause 7.2.2.4.2) | the CP function's SEID travels in the F-SEID IE |
| Session Establishment Response | the CP function's SEID | `SessionIds::from_establishment_request` on the UP side; the response's F-SEID carries the UP function's SEID, `learn_from_response` on the CP side |
| every later request or response, either direction | the **receiver's** SEID | `SessionIds::request_seid` / `response_seid` |

`Node::send_session_request` (CP: establishment, modification, deletion; UP: report) queues the request like every other (T1/N1, throttling,
bundling, priority). The UP function receives `Event::Session { id: Some(id), delivered }`, decides, and answers with
`Node::respond_session(id, remote_seid, response_body)`; the CP function receives the answer as `Event::Response { kind: Session(request type) }`.
A response of the wrong type is refused (`NodeError::WrongResponse`) and the request stays open; an invalid one (per-interface tables) gives
`NodeError::Send` and also stays open. A retransmission of the request gets the same response octets. Responses are matched to requests by peer
IP address, sequence number and message type, as clauses 6.4 and 7.6.5 say; the SEID in the header is for the application to check.

**Builders** (`onwai_pfcp::profile`, state-free, they return the generated structs to be completed): `rules` (GTP-U tunnel PDR, downlink PDR with
the UE address as destination, forwarding / buffering FAR, QER, volume URR, `update_downlink_far`), `eps` (`sxa_session_establishment` for the
SGW-U, `sxb_session_establishment` for the PGW-U, `downlink_tunnel_update`, deletion), `fivegs` (`pdu_session_establishment`, `gnb_tunnel_update`,
`ul_cl_branch`, `usage_report`, `final_usage_report`, `downlink_data_notification`, `usage_notification`). The tests build each message and check it
against the tables of its own reference point (`Message::encode_for`) and decode it without findings; this is how it was found, for example, that
on **Sxa** the Precedence of a PDR and the QERs do not exist (SGW-U: two tunnels, no rule priorities, bit rates are the PGW-U's), and that an
**N4mb** session needs a PDR with Precedence and a FAR. ATSSS (MAR with steering functionality and mode, MPTCP control information) and MBS (N4mb
control information with PLLSSM) have spot-check tests that build the typed messages by hand.

## Load and overload control (clauses 6.2.3, 6.2.4, Annex A.1)

| Side | What | How |
|---|---|---|
| UP function | advertise load | `Node::set_load(0..=100)`: a new Load Control Information instance (sequence number + 1) if the metric moved by `load_min_step` (default 5) or reached 0 / 100 |
| UP function | ask for a reduction | `Node::set_overload(percent, validity, node_scope)`: every call is a new Overload Control Information instance, which restarts the period of validity at the receivers (call it again to extend); `clear_overload()` advertises a reduction of 0; `node_scope` sets flag AOCI |
| UP function | where it goes | `attach_load_information` adds the IEs to Session Establishment/Modification/Deletion Responses and Session Report Requests (`send_session_request` does it for the report); `Config::load_inclusion`: every message (default) or once per change per peer |
| CP function | store | `PeerLoad` per association: a Load/Overload Control Information is used only if its sequence number is more recent (32-bit serial number arithmetic, so wrap-around works); the same number again changes nothing and does not restart the period of validity; an overload is in force until its period of validity ends (`OverloadEnded { expired: true }`) or a newer instance says 0 (`expired: false`) |
| CP function | throttle | `send_session_request` calls `PeerLoad::admit(now, class)`; a request that is to be thrown away is not sent and gives `NodeError::Throttled { reduction }` so the application can pick another UP function or fail it |

**The "Loss" throttle.** Annex A.1 selects messages at random by the percentage and allows dropping low priority ones first as long as the total
reduction is the requested one (its example: a 50/50 mix of high and low priority at 10% means 20% of the low and 0% of the high). The node has
no random source (it is sans-IO), so it counts what it was offered since the Overload Control Information arrived, shares `reduction × offered`
out over the classes in the order `Low`, `Normal`, `Priority` (a class absorbs at most what it offered) and drops a request when its class has
not used its share yet. The test reproduces the example (100 of 500 low priority requests dropped, none of the 500 others) and shows the
spill-over to the next class only when the low class cannot absorb the reduction. Only requests are throttled; Heartbeat and the other node level
requests are not. `Class` is chosen by the application (`Priority` for eMPS and emergency, `Low` for what the operator policy regards as low
priority). At the start of an episode, before the mix is known, the early requests are shared out over what has been seen so far.

**Limits (documented).** The Overload Control Information belongs by default to the PFCP entity of the UP F-SEID address of the session and, with
flag AOCI, to the Node ID of the UP function (clause 6.2.4.3.1); the node stores it per association (the sending peer) and reports `node_scope`,
so a UP function that answers for several entities from one IP address is not told apart. A Load/Overload Control Information whose sequence
number is lower, as after a restart of the UP function, is ignored while the old one is in force; a restart is seen by the Heartbeat and removes the
association with its stored information, and an overload information is replaced once its period of validity has ended. Message prioritization
from the session parameters (APN, QCI, ARP, LAPI) is the application's decision (`Class`, `priority`). Using the message priority at all is operator
policy (clause 6.2.4.5.2).

**Identity of a peer:** its IP address. Requests go to port 8805 (or the port given to `setup_association`); responses go back to the port the
request came from. Use one IP address per node when running several nodes on one host (127.0.0.1, 127.0.0.2, ...).
