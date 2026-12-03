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
| Heartbeat | 6.2.2, TS 23.007 19A / 20 | both | answers every request (even from unknown peers); probes associated peers every `heartbeat.interval`; a request unanswered for `heartbeat.timeout` is a miss; `miss_limit` misses in a row delete the association | `PathFailure`, `AssociationDown(PathFailure)` |
| Restart detection | TS 23.007 19A | - | stores the peer's Recovery Time Stamp from its first Heartbeat; larger = restarted (association deleted), smaller = stale message (dropped, not answered); the stamp of Association Setup messages is ignored | `PeerRestarted`, `AssociationDown(PeerRestarted)`, `Discarded(StaleRecoveryTimeStamp)` |
| Association Setup | 6.2.6 | CP (always), UP (optional) | stores the peer's Node ID and features, answers with ours; a setup for a known Node ID overwrites the association and sets PSREI if retention was asked; a CP function may refuse UP-initiated setups | `AssociationUp`, `AssociationSetupFailed` |
| Association Update | 6.2.7 | both | the Node ID must match the association (else Cause 72); stored features are replaced; release request, graceful period, PARPS and URSS are passed on | `AssociationUpdated`; the UP function releases locally when a graceful release period it asked for runs out (`AssociationDown(GracefulReleaseExpired)`) |
| Association Release | 6.2.8 | CP | the UP function always accepts and deletes the association; the CP function deletes it on a successful response | `AssociationDown(ReleasedByPeer / ReleasedByUs)` |
| PFD Management | 6.2.5 | CP | the UP function replaces the stored PFDs of every application named in the request, an empty request deletes all (`Node::pfds()`) | `PfdsUpdated` |
| Node Report | 6.2.9 | UP | delivered to the application | `NodeReport { id }`, answer with `Node::respond` |
| Session Set Deletion / Modification | 7.4.6, 7.4.7 | both / CP | delivered to the application, which deletes or moves the sessions | `SessionSetDeletion { id }`, `SessionSetModification { id }` |
| Session related messages | 5.8.3 | - | without association: answered with Cause 72 "No established PFCP Association"; with one: delivered (step 11 handles them) | `Session { id }` |

Rules that apply to every message: a message that makes no sense in its direction (clause 7.6.5) is dropped (`Discarded(Direction)`); a
datagram of another PFCP version is answered with a Version Not Supported Response (7.6.2); malformed requests are answered as clause 7.6
says (see `pfcp_msg::receive`); responses are matched to requests by peer IP address and sequence number, others are dropped
(`Discarded(UnexpectedResponse)`).

**Not yet:** retransmission with T1/N1 and duplicate detection (step 10), load and overload control (step 10). A request that is not answered
within `Config::response_timeout` fails with `RequestFailed` / `AssociationSetupFailed(TimedOut)`.

**Identity of a peer:** its IP address. Requests go to port 8805 (or the port given to `setup_association`); responses go back to the port the
request came from. Use one IP address per node when running several nodes on one host (127.0.0.1, 127.0.0.2, ...).
