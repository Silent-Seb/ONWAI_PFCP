//! Tests of the node procedures with a simulated clock and a simulated network of two or three nodes.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onwai_pfcp::msg::ie::*;
use onwai_pfcp::msg::wire::SeqNo;
use onwai_pfcp::msg::{
    ApplicationIdPfds, Body, Interface, Message, NodeReportRequest, PfdContext,
    SessionSetDeletionRequest,
};
use onwai_pfcp::*;

/// A Node Report Request with a user plane path failure report: the UPFR flag needs the report (Table 7.4.5.1.1-1).
fn path_failure_report(node: NodeId) -> NodeReportRequest {
    let mut report = NodeReportRequest::new(node, NodeReportType::new().with(NodeReportType::UPFR));
    let mut failure = onwai_pfcp::msg::UserPlanePathFailureReport::new();
    failure.remote_gtp_u_peer.push(RemoteGtpuPeer {
        ipv4: Some("192.0.2.9".parse().unwrap()),
        ipv6: None,
        destination_interface: None,
        network_instance: None,
        recovery_timestamp: None,
    });
    report.user_plane_path_failure_report = Some(failure);
    report
}

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::from([127, 0, 0, n]), 8805)
}

fn node_id(n: u8) -> NodeId {
    NodeId::Ipv4([127, 0, 0, n].into())
}

struct Peer {
    addr: SocketAddr,
    node: Node,
    events: Vec<Event>,
    /// datagrams this peer received, by (source, first octets), for assertions about what travelled
    sent: Vec<Vec<u8>>,
}

impl Peer {
    fn new(n: u8, role: Role, rts: u32, up: impl FnOnce(&mut Config)) -> Peer {
        let mut cfg = Config::new(
            role,
            Interface::N4,
            node_id(n),
            NtpTimestamp(0xe000_0000 + rts),
        );
        up(&mut cfg);
        Peer {
            addr: addr(n),
            node: Node::new(cfg),
            events: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn take(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }
}

/// Move datagrams between the two peers (and collect events) until nothing more is sent. `drop` loses the datagrams from peer index 0
/// (`a`) or 1 (`b`).
fn pump(now: Instant, a: &mut Peer, b: &mut Peer, drop_from_a: bool, drop_from_b: bool) {
    for _ in 0..50 {
        let mut moved = false;
        for from_a in [true, false] {
            let (me, other, dropped) = if from_a {
                (&mut *a, &mut *b, drop_from_a)
            } else {
                (&mut *b, &mut *a, drop_from_b)
            };
            while let Some(o) = me.node.poll_output() {
                match o {
                    Output::Send { to, data } => {
                        me.sent.push(data.clone());
                        if to.ip() == other.addr.ip() && !dropped {
                            other.node.handle_datagram(now, me.addr, &data);
                            moved = true;
                        }
                    }
                    Output::Event(e) => me.events.push(e),
                }
            }
        }
        if !moved {
            return;
        }
    }
    panic!("the two nodes keep talking");
}

fn settle(now: Instant, a: &mut Peer, b: &mut Peer) {
    pump(now, a, b, false, false);
}

fn pair(now: Instant) -> (Peer, Peer) {
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.cp_features = CpFunctionFeatures::new()
            .with(CpFunctionFeatures::LOAD)
            .with(CpFunctionFeatures::BUNDL);
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.up_features = UpFunctionFeatures::new()
            .with(UpFunctionFeatures::FTUP)
            .with(UpFunctionFeatures::PFDM);
    });
    cp.node.setup_association(now, up.addr).unwrap();
    settle(now, &mut cp, &mut up);
    (cp, up)
}

fn find<T>(events: &[Event], f: impl Fn(&Event) -> Option<T>) -> Option<T> {
    events.iter().find_map(f)
}

#[test]
fn the_cp_function_sets_up_an_association_and_both_sides_know_the_features() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    let ev = cp.take();
    let Some(Event::AssociationUp {
        peer,
        node_id: n,
        features,
        we_initiated,
        replaced_existing,
        ..
    }) = ev.iter().find(|e| matches!(e, Event::AssociationUp { .. }))
    else {
        panic!("{ev:?}")
    };
    assert_eq!(
        (*peer, n.clone(), *we_initiated, *replaced_existing),
        (up.addr, node_id(2), true, false)
    );
    let up_features = features
        .up
        .as_ref()
        .expect("the UP function sent its features");
    assert!(
        up_features.contains(UpFunctionFeatures::FTUP)
            && up_features.contains(UpFunctionFeatures::PFDM)
    );
    let ev = up.take();
    let Some(Event::AssociationUp {
        features,
        we_initiated,
        ..
    }) = ev.iter().find(|e| matches!(e, Event::AssociationUp { .. }))
    else {
        panic!("{ev:?}")
    };
    assert!(
        !we_initiated
            && features
                .cp
                .as_ref()
                .unwrap()
                .contains(CpFunctionFeatures::LOAD)
    );
    assert_eq!(cp.node.associations().count(), 1);
    assert_eq!(
        up.node.association(cp.addr.ip()).unwrap().node_id,
        node_id(1)
    );
}

#[test]
fn the_up_function_can_initiate_and_a_cp_function_can_refuse() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| c.uupsi = true);
    up.node.setup_association(now, cp.addr).unwrap();
    settle(now, &mut cp, &mut up);
    assert!(
        find(&up.take(), |e| matches!(
            e,
            Event::AssociationUp {
                we_initiated: true,
                ..
            }
        )
        .then_some(()))
        .is_some()
    );
    assert!(
        find(&cp.take(), |e| matches!(
            e,
            Event::AssociationUp {
                we_initiated: false,
                ..
            }
        )
        .then_some(()))
        .is_some()
    );

    // a CP function that does not take UP-initiated setups answers "request rejected"
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.accept_up_initiated_setup = false
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    up.node.setup_association(now, cp.addr).unwrap();
    settle(now, &mut cp, &mut up);
    let ev = up.take();
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::AssociationSetupFailed {
                reason: SetupFailure::Rejected(Cause::REQUEST_REJECTED),
                ..
            }
        )),
        "{ev:?}"
    );
    assert_eq!(
        cp.node.associations().count() + up.node.associations().count(),
        0
    );
}

#[test]
fn a_second_setup_for_the_same_node_replaces_the_association_and_may_retain_sessions() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    up.take();
    cp.take();
    // the CP function restarts and sets up again; it asks the UP function to retain its sessions
    cp.node
        .setup_association_with(now, up.addr, |r| {
            r.pfcp_session_retention_information = Some(Default::default());
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let ev = up.take();
    let Some(Event::AssociationUp {
        replaced_existing,
        session_retention_requested,
        ..
    }) = ev.iter().find(|e| matches!(e, Event::AssociationUp { .. }))
    else {
        panic!()
    };
    assert!(*replaced_existing && *session_retention_requested);
    // the response said so (PSREI) and the CP side learns it
    let ev = cp.take();
    let Some(Event::AssociationUp {
        session_retention_requested,
        ..
    }) = ev.iter().find(|e| matches!(e, Event::AssociationUp { .. }))
    else {
        panic!()
    };
    assert!(*session_retention_requested);
    assert_eq!(
        up.node.associations().count(),
        1,
        "still one association for the pair"
    );
}

#[test]
fn an_unanswered_setup_times_out_and_a_version_mismatch_is_reported() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    cp.node.setup_association(now, up.addr).unwrap();
    assert_eq!(
        cp.node.setup_association(now, up.addr).unwrap_err(),
        NodeError::AlreadyPending(RequestKind::AssociationSetup)
    );
    pump(now, &mut cp, &mut up, true, true); // everything is lost
    let (timer1, n1) = (cp.node.config().t1, cp.node.config().n1);
    // N1 retransmissions, T1 apart, then T1 more and the procedure fails
    let mut later = now;
    for _ in 0..n1 {
        later += timer1;
        assert_eq!(cp.node.poll_timeout(), Some(later));
        cp.node.handle_timeout(later);
        pump(later, &mut cp, &mut up, true, true);
        assert!(cp.take().is_empty());
    }
    later += timer1;
    assert_eq!(cp.node.poll_timeout(), Some(later));
    cp.node.handle_timeout(later);
    pump(later, &mut cp, &mut up, true, true);
    assert!(cp.take().iter().any(|e| matches!(
        e,
        Event::AssociationSetupFailed {
            reason: SetupFailure::TimedOut,
            ..
        }
    )));
    assert_eq!(cp.node.poll_timeout(), None);

    // a peer that speaks another version answers with a Version Not Supported Response (clause 7.6.2)
    let version2 = [0x40, 0x05, 0, 4, 0, 0, 1, 0];
    up.node.handle_datagram(now, cp.addr, &version2);
    let Some(Output::Send { data, .. }) = up.node.poll_output() else {
        panic!()
    };
    assert_eq!(data, [0x20, 0x0b, 0, 4, 0, 0, 1, 0]);
    // and the sender of the request learns it
    let mut cp2 = Peer::new(1, Role::ControlPlane, 1, |_| {});
    cp2.node.setup_association(now, up.addr).unwrap();
    let seq = match cp2.node.poll_output() {
        Some(Output::Send { data, .. }) => {
            SeqNo::new(u32::from_be_bytes([0, data[4], data[5], data[6]])).unwrap()
        }
        o => panic!("{o:?}"),
    };
    cp2.node.handle_datagram(
        now,
        up.addr,
        &Message::version_not_supported(seq).encode().unwrap(),
    );
    assert!(cp2.take().is_empty()); // not yet drained
    let out = cp2.node.drain_output();
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::AssociationSetupFailed {
                reason: SetupFailure::VersionNotSupported,
                ..
            })
        )),
        "{out:?}"
    );
}

#[test]
fn heartbeats_are_sent_answered_and_a_silent_peer_is_a_path_failure() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0);
    cp.take();
    up.take();
    let hb = cp.node.config().heartbeat;
    // nothing happens before the interval
    assert_eq!(cp.node.poll_timeout(), Some(t0 + hb.interval));
    // at the interval both sides probe the other and are answered
    let t1 = t0 + hb.interval;
    cp.node.handle_timeout(t1);
    up.node.handle_timeout(t1);
    settle(t1, &mut cp, &mut up);
    assert!(
        cp.take().is_empty() && up.take().is_empty(),
        "a healthy path produces no events"
    );
    assert_eq!(cp.node.poll_timeout(), Some(t1 + hb.interval));
    // the UP function goes quiet: every request of the CP function stays unanswered
    let mut t = t1 + hb.interval;
    cp.node.handle_timeout(t);
    pump(t, &mut cp, &mut up, false, true);
    let (timer1, n1) = (cp.node.config().t1, cp.node.config().n1);
    // a miss is a Heartbeat Request that stayed unanswered through N1 retransmissions
    for step in 0..hb.miss_limit * (n1 + 1) {
        t += timer1;
        cp.node.handle_timeout(t);
        pump(t, &mut cp, &mut up, false, true);
        let ev = cp.take();
        if step + 1 < hb.miss_limit * (n1 + 1) {
            assert!(ev.is_empty(), "step {step}: {ev:?}");
        } else {
            assert!(
                ev.iter().any(|e| matches!(e, Event::PathFailure { .. })),
                "{ev:?}"
            );
            assert!(ev.iter().any(|e| matches!(
                e,
                Event::AssociationDown {
                    reason: DownReason::PathFailure,
                    ..
                }
            )));
        }
    }
    assert_eq!(cp.node.associations().count(), 0);
}

#[test]
fn a_heartbeat_is_answered_even_from_an_unknown_peer() {
    let now = Instant::now();
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    let hb = Message::node(
        SeqNo::new(5).unwrap(),
        Body::HeartbeatRequest(onwai_pfcp::msg::HeartbeatRequest::new(RecoveryTimeStamp(
            NtpTimestamp(7),
        ))),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, addr(9), &hb);
    let Some(Output::Send { to, data }) = up.node.poll_output() else {
        panic!()
    };
    assert_eq!(to, addr(9));
    assert_eq!(&data[..8], &[0x20, 0x02, 0, 0x0c, 0, 0, 5, 0]);
}

#[test]
fn a_heartbeat_request_without_a_usable_recovery_time_stamp_is_still_answered() {
    // clause 6.2.2.2: a Heartbeat Request is replied to with a Heartbeat Response; clause 7.6 only exempts it from the error responses
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    for (seq, bytes) in [
        // no IE at all, and a Recovery Time Stamp of 2 octets
        (3u8, vec![0x20, 0x01, 0, 0x04, 0, 0, 3, 0]),
        (
            4,
            vec![0x20, 0x01, 0, 0x0a, 0, 0, 4, 0, 0, 0x60, 0, 0x02, 0, 0],
        ),
    ] {
        let mut bytes = bytes;
        let len = u16::try_from(bytes.len() - 4).unwrap();
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        up.node.handle_datagram(now, cp.addr, &bytes);
        let Some(Output::Send { to, data }) = up
            .node
            .drain_output()
            .into_iter()
            .find(|o| matches!(o, Output::Send { .. }))
        else {
            panic!("no answer to the heartbeat with sequence number {seq}")
        };
        assert_eq!(to, cp.addr);
        assert_eq!(&data[..2], &[0x20, 0x02], "a Heartbeat Response");
        assert_eq!(data[6], seq, "with the sequence number of the request");
    }
    // the association and its stored stamp are not touched
    assert_eq!(up.node.associations().count(), 1);
}

fn heartbeat_from(seq: u32, rts: u32) -> Vec<u8> {
    Message::node(
        SeqNo::new(seq).unwrap(),
        Body::HeartbeatRequest(onwai_pfcp::msg::HeartbeatRequest::new(RecoveryTimeStamp(
            NtpTimestamp(0xe000_0000 + rts),
        ))),
    )
    .encode()
    .unwrap()
}

#[test]
fn a_newer_recovery_time_stamp_means_the_peer_restarted_and_an_older_one_is_stale() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    // the first heartbeat only stores the peer's Recovery Time Stamp (the one of the Association Setup is ignored)
    up.node.handle_datagram(now, cp.addr, &heartbeat_from(1, 1));
    up.node.drain_output();
    assert_eq!(
        up.node
            .association(cp.addr.ip())
            .unwrap()
            .remote_recovery_time_stamp,
        Some(NtpTimestamp(0xe000_0001))
    );
    // an older one overtook a newer: discarded and not answered
    up.node.handle_datagram(now, cp.addr, &heartbeat_from(2, 0));
    let out = up.node.drain_output();
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(matches!(
        &out[0],
        Output::Event(Event::Discarded {
            why: Dropped::StaleRecoveryTimeStamp,
            ..
        })
    ));
    // the same one is fine
    up.node.handle_datagram(now, cp.addr, &heartbeat_from(3, 1));
    assert!(matches!(
        up.node.drain_output().first(),
        Some(Output::Send { .. })
    ));
    // a larger one: the CP function restarted; it is answered, the association is deleted
    up.node.handle_datagram(now, cp.addr, &heartbeat_from(4, 2));
    let out = up.node.drain_output();
    assert!(matches!(out[0], Output::Send { .. }));
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::PeerRestarted {
                previous: NtpTimestamp(0xe000_0001),
                current: NtpTimestamp(0xe000_0002),
                ..
            })
        )),
        "{out:?}"
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Event(Event::AssociationDown {
            reason: DownReason::PeerRestarted,
            ..
        })
    )));
    assert_eq!(up.node.associations().count(), 0);
}

#[test]
fn the_association_update_changes_the_stored_features_and_needs_a_known_node_id() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    // the UP function announces a new feature and a graceful release
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.up_function_features = Some(
                UpFunctionFeatures::new()
                    .with(UpFunctionFeatures::FTUP)
                    .with(UpFunctionFeatures::BUNDL),
            );
            r.pfcp_association_release_request = Some(
                PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::SARR),
            );
            r.graceful_release_period = Some(GracefulReleasePeriod(
                TimerValue::new(TimerValue::UNIT_1_MINUTE, 2).unwrap(),
            ));
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let ev = cp.take();
    let Some(Event::AssociationUpdated { request, .. }) = ev
        .iter()
        .find(|e| matches!(e, Event::AssociationUpdated { .. }))
    else {
        panic!("{ev:?}")
    };
    assert!(
        request
            .pfcp_association_release_request
            .as_ref()
            .unwrap()
            .contains(PfcpAssociationReleaseRequest::SARR)
    );
    let stored = cp
        .node
        .association(up.addr.ip())
        .unwrap()
        .features
        .up
        .clone()
        .unwrap();
    assert!(
        stored.contains(UpFunctionFeatures::BUNDL) && !stored.contains(UpFunctionFeatures::PFDM),
        "replaced, not merged"
    );
    assert!(up.take().iter().any(|e| matches!(
        e,
        Event::Response {
            kind: RequestKind::AssociationUpdate,
            ..
        }
    )));
    // the grace period of 2 minutes: the UP function releases the association locally when it runs out and no release request came
    let expiry = now + Duration::from_secs(120);
    assert!(
        up.node.poll_timeout().unwrap() <= expiry,
        "the grace period is a timer"
    );
    up.node.handle_timeout(expiry);
    settle(expiry, &mut cp, &mut up);
    assert!(up.take().iter().any(|e| matches!(
        e,
        Event::AssociationDown {
            reason: DownReason::GracefulReleaseExpired,
            ..
        }
    )));
    assert_eq!(up.node.associations().count(), 0);

    // an update from a peer without association is refused with Cause 72
    let mut stranger = Peer::new(3, Role::ControlPlane, 1, |_| {});
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    let req = Message::node(
        SeqNo::new(1).unwrap(),
        Body::AssociationUpdateRequest(onwai_pfcp::msg::AssociationUpdateRequest::new(
            stranger.node.config().node_id.clone(),
        )),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, stranger.addr, &req);
    let out = up.node.drain_output();
    let Some(Output::Send { to, data }) = out.iter().find(|o| matches!(o, Output::Send { .. }))
    else {
        panic!("{out:?}")
    };
    assert_eq!(*to, stranger.addr);
    let resp = onwai_pfcp::msg::receive(data, Interface::N4);
    let onwai_pfcp::msg::Received::Delivered(d) = &resp[0] else {
        panic!()
    };
    assert_eq!(
        d.message.cause(),
        Some(Cause::NO_ESTABLISHED_PFCP_ASSOCIATION)
    );
    let _ = &mut stranger;
}

#[test]
fn the_cp_function_releases_the_association() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    assert_eq!(
        up.node.release_association(now, cp.addr.ip()).unwrap_err(),
        NodeError::WrongRole(Role::UserPlane)
    );
    cp.node.release_association(now, up.addr.ip()).unwrap();
    settle(now, &mut cp, &mut up);
    assert!(up.take().iter().any(|e| matches!(
        e,
        Event::AssociationDown {
            reason: DownReason::ReleasedByPeer,
            ..
        }
    )));
    assert!(cp.take().iter().any(|e| matches!(
        e,
        Event::AssociationDown {
            reason: DownReason::ReleasedByUs,
            ..
        }
    )));
    assert_eq!(
        cp.node.associations().count() + up.node.associations().count(),
        0
    );
    // nothing to send to now
    assert_eq!(
        cp.node.release_association(now, up.addr.ip()).unwrap_err(),
        NodeError::NoAssociation(up.addr.ip())
    );
}

#[test]
fn pfd_management_stores_the_pfds_per_application_and_an_empty_request_clears_them() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    let app = |id: &[u8], url: &[u8]| {
        let mut a = ApplicationIdPfds::new();
        a.application_id = Some(ApplicationId(id.to_vec()));
        let mut ctx = PfdContext::new();
        ctx.pfd_contents.push(PfdContents {
            url: Some(url.to_vec()),
            ..Default::default()
        });
        a.pfd_context.push(ctx);
        a
    };
    cp.node
        .provision_pfds(
            now,
            up.addr.ip(),
            vec![app(b"app1", b"http://a"), app(b"app2", b"http://b")],
        )
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(up.node.pfds().len(), 2);
    assert!(
        up.take().iter().any(
            |e| matches!(e, Event::PfdsUpdated { applications, .. } if applications.len() == 2)
        )
    );
    let Some(Event::Response { message, .. }) = find(&cp.take(), |e| {
        matches!(
            e,
            Event::Response {
                kind: RequestKind::PfdManagement,
                ..
            }
        )
        .then(|| e.clone())
    }) else {
        panic!()
    };
    assert_eq!(message.cause(), Some(Cause::REQUEST_ACCEPTED));
    // app1 is replaced, app2 stays
    cp.node
        .provision_pfds(now, up.addr.ip(), vec![app(b"app1", b"http://c")])
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(
        up.node.pfds().get(b"app1").unwrap()[0].pfd_contents[0]
            .url
            .as_deref(),
        Some(&b"http://c"[..])
    );
    assert!(up.node.pfds().get(b"app2").is_some());
    // an empty request deletes everything
    cp.node.provision_pfds(now, up.addr.ip(), vec![]).unwrap();
    settle(now, &mut cp, &mut up);
    assert!(up.node.pfds().is_empty());
    // only a CP function provisions PFDs
    assert!(matches!(
        up.node.provision_pfds(now, cp.addr.ip(), vec![]),
        Err(NodeError::WrongRole(Role::UserPlane))
    ));
}

#[test]
fn node_report_and_session_set_deletion_are_answered_by_the_application() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    // UP -> CP: a user plane path failure report
    let mut report = path_failure_report(node_id(2));
    let mut failure = onwai_pfcp::msg::UserPlanePathFailureReport::new();
    failure.remote_gtp_u_peer.push(RemoteGtpuPeer {
        ipv4: Some("192.0.2.9".parse().unwrap()),
        ipv6: None,
        destination_interface: None,
        network_instance: None,
        recovery_timestamp: None,
    });
    report.user_plane_path_failure_report = Some(failure);
    up.node.send_node_report(now, cp.addr.ip(), report).unwrap();
    settle(now, &mut cp, &mut up);
    let ev = cp.take();
    let Some(Event::NodeReport { id, request, .. }) = ev
        .iter()
        .find(|e| matches!(e, Event::NodeReport { .. }))
        .cloned()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(
        request
            .user_plane_path_failure_report
            .as_ref()
            .unwrap()
            .remote_gtp_u_peer
            .len(),
        1
    );
    assert!(
        up.take().is_empty(),
        "no answer until the application gives it"
    );
    cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap();
    assert_eq!(
        cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap_err(),
        NodeError::UnknownRequest(id)
    );
    settle(now, &mut cp, &mut up);
    assert!(up.take().iter().any(|e| matches!(e, Event::Response { kind: RequestKind::NodeReport, message, .. } if message.cause() == Some(Cause::REQUEST_ACCEPTED))));

    // CP -> UP: delete the sessions of a failed node, rejected by the application
    let csid = FqCsid::Set(CsidSet {
        node: CsidNodeAddress::Ipv4("192.0.2.1".parse().unwrap()),
        csids: vec![5],
        node_type: CsidNodeType::PGW_C_SMF,
    });
    cp.node
        .delete_session_set(now, up.addr.ip(), vec![csid])
        .unwrap();
    settle(now, &mut cp, &mut up);
    let ev = up.take();
    let Some(Event::SessionSetDeletion { id, request, .. }) = ev
        .iter()
        .find(|e| matches!(e, Event::SessionSetDeletion { .. }))
        .cloned()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(request.fq_csid.len(), 1);
    up.node.respond(id, Cause::REQUEST_REJECTED).unwrap();
    settle(now, &mut cp, &mut up);
    assert!(cp.take().iter().any(|e| matches!(e, Event::Response { kind: RequestKind::SessionSetDeletion, message, .. } if message.cause() == Some(Cause::REQUEST_REJECTED))));
    let _ = SessionSetDeletionRequest::new();
}

#[test]
fn messages_in_the_wrong_direction_or_without_an_association_are_refused() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    // a Node Report Request sent to a UP function makes no sense (clause 7.6.5): dropped, not answered
    let nr = Message::node(
        SeqNo::new(1).unwrap(),
        Body::NodeReportRequest(path_failure_report(node_id(1))),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, cp.addr, &nr);
    let out = up.node.drain_output();
    assert_eq!(out.len(), 1);
    assert!(matches!(
        &out[0],
        Output::Event(Event::Discarded {
            why: Dropped::Direction(12),
            ..
        })
    ));
    // a Session Deletion Request from a CP function that has no association: Cause 72 (clause 5.8.3)
    let del = Message::session(
        onwai_pfcp::msg::wire::Seid(0x55),
        SeqNo::new(9).unwrap(),
        Body::SessionDeletionRequest(onwai_pfcp::msg::SessionDeletionRequest::new()),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, addr(7), &del);
    let out = up.node.drain_output();
    let Some(Output::Send { to, data }) = out.iter().find(|o| matches!(o, Output::Send { .. }))
    else {
        panic!("{out:?}")
    };
    assert_eq!(*to, addr(7));
    let r = onwai_pfcp::msg::receive(data, Interface::N4);
    let onwai_pfcp::msg::Received::Delivered(d) = &r[0] else {
        panic!("{r:?}")
    };
    assert_eq!(
        (
            d.message.message_type(),
            d.message.header.seq.get(),
            d.message.cause()
        ),
        (55, 9, Some(Cause::NO_ESTABLISHED_PFCP_ASSOCIATION))
    );
    // the same from the associated CP function is handed to the application
    up.node.handle_datagram(now, cp.addr, &del);
    let ev: Vec<Event> = up
        .node
        .drain_output()
        .into_iter()
        .filter_map(|o| {
            if let Output::Event(e) = o {
                Some(e)
            } else {
                None
            }
        })
        .collect();
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::Session { id: Some(_), .. })),
        "{ev:?}"
    );
    // a node related message other than heartbeat and association setup from a stranger: Cause 72 too, except the Association
    // Release Request, which the UP function always accepts (clause 6.2.8.3)
    let rel = Message::node(
        SeqNo::new(2).unwrap(),
        Body::AssociationReleaseRequest(onwai_pfcp::msg::AssociationReleaseRequest::new(node_id(
            7,
        ))),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, addr(7), &rel);
    let out = up.node.drain_output();
    let Some(Output::Send { data, .. }) = out.iter().find(|o| matches!(o, Output::Send { .. }))
    else {
        panic!("{out:?}")
    };
    let r = onwai_pfcp::msg::receive(data, Interface::N4);
    let onwai_pfcp::msg::Received::Delivered(d) = &r[0] else {
        panic!("{r:?}")
    };
    assert_eq!(
        (d.message.message_type(), d.message.cause()),
        (10, Some(Cause::REQUEST_ACCEPTED)),
        "a release of an association that is not there is accepted"
    );
    assert_eq!(
        up.node.associations().count(),
        1,
        "the association of the stranger was not created or touched"
    );
}

#[test]
fn a_malformed_request_gets_the_error_response_of_clause_7_6() {
    let now = Instant::now();
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    // Association Setup Request without Node ID
    let bad = [
        0x20, 0x05, 0, 0x0c, 0, 0, 7, 0, 0, 0x60, 0, 4, 0xe0, 0, 0, 1,
    ];
    up.node.handle_datagram(now, addr(1), &bad);
    let Some(Output::Send { data, .. }) = up.node.poll_output() else {
        panic!()
    };
    let r = onwai_pfcp::msg::receive(&data, Interface::N4);
    let onwai_pfcp::msg::Received::Delivered(d) = &r[0] else {
        panic!("{r:?}")
    };
    assert_eq!(
        (d.message.message_type(), d.message.cause()),
        (6, Some(Cause::MANDATORY_IE_MISSING))
    );
    assert_eq!(up.node.associations().count(), 0);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn damaged_datagrams_never_break_a_node() {
    let mut now = Instant::now();
    let (mut cp, mut up) = pair(now);
    // seeds: everything the two nodes said to each other, plus the other message types of the node procedures
    let mut seeds: Vec<Vec<u8>> = cp.sent.iter().chain(up.sent.iter()).cloned().collect();
    seeds.push(heartbeat_from(1, 1));
    cp.take();
    up.take();
    let mut rng = Rng(0xdead_beef_1234_5678);
    for round in 0..4000 {
        let mut d = seeds[(rng.next() as usize) % seeds.len()].clone();
        for _ in 0..(rng.next() % 4) {
            if !d.is_empty() {
                let i = (rng.next() as usize) % d.len();
                d[i] ^= 1 << (rng.next() % 8);
            }
        }
        if round % 7 == 0 {
            d.truncate((rng.next() as usize) % (d.len() + 1));
        }
        now += Duration::from_millis(rng.next() % 3000);
        let (node, from) = if round % 2 == 0 {
            (&mut up.node, cp.addr)
        } else {
            (&mut cp.node, up.addr)
        };
        node.handle_datagram(now, from, &d);
        node.handle_timeout(now);
        for o in node.drain_output() {
            // whatever the node answers is a well-formed datagram
            if let Output::Send { data, .. } = o {
                assert!(!data.is_empty());
            }
        }
        assert!(node.associations().count() <= 1);
        // an association that went away can be set up again
        if node.associations().count() == 0 && round % 2 == 0 {
            node.setup_association(now, from).ok();
            node.drain_output();
        }
        let _ = node.poll_timeout();
    }
}

/// A Node Report Request from the UP function, delivered to the CP function with an id; nothing is answered yet.
fn open_node_report(now: Instant) -> (Peer, Peer, RequestId) {
    let (mut cp, mut up) = pair(now);
    cp.take();
    up.take();
    let report = path_failure_report(node_id(2));
    up.node.send_node_report(now, cp.addr.ip(), report).unwrap();
    settle(now, &mut cp, &mut up);
    let id = find(&cp.take(), |e| match e {
        Event::NodeReport { id, .. } => Some(*id),
        _ => None,
    })
    .expect("the report is delivered");
    (cp, up, id)
}

#[test]
fn a_request_nobody_answers_is_forgotten_after_the_response_cache_ttl() {
    let now = Instant::now();
    let (mut cp, mut up, id) = open_node_report(now);
    let ttl = cp.node.config().response_cache_ttl;
    // still answerable shortly before the time is up
    cp.node.handle_timeout(now + ttl - Duration::from_secs(1));
    assert!(cp.node.respond(id, Cause::REQUEST_ACCEPTED).is_ok());
    settle(now, &mut cp, &mut up);

    // another one, never answered: gone after the ttl, and answering it is an error, not a late answer
    let (mut cp, _up, id) = open_node_report(now);
    cp.node.handle_timeout(now + ttl + Duration::from_secs(1));
    assert_eq!(
        cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap_err(),
        NodeError::UnknownRequest(id)
    );
    // (the heartbeat that fell due meanwhile is the only thing sent; no Node Report Response, message type 13)
    assert!(
        !cp.node
            .drain_output()
            .iter()
            .any(|o| matches!(o, Output::Send { data, .. } if data[1] == 13)),
        "a forgotten request is not answered"
    );
}

#[test]
fn requests_waiting_for_an_answer_end_with_the_association_of_their_peer() {
    let now = Instant::now();
    let (mut cp, mut up, id) = open_node_report(now);
    cp.node.release_association(now, up.addr.ip()).unwrap();
    settle(now, &mut cp, &mut up);
    assert!(
        cp.take()
            .iter()
            .any(|e| matches!(e, Event::AssociationDown { .. }))
    );
    assert_eq!(
        cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap_err(),
        NodeError::UnknownRequest(id)
    );
    // nothing goes out to a peer that has no association with us any more
    assert!(cp.node.drain_output().is_empty());
}

fn setup_from(now: Instant, cp: &mut Peer, up: &mut Peer) {
    cp.node.setup_association(now, up.addr).unwrap();
    settle(now, cp, up);
}

#[test]
fn the_association_limit_refuses_one_more_peer_but_not_a_peer_that_is_already_there() {
    let now = Instant::now();
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| c.max_associations = 2);
    let mut cp1 = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut cp3 = Peer::new(3, Role::ControlPlane, 1, |_| {});
    let mut cp4 = Peer::new(4, Role::ControlPlane, 1, |_| {});
    setup_from(now, &mut cp1, &mut up);
    setup_from(now, &mut cp3, &mut up);
    assert_eq!(up.node.associations().count(), 2);
    up.take();

    // a third peer is answered with Cause 75, the application is told, nothing is stored
    setup_from(now, &mut cp4, &mut up);
    assert_eq!(up.node.associations().count(), 2);
    assert!(up.node.association(cp4.addr.ip()).is_none());
    let ev = up.take();
    assert!(
        ev.iter().any(|e| matches!(e, Event::AssociationRefused { peer, node_id } if peer.ip() == cp4.addr.ip() && *node_id == self::node_id(4))),
        "{ev:?}"
    );
    assert!(
        cp4.take().iter().any(|e| matches!(e, Event::AssociationSetupFailed { reason: SetupFailure::Rejected(c), .. } if *c == Cause::NO_RESOURCES_AVAILABLE))
    );

    // a peer that has an association is not "one more": it replaces it (here: a restart of the CP function with the same address)
    setup_from(now, &mut cp1, &mut up);
    assert_eq!(up.node.associations().count(), 2);
    assert!(up.take().iter().any(|e| matches!(
        e,
        Event::AssociationUp {
            replaced_existing: true,
            ..
        }
    )));

    // room again once one association ends
    cp3.node.release_association(now, up.addr.ip()).unwrap();
    settle(now, &mut cp3, &mut up);
    up.take();
    setup_from(now, &mut cp4, &mut up);
    assert!(up.node.association(cp4.addr.ip()).is_some());
}

#[test]
fn our_own_setup_towards_one_peer_too_many_is_refused_at_once() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| c.max_associations = 1);
    let mut up2 = Peer::new(2, Role::UserPlane, 1, |_| {});
    setup_from(now, &mut cp, &mut up2);
    let up3 = addr(3);
    assert_eq!(
        cp.node.setup_association(now, up3).unwrap_err(),
        NodeError::AssociationLimit { max: 1 }
    );
    assert!(cp.node.drain_output().is_empty(), "nothing was sent");
    // the peer we have is not one more
    assert!(cp.node.setup_association(now, up2.addr).is_ok());
}

#[test]
fn the_response_cache_drops_the_entry_that_was_kept_longest_when_it_is_full() {
    use onwai_pfcp::msg::HeartbeatRequest;
    let now = Instant::now();
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| c.max_cached_responses = 3);
    let from = addr(9);
    let heartbeat = |n: u32| {
        Message::node(
            SeqNo::new(n).unwrap(),
            Body::HeartbeatRequest(HeartbeatRequest::new(RecoveryTimeStamp(NtpTimestamp(
                0xe000_0001,
            )))),
        )
        .encode()
        .unwrap()
    };
    for n in 1..=10 {
        up.node
            .handle_datagram(now + Duration::from_millis(n.into()), from, &heartbeat(n));
        assert!(
            up.node.cached_responses() <= 3,
            "{} entries after {n}",
            up.node.cached_responses()
        );
    }
    assert_eq!(up.node.cached_responses(), 3);
    up.node.drain_output();

    // the newest is still known: a retransmission is answered from the cache
    up.node
        .handle_datagram(now + Duration::from_millis(11), from, &heartbeat(10));
    let ev: Vec<_> = up
        .node
        .drain_output()
        .into_iter()
        .filter_map(|o| match o {
            Output::Event(e) => Some(e),
            _ => None,
        })
        .collect();
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::DuplicateRequest { answered: true, .. })),
        "{ev:?}"
    );
    // the oldest was dropped: the same request is handled again, as a new one
    up.node
        .handle_datagram(now + Duration::from_millis(12), from, &heartbeat(1));
    let ev: Vec<_> = up
        .node
        .drain_output()
        .into_iter()
        .filter_map(|o| match o {
            Output::Event(e) => Some(e),
            _ => None,
        })
        .collect();
    assert!(
        !ev.iter()
            .any(|e| matches!(e, Event::DuplicateRequest { .. })),
        "{ev:?}"
    );
    assert!(up.node.cached_responses() <= 3);

    // a cap of 0 keeps nothing
    let mut none = Peer::new(2, Role::UserPlane, 1, |c| c.max_cached_responses = 0);
    none.node.handle_datagram(now, from, &heartbeat(1));
    assert_eq!(none.node.cached_responses(), 0);
    assert!(
        !none.node.drain_output().is_empty(),
        "the request is answered all the same"
    );
}

fn epfar_pair(
    now: Instant,
    cp_epfar: bool,
    up_epfar: bool,
    timer: Option<Duration>,
) -> (Peer, Peer) {
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        if cp_epfar {
            c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::EPFAR);
        }
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        if up_epfar {
            c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::EPFAR);
        }
        c.urss_release_timer = timer;
    });
    cp.node.setup_association(now, up.addr).unwrap();
    settle(now, &mut cp, &mut up);
    cp.take();
    up.take();
    (cp, up)
}

fn send_urss(now: Instant, up: &mut Peer, cp: &mut Peer) {
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.pfcp_association_release_request = Some(
                PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::URSS),
            );
        })
        .unwrap();
    settle(now, cp, up);
}

#[test]
fn a_cp_function_releases_at_once_when_the_up_function_has_sent_all_usage_reports() {
    let now = Instant::now();
    let (mut cp, mut up) = epfar_pair(now, true, true, None);
    send_urss(now, &mut up, &mut cp);
    let cev = cp.take();
    // answered, reported, then released by the CP function (clause 6.2.7.3.2)
    assert!(
        cev.iter()
            .any(|e| matches!(e, Event::AssociationUpdated { .. })),
        "{cev:?}"
    );
    assert!(
        cev.iter().any(|e| matches!(
            e,
            Event::AssociationDown {
                reason: DownReason::ReleasedByUs,
                ..
            }
        )),
        "{cev:?}"
    );
    assert!(up.take().iter().any(|e| matches!(
        e,
        Event::AssociationDown {
            reason: DownReason::ReleasedByPeer,
            ..
        }
    )));
    assert!(
        cp.node.association(up.addr.ip()).is_none() && up.node.association(cp.addr.ip()).is_none()
    );
}

#[test]
fn urss_does_not_release_unless_both_sides_support_epfar() {
    let now = Instant::now();
    for (cp_epfar, up_epfar) in [(false, true), (true, false), (false, false)] {
        let (mut cp, mut up) = epfar_pair(now, cp_epfar, up_epfar, None);
        // a UP function that follows clause 6.2.7.3.1 does not send URSS without EPFAR on both sides (see the next test), so the
        // request is built by hand to see what the CP function does with one
        let mut r = onwai_pfcp::msg::AssociationUpdateRequest::new(node_id(2));
        r.pfcp_association_release_request =
            Some(PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::URSS));
        let bytes = Message::node(SeqNo::new(77).unwrap(), Body::AssociationUpdateRequest(r))
            .encode()
            .unwrap();
        cp.node.handle_datagram(now, up.addr, &bytes);
        settle(now, &mut cp, &mut up);
        assert!(
            cp.node.association(up.addr.ip()).is_some(),
            "cp {cp_epfar} up {up_epfar}"
        );
        assert!(up.node.association(cp.addr.ip()).is_some());
    }
}

#[test]
fn release_preparation_and_urss_are_not_sent_without_epfar_on_both_sides() {
    // clauses 5.18, 6.2.7.2.1, 6.2.7.3.1
    let now = Instant::now();
    for (cp_epfar, up_epfar) in [(false, true), (true, false), (false, false)] {
        let (mut cp, mut up) = epfar_pair(now, cp_epfar, up_epfar, None);
        let err = up
            .node
            .update_association(now, cp.addr.ip(), |r| {
                r.pfcp_association_release_request = Some(
                    PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::URSS),
                );
            })
            .unwrap_err();
        assert_eq!(
            err,
            NodeError::FeatureNotSupported {
                peer: cp.addr.ip(),
                feature: "EPFAR"
            }
        );
        let err = cp
            .node
            .update_association(now, up.addr.ip(), |r| {
                r.pfcpaureq_flags = Some(PfcpAuReqFlags::new().with(PfcpAuReqFlags::PARPS));
            })
            .unwrap_err();
        assert_eq!(
            err,
            NodeError::FeatureNotSupported {
                peer: up.addr.ip(),
                feature: "EPFAR"
            }
        );
        // an ordinary update is not affected
        up.node
            .update_association(now, cp.addr.ip(), |_| {})
            .unwrap();
    }
    // with EPFAR on both sides both are sent
    let (mut cp, mut up) = epfar_pair(now, true, true, None);
    cp.node
        .update_association(now, up.addr.ip(), |r| {
            r.pfcpaureq_flags = Some(PfcpAuReqFlags::new().with(PfcpAuReqFlags::PARPS));
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
}

#[test]
fn the_up_function_releases_by_itself_when_the_urss_timer_runs_out() {
    let now = Instant::now();
    let timer = Duration::from_secs(10);
    let (cp, mut up) = epfar_pair(now, true, true, Some(timer));
    // the request is not delivered to the CP function (it is lost), so only the timer ends the association
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.pfcp_association_release_request = Some(
                PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::URSS),
            );
        })
        .unwrap();
    up.take();
    up.node.handle_timeout(now + timer - Duration::from_secs(1));
    assert!(
        up.node.association(cp.addr.ip()).is_some(),
        "not before the timer"
    );
    assert_eq!(up.node.poll_timeout().map(|t| t >= now), Some(true));
    up.node.handle_timeout(now + timer + Duration::from_secs(1));
    assert!(up.node.association(cp.addr.ip()).is_none());
    assert!(up.node.drain_output().iter().any(|o| matches!(
        o,
        Output::Event(Event::AssociationDown {
            reason: DownReason::UrssTimerExpired,
            ..
        })
    )));

    // without the timer configured it never releases by itself
    let (cp, mut up) = epfar_pair(now, true, true, None);
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.pfcp_association_release_request = Some(
                PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::URSS),
            );
        })
        .unwrap();
    up.node.handle_timeout(now + Duration::from_secs(3600));
    assert!(up.node.association(cp.addr.ip()).is_some());
}

#[test]
fn requests_waiting_for_a_response_fail_when_the_association_of_their_peer_ends() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    // a PFD Management Request whose response is lost, then the UP function turns out to have restarted
    cp.node
        .provision_pfds(now, up.addr.ip(), Vec::new())
        .unwrap();
    pump(now, &mut cp, &mut up, false, true);
    cp.take();
    cp.node.handle_datagram(now, up.addr, &heartbeat_from(1, 1));
    cp.node.handle_datagram(now, up.addr, &heartbeat_from(2, 2));
    let events: Vec<Event> = cp
        .node
        .drain_output()
        .into_iter()
        .filter_map(|o| match o {
            Output::Event(e) => Some(e),
            _ => None,
        })
        .collect();
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::RequestFailed {
                kind: RequestKind::PfdManagement,
                failure: Failure::AssociationEnded,
                ..
            }
        )),
        "{events:?}"
    );
    // and it is not retransmitted to a peer that has no association with us any more
    cp.node.handle_timeout(now + Duration::from_secs(60));
    assert!(
        !cp.node
            .drain_output()
            .iter()
            .any(|o| matches!(o, Output::Send { data, .. } if data[1] == 3))
    );
}

#[test]
fn a_response_of_the_wrong_type_does_not_answer_a_request() {
    let now = Instant::now();
    let (mut cp, up) = pair(now);
    cp.take();
    let seq = cp
        .node
        .provision_pfds(now, up.addr.ip(), Vec::new())
        .unwrap();
    cp.node.drain_output();
    // same peer, same sequence number, but the response of another request type
    let wrong = Message::node(
        seq,
        Body::AssociationUpdateResponse(onwai_pfcp::msg::AssociationUpdateResponse::new(
            node_id(2),
            Cause::REQUEST_ACCEPTED,
        )),
    )
    .encode()
    .unwrap();
    cp.node.handle_datagram(now, up.addr, &wrong);
    let out = cp.node.drain_output();
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::Discarded {
                why: Dropped::UnexpectedResponse(8),
                ..
            })
        )),
        "{out:?}"
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Event(Event::Response { .. }))),
        "{out:?}"
    );
    // the right one still does
    let right = Message::node(
        seq,
        Body::PfdManagementResponse({
            let mut r = onwai_pfcp::msg::PfdManagementResponse::new();
            r.cause = Some(Cause::REQUEST_ACCEPTED);
            r
        }),
    )
    .encode()
    .unwrap();
    cp.node.handle_datagram(now, up.addr, &right);
    assert!(cp.node.drain_output().iter().any(|o| matches!(
        o,
        Output::Event(Event::Response {
            kind: RequestKind::PfdManagement,
            ..
        })
    )));
}

#[test]
fn durations_that_do_not_fit_an_instant_mean_never_and_do_not_panic() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.t1 = Duration::MAX;
        c.response_cache_ttl = Duration::MAX;
        c.heartbeat.interval = Duration::MAX;
        c.urss_release_timer = Some(Duration::MAX);
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.t1 = Duration::MAX;
        c.response_cache_ttl = Duration::MAX;
        c.heartbeat.interval = Duration::MAX;
        c.urss_release_timer = Some(Duration::MAX);
    });
    cp.node.setup_association(now, up.addr).unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(cp.node.associations().count(), 1);
    assert_eq!(up.node.associations().count(), 1);
    // a request, its response (cached) and the timer calls
    cp.node
        .provision_pfds(now, up.addr.ip(), Vec::new())
        .unwrap();
    settle(now, &mut cp, &mut up);
    cp.node.handle_timeout(now + Duration::from_secs(3600));
    up.node.handle_timeout(now + Duration::from_secs(3600));
    assert!(cp.node.poll_timeout().is_some() || cp.node.associations().count() == 1);
}

/// A Session Establishment Request from the CP function at address 1.
fn establishment() -> onwai_pfcp::msg::SessionEstablishmentRequest {
    use onwai_pfcp::profile::{fivegs, rules};
    fivegs::pdu_session_establishment(&fivegs::PduSession {
        smf_node_id: node_id(1),
        smf_f_seid: Fseid {
            seid: onwai_pfcp::msg::wire::Seid(0x1001),
            ipv4: Some("127.0.0.1".parse().unwrap()),
            ipv6: None,
        },
        dnn: "internet",
        pdn_type: PdnType::IPV4,
        ue_ip: rules::ue_ipv4_choose(),
        s_nssai: None,
        qfi: 9,
        n3_local: rules::choose_teid(true, false),
        gnb: None,
        session_ambr_kbps: None,
        volume_threshold: None,
    })
    .unwrap()
}

/// [`establishment`] carrying that Recovery Time Stamp, as octets.
fn establishment_with_rts(seq: u32, rts: u32) -> Vec<u8> {
    let mut req = establishment();
    req.recovery_time_stamp = Some(RecoveryTimeStamp(NtpTimestamp(0xe000_0000 + rts)));
    Message::session(
        onwai_pfcp::msg::wire::Seid(0),
        SeqNo::new(seq).unwrap(),
        Body::SessionEstablishmentRequest(req),
    )
    .encode()
    .unwrap()
}

#[test]
fn the_recovery_time_stamp_of_a_session_establishment_request_is_compared_like_the_heartbeats() {
    let now = Instant::now();
    let (cp, mut up) = pair(now);
    up.take();
    up.node.handle_datagram(now, cp.addr, &heartbeat_from(1, 5));
    up.node.drain_output();
    let run = |up: &mut Peer, seq, rts| {
        up.node
            .handle_datagram(now, cp.addr, &establishment_with_rts(seq, rts));
        up.node.drain_output()
    };
    // the same stamp: the request is delivered
    let out = run(&mut up, 10, 5);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Event(Event::Session { .. }))),
        "{out:?}"
    );
    // an older one overtook a newer message: dropped, not answered
    let out = run(&mut up, 11, 4);
    assert!(
        out.iter().all(|o| !matches!(o, Output::Send { .. })),
        "{out:?}"
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Event(Event::Discarded {
            why: Dropped::StaleRecoveryTimeStamp,
            ..
        })
    )));
    assert_eq!(up.node.associations().count(), 1);
    // a newer one: the CP function restarted without setting the association up again; it is gone and the request gets Cause 72
    let out = run(&mut up, 12, 6);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::PeerRestarted {
                previous: NtpTimestamp(0xe000_0005),
                current: NtpTimestamp(0xe000_0006),
                ..
            })
        )),
        "{out:?}"
    );
    assert_eq!(up.node.associations().count(), 0);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Send { data, .. } if data[1] == 51)),
        "{out:?}"
    );
}

#[test]
fn a_heartbeat_with_a_source_ip_address_ie_carries_the_stamp_of_that_address() {
    let now = Instant::now();
    let (cp, mut up) = pair(now);
    up.take();
    let hb = |seq: u32, rts: u32, source: Option<[u8; 4]>| {
        let mut r = onwai_pfcp::msg::HeartbeatRequest::new(RecoveryTimeStamp(NtpTimestamp(
            0xe000_0000 + rts,
        )));
        r.source_ip_address = source.map(|a| SourceIpAddress {
            ipv4: Some(a.into()),
            ipv6: None,
            mask_prefix_length: None,
        });
        Message::node(SeqNo::new(seq).unwrap(), Body::HeartbeatRequest(r))
            .encode()
            .unwrap()
    };
    up.node.handle_datagram(now, cp.addr, &hb(1, 5, None));
    // another source address on the datagram (a NAT device), the IE names the CP function: its stamp is compared, it has restarted
    let natted: SocketAddr = "127.0.0.9:8805".parse().unwrap();
    up.node
        .handle_datagram(now, natted, &hb(2, 6, Some([127, 0, 0, 1])));
    let out = up.node.drain_output();
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::PeerRestarted {
                current: NtpTimestamp(0xe000_0006),
                ..
            })
        )),
        "{out:?}"
    );
    // and the response goes to the address the datagram came from
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Send { to, .. } if *to == natted)),
        "{out:?}"
    );
}

#[test]
fn a_cp_function_sends_no_new_session_to_a_up_function_that_will_shut_down() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    let new_session = || {
        SessionRequest::new(
            onwai_pfcp::msg::wire::Seid(0),
            Body::SessionEstablishmentRequest(establishment()),
        )
    };
    // before the announcement a session can be established
    assert!(
        cp.node
            .send_session_request(now, up.addr.ip(), new_session())
            .is_ok()
    );
    cp.node.drain_output();
    // the UP function announces a graceful release (SARR) with a grace period
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.pfcp_association_release_request = Some(
                PfcpAssociationReleaseRequest::new().with(PfcpAssociationReleaseRequest::SARR),
            );
            r.graceful_release_period = Some(GracefulReleasePeriod(
                onwai_pfcp::timer_from_duration(Duration::from_secs(600)),
            ));
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(
        cp.node
            .send_session_request(now, up.addr.ip(), new_session())
            .unwrap_err(),
        NodeError::PeerShuttingDown(up.addr.ip())
    );
}

#[test]
fn the_other_smfs_of_an_smf_set_may_use_the_association_of_the_one_that_set_it_up() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    // the Association Setup Request names the SMF set's other address
    cp.node
        .setup_association_with(now, up.addr, |r| {
            r.alternative_smf_ip_address.push(AlternativeSmfIpAddress {
                ipv4: Some([127, 0, 0, 7].into()),
                ipv6: None,
                preferred: false,
            });
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let other: SocketAddr = "127.0.0.7:40000".parse().unwrap();
    assert_eq!(up.node.associations().count(), 1);
    // an Association Update from the other SMF needs the association (a Heartbeat would not)
    let update = Message::node(
        SeqNo::new(77).unwrap(),
        Body::AssociationUpdateRequest(onwai_pfcp::msg::AssociationUpdateRequest::new(node_id(1))),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(now, other, &update);
    let out = up.node.drain_output();
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Event(Event::AssociationUpdated { .. }))),
        "{out:?}"
    );
    // an address that nobody announced is still refused
    let stranger: SocketAddr = "127.0.0.8:40000".parse().unwrap();
    up.node.handle_datagram(now, stranger, &update);
    let out = up.node.drain_output();
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Send { data, .. } if data[1] == 8)),
        "{out:?}"
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Event(Event::Discarded {
                why: Dropped::NoAssociation(7),
                ..
            })
        )),
        "{out:?}"
    );
}

#[test]
fn a_node_related_response_never_carries_a_message_priority() {
    let now = Instant::now();
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    // a PFD Management Request from a peer without association is answered with Cause 72; the request has MP set although the header of a
    // node related message has none (Figure 7.2.2.2-1)
    // (our encoder refuses such a message, so the octets are patched: the MP flag and the priority in the last header octet)
    let m = Message::node(
        SeqNo::new(5).unwrap(),
        Body::PfdManagementRequest(onwai_pfcp::msg::PfdManagementRequest::new()),
    );
    let mut datagram = m.encode().unwrap();
    datagram[0] |= 0x02;
    datagram[7] = 3 << 4;
    up.node.handle_datagram(now, addr(1), &datagram);
    let sent: Vec<Vec<u8>> = up
        .node
        .drain_output()
        .into_iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][1], 4);
    assert_eq!(sent[0][0] & 0x02, 0, "MP flag in {:02x?}", &sent[0][..8]);
}

#[test]
fn a_cp_function_puts_its_recovery_time_stamp_in_the_session_establishment_request() {
    let now = Instant::now();
    let (mut cp, up) = pair(now);
    cp.node.drain_output();
    cp.node
        .send_session_request(
            now,
            up.addr.ip(),
            SessionRequest::new(
                onwai_pfcp::msg::wire::Seid(0),
                Body::SessionEstablishmentRequest(establishment()),
            ),
        )
        .unwrap();
    let data = cp
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&data, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!("not delivered")
    };
    let Body::SessionEstablishmentRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(
        r.recovery_time_stamp,
        Some(RecoveryTimeStamp(NtpTimestamp(0xe000_0001)))
    );
}

#[test]
fn a_response_is_matched_on_the_udp_port_of_the_request_unless_that_is_switched_off() {
    for (match_port, answered) in [(true, false), (false, true)] {
        let now = Instant::now();
        let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
            c.match_response_port = match_port
        });
        let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
        cp.node.setup_association(now, up.addr).unwrap();
        settle(now, &mut cp, &mut up);
        cp.take();
        let seq = cp
            .node
            .provision_pfds(now, up.addr.ip(), Vec::new())
            .unwrap();
        cp.node.drain_output();
        let mut r = onwai_pfcp::msg::PfdManagementResponse::new();
        r.cause = Some(Cause::REQUEST_ACCEPTED);
        let response = Message::node(seq, Body::PfdManagementResponse(r))
            .encode()
            .unwrap();
        // the right address, another port (clause 4.2.3: the response leaves from the port the request went to)
        let other_port = SocketAddr::new(up.addr.ip(), 40_000);
        cp.node.handle_datagram(now, other_port, &response);
        let out = cp.node.drain_output();
        let got = out
            .iter()
            .any(|o| matches!(o, Output::Event(Event::Response { .. })));
        assert_eq!(got, answered, "match_response_port = {match_port}: {out:?}");
        if !answered {
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Event(Event::Discarded {
                    why: Dropped::UnexpectedResponse(4),
                    ..
                })
            )));
            // from the right port it is accepted
            cp.node.handle_datagram(now, up.addr, &response);
            assert!(
                cp.node
                    .drain_output()
                    .iter()
                    .any(|o| matches!(o, Output::Event(Event::Response { .. })))
            );
        }
    }
}

#[test]
fn a_cp_function_sends_its_smf_set_in_the_association_setup_messages() {
    let now = Instant::now();
    let set = Fqdn::from_dotted("set1.smfset.example").unwrap();
    let alt = AlternativeSmfIpAddress {
        ipv4: Some([192, 0, 2, 9].into()),
        ipv6: None,
        preferred: true,
    };
    let configure = |c: &mut Config| {
        c.smf_set_id = Some(SmfSetId(set.clone()));
        c.alternative_smf_ips = vec![alt];
    };
    // the CP function initiates: the request carries them
    let mut cp = Peer::new(1, Role::ControlPlane, 1, configure);
    cp.node.setup_association(now, addr(2)).unwrap();
    let request = cp
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&request, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!()
    };
    let Body::AssociationSetupRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(r.smf_set_id, Some(SmfSetId(set.clone())));
    assert_eq!(r.alternative_smf_ip_address, vec![alt]);
    // the UP function initiates: the CP function's response carries them
    let mut cp = Peer::new(1, Role::ControlPlane, 1, configure);
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    up.node.setup_association(now, cp.addr).unwrap();
    let to_cp = up
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    cp.node.handle_datagram(now, up.addr, &to_cp);
    let response = cp
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&response, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!()
    };
    let Body::AssociationSetupResponse(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(r.smf_set_id, Some(SmfSetId(set.clone())));
    assert_eq!(r.alternative_smf_ip_address, vec![alt]);
    // the receiving side keeps what it was told, and takes requests from the other address
    up.node.handle_datagram(now, cp.addr, &response);
    let info = up.node.association(cp.addr.ip()).unwrap();
    assert_eq!(info.smf_set_id, Some(SmfSetId(set)));
    assert_eq!(info.alternative_smf_ips, vec![alt]);
}

fn node_report_datagram(seq: u32) -> Vec<u8> {
    Message::node(
        SeqNo::new(seq).unwrap(),
        Body::NodeReportRequest(path_failure_report(node_id(2))),
    )
    .encode()
    .unwrap()
}

fn sent_types(out: &[Output]) -> Vec<(u8, u8)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => {
                // message type and, for a response, the Cause (the first IE of a Node Report Response after its Node ID is not at a fixed
                // place, so only the type is returned with 0)
                Some((data[1], 0))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn only_so_many_requests_wait_for_the_application_at_once() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| c.max_deferred_requests = 1);
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    setup_from(now, &mut cp, &mut up);
    cp.take();
    cp.node
        .handle_datagram(now, up.addr, &node_report_datagram(10));
    let first = cp.node.drain_output();
    assert!(
        first
            .iter()
            .any(|o| matches!(o, Output::Event(Event::NodeReport { .. }))),
        "{first:?}"
    );
    // the second finds the application busy: answered with Cause 75, not delivered
    cp.node
        .handle_datagram(now, up.addr, &node_report_datagram(11));
    let second = cp.node.drain_output();
    assert!(
        !second
            .iter()
            .any(|o| matches!(o, Output::Event(Event::NodeReport { .. })))
    );
    assert!(second.iter().any(|o| matches!(
        o,
        Output::Event(Event::Discarded {
            why: Dropped::Busy(12),
            ..
        })
    )));
    assert_eq!(sent_types(&second), vec![(13, 0)]);
}

#[test]
fn a_pfd_management_request_beyond_the_limit_changes_nothing() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| c.max_pfd_applications = 1);
    setup_from(now, &mut cp, &mut up);
    let app = |id: &[u8]| {
        let mut a = ApplicationIdPfds::new();
        a.application_id = Some(ApplicationId(id.to_vec()));
        let mut ctx = PfdContext::new();
        ctx.pfd_contents.push(PfdContents {
            url: Some(b"http://x".to_vec()),
            ..Default::default()
        });
        a.pfd_context.push(ctx);
        a
    };
    cp.node
        .provision_pfds(now, up.addr.ip(), vec![app(b"one")])
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(up.node.pfds().len(), 1);
    cp.take();
    cp.node
        .provision_pfds(now, up.addr.ip(), vec![app(b"one"), app(b"two")])
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(
        up.node.pfds().len(),
        1,
        "the refused request changed nothing"
    );
    assert!(up.node.pfds().get(b"two").is_none());
    // the CP function sees the refusal as the response it is
    assert!(cp.take().iter().any(|e| matches!(
        e,
        Event::Response {
            kind: RequestKind::PfdManagement,
            ..
        }
    )));
}

#[test]
fn a_response_is_kept_at_least_as_long_as_our_own_retransmissions_last() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.response_cache_ttl = Duration::from_secs(1);
        c.t1 = Duration::from_secs(5);
        c.n1 = 3;
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    setup_from(now, &mut cp, &mut up);
    cp.take();
    up.node
        .send_node_report(now, cp.addr.ip(), path_failure_report(node_id(2)))
        .unwrap();
    settle(now, &mut cp, &mut up);
    let id = find(&cp.take(), |e| match e {
        Event::NodeReport { id, .. } => Some(*id),
        _ => None,
    })
    .unwrap();
    // 1 s ttl, but (1 + 3) × 5 s of retransmissions: after 10 s the request is still there to be answered
    cp.node.handle_timeout(now + Duration::from_secs(10));
    assert!(cp.node.respond(id, Cause::REQUEST_ACCEPTED).is_ok());
}

/// A PFD Management Request (node message, `seq`) whose IEs are `ies`, each (type, content).
fn pfd_request_with(seq: u32, ies: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, c) in ies {
        body.extend_from_slice(&t.to_be_bytes());
        body.extend_from_slice(&(c.len() as u16).to_be_bytes());
        body.extend_from_slice(c);
    }
    let mut m = vec![0x20, 3];
    m.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes()[1..]);
    m.push(0);
    m.extend_from_slice(&body);
    m
}

#[test]
fn a_malformed_application_ids_pfds_ie_is_not_taken_for_an_empty_request_that_deletes_every_pfd() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    let app = {
        let mut a = ApplicationIdPfds::new();
        a.application_id = Some(ApplicationId(b"keep".to_vec()));
        let mut ctx = PfdContext::new();
        ctx.pfd_contents.push(PfdContents {
            url: Some(b"http://a".to_vec()),
            ..Default::default()
        });
        a.pfd_context.push(ctx);
        a
    };
    cp.node
        .provision_pfds(now, up.addr.ip(), vec![app])
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(up.node.pfds().len(), 1);
    up.take();
    // an Application ID's PFDs IE (type 58) that is cut off: its Application ID IE (type 24) claims more than is there
    let bad = pfd_request_with(900, &[(58, &[0, 24, 0, 9, b'x'])]);
    up.node.handle_datagram(now, cp.addr, &bad);
    let out = up.node.drain_output();
    assert_eq!(
        up.node.pfds().len(),
        1,
        "the stored PFDs are still there: {out:?}"
    );
    // answered with a rejection, not with success
    let response = out
        .iter()
        .find_map(|o| match o {
            Output::Send { data, .. } if data[1] == 4 => Some(data.clone()),
            _ => None,
        })
        .expect("a PFD Management Response");
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&response, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!("not delivered")
    };
    let Body::PfdManagementResponse(r) = &d.message.body else {
        panic!()
    };
    assert!(r.cause.unwrap().is_rejection(), "{:?}", r.cause);
}

/// The request with one good and one broken application, sent to a UP function; `papfd`: both sides announced the feature.
fn pfd_request_with_a_broken_application(papfd: bool) -> (Peer, Vec<Output>) {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        if papfd {
            c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::PAPFD)
        }
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::PFDM);
        if papfd {
            c.up_features = c.up_features.clone().with(UpFunctionFeatures::PAPFD);
        }
    });
    setup_from(now, &mut cp, &mut up);
    up.take();
    // application "good" is fine; application "bad" has a PFD context whose PFD Contents IE (type 61) is empty, which cannot be decoded
    let ie = |t: u16, c: &[u8]| {
        let mut v = t.to_be_bytes().to_vec();
        v.extend_from_slice(&(c.len() as u16).to_be_bytes());
        v.extend_from_slice(c);
        v
    };
    let good = {
        let pfd = ie(61, &[0x02, 0, 3, b'u', b'r', b'l']);
        let _ = pfd;
        let mut a = ApplicationIdPfds::new();
        a.application_id = Some(ApplicationId(b"good".to_vec()));
        let mut ctx = PfdContext::new();
        ctx.pfd_contents.push(PfdContents {
            url: Some(b"http://g".to_vec()),
            ..Default::default()
        });
        a.pfd_context.push(ctx);
        a
    };
    let good_bytes = {
        let mut req = onwai_pfcp::msg::PfdManagementRequest::new();
        req.application_id_pfds.push(good);
        Message::node(SeqNo::new(1).unwrap(), Body::PfdManagementRequest(req))
            .encode()
            .unwrap()
    };
    // the IEs of the good request, after the 8-octet header
    let mut ies = good_bytes[8..].to_vec();
    let mut bad_content = ie(24, b"bad");
    bad_content.extend(ie(59, &ie(61, &[])));
    ies.extend(ie(58, &bad_content));
    let mut m = vec![0x20, 3];
    m.extend_from_slice(&((ies.len() + 4) as u16).to_be_bytes());
    m.extend_from_slice(&[0, 0, 2, 0]);
    m.extend_from_slice(&ies);
    up.node.handle_datagram(now, cp.addr, &m);
    let out = up.node.drain_output();
    (up, out)
}

#[test]
fn with_papfd_on_both_sides_the_good_applications_are_stored_and_the_failed_one_is_reported() {
    let (up, out) = pfd_request_with_a_broken_application(true);
    assert_eq!(up.node.pfds().len(), 1, "{out:?}");
    assert!(up.node.pfds().get(b"good").is_some());
    let response = out
        .iter()
        .find_map(|o| match o {
            Output::Send { data, .. } if data[1] == 4 => Some(data.clone()),
            _ => None,
        })
        .expect("a response");
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&response, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!()
    };
    let Body::PfdManagementResponse(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(r.cause, Some(Cause::REQUEST_PARTIALLY_ACCEPTED));
    assert_eq!(r.pfd_partial_failure_information.len(), 1);
    assert_eq!(
        r.pfd_partial_failure_information[0].application_id,
        Some(ApplicationId(b"bad".to_vec()))
    );
    assert!(
        r.pfd_partial_failure_information[0]
            .failure_cause
            .unwrap()
            .is_rejection()
    );
}

#[test]
fn without_papfd_a_request_with_a_failed_application_is_refused_as_a_whole() {
    let (up, out) = pfd_request_with_a_broken_application(false);
    assert_eq!(up.node.pfds().len(), 0, "{out:?}");
    let response = out
        .iter()
        .find_map(|o| match o {
            Output::Send { data, .. } if data[1] == 4 => Some(data.clone()),
            _ => None,
        })
        .expect("a response");
    let Some(onwai_pfcp::msg::Received::Delivered(d)) =
        onwai_pfcp::msg::receive(&response, Interface::N4)
            .into_iter()
            .next()
    else {
        panic!()
    };
    let Body::PfdManagementResponse(r) = &d.message.body else {
        panic!()
    };
    assert!(r.cause.unwrap().is_rejection(), "{:?}", r.cause);
}

#[test]
fn a_malformed_mandatory_repeated_ie_makes_the_request_bad_instead_of_vanishing() {
    // a Session Establishment Request whose Create PDR IEs (mandatory) are all cut off
    let good = Message::session(
        onwai_pfcp::msg::wire::Seid(0),
        SeqNo::new(1).unwrap(),
        Body::SessionEstablishmentRequest(establishment()),
    )
    .encode()
    .unwrap();
    let ies = onwai_pfcp::msg::wire::parse_ies(&good[16..]).unwrap();
    let mut body = Vec::new();
    for ie in &ies {
        let data: &[u8] = if ie.ie_type == 1 { &[0] } else { &ie.data };
        body.extend_from_slice(&ie.ie_type.to_be_bytes());
        body.extend_from_slice(&(data.len() as u16).to_be_bytes());
        body.extend_from_slice(data);
    }
    let mut bad = good[..16].to_vec();
    bad[2..4].copy_from_slice(&((body.len() + 12) as u16).to_be_bytes());
    bad.extend_from_slice(&body);
    match onwai_pfcp::msg::receive(&bad, Interface::N4)
        .into_iter()
        .next()
    {
        Some(onwai_pfcp::msg::Received::BadRequest(b)) => assert!(b.cause.is_rejection()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_session_set_modification_needs_the_resps_feature_of_the_up_function() {
    let now = Instant::now();
    let change = || {
        let mut c = onwai_pfcp::msg::PfcpSessionChangeInfo::new();
        c.alternative_smf_pgw_c_ip_address = Some(AlternativeSmfIpAddress {
            ipv4: Some([127, 0, 0, 9].into()),
            ipv6: None,
            preferred: false,
        });
        c
    };
    // without the feature
    let (mut cp, up) = pair(now);
    assert_eq!(
        cp.node
            .modify_session_set(now, up.addr.ip(), vec![change()])
            .unwrap_err(),
        NodeError::FeatureNotSupported {
            peer: up.addr.ip(),
            feature: "RESPS"
        }
    );
    // with it
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::RESPS)
    });
    setup_from(now, &mut cp, &mut up);
    assert!(
        cp.node
            .modify_session_set(now, up.addr.ip(), vec![change()])
            .is_ok()
    );
}

#[test]
fn a_link_local_ipv6_peer_keeps_its_scope_id() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let now = Instant::now();
    let scoped = |last: u16, port: u16| {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            port,
            0,
            7,
        ))
    };
    let (cp_addr, up_addr) = (scoped(1, 40_001), scoped(2, 8805));
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    cp.node.setup_association(now, up_addr).unwrap();
    let request = cp
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    up.node.handle_datagram(now, cp_addr, &request);
    let response = up
        .node
        .drain_output()
        .into_iter()
        .find_map(|o| match o {
            Output::Send { to, data } => {
                // the response goes to the address the request came from, scope id and port included
                assert_eq!(to, cp_addr);
                Some(data)
            }
            _ => None,
        })
        .unwrap();
    cp.node.handle_datagram(now, up_addr, &response);
    // both sides send their requests to the peer's address with the scope id (the peer's PFCP port for the UP function's view)
    let SocketAddr::V6(on_cp) = cp.node.association(up_addr.ip()).unwrap().peer else {
        panic!()
    };
    let SocketAddr::V6(on_up) = up.node.association(cp_addr.ip()).unwrap().peer else {
        panic!()
    };
    assert_eq!((on_cp.scope_id(), on_cp.port()), (7, 8805));
    assert_eq!((on_up.scope_id(), on_up.port()), (7, 8805));
}

#[test]
fn a_malformed_mandatory_leaf_inside_a_mandatory_group_rejects_the_request_too() {
    // the Precedence (type 29, 4 octets) of every Create PDR is cut to one octet: mandatory on N4, so the request is bad
    let good = Message::session(
        onwai_pfcp::msg::wire::Seid(0),
        SeqNo::new(1).unwrap(),
        Body::SessionEstablishmentRequest(establishment()),
    )
    .encode()
    .unwrap();
    let ies = onwai_pfcp::msg::wire::parse_ies(&good[16..]).unwrap();
    let mut body = Vec::new();
    for ie in &ies {
        let mut data = ie.data.clone();
        if ie.ie_type == 1 {
            // rewrite the Create PDR: its inner IEs, with Precedence cut
            let inner = onwai_pfcp::msg::wire::parse_ies(&ie.data).unwrap();
            data.clear();
            for i in inner {
                let d: Vec<u8> = if i.ie_type == 29 {
                    vec![0]
                } else {
                    i.data.clone()
                };
                data.extend_from_slice(&i.ie_type.to_be_bytes());
                data.extend_from_slice(&(d.len() as u16).to_be_bytes());
                data.extend_from_slice(&d);
            }
        }
        body.extend_from_slice(&ie.ie_type.to_be_bytes());
        body.extend_from_slice(&(data.len() as u16).to_be_bytes());
        body.extend_from_slice(&data);
    }
    let mut bad = good[..16].to_vec();
    bad[2..4].copy_from_slice(&((body.len() + 12) as u16).to_be_bytes());
    bad.extend_from_slice(&body);
    match onwai_pfcp::msg::receive(&bad, Interface::N4)
        .into_iter()
        .next()
    {
        Some(onwai_pfcp::msg::Received::BadRequest(b)) => {
            assert_eq!(b.offending_ie, Some(29));
        }
        other => panic!("{other:?}"),
    }
    // on Sxa the Precedence does not exist: the same message is not a bad request there
    assert!(!matches!(
        onwai_pfcp::msg::receive(&bad, Interface::Sxa)
            .into_iter()
            .next(),
        Some(onwai_pfcp::msg::Received::BadRequest(_))
    ));
}

#[test]
fn ue_ip_address_usage_reports_are_collated_by_sequence_number_and_expire() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::UIAUR)
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    setup_from(now, &mut cp, &mut up);
    cp.take();
    let report = |seq: u32, metric: u8, validity: u16, pool: Option<&[u8]>| {
        let mut u = onwai_pfcp::msg::UeIpAddressUsageInformation::new();
        u.ue_ip_address_usage_sequence_number = Some(SequenceNumber(seq));
        u.ue_ip_address_usage_metric = Some(Metric(metric));
        u.validity_timer = Some(ValidityTimer(validity));
        u.number_of_ue_ip_addresses = Some(NumberOfUeIpAddresses {
            ipv4: Some(1000),
            ipv6: None,
        });
        u.network_instance = Some(NetworkInstance::from_dotted("internet").unwrap());
        u.ue_ip_address_pool_id = pool.map(|p| UeIpAddressPoolIdentity(p.to_vec()));
        u
    };
    let send =
        |up: &mut Peer, cp: &mut Peer, r: Vec<onwai_pfcp::msg::UeIpAddressUsageInformation>| {
            up.node
                .update_association(now, cp.addr.ip(), |req| {
                    req.ue_ip_address_usage_information = r
                })
                .unwrap();
            settle(now, cp, up);
        };
    send(
        &mut up,
        &mut cp,
        vec![report(5, 80, 60, None), report(1, 10, 60, Some(b"poolA"))],
    );
    let events = cp.take();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::UeIpUsageUpdated { .. }))
            .count(),
        2
    );
    assert_eq!(cp.node.ue_ip_usage(up.addr.ip()).len(), 2);
    // an older report for the same network instance is ignored, a newer one replaces it
    send(&mut up, &mut cp, vec![report(4, 99, 60, None)]);
    assert!(
        !cp.take()
            .iter()
            .any(|e| matches!(e, Event::UeIpUsageUpdated { .. }))
    );
    send(&mut up, &mut cp, vec![report(6, 90, 60, None)]);
    let updated = find(&cp.take(), |e| match e {
        Event::UeIpUsageUpdated { usage, .. } => Some(usage.clone()),
        _ => None,
    })
    .expect("a newer report is taken");
    assert_eq!((updated.sequence, updated.metric), (6, 90));
    assert_eq!(cp.node.ue_ip_usage(up.addr.ip()).len(), 2);
    // after the validity timer the reports are gone
    cp.node.handle_timeout(now + Duration::from_secs(61));
    let expired = cp
        .node
        .drain_output()
        .into_iter()
        .filter(|o| matches!(o, Output::Event(Event::UeIpUsageExpired { .. })))
        .count();
    assert_eq!(expired, 2);
    assert!(cp.node.ue_ip_usage(up.addr.ip()).is_empty());
}

#[test]
fn ue_ip_address_usage_is_ignored_without_the_feature() {
    let now = Instant::now();
    let (mut cp, mut up) = pair(now);
    cp.take();
    let mut u = onwai_pfcp::msg::UeIpAddressUsageInformation::new();
    u.ue_ip_address_usage_sequence_number = Some(SequenceNumber(1));
    u.ue_ip_address_usage_metric = Some(Metric(50));
    u.validity_timer = Some(ValidityTimer(60));
    u.number_of_ue_ip_addresses = Some(NumberOfUeIpAddresses {
        ipv4: Some(10),
        ipv6: None,
    });
    u.network_instance = Some(NetworkInstance::from_dotted("internet").unwrap());
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.ue_ip_address_usage_information = vec![u]
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert!(cp.node.ue_ip_usage(up.addr.ip()).is_empty());
}

#[test]
fn the_setup_message_of_the_peer_is_kept_with_the_association() {
    use onwai_pfcp::SetupMessage;
    let now = Instant::now();
    let instance = NfInstanceId([7; 16]);
    // the CP function sets up: the UP function's Response (with its UPF Instance ID) is kept on the CP side, the CP function's Request on the UP side
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.upf_instance_id = Some(instance)
    });
    setup_from(now, &mut cp, &mut up);
    let Some(SetupMessage::Response(r)) = &cp.node.association(up.addr.ip()).unwrap().setup else {
        panic!("the response is kept")
    };
    assert_eq!(r.upf_instance_id, Some(instance));
    let Some(SetupMessage::Request(r)) = &up.node.association(cp.addr.ip()).unwrap().setup else {
        panic!("the request is kept")
    };
    assert_eq!(r.node_id, node_id(1));
    // the UP function sets up: its Request holds the UPF Instance ID on the CP side
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.upf_instance_id = Some(instance)
    });
    up.node.setup_association(now, cp.addr).unwrap();
    settle(now, &mut cp, &mut up);
    let Some(SetupMessage::Request(r)) = &cp.node.association(up.addr.ip()).unwrap().setup else {
        panic!("the request is kept")
    };
    assert_eq!(r.upf_instance_id, Some(instance));
}

#[test]
fn an_association_update_replaces_what_it_carries_of_the_upf_capabilities() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.packet_inspection =
            Some(PacketInspectionFunctionality::new().with(PacketInspectionFunctionality::IPBD));
        c.operator_capabilities = vec![OperatorConfigurableUpfCapability(b"cap-a".to_vec())];
    });
    setup_from(now, &mut cp, &mut up);
    let caps = cp
        .node
        .association(up.addr.ip())
        .unwrap()
        .capabilities
        .clone();
    assert_eq!(caps.operator_capabilities.len(), 1);
    assert!(
        caps.packet_inspection
            .as_ref()
            .unwrap()
            .contains(PacketInspectionFunctionality::IPBD)
    );
    // an update with new operator capabilities replaces them and leaves the packet inspection alone
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.operator_configurable_upf_capability = vec![
                OperatorConfigurableUpfCapability(b"cap-b".to_vec()),
                OperatorConfigurableUpfCapability(b"cap-c".to_vec()),
            ];
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let caps = cp
        .node
        .association(up.addr.ip())
        .unwrap()
        .capabilities
        .clone();
    assert_eq!(caps.operator_capabilities.len(), 2);
    assert_eq!(caps.operator_capabilities[0].0, b"cap-b");
    assert!(
        caps.packet_inspection
            .as_ref()
            .unwrap()
            .contains(PacketInspectionFunctionality::IPBD)
    );
    // an update with new packet inspection capabilities replaces those and leaves the operator capabilities alone
    up.node
        .update_association(now, cp.addr.ip(), |r| {
            r.packet_inspection_functionality = Some(
                PacketInspectionFunctionality::new().with(PacketInspectionFunctionality::DPID),
            );
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let caps = cp
        .node
        .association(up.addr.ip())
        .unwrap()
        .capabilities
        .clone();
    assert!(
        caps.packet_inspection
            .as_ref()
            .unwrap()
            .contains(PacketInspectionFunctionality::DPID)
    );
    assert!(
        !caps
            .packet_inspection
            .as_ref()
            .unwrap()
            .contains(PacketInspectionFunctionality::IPBD)
    );
    assert_eq!(caps.operator_capabilities.len(), 2);
}

#[test]
fn the_clock_drift_control_of_the_cp_function_is_replaced_by_updates_and_stopped_by_a_null_length_ie()
 {
    use onwai_pfcp::msg::ClockDriftControlInformation;
    let now = Instant::now();
    let control = |n: u8| {
        let mut c = ClockDriftControlInformation::new();
        c.requested_clock_drift_information =
            Some(RequestedClockDriftInformation::new().with(RequestedClockDriftInformation::RRTO));
        c.time_domain_number = vec![TimeDomainNumber(n)];
        c
    };
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    cp.node
        .setup_association_with(now, up.addr, |r| {
            r.clock_drift_control_information = vec![control(1)]
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let domains = |up: &Peer| {
        up.node
            .association(cp_addr_ip())
            .unwrap()
            .control
            .clock_drift
            .iter()
            .map(|c| {
                c.time_domain_number
                    .first()
                    .map_or_else(|| panic!("{c:?}"), |t| t.0)
            })
            .collect::<Vec<_>>()
    };
    fn cp_addr_ip() -> IpAddr {
        addr(1).ip()
    }
    assert_eq!(domains(&up), vec![1]);
    // an update replaces the control information of all domains
    cp.node
        .update_association(now, up.addr.ip(), |r| {
            r.clock_drift_control_information = vec![control(2), control(3)]
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(domains(&up), vec![2, 3]);
    // an IE with a null length stops the reporting: it is written as a group with nothing in it
    cp.node
        .update_association(now, up.addr.ip(), |r| {
            r.clock_drift_control_information = vec![ClockDriftControlInformation::new()]
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    assert!(domains(&up).is_empty());
}

#[test]
fn n6_delay_measurement_instances_are_replaced_stopped_and_added_by_id() {
    use onwai_pfcp::msg::wire::RawIe;
    use onwai_pfcp::msg::{Ctx, Grouped, N6DelayMeasurementControlInformation as N6};
    let now = Instant::now();
    // an instance with all its mandatory parts, built from valid sample values of its leaf IEs
    let instance = |id: u16, protocols: u8| {
        let leaf = |t: u16| {
            RawIe::new(t, onwai_pfcp::msg::ie::sample_value(t).expect("a sample")).unwrap()
        };
        let mut ies = vec![
            RawIe::new(377, id.to_be_bytes().to_vec()).unwrap(),
            leaf(<MeasurementEndpointAddress as Ie>::TYPE),
            leaf(<NetworkInstance as Ie>::TYPE),
            leaf(<MeasurementReportingType as Ie>::TYPE),
            // the sample reports periodically, which needs the period (Table 7.4.4.1.4-1)
            leaf(<MeasurementPeriod as Ie>::TYPE),
        ];
        for _ in 0..protocols {
            ies.push(leaf(<N6DelayMeasurementProtocols as Ie>::TYPE));
        }
        let mut ctx = Ctx::default();
        N6::decode_ies(&ies, &mut ctx).unwrap()
    };
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
    cp.node
        .setup_association_with(now, up.addr, |r| {
            r.n6_delay_measurement_control_information = vec![instance(1, 1), instance(2, 1)]
        })
        .unwrap();
    settle(now, &mut cp, &mut up);
    let ids = |up: &Peer| {
        let mut v: Vec<(u16, usize)> = up
            .node
            .association(addr(1).ip())
            .unwrap()
            .control
            .n6_delay
            .iter()
            .map(|c| {
                (
                    c.n6_delay_measurement_control_information_id.unwrap().0,
                    c.measurement_protocols.len(),
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(ids(&up), vec![(1, 1), (2, 1)]);
    let update = |cp: &mut Peer, up: &mut Peer, v: Vec<N6>| {
        cp.node
            .update_association(now, up.addr.ip(), |r| {
                r.n6_delay_measurement_control_information = v
            })
            .unwrap();
        settle(now, cp, up);
    };
    // an instance with an existing ID replaces it (all earlier information), a new ID starts one, the others stay
    update(&mut cp, &mut up, vec![instance(1, 2), instance(3, 1)]);
    assert_eq!(ids(&up), vec![(1, 2), (2, 1), (3, 1)]);
    // an instance with only its ID stops that one
    let mut only_id = N6::new();
    only_id.n6_delay_measurement_control_information_id =
        Some(N6DelayMeasurementControlInformationId(2));
    update(&mut cp, &mut up, vec![only_id]);
    assert_eq!(ids(&up), vec![(1, 2), (3, 1)]);
    // a null length stops all of them
    update(&mut cp, &mut up, vec![N6::new()]);
    assert!(ids(&up).is_empty());
}

#[test]
fn a_t1_of_zero_does_not_send_every_retransmission_at_once() {
    // T1 is raised to 1 ms: with N1 at its maximum the clock still moves on between transmissions
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.t1 = Duration::ZERO;
        c.n1 = u32::MAX;
    });
    let up = Peer::new(2, Role::UserPlane, 1, |_| {});
    assert_eq!(cp.node.config().t1, Duration::from_millis(1));
    cp.node.setup_association(now, up.addr).unwrap();
    let (mut t, mut sent) = (now, 0usize);
    let mut steps = 0u32;
    while let Some(next) = cp.node.poll_timeout() {
        t = t.max(next);
        if t > now + Duration::from_millis(100) || steps > 10_000 {
            break;
        }
        cp.node.handle_timeout(t);
        sent += cp
            .node
            .drain_output()
            .iter()
            .filter(|o| matches!(o, Output::Send { .. }))
            .count();
        steps += 1;
    }
    assert!(
        (90..=110).contains(&sent),
        "about one transmission per millisecond, got {sent} in 100 ms"
    );
}

#[test]
fn a_heartbeat_interval_of_zero_does_not_make_the_peers_answer_each_other_for_ever() {
    // the interval is raised to 1 ms: the clock moves on between two probes
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |c| {
        c.heartbeat.interval = Duration::ZERO;
    });
    let mut up = Peer::new(2, Role::UserPlane, 1, |c| {
        c.heartbeat.interval = Duration::ZERO;
    });
    assert_eq!(
        cp.node.config().heartbeat.interval,
        Duration::from_millis(1)
    );
    cp.node.setup_association(now, up.addr).unwrap();
    pump(now, &mut cp, &mut up, false, false);
    // drive both nodes for 50 ms of simulated time: about one probe per millisecond and direction, not thousands at one instant
    let (mut t, mut sent) = (now, 0usize);
    for _ in 0..2_000 {
        let Some(next) = [cp.node.poll_timeout(), up.node.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
        else {
            break;
        };
        t = t.max(next);
        if t > now + Duration::from_millis(50) {
            break;
        }
        cp.node.handle_timeout(t);
        up.node.handle_timeout(t);
        let before = cp.sent.len() + up.sent.len();
        pump(t, &mut cp, &mut up, false, false);
        sent += cp.sent.len() + up.sent.len() - before;
    }
    assert!(t > now + Duration::from_millis(40), "the clock moved on");
    assert!(sent < 400, "{sent} datagrams in 50 ms");
    assert!(cp.node.association(up.addr.ip()).is_some());
}

#[test]
fn a_datagram_from_an_address_that_cannot_be_a_peer_is_not_answered() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    cp.node.setup_association(now, addr(2)).unwrap();
    let request = match cp.node.poll_output() {
        Some(Output::Send { data, .. }) => data,
        other => panic!("{other:?}"),
    };
    for ip in [
        IpAddr::from([224, 0, 0, 1]),
        IpAddr::from([0, 0, 0, 0]),
        IpAddr::from([255, 255, 255, 255]),
        "ff02::1".parse().unwrap(),
        "::".parse().unwrap(),
    ] {
        let mut up = Peer::new(2, Role::UserPlane, 1, |_| {});
        up.node
            .handle_datagram(now, SocketAddr::new(ip, 8805), &request);
        let out = up.node.drain_output();
        assert!(
            matches!(
                out.as_slice(),
                [Output::Event(Event::Discarded {
                    why: Dropped::BadSource,
                    ..
                })]
            ),
            "{ip}: {out:?}"
        );
        assert_eq!(up.node.associations().count(), 0);
    }
}

#[test]
fn an_association_is_not_set_up_with_an_address_that_cannot_be_a_peer() {
    let now = Instant::now();
    let mut cp = Peer::new(1, Role::ControlPlane, 1, |_| {});
    for a in [
        SocketAddr::new(IpAddr::from([224, 0, 0, 1]), 8805),
        SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 8805),
        SocketAddr::new(IpAddr::from([255, 255, 255, 255]), 8805),
        SocketAddr::new(IpAddr::from([127, 0, 0, 2]), 0),
    ] {
        assert_eq!(
            cp.node.setup_association(now, a),
            Err(NodeError::InvalidPeer(a))
        );
    }
    assert!(cp.node.poll_output().is_none());
    assert!(cp.node.setup_association(now, addr(2)).is_ok());
}
