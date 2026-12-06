//! Step 10: retransmission (T1/N1), duplicate requests, bundling and message priority, Load Control and Overload Control. A simulated
//! clock and a simulated network that loses the datagrams the test asks it to lose.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onwai_pfcp::msg::ie::*;
use onwai_pfcp::msg::wire::{Priority, Seid, SeqNo};
use onwai_pfcp::msg::{
    ApplicationIdPfds, Body, Interface, Message, PfdContext, PfdManagementRequest, Received,
    SessionDeletionRequest, SessionDeletionResponse, receive,
};
use onwai_pfcp::*;

/// A Node Report Request with a user plane path failure report: the UPFR flag needs the report (Table 7.4.5.1.1-1).
fn path_failure_report(node: NodeId) -> onwai_pfcp::msg::NodeReportRequest {
    let mut report = onwai_pfcp::msg::NodeReportRequest::new(
        node,
        NodeReportType::new().with(NodeReportType::UPFR),
    );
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

struct Peer {
    addr: SocketAddr,
    node: Node,
    events: Vec<Event>,
    /// every datagram this peer sent, lost or not
    sent: Vec<Vec<u8>>,
}

impl Peer {
    fn new(n: u8, role: Role, up: impl FnOnce(&mut Config)) -> Peer {
        let mut cfg = Config::new(
            role,
            Interface::N4,
            NodeId::Ipv4([127, 0, 0, n].into()),
            NtpTimestamp(0xe000_0001),
        );
        up(&mut cfg);
        Peer {
            addr: addr(n),
            node: Node::new(cfg),
            events: Vec::new(),
            sent: Vec::new(),
        }
    }

    /// The events so far (the datagrams that come with them are only recorded in `sent`: use [`Peer::flush`] to get them).
    fn take(&mut self) -> Vec<Event> {
        self.flush();
        std::mem::take(&mut self.events)
    }

    /// Move what the node produced into `sent` and `events`; returns the datagrams.
    fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(o) = self.node.poll_output() {
            match o {
                Output::Send { data, .. } => {
                    self.sent.push(data.clone());
                    out.push(data);
                }
                Output::Event(e) => self.events.push(e),
            }
        }
        out
    }
}

/// Deliver datagrams back and forth until the network is quiet. The next `lose_a` datagrams of `a` and `lose_b` of `b` are lost.
fn pump(now: Instant, a: &mut Peer, b: &mut Peer, lose_a: &mut usize, lose_b: &mut usize) {
    for _ in 0..200 {
        let mut moved = false;
        for from_a in [true, false] {
            let (me, other, lose) = if from_a {
                (&mut *a, &mut *b, &mut *lose_a)
            } else {
                (&mut *b, &mut *a, &mut *lose_b)
            };
            for data in me.flush() {
                if *lose > 0 {
                    *lose -= 1;
                } else {
                    other.node.handle_datagram(now, me.addr, &data);
                    moved = true;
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
    pump(now, a, b, &mut 0, &mut 0);
}

fn pair(
    now: Instant,
    cp_up: impl FnOnce(&mut Config),
    up_up: impl FnOnce(&mut Config),
) -> (Peer, Peer) {
    let mut cp = Peer::new(1, Role::ControlPlane, cp_up);
    let mut up = Peer::new(2, Role::UserPlane, up_up);
    cp.node.setup_association(now, up.addr).unwrap();
    settle(now, &mut cp, &mut up);
    assert_eq!(cp.node.associations().count(), 1);
    assert_eq!(up.node.associations().count(), 1);
    cp.take();
    up.take();
    (cp, up)
}

fn delete_request(seid: u64) -> SessionRequest {
    SessionRequest::new(
        Seid(seid),
        Body::SessionDeletionRequest(SessionDeletionRequest::new()),
    )
}

fn report_request() -> SessionRequest {
    SessionRequest::new(
        Seid(7),
        // a Downlink Data Report: the Report Type needs the report that it announces (Table 7.5.8.1-1)
        Body::SessionReportRequest(onwai_pfcp::profile::fivegs::downlink_data_notification(
            2, None,
        )),
    )
}

fn pfd_request(app: &[u8]) -> Vec<ApplicationIdPfds> {
    let mut a = ApplicationIdPfds::new();
    a.application_id = Some(ApplicationId(app.to_vec()));
    let mut ctx = PfdContext::new();
    ctx.pfd_contents.push(PfdContents {
        url: Some(b"http://example.net/".to_vec()),
        ..Default::default()
    });
    a.pfd_context = vec![ctx];
    vec![a]
}

fn seq_of(data: &[u8]) -> u32 {
    let off = if data[0] & 1 == 1 { 12 } else { 4 };
    u32::from_be_bytes([0, data[off], data[off + 1], data[off + 2]])
}

#[test]
fn a_lost_request_is_retransmitted_with_identical_octets_until_answered() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    let timer1 = cp.node.config().t1;
    cp.node
        .provision_pfds(t0, up.addr.ip(), pfd_request(b"app"))
        .unwrap();
    // the first transmission and the first retransmission are lost
    let (mut lose_cp, mut lose_up) = (2, 0);
    pump(t0, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
    assert_eq!(cp.node.poll_timeout(), Some(t0 + timer1));
    let mut t = t0;
    for _ in 0..2 {
        t += timer1;
        cp.node.handle_timeout(t);
        pump(t, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
    }
    // three transmissions of one request: the same octets, the same sequence number (clause 6.4)
    let pfd: Vec<&Vec<u8>> = cp.sent.iter().filter(|d| d[1] == 3).collect();
    assert_eq!(pfd.len(), 3);
    assert!(pfd.iter().all(|d| *d == pfd[0]));
    let ev = cp.take();
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::Response {
                kind: RequestKind::PfdManagement,
                ..
            }
        )),
        "{ev:?}"
    );
    assert!(!ev.iter().any(|e| matches!(e, Event::RequestFailed { .. })));
    assert_eq!(
        up.take()
            .iter()
            .filter(|e| matches!(e, Event::PfdsUpdated { .. }))
            .count(),
        1
    );
    // nothing is waiting any more: only the heartbeat timer is left
    assert_eq!(
        cp.node.poll_timeout(),
        Some(t0 + cp.node.config().heartbeat.interval)
    );
}

#[test]
fn a_request_that_uses_up_n1_fails_after_n1_plus_one_times_t1() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |c| c.n1 = 2, |_| {});
    let timer1 = cp.node.config().t1;
    cp.node
        .send_session_request(t0, up.addr.ip(), delete_request(5))
        .unwrap();
    let (mut lose_cp, mut lose_up) = (usize::MAX, 0);
    pump(t0, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
    let mut t = t0;
    let mut failed = None;
    for step in 1..=3 {
        t += timer1;
        assert_eq!(cp.node.poll_timeout().map(|x| x.min(t)), Some(t));
        cp.node.handle_timeout(t);
        pump(t, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
        let ev = cp.take();
        if step < 3 {
            assert!(ev.is_empty(), "step {step}: {ev:?}");
        } else {
            failed = Some(ev);
        }
    }
    let failed = failed.unwrap();
    assert!(
        failed.iter().any(|e| matches!(
            e,
            Event::RequestFailed {
                kind: RequestKind::Session(54),
                failure: Failure::TimedOut,
                ..
            }
        )),
        "{failed:?}"
    );
    // 1 transmission + N1 retransmissions
    assert_eq!(cp.sent.iter().filter(|d| d[1] == 54).count(), 3);
    assert_eq!(t - t0, timer1 * 3);
    // the association survives: a failed request is not a path failure
    assert_eq!(cp.node.associations().count(), 1);
}

#[test]
fn a_retransmitted_request_is_answered_again_and_processed_once() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    cp.node
        .provision_pfds(t0, up.addr.ip(), pfd_request(b"app"))
        .unwrap();
    let request = cp.flush().pop().unwrap();
    up.node.handle_datagram(t0, cp.addr, &request);
    let first = up.flush().pop().unwrap();
    assert_eq!(
        up.take()
            .iter()
            .filter(|e| matches!(e, Event::PfdsUpdated { .. }))
            .count(),
        1
    );
    // the response was lost, the CP function retransmits
    up.node.handle_datagram(t0, cp.addr, &request);
    let again = up.flush();
    assert_eq!(again, vec![first.clone()], "the same octets again");
    let ev = up.take();
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::DuplicateRequest {
                answered: true,
                message_type: 3,
                ..
            }
        )),
        "{ev:?}"
    );
    assert!(!ev.iter().any(|e| matches!(e, Event::PfdsUpdated { .. })));
    // a new request that has the same sequence number but other content is not a retransmission (a peer that restarted counts again)
    let other = Message::node(
        SeqNo::new(seq_of(&request)).unwrap(),
        Body::PfdManagementRequest({
            let mut r = PfdManagementRequest::new();
            r.application_id_pfds = pfd_request(b"another");
            r
        }),
    )
    .encode()
    .unwrap();
    up.node.handle_datagram(t0, cp.addr, &other);
    assert!(
        up.take()
            .iter()
            .any(|e| matches!(e, Event::PfdsUpdated { .. }))
    );
    // the cached response expires
    let late = t0 + up.node.config().response_cache_ttl + Duration::from_secs(1);
    up.node.handle_timeout(late);
    up.node.handle_datagram(late, cp.addr, &other);
    assert!(
        up.take()
            .iter()
            .any(|e| matches!(e, Event::PfdsUpdated { .. })),
        "after the time to live a request is a new request"
    );
}

#[test]
fn a_retransmission_of_a_request_the_application_has_not_answered_is_dropped() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    up.node
        .send_node_report(
            t0,
            cp.addr.ip(),
            path_failure_report(NodeId::Ipv4([127, 0, 0, 2].into())),
        )
        .unwrap();
    let request = up.flush().pop().unwrap();
    cp.node.handle_datagram(t0, up.addr, &request);
    let id = cp
        .take()
        .into_iter()
        .find_map(|e| match e {
            Event::NodeReport { id, .. } => Some(id),
            _ => None,
        })
        .expect("delivered to the application");
    // retransmissions while the application thinks: no second event, no response
    for _ in 0..2 {
        cp.node.handle_datagram(t0, up.addr, &request);
    }
    assert!(cp.flush().is_empty());
    let ev = cp.take();
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(
                e,
                Event::DuplicateRequest {
                    answered: false,
                    ..
                }
            ))
            .count(),
        2,
        "{ev:?}"
    );
    assert!(!ev.iter().any(|e| matches!(e, Event::NodeReport { .. })));
    cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap();
    let answer = cp.flush().pop().unwrap();
    // and once answered, a retransmission gets that answer
    cp.node.handle_datagram(t0, up.addr, &request);
    assert_eq!(cp.flush(), vec![answer]);
}

#[test]
fn session_requests_are_bundled_when_both_sides_support_it_and_answered_one_by_one() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(
        t0,
        |c| c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::BUNDL),
        |c| c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::BUNDL),
    );
    assert!(cp.node.bundling_enabled(up.addr.ip()));
    assert!(up.node.bundling_enabled(cp.addr.ip()));
    let reqs = vec![
        delete_request(1).priority(Priority::new(3).unwrap()),
        delete_request(2),
        delete_request(3),
    ];
    let seqs = cp
        .node
        .send_session_requests(t0, up.addr.ip(), reqs)
        .unwrap();
    assert!(seqs.iter().all(|r| r.is_ok()));
    let datagrams = cp.flush();
    assert_eq!(datagrams.len(), 1, "one UDP payload");
    // FO flag (bit 3) on the first two messages, MP flag (bit 2) on the first
    let msgs = receive(&datagrams[0], Interface::N4);
    assert_eq!(msgs.len(), 3);
    assert_eq!(datagrams[0][0] & 0x04, 0x04);
    assert_eq!(datagrams[0][0] & 0x02, 0x02);
    for m in &msgs {
        let Received::Delivered(d) = m else {
            panic!("{m:?}")
        };
        assert_eq!(d.message.message_type(), 54);
    }
    up.node.handle_datagram(t0, cp.addr, &datagrams[0]);
    let ids: Vec<RequestId> = up
        .take()
        .into_iter()
        .filter_map(|e| match e {
            Event::Session { id: Some(id), .. } => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 3);
    for id in ids {
        up.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap();
    }
    // the first request carried priority 3; its response carries the same (clause 6.2.4.5.2)
    let responses = up.flush();
    assert_eq!(responses.len(), 3, "answered separately");
    let prio: Vec<Option<u8>> = responses
        .iter()
        .map(|r| {
            let Received::Delivered(d) = &receive(r, Interface::N4)[0] else {
                panic!()
            };
            d.message.header.priority.map(|p| p.get())
        })
        .collect();
    assert_eq!(prio, vec![Some(3), None, None]);
    for r in responses {
        cp.node.handle_datagram(t0, up.addr, &r);
    }
    let ev = cp.take();
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(
                e,
                Event::Response {
                    kind: RequestKind::Session(54),
                    ..
                }
            ))
            .count(),
        3,
        "{ev:?}"
    );
    assert!(cp.node.poll_timeout().unwrap() > t0);

    // without the feature on both sides the requests travel separately
    let (mut cp2, up2) = pair(
        t0,
        |c| c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::BUNDL),
        |_| {},
    );
    assert!(!cp2.node.bundling_enabled(up2.addr.ip()));
    cp2.node
        .send_session_requests(
            t0,
            up2.addr.ip(),
            vec![delete_request(1), delete_request(2)],
        )
        .unwrap();
    assert_eq!(cp2.flush().len(), 2);
}

#[test]
fn a_bundle_is_split_to_the_size_limit() {
    let t0 = Instant::now();
    let (mut cp, _up) = pair(
        t0,
        |c| {
            c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::BUNDL);
            c.max_bundle_len = 40; // two deletion requests (20 octets each) per payload
        },
        |c| c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::BUNDL),
    );
    let reqs = (1..=5).map(delete_request).collect();
    cp.node
        .send_session_requests(t0, _up.addr.ip(), reqs)
        .unwrap();
    let datagrams = cp.flush();
    let counts: Vec<usize> = datagrams
        .iter()
        .map(|d| receive(d, Interface::N4).len())
        .collect();
    assert_eq!(
        counts,
        vec![2, 2, 1],
        "{:?}",
        datagrams.iter().map(Vec::len).collect::<Vec<_>>()
    );
}

#[test]
fn only_session_requests_of_the_right_role_are_sent() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    assert_eq!(
        up.node
            .send_session_request(t0, cp.addr.ip(), delete_request(1))
            .unwrap_err(),
        NodeError::WrongRole(Role::UserPlane)
    );
    assert_eq!(
        cp.node
            .send_session_request(t0, cp.addr.ip(), report_request())
            .unwrap_err(),
        NodeError::NoAssociation(cp.addr.ip()),
    );
    assert_eq!(
        cp.node
            .send_session_request(t0, up.addr.ip(), report_request())
            .unwrap_err(),
        NodeError::WrongRole(Role::ControlPlane)
    );
    let hb = SessionRequest::new(
        Seid(0),
        Body::HeartbeatRequest(onwai_pfcp::msg::HeartbeatRequest::new(RecoveryTimeStamp(
            NtpTimestamp(1),
        ))),
    );
    assert_eq!(
        cp.node
            .send_session_request(t0, up.addr.ip(), hb)
            .unwrap_err(),
        NodeError::NotASessionRequest(1)
    );
}

/// The UP function reports a session event so that its Load/Overload Control Information reaches the CP function.
fn report(now: Instant, cp: &mut Peer, up: &mut Peer) -> Vec<Event> {
    up.node
        .send_session_request(now, cp.addr.ip(), report_request())
        .unwrap();
    settle(now, up, cp);
    let ev = cp.take();
    for e in &ev {
        if let Event::Session { id: Some(id), .. } = e {
            cp.node.respond(*id, Cause::REQUEST_ACCEPTED).unwrap();
        }
    }
    settle(now, up, cp);
    up.take();
    ev
}

#[test]
fn load_control_information_is_used_when_it_is_newer() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    // nothing advertised yet
    assert!(
        !report(t0, &mut cp, &mut up)
            .iter()
            .any(|e| matches!(e, Event::LoadUpdated { .. }))
    );
    assert!(up.node.set_load(40));
    assert!(!up.node.set_load(42), "a change of 2 is not advertised");
    let ev = report(t0, &mut cp, &mut up);
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::LoadUpdated {
                sequence: 1,
                metric: 40,
                ..
            }
        )),
        "{ev:?}"
    );
    assert_eq!(
        cp.node.peer_load(up.addr.ip()).unwrap().load(),
        Some(LoadInfo {
            sequence: 1,
            metric: 40
        })
    );
    // included again with the same sequence number: not news
    assert!(
        !report(t0, &mut cp, &mut up)
            .iter()
            .any(|e| matches!(e, Event::LoadUpdated { .. }))
    );
    assert!(up.node.set_load(60));
    assert!(up.node.set_load(100));
    let ev = report(t0, &mut cp, &mut up);
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::LoadUpdated {
                sequence: 3,
                metric: 100,
                ..
            }
        )),
        "{ev:?}"
    );
}

#[test]
fn load_information_goes_once_per_change_if_so_configured() {
    let t0 = Instant::now();
    let (cp, mut up) = pair(t0, |_| {}, |c| c.load_inclusion = Inclusion::OnChange);
    up.node.set_load(30);
    let mut body =
        Body::SessionDeletionResponse(SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED));
    up.node.attach_load_information(cp.addr.ip(), &mut body);
    let Body::SessionDeletionResponse(r) = &body else {
        panic!()
    };
    assert_eq!(
        r.load_control_information.as_ref().unwrap().load_metric,
        Metric(30)
    );
    let mut again =
        Body::SessionDeletionResponse(SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED));
    up.node.attach_load_information(cp.addr.ip(), &mut again);
    let Body::SessionDeletionResponse(r) = &again else {
        panic!()
    };
    assert!(r.load_control_information.is_none());
    up.node.set_load(80);
    up.node.attach_load_information(cp.addr.ip(), &mut again);
    let Body::SessionDeletionResponse(r) = &again else {
        panic!()
    };
    assert_eq!(
        r.load_control_information.as_ref().unwrap().load_metric,
        Metric(80)
    );
}

#[test]
fn overload_control_throttles_the_requests_of_a_cp_function_and_ends() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    let ip = up.addr.ip();
    up.node.set_overload(10, Duration::from_secs(10), false);
    let ev = report(t0, &mut cp, &mut up);
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::OverloadUpdated {
                sequence: 1,
                reduction: 10,
                valid_for: Some(d),
                node_scope: false,
                ..
            } if *d == Duration::from_secs(10)
        )),
        "{ev:?}"
    );
    // the same instance again: ignored, and the period of validity is not restarted
    let ev = report(t0 + Duration::from_secs(5), &mut cp, &mut up);
    assert!(
        !ev.iter()
            .any(|e| matches!(e, Event::OverloadUpdated { .. }))
    );
    // 50% low priority, 50% normal: the example of Annex A.1
    let mut throttled = [0u32; 2];
    for i in 0..1000u64 {
        let class = if i % 2 == 0 {
            Class::Low
        } else {
            Class::Normal
        };
        match cp
            .node
            .send_session_request(t0, ip, delete_request(i + 1).class(class))
        {
            Ok(_) => {}
            Err(NodeError::Throttled { reduction, peer }) => {
                assert_eq!((reduction, peer), (10, ip));
                throttled[i as usize % 2] += 1;
            }
            Err(e) => panic!("{e}"),
        }
    }
    // 20% of the low priority requests, none of the others; the share of a class is whole messages, so it may lag by one
    assert!((99..=100).contains(&throttled[0]), "{throttled:?}");
    assert_eq!(throttled[1], 0);
    let stats = cp.node.peer_load(ip).unwrap().stats();
    assert!((19.8..=20.0).contains(&stats.percent_throttled(Class::Low)));
    assert_eq!(stats.percent_throttled(Class::Normal), 0.0);
    assert_eq!(stats.offered[Class::Low.index()], 500);
    cp.flush();
    cp.take();

    // the period of validity runs out: the overload is over
    let end = t0 + Duration::from_secs(10);
    assert!(cp.node.poll_timeout().unwrap() <= end);
    cp.node.handle_timeout(end);
    cp.flush();
    let ev = cp.take();
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::OverloadEnded { expired: true, .. })),
        "{ev:?}"
    );
    assert_eq!(cp.node.peer_load(ip).unwrap().reduction(end), 0);
    assert!(
        cp.node
            .send_session_request(end, ip, delete_request(5000).class(Class::Low))
            .is_ok()
    );

    // a new instance applies; a larger reduction replaces it; "0" ends it
    up.node.set_overload(30, Duration::from_secs(60), true);
    let ev = report(end, &mut cp, &mut up);
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::OverloadUpdated {
                reduction: 30,
                node_scope: true,
                ..
            }
        )),
        "{ev:?}"
    );
    up.node.clear_overload();
    let ev = report(end, &mut cp, &mut up);
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::OverloadEnded { expired: false, .. })),
        "{ev:?}"
    );
    assert_eq!(cp.node.peer_load(ip).unwrap().reduction(end), 0);
}

fn oci(seq: u32, reduction: u8, secs: u64) -> onwai_pfcp::msg::OverloadControlInformation {
    onwai_pfcp::msg::OverloadControlInformation::new(
        SequenceNumber(seq),
        Metric(reduction),
        Timer(timer_from_duration(Duration::from_secs(secs))),
    )
}

#[test]
fn overload_sequence_numbers_decide_what_applies() {
    let now = Instant::now();
    let mut p = PeerLoad::default();
    assert!(matches!(
        p.on_oci(now, &oci(5, 20, 60)),
        OverloadChange::Applied(_)
    ));
    assert_eq!(p.reduction(now), 20);
    // the same and an older one are ignored (retransmission, reordering)
    assert_eq!(p.on_oci(now, &oci(5, 90, 60)), OverloadChange::Ignored);
    assert_eq!(p.on_oci(now, &oci(4, 90, 60)), OverloadChange::Ignored);
    assert_eq!(p.reduction(now), 20);
    // a newer one replaces it and restarts the period of validity
    let later = now + Duration::from_secs(30);
    let OverloadChange::Applied(i) = p.on_oci(later, &oci(6, 50, 60)) else {
        panic!()
    };
    assert_eq!(i.valid_until, Some(later + Duration::from_secs(60)));
    // the sequence number wraps around
    let mut w = PeerLoad::default();
    w.on_oci(now, &oci(u32::MAX, 20, 60));
    assert!(matches!(
        w.on_oci(now, &oci(0, 40, 60)),
        OverloadChange::Applied(_)
    ));
    // after the period of validity the stored information is not compared with: a node that restarted starts from a base value
    let mut r = PeerLoad::default();
    r.on_oci(now, &oci(900, 20, 2));
    let after = now + Duration::from_secs(3);
    assert_eq!(r.reduction(after), 0);
    assert!(matches!(
        r.on_oci(after, &oci(1, 40, 60)),
        OverloadChange::Applied(_)
    ));
    // an Overload Reduction Metric above 100 means 0
    let mut z = PeerLoad::default();
    assert_eq!(z.on_oci(now, &oci(1, 200, 60)), OverloadChange::Quiet);
    // a reduction of 0 ends what was in force
    let mut e = PeerLoad::default();
    e.on_oci(now, &oci(1, 20, 60));
    assert_eq!(e.on_oci(now, &oci(2, 0, 60)), OverloadChange::Ended);
    assert_eq!(e.reduction(now), 0);
}

#[test]
fn priority_traffic_is_throttled_last() {
    let now = Instant::now();
    // 30% reduction of 10% priority traffic, 30% normal and 60% low: the low class absorbs it all
    let mut p = PeerLoad::default();
    p.on_oci(now, &oci(1, 30, 600));
    for i in 0..1000 {
        let class = match i % 10 {
            6 => Class::Priority,
            1 | 4 | 8 => Class::Normal,
            _ => Class::Low,
        };
        p.admit(now, class);
    }
    let s = p.stats();
    assert!(s.throttled[0] == 0 && s.throttled[1] == 0, "{s:?}");
    assert!((299..=300).contains(&s.throttled[2]), "{s:?}");
    // a reduction that the low class cannot absorb spills over to the next one, the priority class last
    let mut q = PeerLoad::default();
    q.on_oci(now, &oci(1, 90, 600));
    for i in 0..1000 {
        let class = match i % 10 {
            6 => Class::Priority,
            1 | 4 | 8 => Class::Normal,
            _ => Class::Low,
        };
        q.admit(now, class);
    }
    let s = q.stats();
    assert_eq!(s.throttled[0], 0, "{s:?}");
    assert!((298..=300).contains(&s.throttled[1]), "{s:?}");
    assert!((598..=600).contains(&s.throttled[2]), "{s:?}");
    // without a reduction nothing is throttled, whatever the class
    let mut n = PeerLoad::default();
    assert!((0..100).all(|_| n.admit(now, Class::Low)));
}

#[test]
fn heartbeats_use_the_same_retransmission_and_a_late_response_saves_the_association() {
    let t0 = Instant::now();
    let (mut cp, mut up) = pair(t0, |_| {}, |_| {});
    let (interval, timer1) = (cp.node.config().heartbeat.interval, cp.node.config().t1);
    let t = t0 + interval;
    cp.node.handle_timeout(t);
    // the request and the first retransmission are lost, the second gets through
    let (mut lose_cp, mut lose_up) = (1, 0);
    pump(t, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
    let t = t + timer1;
    cp.node.handle_timeout(t);
    pump(t, &mut cp, &mut up, &mut lose_cp, &mut lose_up);
    assert_eq!(
        cp.sent.iter().filter(|d| d[1] == 1).count(),
        2,
        "a Heartbeat Request and its retransmission"
    );
    assert_eq!(cp.node.associations().count(), 1);
    assert!(
        !cp.take()
            .iter()
            .any(|e| matches!(e, Event::PathFailure { .. }))
    );
    // answered: the next heartbeat is an interval after the response
    assert_eq!(cp.node.poll_timeout(), Some(t + interval));
}
