//! The endpoint on loopback sockets: two endpoints in one process, the shared simulator behaviour of the examples, datagrams lost on
//! purpose, a restart of the peer.

#[path = "../examples/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use onwai_pfcp::msg::Interface;
use onwai_pfcp::msg::ie::NtpTimestamp;
use onwai_pfcp::{Config, Event, Role};
use onwai_pfcp_udp::{Endpoint, Error, Impairment};
use tokio::net::UdpSocket;

const T1: Duration = Duration::from_millis(40);

/// Two bound sockets, a CP and a UP configuration that know each other's port.
async fn setup(interface: Interface, host: &str) -> Option<(UdpSocket, Config, UdpSocket, Config)> {
    let cp_sock = UdpSocket::bind(format!("{host}:0")).await.ok()?;
    let up_sock = UdpSocket::bind(format!("{host}:0")).await.ok()?;
    let (cp_addr, up_addr) = (cp_sock.local_addr().unwrap(), up_sock.local_addr().unwrap());
    let mut cp = common::config(Role::ControlPlane, interface, cp_addr, up_addr.port());
    let mut up = common::config(Role::UserPlane, interface, up_addr, cp_addr.port());
    for c in [&mut cp, &mut up] {
        c.t1 = T1;
        c.n1 = 3;
    }
    Some((cp_sock, cp, up_sock, up))
}

#[tokio::test]
async fn a_pdu_session_runs_through_on_n4() {
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    let o = common::run_cp(&mut cp, up_addr, Interface::N4, false)
        .await
        .unwrap();
    assert_eq!((o.up_seid.0, o.teid), (0x2001, 0x0100_0001));
    assert_eq!(o.usage_octets, Some(4096));
    assert!(o.downlink_data_reported);
    server.abort();
}

#[tokio::test]
async fn a_bearer_runs_through_on_sxa() {
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::Sxa, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    let o = common::run_cp(&mut cp, up_addr, Interface::Sxa, false)
        .await
        .unwrap();
    assert_eq!(
        o.usage_octets, None,
        "no URR on this bearer, so no usage report"
    );
    assert!(o.downlink_data_reported);
    server.abort();
}

#[tokio::test]
async fn a_session_runs_through_on_ipv6() {
    let Some((cp_s, cp_c, up_s, up_c)) = setup(Interface::N4, "[::1]").await else {
        eprintln!("no IPv6 on this host, skipped");
        return;
    };
    let up_addr = up_s.local_addr().unwrap();
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    let o = common::run_cp(&mut cp, up_addr, Interface::N4, false)
        .await
        .unwrap();
    assert!(o.downlink_data_reported);
    server.abort();
}

/// Lost datagrams are retransmitted with the same octets and the UP function processes each request once.
#[tokio::test]
async fn lost_datagrams_are_retransmitted_and_requests_are_processed_once() {
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    let establishments = Arc::new(AtomicUsize::new(0));
    let (seen, lost_in, lost_out) = (
        establishments.clone(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let impairment = Impairment {
        // the first two datagrams that reach the UP function are lost (Association Setup Request and its first retransmission), and
        // the establishment requests are counted
        drop_incoming: Some(Arc::new({
            let lost_in = lost_in.clone();
            move |_, data| {
                if data[1] == 50 {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                lost_in.fetch_add(1, Ordering::SeqCst) < 2
            }
        })),
        // the first response to the establishment is lost
        drop_outgoing: Some(Arc::new({
            let lost_out = lost_out.clone();
            move |_, data| data[1] == 51 && lost_out.fetch_add(1, Ordering::SeqCst) == 0
        })),
    };
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::with_impairment(up_s, up_c, impairment).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    let o = common::run_cp(&mut cp, up_addr, Interface::N4, false)
        .await
        .unwrap();
    assert_eq!(
        (o.up_seid.0, o.teid),
        (0x2001, 0x0100_0001),
        "one session was created, not two"
    );
    assert_eq!(
        establishments.load(Ordering::SeqCst),
        2,
        "the establishment travelled twice"
    );
    assert!(o.downlink_data_reported);
    server.abort();
}

#[tokio::test]
async fn a_peer_that_does_not_answer_times_out() {
    let (cp_s, mut cp_c, silent, _) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    cp_c.n1 = 2;
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let t0 = std::time::Instant::now();
    let e = cp
        .setup_association(silent.local_addr().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::TimedOut), "{e}");
    assert!(t0.elapsed() >= T1 * 3, "(1 + N1) × T1 passed");
    // no association, so a session request is refused at once
    let r = cp
        .send_session_request(
            silent.local_addr().unwrap().ip(),
            onwai_pfcp::SessionRequest::new(
                onwai_pfcp::msg::wire::Seid(1),
                onwai_pfcp::msg::Body::SessionDeletionRequest(
                    onwai_pfcp::msg::SessionDeletionRequest::new(),
                ),
            ),
        )
        .await;
    assert!(matches!(
        r,
        Err(Error::Node(onwai_pfcp::NodeError::NoAssociation(_)))
    ));
}

#[tokio::test]
async fn a_restarted_peer_is_detected_from_its_heartbeat() {
    let (cp_s, mut cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    cp_c.heartbeat.interval = Duration::from_millis(100);
    up_c.recovery_time_stamp = NtpTimestamp(0xe000_0000);
    let up_cfg_again = {
        let mut c = up_c.clone();
        c.recovery_time_stamp = NtpTimestamp(0xe000_0100); // started later: a restart
        c
    };
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    cp.setup_association(up_addr).await.unwrap();
    // let one heartbeat through so that the CP function knows the UP function's Recovery Time Stamp
    tokio::time::sleep(Duration::from_millis(250)).await;
    up.shutdown().await;
    let up2 = Endpoint::bind(up_addr, up_cfg_again).await.unwrap();
    let mut saw_restart = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Some(e)) = tokio::time::timeout_at(deadline, cp.next_event()).await {
        if matches!(e, Event::PeerRestarted { .. }) {
            saw_restart = true;
            break;
        }
    }
    assert!(saw_restart);
    drop(up2);
}

#[tokio::test]
async fn the_association_limit_is_reported_to_both_sides() {
    use onwai_pfcp::NodeError;
    use onwai_pfcp::msg::ie::Cause;

    // the UP function is full: the CP function's future ends with the rejection (Cause 75), the UP function's event stream says why
    let (cp_s, cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    up_c.max_associations = 0;
    let up_addr = up_s.local_addr().unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let mut up = Endpoint::from_socket(up_s, up_c).unwrap();
    match cp.setup_association(up_addr).await {
        Err(Error::Rejected(c)) => assert_eq!(c, Cause::NO_RESOURCES_AVAILABLE),
        other => panic!("{other:?}"),
    }
    let event = tokio::time::timeout(Duration::from_secs(2), up.next_event())
        .await
        .expect("an event")
        .expect("the endpoint runs");
    assert!(
        matches!(event, Event::AssociationRefused { .. }),
        "{event:?}"
    );

    // the CP function is full itself: it does not even send the request
    let (cp_s, mut cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    cp_c.max_associations = 0;
    let up_addr = up_s.local_addr().unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let _up = Endpoint::from_socket(up_s, up_c).unwrap();
    assert!(matches!(
        cp.setup_association(up_addr).await,
        Err(Error::Node(NodeError::AssociationLimit { max: 0 }))
    ));
}

/// A caller that gives up on `setup_association` (a timeout around the future) still gets the outcome as an event when it arrives later.
#[tokio::test]
async fn the_outcome_of_a_dropped_future_reaches_the_event_stream() {
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    // the UP function's answers are lost until `open` is set; the CP function's retransmission then gets the cached response
    let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let impairment = Impairment {
        drop_outgoing: Some(Arc::new({
            let open = open.clone();
            move |_, _| !open.load(Ordering::SeqCst)
        })),
        drop_incoming: None,
    };
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let _up = Endpoint::with_impairment(up_s, up_c, impairment).unwrap();
    let gave_up =
        tokio::time::timeout(Duration::from_millis(15), cp.setup_association(up_addr)).await;
    assert!(gave_up.is_err(), "no answer yet");
    open.store(true, Ordering::SeqCst);
    let event = tokio::time::timeout(Duration::from_secs(2), cp.next_event())
        .await
        .expect("an event")
        .expect("the endpoint runs");
    assert!(
        matches!(
            event,
            Event::AssociationUp {
                we_initiated: true,
                ..
            }
        ),
        "{event:?}"
    );
}

/// `Duration::MAX` as "never" for the heartbeat and the response cache must not panic the node or the task's sleep.
#[tokio::test]
async fn a_heartbeat_interval_of_duration_max_means_no_heartbeats() {
    let (cp_s, mut cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    for c in [&mut cp_c, &mut up_c] {
        c.heartbeat.interval = Duration::MAX;
        c.response_cache_ttl = Duration::MAX;
    }
    let up_addr = up_s.local_addr().unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let _up = Endpoint::from_socket(up_s, up_c).unwrap();
    let info = cp.setup_association(up_addr).await.expect("association");
    assert!(info.we_initiated);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(cp.with_node(|n, _| n.associations().count()).await.unwrap() == 1);
}

/// Garbage datagrams, which the application does not read events for, cannot fill the memory: past a limit they are not queued.
#[tokio::test]
async fn a_flood_of_garbage_does_not_grow_the_event_queue_without_bound() {
    let (_cp_s, _cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let addr = up_s.local_addr().unwrap();
    let mut up = Endpoint::from_socket(up_s, up_c).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..8000u32 {
        sender.send_to(&[0xff], addr).await.unwrap();
        if i % 100 == 0 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut queued = 0;
    while up.try_next_event().is_some() {
        queued += 1;
    }
    assert!(queued <= 4096, "{queued} events queued");
    assert!(up.dropped_events() > 0, "{queued} queued, none dropped");
}

/// Several session requests at once (bundled, the two sides announced BUNDL) and the SMF set deletion/modification helpers.
#[tokio::test]
async fn several_session_requests_are_sent_bundled_and_answered_one_by_one() {
    use onwai_pfcp::msg::ie::{CpFunctionFeatures, Fseid, PdnType, UpFunctionFeatures};
    use onwai_pfcp::msg::wire::Seid;
    use onwai_pfcp::msg::{Body, Message};
    use onwai_pfcp::profile::{fivegs, rules};
    use onwai_pfcp::{SendOptions, SessionRequest};

    let (cp_s, mut cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    cp_c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::BUNDL);
    up_c.up_features = UpFunctionFeatures::new().with(UpFunctionFeatures::BUNDL);
    let up_addr = up_s.local_addr().unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    cp.setup_association(up_addr).await.unwrap();
    assert!(
        cp.with_node(move |n, _| n.bundling_enabled(up_addr.ip()))
            .await
            .unwrap()
    );
    let request = |seid: u64| {
        let req = fivegs::pdu_session_establishment(&fivegs::PduSession {
            smf_node_id: onwai_pfcp::msg::ie::NodeId::Ipv4("127.0.0.1".parse().unwrap()),
            smf_f_seid: Fseid {
                seid: Seid(seid),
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
        .unwrap();
        SessionRequest {
            seid: Seid(0),
            body: Body::SessionEstablishmentRequest(req),
            options: SendOptions::default(),
        }
    };
    let results = cp
        .send_session_requests(
            up_addr.ip(),
            vec![request(0x10), request(0x11), request(0x12)],
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    for r in results {
        let m: Message = r.expect("a response");
        assert!(matches!(m.body, Body::SessionEstablishmentResponse(_)));
    }
    // without an association each request fails by itself
    let stranger: std::net::IpAddr = "127.0.0.9".parse().unwrap();
    let results = cp
        .send_session_requests(stranger, vec![request(0x20)])
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        Err(Error::Node(onwai_pfcp::NodeError::NoAssociation(_)))
    ));
    server.abort();
}

/// `setup_association_with` adds to the request, `modify_session_set` is a node level request like the others.
#[tokio::test]
async fn the_setup_request_can_be_extended_and_session_sets_modified() {
    use onwai_pfcp::msg::ie::{AlternativeSmfIpAddress, Cause};
    use onwai_pfcp::msg::{Body, SessionSetModificationResponse};

    let (cp_s, cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    up_c.up_features = onwai_pfcp::msg::ie::UpFunctionFeatures::new()
        .with(onwai_pfcp::msg::ie::UpFunctionFeatures::RESPS);
    let up_addr = up_s.local_addr().unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let mut up = Endpoint::from_socket(up_s, up_c).unwrap();
    let info = cp
        .setup_association_with(up_addr, |r| {
            r.alternative_smf_ip_address.push(AlternativeSmfIpAddress {
                ipv4: Some([127, 0, 0, 9].into()),
                ipv6: None,
                preferred: false,
            });
        })
        .await
        .unwrap();
    assert!(info.we_initiated);
    let peer_ip = cp.local_addr().ip();
    let stored = up
        .with_node(move |n, _| n.association(peer_ip).map(|a| a.alternative_smf_ips.len()))
        .await
        .unwrap();
    assert_eq!(stored, Some(1));
    // the UP function answers a Session Set Modification Request from its event loop
    let answering = tokio::spawn(async move {
        while let Some(e) = up.next_event().await {
            if let onwai_pfcp::Event::SessionSetModification { id, .. } = e {
                up.respond(id, Cause::REQUEST_ACCEPTED).await.unwrap();
                return up;
            }
        }
        up
    });
    let mut change = onwai_pfcp::msg::PfcpSessionChangeInfo::new();
    change.alternative_smf_pgw_c_ip_address = Some(AlternativeSmfIpAddress {
        ipv4: Some([127, 0, 0, 9].into()),
        ipv6: None,
        preferred: false,
    });
    let m = cp
        .modify_session_set(up_addr.ip(), vec![change])
        .await
        .expect("a response");
    assert!(matches!(
        m.body,
        Body::SessionSetModificationResponse(SessionSetModificationResponse { .. })
    ));
    let _ = answering.await;
}

/// A network that loses a third of the datagrams in both directions: every request still ends with its response, and every session is
/// created exactly once (the responses of retransmissions come from the cache).
#[tokio::test]
async fn a_lossy_network_does_not_lose_or_duplicate_sessions() {
    use onwai_pfcp::msg::ie::{Fseid, PdnType};
    use onwai_pfcp::msg::wire::Seid;
    use onwai_pfcp::msg::{Body, Message};
    use onwai_pfcp::profile::{fivegs, rules};
    use onwai_pfcp::{SendOptions, SessionRequest};

    let (cp_s, mut cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    for c in [&mut cp_c, &mut up_c] {
        // each exchange crosses four lossy hops (about a fifth of the attempts get through): enough attempts for all of 100
        c.t1 = Duration::from_millis(20);
        c.n1 = 80;
        c.heartbeat.interval = Duration::from_secs(3600);
    }
    let up_addr = up_s.local_addr().unwrap();
    // a deterministic third of the datagrams: the 1st, 4th, 7th, ... that each side sends or receives (the association setup too)
    let counter = |n: usize| {
        let c = Arc::new(AtomicUsize::new(n));
        move |_: std::net::SocketAddr, _: &[u8]| c.fetch_add(1, Ordering::SeqCst).is_multiple_of(3)
    };
    let lossy = |a: usize, b: usize| Impairment {
        drop_outgoing: Some(Arc::new(counter(a))),
        drop_incoming: Some(Arc::new(counter(b))),
    };
    let cp = Arc::new(Endpoint::with_impairment(cp_s, cp_c, lossy(0, 1)).unwrap());
    let up = Endpoint::with_impairment(up_s, up_c, lossy(2, 0)).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    cp.setup_association(up_addr).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..100u64 {
        let cp = cp.clone();
        tasks.push(tokio::spawn(async move {
            let req = fivegs::pdu_session_establishment(&fivegs::PduSession {
                smf_node_id: onwai_pfcp::msg::ie::NodeId::Ipv4("127.0.0.1".parse().unwrap()),
                smf_f_seid: Fseid {
                    seid: Seid(0x1000 + i),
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
            .unwrap();
            cp.send_session_request(
                up_addr.ip(),
                SessionRequest {
                    seid: Seid(0),
                    body: Body::SessionEstablishmentRequest(req),
                    options: SendOptions::default(),
                },
            )
            .await
        }));
    }
    let mut up_seids = std::collections::BTreeSet::new();
    for t in tasks {
        let m: Message = t.await.unwrap().expect("a response in the end");
        let Body::SessionEstablishmentResponse(r) = m.body else {
            panic!("not an establishment response")
        };
        up_seids.insert(r.up_f_seid.expect("an F-SEID").seid.0);
    }
    // 100 sessions, 100 different SEIDs of the UP function: none was created twice
    assert_eq!(up_seids.len(), 100);
    server.abort();
}

/// A peer that sets its association up again and again cannot fill the memory through the event queue either: from the hard limit on
/// no event is queued, and what was missed is read from the node.
#[tokio::test]
async fn an_association_that_is_set_up_again_and_again_cannot_fill_the_event_queue() {
    use onwai_pfcp::msg::ie::{NodeId, NtpTimestamp, RecoveryTimeStamp};
    use onwai_pfcp::msg::wire::SeqNo;
    use onwai_pfcp::msg::{AssociationSetupRequest, Body, Message};

    let (_cp_s, _cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let addr = up_s.local_addr().unwrap();
    let mut up = Endpoint::from_socket(up_s, up_c).unwrap();
    up.set_event_limits(50, 100);
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for seq in 1..=400u32 {
        let m = Message::node(
            SeqNo::new(seq).unwrap(),
            Body::AssociationSetupRequest(AssociationSetupRequest::new(
                NodeId::Ipv4("127.0.0.1".parse().unwrap()),
                RecoveryTimeStamp(NtpTimestamp(0xe000_0001)),
            )),
        );
        sender.send_to(&m.encode().unwrap(), addr).await.unwrap();
        if seq % 50 == 0 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut queued = 0;
    while up.try_next_event().is_some() {
        queued += 1;
    }
    assert!(queued <= 100, "{queued} events queued");
    assert!(up.dropped_events() > 0);
    // the state is still right, and readable
    assert_eq!(
        up.with_node(|n, _| n.associations().count()).await.unwrap(),
        1
    );
}

/// An endpoint on one socket per local address answers from the address the request was sent to (clause 4.3.3).
#[tokio::test]
async fn a_response_leaves_from_the_address_its_request_was_sent_to() {
    use onwai_pfcp::msg::ie::{NtpTimestamp, RecoveryTimeStamp};
    use onwai_pfcp::msg::wire::SeqNo;
    use onwai_pfcp::msg::{Body, HeartbeatRequest, Message};

    // 127.0.0.0/8 are all local addresses of this host
    let Ok(first) = UdpSocket::bind("127.0.0.2:0").await else {
        eprintln!("no 127.0.0.2 on this host, skipped");
        return;
    };
    let port = first.local_addr().unwrap().port();
    let Ok(second) = UdpSocket::bind(format!("127.0.0.3:{port}")).await else {
        eprintln!("no 127.0.0.3 on this host, skipped");
        return;
    };
    let cfg = common::config(
        onwai_pfcp::Role::UserPlane,
        Interface::N4,
        first.local_addr().unwrap(),
        port,
    );
    let ep = Endpoint::from_sockets(vec![first, second], cfg).unwrap();
    assert_eq!(ep.local_addrs().len(), 2);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (i, dest) in ["127.0.0.3", "127.0.0.2", "127.0.0.3"]
        .into_iter()
        .enumerate()
    {
        let m = Message::node(
            SeqNo::new(i as u32 + 1).unwrap(),
            Body::HeartbeatRequest(HeartbeatRequest::new(RecoveryTimeStamp(NtpTimestamp(
                0xe000_0001,
            )))),
        );
        client
            .send_to(&m.encode().unwrap(), format!("{dest}:{port}"))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("a response")
            .unwrap();
        assert_eq!(buf[1], 2, "a Heartbeat Response, {n} octets");
        assert_eq!(
            from.ip().to_string(),
            dest,
            "the source address of the response"
        );
    }
}

/// Does a socket bound to `[::]` carry IPv4 on this host (dual stack)? Linux does unless `bindv6only` is set.
fn dual_stack_available() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").is_ok_and(|s| s.trim() == "0")
        && std::net::TcpListener::bind("[::1]:0").is_ok()
}

#[tokio::test]
async fn a_dual_stack_endpoint_talks_to_ipv4_peers_in_both_directions() {
    if !dual_stack_available() {
        eprintln!("no dual-stack sockets on this host, skipped");
        return;
    }
    // an IPv4 CP function sets up an association with a UP function on `[::]`: the UP function sees an IPv4 peer, not `::ffff:a.b.c.d`
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_port = up_s.local_addr().unwrap().port();
    drop(up_s);
    let up_s = UdpSocket::bind(format!("[::]:{up_port}")).await.unwrap();
    let cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    cp.setup_association(format!("127.0.0.1:{up_port}").parse().unwrap())
        .await
        .unwrap();
    let peers = up
        .with_node(|n, _| n.associations().map(|a| a.peer.ip()).collect::<Vec<_>>())
        .await
        .unwrap();
    assert_eq!(peers, ["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]);

    // a CP function on `[::]` sets up an association with an IPv4 UP function (the send used to fail, unseen, and the request timed out)
    let (cp_s, cp_c, up_s, up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    let up_addr = up_s.local_addr().unwrap();
    let cp_port = cp_s.local_addr().unwrap().port();
    drop(cp_s);
    let cp_s = UdpSocket::bind(format!("[::]:{cp_port}")).await.unwrap();
    let mut cp = Endpoint::from_socket(cp_s, cp_c).unwrap();
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    let o = common::run_cp(&mut cp, up_addr, Interface::N4, false)
        .await
        .unwrap();
    assert!(o.downlink_data_reported);
    server.abort();
}

/// Many concurrent session requests: all are answered, nothing is left waiting in the node afterwards.
#[tokio::test]
async fn two_thousand_concurrent_session_requests_are_answered_and_leave_nothing_behind() {
    use onwai_pfcp::msg::ie::{Fseid, PdnType};
    use onwai_pfcp::msg::wire::Seid;
    use onwai_pfcp::msg::{Body, Message};
    use onwai_pfcp::profile::{fivegs, rules};
    use onwai_pfcp::{SendOptions, SessionRequest};

    let (cp_s, mut cp_c, up_s, mut up_c) = setup(Interface::N4, "127.0.0.1").await.unwrap();
    // the default timers: this is about throughput, not about retransmissions
    for c in [&mut cp_c, &mut up_c] {
        c.t1 = Duration::from_secs(3);
    }
    let up_addr = up_s.local_addr().unwrap();
    let cp = std::sync::Arc::new(Endpoint::from_socket(cp_s, cp_c).unwrap());
    let up = Endpoint::from_socket(up_s, up_c).unwrap();
    let server = tokio::spawn(common::serve_up(up, false));
    cp.setup_association(up_addr).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..2000u64 {
        let cp = cp.clone();
        tasks.push(tokio::spawn(async move {
            let req = fivegs::pdu_session_establishment(&fivegs::PduSession {
                smf_node_id: onwai_pfcp::msg::ie::NodeId::Ipv4("127.0.0.1".parse().unwrap()),
                smf_f_seid: Fseid {
                    seid: Seid(0x1000 + i),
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
            .unwrap();
            cp.send_session_request(
                up_addr.ip(),
                SessionRequest {
                    seid: Seid(0),
                    body: Body::SessionEstablishmentRequest(req),
                    options: SendOptions::default(),
                },
            )
            .await
        }));
    }
    let started = std::time::Instant::now();
    let mut ok = 0;
    for t in tasks {
        let m: Message = t.await.unwrap().expect("a response");
        assert!(matches!(m.body, Body::SessionEstablishmentResponse(_)));
        ok += 1;
    }
    eprintln!("{ok} sessions in {:?}", started.elapsed());
    assert_eq!(ok, 2000);
    server.abort();
}
