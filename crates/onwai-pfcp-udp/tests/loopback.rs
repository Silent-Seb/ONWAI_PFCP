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
