//! Step 11: the session procedures and the 4G/5G message builders. Every built message is checked against the per-interface tables of the
//! specification (`encode_for`), decoded again (`receive`: no findings, equal to what was built) and, for N4, run through two nodes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use onwai_pfcp::msg::ie::*;
use onwai_pfcp::msg::wire::{Seid, SeqNo};
use onwai_pfcp::msg::{
    Body, CreateMar, CreatedPdr, Interface, Message, ProvideAtsssControlInformation, Received,
    SessionDeletionResponse, SessionEstablishmentRequest, SessionEstablishmentResponse,
    SessionModificationRequest, SessionModificationResponse, SessionReportResponse, receive,
};
use onwai_pfcp::profile::{Tunnel, eps, fivegs, rules};
use onwai_pfcp::*;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn smf_fseid() -> Fseid {
    Fseid {
        seid: Seid(0x1001),
        ipv4: Some("127.0.0.1".parse().unwrap()),
        ipv6: None,
    }
}

fn node(n: u8) -> NodeId {
    NodeId::Ipv4([127, 0, 0, n].into())
}

/// The message as a whole travels: valid for the interface, decodes without findings into the same message.
fn check_on(interface: Interface, body: Body, seid: Seid) -> Message {
    let msg = Message::session(seid, SeqNo::new(1).unwrap(), body);
    let wire = msg
        .encode_for(interface)
        .unwrap_or_else(|e| panic!("{interface:?}: {e}"));
    let r = receive(&wire, interface);
    assert_eq!(r.len(), 1);
    let Received::Delivered(d) = &r[0] else {
        panic!("{interface:?}: {r:?}")
    };
    assert!(d.findings.is_empty(), "{interface:?}: {:?}", d.findings);
    assert_eq!(d.message.header, msg.header, "header");
    assert!(d.message.body == msg.body, "body differs");
    assert_eq!(d.message, msg);
    assert_eq!(
        d.message.encode().unwrap(),
        wire,
        "byte-identical re-encode"
    );
    msg
}

fn sgw_bearer(enb: Option<Tunnel>) -> eps::SgwBearer {
    eps::SgwBearer {
        sgw_c_node_id: node(1),
        sgw_c_f_seid: smf_fseid(),
        s1u_local: rules::choose_teid(true, false),
        s5u_local: rules::choose_teid(true, false),
        pgw: Tunnel::new(0x5000_0001, v4(192, 0, 2, 50)),
        enb,
    }
}

#[test]
fn eps_sxa_bearer_for_the_sgw_u() {
    for enb in [None, Some(Tunnel::new(0x1234, v4(198, 51, 100, 7)))] {
        let req = eps::sxa_session_establishment(&sgw_bearer(enb));
        assert_eq!((req.create_pdr.len(), req.create_far.len()), (2, 2));
        let m = check_on(
            Interface::Sxa,
            Body::SessionEstablishmentRequest(req),
            eps::ESTABLISHMENT_SEID,
        );
        // the header carries SEID 0 in the establishment (clause 7.2.2.4.2)
        assert_eq!(m.header.seid, Some(Seid(0)));
    }
    // the downlink FAR holds the packets until the eNodeB's tunnel is known, then forwards
    let held = eps::sxa_session_establishment(&sgw_bearer(None));
    assert!(held.create_far[1].apply_action.contains(ApplyAction::BUFF));
    let update = eps::downlink_tunnel_update(Tunnel::new(0x1234, v4(198, 51, 100, 7)));
    let far = &update.update_far[0];
    assert!(
        far.apply_action
            .as_ref()
            .unwrap()
            .contains(ApplyAction::FORW)
    );
    check_on(
        Interface::Sxa,
        Body::SessionModificationRequest(update),
        Seid(0x2001),
    );
    check_on(
        Interface::Sxa,
        Body::SessionDeletionRequest(eps::session_deletion()),
        Seid(0x2001),
    );
}

#[test]
fn eps_sxb_bearer_for_the_pgw_u() {
    let b = eps::PgwBearer {
        pgw_c_node_id: node(1),
        pgw_c_f_seid: smf_fseid(),
        apn: "internet.mnc001.mcc001.gprs",
        pdn_type: PdnType::IPV4,
        ue_ip: rules::ue_ipv4(Ipv4Addr::new(10, 45, 0, 7)),
        s5u_local: rules::choose_teid(true, false),
        sgw: Some(Tunnel::new(0x77, v4(192, 0, 2, 20))),
        mbr_kbps: Some((5_000, 20_000)),
        gbr_kbps: Some((1_000, 1_000)),
        volume_threshold: Some(1 << 30),
    };
    let req = eps::sxb_session_establishment(&b).unwrap();
    assert_eq!(req.create_urr.len(), 1);
    let m = check_on(
        Interface::Sxb,
        Body::SessionEstablishmentRequest(req),
        Seid(0),
    );
    let Body::SessionEstablishmentRequest(r) = &m.body else {
        unreachable!()
    };
    // downlink: the UE address is the destination of the packets of PDR 2
    let ue = r.create_pdr[1].pdi.ue_ip_address[0];
    assert!(ue.destination);
    assert!(
        eps::sxb_session_establishment(&eps::PgwBearer {
            apn: "not a valid..name",
            ..b
        })
        .is_err()
    );
}

fn pdu_session(gnb: Option<Tunnel>) -> fivegs::PduSession<'static> {
    fivegs::PduSession {
        smf_node_id: node(1),
        smf_f_seid: smf_fseid(),
        dnn: "internet",
        pdn_type: PdnType::IPV4,
        ue_ip: rules::ue_ipv4_choose(),
        s_nssai: Some(Snssai::new(1, Some(0x010203)).expect("a valid S-NSSAI")),
        qfi: 9,
        n3_local: rules::choose_teid(true, false),
        gnb,
        session_ambr_kbps: Some((100_000, 200_000)),
        volume_threshold: Some(10_000_000),
    }
}

#[test]
fn fivegs_pdu_session_establishment_on_n4() {
    for gnb in [None, Some(Tunnel::new(0xabcd, v4(198, 51, 100, 9)))] {
        let req = fivegs::pdu_session_establishment(&pdu_session(gnb)).unwrap();
        assert_eq!(
            (
                req.create_pdr.len(),
                req.create_far.len(),
                req.create_qer.len(),
                req.create_urr.len()
            ),
            (2, 2, 1, 1)
        );
        check_on(
            Interface::N4,
            Body::SessionEstablishmentRequest(req),
            Seid(0),
        );
    }
    check_on(
        Interface::N4,
        Body::SessionModificationRequest(fivegs::gnb_tunnel_update(Tunnel::new(
            1,
            v4(198, 51, 100, 9),
        ))),
        Seid(0x2001),
    );
}

#[test]
fn the_session_builders_refuse_a_ue_ip_address_that_does_not_fit_the_pdn_type() {
    let v6 = {
        let mut ue = UeIpAddress::new();
        ue.ipv6 = Some(UeAddr::Choose);
        ue
    };
    let both = {
        let mut ue = rules::ue_ipv4_choose();
        ue.ipv6 = Some(UeAddr::Choose);
        ue
    };
    let cases = [
        (PdnType::IPV4, rules::ue_ipv4_choose(), true),
        (PdnType::IPV4, v6, false),
        (PdnType::IPV4, both, false),
        (PdnType::IPV6, v6, true),
        (PdnType::IPV6, rules::ue_ipv4_choose(), false),
        (PdnType::IPV4V6, both, true),
        (PdnType::IPV4V6, v6, true),
        (PdnType::IPV4V6, UeIpAddress::new(), false),
        (PdnType::ETHERNET, rules::ue_ipv4_choose(), false),
        (PdnType::NON_IP, rules::ue_ipv4_choose(), false),
    ];
    for (pdn_type, ue_ip, ok) in cases {
        let mut s = pdu_session(None);
        s.pdn_type = pdn_type;
        s.ue_ip = ue_ip;
        assert_eq!(
            fivegs::pdu_session_establishment(&s).is_ok(),
            ok,
            "5G {pdn_type:?} {ue_ip:?}"
        );
        let b = eps::PgwBearer {
            pgw_c_node_id: node(1),
            pgw_c_f_seid: smf_fseid(),
            apn: "internet",
            pdn_type,
            ue_ip,
            s5u_local: rules::choose_teid(true, false),
            sgw: None,
            mbr_kbps: None,
            gbr_kbps: None,
            volume_threshold: None,
        };
        assert_eq!(
            eps::sxb_session_establishment(&b).is_ok(),
            ok,
            "4G {pdn_type:?} {ue_ip:?}"
        );
    }
}

#[test]
fn fivegs_uplink_classifier_branch() {
    let (pdr, far) = fivegs::ul_cl_branch(
        3,
        3,
        rules::choose_teid(true, false),
        "permit out ip from any to 198.51.100.0/24",
        "local-edge",
        9,
    )
    .unwrap();
    assert!(
        pdr.precedence.unwrap().0 < 255,
        "better than the default uplink PDR"
    );
    assert_eq!(far.far_id, FarId(3));
    let mut m = SessionModificationRequest::new();
    m.create_pdr.push(pdr);
    m.create_far.push(far);
    check_on(
        Interface::N4,
        Body::SessionModificationRequest(m),
        Seid(0x2001),
    );
}

#[test]
fn fivegs_reports() {
    let volume = VolumeMeasurement {
        total_volume: Some(3000),
        uplink_volume: Some(1000),
        downlink_volume: Some(2000),
        ..Default::default()
    };
    let ddn = fivegs::downlink_data_notification(2, Some(9));
    assert!(ddn.report_type.contains(ReportType::DLDR));
    check_on(Interface::N4, Body::SessionReportRequest(ddn), Seid(0x1001));
    let notif = fivegs::usage_notification(vec![fivegs::usage_report(
        1,
        0,
        UsageReportTrigger::new().with(UsageReportTrigger::VOLTH),
        volume,
        Some((NtpTimestamp(1_000), NtpTimestamp(2_000))),
    )]);
    check_on(
        Interface::N4,
        Body::SessionReportRequest(notif),
        Seid(0x1001),
    );
    let mut del = SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED);
    del.usage_report.push(fivegs::final_usage_report(
        1,
        1,
        volume,
        (NtpTimestamp(1_000), NtpTimestamp(2_000)),
    ));
    check_on(
        Interface::N4,
        Body::SessionDeletionResponse(del),
        Seid(0x1001),
    );
}

#[test]
fn atsss_steering_and_mbs_spot_checks() {
    // ATSSS: an MPTCP multi-access rule steering over a 3GPP and a non-3GPP FAR, active / standby
    let mut req = fivegs::pdu_session_establishment(&pdu_session(None)).unwrap();
    let mut mar = CreateMar::new();
    mar.mar_id = Some(MarId(1));
    mar.steering_functionality = Some(SteeringFunctionality::MPTCP);
    mar.steering_mode = Some(SteeringMode::ACTIVE_STANDBY);
    let mut a3 = onwai_pfcp::msg::ThreeGppAccessForwardingActionInformation::new();
    a3.far_id = Some(FarId(1));
    a3.priority = Some(Priority::ACTIVE);
    let mut n3 = onwai_pfcp::msg::NonThreeGppAccessForwardingActionInformation::new();
    n3.far_id = Some(FarId(2));
    n3.priority = Some(Priority::STANDBY);
    mar.three_gpp_access_forwarding_action_information = Some(a3);
    mar.non_three_gpp_access_forwarding_action_information = Some(n3);
    req.create_mar.push(mar);
    let mut ctl = ProvideAtsssControlInformation::new();
    ctl.mptcp_control_information =
        Some(MptcpControlInformation::new().with(MptcpControlInformation::TCI));
    req.provide_atsss_control_information = Some(ctl);
    req.create_pdr[0].mar_id = Some(MarId(1));
    check_on(
        Interface::N4,
        Body::SessionEstablishmentRequest(req),
        Seid(0),
    );

    // MBS: the MB-SMF asks the MB-UPF on N4mb to allocate a lower layer SSM and a Common TEID
    let mut mbs = SessionEstablishmentRequest::new(node(1), smf_fseid());
    let mut ctl = onwai_pfcp::msg::MbsSessionN4mbControlInformation::new();
    ctl.mbs_session_identifier = Some(MbsSessionIdentifier {
        tmgi: Some([0x00, 0x00, 0x01, 0x00, 0xf1, 0x10]),
        ..Default::default()
    });
    ctl.area_session_id = Some(AreaSessionId(1));
    ctl.mbsn4mbreq_flags = Some(MbsN4mbReqFlags::new().with(MbsN4mbReqFlags::PLLSSM));
    mbs.mbs_session_n4mb_control_information = Some(ctl);
    // the data comes from the content provider (core side) and is sent by the lower layer SSM multicast
    let pdi = onwai_pfcp::msg::Pdi::new(SourceInterface::CORE);
    let mut pdr = onwai_pfcp::msg::CreatePdr::new(PdrId(1), pdi);
    pdr.precedence = Some(Precedence(255));
    mbs.create_pdr.push(pdr);
    let mut far =
        onwai_pfcp::msg::CreateFar::new(FarId(1), ApplyAction::new().with(ApplyAction::FSSM));
    // FSSM needs the MBS Multicast Parameters (Table 7.5.2.3-1)
    let mut multicast = onwai_pfcp::msg::MbsMulticastParameters::new();
    multicast.destination_interface = Some(DestinationInterface::ACCESS);
    multicast.outer_header_creation = Some(OuterHeaderCreation::low_layer_ssm_and_c_teid());
    far.mbs_multicast_parameters = Some(multicast);
    mbs.create_far.push(far);
    check_on(
        Interface::N4mb,
        Body::SessionEstablishmentRequest(mbs),
        Seid(0),
    );
}

// ---- the session procedures on two nodes ----

struct Peer {
    addr: SocketAddr,
    node: Node,
    events: Vec<Event>,
}

impl Peer {
    fn new(n: u8, role: Role) -> Peer {
        Peer::with(n, role, |_| {})
    }

    fn with(n: u8, role: Role, setup: impl FnOnce(&mut Config)) -> Peer {
        let mut cfg = Config::new(role, Interface::N4, node(n), NtpTimestamp(0xe000_0001));
        setup(&mut cfg);
        Peer {
            addr: SocketAddr::new(IpAddr::from([127, 0, 0, n]), 8805),
            node: Node::new(cfg),
            events: Vec::new(),
        }
    }

    fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(o) = self.node.poll_output() {
            match o {
                Output::Send { data, .. } => out.push(data),
                Output::Event(e) => self.events.push(e),
            }
        }
        out
    }

    fn take(&mut self) -> Vec<Event> {
        self.flush();
        std::mem::take(&mut self.events)
    }
}

fn settle(now: Instant, a: &mut Peer, b: &mut Peer) {
    for _ in 0..50 {
        let mut moved = false;
        for d in a.flush() {
            b.node.handle_datagram(now, a.addr, &d);
            moved = true;
        }
        for d in b.flush() {
            a.node.handle_datagram(now, b.addr, &d);
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("the nodes keep talking");
}

/// The next session request that the application of `p` has to answer.
fn next_request(p: &mut Peer) -> (RequestId, Message) {
    p.take()
        .into_iter()
        .find_map(|e| match e {
            Event::Session {
                id: Some(id),
                delivered,
                ..
            } => Some((id, delivered.message)),
            _ => None,
        })
        .expect("a session request for the application")
}

fn response(events: Vec<Event>, kind: u8) -> Message {
    events
        .into_iter()
        .find_map(|e| match e {
            Event::Response {
                kind: RequestKind::Session(k),
                message,
                ..
            } if k == kind => Some(*message),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no response to session request {kind}"))
}

#[test]
fn a_pdu_session_from_establishment_to_deletion_on_two_nodes() {
    let now = Instant::now();
    let mut smf = Peer::new(1, Role::ControlPlane);
    let mut upf = Peer::new(2, Role::UserPlane);
    smf.node.setup_association(now, upf.addr).unwrap();
    settle(now, &mut smf, &mut upf);
    smf.take();
    upf.take();

    // --- establishment: SEID 0 in the header, the UPF learns the SMF's SEID from the F-SEID ---
    let smf_ids = SessionIds::new(Seid(0x1001));
    assert_eq!(smf_ids.request_seid(), Seid(0));
    let req = fivegs::pdu_session_establishment(&pdu_session(None)).unwrap();
    smf.node
        .send_session_request(
            now,
            upf.addr.ip(),
            smf_ids.request(Body::SessionEstablishmentRequest(req)),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    let (id, msg) = next_request(&mut upf);
    assert_eq!(msg.header.seid, Some(Seid(0)));
    let Body::SessionEstablishmentRequest(r) = &msg.body else {
        panic!()
    };
    let upf_ids = SessionIds::from_establishment_request(Seid(0x2001), r);
    assert_eq!(upf_ids.remote, Some(Seid(0x1001)));

    // a response of another type is refused and leaves the request open
    assert_eq!(
        upf.node
            .respond_session(
                id,
                upf_ids.response_seid(),
                Body::SessionModificationResponse(SessionModificationResponse::new(
                    Cause::REQUEST_ACCEPTED
                ))
            )
            .unwrap_err(),
        NodeError::WrongResponse {
            expected: 51,
            got: 53
        }
    );
    let mut resp = SessionEstablishmentResponse::new(node(2), Cause::REQUEST_ACCEPTED);
    resp.up_f_seid = Some(Fseid {
        seid: upf_ids.local,
        ipv4: Some("127.0.0.2".parse().unwrap()),
        ipv6: None,
    });
    let mut created = CreatedPdr::new();
    created.pdr_id = Some(PdrId(1));
    created.f_teid.push(Fteid::Assigned {
        teid: 0x0100_0001,
        ipv4: Some("192.0.2.2".parse().unwrap()),
        ipv6: None,
    });
    resp.created_pdr.push(created);
    upf.node
        .respond_session(
            id,
            upf_ids.response_seid(),
            Body::SessionEstablishmentResponse(resp),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    let answer = response(smf.take(), 50);
    assert_eq!(
        answer.header.seid,
        Some(Seid(0x1001)),
        "addressed to the SMF's SEID"
    );
    assert_eq!(answer.cause(), Some(Cause::REQUEST_ACCEPTED));
    let Body::SessionEstablishmentResponse(r) = &answer.body else {
        panic!()
    };
    let mut smf_ids = smf_ids;
    assert!(smf_ids.learn_from_response(r));
    assert_eq!(smf_ids.remote, Some(Seid(0x2001)));

    // --- N2 gave the gNB tunnel: modification, addressed to the UPF's SEID ---
    smf.node
        .send_session_request(
            now,
            upf.addr.ip(),
            smf_ids.request(Body::SessionModificationRequest(fivegs::gnb_tunnel_update(
                Tunnel::new(0xabcd, v4(198, 51, 100, 9)),
            ))),
        )
        .unwrap();
    let datagram = smf.flush().pop().unwrap();
    upf.node.handle_datagram(now, smf.addr, &datagram);
    let (id, msg) = next_request(&mut upf);
    assert_eq!(msg.header.seid, Some(Seid(0x2001)));
    upf.node
        .respond_session(
            id,
            upf_ids.response_seid(),
            Body::SessionModificationResponse(SessionModificationResponse::new(
                Cause::REQUEST_ACCEPTED,
            )),
        )
        .unwrap();
    let first = upf.flush().pop().unwrap();
    // the SMF's retransmission is answered with the same octets and the application is not asked again
    upf.node.handle_datagram(now, smf.addr, &datagram);
    assert_eq!(upf.flush(), vec![first.clone()]);
    assert!(
        !upf.take()
            .iter()
            .any(|e| matches!(e, Event::Session { .. }))
    );
    smf.node.handle_datagram(now, upf.addr, &first);
    assert_eq!(
        response(smf.take(), 52).cause(),
        Some(Cause::REQUEST_ACCEPTED)
    );

    // --- the UPF reports downlink data for an idle UE; the SMF answers ---
    upf.node
        .send_session_request(
            now,
            smf.addr.ip(),
            SessionRequest::new(
                upf_ids.request_seid(),
                Body::SessionReportRequest(fivegs::downlink_data_notification(2, Some(9))),
            ),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    let (id, msg) = next_request(&mut smf);
    assert_eq!(msg.header.seid, Some(Seid(0x1001)));
    smf.node
        .respond_session(
            id,
            smf_ids.response_seid(),
            Body::SessionReportResponse(SessionReportResponse::new(Cause::REQUEST_ACCEPTED)),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    assert_eq!(
        response(upf.take(), 56).cause(),
        Some(Cause::REQUEST_ACCEPTED)
    );

    // --- release: the response carries the final usage report ---
    smf.node
        .send_session_request(
            now,
            upf.addr.ip(),
            smf_ids.request(Body::SessionDeletionRequest(fivegs::session_deletion())),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    let (id, _) = next_request(&mut upf);
    let mut del = SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED);
    del.usage_report.push(fivegs::final_usage_report(
        1,
        1,
        VolumeMeasurement {
            total_volume: Some(4096),
            ..Default::default()
        },
        (NtpTimestamp(1_000), NtpTimestamp(2_000)),
    ));
    upf.node
        .respond_session(
            id,
            upf_ids.response_seid(),
            Body::SessionDeletionResponse(del),
        )
        .unwrap();
    settle(now, &mut smf, &mut upf);
    let answer = response(smf.take(), 54);
    let Body::SessionDeletionResponse(d) = &answer.body else {
        panic!()
    };
    assert_eq!(
        d.usage_report[0].volume_measurement.unwrap().total_volume,
        Some(4096)
    );
    assert!(
        d.usage_report[0]
            .usage_report_trigger
            .contains(UsageReportTrigger::TERMR)
    );
    // nothing is outstanding: only the heartbeat timer is left
    assert_eq!(
        smf.node.poll_timeout(),
        Some(now + smf.node.config().heartbeat.interval)
    );
}

#[test]
fn a_combined_sgw_u_pgw_u_takes_the_messages_of_sxa_and_of_sxb() {
    // an Sxa bearer and an Sxb bearer pass the checks of the combined interface, which is the union of the two
    let sxa = eps::sxa_session_establishment(&sgw_bearer(None));
    check_on(
        Interface::SxaSxb,
        Body::SessionEstablishmentRequest(sxa),
        eps::ESTABLISHMENT_SEID,
    );
    let sxb = eps::sxb_session_establishment(&eps::PgwBearer {
        pgw_c_node_id: node(1),
        pgw_c_f_seid: smf_fseid(),
        apn: "internet.mnc001.mcc001.gprs",
        pdn_type: PdnType::IPV4,
        ue_ip: rules::ue_ipv4(Ipv4Addr::new(10, 45, 0, 7)),
        s5u_local: rules::choose_teid(true, false),
        sgw: None,
        mbr_kbps: None,
        gbr_kbps: None,
        volume_threshold: None,
    })
    .unwrap();
    check_on(
        Interface::SxaSxb,
        Body::SessionEstablishmentRequest(sxb),
        Seid(0),
    );
    // a message that exists on Sxb only (PFD Management) and the combined interface
    use onwai_pfcp::msg::MessageType;
    assert!(!MessageType(3).applies(Interface::Sxa));
    assert!(MessageType(3).applies(Interface::Sxb));
    assert!(MessageType(3).applies(Interface::SxaSxb));
    // what Sxb requires (Precedence in a Create PDR) is not required of a sender that may be on Sxa, which has no Precedence
    let sxa = eps::sxa_session_establishment(&sgw_bearer(None));
    let m = Message::session(
        eps::ESTABLISHMENT_SEID,
        SeqNo::new(1).unwrap(),
        Body::SessionEstablishmentRequest(sxa),
    );
    assert!(m.encode_for(Interface::Sxa).is_ok());
    assert!(m.encode_for(Interface::SxaSxb).is_ok());
    assert!(m.encode_for(Interface::Sxb).is_err());
}

#[test]
fn sxc_tdf_session_for_an_application() {
    use onwai_pfcp::profile::tdf;
    let session = |ue: Option<UeIpAddress>, mbr, report| tdf::TdfSession {
        tdf_c_node_id: node(1),
        tdf_c_f_seid: smf_fseid(),
        ue_ip: ue,
        application_id: Some(ApplicationId(b"video".to_vec())),
        network_instance: Some(NetworkInstance::from_dotted("internet").unwrap()),
        mbr_kbps: mbr,
        report_traffic_start_stop: report,
    };
    for (ue, mbr, report) in [
        (
            Some(rules::ue_ipv4(Ipv4Addr::new(10, 45, 0, 9))),
            None,
            false,
        ),
        (
            Some(rules::ue_ipv4(Ipv4Addr::new(10, 45, 0, 9))),
            Some((1_000, 8_000)),
            true,
        ),
        // unsolicited application reporting: no UE address in the PDI (clause 5.4.11)
        (None, None, true),
    ] {
        let req = tdf::sxc_session_establishment(&session(ue, mbr, report));
        assert_eq!((req.create_pdr.len(), req.create_far.len()), (2, 2));
        assert_eq!(req.create_urr.len(), usize::from(report));
        assert_eq!(req.create_qer.len(), usize::from(mbr.is_some()));
        // the UE is the destination of what comes from the packet data network, and the source of what it sends
        if ue.is_some() {
            assert!(!req.create_pdr[0].pdi.ue_ip_address[0].destination);
            assert!(req.create_pdr[1].pdi.ue_ip_address[0].destination);
        } else {
            assert!(
                req.create_pdr
                    .iter()
                    .all(|p| p.pdi.ue_ip_address.is_empty())
            );
        }
        // the table of Sxc accepts it, and so does no other interface that lacks what it uses
        check_on(
            Interface::Sxc,
            Body::SessionEstablishmentRequest(req),
            Seid(0),
        );
    }
}

#[test]
fn a_partial_acceptance_needs_the_psucc_feature_of_the_cp_function() {
    // clauses 5.2.9, 6.3.2.3: "Request partially accepted" only if the CP function announced PSUCC, else the UP function rejects
    for (psucc, accepted) in [(false, false), (true, true)] {
        let now = Instant::now();
        let mut smf = Peer::with(1, Role::ControlPlane, |c| {
            if psucc {
                c.cp_features = CpFunctionFeatures::new().with(CpFunctionFeatures::PSUCC);
            }
        });
        let mut upf = Peer::new(2, Role::UserPlane);
        smf.node.setup_association(now, upf.addr).unwrap();
        settle(now, &mut smf, &mut upf);
        smf.take();
        upf.take();
        let smf_ids = SessionIds::new(Seid(0x1001));
        let req = fivegs::pdu_session_establishment(&pdu_session(None)).unwrap();
        smf.node
            .send_session_request(
                now,
                upf.addr.ip(),
                smf_ids.request(Body::SessionEstablishmentRequest(req)),
            )
            .unwrap();
        settle(now, &mut smf, &mut upf);
        let (id, msg) = next_request(&mut upf);
        let Body::SessionEstablishmentRequest(r) = &msg.body else {
            panic!()
        };
        let upf_ids = SessionIds::from_establishment_request(Seid(0x2001), r);
        let mut resp =
            SessionEstablishmentResponse::new(node(2), Cause::REQUEST_PARTIALLY_ACCEPTED);
        let mut failure = pfcp_msg::PartialFailureInformation::new();
        failure.failed_rule_id = Some(FailedRuleId(RuleId::Pdr(PdrId(2))));
        failure.failure_cause = Some(Cause::NO_RESOURCES_AVAILABLE);
        failure.offending_information = vec![OffendingIeInformation {
            ie_type: 85,
            value: vec![1],
        }];
        resp.partial_failure_information.push(failure);
        resp.up_f_seid = Some(Fseid {
            seid: upf_ids.local,
            ipv4: Some("127.0.0.2".parse().unwrap()),
            ipv6: None,
        });
        let r = upf.node.respond_session(
            id,
            upf_ids.response_seid(),
            Body::SessionEstablishmentResponse(resp.clone()),
        );
        if accepted {
            r.unwrap();
        } else {
            assert_eq!(
                r.unwrap_err(),
                NodeError::FeatureNotSupported {
                    peer: smf.addr.ip(),
                    feature: "PSUCC"
                }
            );
            // the request stays open: the rejection can still be sent
            resp.cause = Cause::RULE_CREATION_MODIFICATION_FAILURE;
            // a rejection carries the Cause only (clause 7.2.3.2): the UP F-SEID belongs to an acceptance
            resp.up_f_seid = None;
            resp.partial_failure_information.clear();
            resp.failed_rule_id = Some(FailedRuleId(RuleId::Pdr(PdrId(1))));
            upf.node
                .respond_session(
                    id,
                    upf_ids.response_seid(),
                    Body::SessionEstablishmentResponse(resp),
                )
                .unwrap();
        }
    }
}
