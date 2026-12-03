//! Messages built by an independent implementation (scapy's PFCP layer, `tools/gen_scapy_vectors.py`) must decode here without findings,
//! mean what they were built to mean, and lose nothing: the IEs of the message we encode from the decoded value are the IEs of the
//! original (as sets: the order of IEs is not significant, clause 7.2.1).

use std::time::Duration;

use pfcp_msg::ie::*;
use pfcp_msg::wire::{Header, RawIe, Seid, parse_ies};
use pfcp_msg::{Body, Delivered, GROUPED, Interface, Received, receive};

fn vectors() -> Vec<(String, Interface, Vec<u8>)> {
    include_str!("vectors/scapy.txt")
        .lines()
        .map(|l| {
            let mut f = l.split(" | ");
            let name = f.next().unwrap().to_string();
            let interface = match f.next().unwrap() {
                "N4" => Interface::N4,
                "Sxa" => Interface::Sxa,
                "Sxb" => Interface::Sxb,
                other => panic!("{other}"),
            };
            let hex = f.next().unwrap();
            let data = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            (name, interface, data)
        })
        .collect()
}

/// The IEs with the members of grouped IEs sorted, so that two lists are equal if they hold the same IEs in any order.
fn canonical(ies: &[RawIe]) -> Vec<(u16, Vec<u8>)> {
    let mut v: Vec<(u16, Vec<u8>)> = ies
        .iter()
        .map(|ie| {
            let data = if GROUPED.iter().any(|g| g.ie_type == ie.ie_type) {
                let mut inner = Vec::new();
                for (t, d) in canonical(&parse_ies(&ie.data).expect("members")) {
                    inner.extend_from_slice(&t.to_be_bytes());
                    inner.extend_from_slice(&(d.len() as u16).to_be_bytes());
                    inner.extend_from_slice(&d);
                }
                inner
            } else {
                ie.data.clone()
            };
            (ie.ie_type, data)
        })
        .collect();
    v.sort();
    v
}

fn delivered(name: &str, interface: Interface, data: &[u8]) -> Delivered {
    let mut r = receive(data, interface);
    assert_eq!(r.len(), 1, "{name}");
    match r.remove(0) {
        Received::Delivered(d) => *d,
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn every_vector_decodes_cleanly_and_loses_nothing() {
    let all = vectors();
    assert_eq!(all.len(), 16);
    for (name, interface, data) in &all {
        if name.contains("rejection") {
            continue; // a rejection lacks mandatory IEs on purpose: see its own test
        }
        let d = delivered(name, *interface, data);
        assert!(d.findings.is_empty(), "{name}: {:?}", d.findings);
        let (header, _) = Header::decode(data).unwrap();
        let hlen = header.len();
        let original = canonical(&parse_ies(&data[hlen..]).unwrap());
        let ours = canonical(&d.message.ies().unwrap());
        assert_eq!(
            ours, original,
            "{name}: the IEs we would send are the IEs received"
        );
        // and what we send is valid for the interface
        d.message
            .encode_for(*interface)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

fn find(name: &str) -> Delivered {
    let (n, i, d) = vectors().into_iter().find(|v| v.0 == name).unwrap();
    delivered(&n, i, &d)
}

#[test]
fn n4_establishment_means_what_it_was_built_to_mean() {
    let d = find("session_establishment_request_n4");
    assert_eq!(d.message.header.seid, Some(Seid(0)));
    let Body::SessionEstablishmentRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(r.node_id, NodeId::Ipv4("192.0.2.1".parse().unwrap()));
    assert_eq!(r.cp_f_seid.seid, Seid(0x1001));
    assert_eq!((r.create_pdr.len(), r.create_far.len()), (2, 2));
    let ul = &r.create_pdr[0];
    assert_eq!(ul.pdr_id, PdrId(1));
    assert_eq!(ul.precedence, Some(Precedence(255)));
    assert_eq!(ul.pdi.source_interface, SourceInterface::ACCESS);
    assert_eq!(
        ul.pdi.local_f_teid,
        Some(Fteid::Assigned {
            teid: 0x0100_0001,
            ipv4: Some("192.0.2.2".parse().unwrap()),
            ipv6: None
        })
    );
    assert_eq!(ul.pdi.qfi, vec![Qfi(9)]);
    assert_eq!(
        ul.pdi
            .network_instance
            .as_ref()
            .unwrap()
            .to_dotted()
            .as_deref(),
        Some("internet")
    );
    assert!(ul.outer_header_removal.is_some());
    let dl = &r.create_pdr[1];
    let ue = dl.pdi.ue_ip_address[0];
    assert!(ue.destination);
    assert_eq!(ue.ipv4, Some(UeAddr::Address("10.45.0.7".parse().unwrap())));
    assert_eq!(
        r.create_far[1].apply_action,
        ApplyAction::new()
            .with(ApplyAction::BUFF)
            .with(ApplyAction::NOCP)
    );
    assert_eq!(
        r.create_qer[0].maximum_bitrate,
        Some(Mbr {
            ul_kbps: 100_000,
            dl_kbps: 200_000
        })
    );
    assert_eq!(
        r.create_urr[0].volume_threshold.unwrap().0.total,
        Some(10_000_000)
    );
    assert_eq!(r.pdn_type, Some(PdnType::IPV4));
    assert_eq!(
        r.apn_dnn.as_ref().unwrap().to_dotted().as_deref(),
        Some("internet")
    );
}

#[test]
fn sxa_establishment_asks_for_tunnels_and_forwards_to_the_pgw() {
    let d = find("session_establishment_request_sxa");
    let Body::SessionEstablishmentRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(
        r.create_pdr[0].pdi.local_f_teid,
        Some(Fteid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: None
        })
    );
    let ohc = r.create_far[0]
        .forwarding_parameters
        .as_ref()
        .unwrap()
        .outer_header_creation
        .as_ref()
        .unwrap();
    assert_eq!(ohc.teid, Some(0x5000_0001));
    assert_eq!(ohc.ipv4, Some("192.0.2.50".parse().unwrap()));
}

#[test]
fn responses_and_reports() {
    let d = find("session_establishment_response");
    let Body::SessionEstablishmentResponse(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(
        (r.cause, d.message.header.seid),
        (Cause::REQUEST_ACCEPTED, Some(Seid(0x1001)))
    );
    assert_eq!(r.up_f_seid.unwrap().seid, Seid(0x2001));
    assert_eq!(r.created_pdr[0].pdr_id, Some(PdrId(1)));

    let d = find("session_report_request_dldr");
    let Body::SessionReportRequest(r) = &d.message.body else {
        panic!()
    };
    assert!(r.report_type.contains(ReportType::DLDR));
    let report = r.downlink_data_report.as_ref().unwrap();
    assert_eq!(report.pdr_id, vec![PdrId(2)]);
    assert_eq!(
        report.downlink_data_service_information.unwrap().qfi,
        Some(Qfi(9))
    );

    // message priority in the header, load and overload control information
    let d = find("session_report_request_usar_load_overload");
    assert_eq!(d.message.header.priority.map(|p| p.get()), Some(3));
    let Body::SessionReportRequest(r) = &d.message.body else {
        panic!()
    };
    let l = r.load_control_information.as_ref().unwrap();
    assert_eq!(
        (l.load_control_sequence_number.0, l.load_metric.percent()),
        (7, 40)
    );
    let o = r.overload_control_information.as_ref().unwrap();
    assert_eq!(
        (
            o.overload_control_sequence_number.0,
            o.overload_reduction_metric.percent()
        ),
        (3, 20)
    );
    assert_eq!(
        o.period_of_validity.0.state(),
        TimerState::Running(Duration::from_secs(120))
    );
    let u = &r.usage_report[0];
    assert_eq!(u.urr_id, UrrId(1));
    assert!(u.usage_report_trigger.contains(UsageReportTrigger::VOLTH));
    let v = u.volume_measurement.unwrap();
    assert_eq!(
        (v.total_volume, v.uplink_volume, v.downlink_volume),
        (Some(3000), Some(1000), Some(2000))
    );

    let d = find("session_deletion_response_usage");
    let Body::SessionDeletionResponse(r) = &d.message.body else {
        panic!()
    };
    assert!(
        r.usage_report[0]
            .usage_report_trigger
            .contains(UsageReportTrigger::TERMR)
    );
    assert_eq!(
        r.usage_report[0].volume_measurement.unwrap().total_volume,
        Some(4096)
    );
}

#[test]
fn node_messages() {
    let d = find("heartbeat_request");
    let Body::HeartbeatRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(r.recovery_time_stamp.0, NtpTimestamp(0xe000_0001));
    let d = find("association_setup_request_cp");
    let Body::AssociationSetupRequest(r) = &d.message.body else {
        panic!()
    };
    let cp = r.cp_function_features.as_ref().unwrap();
    assert!(cp.contains(CpFunctionFeatures::LOAD) && cp.contains(CpFunctionFeatures::OVRL));
    let d = find("association_setup_response_up");
    let Body::AssociationSetupResponse(r) = &d.message.body else {
        panic!()
    };
    let up = r.up_function_features.as_ref().unwrap();
    assert!(up.contains(UpFunctionFeatures::FTUP) && up.contains(UpFunctionFeatures::PFDM));
    assert!(!up.contains(UpFunctionFeatures::BUNDL));
}

/// A rejection that carries only Cause, Node ID and Offending IE (clause 7.2.3.2) is accepted as such.
#[test]
fn a_rejection_without_the_other_mandatory_ies() {
    let (_, i, data) = vectors()
        .into_iter()
        .find(|v| v.0 == "session_establishment_rejection")
        .unwrap();
    let r = receive(&data, i);
    match &r[0] {
        Received::RejectedResponse(rr) => assert_eq!(rr.cause, Cause::MANDATORY_IE_INCORRECT),
        Received::Delivered(d) => assert!(d.message.cause().is_some_and(|c| c.is_rejection())),
        other => panic!("{other:?}"),
    }
}
