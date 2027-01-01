//! Step 8 tests: the message layer and clause 7.6. The datagrams are written octet by octet from the figures of clauses 7.2 and 8.2.

use pfcp_ie::*;
use pfcp_msg::*;
use pfcp_wire::{RawIe, Seid, SeqNo, parse_ies};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn seq(n: u32) -> SeqNo {
    SeqNo::new(n).unwrap()
}

const HB_REQ: &str = "20 01 00 0c 00 00 01 00  00 60 00 04 e8 89 7c 30";
const NODE_ID: &str = "00 3c 00 05 00 c0 00 02 01";
const RECOVERY: &str = "00 60 00 04 e8 89 7c 30";

fn as_req(ies: &str) -> Vec<u8> {
    // Association Setup Request, sequence number 7
    let body = hex(ies);
    let mut v = vec![0x20, 0x05, 0, (4 + body.len()) as u8, 0, 0, 7, 0];
    v.extend(body);
    v
}

fn only(mut v: Vec<Received>) -> Received {
    assert_eq!(v.len(), 1, "{v:?}");
    v.remove(0)
}

fn delivered(r: Received) -> Delivered {
    match r {
        Received::Delivered(d) => *d,
        other => panic!("not delivered: {other:?}"),
    }
}

fn node_id() -> NodeId {
    NodeId::Ipv4("192.0.2.1".parse().unwrap())
}

#[test]
fn a_heartbeat_request_is_delivered_and_encodes_back_to_the_same_octets() {
    let buf = hex(HB_REQ);
    let d = delivered(only(receive(&buf, Interface::N4)));
    assert_eq!(d.raw, buf);
    assert!(d.findings.is_empty() && d.notes.is_empty());
    assert!(d.message.is_request() && !d.message.is_session_related());
    let Body::HeartbeatRequest(req) = &d.message.body else {
        panic!("{:?}", d.message.body)
    };
    assert_eq!(req.recovery_time_stamp.0, NtpTimestamp(0xe889_7c30));
    assert_eq!(d.message.encode().unwrap(), buf);
    assert_eq!(d.message.header.seq, seq(1));
}

#[test]
fn an_association_setup_request_decodes_with_typed_fields() {
    let buf = as_req(&format!("{NODE_ID} {RECOVERY}"));
    for i in Interface::ALL {
        let d = delivered(only(receive(&buf, i)));
        let Body::AssociationSetupRequest(req) = &d.message.body else {
            panic!()
        };
        assert_eq!(req.node_id, node_id());
        assert_eq!(d.message.encode().unwrap(), buf);
    }
}

#[test]
fn an_unsupported_version_is_answered_with_the_version_not_supported_response() {
    let r = only(receive(&hex("40 01 00 04 12 34 56 00"), Interface::N4));
    let Received::VersionNotSupported { version, seq: s } = r else {
        panic!("{r:?}")
    };
    assert_eq!((version, s), (2, Some(seq(0x123456))));
    // the response: the header only, our version (1), the sequence number of the message it answers (clause 7.4.4.7)
    assert_eq!(
        Message::version_not_supported(s.unwrap()).encode().unwrap(),
        hex("20 0b 00 04 12 34 56 00")
    );
}

#[test]
fn unknown_unexpected_and_short_messages_are_dropped() {
    assert_eq!(
        only(receive(&hex("20 c8 00 04 00 00 01 00"), Interface::N4)),
        Received::Discarded(Discard::UnknownMessageType(200))
    );
    // PFD Management (type 3) does not exist on Sxa (Table 7.3-1)
    let pfd = hex("20 03 00 04 00 00 01 00");
    assert_eq!(
        only(receive(&pfd, Interface::Sxa)),
        Received::Discarded(Discard::NotOnInterface(3))
    );
    assert!(matches!(
        only(receive(&pfd, Interface::N4)),
        Received::Delivered(_)
    ));
    assert_eq!(
        only(receive(&hex("20 01 00"), Interface::N4)),
        Received::Discarded(Discard::TooShort)
    );
    assert_eq!(
        only(receive(&[], Interface::N4)),
        Received::Discarded(Discard::TooShort)
    );
}

#[test]
fn a_missing_mandatory_ie_is_answered_with_cause_66_and_the_offending_ie() {
    let buf = as_req(RECOVERY); // no Node ID
    let Received::BadRequest(b) = only(receive(&buf, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.offending_ie, b.respond),
        (Cause::MANDATORY_IE_MISSING, Some(60), true)
    );
    assert_eq!(b.header.seq, seq(7));
    // the response: type 6, same sequence number; it needs the IEs of a response that the rejection does not replace
    let own = vec![
        node_id().to_raw().unwrap(),
        RecoveryTimeStamp(NtpTimestamp(1)).to_raw().unwrap(),
    ];
    let resp = b.response(own, None).expect("a response is due").unwrap();
    assert_eq!(
        (resp.message_type(), resp.header.seq, resp.header.seid),
        (6, seq(7), None)
    );
    assert_eq!(resp.cause(), Some(Cause::MANDATORY_IE_MISSING));
    let bytes = resp.encode().unwrap();
    let back = delivered(only(receive(&bytes, Interface::N4)));
    assert_eq!(back.message, resp);
    // without the plain fields of the response type it cannot be built
    assert!(b.response(vec![], None).unwrap().is_err());
}

#[test]
fn an_ie_that_is_longer_than_the_message_is_cause_68() {
    // Node ID announces 9 octets and only 2 are left
    let buf = as_req("00 3c 00 09 00 c0");
    let Received::BadRequest(b) = only(receive(&buf, Interface::N4)) else {
        panic!()
    };
    assert_eq!((b.cause, b.offending_ie), (Cause::INVALID_LENGTH, Some(60)));
    // a mandatory IE of the wrong size: Recovery Time Stamp of 3 octets
    let buf = as_req(&format!("{NODE_ID} 00 60 00 03 e8 89 7c"));
    let Received::BadRequest(b) = only(receive(&buf, Interface::N4)) else {
        panic!()
    };
    assert_eq!((b.cause, b.offending_ie), (Cause::INVALID_LENGTH, Some(96)));
    // a mandatory IE with a value that is not allowed: Node ID of a spare type
    let buf = as_req(&format!("00 3c 00 05 07 c0 00 02 01 {RECOVERY}"));
    let Received::BadRequest(b) = only(receive(&buf, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.offending_ie),
        (Cause::MANDATORY_IE_INCORRECT, Some(60))
    );
}

#[test]
fn the_heartbeat_request_gets_no_error_response() {
    let Received::BadRequest(b) = only(receive(&hex("20 01 00 04 00 00 01 00"), Interface::N4))
    else {
        panic!()
    };
    assert_eq!((b.cause, b.respond), (Cause::MANDATORY_IE_MISSING, false));
    assert!(b.response(vec![], None).is_none());
}

#[test]
fn a_datagram_length_that_disagrees_with_the_header_is_cause_68() {
    let ok = as_req(&format!("{NODE_ID} {RECOVERY}"));
    // an octet too many (clause 7.6.3)
    let mut long = ok.clone();
    long.push(0);
    let Received::BadRequest(b) = only(receive(&long, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.offending_ie, b.header.seq),
        (Cause::INVALID_LENGTH, None, seq(7))
    );
    // an octet too few: the header can still be read, so the request can be answered
    let short = &ok[..ok.len() - 1];
    let Received::BadRequest(b) = only(receive(short, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.header.message_type, b.header.seq),
        (Cause::INVALID_LENGTH, 5, seq(7))
    );
    // a message whose Length is more than what is there is judged by its type as any other: found by the fuzzer, a truncated PFD
    // Management Request (not defined on Sxa, clause 7.6.5) was answered with Cause 68 and an unknown type (clause 7.6.4) too
    let truncated = hex("20 03 00 09 00 00 01 00 00 13");
    assert_eq!(
        only(receive(&truncated, Interface::Sxa)),
        Received::Discarded(Discard::NotOnInterface(3))
    );
    assert!(matches!(
        only(receive(&truncated, Interface::N4)),
        Received::BadRequest(_)
    ));
    assert_eq!(
        only(receive(
            &hex("20 c8 00 09 00 00 01 00 00 13"),
            Interface::N4
        )),
        Received::Discarded(Discard::UnknownMessageType(200))
    );
    // the same problem in a response is not answered: stop retransmitting
    let mut resp = hex("20 06 00 0c 00 00 07 00 00 13 00 01 01");
    resp.truncate(12);
    let r = only(receive(&resp, Interface::N4));
    assert!(
        matches!(
            r,
            Received::BadResponse(BadResponse {
                cause: Cause::INVALID_LENGTH,
                ..
            })
        ),
        "{r:?}"
    );
}

#[test]
fn a_response_that_cannot_be_used_stops_the_retransmissions() {
    // Association Setup Response with a Cause of length 0 (and no Node ID)
    let r = only(receive(
        &hex("20 06 00 08 00 00 09 00 00 13 00 00"),
        Interface::N4,
    ));
    let Received::BadResponse(b) = r else {
        panic!("{r:?}")
    };
    assert_eq!(b.header.seq, seq(9));
    // accepted but without the Recovery Time Stamp: mandatory IE missing
    let accepted = format!("{NODE_ID} 00 13 00 01 01");
    let mut v = hex("20 06 00 12 00 00 09 00");
    v.extend(hex(&accepted));
    let Received::BadResponse(b) = only(receive(&v, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.offending_ie),
        (Cause::MANDATORY_IE_MISSING, Some(96))
    );
    // a rejection may leave the rest out (clause 7.2.3.2): kept raw
    let rejected = format!("{NODE_ID} 00 13 00 01 40");
    let mut v = hex("20 06 00 12 00 00 09 00");
    v.extend(hex(&rejected));
    let Received::RejectedResponse(r) = only(receive(&v, Interface::N4)) else {
        panic!()
    };
    assert_eq!((r.cause, r.header.seq, r.ies.len()), (Cause(64), seq(9), 2));
    assert_eq!(r.raw, v);
}

#[test]
fn unknown_and_repeated_ies_are_kept_and_reported() {
    let mut buf = hex("20 01 00 14 00 00 01 00  00 60 00 04 e8 89 7c 30  7f f0 00 04 de ad be ef");
    let d = delivered(only(receive(&buf, Interface::N4)));
    assert_eq!(d.findings.len(), 1);
    assert_eq!(
        (d.findings[0].ie_type, &d.findings[0].kind),
        (0x7ff0, &FindingKind::NotDefinedHere)
    );
    assert_eq!(
        d.message.encode().unwrap(),
        buf,
        "the unknown IE is written back"
    );
    // the Recovery Time Stamp twice: the first counts
    buf = hex("20 01 00 14 00 00 01 00  00 60 00 04 00 00 00 01  00 60 00 04 00 00 00 02");
    let d = delivered(only(receive(&buf, Interface::N4)));
    let Body::HeartbeatRequest(req) = &d.message.body else {
        panic!()
    };
    assert_eq!(req.recovery_time_stamp.0, NtpTimestamp(1));
    assert_eq!(d.findings[0].kind, FindingKind::Repeated);
    // a malformed repetition of a mandatory IE is ignored like any other repetition (clause 7.6.10): the first one is good
    buf = hex("20 01 00 13 00 00 01 00  00 60 00 04 00 00 00 01  00 60 00 03 00 00 02");
    let d = delivered(only(receive(&buf, Interface::N4)));
    let Body::HeartbeatRequest(req) = &d.message.body else {
        panic!()
    };
    assert_eq!(req.recovery_time_stamp.0, NtpTimestamp(1));
}

#[test]
fn the_seid_flag_must_fit_the_message_type() {
    // a Heartbeat Request with a SEID (S = 1): usable, but noted
    let buf = hex("21 01 00 14 00 00 00 00 00 00 00 00  00 00 01 00  00 60 00 04 e8 89 7c 30");
    let d = delivered(only(receive(&buf, Interface::N4)));
    assert_eq!(d.notes, vec![Note::SeidFlag { expected: false }]);
    // ... and it cannot be sent that way
    assert!(d.message.encode().is_err());
    // a session message without SEID cannot either
    let m = Message {
        header: pfcp_wire::Header::node(54, seq(1)),
        body: Body::SessionDeletionRequest(SessionDeletionRequest::new()),
    };
    assert!(m.encode().is_err());
}

#[test]
fn bundled_messages_are_handled_one_by_one() {
    let m1 = Message::session(
        Seid(0x11),
        seq(1),
        Body::SessionDeletionRequest(SessionDeletionRequest::new()),
    );
    let mut del2 = SessionDeletionRequest::new();
    del2.extra
        .push(RawIe::vendor(0x8000, 0x1234, vec![1, 2, 3]).unwrap());
    let m2 = Message::session(Seid(0x22), seq(2), Body::SessionDeletionRequest(del2));
    let buf = encode_bundle(&[m1.clone(), m2.clone()]).unwrap();
    assert_eq!(buf[0] & 0x04, 0x04, "FO on the first message");
    assert_eq!(buf[16] & 0x04, 0, "no FO on the last one");
    assert_eq!(buf.len(), 16 + 16 + 9);
    let out = receive(&buf, Interface::N4);
    assert_eq!(out.len(), 2);
    assert_eq!(
        delivered(out[0].clone()).message,
        Message {
            header: pfcp_wire::Header {
                follow_on: true,
                ..m1.header
            },
            body: m1.body.clone()
        }
    );
    assert_eq!(delivered(out[1].clone()).message, m2);
    // the second one is cut short: the first is still delivered, the second answered as a bad request
    let out = receive(&buf[..buf.len() - 2], Interface::N4);
    assert_eq!(out.len(), 2);
    assert!(matches!(out[0], Received::Delivered(_)));
    let Received::BadRequest(b) = &out[1] else {
        panic!("{:?}", out[1])
    };
    assert_eq!((b.cause, b.header.seq), (Cause::INVALID_LENGTH, seq(2)));
    // node related messages are not bundled
    let hb = Message::node(
        seq(3),
        Body::HeartbeatRequest(HeartbeatRequest::new(RecoveryTimeStamp(NtpTimestamp(1)))),
    );
    assert!(encode_bundle(&[hb]).is_err());
}

fn minimal_session_establishment() -> SessionEstablishmentRequest {
    let mut req = SessionEstablishmentRequest::new(
        node_id(),
        Fseid {
            seid: Seid(0xabc),
            ipv4: Some("192.0.2.1".parse().unwrap()),
            ipv6: None,
        },
    );
    req.create_pdr
        .push(CreatePdr::new(PdrId(1), Pdi::new(SourceInterface::ACCESS)));
    // a FAR that forwards needs its Forwarding Parameters (Table 7.5.2.3-1), so this one drops
    req.create_far.push(CreateFar::new(
        FarId(1),
        ApplyAction::new().with(ApplyAction::DROP),
    ));
    req
}

#[test]
fn mandatory_ies_are_checked_for_the_interface_they_arrive_on() {
    let msg = |req| Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req));
    let m = msg(minimal_session_establishment());
    // Precedence is mandatory in Create PDR on Sxb, Sxc, N4 and N4mb, and not applicable on Sxa
    let n4 = m.check(Interface::N4).unwrap();
    assert!(
        n4.missing.contains(&Missing {
            ie_type: 29,
            cause: Cause::MANDATORY_IE_MISSING
        }),
        "{n4:?}"
    );
    assert!(
        m.check(Interface::Sxa)
            .unwrap()
            .missing
            .iter()
            .all(|x| x.ie_type != 29)
    );
    // on the wire, a receiver on N4 rejects it
    let bytes = m.encode().unwrap();
    let Received::BadRequest(b) = only(receive(&bytes, Interface::N4)) else {
        panic!()
    };
    assert_eq!(
        (b.cause, b.offending_ie),
        (Cause::MANDATORY_IE_MISSING, Some(29))
    );
    assert!(matches!(
        only(receive(&bytes, Interface::Sxa)),
        Received::Delivered(_)
    ));
    // with the Precedence it passes on N4 ...
    let mut req = minimal_session_establishment();
    req.create_pdr[0].precedence = Some(Precedence(100));
    let m = msg(req);
    let n4 = m.check(Interface::N4).unwrap();
    assert!(n4.missing.is_empty(), "{n4:?}");
    assert!(m.encode_for(Interface::N4).is_ok());
    // ... and on Sxa the same IE is one that the table does not define: reported, and refused when sending
    let sxa = m.check(Interface::Sxa).unwrap();
    assert!(
        sxa.findings
            .iter()
            .any(|f| f.ie_type == 29 && f.kind == FindingKind::NotOnThisInterface(Interface::Sxa)),
        "{sxa:?}"
    );
    assert!(matches!(
        m.encode_for(Interface::Sxa),
        Err(SendError::NotApplicable(_))
    ));
    let d = delivered(only(receive(&m.encode().unwrap(), Interface::Sxa)));
    assert!(
        d.findings
            .iter()
            .any(|f| f.kind == FindingKind::NotOnThisInterface(Interface::Sxa))
    );
}

#[test]
fn a_mandatory_part_of_a_conditional_ie_is_conditional() {
    // an Update FAR (conditional in the Session Modification Request) without its mandatory FAR ID: Cause 67
    let far = RawIe::new(10, vec![]).unwrap();
    let c = check_message_ies(52, &[far], Interface::N4);
    assert!(
        c.missing.contains(&Missing {
            ie_type: 108,
            cause: Cause::CONDITIONAL_IE_MISSING
        }),
        "{c:?}"
    );
}

#[test]
fn sending_what_an_interface_does_not_have_is_refused() {
    let pfd = Message::node(
        seq(1),
        Body::PfdManagementRequest(PfdManagementRequest::new()),
    );
    assert!(matches!(
        pfd.encode_for(Interface::Sxa),
        Err(SendError::NotOnInterface {
            message_type: 3,
            interface: Interface::Sxa
        })
    ));
    assert!(pfd.encode_for(Interface::N4).is_ok());
    let m = Message::session(
        Seid(0),
        seq(1),
        Body::SessionEstablishmentRequest(minimal_session_establishment()),
    );
    assert!(matches!(
        m.encode_for(Interface::N4),
        Err(SendError::Missing(_))
    ));
}

// ---- the whole pipeline over every message type ----

fn sample_ie(f: &FieldSpec) -> RawIe {
    if f.grouped {
        let spec = GROUPED.iter().find(|g| g.ie_type == f.ie_type).unwrap();
        let mut w = pfcp_wire::Writer::new();
        for fld in spec.fields {
            for _ in 0..if fld.multi { 2 } else { 1 } {
                sample_ie(fld).encode(&mut w).unwrap();
            }
        }
        RawIe::new(f.ie_type, w.into_vec()).unwrap()
    } else {
        RawIe::new(f.ie_type, sample_value(f.ie_type).unwrap()).unwrap()
    }
}

/// A fully populated datagram of every message type, header included.
fn every_message() -> Vec<(u8, &'static str, Vec<u8>)> {
    MESSAGES
        .iter()
        .map(|m| {
            let mut body = pfcp_wire::Writer::new();
            for f in m.fields {
                for _ in 0..if f.multi { 2 } else { 1 } {
                    sample_ie(f).encode(&mut body).unwrap();
                }
            }
            let h = if is_session_related(m.message_type) {
                pfcp_wire::Header::session(
                    m.message_type,
                    Seid(0x0102_0304_0506_0708),
                    seq(0x00ab_cdef),
                )
            } else {
                pfcp_wire::Header::node(m.message_type, seq(0x00ab_cdef))
            };
            let mut out = pfcp_wire::Writer::new();
            h.encode(body.len(), &mut out).unwrap();
            out.put_bytes(body.as_slice());
            (m.message_type, m.name, out.into_vec())
        })
        .collect()
}

#[test]
fn every_message_type_goes_through_receive_and_encode_unchanged() {
    for (t, name, bytes) in every_message() {
        for i in Interface::ALL {
            let r = only(receive(&bytes, i));
            if !MessageType(t).applies(i) {
                assert_eq!(
                    r,
                    Received::Discarded(Discard::NotOnInterface(t)),
                    "{name} on {}",
                    i.name()
                );
                continue;
            }
            let d = match r {
                Received::Delivered(d) => *d,
                other => panic!("{name} on {}: {other:?}", i.name()),
            };
            assert_eq!(d.raw, bytes);
            assert!(d.notes.is_empty(), "{name}: {:?}", d.notes);
            assert_eq!(
                d.message.encode().unwrap(),
                bytes,
                "{name} on {}: not byte-identical",
                i.name()
            );
            // every field is filled here: the IEs that are not on the interface, the Transport Level Marking next to its excluder, and
            // the Weights and Priorities of a Create MAR that has all of them
            assert!(
                d.findings.iter().all(|f| matches!(
                    f.kind,
                    FindingKind::NotOnThisInterface(_)
                        | FindingKind::ExcludedBy(_)
                        | FindingKind::PriorityNotForSteeringMode
                        | FindingKind::PriorityNotDifferent
                        | FindingKind::WeightsNotHundred
                        | FindingKind::ThresholdsNotOne
                )),
                "{name}: {:?}",
                d.findings
            );
        }
    }
}

/// A small deterministic generator (xorshift).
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
fn receive_survives_damaged_and_random_datagrams() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut classes = std::collections::HashSet::new();
    let good = every_message();
    for round in 0..3000 {
        let mut buf = if round % 3 == 0 {
            // random octets, sometimes with a plausible first octet
            let n = (rng.next() % 120) as usize;
            let mut b: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            if let (Some(f), true) = (b.first_mut(), rng.next().is_multiple_of(2)) {
                *f = 0x20 | (*f & 0x07);
            }
            b
        } else {
            good[(rng.next() as usize) % good.len()].2.clone()
        };
        if round % 3 == 1 && !buf.is_empty() {
            let n = 1 + rng.next() % 4;
            for _ in 0..n {
                let i = (rng.next() as usize) % buf.len();
                buf[i] ^= 1 << (rng.next() % 8);
            }
        } else if round % 3 == 2 && !buf.is_empty() {
            buf.truncate((rng.next() as usize) % buf.len());
        }
        for i in Interface::ALL {
            for r in receive(&buf, i) {
                classes.insert(std::mem::discriminant(&r));
                if let Received::Delivered(d) = &r {
                    // whatever was delivered can be encoded again (it may differ in IE order or spare bits, but must not fail or panic)
                    let _ = d.message.encode();
                    let _ = d.message.check(i);
                }
            }
        }
    }
    assert!(
        classes.len() >= 5,
        "the damage should reach many outcomes, got {}",
        classes.len()
    );
}

#[test]
fn a_null_length_control_information_in_an_association_update_is_a_removal_not_a_missing_ie() {
    // Clock Drift Control Information (type 203) with a null length stops the clock drift reporting (clause 5.26.4)
    let drift = RawIe::new(203, vec![]).unwrap();
    let node = RawIe::new(60, vec![0, 127, 0, 0, 1]).unwrap();
    let c = check_message_ies(7, &[node, drift], Interface::N4);
    assert!(c.missing.is_empty(), "{c:?}");
}

fn tlv(t: u16, content: &[u8]) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend_from_slice(&(content.len() as u16).to_be_bytes());
    v.extend_from_slice(content);
    v
}

#[test]
fn a_header_handling_reporting_control_info_with_only_its_id_is_a_removal() {
    // Create FAR > Forwarding Parameters > Header Handling Control Rule > Header Handling Reporting Control Info
    let id = sample_value(ReportingEndpointId::TYPE).unwrap();
    let other = sample_value(MinimumWaitTime::TYPE).unwrap();
    let nest = |reporting: Vec<u8>| {
        let rule = tlv(
            361,
            &tlv(HeaderHandlingReportingControlInfo::IE_TYPE, &reporting),
        );
        let fwd = tlv(ForwardingParameters::IE_TYPE, &rule);
        let far = tlv(CreateFar::IE_TYPE, &fwd);
        parse_ies(&far).unwrap()
    };
    let only_id = tlv(ReportingEndpointId::TYPE, &id);
    let missing_uri = |ies: &[RawIe]| {
        check_message_ies(50, ies, Interface::N4)
            .missing
            .iter()
            .any(|m| m.ie_type == EventNotificationUri::TYPE)
    };
    // with only the ID: a removal, nothing is missing inside it
    assert!(!missing_uri(&nest(only_id.clone())));
    // with the ID and something else it is an instance like any other, and its Event Notification URI is missing
    let mut more = only_id;
    more.extend(tlv(MinimumWaitTime::TYPE, &other));
    assert!(missing_uri(&nest(more)));
}

#[test]
fn inside_an_update_rule_a_grouped_ie_with_a_null_length_is_a_removal() {
    // Update URR > Aggregated URRs with a null length removes the aggregation (clause 5.2.1); Aggregated URRs (Sxb) has mandatory parts
    let urr_id = sample_value(UrrId::TYPE).unwrap();
    let mut content = tlv(UrrId::TYPE, &urr_id);
    content.extend(tlv(AggregatedUrrs::IE_TYPE, &[]));
    let ies = parse_ies(&tlv(UpdateUrr::IE_TYPE, &content)).unwrap();
    let c = check_message_ies(52, &ies, Interface::Sxb);
    assert!(
        !c.missing
            .iter()
            .any(|m| m.ie_type == AggregatedUrrId::TYPE || m.ie_type == Multiplier::TYPE),
        "{c:?}"
    );
    // in a Create URR the same empty IE is an instance with its mandatory parts missing
    let mut content = tlv(UrrId::TYPE, &urr_id);
    content.extend(tlv(AggregatedUrrs::IE_TYPE, &[]));
    let ies = parse_ies(&tlv(CreateUrr::IE_TYPE, &content)).unwrap();
    let c = check_message_ies(50, &ies, Interface::Sxb);
    assert!(
        c.missing.iter().any(|m| m.ie_type == AggregatedUrrId::TYPE),
        "{c:?}"
    );
}

#[test]
fn a_malformed_repetition_inside_a_mandatory_group_is_ignored_too() {
    // Session Establishment Request: Node ID, F-SEID, Create PDR (PDR ID, Precedence, a good PDI, then a second PDI whose Source
    // Interface has a null length), Create FAR. Only the first PDI counts (clause 7.6.10), so the request is good.
    let b = hex(concat!(
        "21 32 00 5b  00 00 00 00 00 00 00 00  00 00 01 00  ",
        "00 3c 00 05 00 0a 00 00 01  ",
        "00 39 00 0d 02 00 00 00 00 00 00 00 01 0a 00 00 02  ",
        "00 01 00 1f  00 38 00 02 00 01  00 1d 00 04 00 00 00 64  00 02 00 05 00 14 00 01 00  00 02 00 04 00 14 00 00  ",
        "00 03 00 0e  00 6c 00 04 00 00 00 01  00 2c 00 02 01 00"
    ));
    let out = receive(&b, Interface::N4);
    let d = delivered(only(out));
    assert!(
        d.findings.iter().any(|f| f.kind == FindingKind::Repeated),
        "{:?}",
        d.findings
    );
    // the same with the bad PDI first is a request with a malformed mandatory IE
    let bad_first = hex(concat!(
        "21 32 00 5b  00 00 00 00 00 00 00 00  00 00 01 00  ",
        "00 3c 00 05 00 0a 00 00 01  ",
        "00 39 00 0d 02 00 00 00 00 00 00 00 01 0a 00 00 02  ",
        "00 01 00 1f  00 38 00 02 00 01  00 1d 00 04 00 00 00 64  00 02 00 04 00 14 00 00  00 02 00 05 00 14 00 01 00  ",
        "00 03 00 0e  00 6c 00 04 00 00 00 01  00 2c 00 02 01 00"
    ));
    assert!(matches!(
        only(receive(&bad_first, Interface::N4)),
        Received::BadRequest(_)
    ));
}

#[test]
fn a_null_length_leaf_ie_in_an_update_rule_is_kept_as_it_came() {
    // clause 5.6.3: a URR ID or QER ID with length 0 in an Update PDR stops the URRs / QERs of that PDR. The leaf codec cannot decode
    // an empty URR ID, so the IE stays in `extra` (the receiver reads the removal there) and is written back as it came.
    let b = hex(concat!(
        "21 34 00 1a  00 00 00 00 00 00 00 01  00 00 01 00  ",
        "00 09 00 0a  00 38 00 02 00 01  00 51 00 00"
    ));
    let d = delivered(only(receive(&b, Interface::N4)));
    let Body::SessionModificationRequest(r) = &d.message.body else {
        panic!()
    };
    assert_eq!(
        d.findings
            .iter()
            .map(|f| (f.ie_type, f.kind.clone()))
            .collect::<Vec<_>>(),
        vec![(81, FindingKind::NullLength)],
        "a removal, not a malformed IE"
    );
    assert!(r.update_pdr[0].urr_id.is_empty());
    assert_eq!(r.update_pdr[0].extra, vec![RawIe::new(81, vec![]).unwrap()]);
    assert_eq!(d.message.encode().unwrap(), b);
    // and it is built the same way
    let mut upd = UpdatePdr::new(PdrId(1));
    upd.extra.push(RawIe::new(81, vec![]).unwrap());
    let mut smr = SessionModificationRequest::new();
    smr.update_pdr.push(upd);
    let m = Message::session(Seid(1), seq(1), Body::SessionModificationRequest(smr));
    assert_eq!(m.encode().unwrap(), b);
}

/// "When present, this IE shall contain the list of all the URR IDs / QER IDs to be associated to the PDR" (Table 7.5.4.2-1): the Update
/// PDR carries several of them, as the Create PDR does.
#[test]
fn an_update_pdr_carries_a_list_of_urr_ids_and_qer_ids() {
    let mut upd = UpdatePdr::new(PdrId(1));
    upd.urr_id = vec![UrrId(1), UrrId(2)];
    upd.qer_id = vec![QerId(3), QerId(4), QerId(5)];
    let back = regroup(&upd);
    assert_eq!(back.urr_id, vec![UrrId(1), UrrId(2)]);
    assert_eq!(back.qer_id, vec![QerId(3), QerId(4), QerId(5)]);
    let mut access = UpdateThreeGppAccessForwardingActionInformation::new();
    access.urr_id = vec![UrrId(7), UrrId(8)];
    assert_eq!(regroup(&access).urr_id.len(), 2);
    // "The CP function shall provide the full set of Additional Monitoring Times IE(s)" (Table 7.5.4.4-1)
    let mut amt = AdditionalMonitoringTime::new();
    amt.monitoring_time = Some(MonitoringTime(pfcp_ie::NtpTimestamp(0xe889_7c30)));
    let mut urr = UpdateUrr::new();
    urr.additional_monitoring_time = vec![amt.clone(), amt];
    assert_eq!(regroup(&urr).additional_monitoring_time.len(), 2);
}

/// The Session Modification Response has an IE type of its own for the Packet Rate Status Report (264, Table 7.5.5.4-1 and Table 8.1.2-1),
/// as it has for the Usage Report; 252 is the one of the Deletion Response and the Report Request.
#[test]
fn the_modification_response_has_its_own_packet_rate_status_report() {
    let mut report = PacketRateStatusReportSessionModificationResponse::new();
    report.qer_id = Some(QerId(1));
    report.packet_rate_status = Some(PacketRateStatus {
        remaining_uplink: Some(5),
        validity_time: Some(0xe889_7c30_0000_0000),
        ..Default::default()
    });
    let mut r = SessionModificationResponse::new(Cause::REQUEST_ACCEPTED);
    r.packet_rate_status_report = vec![report];
    let bytes = Message::session(Seid(1), seq(3), Body::SessionModificationResponse(r))
        .encode_for(Interface::N4)
        .unwrap();
    let d = delivered(only(receive(&bytes, Interface::N4)));
    assert!(d.findings.is_empty(), "{:?}", d.findings);
    let Body::SessionModificationResponse(back) = &d.message.body else {
        panic!()
    };
    assert_eq!(back.packet_rate_status_report.len(), 1);
    // the IE type on the wire is 264
    assert!(bytes.windows(2).any(|w| w == [0x01, 0x08]));
    assert!(!bytes.windows(2).any(|w| w == [0x00, 0xfc]));
}

/// Encode the IEs of a grouped IE or message body, decode them again and require that nothing is reported and the same octets come out.
fn regroup<G: Grouped + PartialEq + std::fmt::Debug>(g: &G) -> G {
    let mut w = pfcp_wire::Writer::new();
    g.encode_ies(&mut w).unwrap();
    let ies = parse_ies(w.as_slice()).unwrap();
    let mut ctx = Ctx::new();
    let back = G::decode_ies(&ies, &mut ctx).unwrap();
    assert!(ctx.findings.is_empty(), "{:?}", ctx.findings);
    assert!(back.extra().is_empty(), "{:?}", back.extra());
    let mut w2 = pfcp_wire::Writer::new();
    back.encode_ies(&mut w2).unwrap();
    assert_eq!(w2.as_slice(), w.as_slice());
    back
}

#[test]
fn the_ies_that_the_tables_allow_several_times_are_not_reported_as_repeated() {
    // Create PDR: "Two IEs with the same IE type shall be present to represent UE IPv4 Address Pool Identity and UE IPv6 Address
    // Pool Identity", the IPv4 one first (Table 7.5.2.2-1)
    let mut pdr = CreatePdr::new(PdrId(1), Pdi::new(SourceInterface::ACCESS));
    pdr.ue_ip_address_pool_identity = vec![
        UeIpAddressPoolIdentity(b"pool4".to_vec()),
        UeIpAddressPoolIdentity(b"pool6".to_vec()),
    ];
    assert_eq!(regroup(&pdr).ue_ip_address_pool_identity.len(), 2);

    // Ethernet Packet Filter: "This IE may be present up to 16 times" (Table 7.5.2.2-3)
    let mut f = EthernetPacketFilter::new();
    f.mac_address = (0..16u8)
        .map(|i| MacAddress {
            source: Some(MacMatch::single(Mac([0, 0, 0, 0, 0, i]))),
            destination: None,
        })
        .collect();
    assert_eq!(regroup(&f).mac_address.len(), 16);

    // Downlink Data Report: "One IE with this type shall be included per PDR ID reported in the message" (Table 7.5.8.2-1)
    let mut d = DownlinkDataReport::new();
    d.pdr_id = vec![PdrId(1), PdrId(2)];
    d.downlink_data_service_information = [9u8, 5]
        .iter()
        .map(|&q| DownlinkDataServiceInformation {
            paging_policy_indication: None,
            qfi: Some(Qfi(q)),
            dl_data_packets_size: None,
        })
        .collect();
    assert_eq!(regroup(&d).downlink_data_service_information.len(), 2);

    // Access Availability Report: "Up to two IEs with the same IE type" (Table 7.5.8.6-2), and the same two in a Session
    // Modification Request (Table 7.5.4.1-1)
    let both = [
        AccessAvailabilityInformation {
            access_type: AccessAvailabilityInformation::ACCESS_3GPP,
            availability_status: AccessAvailabilityInformation::BECAME_UNAVAILABLE,
        },
        AccessAvailabilityInformation {
            access_type: AccessAvailabilityInformation::ACCESS_NON_3GPP,
            availability_status: AccessAvailabilityInformation::BECAME_UNAVAILABLE,
        },
    ];
    let mut r = AccessAvailabilityReport::new();
    r.access_availability_information = both.to_vec();
    assert_eq!(regroup(&r).access_availability_information.len(), 2);
    let mut m = SessionModificationRequest::new();
    m.access_availability_information = both.to_vec();
    assert_eq!(regroup(&m).access_availability_information.len(), 2);

    // MPQUIC Parameters: "Two IEs with the same IE type may be included", one for MPQUIC-IP and one for MPQUIC-UDP (Table 7.5.3.7-5)
    let proxy = |port| {
        MpquicAddressInformation(ProxyAddress {
            proxy_type: 0,
            port,
            ipv4: Some([192, 0, 2, 1].into()),
            ipv6: None,
        })
    };
    let mut q = MpquicParameters::new();
    q.mpquic_link_specific_ip_address = Some(LinkSpecificMultipathIpAddress {
        ipv4_3gpp: Some([192, 0, 2, 2].into()),
        ..Default::default()
    });
    q.mpquic_address_information = vec![proxy(4433), proxy(4434)];
    assert_eq!(regroup(&q).mpquic_address_information.len(), 2);
}

#[test]
fn an_extended_transport_level_marking_excludes_the_transport_level_marking() {
    // "When this IE is present, the Transport Level Marking IE shall not be present" (Table 7.5.2.3-2)
    let tos = TosTrafficClass {
        value: 0x28,
        mask: 0xfc,
    };
    let mut far = CreateFar::new(FarId(1), ApplyAction::new().with(ApplyAction::FORW));
    let mut fwd = ForwardingParameters::new();
    fwd.destination_interface = Some(DestinationInterface::CORE);
    fwd.transport_level_marking = Some(TransportLevelMarking(tos));
    far.forwarding_parameters = Some(fwd);
    let mut req = minimal_session_establishment();
    req.create_pdr[0].precedence = Some(Precedence(100));
    req.create_far = vec![far];
    let alone = Message::session(
        Seid(0),
        seq(5),
        Body::SessionEstablishmentRequest(req.clone()),
    );
    assert!(alone.encode_for(Interface::N4).is_ok());
    // both: refused when sending, reported when received
    let mut ext = ExtendedTransportLevelMarking::new();
    ext.transport_level_marking = Some(TransportLevelMarking(tos));
    ext.associated_pdu_set_importance_values =
        Some(PduSetImportance::new().with(PduSetImportance::PSI1));
    req.create_far[0]
        .forwarding_parameters
        .as_mut()
        .unwrap()
        .extended_transport_level_marking
        .push(ext);
    let both = Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req));
    let Err(SendError::NotApplicable(findings)) = both.encode_for(Interface::N4) else {
        panic!("sent although both IEs are present")
    };
    assert_eq!(
        findings,
        vec![Finding {
            parent: "Forwarding Parameters",
            ie_type: 30,
            kind: FindingKind::ExcludedBy(383),
        }]
    );
    let d = delivered(only(receive(&both.encode().unwrap(), Interface::N4)));
    assert!(
        d.findings
            .iter()
            .any(|f| f.kind == FindingKind::ExcludedBy(383)),
        "{:?}",
        d.findings
    );
}

#[test]
fn a_mar_keeps_its_thresholds_and_its_mode_indicator_apart_and_its_transport_mode_to_mpquic() {
    // "NOTE 2: The Threshold Values IE and the Steering Mode Indicator IE shall not be present together"; the Transport Mode "shall be
    // present ... if the Steering Functionality is set to the MPQUIC-UDP, MPQUIC-IP or MPQUIC-E ... In all other cases, this IE shall
    // be absent" (Table 7.5.2.8-1)
    let mar = |functionality: SteeringFunctionality| {
        let mut m = CreateMar::new();
        m.mar_id = Some(MarId(1));
        m.steering_functionality = Some(functionality);
        m.steering_mode = Some(SteeringMode::LOAD_BALANCING);
        m
    };
    let message = |m: CreateMar| {
        let mut req = minimal_session_establishment();
        req.create_pdr[0].precedence = Some(Precedence(100));
        req.create_mar = vec![m];
        Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
    };
    let thresholds = Thresholds {
        rtt_ms: Some(50),
        packet_loss_rate: None,
    };
    let indicator = SteeringModeIndicator::new().with(SteeringModeIndicator::ALBI);
    assert!(
        message(mar(SteeringFunctionality::MPTCP))
            .encode_for(Interface::N4)
            .is_ok()
    );
    let mut m = mar(SteeringFunctionality::MPTCP);
    m.threshold_values = Some(thresholds);
    m.steering_mode_indicator = Some(indicator.clone());
    let Err(SendError::NotApplicable(findings)) = message(m).encode_for(Interface::N4) else {
        panic!("sent with Thresholds and a Steering Mode Indicator together")
    };
    assert_eq!(
        findings,
        vec![Finding {
            parent: "Create MAR",
            ie_type: 289,
            kind: FindingKind::ExcludedBy(288),
        }]
    );
    // each alone is fine
    let mut m = mar(SteeringFunctionality::MPTCP);
    m.steering_mode_indicator = Some(indicator);
    assert!(message(m).encode_for(Interface::N4).is_ok());
    // MPQUIC needs its Transport Mode, other functionalities refuse it
    let mpquic = mar(SteeringFunctionality::MPQUIC_IP);
    let Err(SendError::Missing(missing)) = message(mpquic.clone()).encode_for(Interface::N4) else {
        panic!("sent an MPQUIC MAR without a Transport Mode")
    };
    assert!(missing.iter().any(|m| m.ie_type == 333), "{missing:?}");
    let mut m = mpquic;
    m.transport_mode = Some(TransportMode(0));
    assert!(message(m).encode_for(Interface::N4).is_ok());
    let mut m = mar(SteeringFunctionality::ATSSS_LL);
    m.transport_mode = Some(TransportMode(0));
    let Err(SendError::NotApplicable(findings)) = message(m).encode_for(Interface::N4) else {
        panic!("sent a Transport Mode with ATSSS-LL")
    };
    assert_eq!(
        findings,
        vec![Finding {
            parent: "Create MAR",
            ie_type: 333,
            kind: FindingKind::ExcludedBy(171),
        }]
    );
}

#[test]
fn the_forwarding_actions_of_a_mar_follow_its_steering_mode() {
    // Table 7.5.2.8-2: the Weight "shall be present if steering mode is set to Load Balancing" and the Weights "need to sum up to 100";
    // the Priority "shall be present" for Active-Standby and Priority-based and has the values the mode allows, "different values" for
    // the two accesses (NOTE 2), for Redundant only if both carry it
    let afai = |weight: Option<u8>, priority: Option<Priority>| {
        let mut a = ThreeGppAccessForwardingActionInformation::new();
        a.far_id = Some(FarId(1));
        a.weight = weight.map(Weight);
        a.priority = priority;
        a
    };
    let non = |weight: Option<u8>, priority: Option<Priority>| {
        let mut a = NonThreeGppAccessForwardingActionInformation::new();
        a.far_id = Some(FarId(2));
        a.weight = weight.map(Weight);
        a.priority = priority;
        a
    };
    let check = |mode: SteeringMode,
                 g: Option<ThreeGppAccessForwardingActionInformation>,
                 n: Option<NonThreeGppAccessForwardingActionInformation>| {
        let mut m = CreateMar::new();
        m.mar_id = Some(MarId(1));
        m.steering_functionality = Some(SteeringFunctionality::ATSSS_LL);
        m.steering_mode = Some(mode);
        m.three_gpp_access_forwarding_action_information = g;
        m.non_three_gpp_access_forwarding_action_information = n;
        let mut req = minimal_session_establishment();
        req.create_pdr[0].precedence = Some(Precedence(100));
        req.create_mar = vec![m];
        let message = Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req));
        match message.encode_for(Interface::N4) {
            Ok(_) => (Vec::new(), Vec::new()),
            Err(SendError::NotApplicable(f)) => (f, Vec::new()),
            Err(SendError::Missing(m)) => (Vec::new(), m),
            Err(e) => panic!("{e:?}"),
        }
    };
    let kinds = |f: Vec<Finding>| f.into_iter().map(|f| f.kind).collect::<Vec<_>>();
    // Load Balancing: weights 70 + 30 are fine, 70 + 20 are not, a missing weight is a missing IE
    let (f, m) = check(
        SteeringMode::LOAD_BALANCING,
        Some(afai(Some(70), None)),
        Some(non(Some(30), None)),
    );
    assert!(f.is_empty() && m.is_empty(), "{f:?} {m:?}");
    let (f, _) = check(
        SteeringMode::LOAD_BALANCING,
        Some(afai(Some(70), None)),
        Some(non(Some(20), None)),
    );
    assert_eq!(kinds(f), vec![FindingKind::WeightsNotHundred]);
    let (_, m) = check(
        SteeringMode::LOAD_BALANCING,
        Some(afai(Some(100), None)),
        Some(non(None, None)),
    );
    assert_eq!(m.iter().map(|m| m.ie_type).collect::<Vec<_>>(), vec![173]);
    // Active-Standby: a Priority is needed, of the three values, and different
    let (f, m) = check(
        SteeringMode::ACTIVE_STANDBY,
        Some(afai(None, Some(Priority::ACTIVE))),
        Some(non(None, Some(Priority::STANDBY))),
    );
    assert!(f.is_empty() && m.is_empty(), "{f:?} {m:?}");
    let (_, m) = check(
        SteeringMode::ACTIVE_STANDBY,
        Some(afai(None, Some(Priority::ACTIVE))),
        Some(non(None, None)),
    );
    assert_eq!(m.iter().map(|m| m.ie_type).collect::<Vec<_>>(), vec![174]);
    let (f, _) = check(
        SteeringMode::ACTIVE_STANDBY,
        Some(afai(None, Some(Priority::HIGH))),
        Some(non(None, Some(Priority::STANDBY))),
    );
    assert_eq!(kinds(f), vec![FindingKind::PriorityNotForSteeringMode]);
    let (f, _) = check(
        SteeringMode::PRIORITY_BASED,
        Some(afai(None, Some(Priority::HIGH))),
        Some(non(None, Some(Priority::HIGH))),
    );
    assert_eq!(kinds(f), vec![FindingKind::PriorityNotDifferent]);
    // Redundant: the Priority is optional, but of Primary / Secondary when present
    let (f, m) = check(
        SteeringMode::REDUNDANT,
        Some(afai(None, None)),
        Some(non(None, None)),
    );
    assert!(f.is_empty() && m.is_empty(), "{f:?} {m:?}");
    let (f, _) = check(
        SteeringMode::REDUNDANT,
        Some(afai(None, Some(Priority::PRIMARY))),
        Some(non(None, Some(Priority::ACTIVE))),
    );
    assert_eq!(kinds(f), vec![FindingKind::PriorityNotForSteeringMode]);
    // Redundant: an RTT or a Packet Loss Rate, not both (Table 7.5.2.8-1)
    let with_thresholds = |t: Thresholds| {
        let mut m = CreateMar::new();
        m.mar_id = Some(MarId(1));
        m.steering_functionality = Some(SteeringFunctionality::ATSSS_LL);
        m.steering_mode = Some(SteeringMode::REDUNDANT);
        m.threshold_values = Some(t);
        let mut req = minimal_session_establishment();
        req.create_pdr[0].precedence = Some(Precedence(100));
        req.create_mar = vec![m];
        Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
            .encode_for(Interface::N4)
    };
    assert!(
        with_thresholds(Thresholds {
            rtt_ms: Some(20),
            packet_loss_rate: None
        })
        .is_ok()
    );
    let Err(SendError::NotApplicable(f)) = with_thresholds(Thresholds {
        rtt_ms: Some(20),
        packet_loss_rate: Some(5),
    }) else {
        panic!("sent both an RTT and a Packet Loss Rate with the Redundant mode")
    };
    assert_eq!(kinds(f), vec![FindingKind::ThresholdsNotOne]);
    // one access alone is judged by the mode, not against the other
    let (f, m) = check(
        SteeringMode::PRIORITY_BASED,
        Some(afai(None, Some(Priority::LOW))),
        None,
    );
    assert!(f.is_empty() && m.is_empty(), "{f:?} {m:?}");
}

#[test]
fn a_pdi_with_a_traffic_endpoint_has_none_of_the_endpoint_ies() {
    // "This IE shall not be present if Traffic Endpoint ID is present" (Table 7.5.2.2-2): Local F-TEID, Network Instance, UE IP address
    let message = |pdi: Pdi| {
        let mut req = minimal_session_establishment();
        let mut pdr = CreatePdr::new(PdrId(1), pdi);
        pdr.precedence = Some(Precedence(100));
        req.create_pdr = vec![pdr];
        Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
    };
    let mut pdi = Pdi::new(SourceInterface::ACCESS);
    pdi.traffic_endpoint_id = vec![TrafficEndpointId(1)];
    assert!(message(pdi.clone()).encode_for(Interface::N4).is_ok());
    pdi.network_instance = Some(NetworkInstance::from_dotted("internet").unwrap());
    pdi.ue_ip_address = vec![UeIpAddress::default()];
    let Err(SendError::NotApplicable(findings)) = message(pdi.clone()).encode_for(Interface::N4)
    else {
        panic!("sent a Network Instance and a UE IP address with a Traffic Endpoint ID")
    };
    let mut types: Vec<_> = findings
        .iter()
        .inspect(|f| assert_eq!(f.kind, FindingKind::ExcludedBy(131)))
        .map(|f| f.ie_type)
        .collect();
    types.sort();
    assert_eq!(types, vec![22, 93]);
    // without the Traffic Endpoint ID they are fine
    pdi.traffic_endpoint_id.clear();
    assert!(message(pdi).encode_for(Interface::N4).is_ok());
}

#[test]
fn a_pdi_has_no_qfi_when_its_traffic_endpoint_in_the_same_message_has_them() {
    // Table 7.5.2.2-2: (the IE type of the endpoint group, the IE type of the PDR group) in an establishment and a modification
    let endpoint = |ie_type, id: u8, qfi: bool| {
        let mut inner = vec![raw(131, vec![id])];
        if qfi {
            inner.push(raw(124, vec![9]));
        }
        raw(ie_type, tlv_of(&inner))
    };
    let pdr = |ie_type, id: u8, qfi: bool| {
        let mut pdi = vec![raw(20, vec![0]), raw(131, vec![id])];
        if qfi {
            pdi.push(raw(124, vec![9]));
        }
        raw(
            ie_type,
            tlv_of(&[raw(56, vec![0, 1]), raw(2, tlv_of(&pdi))]),
        )
    };
    let excluded = |message_type, ies: &[RawIe]| {
        pfcp_msg::check_message_ies(message_type, ies, Interface::N4)
            .findings
            .iter()
            .filter(|f| f.ie_type == 124 && f.kind == FindingKind::ExcludedBy(131))
            .count()
    };
    // Create Traffic Endpoint 127, Create PDR 1; Update Traffic Endpoint 129, Update PDR 9
    assert_eq!(excluded(50, &[endpoint(127, 1, true), pdr(1, 1, true)]), 1);
    assert_eq!(excluded(52, &[endpoint(129, 1, true), pdr(9, 1, true)]), 1);
    assert_eq!(excluded(52, &[endpoint(127, 1, true), pdr(9, 1, true)]), 1);
    // no QFI on one side, another endpoint, or an endpoint of an earlier message
    assert_eq!(excluded(50, &[endpoint(127, 1, false), pdr(1, 1, true)]), 0);
    assert_eq!(excluded(50, &[endpoint(127, 1, true), pdr(1, 1, false)]), 0);
    assert_eq!(excluded(50, &[endpoint(127, 2, true), pdr(1, 1, true)]), 0);
    assert_eq!(excluded(52, &[pdr(9, 1, true)]), 0);
}

#[test]
fn the_tables_that_limit_the_instances_of_an_ie_are_kept_to() {
    // clause 7.6.10: "When the number of repetitions of information elements is specified, only the contents of specified repeated
    // information elements shall be handled"
    fn sample<T: Ie>() -> T {
        T::decode_value(&sample_value(T::TYPE).expect("a sample")).unwrap()
    }
    let too_many = |c: &Check, ie_type: u16, most: usize| {
        c.findings
            .iter()
            .any(|f| f.ie_type == ie_type && f.kind == FindingKind::TooManyInstances(most))
    };
    // up to 16 MAC addresses in an Ethernet Packet Filter (Table 7.5.2.2-3)
    let filter = |n: usize| {
        let mut f = EthernetPacketFilter::new();
        f.mac_address = (0..n).map(|_| sample::<MacAddress>()).collect();
        let mut pdi = Pdi::new(SourceInterface::ACCESS);
        pdi.ethernet_packet_filter = vec![f];
        let mut pdr = CreatePdr::new(PdrId(1), pdi);
        pdr.precedence = Some(Precedence(100));
        let mut req = minimal_session_establishment();
        req.create_pdr = vec![pdr];
        Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
            .check(Interface::N4)
            .unwrap()
    };
    assert!(!too_many(&filter(16), MacAddress::TYPE, 16));
    assert!(too_many(&filter(17), MacAddress::TYPE, 16));
    // two UE IP address Pool Identities in a Create PDR
    let pools = |n: usize| {
        let mut pdr = CreatePdr::new(PdrId(1), Pdi::new(SourceInterface::ACCESS));
        pdr.precedence = Some(Precedence(100));
        pdr.ue_ip_address_pool_identity = (0..n)
            .map(|_| sample::<UeIpAddressPoolIdentity>())
            .collect();
        let mut req = minimal_session_establishment();
        req.create_pdr = vec![pdr];
        Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
            .check(Interface::N4)
            .unwrap()
    };
    assert!(!too_many(&pools(2), UeIpAddressPoolIdentity::TYPE, 2));
    assert!(too_many(&pools(3), UeIpAddressPoolIdentity::TYPE, 2));
    // two Access Availability Informations in a Session Modification Request, for the 3GPP and the non-3GPP access
    let access = |n: usize| {
        let mut req = SessionModificationRequest::new();
        req.access_availability_information = (0..n)
            .map(|_| sample::<AccessAvailabilityInformation>())
            .collect();
        Message::session(Seid(1), seq(6), Body::SessionModificationRequest(req))
            .check(Interface::N4)
            .unwrap()
    };
    assert!(!too_many(
        &access(2),
        AccessAvailabilityInformation::TYPE,
        2
    ));
    assert!(too_many(&access(3), AccessAvailabilityInformation::TYPE, 2));
    // and a sender is stopped
    let mut req = SessionModificationRequest::new();
    req.access_availability_information = (0..3)
        .map(|_| sample::<AccessAvailabilityInformation>())
        .collect();
    assert!(matches!(
        Message::session(Seid(1), seq(6), Body::SessionModificationRequest(req))
            .encode_for(Interface::N4),
        Err(SendError::NotApplicable(_))
    ));
}

#[test]
fn the_query_all_urrs_flag_and_the_query_urr_ie_exclude_each_other() {
    // "NOTE 3: The QAURR (Query All URRs) flag in the PFCPSMReq-Flags IE and the Query URR IE are exclusive from each other in a PFCP
    // Session Modification Request" (Table 7.5.4.1-1)
    let message = |flags: Option<PfcpSmReqFlags>, query: bool| {
        let mut req = SessionModificationRequest::new();
        req.pfcpsmreq_flags = flags;
        if query {
            req.query_urr = vec![QueryUrr::new(UrrId(1))];
        }
        Message::session(Seid(1), seq(7), Body::SessionModificationRequest(req))
    };
    let qaurr = PfcpSmReqFlags::default().with(PfcpSmReqFlags::QAURR);
    let drobu = PfcpSmReqFlags::default().with(PfcpSmReqFlags::DROBU);
    assert!(
        message(Some(qaurr.clone()), false)
            .encode_for(Interface::N4)
            .is_ok()
    );
    assert!(message(None, true).encode_for(Interface::N4).is_ok());
    // another flag next to a Query URR is fine
    assert!(message(Some(drobu), true).encode_for(Interface::N4).is_ok());
    let Err(SendError::NotApplicable(findings)) =
        message(Some(qaurr), true).encode_for(Interface::N4)
    else {
        panic!("sent the QAURR flag together with a Query URR")
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].ie_type, QueryUrr::IE_TYPE);
    assert_eq!(findings[0].kind, FindingKind::ExcludedBy(49));
}

#[test]
fn the_companions_of_a_trigger_inside_a_group_are_required() {
    let check =
        |message: u8, ies: Vec<RawIe>| pfcp_msg::check_message_ies(message, &ies, Interface::N4);
    let lacks = |c: &Check, ie_type: u16| c.missing.iter().any(|m| m.ie_type == ie_type);
    // GTP-U Path QoS Control Information (238) of an Association Setup Request: Measurement Period (64) when the QoS Report Trigger (237)
    // says periodic, and a Remote GTP-U Peer (103) or a GTP-U Path Interface Type (241) (Table 7.4.4.1.3-1)
    let path = |inner: Vec<RawIe>| check(5, vec![raw(238, tlv_of(&inner))]);
    let periodic = raw(237, vec![0x01]);
    assert!(lacks(&path(vec![periodic.clone()]), 64));
    assert!(!lacks(
        &path(vec![periodic.clone(), raw(64, vec![0, 0, 0, 5])]),
        64
    ));
    assert!(!lacks(&path(vec![raw(237, vec![0x02])]), 64));
    assert!(lacks(&path(vec![periodic.clone()]), 103));
    assert!(!lacks(
        &path(vec![periodic.clone(), raw(241, vec![1])]),
        103
    ));
    // N6 Delay Measurement Control Information (355): Measurement Period when the Measurement Reporting Type (375) says periodic
    let n6 = |inner: Vec<RawIe>| check(5, vec![raw(355, tlv_of(&inner))]);
    assert!(lacks(&n6(vec![raw(375, vec![0x01])]), 64));
    assert!(!lacks(&n6(vec![raw(375, vec![0x02])]), 64));
    assert!(!lacks(
        &n6(vec![raw(375, vec![0x01]), raw(64, vec![0, 0, 0, 5])]),
        64
    ));
    // QoS Monitoring per QoS flow Control Information in a Create SRR (212), Table 7.5.2.9-3: Reporting Thresholds (348) for event
    // triggered reporting of congestion or data rate, Measurement Period (64) for periodic reporting or event triggered delay
    let qos = |inner: Vec<RawIe>| {
        let group = QosMonitoringPerQosFlowControlInformation::IE_TYPE;
        check(50, vec![raw(212, tlv_of(&[raw(group, tlv_of(&inner))]))])
    };
    let event = raw(244, vec![0x01]);
    let periodic_frequency = raw(244, vec![0x02]);
    let delay = raw(243, vec![0x01]);
    let congestion = raw(243, vec![0x10]);
    assert!(lacks(&qos(vec![event.clone(), congestion.clone()]), 348));
    assert!(!lacks(&qos(vec![event.clone(), delay.clone()]), 348));
    assert!(!lacks(
        &qos(vec![periodic_frequency.clone(), congestion.clone()]),
        348
    ));
    assert!(lacks(&qos(vec![event.clone(), delay.clone()]), 64));
    assert!(lacks(
        &qos(vec![periodic_frequency.clone(), congestion.clone()]),
        64
    ));
    assert!(!lacks(&qos(vec![event.clone(), congestion.clone()]), 64));
    assert!(!lacks(
        &qos(vec![periodic_frequency, delay, raw(64, vec![0, 0, 0, 5])]),
        64
    ));
    // a Create FAR that forwards is not refused for lacking Forwarding Parameters: real traffic sends it that way
    let far = check(
        50,
        vec![raw(
            3,
            tlv_of(&[raw(108, vec![0, 0, 0, 1]), raw(44, vec![0x02, 0])]),
        )],
    );
    assert!(!lacks(&far, 4));
    // a Usage Report of a Session Report Request has its Start Time (75) and End Time (76), except for START, STOPT and MACAR
    // (Table 7.5.8.3-1)
    let report = |trigger: Vec<u8>, times: bool| {
        let mut inner = vec![
            raw(81, vec![0, 0, 0, 1]),
            raw(104, vec![0, 0, 0, 0]),
            raw(63, trigger),
        ];
        if times {
            inner.push(raw(75, vec![0, 0, 0, 1]));
            inner.push(raw(76, vec![0, 0, 0, 2]));
        }
        check(56, vec![raw(80, tlv_of(&inner))])
    };
    for (trigger, needs) in [
        (vec![0x02, 0x00], true),  // VOLTH
        (vec![0x01, 0x40], false), // PERIO, but also MACAR
        (vec![0x10, 0x00], false), // START
        (vec![0x20, 0x00], false), // STOPT
        (vec![0x00, 0x40], false), // MACAR
    ] {
        let c = report(trigger.clone(), false);
        assert_eq!(lacks(&c, 75), needs, "{trigger:?}");
        assert_eq!(lacks(&c, 76), needs, "{trigger:?}");
        let c = report(trigger, true);
        assert!(!lacks(&c, 75) && !lacks(&c, 76));
    }
    // the PDI of a PDR: no SDF Filter next to an Ethernet Packet Filter (Table 7.5.2.2-2, NOTE 3)
    let pdi = |inner: Vec<RawIe>| {
        check(
            50,
            vec![raw(
                1,
                tlv_of(&[raw(56, vec![0, 1]), raw(2, tlv_of(&inner))]),
            )],
        )
    };
    let ethernet = raw(132, tlv_of(&[raw(138, vec![0, 0, 0, 1])]));
    let sdf = raw(23, vec![0, 0]);
    let both = pdi(vec![ethernet.clone(), sdf.clone()]);
    assert!(
        both.findings
            .iter()
            .any(|f| f.ie_type == 23 && f.kind == FindingKind::ExcludedBy(132)),
        "{:?}",
        both.findings
    );
    assert!(pdi(vec![ethernet]).findings.iter().all(|f| f.ie_type != 23));
    assert!(pdi(vec![sdf]).findings.iter().all(|f| f.ie_type != 23));
}

#[test]
fn a_node_related_message_has_no_priority_and_is_not_bundled() {
    // clause 7.2.2.2: the header of a node related message has MP = 0 and FO = 0; clause 6.5: node related messages are not bundled
    let heartbeat = |flags: u8, spare: u8| {
        let mut v = vec![flags, 0x01, 0x00, 0x0c, 0x00, 0x00, 0x01, spare];
        v.extend_from_slice(&[0x00, 0x60, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01]);
        v
    };
    let plain = delivered(only(receive(&heartbeat(0x20, 0x00), Interface::N4)));
    assert!(plain.notes.is_empty(), "{:?}", plain.notes);
    // MP set: the priority is not one; the receiver notes it and delivers the message, a sender is refused (encoding is strict)
    let mp = delivered(only(receive(&heartbeat(0x22, 0x30), Interface::N4)));
    assert_eq!(mp.notes, vec![Note::PriorityOnNodeMessage]);
    assert!(mp.message.encode().is_err());
    assert!(matches!(
        mp.message.encode_for(Interface::N4),
        Err(SendError::Encode(_))
    ));
    // found by the fuzzer: MP and FO both set on a Heartbeat Request is delivered, but neither encoder writes it back
    let both = delivered(only(receive(&heartbeat(0x26, 0x00), Interface::N4)));
    assert!(both.message.encode().is_err());
    // two node related messages in one datagram
    let mut two = heartbeat(0x24, 0x00);
    two.extend(heartbeat(0x20, 0x00));
    let out = receive(&two, Interface::N4);
    assert_eq!(out.len(), 2);
    for r in out {
        assert_eq!(delivered(r).notes, vec![Note::NodeMessageBundled]);
    }
}

#[test]
fn the_smf_names_one_n6_delay_measurement_protocol() {
    // "One and only one bit shall be set to "1" when this IE is used by the SMF to indicate the N6 delay measurement protocol to use"
    // (clause 8.2.246); the UPF's own list (Association Setup Request) may have several
    let protocols = |bits: u8| -> N6DelayMeasurementProtocols {
        N6DelayMeasurementProtocols::decode_value(&[bits]).unwrap()
    };
    let control = |bits: u8| {
        let mut c = N6DelayMeasurementControlInformation::new();
        c.measurement_protocols = vec![protocols(bits)];
        let mut req = AssociationUpdateRequest::new(node_id());
        req.n6_delay_measurement_control_information = vec![c];
        Message::node(seq(1), Body::AssociationUpdateRequest(req))
            .check(Interface::N4)
            .unwrap()
    };
    let judged = |bits: u8| {
        let found: Vec<_> = control(bits)
            .findings
            .into_iter()
            .filter(|f| f.kind == FindingKind::NotOneProtocol)
            .collect();
        found
    };
    assert!(judged(0b0001).is_empty()); // TWAMP
    assert!(judged(0b0100).is_empty()); // STAMP
    assert_eq!(judged(0b0101).len(), 1); // TWAMP and STAMP
    assert_eq!(judged(0b0000).len(), 1); // none
    // the UPF lists what it supports: several bits are fine
    let mut setup = AssociationSetupRequest::new(node_id(), RecoveryTimeStamp(NtpTimestamp(1)));
    setup.n6_delay_measurement_protocols = Some(protocols(0b0111));
    let check = Message::node(seq(1), Body::AssociationSetupRequest(setup))
        .check(Interface::N4)
        .unwrap();
    assert!(
        check
            .findings
            .iter()
            .all(|f| f.kind != FindingKind::NotOneProtocol)
    );
}

#[test]
fn the_removals_by_null_length_outside_the_update_groups_are_not_errors() {
    // clause 5.15 / 5.15A: a Trace Information, or a UE Level Measurements Configuration, with a null length in the PFCP Session
    // Modification Request stops the trace / the UE level measurement; clause 5.24.2: a null length Redundant Transmission Detection
    // Parameters in the PDI of an Update PDR removes the local F-TEID for redundant transmission
    let header = |len: usize| {
        let mut v = vec![0x21, 52];
        v.extend_from_slice(&(len as u16 + 12).to_be_bytes());
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0]);
        v
    };
    let wire = |body: Vec<u8>| {
        let mut b = header(body.len());
        b.extend(body);
        b
    };
    let mut body = tlv(TraceInformation::TYPE, &[]);
    body.extend(tlv(UeLevelMeasurementsConfiguration::TYPE, &[]));
    let b = wire(body);
    let d = delivered(only(receive(&b, Interface::N4)));
    assert_eq!(
        d.findings
            .iter()
            .map(|f| (f.ie_type, f.kind.clone()))
            .collect::<Vec<_>>(),
        vec![
            (152, FindingKind::NullLength),
            (353, FindingKind::NullLength)
        ],
    );
    assert_eq!(d.message.encode().unwrap(), b, "kept as it came");
    // a null length PDI > Redundant Transmission Parameters inside an Update PDR is a removal: nothing is missing
    let mut pdi = tlv(SourceInterface::TYPE, &[0]);
    pdi.extend(tlv(255, &[]));
    let mut pdr = tlv(PdrId::TYPE, &[0, 1]);
    pdr.extend(tlv(2, &pdi));
    let b = wire(tlv(9, &pdr));
    let d = delivered(only(receive(&b, Interface::N4)));
    assert_eq!(d.message.encode().unwrap(), b, "kept as it came");
    // and an empty Trace Information elsewhere is still malformed
    let mut req = minimal_session_establishment();
    req.create_pdr[0].precedence = Some(Precedence(100));
    let mut ies = Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req))
        .encode()
        .unwrap();
    ies.extend(tlv(TraceInformation::TYPE, &[]));
    let len = (ies.len() - 4) as u16;
    ies[2..4].copy_from_slice(&len.to_be_bytes());
    let d = delivered(only(receive(&ies, Interface::N4)));
    assert!(
        d.findings
            .iter()
            .any(|f| f.ie_type == 152 && matches!(f.kind, FindingKind::Malformed(_))),
        "{:?}",
        d.findings
    );
}

#[test]
fn a_rule_the_cp_function_provisions_has_no_predefined_id() {
    // "Create/Update FAR/URR/QER IE(s) that shares the same ID shall not be present" for a predefined ID, bit 8 set (clause 5.2.1)
    let mut req = minimal_session_establishment();
    req.create_pdr[0].precedence = Some(Precedence(100));
    req.create_far = vec![CreateFar::new(
        FarId::predefined(7),
        ApplyAction::new().with(ApplyAction::DROP),
    )];
    let message = Message::session(
        Seid(0),
        seq(5),
        Body::SessionEstablishmentRequest(req.clone()),
    );
    let Err(SendError::NotApplicable(findings)) = message.encode_for(Interface::N4) else {
        panic!("a Create FAR with a predefined FAR ID was sent")
    };
    assert_eq!(
        findings,
        vec![Finding {
            parent: "Create FAR",
            ie_type: 108,
            kind: FindingKind::PredefinedIdInRule,
        }]
    );
    let d = delivered(only(receive(&message.encode().unwrap(), Interface::N4)));
    assert!(
        d.findings
            .iter()
            .any(|f| f.kind == FindingKind::PredefinedIdInRule),
        "{:?}",
        d.findings
    );
    // a dynamic ID is fine, and the predefined one stays what a PDR refers to
    req.create_far = vec![CreateFar::new(
        FarId::dynamic(7),
        ApplyAction::new().with(ApplyAction::DROP),
    )];
    req.create_pdr[0].far_id = Some(FarId::predefined(7));
    let ok = Message::session(Seid(0), seq(5), Body::SessionEstablishmentRequest(req));
    assert!(ok.encode_for(Interface::N4).is_ok());
}

#[test]
fn duplication_requires_its_parameters_and_a_port_container_its_port() {
    let missing = |message: u8, ies: Vec<RawIe>, i: Interface| {
        pfcp_msg::check_message_ies(message, &ies, i)
            .missing
            .iter()
            .filter(|m| m.cause == Cause::CONDITIONAL_IE_MISSING)
            .map(|m| m.ie_type)
            .collect::<Vec<_>>()
    };
    // a Create FAR (3) with DUPL: Duplicating Parameters (5) on Sxa/Sxb
    let far = |extra: Vec<RawIe>, i: Interface| {
        let mut inner = vec![raw(108, vec![0, 0, 0, 1]), raw(44, vec![0x10, 0])];
        inner.extend(extra);
        missing(50, vec![raw(3, tlv_of(&inner))], i)
    };
    let fwd = raw(4, tlv_of(&[raw(42, vec![1])]));
    assert_eq!(far(vec![], Interface::Sxb), vec![5]);
    assert!(far(vec![raw(5, tlv_of(&[raw(42, vec![1])]))], Interface::Sxb).is_empty());
    assert!(far(vec![], Interface::N4).is_empty());
    // DFRT (octet 5 bit 8) with the Forwarding Parameters: the Redundant Transmission Forwarding Parameters (270) on N4
    let dfrt = |extra: Vec<RawIe>, i: Interface| {
        let mut inner = vec![raw(108, vec![0, 0, 0, 1]), raw(44, vec![0x80, 0])];
        inner.extend(extra);
        missing(50, vec![raw(3, tlv_of(&inner))], i)
    };
    assert_eq!(dfrt(vec![fwd.clone()], Interface::N4), vec![270]);
    assert!(dfrt(vec![], Interface::N4).is_empty());
    // (the empty group still lacks its own mandatory IE, but no longer the group)
    assert!(!dfrt(vec![fwd, raw(270, vec![])], Interface::N4).contains(&270));
    // the Port Management Information Container (202) of a TSC Management Information (199): the NW-TT Port Number (197)
    let tsc = |inner: Vec<RawIe>| missing(52, vec![raw(199, tlv_of(&inner))], Interface::N4);
    assert_eq!(tsc(vec![raw(202, vec![1])]), vec![197]);
    assert!(tsc(vec![raw(202, vec![1]), raw(197, vec![0, 0, 0, 1])]).is_empty());
    assert!(tsc(vec![]).is_empty());
}

fn raw(ie_type: u16, data: Vec<u8>) -> RawIe {
    RawIe {
        ie_type,
        enterprise_id: None,
        data,
    }
}

fn tlv_of(ies: &[RawIe]) -> Vec<u8> {
    let mut w = pfcp_wire::Writer::new();
    for ie in ies {
        ie.encode(&mut w).unwrap();
    }
    w.into_vec()
}

#[test]
fn a_group_that_needs_one_of_two_conditional_ies_reports_neither_as_missing() {
    // Node Report Request (12) with an N6 Delay Measurement Report (356): Measurement EndPoint Address (355+), Network Instance (22),
    // Measurement Reporting Type, Time Stamp are the mandatory members; "Either the N6 Delay Measurement Information IE or the N6
    // Delay Measurement Failure Information IE shall be present" (Table 7.4.5.1.8-1)
    let report = |extra: Vec<RawIe>| {
        let mut inner = vec![
            raw(MeasurementEndpointAddress::TYPE, vec![0x02, 192, 0, 2, 1]),
            raw(NetworkInstance::TYPE, vec![1, b'a']),
            raw(MeasurementReportingType::TYPE, vec![1]),
            raw(TimeStamp::TYPE, vec![0xe8, 0x89, 0x7c, 0x30]),
        ];
        inner.extend(extra);
        let ies = [
            raw(NodeId::TYPE, hex("00 c0 00 02 01")),
            raw(NodeReportType::TYPE, vec![0x40]), // N6DR
            raw(356, tlv_of(&inner)),
        ];
        pfcp_msg::check_message_ies(12, &ies, Interface::N4)
    };
    let neither = report(vec![]);
    assert_eq!(
        neither.missing,
        vec![Missing {
            ie_type: N6DelayMeasurementInformation::TYPE,
            cause: Cause::CONDITIONAL_IE_MISSING,
        }]
    );
    for present in [
        N6DelayMeasurementInformation::TYPE,
        N6DelayMeasurementFailureInformation::TYPE,
    ] {
        let c = report(vec![raw(present, vec![0])]);
        assert!(c.missing.is_empty(), "{present}: {:?}", c.missing);
    }

    // Traffic Parameter Measurement Control Information (323) in a Create SRR (212) of a Session Establishment Request (50): "either a
    // Measurement Period for periodic reporting or a Traffic Parameter Threshold" (Table 7.5.2.9-5)
    let control = |extra: Vec<RawIe>| {
        let mut inner = vec![
            raw(Qfi::TYPE, vec![9]),
            raw(TrafficParameterMeasurementIndication::TYPE, vec![0x01]),
        ];
        inner.extend(extra);
        let srr = [raw(SrrId::TYPE, vec![1]), raw(323, tlv_of(&inner))];
        let ies = [raw(212, tlv_of(&srr))];
        pfcp_msg::check_message_ies(50, &ies, Interface::N4)
            .missing
            .into_iter()
            .filter(|m| m.ie_type == MeasurementPeriod::TYPE)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        control(vec![]),
        vec![Missing {
            ie_type: MeasurementPeriod::TYPE,
            cause: Cause::CONDITIONAL_IE_MISSING,
        }]
    );
    assert!(control(vec![raw(MeasurementPeriod::TYPE, vec![0, 0, 0, 5])]).is_empty());
    assert!(
        control(vec![raw(
            TrafficParameterThreshold::TYPE,
            vec![1, 0, 0, 0, 5]
        )])
        .is_empty()
    );
}

/// Clause 7.2.3.2: a response whose Cause rejects the request carries the Cause and, besides the Node ID and the Offending IE, only
/// the Load Control Information, Overload Control Information and Failed Rule ID IEs. Anything else is refused when sending and
/// reported when receiving; an acceptance may carry it.
#[test]
fn a_rejection_carries_only_the_cause() {
    let node = NodeId::Ipv4("10.0.0.2".parse().unwrap());
    let fseid = Fseid {
        seid: Seid(7),
        ipv4: Some("10.0.0.2".parse().unwrap()),
        ipv6: None,
    };
    let send = |resp: SessionEstablishmentResponse| {
        Message::session(Seid(1), seq(9), Body::SessionEstablishmentResponse(resp))
            .encode_for(Interface::N4)
    };
    // an acceptance may carry the UP F-SEID
    let mut ok = SessionEstablishmentResponse::new(node.clone(), Cause::REQUEST_ACCEPTED);
    ok.up_f_seid = Some(fseid);
    assert!(send(ok).is_ok());
    // a rejection may carry the Offending IE, the Failed Rule ID, but not the UP F-SEID
    let mut rej =
        SessionEstablishmentResponse::new(node, Cause::RULE_CREATION_MODIFICATION_FAILURE);
    rej.offending = Some(OffendingIe(56));
    rej.failed_rule_id = Some(FailedRuleId(RuleId::Pdr(PdrId(3))));
    assert!(send(rej.clone()).is_ok());
    rej.up_f_seid = Some(fseid);
    let Err(SendError::NotApplicable(findings)) = send(rej.clone()) else {
        panic!("a rejection with an UP F-SEID was sent")
    };
    assert_eq!(
        findings,
        vec![Finding {
            parent: "PFCP Session Establishment Response",
            ie_type: 57,
            kind: FindingKind::InRejection,
        }]
    );
    // received: delivered with the finding
    let bytes = Message::session(Seid(1), seq(9), Body::SessionEstablishmentResponse(rej))
        .encode()
        .unwrap();
    let d = delivered(only(receive(&bytes, Interface::N4)));
    assert!(
        d.findings
            .iter()
            .any(|f| f.kind == FindingKind::InRejection)
    );
}

/// "Alternative SMF IP Address: may be set by the SMF if ... the Cause IE indicates "Redirection Requested"" (Table 7.5.9.1-1): the one
/// rejection that carries more than the Cause is the one that redirects the UP function.
#[test]
fn a_redirecting_rejection_carries_the_alternative_smf_ip_address() {
    let send = |cause: Cause| {
        let mut r = SessionReportResponse::new(cause);
        r.alternative_smf_ip_address = vec![AlternativeSmfIpAddress {
            ipv4: Some("192.0.2.9".parse().unwrap()),
            ipv6: None,
            preferred: true,
        }];
        Message::session(Seid(1), seq(9), Body::SessionReportResponse(r)).encode_for(Interface::N4)
    };
    assert!(send(Cause::REDIRECTION_REQUESTED).is_ok());
    assert!(send(Cause::REQUEST_ACCEPTED).is_ok());
    let Err(SendError::NotApplicable(findings)) = send(Cause::REQUEST_REJECTED) else {
        panic!("another rejection carried the address")
    };
    assert_eq!(findings[0].kind, FindingKind::InRejection);
}

/// The conditional IEs of a response that the Cause alone decides are checked when sending: the UP F-SEID with success, the Offending IE
/// with a missing or faulty IE, the Failed Rule ID with a rule failure, the Partial Failure Information with a partial acceptance.
#[test]
fn conditional_ies_that_the_cause_decides_are_checked_when_sending() {
    let node = NodeId::Ipv4("10.0.0.2".parse().unwrap());
    let send = |resp: SessionEstablishmentResponse| {
        Message::session(Seid(1), seq(9), Body::SessionEstablishmentResponse(resp))
            .encode_for(Interface::N4)
    };
    let missing = |r: Result<Vec<u8>, SendError>| match r {
        Err(SendError::Missing(m)) => m.iter().map(|m| m.ie_type).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    let fseid = Fseid {
        seid: Seid(7),
        ipv4: Some("10.0.0.2".parse().unwrap()),
        ipv6: None,
    };
    // success without the UP F-SEID
    let mut r = SessionEstablishmentResponse::new(node.clone(), Cause::REQUEST_ACCEPTED);
    assert_eq!(missing(send(r.clone())), vec![57]);
    r.up_f_seid = Some(fseid);
    assert!(send(r).is_ok());
    // faulty or missing IEs name the offender
    for c in [
        Cause::MANDATORY_IE_MISSING,
        Cause::CONDITIONAL_IE_MISSING,
        Cause::MANDATORY_IE_INCORRECT,
    ] {
        let mut r = SessionEstablishmentResponse::new(node.clone(), c);
        assert_eq!(missing(send(r.clone())), vec![40], "{c:?}");
        r.offending = Some(OffendingIe(56));
        assert!(send(r).is_ok(), "{c:?}");
    }
    // Invalid length names the IE when an IE is at fault, but answers a wrong message length too, where none is: nothing is required
    assert!(
        send(SessionEstablishmentResponse::new(
            node.clone(),
            Cause::INVALID_LENGTH
        ))
        .is_ok()
    );
    // a rule failure names the rule; other rejections need nothing
    let mut r =
        SessionEstablishmentResponse::new(node.clone(), Cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(missing(send(r.clone())), vec![114]);
    r.failed_rule_id = Some(FailedRuleId(RuleId::Pdr(PdrId(1))));
    assert!(send(r).is_ok());
    assert!(
        send(SessionEstablishmentResponse::new(
            node.clone(),
            Cause::NO_RESOURCES_AVAILABLE
        ))
        .is_ok()
    );
    // a partial acceptance carries the failures
    let mut r = SessionEstablishmentResponse::new(node, Cause::REQUEST_PARTIALLY_ACCEPTED);
    r.up_f_seid = Some(Fseid {
        seid: Seid(7),
        ipv4: Some("10.0.0.2".parse().unwrap()),
        ipv6: None,
    });
    assert_eq!(missing(send(r)), vec![272]);
    // the F-SEID of another response is the CP F-SEID, not governed by this rule
    let ok = Message::session(
        Seid(1),
        seq(9),
        Body::SessionReportResponse(SessionReportResponse::new(Cause::REQUEST_ACCEPTED)),
    );
    assert!(ok.encode_for(Interface::N4).is_ok());
}

/// IEs that a trigger in the same group makes mandatory whatever the state: the MBS parameters of FSSM / MBSU, the Forwarding Policy of a
/// Destination Interface of SGi-LAN / N6-LAN, the RTP Header Extension ID and the RTP Payload Type.
#[test]
fn a_trigger_in_a_group_requires_its_companion_ie() {
    let missing_in = |group_type: u16, inner: Vec<RawIe>, message: u8, outer: Vec<RawIe>| {
        let mut ies = outer;
        ies.push(raw(group_type, tlv_of(&inner)));
        pfcp_msg::check_message_ies(message, &ies, Interface::N4)
            .missing
            .iter()
            .filter(|m| m.cause == Cause::CONDITIONAL_IE_MISSING)
            .map(|m| m.ie_type)
            .collect::<Vec<_>>()
    };
    let far = |apply: [u8; 2], extra: Vec<RawIe>| {
        let mut inner = vec![raw(108, vec![0, 0, 0, 1]), raw(44, apply.to_vec())];
        inner.extend(extra);
        missing_in(3, inner, 50, vec![])
    };
    // the MBS parameters apply on N4mb only, where a Create FAR of a request is checked for them
    let mbs = |apply: [u8; 2], extra: Vec<RawIe>| {
        let mut inner = vec![raw(108, vec![0, 0, 0, 1]), raw(44, apply.to_vec())];
        inner.extend(extra);
        pfcp_msg::check_message_ies(50, &[raw(3, tlv_of(&inner))], Interface::N4mb)
            .missing
            .iter()
            .filter(|m| m.cause == Cause::CONDITIONAL_IE_MISSING)
            .map(|m| m.ie_type)
            .collect::<Vec<_>>()
    };
    assert_eq!(mbs([0, 0x08], vec![]), vec![301]);
    assert_eq!(mbs([0, 0x10], vec![]), vec![302]);
    assert_eq!(mbs([0, 0x18], vec![]), vec![301, 302]);
    assert!(mbs([2, 0], vec![]).is_empty());
    // (the empty group still lacks its own mandatory IEs, but no longer the group)
    assert!(!mbs([0, 0x08], vec![raw(301, vec![])]).contains(&301));
    // on N4 the IEs are not defined, so nothing is required
    assert!(far([0, 0x08], vec![]).is_empty());
    // Forwarding Parameters: Destination Interface 2 is SGi-LAN / N6-LAN
    let fwd = |dest: u8, with_policy: bool| {
        let mut inner = vec![raw(42, vec![dest])];
        if with_policy {
            inner.push(raw(41, vec![1, b'p']));
        }
        far([2, 0], vec![raw(4, tlv_of(&inner))])
    };
    assert_eq!(fwd(2, false), vec![41]);
    assert!(fwd(2, true).is_empty());
    assert!(fwd(1, false).is_empty());
    // RTP groups, in the Protocol Description (334) of a PDI (2) of a Create PDR (1)
    let rtp = |group: u16, trigger: u16, needed: u16, with: bool| {
        let mut inner = vec![raw(trigger, vec![1])];
        if with {
            inner.push(raw(needed, vec![1]));
        }
        let description = raw(334, tlv_of(&[raw(group, tlv_of(&inner))]));
        let pdi = raw(2, tlv_of(&[raw(20, vec![0]), description]));
        let pdr = raw(
            1,
            tlv_of(&[raw(56, vec![0, 1]), raw(29, vec![0, 0, 0, 9]), pdi]),
        );
        pfcp_msg::check_message_ies(50, &[pdr], Interface::N4)
            .missing
            .iter()
            .filter(|m| m.ie_type == needed)
            .count()
    };
    assert_eq!(rtp(340, 342, 343, false), 1);
    assert_eq!(rtp(340, 342, 343, true), 0);
    assert_eq!(rtp(341, 345, 344, false), 1);
    assert_eq!(rtp(341, 345, 344, true), 0);
}

/// Table 7.4.5.1.1-1 and Table 7.5.8.1-1: the Node Report Type and the Report Type flags announce the reports that shall be there.
#[test]
fn a_report_type_flag_requires_its_report() {
    let node_report = |flags: u8, present: &[u16]| {
        let mut ies = vec![
            raw(NodeId::TYPE, hex("00 c0 00 02 01")),
            raw(NodeReportType::TYPE, vec![flags]),
        ];
        ies.extend(present.iter().map(|&t| raw(t, vec![])));
        pfcp_msg::check_message_ies(12, &ies, Interface::N4)
            .missing
            .iter()
            .filter(|m| m.cause == Cause::CONDITIONAL_IE_MISSING)
            .map(|m| m.ie_type)
            .collect::<Vec<_>>()
    };
    // UPFR, UPRR, CKDR, GPQR, PURR, VSR
    for (flag, report) in [
        (0x01, 102),
        (0x02, 187),
        (0x04, 205),
        (0x08, 239),
        (0x10, 315),
        (0x20, 320),
    ] {
        assert_eq!(node_report(flag, &[]), vec![report], "flag {flag:#x}");
        assert!(
            !node_report(flag, &[report]).contains(&report),
            "flag {flag:#x}"
        );
    }
    assert_eq!(node_report(0x03, &[]), vec![102, 187]);
    let session_report = |flags: u8, present: &[u16]| {
        let mut ies = vec![raw(ReportType::TYPE, vec![flags])];
        ies.extend(present.iter().map(|&t| raw(t, vec![])));
        pfcp_msg::check_message_ies(56, &ies, Interface::N4)
            .missing
            .iter()
            .filter(|m| m.cause == Cause::CONDITIONAL_IE_MISSING)
            .map(|m| m.ie_type)
            .collect::<Vec<_>>()
    };
    // DLDR, USAR, ERIR, TMIR, SESR
    for (flag, report) in [(0x01, 83), (0x02, 80), (0x04, 99), (0x10, 201), (0x20, 214)] {
        assert_eq!(session_report(flag, &[]), vec![report], "flag {flag:#x}");
        assert!(
            !session_report(flag, &[report]).contains(&report),
            "flag {flag:#x}"
        );
    }
    // UPIR and UISR name no report of their own
    assert!(session_report(0x08, &[]).is_empty());
    assert!(session_report(0x40, &[]).is_empty());
}
