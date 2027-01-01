//! Property tests of the message layer.
//!
//! * Messages assembled from the tables (every message type, every reference point, mandatory IEs always, the others by chance,
//!   grouped IEs filled from their own tables, header flags of every combination) are delivered without findings and are a fixed point of
//!   decoding and encoding: the same octets come out.
//! * Messages with an octet changed, cut, inserted or repeated are received without a panic on every reference point, and whatever is
//!   delivered and can be encoded is a fixed point.
//! * Any octets at all are received without a panic.

use pfcp_msg::ie::sample_value;
use pfcp_msg::wire::{Header, Priority, Seid, SeqNo, Writer, parse_ies};
use pfcp_msg::{
    Delivered, FieldSpec, GROUPED, Interface, MESSAGES, MessageType, Note, Presence, Received,
    encode_bundle, is_session_related, receive,
};
use proptest::prelude::*;

/// A source of choices that the shrinker can simplify: octets of entropy, read one by one (0 once they are used up).
struct Dice<'a>(std::slice::Iter<'a, u8>);

impl Dice<'_> {
    fn next(&mut self) -> u8 {
        self.0.next().copied().unwrap_or(0)
    }
}

fn tlv(ie_type: u16, value: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&ie_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// The IEs of a table in table order: mandatory ones always, the others if the dice say so; a multiple IE twice sometimes.
fn ies_of(fields: &[FieldSpec], i: Interface, dice: &mut Dice, depth: usize, out: &mut Vec<u8>) {
    // Table 7.5.2.3-2: the Extended Transport Level Marking (383) excludes the Transport Level Marking (30): one of the two
    let left_out2 =
        if fields.iter().any(|f| f.ie_type == 288) && fields.iter().any(|f| f.ie_type == 289) {
            // Table 7.5.2.8-1 NOTE 2: the Threshold Values (288) and the Steering Mode Indicator (289) are not present together
            Some(289)
        } else {
            None
        };
    // Table 7.5.2.8-2: the Priority of the Forwarding Action Information depends on the Steering Mode of the Create MAR, which is
    // fixed to Smallest Delay below, so the Priority (174) is left out wherever the Weight (173) is
    let left_out3 =
        if fields.iter().any(|f| f.ie_type == 173) && fields.iter().any(|f| f.ie_type == 174) {
            Some(174)
        } else {
            None
        };
    // Table 7.5.2.2-2: with a Traffic Endpoint ID (131) the PDI has no Local F-TEID (21), Network Instance (22), UE IP address (93) and
    // Local Ingress Tunnel (308): the one or the others. With the Traffic Endpoint ID it has no QFI (124) either, as the Traffic
    // Endpoint of the same message may have QFIs
    let left_pdi: &[u16] = if fields
        .iter()
        .any(|f| f.ie_type == 131 && f.presence != Presence::Mandatory)
        && fields.iter().any(|f| f.ie_type == 308)
    {
        if dice.next().is_multiple_of(2) {
            &[131]
        } else {
            &[21, 22, 93, 124, 308]
        }
    } else {
        &[]
    };
    // Table 7.5.2.2-2 NOTE 3: no SDF Filter (23) with an Ethernet Packet Filter (132)
    let left_out4 = (fields.iter().any(|f| f.ie_type == 23)
        && fields.iter().any(|f| f.ie_type == 132 && f.applies(i)))
    .then_some(23);
    let left_out =
        if fields.iter().any(|f| f.ie_type == 383) && fields.iter().any(|f| f.ie_type == 30) {
            Some(if dice.next().is_multiple_of(2) {
                30
            } else {
                383
            })
        } else {
            None
        };
    // Tables 7.4.5.1.8-1 and 7.5.2.9-5: one of two conditional IEs shall be present, so the first of each pair always is
    // (357 or 376, 64 or 325)
    // and Table 7.4.4.1.3-1: a Remote GTP-U Peer (103) or a GTP-U Path Interface Type (241)
    let needed = [(357u16, 376u16), (64, 325), (103, 241)]
        .into_iter()
        .find(|&(a, b)| {
            fields.iter().any(|f| f.ie_type == a) && fields.iter().any(|f| f.ie_type == b)
        })
        .map(|(a, _)| a);
    // Tables 7.4.5.1.1-1 and 7.5.8.1-1: the Node Report Type (101) and the Report Type (39) announce reports that shall be there, so all
    // the reports of the interface are written and the flags are those of all of them: (the flags IE, (the report, its flag) ...)
    let announced: &[(u16, &[(u16, u8)])] = &[
        (
            101,
            &[
                (102, 0x01),
                (187, 0x02),
                (205, 0x04),
                (239, 0x08),
                (315, 0x10),
                (320, 0x20),
                (356, 0x40),
            ],
        ),
        (
            39,
            &[(83, 0x01), (80, 0x02), (99, 0x04), (201, 0x10), (214, 0x20)],
        ),
    ];
    let flags_of = |flags_type: u16, reports: &[(u16, u8)]| -> Option<u8> {
        fields
            .iter()
            .any(|f| f.ie_type == flags_type && f.applies(i))
            .then(|| {
                reports
                    .iter()
                    .filter(|(r, _)| fields.iter().any(|f| f.ie_type == *r && f.applies(i)))
                    .fold(0u8, |a, (_, bit)| a | bit)
            })
    };
    let forced: Vec<u16> = announced
        .iter()
        .filter(|&&(flags, reports)| flags_of(flags, reports).is_some())
        .flat_map(|&(_, reports)| reports.iter().map(|&(r, _)| r))
        .collect();
    for f in fields.iter().filter(|f| {
        f.applies(i)
            && Some(f.ie_type) != left_out
            && Some(f.ie_type) != left_out2
            && Some(f.ie_type) != left_out3
            && Some(f.ie_type) != left_out4
            && !left_pdi.contains(&f.ie_type)
    }) {
        let times = match (f.presence, dice.next() % 4) {
            _ if Some(f.ie_type) == needed => 1,
            _ if forced.contains(&f.ie_type) => 1,
            // the IEs that a trigger in the same group makes mandatory (RTP Header Extension ID, RTP Payload Type, the MBS parameters of
            // an Apply Action of FSSM or MBSU, the Forwarding Policy of a Destination Interface of SGi-LAN / N6-LAN, the Duplicating Parameters of a DUPL, the NW-TT Port
            // Number of a Port Management Information Container): always there
            // (and the Start Time and End Time of a Usage Report, the Forwarding Parameters of a Create FAR, the Measurement Period and
            // the Reporting Thresholds of the QoS reporting groups)
            _ if [343, 344, 301, 302, 41, 5, 197, 333, 75, 76, 4, 64, 348].contains(&f.ie_type)
                && f.presence != Presence::Optional =>
            {
                1
            }
            (Presence::Mandatory, 0) if f.multi => 2,
            (Presence::Mandatory, _) => 1,
            (_, 0) => 0,
            (_, 1) if f.multi => 2,
            (_, 3) => 0,
            _ => 1,
        };
        if let Some(&(_, reports)) = announced.iter().find(|&&(t, _)| t == f.ie_type) {
            if let Some(flags) = flags_of(f.ie_type, reports) {
                tlv(f.ie_type, &[flags], out);
            }
            continue;
        }
        for _ in 0..times {
            if f.grouped {
                let Some(g) = GROUPED.iter().find(|g| g.ie_type == f.ie_type) else {
                    continue;
                };
                if depth == 0 {
                    continue;
                }
                let mut inner = Vec::new();
                ies_of(g.fields, i, dice, depth - 1, &mut inner);
                tlv(f.ie_type, &inner, out);
            } else if f.ie_type == 172 && fields.iter().any(|g| g.ie_type == 166) {
                // the Steering Mode of a Create MAR: Smallest Delay, which asks nothing of the Weight and the Priority
                tlv(172, &[1], out);
            } else if f.ie_type == 171 && fields.iter().any(|g| g.ie_type == 333) {
                // the Transport Mode (333) is there, which only an MPQUIC functionality allows (Table 7.5.2.8-1): MPQUIC-UDP
                tlv(171, &[2], out);
            } else if let Some(v) = sample_value(f.ie_type) {
                tlv(f.ie_type, &v, out);
            }
        }
    }
}

fn interface() -> impl Strategy<Value = Interface> {
    proptest::sample::select(Interface::ALL.to_vec())
}

/// A datagram of one message of a type that exists on the reference point, and the reference point.
fn message_bytes() -> impl Strategy<Value = (Interface, Vec<u8>)> {
    interface().prop_flat_map(|i| message_on(i, false).prop_map(move |b| (i, b)))
}

/// A datagram of one message of a type that exists on `i` (a session related one only, if `session`).
fn message_on(i: Interface, session: bool) -> impl Strategy<Value = Vec<u8>> {
    (
        any::<proptest::sample::Index>(),
        proptest::collection::vec(any::<u8>(), 256),
        any::<u64>(),
        (0..=SeqNo::MAX),
        proptest::option::of(0u8..=15),
    )
        .prop_map(move |(pick, entropy, seid, seq, priority)| {
            let spec = {
                let on: Vec<_> = MESSAGES
                    .iter()
                    .filter(|m| {
                        i.applies_in(&m.appl) && (!session || is_session_related(m.message_type))
                    })
                    .collect();
                *on[pick.index(on.len())]
            };
            let mut body = Vec::new();
            ies_of(spec.fields, i, &mut Dice(entropy.iter()), 8, &mut body);
            let mut h = if is_session_related(spec.message_type) {
                Header::session(spec.message_type, Seid(seid), SeqNo::new(seq).unwrap())
            } else {
                Header::node(spec.message_type, SeqNo::new(seq).unwrap())
            };
            // the header of a node related message has no priority (clause 7.2.2.2)
            if is_session_related(spec.message_type) {
                h.priority = priority.map(|p| Priority::new(p).unwrap());
            }
            let mut w = Writer::new();
            h.encode(body.len(), &mut w).unwrap();
            w.put_bytes(&body);
            w.into_vec()
        })
}

/// The properties of a delivered message: if it can be sent again, it comes out as it came in (the order of IEs aside, which the
/// encoder normalises to the order of the tables), and again.
fn check_delivered(d: &Delivered, interface: Interface) -> Result<(), TestCaseError> {
    if d.notes.iter().any(|n| matches!(n, Note::SeidFlag { .. })) {
        prop_assert!(d.message.encode().is_err());
        return Ok(());
    }
    // lenient decoding, strict encoding: a value the specification forbids is delivered, but not sent again
    let Ok(once) = d.message.encode() else {
        return Ok(());
    };
    let mut again = receive(&once, interface);
    prop_assert_eq!(again.len(), 1);
    let Received::Delivered(back) = again.remove(0) else {
        return Err(TestCaseError::fail(format!(
            "not delivered back: {once:02x?}"
        )));
    };
    let mut expected = d.message.clone();
    expected.header.follow_on = false;
    prop_assert_eq!(&back.message, &expected);
    prop_assert_eq!(back.message.encode().unwrap(), once);
    Ok(())
}

fn check_received(data: &[u8], interface: Interface) -> Result<(), TestCaseError> {
    for r in receive(data, interface) {
        match r {
            Received::Delivered(d) => check_delivered(&d, interface)?,
            Received::BadRequest(b) => {
                // an answer is built or the reason it cannot be is given
                if let Some(Err(e)) = b.response(Vec::new(), None) {
                    let _ = e.to_string();
                }
            }
            Received::RejectedResponse(r) => prop_assert!(r.cause.is_rejection()),
            _ => {}
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn a_message_built_from_the_tables_is_delivered_and_is_a_fixed_point((i, bytes) in message_bytes()) {
        let mut got = receive(&bytes, i);
        prop_assert_eq!(got.len(), 1);
        let first = got.remove(0);
        let Received::Delivered(d) = first else {
            return Err(TestCaseError::fail(format!("not delivered ({first:?}): {bytes:02x?}")));
        };
        prop_assert!(d.notes.is_empty(), "{:?}", d.notes);
        prop_assert!(d.findings.is_empty(), "{:?}", d.findings);
        prop_assert_eq!(&d.raw, &bytes);
        prop_assert_eq!(d.message.encode().unwrap(), bytes.clone());
        prop_assert_eq!(d.message.encode_for(i).unwrap(), bytes);
    }

    #[test]
    fn a_message_with_an_octet_changed_is_received_without_panic(
        (i, mut bytes) in message_bytes(),
        at in any::<proptest::sample::Index>(),
        with in any::<u8>(),
    ) {
        let n = at.index(bytes.len());
        bytes[n] = with;
        check_received(&bytes, i)?;
    }

    #[test]
    fn a_message_that_is_cut_extended_or_repeated_is_received_without_panic(
        (i, bytes) in message_bytes(),
        cut in any::<proptest::sample::Index>(),
        junk in proptest::collection::vec(any::<u8>(), 0..6),
    ) {
        check_received(&bytes[..cut.index(bytes.len() + 1)], i)?;
        let mut longer = bytes.clone();
        longer.extend_from_slice(&junk);
        check_received(&longer, i)?;
        // the same message twice with a Follow-On flag on the first: a bundle (clause 6.5)
        let mut twice = bytes.clone();
        twice[0] |= 4;
        twice.extend_from_slice(&bytes);
        check_received(&twice, i)?;
    }

    #[test]
    fn a_message_is_received_on_every_reference_point_without_panic((_, bytes) in message_bytes()) {
        for i in Interface::ALL {
            check_received(&bytes, i)?;
        }
    }

    #[test]
    fn any_octets_are_received_without_panic(
        data in proptest::collection::vec(any::<u8>(), 0..400),
        i in interface(),
    ) {
        check_received(&data, i)?;
    }

    #[test]
    fn a_header_of_any_message_type_is_judged_by_its_type(
        t in any::<u8>(),
        i in interface(),
        seq in 0..=SeqNo::MAX,
        seid in proptest::option::of(any::<u64>()),
        body in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        let h = Header { message_type: t, seid: seid.map(Seid), seq: SeqNo::new(seq).unwrap(), priority: None, follow_on: false };
        let mut w = Writer::new();
        h.encode(body.len(), &mut w).unwrap();
        w.put_bytes(&body);
        let bytes = w.into_vec();
        let known_here = MESSAGES.iter().any(|m| m.message_type == t && i.applies_in(&m.appl));
        let r = receive(&bytes, i);
        prop_assert_eq!(r.len(), 1);
        if !known_here {
            // clauses 7.6.4 and 7.6.5: dropped, whatever the rest of the message is
            prop_assert!(matches!(r[0], Received::Discarded(_)), "{:?}", r[0]);
        } else {
            prop_assert!(!matches!(r[0], Received::Discarded(_)), "{:?}", r[0]);
        }
        let _ = MessageType(t).name();
    }

    #[test]
    fn session_messages_bundle_and_come_apart(
        (i, parts) in interface().prop_flat_map(|i| (Just(i), proptest::collection::vec(message_on(i, true), 1..4))),
    ) {
        let mut messages = Vec::new();
        for bytes in &parts {
            if let Some(Received::Delivered(d)) = receive(bytes, i).into_iter().next()
                && d.message.is_session_related()
            {
                messages.push(d.message);
            }
        }
        prop_assume!(!messages.is_empty());
        let bundle = encode_bundle(&messages).unwrap();
        let got = receive(&bundle, i);
        prop_assert_eq!(got.len(), messages.len());
        for (g, want) in got.into_iter().zip(&messages) {
            let Received::Delivered(g) = g else { return Err(TestCaseError::fail("not delivered")) };
            let mut m = g.message;
            m.header.follow_on = false;
            prop_assert_eq!(&m, want);
        }
    }
}

#[test]
fn the_ies_of_a_built_message_parse() {
    // a sanity check of the generator of the tests: the bodies it makes are well-formed TLV
    let mut out = Vec::new();
    let mut dice = Dice([1u8, 2, 3, 4, 5, 6, 7, 8].iter());
    let spec = MESSAGES.iter().find(|m| m.message_type == 50).unwrap();
    ies_of(spec.fields, Interface::N4, &mut dice, 8, &mut out);
    assert!(!out.is_empty());
    assert!(parse_ies(&out).is_ok());
}
