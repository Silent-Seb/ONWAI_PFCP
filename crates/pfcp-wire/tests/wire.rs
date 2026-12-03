//! Step 2 tests. The vectors are written out octet by octet from the figures of TS 29.244 (7.2.2.1-3, 8.1.1-2/3, 7.2.1A-1),
//! not produced by this crate, so they check the encoder as well as the decoder.

use pfcp_wire::*;

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

const HEARTBEAT_REQ: &str = "20 01 00 0c  00 00 01 00   00 60 00 04  e8 89 7c 30";
// version 1, S=0 | type 1 | length 12 = seq(3)+spare(1)+IE(8) | seq 1, spare | IE type 96 (Recovery Time Stamp), length 4, NTP seconds

const SESSION_DEL_REQ: &str = "21 36 00 0c  01 02 03 04 05 06 07 08  ab cd ef 00";
// version 1, S=1 | type 54 | length 12 = SEID(8)+seq(3)+spare(1) | SEID | seq 0xabcdef, spare

#[test]
fn node_header_figure_7_2_2_2_1() {
    let (h, total) = Header::decode(&hex(HEARTBEAT_REQ)).unwrap();
    assert_eq!(total, 16);
    assert_eq!(h, Header::node(1, SeqNo::new(1).unwrap()));
    assert_eq!(h.len(), 8);
    let mut w = Writer::new();
    h.encode(8, &mut w).unwrap();
    assert_eq!(w.as_slice(), &hex(HEARTBEAT_REQ)[..8]);
}

#[test]
fn session_header_figure_7_2_2_3_1() {
    let (h, total) = Header::decode(&hex(SESSION_DEL_REQ)).unwrap();
    assert_eq!(total, 16);
    assert_eq!(h.message_type, 54);
    assert_eq!(h.seid, Some(Seid(0x0102_0304_0506_0708)));
    assert_eq!(h.seq.get(), 0x00ab_cdef);
    assert_eq!(h.len(), 16);
    let mut w = Writer::new();
    h.encode(0, &mut w).unwrap();
    assert_eq!(w.as_slice(), hex(SESSION_DEL_REQ));
}

#[test]
fn mp_flag_puts_the_priority_in_bits_8_to_5_of_the_last_octet() {
    // MP = bit 2 -> 0x22 (node) / 0x23 (session); priority 5 -> last octet 0x50
    let m = hex("22 01 00 04  00 00 07 50");
    let (h, _) = Header::decode(&m).unwrap();
    assert_eq!(h.priority, Some(Priority::new(5).unwrap()));
    let mut w = Writer::new();
    h.encode(0, &mut w).unwrap();
    assert_eq!(w.as_slice(), m);
    // MP clear: the same octet is spare and ignored on decode, written as 0
    let (h, _) = Header::decode(&hex("20 01 00 04  00 00 07 f0")).unwrap();
    assert_eq!(h.priority, None);
    let mut w = Writer::new();
    h.encode(0, &mut w).unwrap();
    assert_eq!(w.as_slice(), hex("20 01 00 04  00 00 07 00"));
}

#[test]
fn spare_bits_of_the_first_octet_are_ignored() {
    // bits 5 and 4 spare: 0x38 = 001 11 0 0 0
    let (h, _) = Header::decode(&hex("38 01 00 04 00 00 01 00")).unwrap();
    assert_eq!(h.message_type, 1);
    assert!(!h.follow_on);
}

#[test]
fn all_flag_combinations_round_trip() {
    for session in [false, true] {
        for mp in [None, Some(0), Some(7), Some(15)] {
            for fo in [false, true] {
                for seq in [0, 1, 0x0080_0000, SeqNo::MAX] {
                    for ty in [1u8, 17, 50, 57, 255] {
                        let mut h = if session {
                            Header::session(ty, Seid(u64::MAX), SeqNo::new(seq).unwrap())
                        } else {
                            Header::node(ty, SeqNo::new(seq).unwrap())
                        };
                        h.priority = mp.map(|p| Priority::new(p).unwrap());
                        h.follow_on = fo;
                        let mut w = Writer::new();
                        h.encode(3, &mut w).unwrap();
                        w.put_bytes(&[1, 2, 3]);
                        let (back, total) = Header::decode(w.as_slice()).unwrap();
                        assert_eq!(back, h);
                        assert_eq!(total, w.len());
                    }
                }
            }
        }
    }
}

#[test]
fn version_other_than_1_is_reported_with_a_best_effort_sequence_number() {
    // version 2, S=0
    let e = Header::decode(&hex("40 01 00 04 12 34 56 00")).unwrap_err();
    assert_eq!(
        e,
        WireError::UnsupportedVersion {
            version: 2,
            seq: Some(SeqNo::new(0x123456).unwrap())
        }
    );
    // version 0 with S=1: sequence number sits after the SEID
    let e = Header::decode(&hex("01 36 00 0c 00 00 00 00 00 00 00 01 00 00 09 00")).unwrap_err();
    assert_eq!(
        e,
        WireError::UnsupportedVersion {
            version: 0,
            seq: Some(SeqNo::new(9).unwrap())
        }
    );
    // too short to read a sequence number at all
    let e = Header::decode(&hex("40 01 00 04")).unwrap_err();
    assert_eq!(
        e,
        WireError::UnsupportedVersion {
            version: 2,
            seq: None
        }
    );
}

#[test]
fn header_length_errors_clause_7_6_3() {
    assert_eq!(
        Header::decode(&hex("20 01 00")),
        Err(WireError::TooShortForHeader { available: 3 })
    );
    assert_eq!(
        Header::decode(&hex("20 01 00 04 00 00 01")),
        Err(WireError::TooShortForHeader { available: 7 })
    );
    // session header announced but only 8 octets present
    assert_eq!(
        Header::decode(&hex("21 36 00 0c 01 02 03 04")),
        Err(WireError::TooShortForHeader { available: 8 })
    );
    // Length smaller than the rest of the header (needs 4 for S=0, 12 for S=1)
    assert_eq!(
        Header::decode(&hex("20 01 00 03 00 00 01 00")),
        Err(WireError::LengthTooSmall {
            declared: 3,
            minimum: 4
        })
    );
    assert_eq!(
        Header::decode(&hex("21 36 00 0b 01 02 03 04 05 06 07 08 ab cd ef 00")),
        Err(WireError::LengthTooSmall {
            declared: 11,
            minimum: 12
        })
    );
    // Length larger than the datagram
    assert_eq!(
        Header::decode(&hex("20 01 00 0c 00 00 01 00")),
        Err(WireError::LengthMismatch {
            declared: 16,
            actual: 8
        })
    );
}

#[test]
fn single_message_datagram() {
    let buf = hex(HEARTBEAT_REQ);
    let d = Datagram::parse(&buf);
    assert_eq!(d.error, None);
    let f = d.single().unwrap();
    assert_eq!(f.raw, buf.as_slice());
    assert_eq!(f.body, &buf[8..]);
    let m = RawMessage::decode(&buf).unwrap();
    assert_eq!(m.ies, vec![RawIe::new(96, hex("e8 89 7c 30")).unwrap()]);
    assert_eq!(m.to_vec().unwrap(), buf);
}

#[test]
fn trailing_octets_after_a_single_message_are_a_length_error() {
    let mut buf = hex(HEARTBEAT_REQ);
    buf.push(0);
    let d = Datagram::parse(&buf);
    assert_eq!(d.frames.len(), 1, "the message itself is intact");
    assert_eq!(
        d.error,
        Some(WireError::LengthMismatch {
            declared: 16,
            actual: 17
        })
    );
    assert!(d.single().is_none());
    assert!(RawMessage::decode(&buf).is_err());
}

#[test]
fn bundle_figure_7_2_1a_1() {
    // two session messages; FO (bit 3) set on the first: 0x25
    let a = hex("25 34 00 0c  00 00 00 00 00 00 00 01  00 00 01 00"); // type 52 would be 0x34
    let b = hex("21 36 00 0c  00 00 00 00 00 00 00 02  00 00 02 00");
    let mut buf = a.clone();
    buf.extend_from_slice(&b);
    let d = Datagram::parse(&buf);
    assert_eq!(d.error, None);
    assert_eq!(d.frames.len(), 2);
    assert_eq!(d.frames[0].raw, a.as_slice());
    assert!(d.frames[0].header.follow_on);
    assert_eq!(d.frames[1].raw, b.as_slice());
    assert!(!d.frames[1].header.follow_on);
    assert_eq!(d.frames[1].header.seq.get(), 2); // octets 00 00 02, then the spare octet
    assert!(d.single().is_none());

    // encode_bundle sets FO itself, ignoring what the headers say
    let msgs: Vec<RawMessage> = d
        .frames
        .iter()
        .map(|f| RawMessage::from_frame(f).unwrap())
        .collect();
    let mut clean = msgs.clone();
    clean[0].header.follow_on = false;
    clean[1].header.follow_on = true;
    assert_eq!(encode_bundle(&clean).unwrap(), buf);
    // a bundle of one is just the message
    assert_eq!(encode_bundle(&clean[1..]).unwrap(), b);
}

#[test]
fn bundle_problems() {
    let a = hex("25 34 00 0c  00 00 00 00 00 00 00 01  00 00 01 00");
    // FO on the last message
    let d = Datagram::parse(&a);
    assert_eq!(d.frames.len(), 1);
    assert_eq!(d.error, Some(WireError::FollowOnWithoutMessage));
    // a good first message, a broken second one: the first is still delivered
    let mut buf = a.clone();
    buf.extend_from_slice(&hex("21 36 00 0c 00 00"));
    let d = Datagram::parse(&buf);
    assert_eq!(d.frames.len(), 1);
    assert_eq!(d.error, Some(WireError::TooShortForHeader { available: 6 }));
    // node related messages are not bundled (clause 6.5)
    let hb = RawMessage::decode(&hex(HEARTBEAT_REQ)).unwrap();
    assert_eq!(
        encode_bundle(&[hb.clone(), hb]),
        Err(WireError::NodeMessageInBundle)
    );
}

#[test]
fn ie_header_figure_8_1_1_2() {
    // Cause (type 19), length 1, value 1 ("Request accepted")
    let buf = hex("00 13 00 01 01");
    let mut r = Reader::new(&buf);
    let ie = read_ie(&mut r).unwrap();
    assert_eq!(
        (ie.ie_type, ie.enterprise_id, ie.data),
        (19, None, &[1u8][..])
    );
    assert!(r.is_empty());
    assert_eq!(parse_ies(&buf).unwrap()[0].wire_len(), 5);
}

#[test]
fn vendor_ie_figure_8_1_1_3() {
    // type 0x8001 (bit 8 of octet 1 set), length 5 = Enterprise ID(2)+3 octets, Enterprise ID 0x1234
    let buf = hex("80 01 00 05 12 34 aa bb cc");
    let ies = parse_ies(&buf).unwrap();
    assert_eq!(
        ies,
        vec![RawIe::vendor(0x8001, 0x1234, hex("aa bb cc")).unwrap()]
    );
    assert!(ies[0].is_vendor());
    let mut w = Writer::new();
    ies[0].encode(&mut w).unwrap();
    assert_eq!(w.as_slice(), buf);
    // a vendor IE with nothing after its Enterprise ID is legal
    assert_eq!(
        parse_ies(&hex("ff ff 00 02 00 2a")).unwrap()[0].data,
        Vec::<u8>::new()
    );
}

#[test]
fn ie_errors_clause_7_6_7() {
    // fewer than 4 octets where an IE header should be
    assert_eq!(
        parse_ies(&hex("00 13 00")),
        Err(WireError::IeHeaderTruncated { available: 3 })
    );
    // Length larger than what is left: the offending IE is identified
    assert_eq!(
        parse_ies(&hex("00 13 00 05 01")),
        Err(WireError::IeLength {
            ie_type: 19,
            declared: 5,
            available: 1
        })
    );
    // the same inside a longer body: the first IE is fine, the second is the offender
    assert_eq!(
        parse_ies(&hex("00 13 00 01 01  00 3c 00 09 00")),
        Err(WireError::IeLength {
            ie_type: 60,
            declared: 9,
            available: 1
        })
    );
    // vendor IE without room for the Enterprise ID
    assert_eq!(
        parse_ies(&hex("80 00 00 01 00")),
        Err(WireError::VendorIeTooShort {
            ie_type: 0x8000,
            declared: 1
        })
    );
    // the iterator stops at the first error
    let mut it = IeIter::new(&[0, 1, 0, 9, 0]);
    assert!(it.next().unwrap().is_err());
    assert!(it.next().is_none());
}

#[test]
fn raw_ie_construction_and_encoding_rules() {
    assert!(RawIe::new(0x8000, vec![]).is_err());
    assert!(RawIe::vendor(0x7fff, 1, vec![]).is_err());
    let bad = RawIe {
        ie_type: 0x9000,
        enterprise_id: None,
        data: vec![],
    };
    assert_eq!(
        bad.encode(&mut Writer::new()),
        Err(WireError::VendorMismatch { ie_type: 0x9000 })
    );
    let bad = RawIe {
        ie_type: 5,
        enterprise_id: Some(1),
        data: vec![],
    };
    assert_eq!(
        bad.encode(&mut Writer::new()),
        Err(WireError::VendorMismatch { ie_type: 5 })
    );
    // the largest content that fits, and one more
    let mut w = Writer::new();
    RawIe::new(1, vec![0; 65535])
        .unwrap()
        .encode(&mut w)
        .unwrap();
    assert_eq!(w.len(), 65539);
    let mut w = Writer::new();
    assert!(
        RawIe::new(1, vec![0; 65536])
            .unwrap()
            .encode(&mut w)
            .is_err()
    );
    assert!(w.is_empty(), "a failed IE leaves nothing behind");
    // vendor IE: the Enterprise ID counts into the length
    assert!(
        RawIe::vendor(0x8000, 1, vec![0; 65534])
            .unwrap()
            .encode(&mut Writer::new())
            .is_err()
    );
    assert!(
        RawIe::vendor(0x8000, 1, vec![0; 65533])
            .unwrap()
            .encode(&mut Writer::new())
            .is_ok()
    );
}

#[test]
fn grouped_ie_nests_and_unknown_ies_survive() {
    // Create PDR (type 1) holding PDR ID (type 56, 2 octets), an unknown type 0x7ff0 and a vendor IE, then a repeated PDR ID
    let inner =
        hex("00 38 00 02 00 01   7f f0 00 03 de ad be   80 07 00 03 00 09 ff   00 38 00 02 00 02");
    let mut w = Writer::new();
    w.ie(1, |w| {
        w.put_bytes(&inner);
        Ok(())
    })
    .unwrap();
    let outer = parse_ies(w.as_slice()).unwrap();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].data, inner);
    let kids = parse_ies(&outer[0].data).unwrap();
    assert_eq!(
        kids.iter().map(|k| k.ie_type).collect::<Vec<_>>(),
        [56, 0x7ff0, 0x8007, 56]
    );
    // order and repetition are kept, and re-encoding gives the same octets
    let mut again = Writer::new();
    again
        .ie(1, |w| kids.iter().try_for_each(|k| k.encode(w)))
        .unwrap();
    assert_eq!(again.as_slice(), w.as_slice());
}

#[test]
fn writer_ie_closure_error_rolls_back() {
    let mut w = Writer::new();
    w.put_u8(0xaa);
    let r = w.ie(1, |w| {
        w.put_u32(1);
        Err(WireError::VendorMismatch { ie_type: 0 })
    });
    assert!(r.is_err());
    assert_eq!(w.as_slice(), [0xaa]);
    assert!(w.ie(0x8000, |_| Ok(())).is_err());
    assert!(w.vendor_ie(0x10, 1, |_| Ok(())).is_err());
}

#[test]
fn reader_never_panics_and_reports_what_is_missing() {
    let mut r = Reader::new(&[1, 2, 3]);
    assert_eq!(r.u16().unwrap(), 0x0102);
    assert_eq!(
        r.u32(),
        Err(WireError::Truncated {
            needed: 4,
            available: 1
        })
    );
    assert_eq!(r.u8().unwrap(), 3);
    assert!(r.u8().is_err() && r.peek_u8().is_err());
    let mut r = Reader::new(&[0xff, 0xee, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(r.u24().unwrap(), 0xffeedd);
    assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
    assert!(r.is_empty());
    assert_eq!(Reader::new(&[1, 2, 3]).sub(2).unwrap().rest(), &[1, 2]);
}

#[test]
fn sequence_number_and_priority_ranges() {
    assert!(SeqNo::new(SeqNo::MAX).is_ok());
    assert!(SeqNo::new(SeqNo::MAX + 1).is_err());
    assert_eq!(SeqNo::new(SeqNo::MAX).unwrap().next().get(), 0);
    assert_eq!(SeqNo::wrapping(0x0100_0005).get(), 5);
    assert!(Priority::new(15).is_ok() && Priority::new(16).is_err());
}

#[test]
fn message_too_long_for_the_length_field() {
    let h = Header::session(52, Seid(1), SeqNo::new(1).unwrap());
    // Length counts everything after the first 4 octets: 12 + body
    assert!(h.encode(65535 - 12, &mut Writer::new()).is_ok());
    assert!(h.encode(65535 - 11, &mut Writer::new()).is_err());
}

#[test]
fn decoder_survives_every_prefix_and_every_single_octet_flip_of_a_real_looking_message() {
    let good = hex(
        "21 34 00 1e  00 00 00 00 00 00 00 01  00 00 05 00  00 38 00 02 00 01  80 01 00 03 00 07 aa  00 13 00 01 01",
    );
    assert_eq!(good.len(), 4 + 0x1e);
    assert!(Datagram::parse(&good).single().is_some());
    for n in 0..good.len() {
        let d = Datagram::parse(&good[..n]);
        assert!(
            d.error.is_some(),
            "prefix of {n} octets is not a whole message"
        );
    }
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut m = good.clone();
            m[i] ^= 1 << bit;
            let d = Datagram::parse(&m);
            for f in &d.frames {
                let _ = parse_ies(f.body); // must not panic
            }
        }
    }
}
