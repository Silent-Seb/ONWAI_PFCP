//! Property tests of the wire layer: every combination of header flags survives encoding and decoding, any octets are read without a
//! panic, and what is read is written back as it was (the TLV layer is lossless).

use pfcp_wire::{
    Datagram, Header, Priority, RawIe, RawMessage, Seid, SeqNo, Writer, encode_bundle, parse_ies,
};
use proptest::prelude::*;

fn seq() -> impl Strategy<Value = SeqNo> {
    (0..=SeqNo::MAX).prop_map(|v| SeqNo::new(v).unwrap())
}

/// Every combination of the flags S, MP and FO with any message type, sequence number, SEID and priority.
fn header() -> impl Strategy<Value = Header> {
    (
        any::<u8>(),
        proptest::option::of(any::<u64>()),
        seq(),
        proptest::option::of(0u8..=15),
        any::<bool>(),
    )
        .prop_map(|(message_type, seid, seq, priority, follow_on)| Header {
            message_type,
            seid: seid.map(Seid),
            seq,
            priority: priority.map(|p| Priority::new(p).unwrap()),
            follow_on,
        })
}

fn ie() -> impl Strategy<Value = RawIe> {
    let data = proptest::collection::vec(any::<u8>(), 0..200);
    prop_oneof![
        (0u16..32768, data.clone()).prop_map(|(t, d)| RawIe::new(t, d).unwrap()),
        (32768u16.., any::<u16>(), data).prop_map(|(t, e, d)| RawIe::vendor(t, e, d).unwrap()),
    ]
}

proptest! {
    #[test]
    fn a_header_decodes_to_what_was_encoded(h in header(), body_len in 0usize..2000) {
        let mut w = Writer::new();
        h.encode(body_len, &mut w).unwrap();
        let mut bytes = w.into_vec();
        prop_assert_eq!(bytes.len(), h.len());
        // the Length field counts what follows the first four octets (clause 7.2.2.1)
        prop_assert_eq!(usize::from(u16::from_be_bytes([bytes[2], bytes[3]])), h.len() - 4 + body_len);
        bytes.resize(h.len() + body_len, 0xa5);
        let (back, total) = Header::decode(&bytes).unwrap();
        prop_assert_eq!(back, h);
        prop_assert_eq!(total, bytes.len());
        // flags and fields agree: S, MP and FO are exactly the options
        prop_assert_eq!(bytes[0] >> 5, 1, "version");
        prop_assert_eq!(bytes[0] & 1 == 1, h.seid.is_some());
        prop_assert_eq!(bytes[0] & 2 != 0, h.priority.is_some());
        prop_assert_eq!(bytes[0] & 4 != 0, h.follow_on);
    }

    #[test]
    fn a_header_is_cut_where_its_length_says(h in header(), body in proptest::collection::vec(any::<u8>(), 0..64), extra in 0usize..8) {
        let mut w = Writer::new();
        h.encode(body.len(), &mut w).unwrap();
        w.put_bytes(&body);
        let mut bytes = w.into_vec();
        let exact = bytes.len();
        // a truncated message is an error and never a panic, whatever the cut
        for cut in 0..exact {
            prop_assert!(Header::decode(&bytes[..cut]).is_err());
            let _ = Header::decode_prefix(&bytes[..cut]);
        }
        // octets after the message belong to the next one (or are an error): `decode` reports where the first ends
        bytes.extend(std::iter::repeat_n(0u8, extra));
        let r = Header::decode(&bytes);
        prop_assert!(r.is_ok() || extra > 0);
        if let Ok((_, total)) = r {
            prop_assert_eq!(total, exact);
        }
    }

    #[test]
    fn spare_bits_do_not_change_what_is_read(h in header(), spare in any::<u8>()) {
        let mut w = Writer::new();
        h.encode(0, &mut w).unwrap();
        let mut bytes = w.into_vec();
        // octet 1 bits 5-4 and the last octet (spare, or the priority in its high half) are free
        bytes[0] |= spare & 0x18;
        let last = bytes.len() - 1;
        bytes[last] |= spare & 0x0f;
        let (back, _) = Header::decode(&bytes).unwrap();
        prop_assert_eq!(back, h);
    }

    #[test]
    fn any_octets_are_read_without_panic(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Header::decode(&data);
        let _ = Header::decode_prefix(&data);
        let _ = Header::peek_version(&data);
        let d = Datagram::parse(&data);
        let mut at = 0;
        for f in &d.frames {
            prop_assert_eq!(f.raw, &data[at..at + f.raw.len()]);
            at += f.raw.len();
        }
        let _ = RawMessage::decode(&data);
        if let Ok(ies) = parse_ies(&data) {
            let mut w = Writer::new();
            for ie in &ies {
                ie.encode(&mut w).unwrap();
            }
            prop_assert_eq!(w.as_slice(), &data[..], "the TLV layer changed the octets");
        }
    }

    #[test]
    fn ies_written_are_the_ies_read(ies in proptest::collection::vec(ie(), 0..12)) {
        let mut w = Writer::new();
        for ie in &ies {
            ie.encode(&mut w).unwrap();
        }
        prop_assert_eq!(w.len(), ies.iter().map(RawIe::wire_len).sum::<usize>());
        prop_assert_eq!(parse_ies(w.as_slice()).unwrap(), ies);
    }

    #[test]
    fn a_message_is_the_message_that_was_written(h in header(), ies in proptest::collection::vec(ie(), 0..8)) {
        let m = RawMessage { header: Header { follow_on: false, ..h }, ies };
        let bytes = m.to_vec().unwrap();
        prop_assert_eq!(RawMessage::decode(&bytes).unwrap(), m);
    }

    #[test]
    fn a_bundle_comes_apart_into_its_messages(
        parts in proptest::collection::vec((header(), proptest::collection::vec(ie(), 0..4)), 1..6),
    ) {
        let messages: Vec<RawMessage> = parts
            .into_iter()
            .map(|(h, ies)| RawMessage { header: Header { seid: Some(h.seid.unwrap_or(Seid(0))), ..h }, ies })
            .collect();
        let bytes = encode_bundle(&messages).unwrap();
        let d = Datagram::parse(&bytes);
        prop_assert!(d.error.is_none());
        prop_assert_eq!(d.frames.len(), messages.len());
        for (i, (f, m)) in d.frames.iter().zip(&messages).enumerate() {
            // the FO flag is set on all but the last, whatever the headers said
            prop_assert_eq!(f.header.follow_on, i + 1 < messages.len());
            let back = RawMessage::from_frame(f).unwrap();
            prop_assert_eq!(back.ies, m.ies.clone());
            prop_assert_eq!(Header { follow_on: false, ..back.header }, Header { follow_on: false, ..m.header });
        }
    }

    #[test]
    fn sequence_numbers_stay_in_24_bits(v in any::<u32>()) {
        prop_assert_eq!(SeqNo::new(v).is_ok(), v <= SeqNo::MAX);
        let s = SeqNo::wrapping(v);
        prop_assert!(s.get() <= SeqNo::MAX);
        prop_assert_eq!(s.get(), v & SeqNo::MAX);
        prop_assert_eq!(s.next().get(), (s.get() + 1) % (SeqNo::MAX + 1));
    }
}
