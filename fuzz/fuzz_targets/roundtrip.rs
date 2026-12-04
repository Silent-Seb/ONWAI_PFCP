//! What the receiver delivers can be sent again and means the same: the first octet chooses the reference point, the rest is a datagram.
//! What `receive` delivers and the strict encoder accepts (not the SEID flag that does not fit the type, which the receiver notes, and not
//! a value the lenient decoder took but the specification forbids) is a fixed point: what it encodes to is delivered as the same message, and encoding that gives the same octets again. Bundles of the delivered
//! session related messages are the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pfcp_msg::{Delivered, Interface, Note, Received, encode_bundle, receive};

const INTERFACES: [Interface; 6] = [
    Interface::Sxa,
    Interface::Sxb,
    Interface::Sxc,
    Interface::N4,
    Interface::N4mb,
    Interface::SxaSxb,
];

fn delivered_once(bytes: &[u8], interface: Interface) -> Delivered {
    let mut r = receive(bytes, interface);
    assert_eq!(r.len(), 1, "a message we encoded is not one message: {bytes:02x?}");
    match r.remove(0) {
        Received::Delivered(d) => *d,
        other => panic!("a message we encoded is not delivered back ({other:?}): {bytes:02x?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, datagram)) = data.split_first() else {
        return;
    };
    let interface = INTERFACES[usize::from(first) % INTERFACES.len()];

    let mut sendable = Vec::new();
    for r in receive(datagram, interface) {
        let Received::Delivered(d) = r else { continue };
        if d.notes.iter().any(|n| matches!(n, Note::SeidFlag { .. })) {
            assert!(d.message.encode().is_err(), "a SEID flag that does not fit was encoded");
            continue;
        }
        // decoding is lenient and encoding strict: a value the decoder accepts but the specification does not allow (an Outer Header
        // Creation without a description, say) is delivered, with its octets in `raw`, and refused when it is built again
        let Ok(once) = d.message.encode() else { continue };
        let back = delivered_once(&once, interface);
        let mut expected = d.message.clone();
        expected.header.follow_on = false;
        assert_eq!(back.message, expected, "the message changed in the round trip");
        assert!(back.notes.is_empty(), "notes on a message we encoded: {:?}", back.notes);
        let twice = back.message.encode().expect("it encoded once");
        assert_eq!(once, twice, "encoding is not a fixed point");
        // what is wrong with an IE that was kept as it came (a malformed optional one, an IE of another interface) is still wrong
        // (as a set: the IEs are written in the order of the table, so the order they are found in changes)
        let sorted = |f: &[pfcp_msg::Finding]| {
            let mut v: Vec<String> = f.iter().map(|f| format!("{f:?}")).collect();
            v.sort();
            v
        };
        assert_eq!(sorted(&back.findings), sorted(&d.findings), "the findings changed in the round trip");
        if back.message.is_session_related() {
            sendable.push(back.message);
        }
    }

    if sendable.len() > 1 {
        let bundle = encode_bundle(&sendable).expect("session related messages bundle");
        let got = receive(&bundle, interface);
        assert_eq!(got.len(), sendable.len(), "the bundle came apart differently");
        for (g, want) in got.into_iter().zip(&sendable) {
            let Received::Delivered(g) = g else {
                panic!("a message of a bundle is not delivered");
            };
            let mut m = g.message;
            m.header.follow_on = false;
            assert_eq!(&m, want);
        }
    }
});
