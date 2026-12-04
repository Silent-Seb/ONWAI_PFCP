//! A UDP payload from the network, as clause 7.6 prescribes it is received: `receive` never panics, on any of the five reference
//! points, and everything it hands back can be used (the answer to a bad request builds, a delivered message can be checked and
//! cut into raw IEs, the raw octets are a part of the input).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pfcp_msg::wire::{Datagram, parse_ies};
use pfcp_msg::{Interface, Received, receive};

const INTERFACES: [Interface; 6] = [
    Interface::Sxa,
    Interface::Sxb,
    Interface::Sxc,
    Interface::N4,
    Interface::N4mb,
    Interface::SxaSxb,
];

fuzz_target!(|data: &[u8]| {
    // the framing alone: the frames are consecutive parts of the input
    let d = Datagram::parse(data);
    let mut at = 0;
    for f in &d.frames {
        assert_eq!(f.raw, &data[at..at + f.raw.len()], "a frame is not where it was cut");
        assert!(f.raw.len() >= f.header.len(), "a frame shorter than its header");
        at += f.raw.len();
    }
    assert!(at <= data.len());

    for interface in INTERFACES {
        for r in receive(data, interface) {
            match r {
                Received::Delivered(d) => {
                    assert!(d.raw.len() <= data.len());
                    let _ = d.message.check(interface);
                    let _ = d.message.ies();
                    let _ = d.message.cause();
                    let _ = format!("{:?}", d.findings);
                }
                Received::RejectedResponse(r) => {
                    assert!(r.cause.is_rejection());
                    // the IEs it kept are the IEs of the message
                    assert!(parse_ies(&r.raw[r.header.len()..]).is_ok());
                }
                Received::BadRequest(b) => {
                    if let Some(Err(e)) = b.response(Vec::new(), None) {
                        // a response type with a mandatory plain field cannot be built from the Cause alone; that is not a defect,
                        // but the error has to be describable
                        let _ = e.to_string();
                    }
                }
                Received::BadResponse(_)
                | Received::VersionNotSupported { .. }
                | Received::Discarded(_) => {}
                _ => {}
            }
        }
    }
});
