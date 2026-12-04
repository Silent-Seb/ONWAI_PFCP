//! One information element value, for every leaf IE type the crate has a codec for. The first two octets choose the IE type, the rest
//! is the value. Lenient decoding never panics; what it accepts and re-encodes is a fixed point (decoding the output and encoding it
//! again gives the same octets); a value that is valid in the strict sense is what the lenient decoder returns too.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pfcp_msg::ie::{IMPLEMENTED, roundtrip_value, strict_value};
use pfcp_msg::wire::{RawIe, Writer, parse_ies};

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    // choose among the implemented types, but let the two octets also name any other value (unknown types return `None`)
    let raw = u16::from_be_bytes([data[0], data[1]]);
    let ie_type = if raw & 0x8000 != 0 {
        IMPLEMENTED[usize::from(raw & 0x7fff) % IMPLEMENTED.len()].0
    } else {
        raw
    };
    let value = &data[2..];

    if let Some(Ok(once)) = roundtrip_value(ie_type, value) {
        let twice = roundtrip_value(ie_type, &once)
            .unwrap_or_else(|| panic!("IE {ie_type}: the type vanished"))
            .unwrap_or_else(|e| panic!("IE {ie_type}: re-decoding the output of the encoder failed: {e}"));
        assert_eq!(once, twice, "IE {ie_type}: not a fixed point");
    }
    if let Some(strict) = strict_value(ie_type, value) {
        let lenient = roundtrip_value(ie_type, value)
            .expect("a type with a strict codec has a lenient one")
            .expect("a strictly valid value is accepted by the lenient decoder");
        assert_eq!(strict, lenient, "IE {ie_type}: strict and lenient decoding disagree");
    }

    // the TLV layer: the IEs of a sequence, written again, are the same octets
    if let Ok(ies) = parse_ies(data) {
        let mut w = Writer::new();
        for ie in &ies {
            ie.encode(&mut w).expect("an IE that was read can be written");
        }
        assert_eq!(w.as_slice(), data, "TLV re-encoding changed the octets");
        let _: Vec<RawIe> = ies;
    }
});
