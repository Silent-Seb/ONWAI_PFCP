//! Captured PFCP traffic (`tests/captures/*.txt`, made by `tools/extract_pcap_pfcp.py`) must decode, mean something and lose nothing.
//!
//! Every line is one UDP payload (which may bundle messages). Every message has to come out of `receive` as a usable message (or as a
//! rejection that lacks IEs, clause 7.2.3.2), and the IEs of the message we encode from it have to be the IEs that were captured
//! (as sets: the order of IEs is not significant). Files whose name starts with `sim_` come from this library's own simulation
//! (`cargo run -p onwai-pfcp --example dump_pcap`, checked with Wireshark and scapy by `tools/check_wireshark.py` and
//! `tools/check_scapy.py`): they must also decode without findings and re-encode byte for byte. Drop a capture of another
//! implementation next to them (neutralised: no operator names, subscriber data or product names) and this test covers it.

use pfcp_msg::wire::{Header, RawIe, parse_ies};
use pfcp_msg::{GROUPED, Interface, Received, receive};

pub fn canonical(ies: &[RawIe]) -> Vec<(u16, Vec<u8>)> {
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

fn interface(name: &str) -> Interface {
    match name {
        "Sxa" => Interface::Sxa,
        "Sxb" => Interface::Sxb,
        "Sxc" => Interface::Sxc,
        "N4" => Interface::N4,
        "N4mb" => Interface::N4mb,
        "SxaSxb" => Interface::SxaSxb,
        other => panic!("interface {other}"),
    }
}

#[test]
fn captures_decode_and_lose_nothing() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/captures");
    let mut files = 0;
    let mut messages = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "txt") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let own = name.starts_with("sim_");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        let iface = interface(
            lines
                .next()
                .and_then(|l| l.strip_prefix("# interface: "))
                .unwrap_or_else(|| panic!("{name}: first line `# interface: N4`")),
        );
        files += 1;
        for line in lines.filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let (head, hex) = line.split_once(" | ").unwrap();
            let data: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            for r in receive(&data, iface) {
                messages += 1;
                match r {
                    Received::Delivered(d) => {
                        if own {
                            assert!(d.findings.is_empty(), "{name} {head}: {:?}", d.findings);
                        } else if !d.findings.is_empty() {
                            eprintln!("{name} {head}: findings {:?}", d.findings);
                        }
                        let (h, _) = Header::decode(&d.raw).unwrap();
                        let original = canonical(&parse_ies(&d.raw[h.len()..]).unwrap());
                        let ours = canonical(&d.message.ies().unwrap());
                        assert_eq!(ours, original, "{name} {head}: nothing lost");
                        if own && !d.message.header.follow_on {
                            assert_eq!(d.message.encode().unwrap(), d.raw, "{name} {head}");
                        }
                    }
                    Received::RejectedResponse(_) => {}
                    other => panic!("{name} {head}: {other:?}"),
                }
            }
        }
    }
    assert!(
        files >= 1 && messages >= 20,
        "{files} files, {messages} messages"
    );
}
