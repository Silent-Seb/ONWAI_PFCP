//! Decode the PFCP datagrams of a capture that `tools/extract_pcap_pfcp.py` turned into a text file and print what is in them.
//!
//! `cargo run -p pfcp-msg --example decode_capture -- crates/pfcp-msg/tests/captures/sim_n4.txt [--interface N4]`
//!
//! One line per message: frame, direction, type, sequence number, SEID, the Cause if there is one, and the outcome of clause 7.6
//! (findings, rejection, discard). The interface comes from the first line of the file unless `--interface` is given.

use pfcp_msg::{Interface, MESSAGES, Received, receive};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: decode_capture FILE [--interface N4]");
        std::process::exit(2);
    };
    let mut interface = None;
    while let Some(a) = args.next() {
        if a == "--interface" {
            interface = args.next();
        }
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(1);
    });
    let mut lines = text.lines().peekable();
    let from_file = lines
        .peek()
        .and_then(|l| l.strip_prefix("# interface: "))
        .map(str::to_string);
    let Some(name) = interface.or(from_file) else {
        eprintln!(
            "no interface: give --interface Sxa|Sxb|Sxc|N4|N4mb or a first line \"# interface: ...\""
        );
        std::process::exit(2);
    };
    let interface = match name.as_str() {
        "Sxa" => Interface::Sxa,
        "Sxb" => Interface::Sxb,
        "Sxc" => Interface::Sxc,
        "N4" => Interface::N4,
        "N4mb" => Interface::N4mb,
        other => panic!("unknown interface {other}"),
    };
    for line in lines.filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (head, hex) = line.split_once(" | ").expect("`<frame> <dir> | <hex>`");
        let data: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        for r in receive(&data, interface) {
            match r {
                Received::Delivered(d) => {
                    let t = d.message.message_type();
                    let n = MESSAGES
                        .iter()
                        .find(|m| m.message_type == t)
                        .map_or("?", |m| m.name);
                    let seid = d
                        .message
                        .header
                        .seid
                        .map_or("-".to_string(), |s| format!("{s}"));
                    let cause = d
                        .message
                        .cause()
                        .map_or(String::new(), |c| format!(" cause {c:?}"));
                    println!(
                        "{head:<8} {n} seq {} seid {seid}{cause}: {} findings",
                        d.message.header.seq.get(),
                        d.findings.len()
                    );
                    for f in &d.findings {
                        println!("           {f:?}");
                    }
                }
                other => println!("{head:<8} {other:?}"),
            }
        }
    }
}
