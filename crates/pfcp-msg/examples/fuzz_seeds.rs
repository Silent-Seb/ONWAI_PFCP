//! Writes the seed corpus of the fuzz targets (`fuzz/fuzz_targets`) into a directory: one file per seed under `<dir>/<target>/`.
//!
//!     cargo run -q -p pfcp-msg --example fuzz_seeds -- fuzz/corpus
//!
//! The seeds are the messages of the independent vectors and of the captures in `tests/`, and one valid value of every leaf IE
//! (`pfcp_ie::sample_value`). The corpus itself is git-ignored; this regenerates it.

use std::fs;
use std::path::Path;

use pfcp_msg::Interface;
use pfcp_msg::ie::{IMPLEMENTED, sample_value};

const FILES: [(&str, &str); 2] = [
    (include_str!("../tests/vectors/scapy.txt"), "scapy"),
    (include_str!("../tests/captures/sim_n4.txt"), "sim_n4"),
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn interface_index(name: &str) -> u8 {
    let all = [
        ("Sxa", Interface::Sxa),
        ("Sxb", Interface::Sxb),
        ("Sxc", Interface::Sxc),
        ("N4", Interface::N4),
        ("N4mb", Interface::N4mb),
    ];
    all.iter()
        .position(|(n, _)| *n == name)
        .expect("interface name") as u8
}

fn write(dir: &Path, target: &str, name: &str, data: &[u8]) {
    let d = dir.join(target);
    fs::create_dir_all(&d).expect("create dir");
    fs::write(d.join(name), data).expect("write seed");
}

fn main() {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("usage: fuzz_seeds <corpus dir>");
        std::process::exit(2);
    };
    let dir = Path::new(&dir);
    let mut n = 0;
    for (text, file) in FILES {
        let mut interface = String::new();
        let mut script = vec![0u8, 0];
        for line in text.lines() {
            if let Some(i) = line.strip_prefix("# interface: ") {
                interface = i.trim().to_string();
                continue;
            }
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            // `name | Interface | hex` (vectors) or `frame -> | hex` (captures)
            let fields: Vec<&str> = line.split(" | ").collect();
            let (iface, hex, from_a) = if fields.len() == 3 {
                (fields[1].to_string(), fields[2], true)
            } else {
                (interface.clone(), fields[1], fields[0].contains("->"))
            };
            let data = unhex(hex.trim());
            let i = interface_index(&iface);
            let mut seed = vec![i];
            seed.extend_from_slice(&data);
            n += 1;
            write(dir, "decode_message", &format!("{file}-{n:03}"), &data);
            write(dir, "roundtrip", &format!("{file}-{n:03}"), &seed);
            // the node script: a datagram from peer A or B, a second passes
            script[1] = i;
            script.push(if from_a { 0 } else { 1 });
            script.extend_from_slice(&(data.len() as u16).to_be_bytes());
            script.extend_from_slice(&data);
        }
        write(dir, "node_datagrams", &format!("{file}-script"), &script);
    }
    for (ie_type, name) in IMPLEMENTED {
        if let Some(v) = sample_value(*ie_type) {
            let mut seed = ie_type.to_be_bytes().to_vec();
            seed.extend_from_slice(&v);
            let name: String = name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            write(dir, "decode_ie", &format!("ie-{ie_type:03}-{name}"), &seed);
        }
    }
    println!("seeds written to {}", dir.display());
}
