//! Step 1: the committed model in `specs/model/` is what `codegen/spec-source.toml` pins, and it is structurally sound.
//! (Re-extracting it from the Word document needs the document: `python3 -I tools/extract_29244_model.py <docx> specs/model --check`.)

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load(name: &str) -> (Vec<u8>, Value) {
    let bytes = std::fs::read(root().join("specs/model").join(name)).expect("model file");
    let v = serde_json::from_slice(&bytes).expect("valid JSON");
    (bytes, v)
}

/// `"name" = "hash"` lines of the `[model]` section of codegen/spec-source.toml.
fn pinned() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(root().join("codegen/spec-source.toml")).unwrap();
    let mut in_model = false;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with('[') {
            in_model = line.starts_with("[model]");
        } else if in_model && let Some((k, v)) = line.split_once(" = ") {
            out.insert(
                k.trim_matches('"').to_string(),
                v.trim_matches('"').to_string(),
            );
        }
    }
    out
}

#[test]
fn committed_files_match_the_pinned_hashes() {
    let pins = pinned();
    assert_eq!(pins.len(), 4);
    for (name, want) in pins {
        let (bytes, _) = load(&name);
        let got: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            got, want,
            "{name} changed: re-run tools/extract_29244_model.py with --toml=codegen/spec-source.toml"
        );
    }
}

#[test]
fn message_and_ie_type_tables_have_the_expected_size() {
    let (_, msgs) = load("message_types.json");
    let real: Vec<_> = msgs
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["name"] != "Reserved")
        .collect();
    assert_eq!(
        real.len(),
        25,
        "TS 29.244 defines 25 message types (1-17 and 50-57)"
    );
    let types: BTreeSet<u64> = real.iter().map(|m| m["type"].as_u64().unwrap()).collect();
    let want: BTreeSet<u64> = (1..=17).chain(50..=57).collect();
    assert_eq!(types, want);

    let (_, ies) = load("ie_types.json");
    let ies = ies.as_array().unwrap();
    for (i, ie) in ies.iter().enumerate() {
        assert_eq!(
            ie["type"].as_u64().unwrap(),
            i as u64,
            "IE type values are contiguous from 0"
        );
    }
    let defined = ies
        .iter()
        .filter(|ie| {
            let n = ie["name"].as_str().unwrap();
            n != "Reserved" && n != "Spare" && !n.starts_with("Void")
        })
        .count();
    assert_eq!(defined, 406);
    assert_eq!(ies.len(), 409, "IE type values 0..=408");
}

#[test]
fn every_row_resolves_and_every_message_has_its_table() {
    let (_, ies) = load("ie_types.json");
    let defined: BTreeSet<u64> = ies
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["type"].as_u64().unwrap())
        .collect();
    let (_, tables) = load("tables.json");
    let tables = tables.as_array().unwrap();
    let ids: BTreeSet<&str> = tables.iter().map(|t| t["id"].as_str().unwrap()).collect();
    let mut message_tables = BTreeSet::new();
    let mut rows = 0;
    for t in tables {
        match t["kind"].as_str().unwrap() {
            "message" => {
                message_tables.insert(t["message"].as_u64().unwrap());
            }
            "grouped" => assert!(defined.contains(&t["ie_type"].as_u64().unwrap())),
            k => panic!("unknown table kind {k}"),
        }
        if let Some(same) = t.get("same_as") {
            assert!(
                ids.contains(same.as_str().unwrap()),
                "{same} is not a table"
            );
        }
        for r in t["rows"].as_array().unwrap() {
            rows += 1;
            assert!(
                defined.contains(&r["ie"].as_u64().expect("row resolved to an IE type")),
                "{}: {}",
                t["id"],
                r["name"]
            );
            assert!(
                matches!(r["p"].as_str().unwrap(), "M" | "C" | "O" | "CO" | "C/O"),
                "{}: {}",
                t["id"],
                r["name"]
            );
            assert_eq!(
                r["appl"].as_object().unwrap().len(),
                5,
                "five reference points"
            );
        }
    }
    // the Version Not Supported Response (11) carries no IEs and has no table
    let want: BTreeSet<u64> = (1..=17).filter(|&m| m != 11).chain(50..=57).collect();
    assert_eq!(message_tables, want);
    assert_eq!(rows, 918);
}
