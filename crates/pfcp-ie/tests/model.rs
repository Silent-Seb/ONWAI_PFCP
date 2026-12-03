//! The hand-written IEs against the extracted spec model (`specs/model/`): the feature bit lists are exactly the rows of Tables
//! 8.2.25-1 and 8.2.58-1, and every IE type this crate implements has the IE type value and the name of Table 8.1.2-1.

use pfcp_ie::*;
use serde_json::Value;
use std::collections::BTreeSet;

fn model(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../specs/model")
        .join(name);
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn compare_features(kind: &str, known: &[Bit]) {
    let rows = model("features.json")[kind].as_array().unwrap().clone();
    let want: BTreeSet<(u64, u64, String)> = rows
        .iter()
        .map(|r| {
            (
                r["octet"].as_u64().unwrap(),
                r["bit"].as_u64().unwrap(),
                r["name"].as_str().unwrap().replace('-', "_"),
            )
        })
        .collect();
    let have: BTreeSet<(u64, u64, String)> = known
        .iter()
        .map(|b| (u64::from(b.octet), u64::from(b.bit), b.name.to_string()))
        .collect();
    assert_eq!(
        have, want,
        "{kind} feature bits differ from the specification tables"
    );
    assert_eq!(known.len(), rows.len());
}

#[test]
fn up_feature_bits_are_the_rows_of_table_8_2_25_1() {
    compare_features("up", UpFunctionFeatures::KNOWN);
}

#[test]
fn cp_feature_bits_are_the_rows_of_table_8_2_58_1() {
    compare_features("cp", CpFunctionFeatures::KNOWN);
}

#[test]
fn ie_types_and_names_match_table_8_1_2_1() {
    let ies = model("ie_types.json");
    let ies = ies.as_array().unwrap();
    let mut seen = BTreeSet::new();
    for &(ty, name) in IMPLEMENTED {
        assert!(seen.insert(ty), "IE type {ty} ({name}) is listed twice");
        let e = &ies[usize::from(ty)];
        assert_eq!(e["type"].as_u64().unwrap(), u64::from(ty));
        assert_eq!(
            norm(e["name"].as_str().unwrap()),
            norm(name),
            "name of IE type {ty}"
        );
    }
    assert!(IMPLEMENTED.len() >= 92);
}
