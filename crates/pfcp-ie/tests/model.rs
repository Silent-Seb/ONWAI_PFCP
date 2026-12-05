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
}

/// Step 6 goal: every IE type of Table 8.1.2-1 that is not a grouped IE has a codec in this crate. (Grouped IEs, i.e. the ones that
/// have a table of their own in clause 7, are built from these by the generator of step 7. Type 381 is the placeholder row "Can be
/// used", not an IE.)
#[test]
fn every_defined_leaf_ie_type_has_a_codec() {
    let ies = model("ie_types.json");
    let tables = model("tables.json");
    let grouped: BTreeSet<u64> = tables
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["kind"] == "grouped")
        .map(|t| t["ie_type"].as_u64().unwrap())
        .collect();
    let have: BTreeSet<u64> = IMPLEMENTED.iter().map(|&(t, _)| u64::from(t)).collect();
    let mut missing = vec![];
    for ie in ies.as_array().unwrap() {
        let name = ie["name"].as_str().unwrap();
        let ty = ie["type"].as_u64().unwrap();
        if matches!(name, "Reserved" | "Spare")
            || name.starts_with("Void")
            || ty == 381
            || grouped.contains(&ty)
        {
            continue;
        }
        if !have.contains(&ty) {
            missing.push(format!("{ty} {name}"));
        }
    }
    assert!(
        missing.is_empty(),
        "leaf IE types without a codec: {missing:?}"
    );
    let wrong: Vec<_> = have.iter().filter(|t| grouped.contains(t)).collect();
    assert!(
        wrong.is_empty(),
        "grouped IE types listed as leaf IEs: {wrong:?}"
    );
}

/// A small deterministic generator (xorshift) so the property test needs no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// For every implemented IE and many pseudo-random values: decoding never panics, and what a decoder re-encodes is a fixed point
/// (decoding it again and re-encoding gives the same octets).
#[test]
fn every_codec_survives_arbitrary_bytes_and_normalises_idempotently() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut decoded = 0usize;
    for &(ty, name) in IMPLEMENTED {
        assert!(
            roundtrip_value(ty, &[]).is_some(),
            "{name} is missing from roundtrip_value"
        );
        for round in 0..400 {
            let len = (rng.next() % 40) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // bias towards small flag octets so that the optional fields get exercised
            if round % 2 == 0 && !data.is_empty() {
                data[0] &= 0x0f;
            }
            if let Some(Ok(once)) = roundtrip_value(ty, &data) {
                decoded += 1;
                let twice = roundtrip_value(ty, &once).expect("known type");
                assert_eq!(
                    twice.as_ref().ok(),
                    Some(&once),
                    "{name}: {data:02x?} -> {once:02x?} is not a fixed point"
                );
            }
        }
    }
    assert!(
        decoded > IMPLEMENTED.len() * 20,
        "the generator reached too few valid values ({decoded})"
    );
    assert!(roundtrip_value(0x7ff0, &[1]).is_none());
}

/// Every leaf IE has a sample value (`sample_value`) that is valid and stable; the generated message tests build their inputs from them.
#[test]
fn every_leaf_ie_has_a_valid_sample() {
    let mut none = vec![];
    for &(ty, name) in IMPLEMENTED {
        match sample_value(ty) {
            None => none.push(format!("{ty} {name}")),
            Some(v) => {
                assert_eq!(
                    strict_value(ty, &v).as_ref(),
                    Some(&v),
                    "{name}: the sample is not a fixed point"
                );
                assert_eq!(sample_value(ty), Some(v), "{name}: not deterministic");
            }
        }
    }
    assert!(none.is_empty(), "no sample found for: {none:?}");
}

/// Table 8.1.2-1 gives the number of fixed octets of each IE ("the minimum length of fixed octets defined for the IE"): a value that
/// the encoder accepts is never shorter, and for the IEs that the table calls "Fixed" (38 of them) it is exactly that long. The FQ-CSID
/// is the one exception, it has a null-length form (a removal, clause 8.2.43).
#[test]
fn no_strictly_valid_value_is_shorter_than_the_fixed_octets_of_its_ie() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut checked = 0;
    for row in model("ie_types.json").as_array().unwrap() {
        let (Some(t), Some(Ok(fixed))) = (
            row["type"].as_u64(),
            row["fixed_octets"].as_str().map(str::parse::<usize>),
        ) else {
            continue;
        };
        let t = t as u16;
        if t == 65 || !IMPLEMENTED.iter().any(|(x, _)| *x == t) {
            continue;
        }
        checked += 1;
        for _ in 0..3000 {
            let len = (rnd() % 24) as usize;
            let mode = rnd() % 4;
            let data: Vec<u8> = (0..len)
                .map(|_| match mode {
                    0 => 0,
                    1 => rnd() as u8,
                    2 => (rnd() % 4) as u8,
                    _ => 0xff,
                })
                .collect();
            if let Some(v) = strict_value(t, &data) {
                assert!(
                    v.len() >= fixed,
                    "IE type {t} ({}): {v:02x?} is shorter than its {fixed} fixed octets",
                    row["name"]
                );
                // "Fixed Length: the IE has a fixed set of fields, and a fixed number of octets" (clause 8.1.2)
                if row["ref"].as_str().is_some_and(|r| r.starts_with("Fixed")) {
                    assert_eq!(
                        v.len(),
                        fixed,
                        "IE type {t} ({}): {v:02x?} is not {fixed} octets long",
                        row["name"]
                    );
                }
            }
        }
    }
    assert!(checked > 200, "{checked} IEs checked");
}
