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

fn check<T: Ie>(ies: &[Value]) {
    let e = &ies[usize::from(T::TYPE)];
    assert_eq!(e["type"].as_u64().unwrap(), u64::from(T::TYPE));
    assert_eq!(
        norm(e["name"].as_str().unwrap()),
        norm(T::NAME),
        "name of IE type {}",
        T::TYPE
    );
}

#[test]
fn ie_types_and_names_match_table_8_1_2_1() {
    let ies = model("ie_types.json");
    let ies = ies.as_array().unwrap();
    check::<Cause>(ies);
    check::<Fteid>(ies);
    check::<OffendingIe>(ies);
    check::<UpFunctionFeatures>(ies);
    check::<PfcpSmReqFlags>(ies);
    check::<PfcpSrRspFlags>(ies);
    check::<SequenceNumber>(ies);
    check::<Metric>(ies);
    check::<Timer>(ies);
    check::<PdrId>(ies);
    check::<Fseid>(ies);
    check::<NodeId>(ies);
    check::<FqCsid>(ies);
    check::<CpFunctionFeatures>(ies);
    check::<RecoveryTimeStamp>(ies);
    check::<TimeStamp>(ies);
    check::<NodeReportType>(ies);
    check::<RemoteGtpuPeer>(ies);
    check::<OciFlags>(ies);
    check::<PfcpAssociationReleaseRequest>(ies);
    check::<GracefulReleasePeriod>(ies);
    check::<FailedRuleId>(ies);
    check::<FarId>(ies);
    check::<QerId>(ies);
    check::<UrrId>(ies);
    check::<BarId>(ies);
    check::<MarId>(ies);
    check::<SrrId>(ies);
    check::<DestinationInterface>(ies);
    check::<NetworkInstance>(ies);
    check::<InterfaceType3gpp>(ies);
    check::<PfcpSrReqFlags>(ies);
    check::<PfcpAuReqFlags>(ies);
    check::<UeIpAddressPoolIdentity>(ies);
    check::<AlternativeSmfIpAddress>(ies);
    check::<SmfSetId>(ies);
    check::<PfcpAsRspFlags>(ies);
    check::<CpPfcpEntityIpAddress>(ies);
    check::<PfcpSeReqFlags>(ies);
    check::<UserPlaneNodeId5gs>(ies);
    check::<PfcpAsReqFlags>(ies);
    check::<OffendingIeInformation>(ies);
    check::<GroupId>(ies);
    check::<CpIpAddress>(ies);
    check::<PfcpSdRspFlags>(ies);
    check::<VendorSpecificNodeReportType>(ies);
}
