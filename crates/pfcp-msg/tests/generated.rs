//! Tests of the generated message and grouped-IE types, driven by the generated tables (`MESSAGES`, `GROUPED`): every message and every
//! grouped IE is built fully populated from `pfcp_ie::sample_value`, decoded into its typed struct, encoded again and compared octet
//! for octet. Plus the behaviours clause 7.6 asks for: unknown, repeated and malformed IEs are kept and reported, a missing mandatory IE
//! is an error that names it.

use pfcp_msg::*;
use pfcp_wire::{RawIe, Writer, parse_ies};

fn sample_ie(f: &FieldSpec) -> RawIe {
    if f.grouped {
        let spec = GROUPED
            .iter()
            .find(|g| g.ie_type == f.ie_type)
            .expect("grouped IE in the table");
        let inner = sample_body(spec.fields, Fill::All);
        let mut w = Writer::new();
        for ie in &inner {
            ie.encode(&mut w).unwrap();
        }
        RawIe::new(f.ie_type, w.into_vec()).unwrap()
    } else {
        RawIe::new(
            f.ie_type,
            pfcp_ie::sample_value(f.ie_type)
                .unwrap_or_else(|| panic!("no sample for IE {} ({})", f.ie_type, f.name)),
        )
        .unwrap()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Fill {
    /// every field, repeatable ones twice
    All,
    /// only the fields that are plain values
    Required,
}

fn sample_body(fields: &[FieldSpec], fill: Fill) -> Vec<RawIe> {
    let mut out = Vec::new();
    for f in fields {
        if fill == Fill::Required && !f.required {
            continue;
        }
        for _ in 0..if f.multi { 2 } else { 1 } {
            out.push(sample_ie(f));
        }
    }
    out
}

fn encode(ies: &[RawIe]) -> Vec<u8> {
    let mut w = Writer::new();
    for ie in ies {
        ie.encode(&mut w).unwrap();
    }
    w.into_vec()
}

#[test]
fn the_tables_have_the_expected_size() {
    assert_eq!(MESSAGES.len(), 25);
    assert_eq!(GROUPED.len(), 121);
    assert!(
        GROUPED.iter().map(|g| g.fields.len()).sum::<usize>()
            == 904 - MESSAGES.iter().map(|m| m.fields.len()).sum::<usize>()
    );
}

#[test]
fn every_grouped_ie_round_trips_fully_populated() {
    for g in GROUPED {
        let data = encode(&sample_body(g.fields, Fill::All));
        let (back, findings) = roundtrip_group(g.ie_type, &data)
            .unwrap()
            .unwrap_or_else(|e| panic!("{}: {e}", g.name));
        assert_eq!(back, data, "{}: not byte-identical", g.name);
        assert!(findings.is_empty(), "{}: {findings:?}", g.name);
    }
}

#[test]
fn every_message_round_trips_fully_populated() {
    for m in MESSAGES {
        let data = encode(&sample_body(m.fields, Fill::All));
        let (back, findings) = roundtrip_message(m.message_type, &data)
            .unwrap()
            .unwrap_or_else(|e| panic!("{}: {e}", m.name));
        assert_eq!(back, data, "{}: not byte-identical", m.name);
        assert!(findings.is_empty(), "{}: {findings:?}", m.name);
    }
}

#[test]
fn only_the_plain_fields_are_enough() {
    for m in MESSAGES {
        let data = encode(&sample_body(m.fields, Fill::Required));
        let (back, findings) = roundtrip_message(m.message_type, &data)
            .unwrap()
            .unwrap_or_else(|e| panic!("{}: {e}", m.name));
        assert_eq!((back, findings.len()), (data, 0), "{}", m.name);
    }
    for g in GROUPED {
        let data = encode(&sample_body(g.fields, Fill::Required));
        let (back, findings) = roundtrip_group(g.ie_type, &data)
            .unwrap()
            .unwrap_or_else(|e| panic!("{}: {e}", g.name));
        assert_eq!((back, findings.len()), (data, 0), "{}", g.name);
    }
}

#[test]
fn a_missing_plain_field_is_an_error_that_names_it() {
    let mut checked = 0;
    for m in MESSAGES {
        for (i, f) in m.fields.iter().enumerate().filter(|(_, f)| f.required) {
            let mut fields = m.fields.to_vec();
            fields.remove(i);
            let data = encode(&sample_body(&fields, Fill::Required));
            let e = roundtrip_message(m.message_type, &data)
                .unwrap()
                .unwrap_err();
            assert_eq!(
                (e.parent, e.ie_type, &e.kind),
                (m.name, f.ie_type, &MsgErrorKind::MissingMandatory),
                "{}",
                m.name
            );
            assert_eq!(e.cause(), pfcp_ie::Cause::MANDATORY_IE_MISSING);
            checked += 1;
        }
    }
    for g in GROUPED {
        for (i, f) in g.fields.iter().enumerate().filter(|(_, f)| f.required) {
            let mut fields = g.fields.to_vec();
            fields.remove(i);
            let data = encode(&sample_body(&fields, Fill::Required));
            let e = roundtrip_group(g.ie_type, &data).unwrap().unwrap_err();
            assert_eq!(
                (e.ie_type, &e.kind),
                (f.ie_type, &MsgErrorKind::MissingMandatory),
                "{}",
                g.name
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 56,
        "the number of plain (mandatory on every interface) fields in the tables"
    );
}

#[test]
fn unknown_ies_are_kept_reported_and_written_back() {
    // an IE type no table has, once at the top level and once inside a grouped IE
    let unknown = RawIe::new(0x7ff0, vec![1, 2, 3]).unwrap();
    for m in MESSAGES {
        let mut ies = sample_body(m.fields, Fill::Required);
        ies.push(unknown.clone());
        let data = encode(&ies);
        let (back, findings) = roundtrip_message(m.message_type, &data).unwrap().unwrap();
        assert_eq!(back, data, "{}: the unknown IE is written back", m.name);
        assert_eq!(findings.len(), 1, "{}", m.name);
        assert_eq!(
            (findings[0].ie_type, &findings[0].kind),
            (0x7ff0, &FindingKind::NotDefinedHere)
        );
    }
    // the vendor-specific range counts as unknown too
    let vendor = RawIe::vendor(0x8001, 0x1234, vec![9]).unwrap();
    let mut ies = sample_body(SessionDeletionRequest::FIELDS, Fill::Required);
    ies.push(vendor.clone());
    let (back, findings) = roundtrip_message(54, &encode(&ies)).unwrap().unwrap();
    assert_eq!(back, encode(&ies));
    assert_eq!(findings.len(), 1);
}

#[test]
fn repeated_non_repeatable_ies_are_reported() {
    // Heartbeat Request: Recovery Time Stamp twice
    let a = RawIe::new(96, vec![0, 0, 0, 1]).unwrap();
    let b = RawIe::new(96, vec![0, 0, 0, 2]).unwrap();
    let data = encode(&[a.clone(), b.clone()]);
    let ies = parse_ies(&data).unwrap();
    let mut ctx = Ctx::new();
    let req = HeartbeatRequest::decode_ies(&ies, &mut ctx).unwrap();
    assert_eq!(
        req.recovery_time_stamp,
        pfcp_ie::RecoveryTimeStamp(pfcp_ie::NtpTimestamp(1)),
        "the first one counts"
    );
    assert_eq!(req.extra, vec![b], "the second is kept");
    assert_eq!(ctx.findings.len(), 1);
    assert_eq!(
        (
            ctx.findings[0].parent,
            ctx.findings[0].ie_type,
            &ctx.findings[0].kind
        ),
        ("PFCP Heartbeat Request", 96, &FindingKind::Repeated)
    );
}

#[test]
fn a_malformed_optional_ie_is_treated_as_absent_and_kept() {
    // Association Setup Request: Node ID and Recovery Time Stamp are plain values; the Alternative SMF IP Address is optional.
    let mut fields = AssociationSetupRequest::FIELDS.to_vec();
    let opt = fields
        .iter()
        .position(|f| !f.required && !f.grouped && !f.multi)
        .expect("an optional leaf field");
    let optional = fields[opt];
    fields.retain(|f| f.required);
    let mut ies = sample_body(&fields, Fill::Required);
    // a value of length 0 is not valid for most leaf IEs; find a field where it is rejected
    let bad_field = AssociationSetupRequest::FIELDS
        .iter()
        .filter(|f| !f.required && !f.grouped)
        .find(|f| pfcp_ie::roundtrip_value(f.ie_type, &[]).is_some_and(|r| r.is_err()))
        .copied()
        .unwrap_or(optional);
    let bad = RawIe::new(bad_field.ie_type, vec![]).unwrap();
    ies.push(bad.clone());
    let mut ctx = Ctx::new();
    let msg =
        AssociationSetupRequest::decode_ies(&ies, &mut ctx).expect("the message is still usable");
    assert_eq!(msg.extra, vec![bad]);
    assert_eq!(ctx.findings.len(), 1);
    assert!(matches!(ctx.findings[0].kind, FindingKind::Malformed(_)));
    assert_eq!(ctx.findings[0].ie_type, bad_field.ie_type);
}

#[test]
fn a_malformed_mandatory_ie_is_an_error() {
    // Heartbeat Request with a Recovery Time Stamp of 3 octets
    let ies = vec![RawIe::new(96, vec![0, 0, 1]).unwrap()];
    let e = HeartbeatRequest::decode_ies(&ies, &mut Ctx::new()).unwrap_err();
    assert_eq!((e.ie_type, e.cause()), (96, pfcp_ie::Cause::INVALID_LENGTH));
    // a value that is the right size but not allowed: Cause 0 in a Heartbeat... use a Session Deletion Response with Cause 0
    let ies = vec![RawIe::new(19, vec![0]).unwrap()];
    let e = SessionDeletionResponse::decode_ies(&ies, &mut Ctx::new()).unwrap_err();
    assert_eq!(
        (e.ie_type, e.cause()),
        (19, pfcp_ie::Cause::MANDATORY_IE_INCORRECT)
    );
}

#[test]
fn typed_construction_encodes_and_decodes_back() {
    use pfcp_ie::*;
    let mut req = HeartbeatRequest::new(RecoveryTimeStamp(NtpTimestamp(0xe889_7c30)));
    req.extra.push(RawIe::vendor(0x8000, 7, vec![1]).unwrap());
    let mut w = Writer::new();
    req.encode_ies(&mut w).unwrap();
    // IE type 96, length 4, the time stamp, then the vendor IE
    assert_eq!(
        w.as_slice(),
        &[0, 96, 0, 4, 0xe8, 0x89, 0x7c, 0x30, 0x80, 0, 0, 3, 0, 7, 1]
    );
    let ies = parse_ies(w.as_slice()).unwrap();
    let back = HeartbeatRequest::decode_ies(&ies, &mut Ctx::new()).unwrap();
    assert_eq!(back, req);

    // a Create PDR with a nested PDI
    let pdi = Pdi::new(SourceInterface::ACCESS);
    let mut pdr = CreatePdr::new(PdrId(1), pdi);
    pdr.precedence = Some(Precedence(100));
    pdr.far_id = Some(FarId(1));
    pdr.urr_id = vec![UrrId(1), UrrId(2)];
    let mut w = Writer::new();
    pdr.encode_member("test", &mut w).unwrap();
    let ies = parse_ies(w.as_slice()).unwrap();
    assert_eq!(ies.len(), 1);
    assert_eq!(ies[0].ie_type, 1);
    let back = CreatePdr::decode_member(&ies[0], "test", &mut Ctx::new()).unwrap();
    assert_eq!(back, pdr);
}

#[test]
fn body_dispatches_on_the_message_type() {
    let data = encode(&sample_body(HeartbeatResponse::FIELDS, Fill::All));
    let ies = parse_ies(&data).unwrap();
    let body = Body::decode(2, &ies, &mut Ctx::new()).unwrap();
    assert!(matches!(body, Body::HeartbeatResponse(_)));
    assert_eq!(
        (body.message_type(), body.name()),
        (2, "PFCP Heartbeat Response")
    );
    let mut w = Writer::new();
    body.encode_ies(&mut w).unwrap();
    assert_eq!(w.as_slice(), data);
    // a message type nobody defines is kept
    let unknown = Body::decode(200, &ies, &mut Ctx::new()).unwrap();
    assert_eq!(unknown.message_type(), 200);
    let mut w = Writer::new();
    unknown.encode_ies(&mut w).unwrap();
    assert_eq!(w.as_slice(), data);
    // the Version Not Supported Response has no IEs
    assert!(matches!(
        Body::decode(11, &[], &mut Ctx::new()).unwrap(),
        Body::VersionNotSupportedResponse(_)
    ));
}

#[test]
fn the_name_tables_agree_with_each_other() {
    for m in MESSAGES {
        let t = MessageType(m.message_type);
        assert_eq!(t.name(), Some(m.name));
        for i in Interface::ALL {
            assert_eq!(
                t.applies(i),
                i.applies_in(&m.appl),
                "{} on {}",
                m.name,
                i.name()
            );
        }
    }
    assert!(!MessageType(0).applies(Interface::N4) && MessageType(0).name().is_none());
    assert!(MessageType::HEARTBEAT_REQUEST.applies(Interface::Sxa));
    assert!(
        !MessageType::PFD_MANAGEMENT_REQUEST.applies(Interface::Sxa)
            && MessageType::PFD_MANAGEMENT_REQUEST.applies(Interface::N4)
    );
    assert_eq!(MessageType::SESSION_REPORT_RESPONSE.0, 57);
    assert_eq!(IeType::CREATE_PDR.0, 1);
    assert_eq!(IeType(1).name(), Some("Create PDR"));
    assert!(IeType::CREATE_PDR.is_grouped() && !IeType::CAUSE.is_grouped());
    for g in GROUPED {
        assert!(IeType(g.ie_type).is_grouped(), "{}", g.name);
        for f in g
            .fields
            .iter()
            .chain(MESSAGES.iter().flat_map(|m| m.fields))
        {
            assert!(
                IeType(f.ie_type).name().is_some(),
                "{} has an unnamed IE type {}",
                g.name,
                f.ie_type
            );
            assert_eq!(f.grouped, IeType(f.ie_type).is_grouped());
            if f.required {
                assert!(
                    f.presence == Presence::Mandatory && f.appl == [true; 5] && !f.multi,
                    "{}.{}",
                    g.name,
                    f.field
                );
            }
        }
    }
}
