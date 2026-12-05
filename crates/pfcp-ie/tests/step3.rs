//! Step 3 tests. Each vector is an entire IE (header included) written octet by octet from the figures and tables of TS 29.244
//! clause 8.2, not produced by this crate. `rt` decodes it, compares with the expected value and checks that encoding gives the same octets.

use std::fmt::Debug;
use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_ie::*;
use pfcp_wire::{Seid, Writer, parse_ies};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn decode<T: Ie>(h: &str) -> Result<T, IeError> {
    let b = hex(h);
    let ies = parse_ies(&b).expect("well-formed TLV");
    assert_eq!(ies.len(), 1);
    T::decode(&ies[0].as_ref())
}

fn encode<T: Ie>(v: &T) -> Result<Vec<u8>, IeError> {
    let mut w = Writer::new();
    v.encode(&mut w)?;
    Ok(w.into_vec())
}

/// Decode `h`, expect `want`, and expect the encoding of `want` to be `h` again.
fn rt<T: Ie + Debug + PartialEq>(h: &str, want: T) {
    let got = decode::<T>(h).unwrap_or_else(|e| panic!("{}: {e}", T::NAME));
    assert_eq!(got, want, "{} decoded", T::NAME);
    assert_eq!(encode(&want).unwrap(), hex(h), "{} encoded", T::NAME);
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn cause_table_8_2_1_1() {
    rt("00 13 00 01 01", Cause::REQUEST_ACCEPTED);
    rt("00 13 00 01 42", Cause::MANDATORY_IE_MISSING);
    assert_eq!(Cause::MANDATORY_IE_MISSING.0, 66);
    assert_eq!(Cause::PFD_APPLICATION_ID_UNKNOWN.0, 92);
    assert!(Cause::REQUEST_ACCEPTED.is_acceptance() && !Cause::REQUEST_ACCEPTED.is_rejection());
    assert!(
        Cause(10).is_acceptance(),
        "spare acceptance values are acceptances (NOTE 1)"
    );
    assert!(
        Cause(200).is_rejection(),
        "spare rejection values are rejections (NOTE 2)"
    );
    assert_eq!(Cause(65).name(), Some("Session context not found"));
    assert_eq!(Cause(100).name(), None);
    rt("00 13 00 01 64", Cause(100)); // a value of a later release survives
    assert!(decode::<Cause>("00 13 00 01 00").is_err(), "0 is reserved");
    assert!(encode(&Cause(0)).is_err());
    assert!(
        decode::<Cause>("00 13 00 00")
            .unwrap_err()
            .is_length_error()
    );
    assert_eq!(
        decode::<Cause>("00 13 00 02 01 ff").unwrap(),
        Cause::REQUEST_ACCEPTED,
        "extension octets are skipped"
    );
    assert!(matches!(
        decode::<Cause>("00 14 00 01 01"),
        Err(IeError::WrongType {
            expected: 19,
            got: 20
        })
    ));
}

#[test]
fn node_id_figure_8_2_38_1() {
    rt("00 3c 00 05 00 c0 00 02 01", NodeId::Ipv4(v4("192.0.2.1")));
    rt(
        "00 3c 00 11 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        NodeId::Ipv6(v6("2001:db8::1")),
    );
    // FQDN: 02, then 3"smf" 7"example" 3"org" -- DNS label form without the trailing zero
    let f = "00 3c 00 11 02 03 73 6d 66 07 65 78 61 6d 70 6c 65 03 6f 72 67";
    rt(
        f,
        NodeId::Fqdn(Fqdn::from_dotted("smf.example.org").unwrap()),
    );
    // the spare high nibble of octet 5 is ignored
    assert_eq!(
        decode::<NodeId>("00 3c 00 05 f0 c0 00 02 01").unwrap(),
        NodeId::Ipv4(v4("192.0.2.1"))
    );
    // a dotted string where DNS labels belong is not valid (clause 8.2.38 NOTE 1)
    let dotted = "00 3c 00 10 02 73 6d 66 2e 65 78 61 6d 70 6c 65 2e 6f 72 67";
    assert!(decode::<NodeId>(dotted).is_err());
    // spare types, short IPv4, trailing zero octet of the DNS form
    assert!(decode::<NodeId>("00 3c 00 05 03 c0 00 02 01").is_err());
    assert!(
        decode::<NodeId>("00 3c 00 04 00 c0 00 02")
            .unwrap_err()
            .is_length_error()
    );
    assert!(decode::<NodeId>("00 3c 00 06 02 03 61 62 63 00").is_err());
    // an extension octet after an IPv4 address is skipped
    assert_eq!(
        decode::<NodeId>("00 3c 00 06 00 c0 00 02 01 aa").unwrap(),
        NodeId::Ipv4(v4("192.0.2.1"))
    );
    assert_eq!(NodeId::from(v4("10.0.0.1")), NodeId::Ipv4(v4("10.0.0.1")));
}

#[test]
fn fqdn_rules() {
    let f = Fqdn::from_dotted("upf1.example.org.").unwrap(); // a root dot is accepted and dropped
    assert_eq!(
        f.as_wire(),
        hex("04 75 70 66 31 07 65 78 61 6d 70 6c 65 03 6f 72 67")
    );
    assert_eq!(f.to_dotted(), "upf1.example.org");
    assert!(Fqdn::from_dotted("").is_err());
    assert!(Fqdn::from_dotted("a..b").is_err());
    assert!(Fqdn::from_dotted(&"x".repeat(64)).is_err());
    assert!(Fqdn::from_dotted(&"x".repeat(63)).is_ok());
    assert!(
        Fqdn::from_wire(&[0xc0, 0x0c]).is_err(),
        "compression pointer"
    );
    assert!(
        Fqdn::from_wire(&[3, b'a', b'b']).is_err(),
        "label runs past the end"
    );
    let long = std::iter::repeat_n("abcdefghi.", 26).collect::<String>() + "abcdefghi"; // 26*10+9 = 269 characters
    assert!(Fqdn::from_dotted(&long).is_err());
}

#[test]
fn f_seid_figure_8_2_37_1() {
    // V4 is bit 2 here (V6 is bit 1), unlike the F-TEID
    rt(
        "00 39 00 0d 02 01 02 03 04 05 06 07 08 c0 00 02 01",
        Fseid {
            seid: Seid(0x0102_0304_0506_0708),
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        },
    );
    rt(
        "00 39 00 19 01 00 00 00 00 00 00 00 2a 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        Fseid {
            seid: Seid(42),
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
        },
    );
    rt(
        "00 39 00 1d 03 ff ff ff ff ff ff ff ff c0 00 02 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        Fseid {
            seid: Seid(u64::MAX),
            ipv4: Some(v4("192.0.2.1")),
            ipv6: Some(v6("2001:db8::1")),
        },
    );
    let none = decode::<Fseid>("00 39 00 09 00 00 00 00 00 00 00 00 01").unwrap();
    assert!(
        encode(&none).is_err(),
        "at least one address shall be present"
    );
    assert!(
        decode::<Fseid>("00 39 00 0a 02 01 02 03 04 05 06 07 08 c0")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn f_teid_figure_8_2_3_1() {
    // V4 = bit 1, V6 = bit 2, CH = bit 3, CHID = bit 4
    rt(
        "00 15 00 09 01 12 34 56 78 c0 00 02 01",
        Fteid::Assigned {
            teid: 0x1234_5678,
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        },
    );
    rt(
        "00 15 00 15 02 00 00 00 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        Fteid::Assigned {
            teid: 1,
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
        },
    );
    rt(
        "00 15 00 19 03 00 00 00 02 c0 00 02 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        Fteid::Assigned {
            teid: 2,
            ipv4: Some(v4("192.0.2.1")),
            ipv6: Some(v6("2001:db8::1")),
        },
    );
    // CHOOSE: no TEID, no addresses, the flags say which families the UP function shall use
    rt(
        "00 15 00 01 05",
        Fteid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: None,
        },
    );
    rt(
        "00 15 00 01 07",
        Fteid::Choose {
            ipv4: true,
            ipv6: true,
            choose_id: None,
        },
    );
    // CHOOSE + CHOOSE ID: one more octet
    rt(
        "00 15 00 02 0d 2a",
        Fteid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: Some(42),
        },
    );
    // CHID without CH is not allowed
    assert!(decode::<Fteid>("00 15 00 0a 09 00 00 00 01 c0 00 02 01 07").is_err());
    // neither V4 nor V6: decodable, not encodable
    let none = decode::<Fteid>("00 15 00 05 00 00 00 00 01").unwrap();
    assert_eq!(
        none,
        Fteid::Assigned {
            teid: 1,
            ipv4: None,
            ipv6: None
        }
    );
    assert!(encode(&none).is_err());
    assert!(
        encode(&Fteid::Choose {
            ipv4: false,
            ipv6: false,
            choose_id: None
        })
        .is_err()
    );
    assert!(
        decode::<Fteid>("00 15 00 03 01 12 34")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn up_function_features_table_8_2_25_1() {
    // octet 5: FTUP = bit 5 (0x10), BUCP = bit 1 (0x01); octet 6: EMPU = bit 1
    let v = decode::<UpFunctionFeatures>("00 2b 00 02 11 01").unwrap();
    assert!(
        v.contains(UpFunctionFeatures::FTUP)
            && v.contains(UpFunctionFeatures::BUCP)
            && v.contains(UpFunctionFeatures::EMPU)
    );
    assert!(!v.contains(UpFunctionFeatures::PFDM));
    assert!(
        !v.contains(UpFunctionFeatures::SCONE),
        "octets that are not there mean not supported"
    );
    assert_eq!(v.names(), ["BUCP", "FTUP", "EMPU"]);
    assert_eq!(encode(&v).unwrap(), hex("00 2b 00 02 11 01"));
    // built bit by bit
    let b = UpFunctionFeatures::new()
        .with(UpFunctionFeatures::FTUP)
        .with(UpFunctionFeatures::EMPU);
    assert_eq!(encode(&b).unwrap(), hex("00 2b 00 02 10 01"));
    assert_eq!(
        UpFunctionFeatures::new()
            .with(UpFunctionFeatures::SCONE)
            .octets()
            .len(),
        12,
        "octet 16 is the 12th"
    );
    // a Rel-20 value of 12 octets with a bit this crate does not name (16/8) and one extra octet survives unchanged
    let long = "00 2b 00 0d 10 01 00 00 00 00 00 00 00 00 00 80 00";
    let v = decode::<UpFunctionFeatures>(long).unwrap();
    assert_eq!(encode(&v).unwrap(), hex(long));
    assert!(format!("{v:?}").contains("unnamed"));
    // a one-octet value from a peer of an old release is fine, an empty one is not
    assert!(decode::<UpFunctionFeatures>("00 2b 00 01 10").is_ok());
    assert!(
        decode::<UpFunctionFeatures>("00 2b 00 00")
            .unwrap_err()
            .is_length_error()
    );
    // Table 8.2.25-1 spot checks
    assert_eq!(
        (UpFunctionFeatures::MPAS.octet, UpFunctionFeatures::MPAS.bit),
        (8, 1)
    );
    assert_eq!(
        (
            UpFunctionFeatures::QMABR.octet,
            UpFunctionFeatures::QMABR.bit
        ),
        (15, 6)
    );
    assert_eq!(
        (
            UpFunctionFeatures::MPQUIC_UDP.octet,
            UpFunctionFeatures::MPQUIC_UDP.bit
        ),
        (11, 8)
    );
}

#[test]
fn cp_function_features_table_8_2_58_1() {
    // LOAD 5/1, OVRL 5/2, BUNDL 5/5 -> 0x13 | 0x01 << 4 = 0x13? bits 1,2,5 = 0x01|0x02|0x10
    let v = decode::<CpFunctionFeatures>("00 59 00 01 13").unwrap();
    assert_eq!(v.names(), ["LOAD", "OVRL", "BUNDL"]);
    assert_eq!(encode(&v).unwrap(), hex("00 59 00 01 13"));
    let w = CpFunctionFeatures::new().with(CpFunctionFeatures::PAPFD);
    assert_eq!(
        encode(&w).unwrap(),
        hex("00 59 00 02 00 04"),
        "PAPFD is 6/3"
    );
}

#[test]
fn flag_ies() {
    // PFCPSMReq-Flags: DROBU bit 1, SNDEM bit 2
    let v = decode::<PfcpSmReqFlags>("00 31 00 01 03").unwrap();
    assert!(
        v.contains(PfcpSmReqFlags::DROBU)
            && v.contains(PfcpSmReqFlags::SNDEM)
            && !v.contains(PfcpSmReqFlags::QAURR)
    );
    assert_eq!(encode(&v).unwrap(), hex("00 31 00 01 03"));
    // bits 4 and 5 (SUMPC, RUMUC) shall not both be set: decodable, not encodable
    let both = decode::<PfcpSmReqFlags>("00 31 00 01 18").unwrap();
    assert!(encode(&both).is_err());
    // the bit positions of every flag IE, from the figures
    let one = |b: Bit| (b.octet, b.bit);
    assert_eq!(one(PfcpSmReqFlags::HRSBOM), (5, 7));
    assert_eq!(one(PfcpSmReqFlags::DETEID), (5, 6));
    assert_eq!(one(PfcpSeReqFlags::RESTI), (5, 1));
    assert_eq!(one(PfcpSeReqFlags::EPRI), (5, 4));
    assert_eq!(one(PfcpAsRspFlags::UUPSI), (5, 2));
    assert_eq!(one(PfcpSrReqFlags::PPPCP), (5, 2));
    assert_eq!(one(PfcpAssociationReleaseRequest::URSS), (5, 2));
    assert_eq!(one(NodeReportType::N6DR), (5, 7));
    assert_eq!(one(NodeReportType::PURR), (5, 5));
    // an unnamed (spare today) bit is not lost
    let x = decode::<PfcpSrRspFlags>("00 32 00 01 81").unwrap();
    assert_eq!(encode(&x).unwrap(), hex("00 32 00 01 81"));
    // Node Report Type: at least one bit
    rt_node_report_type();
    let none = decode::<NodeReportType>("00 65 00 01 00").unwrap();
    assert!(encode(&none).is_err());
    // OCI Flags, PFCPAUReq-Flags, PFCPASReq-Flags, PFCPSDRsp-Flags
    assert!(
        decode::<OciFlags>("00 6e 00 01 01")
            .unwrap()
            .contains(OciFlags::AOCI)
    );
    assert!(
        decode::<PfcpAuReqFlags>("00 a2 00 01 01")
            .unwrap()
            .contains(PfcpAuReqFlags::PARPS)
    );
    assert!(
        decode::<PfcpAsReqFlags>("01 03 00 01 01")
            .unwrap()
            .contains(PfcpAsReqFlags::UUPSI)
    ); // type 259 = 0x0103
    assert!(
        decode::<PfcpSdRspFlags>("01 3e 00 01 01")
            .unwrap()
            .contains(PfcpSdRspFlags::PURU)
    );
    assert!(
        decode::<PfcpSmReqFlags>("00 31 00 00")
            .unwrap_err()
            .is_length_error()
    );
}

fn rt_node_report_type() {
    // UPFR | UPRR (bits 1, 2)
    let v = decode::<NodeReportType>("00 65 00 01 03").unwrap();
    assert_eq!(v.names(), ["UPFR", "UPRR"]);
    assert_eq!(encode(&v).unwrap(), hex("00 65 00 01 03"));
}

#[test]
fn recovery_time_stamp_and_ntp() {
    let t = decode::<RecoveryTimeStamp>("00 60 00 04 e8 89 7c 30").unwrap();
    assert_eq!(t.0, NtpTimestamp(0xe889_7c30));
    assert_eq!(t.0.to_unix_secs(), 0xe889_7c30_i64 - 2_208_988_800);
    assert_eq!(encode(&t).unwrap(), hex("00 60 00 04 e8 89 7c 30"));
    assert_eq!(NtpTimestamp::from_unix_secs(0), NtpTimestamp(2_208_988_800));
    // any number of seconds is accepted (it used to overflow, and panic in a debug build, near u64::MAX)
    let _ = NtpTimestamp::from_unix_secs(u64::MAX);
    assert_eq!(
        NtpTimestamp::from_unix_secs(1_700_000_000).to_unix_secs(),
        1_700_000_000
    );
    // era 1: 2040-01-01 00:00:00 UTC = unix 2208988800; the 32-bit value wrapped
    let t2040 = NtpTimestamp::from_unix_secs(2_208_988_800);
    assert!(t2040.0 < 0x8000_0000);
    assert_eq!(t2040.to_unix_secs(), 2_208_988_800);
    rt("00 9c 00 04 00 00 00 01", TimeStamp(NtpTimestamp(1)));
    assert!(
        decode::<RecoveryTimeStamp>("00 60 00 03 e8 89 7c")
            .unwrap_err()
            .is_length_error()
    );
    assert_eq!(
        decode::<RecoveryTimeStamp>("00 60 00 05 e8 89 7c 30 99")
            .unwrap()
            .0,
        NtpTimestamp(0xe889_7c30)
    );
}

#[test]
fn fq_csid_figure_8_2_43_1() {
    rt(
        "00 41 00 0a 02 c0 00 02 01 00 01 00 02 05",
        FqCsid::Set(CsidSet {
            node: CsidNodeAddress::Ipv4(v4("192.0.2.1")),
            csids: vec![1, 2],
            node_type: CsidNodeType::PGW_U_SGW_U_UPF,
        }),
    );
    rt(
        "00 41 00 14 11 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01 12 34 02",
        FqCsid::Set(CsidSet {
            node: CsidNodeAddress::Ipv6(v6("2001:db8::1")),
            csids: vec![0x1234],
            node_type: CsidNodeType::PGW_C_SMF,
        }),
    );
    // type 2: 20 bits MCC*1000+MNC and a 12-bit node number: MCC 001, MNC 01 -> 1001 = 0x3e9; node 0xabc
    let a = CsidNodeAddress::from_parts(1001, 0xabc).unwrap();
    assert_eq!(a, CsidNodeAddress::MccMncNode(0x003e_9abc));
    assert_eq!(a.parts(), Some((1001, 0xabc)));
    rt(
        "00 41 00 08 21 00 3e 9a bc 00 07 01",
        FqCsid::Set(CsidSet {
            node: a,
            csids: vec![7],
            node_type: CsidNodeType::SGW_C,
        }),
    );
    // zero CSIDs with an all-zero address: removes the FQ-CSID of a node type (Session Modification Request)
    rt(
        "00 41 00 06 00 00 00 00 00 02",
        FqCsid::Set(CsidSet {
            node: CsidNodeAddress::Ipv4(v4("0.0.0.0")),
            csids: vec![],
            node_type: CsidNodeType::PGW_C_SMF,
        }),
    );
    // a null-length IE removes every FQ-CSID of the session
    rt("00 41 00 00", FqCsid::RemoveAll);
    // reserved Node-ID type, missing node type octet, too many CSIDs
    assert!(decode::<FqCsid>("00 41 00 0a 32 c0 00 02 01 00 01 00 02 05").is_err());
    assert!(
        decode::<FqCsid>("00 41 00 09 02 c0 00 02 01 00 01 00 02")
            .unwrap_err()
            .is_length_error()
    );
    let many = FqCsid::Set(CsidSet {
        node: CsidNodeAddress::Ipv4(v4("1.1.1.1")),
        csids: vec![0; 16],
        node_type: CsidNodeType::MME,
    });
    assert!(encode(&many).is_err());
    assert!(
        CsidNodeAddress::from_parts(1 << 20, 0).is_err()
            && CsidNodeAddress::from_parts(0, 4096).is_err()
    );
}

#[test]
fn destination_interface_and_network_instance() {
    rt("00 2a 00 01 01", DestinationInterface::CORE);
    assert_eq!(
        decode::<DestinationInterface>("00 2a 00 01 f2").unwrap(),
        DestinationInterface::SGI_LAN_N6_LAN,
        "spare high bits ignored"
    );
    assert!(encode(&DestinationInterface(16)).is_err());
    let ni = NetworkInstance::from_dotted("internet.mnc001.mcc001.gprs").unwrap();
    assert_eq!(ni.0[0], 8);
    assert_eq!(
        ni.to_dotted().as_deref(),
        Some("internet.mnc001.mcc001.gprs")
    );
    rt(
        "00 16 00 09 08 69 6e 74 65 72 6e 65 74",
        NetworkInstance(hex("08 69 6e 74 65 72 6e 65 74")),
    );
    // plain ASCII is carried unchanged even though it is not in label form
    let ascii = NetworkInstance(b"internet".to_vec());
    assert_eq!(ascii.to_dotted(), None);
    rt("00 16 00 08 69 6e 74 65 72 6e 65 74", ascii);
}

#[test]
fn remote_gtp_u_peer_figure_8_2_70_1() {
    // flags: V6 bit 1, V4 bit 2, DI bit 3, NI bit 4, RTS bit 5 -> V4+DI+NI+RTS = 0x1e
    rt(
        "00 67 00 12 1e c0 00 02 01 00 01 01 00 04 03 61 62 63 e8 89 7c 30",
        RemoteGtpuPeer {
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
            destination_interface: Some(DestinationInterface::CORE),
            network_instance: Some(NetworkInstance(hex("03 61 62 63"))),
            recovery_timestamp: Some(NtpTimestamp(0xe889_7c30)),
        },
    );
    rt(
        "00 67 00 11 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        RemoteGtpuPeer {
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
            destination_interface: None,
            network_instance: None,
            recovery_timestamp: None,
        },
    );
    let none = decode::<RemoteGtpuPeer>("00 67 00 01 00").unwrap();
    assert!(encode(&none).is_err());
    assert!(
        decode::<RemoteGtpuPeer>("00 67 00 08 0a c0 00 02 01 00 05 01")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn timers_tables_8_2_35_1_and_8_2_78_1() {
    use std::time::Duration;
    let t = |h: &str| decode::<Timer>(h).unwrap().0.state();
    assert_eq!(
        t("00 37 00 01 25"),
        TimerState::Running(Duration::from_secs(300)),
        "unit 1 = minutes, value 5"
    );
    assert_eq!(
        t("00 37 00 01 03"),
        TimerState::Running(Duration::from_secs(6)),
        "unit 0 = 2 seconds"
    );
    assert_eq!(
        t("00 37 00 01 41"),
        TimerState::Running(Duration::from_secs(600))
    );
    assert_eq!(
        t("00 37 00 01 61"),
        TimerState::Running(Duration::from_secs(3600))
    );
    assert_eq!(
        t("00 37 00 01 81"),
        TimerState::Running(Duration::from_secs(36_000))
    );
    assert_eq!(t("00 37 00 01 e0"), TimerState::Infinite);
    assert_eq!(t("00 37 00 01 00"), TimerState::Stopped);
    assert_eq!(
        t("00 37 00 01 a3"),
        TimerState::Running(Duration::from_secs(180)),
        "unit 5 is read as minutes"
    );
    rt(
        "00 37 00 01 25",
        Timer(TimerValue::new(TimerValue::UNIT_1_MINUTE, 5).unwrap()),
    );
    rt(
        "00 70 00 01 41",
        GracefulReleasePeriod(TimerValue::new(TimerValue::UNIT_10_MINUTES, 1).unwrap()),
    );
    assert!(TimerValue::new(8, 0).is_err() && TimerValue::new(0, 32).is_err());
    assert_eq!(
        decode::<Timer>("00 37 00 01 a3").unwrap(),
        Timer(TimerValue { unit: 5, value: 3 }),
        "reserved unit kept"
    );
}

#[test]
fn sequence_number_metric_and_ids() {
    rt("00 34 00 04 00 00 01 00", SequenceNumber(256));
    rt("00 35 00 01 64", Metric(100));
    assert_eq!(Metric(100).percent(), 100);
    assert_eq!(
        Metric(101).percent(),
        0,
        "values above 100 are considered 0"
    );
    rt("00 38 00 02 00 07", PdrId(7));
    rt("00 6c 00 04 80 00 00 05", FarId(0x8000_0005));
    assert!(FarId(0x8000_0005).is_predefined() && FarId(0x8000_0005).value() == 5);
    assert!(!FarId(5).is_predefined());
    assert_eq!(UrrId::predefined(9), UrrId(0x8000_0009));
    assert_eq!(QerId::dynamic(0x8000_0009), QerId(9));
    rt("00 51 00 04 00 00 00 03", UrrId(3));
    rt("00 6d 00 04 00 00 00 04", QerId(4));
    rt("00 58 00 01 02", BarId(2));
    rt("00 aa 00 02 01 00", MarId(256));
    rt("00 d7 00 01 09", SrrId(9));
    assert!(
        decode::<FarId>("00 6c 00 03 00 00 01")
            .unwrap_err()
            .is_length_error()
    );
    assert_eq!(
        decode::<PdrId>("00 38 00 03 00 07 ff").unwrap(),
        PdrId(7),
        "extension octet skipped"
    );
}

#[test]
fn failed_rule_id_table_8_2_80_1() {
    rt("00 72 00 03 00 00 05", FailedRuleId(RuleId::Pdr(PdrId(5))));
    rt(
        "00 72 00 05 01 80 00 00 07",
        FailedRuleId(RuleId::Far(FarId(0x8000_0007))),
    );
    rt(
        "00 72 00 05 02 00 00 00 08",
        FailedRuleId(RuleId::Qer(QerId(8))),
    );
    rt(
        "00 72 00 05 03 00 00 00 09",
        FailedRuleId(RuleId::Urr(UrrId(9))),
    );
    rt("00 72 00 02 04 03", FailedRuleId(RuleId::Bar(BarId(3))));
    rt(
        "00 72 00 03 05 01 00",
        FailedRuleId(RuleId::Mar(MarId(256))),
    );
    rt("00 72 00 02 06 02", FailedRuleId(RuleId::Srr(SrrId(2))));
    // types 7 to 31 "shall be interpreted as the value 1" (a FAR); the spare bits 8-6 are ignored
    assert_eq!(
        decode::<FailedRuleId>("00 72 00 05 09 00 00 00 01").unwrap(),
        FailedRuleId(RuleId::Far(FarId(1)))
    );
    assert_eq!(
        decode::<FailedRuleId>("00 72 00 03 e0 00 05").unwrap(),
        FailedRuleId(RuleId::Pdr(PdrId(5)))
    );
}

#[test]
fn smf_and_cp_addresses() {
    // SMF Set ID: octet 5 spare, then the FQDN labels
    rt(
        "00 b4 00 0d 00 03 73 6d 66 07 65 78 61 6d 70 6c 65",
        SmfSetId(Fqdn::from_dotted("smf.example").unwrap()),
    );
    // Alternative SMF IP Address: V6 bit 1, V4 bit 2, PPE bit 3
    rt(
        "00 b2 00 05 06 c0 00 02 01",
        AlternativeSmfIpAddress {
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
            preferred: true,
        },
    );
    rt(
        "00 b2 00 11 01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        AlternativeSmfIpAddress {
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
            preferred: false,
        },
    );
    assert!(
        encode(&AlternativeSmfIpAddress {
            ipv4: None,
            ipv6: None,
            preferred: true
        })
        .is_err()
    );
    rt(
        "00 b9 00 05 02 c0 00 02 02",
        CpPfcpEntityIpAddress {
            ipv4: Some(v4("192.0.2.2")),
            ipv6: None,
        },
    );
    rt(
        "01 24 00 15 03 c0 00 02 03 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01",
        CpIpAddress {
            ipv4: Some(v4("192.0.2.3")),
            ipv6: Some(v6("2001:db8::1")),
        },
    );
    assert!(
        encode(&CpIpAddress {
            ipv4: None,
            ipv6: None
        })
        .is_err()
    );
}

#[test]
fn small_node_ies() {
    rt("00 28 00 02 00 3c", OffendingIe(60));
    rt(
        "01 12 00 05 00 38 aa bb cc",
        OffendingIeInformation {
            ie_type: 56,
            value: hex("aa bb cc"),
        },
    );
    rt(
        "00 b1 00 06 00 04 70 6f 6f 6c",
        UeIpAddressPoolIdentity(b"pool".to_vec()),
    );
    assert!(
        decode::<UeIpAddressPoolIdentity>("00 b1 00 04 00 09 70 6f")
            .unwrap_err()
            .is_length_error()
    );
    rt("01 23 00 03 01 02 03", GroupId(hex("01 02 03")));
    rt(
        "01 40 00 05 12 34 81 02 00",
        VendorSpecificNodeReportType {
            enterprise_id: 0x1234,
            bitmask: hex("81 02 00"),
        },
    );
    let z = decode::<VendorSpecificNodeReportType>("01 40 00 03 12 34 00").unwrap();
    assert!(encode(&z).is_err(), "at least one bit shall be set");
    rt(
        "00 c6 00 09 01 00 00 00 00 00 00 00 2a",
        UserPlaneNodeId5gs { node_id: Some(42) },
    );
    rt("00 c6 00 01 00", UserPlaneNodeId5gs { node_id: None });
    rt("00 a0 00 01 0b", InterfaceType3gpp::N3_3GPP_ACCESS);
    assert_eq!(
        decode::<InterfaceType3gpp>("00 a0 00 01 df").unwrap(),
        InterfaceType3gpp(0x1f),
        "bits 8 and 7 are spare"
    );
    assert_eq!(InterfaceType3gpp::N19MB.0, 31);
    assert_eq!(InterfaceType3gpp(27).name(), Some("N4-U"));
    assert_eq!(InterfaceType3gpp(40).name(), None);
    assert!(encode(&InterfaceType3gpp(64)).is_err());
}

#[test]
fn ie_to_raw_and_back() {
    let raw = Cause::REQUEST_ACCEPTED.to_raw().unwrap();
    assert_eq!((raw.ie_type, raw.data.as_slice()), (19, &[1u8][..]));
    assert_eq!(Cause::from_raw(&raw).unwrap(), Cause::REQUEST_ACCEPTED);
}

/// Metric, Weight and the Thresholds loss rate are percentages, 0 to 100; the receiver reads anything above as 0, so the sender
/// is not allowed to send it (clauses 8.2.34, 8.2.126, 8.2.196). Decoding keeps what was received.
#[test]
fn percentages_above_100_are_not_sent() {
    for (ty, ok, bad) in [
        (53u16, &[100u8][..], &[101u8][..]),
        (173, &[100], &[101]),
        (288, &[2, 100], &[2, 101]),
        (288, &[3, 0, 5, 0], &[3, 0, 5, 255]),
    ] {
        assert!(
            pfcp_ie::strict_value(ty, ok).is_some(),
            "type {ty} {ok:02x?}"
        );
        assert!(
            pfcp_ie::strict_value(ty, bad).is_none(),
            "type {ty} {bad:02x?}"
        );
    }
    assert_eq!(Metric::decode_value(&[200]).unwrap(), Metric(200));
}
