//! Step 5 tests (forwarding, QoS, buffering, ATSSS, L2TP, slice IDs). Vectors are whole IEs written octet by octet from the figures of
//! clause 8.2 (IE type values in hex: 25 = 0x19, 44 = 0x2c, 84 = 0x54, 293 = 0x0125, ...).

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pfcp_ie::*;
use pfcp_wire::{Writer, parse_ies};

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

const V6: &str = "20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01";

#[test]
fn gate_status_and_bit_rates() {
    // UL gate in bits 4-3, DL gate in bits 2-1; 0 = OPEN, 1 = CLOSED
    rt("00 19 00 01 00", GateStatus::OPEN);
    rt("00 19 00 01 05", GateStatus::CLOSED);
    rt(
        "00 19 00 01 04",
        GateStatus {
            ul: Gate::Closed,
            dl: Gate::Open,
        },
    );
    rt(
        "00 19 00 01 01",
        GateStatus {
            ul: Gate::Open,
            dl: Gate::Closed,
        },
    );
    // values 2 and 3 are read as 1 (closed)
    assert_eq!(
        decode::<GateStatus>("00 19 00 01 0a").unwrap(),
        GateStatus::CLOSED
    );
    // MBR / GBR: 5 octets UL then 5 octets DL, kbps
    rt(
        "00 1a 00 0a 00 00 00 00 64 00 00 00 03 e8",
        Mbr {
            ul_kbps: 100,
            dl_kbps: 1000,
        },
    );
    rt(
        "00 1b 00 0a ff ff ff ff ff 00 00 00 00 01",
        Gbr {
            ul_kbps: (1 << 40) - 1,
            dl_kbps: 1,
        },
    );
    assert!(
        encode(&Mbr {
            ul_kbps: 1 << 40,
            dl_kbps: 0
        })
        .is_err()
    );
    assert!(
        decode::<Mbr>("00 1a 00 09 00 00 00 00 64 00 00 00 03")
            .unwrap_err()
            .is_length_error()
    );
    rt("00 1c 00 04 00 00 00 09", QerCorrelationId(9));
    rt(
        "00 1e 00 02 b8 fc",
        TransportLevelMarking(TosTrafficClass {
            value: 0xb8,
            mask: 0xfc,
        }),
    );
}

#[test]
fn apply_action_figure_8_2_26_1() {
    // octet 5: DFRT 8 IPMD 7 IPMA 6 DUPL 5 NOCP 4 BUFF 3 FORW 2 DROP 1; octet 6: MBSU 5 FSSM 4 DDPN 3 BDPN 2 EDRT 1
    let a = decode::<ApplyAction>("00 2c 00 01 02").unwrap();
    assert!(a.contains(ApplyAction::FORW) && !a.contains(ApplyAction::DROP));
    assert_eq!(encode(&a).unwrap(), hex("00 2c 00 01 02"));
    assert_eq!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::FORW)
                .with(ApplyAction::EDRT)
        )
        .unwrap(),
        hex("00 2c 00 02 02 01")
    );
    assert_eq!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::DROP)
                .with(ApplyAction::DUPL)
        )
        .unwrap(),
        hex("00 2c 00 01 11")
    );
    assert_eq!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::BUFF)
                .with(ApplyAction::NOCP)
        )
        .unwrap(),
        hex("00 2c 00 01 0c")
    );
    assert_eq!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::FSSM)
                .with(ApplyAction::MBSU)
        )
        .unwrap(),
        hex("00 2c 00 02 00 18")
    );
    assert_eq!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::FORW)
                .with(ApplyAction::DFRT)
        )
        .unwrap(),
        hex("00 2c 00 01 82")
    );
    // rules of the clause: exactly one primary action; NOCP/BDPN only with BUFF; DFRT only with FORW
    assert!(encode(&ApplyAction::new()).is_err());
    assert!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::DROP)
                .with(ApplyAction::FORW)
        )
        .is_err()
    );
    assert!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::FORW)
                .with(ApplyAction::NOCP)
        )
        .is_err()
    );
    assert!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::DROP)
                .with(ApplyAction::BDPN)
        )
        .is_err()
    );
    assert!(
        encode(
            &ApplyAction::new()
                .with(ApplyAction::DROP)
                .with(ApplyAction::DFRT)
        )
        .is_err()
    );
    // decoding is lenient: a nonsensical value is read, and kept
    let odd = decode::<ApplyAction>("00 2c 00 01 03").unwrap();
    assert_eq!(odd.names(), ["DROP", "FORW"]);
}

#[test]
fn outer_header_creation_figure_8_2_56_1() {
    // 5/1 GTP-U/UDP/IPv4, 5/2 GTP-U/UDP/IPv6, 5/3 UDP/IPv4, 5/4 UDP/IPv6, 5/5 IPv4, 5/6 IPv6, 5/7 C-TAG, 5/8 S-TAG
    rt(
        "00 54 00 0a 01 00 00 00 00 05 c0 00 02 01",
        OuterHeaderCreation::gtpu_ipv4(5, v4("192.0.2.1")),
    );
    rt(
        &format!("00 54 00 16 02 00 00 00 00 06 {V6}"),
        OuterHeaderCreation::gtpu_ipv6(6, v6("2001:db8::1")),
    );
    rt(
        "00 54 00 08 04 00 c0 00 02 01 08 68",
        OuterHeaderCreation::udp_ipv4(v4("192.0.2.1"), 2152),
    );
    rt(
        &format!("00 54 00 14 08 00 {V6} 08 68"),
        OuterHeaderCreation::udp_ipv6(v6("2001:db8::1"), 2152),
    );
    // both GTP-U/UDP/IPv4 and IPv6 (the F-TEID has both addresses): one TEID, two addresses
    let both = OuterHeaderCreation {
        description: Bitmap::from_octets(vec![0x03, 0x00]),
        teid: Some(1),
        ipv4: Some(v4("192.0.2.1")),
        ipv6: Some(v6("2001:db8::1")),
        port: None,
        c_tag: None,
        s_tag: None,
    };
    rt(
        &format!("00 54 00 1a 03 00 00 00 00 01 c0 00 02 01 {V6}"),
        both,
    );
    // IPv4 + C-TAG + S-TAG (5/5, 5/7, 5/8 = 0x10 | 0x40 | 0x80), the tags as octets 5 to 7 of their IEs
    let tags = OuterHeaderCreation {
        description: Bitmap::from_octets(vec![0xd0, 0x00]),
        teid: None,
        ipv4: Some(v4("192.0.2.1")),
        ipv6: None,
        port: None,
        c_tag: Some(VlanTag {
            pcp: Some(5),
            dei: Some(true),
            vid: Some(0x123),
        }),
        s_tag: Some(VlanTag {
            pcp: None,
            dei: None,
            vid: Some(0x456),
        }),
    };
    rt("00 54 00 0c d0 00 c0 00 02 01 07 1d 23 04 40 56", tags);
    // N6 Indication (6/2) with a plain IPv4 header (5/5)
    let n6 = OuterHeaderCreation {
        description: Bitmap::from_octets(vec![0x10, 0x02]),
        teid: None,
        ipv4: Some(v4("192.0.2.1")),
        ipv6: None,
        port: None,
        c_tag: None,
        s_tag: None,
    };
    assert!(n6.description.get(OuterHeaderCreation::N6_INDICATION));
    rt("00 54 00 06 10 02 c0 00 02 01", n6);
    // Low Layer SSM and C-TEID (6/3): TEID, address and port fields are absent even though 5/1 is set
    let ssm = OuterHeaderCreation {
        description: Bitmap::from_octets(vec![0x01, 0x04]),
        teid: None,
        ipv4: None,
        ipv6: None,
        port: None,
        c_tag: None,
        s_tag: None,
    };
    rt("00 54 00 02 01 04", ssm);
    // fields that do not match the description are refused on encode
    let mut bad = OuterHeaderCreation::gtpu_ipv4(5, v4("192.0.2.1"));
    bad.teid = None;
    assert!(encode(&bad).is_err());
    assert!(
        encode(&OuterHeaderCreation {
            description: Bitmap::default(),
            ..OuterHeaderCreation::udp_ipv4(v4("1.1.1.1"), 1)
        })
        .is_err()
    );
    assert!(
        decode::<OuterHeaderCreation>("00 54 00 04 01 00 00 00")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn redirect_information_figure_8_2_20_1() {
    let url = RedirectInformation {
        address_type: RedirectAddressType::URL,
        server_address: b"http://x.y".to_vec(),
        other_server_address: None,
        port: None,
    };
    rt("00 26 00 0d 02 00 0a 68 74 74 70 3a 2f 2f 78 2e 79", url);
    let v4p = RedirectInformation {
        address_type: RedirectAddressType::IPV4_AND_PORT,
        server_address: b"192.0.2.1".to_vec(),
        other_server_address: None,
        port: Some(8080),
    };
    rt("00 26 00 0e 06 00 09 31 39 32 2e 30 2e 32 2e 31 1f 90", v4p);
    let both = RedirectInformation {
        address_type: RedirectAddressType::IPV4_AND_IPV6_AND_PORT,
        server_address: b"192.0.2.1".to_vec(),
        other_server_address: Some(b"::1".to_vec()),
        port: Some(8080),
    };
    rt(
        "00 26 00 13 08 00 09 31 39 32 2e 30 2e 32 2e 31 00 03 3a 3a 31 1f 90",
        both,
    );
    // type Port: no address; a value of 3 octets is port only, one with a zero length field is read the same
    let port = RedirectInformation {
        address_type: RedirectAddressType::PORT,
        server_address: vec![],
        other_server_address: None,
        port: Some(8080),
    };
    assert_eq!(
        decode::<RedirectInformation>("00 26 00 03 05 1f 90").unwrap(),
        port
    );
    rt("00 26 00 05 05 00 00 1f 90", port);
    // the other address with a type that has none, spare types, a missing port
    let mut bad = url_with_other();
    assert!(encode(&bad).is_err());
    bad.address_type = RedirectAddressType(9);
    assert!(encode(&bad).is_err());
    assert!(
        decode::<RedirectInformation>("00 26 00 06 06 00 03 61 62 63")
            .unwrap_err()
            .is_length_error()
    );
}

fn url_with_other() -> RedirectInformation {
    RedirectInformation {
        address_type: RedirectAddressType::URL,
        server_address: b"u".to_vec(),
        other_server_address: Some(b"o".to_vec()),
        port: None,
    }
}

#[test]
fn small_forwarding_ies() {
    rt(
        "00 29 00 05 04 61 62 63 64",
        ForwardingPolicy(b"abcd".to_vec()),
    );
    assert!(encode(&ForwardingPolicy(vec![0; 256])).is_err());
    rt(
        "00 62 00 07 00 03 58 2d 41 01 31",
        HeaderEnrichment {
            header_type: 0,
            name: b"X-A".to_vec(),
            value: b"1".to_vec(),
        },
    );
    assert!(
        decode::<HeaderEnrichment>("00 62 00 04 00 03 58 2d")
            .unwrap_err()
            .is_length_error()
    );
    assert!(
        decode::<Proxying>("00 89 00 01 03")
            .unwrap()
            .contains(Proxying::INS)
    );
    let c = decode::<PacketReplicationAndDetectionCarryOnInformation>("00 b3 00 01 09").unwrap();
    assert_eq!(c.names(), ["PRIUEAI", "DCARONI"]);
    rt(
        "00 e8 00 03 61 62 63",
        DataNetworkAccessIdentifier(b"abc".to_vec()),
    );
    assert!(
        decode::<PacketInspectionFunctionality>("01 68 00 01 05")
            .unwrap()
            .contains(PacketInspectionFunctionality::DPID)
    );
}

#[test]
fn ip_address_and_port_replacement_figure_8_2_200_1() {
    // DIPV4 bit 1, DPN bit 3, SPN bit 6 = 0x25; octet 6 spare
    let r = IpAddressAndPortNumberReplacement {
        destination_ipv4: Some(v4("192.0.2.1")),
        destination_port: Some(8080),
        source_port: Some(80),
        ..Default::default()
    };
    rt("01 25 00 0a 25 00 c0 00 02 01 1f 90 00 50", r);
    // a value without the spare octet 6 is read the same way
    assert_eq!(
        decode::<IpAddressAndPortNumberReplacement>("01 25 00 09 25 c0 00 02 01 1f 90 00 50")
            .unwrap(),
        r
    );
    let m = IpAddressAndPortNumberReplacement {
        use_mapped_n6_address_for_source: true,
        ..Default::default()
    };
    rt("01 25 00 02 40 00", m);
    // UMN6RS with other fields, and no IP address at all, are refused on encode
    assert!(
        encode(&IpAddressAndPortNumberReplacement {
            use_mapped_n6_address_for_source: true,
            destination_port: Some(1),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode(&IpAddressAndPortNumberReplacement {
            destination_port: Some(1),
            ..Default::default()
        })
        .is_err()
    );
    let full = IpAddressAndPortNumberReplacement {
        destination_ipv6: Some(v6("2001:db8::1")),
        source_ipv4: Some(v4("10.0.0.1")),
        ..Default::default()
    };
    rt(&format!("01 25 00 16 0a 00 {V6} 0a 00 00 01"), full);
    rt(
        "01 26 00 05 00 03 61 62 63",
        DnsQueryResponseFilter {
            domain_name_pattern: b"abc".to_vec(),
        },
    );
}

#[test]
fn n6_ies() {
    rt("01 5e 00 01 01", MappedN6IpAddress::Choose);
    rt(
        "01 5e 00 05 02 c0 00 02 01",
        MappedN6IpAddress::Address(v4("192.0.2.1")),
    );
    assert!(
        decode::<MappedN6IpAddress>("01 5e 00 01 03").is_err()
            && decode::<MappedN6IpAddress>("01 5e 00 01 00").is_err()
    );
    // SIPV4 bit 1, SPO bit 3, DIPV6 bit 5 = 0x15
    rt(
        &format!("01 5f 00 17 15 c0 00 02 01 1f 90 {V6}"),
        N6RoutingInformation {
            source_ipv4: Some(v4("192.0.2.1")),
            source_port: Some(8080),
            destination_ipv6: Some(v6("2001:db8::1")),
            ..Default::default()
        },
    );
    // Signaling method 1 in bits 3-1, V4 bit 4, PN bit 6
    rt(
        "01 76 00 07 29 c0 00 02 01 01 bb",
        OnPathN6ConnectionInformation {
            signaling_method: OnPathN6ConnectionInformation::CONNECT_UDP,
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
            port: Some(443),
        },
    );
}

#[test]
fn header_handling_ies() {
    rt(
        "01 6c 00 02 61 62",
        HeaderDetectionReference(b"ab".to_vec()),
    );
    rt(
        "01 6d 00 01 61",
        HeaderDetectionSupportInformation(b"a".to_vec()),
    );
    rt("01 6e 00 01 07", ReportingEndpointId(7));
    rt(
        "01 6f 00 01 61",
        HeaderHandlingControlReference(b"a".to_vec()),
    );
    rt("01 70 00 01 02", HeaderHandlingAction::REPLACE);
    rt("01 71 00 01 61", HeaderInformation(b"a".to_vec()));
    rt("01 72 00 01 61", HeaderValue(b"a".to_vec()));
    rt("01 73 00 01 01", HeaderHandlingCondition::FIRST_MATCH_ONLY);
    rt("01 74 00 01 03", HeaderHandlingControlId(3));
    rt("01 75 00 01 04", HeaderHandlingControlRuleId(4));
    assert!(
        decode::<HeaderHandlingReportingIndication>("01 7c 00 01 01")
            .unwrap()
            .contains(HeaderHandlingReportingIndication::OTRI)
    );
}

#[test]
fn packet_rate_figures_8_2_63_1_and_8_2_139_1() {
    // ULPR bit 1, DLPR bit 2, APRC bit 3; each limit: time unit octet, 16-bit rate
    rt(
        "00 5e 00 07 03 01 00 64 02 00 c8",
        PacketRate {
            uplink: Some(RateLimit {
                time_unit: RateLimit::SIX_MINUTES,
                max_packets: 100,
            }),
            downlink: Some(RateLimit {
                time_unit: RateLimit::HOUR,
                max_packets: 200,
            }),
            ..Default::default()
        },
    );
    rt(
        "00 5e 00 0d 07 01 00 64 02 00 c8 03 00 05 04 00 06",
        PacketRate {
            uplink: Some(RateLimit {
                time_unit: 1,
                max_packets: 100,
            }),
            downlink: Some(RateLimit {
                time_unit: 2,
                max_packets: 200,
            }),
            additional_uplink: Some(RateLimit {
                time_unit: RateLimit::DAY,
                max_packets: 5,
            }),
            additional_downlink: Some(RateLimit {
                time_unit: RateLimit::WEEK,
                max_packets: 6,
            }),
        },
    );
    assert!(encode(&PacketRate::default()).is_err());
    assert!(
        encode(&PacketRate {
            additional_uplink: Some(RateLimit {
                time_unit: 0,
                max_packets: 1
            }),
            downlink: Some(RateLimit {
                time_unit: 0,
                max_packets: 1
            }),
            ..Default::default()
        })
        .is_err()
    );
    // Packet Rate Status: UL bit 1, DL bit 2, APR bit 3; then the validity time (8 octets)
    rt(
        "00 c1 00 0b 01 00 0a e8 89 7c 30 00 00 00 00",
        PacketRateStatus {
            remaining_uplink: Some(10),
            validity_time: Some(0xe889_7c30_0000_0000),
            ..Default::default()
        },
    );
    let s = decode::<PacketRateStatus>("00 c1 00 0b 01 00 0a e8 89 7c 30 00 00 00 00").unwrap();
    assert_eq!(s.validity_seconds(), Some(NtpTimestamp(0xe889_7c30)));
    rt(
        "00 c1 00 11 07 00 01 00 02 00 03 00 04 e8 89 7c 30 80 00 00 00",
        PacketRateStatus {
            remaining_uplink: Some(1),
            remaining_additional_uplink: Some(2),
            remaining_downlink: Some(3),
            remaining_additional_downlink: Some(4),
            validity_time: Some(0xe889_7c30_8000_0000),
        },
    );
    assert!(
        encode(&PacketRateStatus {
            remaining_uplink: Some(1),
            ..Default::default()
        })
        .is_err(),
        "validity time missing"
    );
}

#[test]
fn marking_and_qos_small_ies() {
    // TTC bit 1, SCI bit 2
    rt(
        "00 61 00 05 03 28 fc 12 34",
        DlFlowLevelMarking {
            tos_traffic_class: Some(TosTrafficClass {
                value: 0x28,
                mask: 0xfc,
            }),
            service_class_indicator: Some([0x12, 0x34]),
        },
    );
    rt(
        "00 61 00 03 01 28 fc",
        DlFlowLevelMarking {
            tos_traffic_class: Some(TosTrafficClass {
                value: 0x28,
                mask: 0xfc,
            }),
            service_class_indicator: None,
        },
    );
    assert!(decode::<Rqi>("00 7b 00 01 01").unwrap().contains(Rqi::RQI));
    rt("00 9d 00 04 00 00 03 e8", AveragingWindow(1000));
    rt("00 9e 00 01 05", PagingPolicyIndicator(5));
    assert_eq!(
        decode::<PagingPolicyIndicator>("00 9e 00 01 fd").unwrap(),
        PagingPolicyIndicator(5)
    );
    assert!(encode(&PagingPolicyIndicator(8)).is_err());
    assert!(
        decode::<QerControlIndications>("00 fb 00 01 01")
            .unwrap()
            .contains(QerControlIndications::RCSR)
    );
    assert_eq!(
        decode::<QerIndications>("01 3f 00 01 11").unwrap().names(),
        ["IQFISN", "DBSMI"]
    );
    assert!(
        decode::<TransportLevelMarkingIndications>("01 8e 00 01 01")
            .unwrap()
            .contains(TransportLevelMarkingIndications::TLMIP)
    );
    // PDU Set Importance: PSI0-7 = octet 5 bits 1-8, PSI8-15 = octet 6 bits 1-8
    let p = PduSetImportance::new()
        .with(PduSetImportance::PSI1)
        .with(PduSetImportance::PSI15);
    assert_eq!(encode(&p).unwrap(), hex("01 80 00 02 02 80"));
    assert_eq!(decode::<PduSetImportance>("01 80 00 02 02 80").unwrap(), p);
    assert!(encode(&PduSetImportance::new()).is_err());
    rt("01 93 00 01 0f", PduSetImportanceN6Unmarked(15));
    rt(
        "01 3d 00 03 05 2e 0a",
        DscpToPpiMappingInformation {
            ppi: 5,
            dscp_values: vec![46, 10],
        },
    );
    assert!(
        encode(&DscpToPpiMappingInformation {
            ppi: 8,
            dscp_values: vec![]
        })
        .is_err()
    );
    assert!(
        encode(&DscpToPpiMappingInformation {
            ppi: 1,
            dscp_values: vec![64]
        })
        .is_err()
    );
    // abnormal-traffic IEs
    let m = decode::<MitigationActions>("01 95 00 01 05").unwrap();
    assert_eq!(m.names(), ["DROP", "IDDN"]);
    assert!(encode(&MitigationActions::new()).is_err());
    rt("01 96 00 01 07", NodeLevelRuleId(7));
    rt("01 97 00 01 03", AbnormalTrafficPatternId::DDOS);
    assert_eq!(
        decode::<AbnormalTrafficPatternId>("01 97 00 01 c3").unwrap(),
        AbnormalTrafficPatternId::DDOS
    );
}

#[test]
fn buffering_ies() {
    // PPI bit 1, QFII bit 2, DLPSI bit 3: PPI (a DSCP), QFI, size
    rt(
        "00 2d 00 05 07 1c 09 01 f4",
        DownlinkDataServiceInformation {
            paging_policy_indication: Some(28),
            qfi: Some(Qfi(9)),
            dl_data_packets_size: Some(500),
        },
    );
    rt(
        "00 2d 00 02 02 09",
        DownlinkDataServiceInformation {
            qfi: Some(Qfi(9)),
            ..Default::default()
        },
    );
    rt("00 2e 00 01 04", DownlinkDataNotificationDelay(4));
    assert_eq!(DownlinkDataNotificationDelay(4).millis(), 200);
    rt(
        "00 2f 00 01 25",
        DlBufferingDuration(TimerValue::new(1, 5).unwrap()),
    );
    rt("00 30 00 01 0a", DlBufferingSuggestedPacketCount(10));
    rt("00 30 00 02 01 00", DlBufferingSuggestedPacketCount(256));
    assert_eq!(
        decode::<DlBufferingSuggestedPacketCount>("00 30 00 02 00 0a").unwrap(),
        DlBufferingSuggestedPacketCount(10)
    );
    assert!(
        decode::<DlBufferingSuggestedPacketCount>("00 30 00 03 00 00 01")
            .unwrap_err()
            .is_length_error()
    );
    rt("00 8c 00 01 ff", SuggestedBufferingPacketsCount(255));
    rt("00 fa 00 02 05 dc", DlDataPacketsSize(1500));
    assert!(
        decode::<MtEdtControlInformation>("00 f9 00 01 01")
            .unwrap()
            .contains(MtEdtControlInformation::RDSI)
    );
    assert!(
        decode::<MtSdtControlInformation>("01 5b 00 01 01")
            .unwrap()
            .contains(MtSdtControlInformation::RDSI)
    );
    assert!(
        decode::<ExtendedDlBufferingNotificationPolicy>("01 5a 00 01 01")
            .unwrap()
            .contains(ExtendedDlBufferingNotificationPolicy::EDBN)
    );
    assert_eq!(
        decode::<DataStatus>("01 04 00 01 03").unwrap().names(),
        ["DROP", "BUFF"]
    );
}

#[test]
fn atsss_enums_and_flags() {
    rt("00 ab 00 01 01", SteeringFunctionality::MPTCP);
    rt("00 ac 00 01 04", SteeringMode::REDUNDANT);
    rt("00 ae 00 01 05", Priority::PRIMARY);
    rt("01 4d 00 01 02", TransportMode(2));
    rt("00 ad 00 01 3c", Weight(60));
    assert_eq!(Weight(101).percent(), 0);
    assert!(
        decode::<MptcpControlInformation>("00 de 00 01 01")
            .unwrap()
            .contains(MptcpControlInformation::TCI)
    );
    assert!(
        decode::<AtsssLlControlInformation>("00 df 00 01 01")
            .unwrap()
            .contains(AtsssLlControlInformation::LLI)
    );
    assert!(
        decode::<AtsssLlInformation>("00 e7 00 01 01")
            .unwrap()
            .contains(AtsssLlInformation::LLI)
    );
    assert_eq!(
        decode::<MpquicControlInformation>("01 4a 00 01 05")
            .unwrap()
            .names(),
        ["CUDP", "CETH"]
    );
    assert!(encode(&MpquicControlInformation::new()).is_err());
    assert_eq!(
        decode::<MultipathApplicableIndication>("01 09 00 01 03")
            .unwrap()
            .names(),
        ["MTAI", "MQAI"]
    );
    assert_eq!(
        decode::<SteeringModeIndicator>("01 21 00 01 03")
            .unwrap()
            .names(),
        ["ALBI", "UEAI"]
    );
    assert!(
        decode::<RequestedAccessAvailabilityInformation>("00 d9 00 01 01")
            .unwrap()
            .contains(RequestedAccessAvailabilityInformation::RRCA)
    );
    // access type in bits 2-1 (1 = non-3GPP), availability status in bits 4-3 (1 = available)
    rt(
        "00 db 00 01 05",
        AccessAvailabilityInformation {
            access_type: AccessAvailabilityInformation::ACCESS_NON_3GPP,
            availability_status: AccessAvailabilityInformation::BECAME_AVAILABLE,
        },
    );
}

#[test]
fn atsss_structured() {
    // PMFI bit 1, PQPM bit 3; count then one QFI per octet
    rt(
        "00 e0 00 04 05 02 05 09",
        PmfControlInformation {
            pmf: true,
            disallow_rtt: false,
            per_qos_flow: Some(vec![Qfi(5), Qfi(9)]),
        },
    );
    rt(
        "00 e0 00 01 03",
        PmfControlInformation {
            pmf: true,
            disallow_rtt: true,
            per_qos_flow: None,
        },
    );
    // MPTCP / MPQUIC proxy: V4 bit 1, V6 bit 2; proxy type, port, address
    rt(
        "00 e4 00 08 01 01 1f 90 c0 00 02 01",
        MptcpAddressInformation(ProxyAddress {
            proxy_type: 1,
            port: 8080,
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        }),
    );
    rt(
        &format!("01 4c 00 14 02 02 01 bb {V6}"),
        MpquicAddressInformation(ProxyAddress {
            proxy_type: 2,
            port: 443,
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
        }),
    );
    assert!(
        encode(&MptcpAddressInformation(ProxyAddress {
            proxy_type: 1,
            port: 1,
            ipv4: None,
            ipv6: None
        }))
        .is_err()
    );
    // V4 (3GPP) bit 1 and NV6 (non-3GPP) bit 4
    rt(
        &format!("00 e5 00 15 09 c0 00 02 01 {V6}"),
        LinkSpecificMultipathIpAddress {
            ipv4_3gpp: Some(v4("192.0.2.1")),
            ipv6_non_3gpp: Some(v6("2001:db8::1")),
            ..Default::default()
        },
    );
    // V4 bit 1 + MAC bit 3: address, two ports, two MACs
    rt(
        "00 e6 00 15 05 c0 00 02 01 1f 90 1f 91 00 11 22 33 44 55 66 77 88 99 aa bb",
        PmfAddressInformation {
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
            ports: Some((8080, 8081)),
            macs: Some((
                Mac([0, 0x11, 0x22, 0x33, 0x44, 0x55]),
                Mac([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]),
            )),
        },
    );
    assert!(
        encode(&PmfAddressInformation {
            ipv4: Some(v4("1.1.1.1")),
            ..Default::default()
        })
        .is_err()
    );
    // RTT bit 1, PLR bit 2
    rt(
        "01 20 00 04 03 00 64 05",
        Thresholds {
            rtt_ms: Some(100),
            packet_loss_rate: Some(5),
        },
    );
    assert!(encode(&Thresholds::default()).is_err());
}

#[test]
fn l2tp_ies() {
    // PAN bit 1, PAR bit 3, PAI bit 4 = 0x0d: type, flags, name, response, id
    rt(
        "01 16 00 09 00 05 0d 02 61 62 01 ff 07",
        L2tpUserAuthentication {
            proxy_authen_type: 5,
            proxy_authen_name: Some(b"ab".to_vec()),
            proxy_authen_challenge: None,
            proxy_authen_response: Some(vec![0xff]),
            proxy_authen_id: Some(7),
        },
    );
    rt(
        "01 18 00 04 c0 00 02 01",
        LnsAddress(IpAddr::V4(v4("192.0.2.1"))),
    );
    rt(
        &format!("01 18 00 10 {V6}"),
        LnsAddress(IpAddr::V6(v6("2001:db8::1"))),
    );
    assert!(
        decode::<LnsAddress>("01 18 00 05 c0 00 02 01 00")
            .unwrap_err()
            .is_length_error()
    );
    rt("01 19 00 03 00 00 05", TunnelPreference(5));
    assert!(encode(&TunnelPreference(1 << 24)).is_err());
    rt("01 1a 00 03 31 32 33", CallingNumber(b"123".to_vec()));
    rt("01 1b 00 03 61 62 63", CalledNumber(b"abc".to_vec()));
    rt("01 39 00 02 70 77", TunnelPassword(b"pw".to_vec()));
    assert_eq!(
        decode::<L2tpSessionIndications>("01 1c 00 01 05")
            .unwrap()
            .names(),
        ["REUIA", "RENSA"]
    );
    rt("01 1d 00 04 08 08 08 08", DnsServerAddress(v4("8.8.8.8")));
    rt("01 1e 00 04 0a 00 00 01", NbnsServerAddress(v4("10.0.0.1")));
    rt("01 1f 00 02 05 dc", MaximumReceiveUnit(1500));
}

#[test]
fn rat_type_slice_and_nf() {
    rt("01 13 00 01 0a", RatType::NR);
    assert_eq!(RatType(28).name(), Some("NR-EREDCAP"));
    assert_eq!(RatType(29).name(), None);
    assert!(encode(&RatType(0)).is_err());
    assert!(
        decode::<RdsConfigurationInformation>("01 06 00 01 01")
            .unwrap()
            .contains(RdsConfigurationInformation::RDS)
    );
    rt(
        "01 01 00 04 01 01 02 03",
        SnssaiIe(Snssai::new(1, Some(0x010203)).unwrap()),
    );
    rt(
        "01 52 00 04 02 ff ff ff",
        HplmnSnssai(Snssai::new(2, None).unwrap()),
    );
    assert_eq!(
        Snssai::new(1, Some(0x010203)).unwrap().sd_value(),
        Some(0x010203)
    );
    assert_eq!(Snssai::new(2, None).unwrap().sd_value(), None);
    // an SD that does not fit 24 bits is an error, not a silently shortened value; 0xFFFFFF is "no SD"
    assert!(Snssai::new(1, Some(0x0100_0000)).is_err());
    assert!(Snssai::new(1, Some(u32::MAX)).is_err());
    assert_eq!(Snssai::new(1, Some(0xff_ffff)).unwrap().sd_value(), None);
    assert_eq!(
        Snssai::new(1, Some(0xff_ffff)).unwrap(),
        Snssai::new(1, None).unwrap()
    );
    let id = NfInstanceId(*b"0123456789abcdef");
    rt(
        "00 fd 00 10 30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66",
        id,
    );
    assert!(format!("{id:?}").contains("30313233-3435-3637-3839-616263646566"));
    assert!(
        decode::<NfInstanceId>("00 fd 00 04 30 31 32 33")
            .unwrap_err()
            .is_length_error()
    );
}

/// Clause 8.2.26: DUPL "may be set with any of the DROP, FORW, BUFF and NOCP flags", EDRT "if the FORW flag is set", DDPN "with any
/// of the DROP and BUFF flags": outside those the sender is refused.
#[test]
fn apply_action_companion_flags() {
    // octet 5: DROP 1, FORW 2, BUFF 4, NOCP 8, DUPL 16, IPMA 32, IPMD 64; octet 6: EDRT 1, BDPN 2, DDPN 4
    for (v, ok) in [
        ([0x11u8, 0u8], true), // DROP + DUPL
        ([0x12, 0], true),     // FORW + DUPL
        ([0x14, 0], true),     // BUFF + DUPL
        ([0x1c, 0], true),     // BUFF + NOCP + DUPL
        ([0x30, 0], false),    // IPMA + DUPL
        ([0x50, 0], false),    // IPMD + DUPL
        ([0x02, 1], true),     // FORW + EDRT
        ([0x01, 1], false),    // DROP + EDRT
        ([0x01, 4], true),     // DROP + DDPN
        ([0x04, 4], true),     // BUFF + DDPN
        ([0x02, 4], false),    // FORW + DDPN
    ] {
        assert_eq!(pfcp_ie::strict_value(44, &v).is_some(), ok, "{v:02x?}");
    }
}

/// Clause 8.2.12: the Transport Level Marking mask "shall be set to 0xFC"; clause 8.2.102: ETHI "shall be set to 1".
#[test]
fn transport_level_marking_mask_and_ethi() {
    assert!(pfcp_ie::strict_value(30, &[0x28, 0xfc]).is_some());
    assert!(pfcp_ie::strict_value(30, &[0x28, 0xff]).is_none());
    assert!(pfcp_ie::strict_value(30, &[0x28, 0x00]).is_none());
    assert!(pfcp_ie::strict_value(142, &[1]).is_some());
    assert!(pfcp_ie::strict_value(142, &[0]).is_none());
}
