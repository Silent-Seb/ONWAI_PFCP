//! Step 4 tests (packet detection, Ethernet, TSC). Vectors are whole IEs written octet by octet from the figures of clause 8.2.

use std::fmt::Debug;
use std::net::{Ipv4Addr, Ipv6Addr};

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

const V6_BYTES: &str = "20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01";
const MC6_BYTES: &str = "ff 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01";

#[test]
fn simple_pdr_ies() {
    rt("00 14 00 01 00", SourceInterface::ACCESS);
    rt("00 14 00 01 04", SourceInterface::VN_5G_INTERNAL);
    assert_eq!(
        decode::<SourceInterface>("00 14 00 01 f1").unwrap(),
        SourceInterface::CORE
    );
    assert!(encode(&SourceInterface(16)).is_err());
    rt("00 1d 00 04 00 00 00 ff", Precedence(255));
    rt("00 18 00 04 61 70 70 31", ApplicationId(b"app1".to_vec()));
    rt("00 5b 00 02 69 64", ApplicationInstanceId(b"id".to_vec()));
    rt(
        "00 6a 00 03 72 75 6c",
        ActivatePredefinedRules(b"rul".to_vec()),
    );
    rt(
        "00 6b 00 03 72 75 6c",
        DeactivatePredefinedRules(b"rul".to_vec()),
    );
    rt("01 2b 00 03 72 75 6c", PredefinedRulesName(b"rul".to_vec()));
    rt(
        "00 a3 00 04 e8 89 7c 30",
        ActivationTime(NtpTimestamp(0xe889_7c30)),
    );
    rt(
        "00 a4 00 04 e8 89 7c 31",
        DeactivationTime(NtpTimestamp(0xe889_7c31)),
    );
    rt("00 83 00 01 ff", TrafficEndpointId(255));
    rt("00 7c 00 01 09", Qfi(9));
    assert_eq!(
        decode::<Qfi>("00 7c 00 01 c9").unwrap(),
        Qfi(9),
        "spare bits"
    );
    assert!(encode(&Qfi(64)).is_err());
    rt("00 71 00 01 01", PdnType::IPV4);
    rt("00 71 00 01 05", PdnType::ETHERNET);
    let reserved = decode::<PdnType>("00 71 00 01 00").unwrap();
    assert!(
        encode(&reserved).is_err() && encode(&PdnType(6)).is_err() && encode(&PdnType(7)).is_err()
    );
    rt("01 02 00 01 03", {
        IpVersion::new().with(IpVersion::V4).with(IpVersion::V6)
    });
    assert!(encode(&IpVersion::new()).is_err());
}

#[test]
fn outer_header_removal_table_8_2_64_1() {
    rt(
        "00 5f 00 01 00",
        OuterHeaderRemoval::new(OuterHeaderRemovalDescription::GTPU_UDP_IPV4),
    );
    rt(
        "00 5f 00 01 06",
        OuterHeaderRemoval::new(OuterHeaderRemovalDescription::GTPU_UDP_IP),
    );
    rt(
        "00 5f 00 02 01 01",
        OuterHeaderRemoval {
            description: OuterHeaderRemovalDescription::GTPU_UDP_IPV6,
            gtpu_extension_header_deletion: Some(OuterHeaderRemoval::DELETE_PDU_SESSION_CONTAINER),
        },
    );
    rt(
        "00 5f 00 01 08",
        OuterHeaderRemoval::new(OuterHeaderRemovalDescription::VLAN_POP_POP),
    );
    assert_eq!(OuterHeaderRemovalDescription::VLAN_POP.0, 7);
    rt(
        "00 5f 00 01 e0",
        OuterHeaderRemoval::new(OuterHeaderRemovalDescription(0xe0)),
    ); // spare value kept
    assert!(
        decode::<OuterHeaderRemoval>("00 5f 00 00")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn ue_ip_address_figure_8_2_62_1() {
    // V6 = bit 1, V4 = bit 2, S/D = bit 3, IPv6D = bit 4, CHV4 = bit 5, CHV6 = bit 6, IP6PL = bit 7
    let a = UeIpAddress {
        ipv4: Some(UeAddr::Address(v4("192.0.2.1"))),
        ..UeIpAddress::new()
    };
    rt("00 5d 00 05 02 c0 00 02 01", a);
    rt(
        &format!("00 5d 00 11 01 {V6_BYTES}"),
        UeIpAddress {
            ipv6: Some(UeAddr::Address(v6("2001:db8::1"))),
            ..UeIpAddress::new()
        },
    );
    rt(
        &format!("00 5d 00 15 07 c0 00 02 01 {V6_BYTES}"),
        UeIpAddress {
            destination: true,
            ipv4: Some(UeAddr::Address(v4("192.0.2.1"))),
            ipv6: Some(UeAddr::Address(v6("2001:db8::1"))),
            ipv6_prefix: Ipv6PrefixInfo::Default,
        },
    );
    // CHOOSE: the UP function assigns
    rt(
        "00 5d 00 01 10",
        UeIpAddress {
            ipv4: Some(UeAddr::Choose),
            ..UeIpAddress::new()
        },
    );
    rt(
        "00 5d 00 01 30",
        UeIpAddress {
            ipv4: Some(UeAddr::Choose),
            ipv6: Some(UeAddr::Choose),
            ..UeIpAddress::new()
        },
    );
    // IPv6D: prefix delegation bits follow the addresses (a /60 is 4)
    rt(
        &format!("00 5d 00 12 09 {V6_BYTES} 04"),
        UeIpAddress {
            ipv6: Some(UeAddr::Address(v6("2001:db8::1"))),
            ipv6_prefix: Ipv6PrefixInfo::Delegation(4),
            ..UeIpAddress::new()
        },
    );
    // IP6PL: an explicit prefix length (56)
    rt(
        "00 5d 00 02 60 38",
        UeIpAddress {
            ipv6: Some(UeAddr::Choose),
            ipv6_prefix: Ipv6PrefixInfo::Length(56),
            ..UeIpAddress::new()
        },
    );
    // V4 and CHV4 together, IPv6D with IP6PL, a prefix flag without IPv6: ambiguous or forbidden
    assert!(decode::<UeIpAddress>("00 5d 00 05 12 c0 00 02 01").is_err());
    assert!(decode::<UeIpAddress>(&format!("00 5d 00 13 49 {V6_BYTES} 04 38")).is_err());
    assert!(decode::<UeIpAddress>("00 5d 00 02 08 04").is_err());
    assert!(
        decode::<UeIpAddress>("00 5d 00 03 02 c0 00")
            .unwrap_err()
            .is_length_error()
    );
    // building a prefix qualifier without an IPv6 address is refused
    assert!(
        encode(&UeIpAddress {
            ipv6_prefix: Ipv6PrefixInfo::Length(64),
            ..UeIpAddress::new()
        })
        .is_err()
    );
    // nothing at all is representable and legal on the wire
    rt("00 5d 00 01 00", UeIpAddress::new());
}

#[test]
fn sdf_filter_figure_8_2_5_1() {
    let flow = b"permit out ip from any to assigned".to_vec();
    assert_eq!(flow.len(), 34);
    // FD | TTC | SPI | FL | BID = 0x1f; octet 6 spare
    let mut v = hex("00 17 00 33 1f 00 00 22");
    v.extend_from_slice(&flow);
    v.extend(hex("28 fc  00 00 ab cd  01 23 45  00 00 00 07"));
    let full = v
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    rt(
        &full,
        SdfFilter {
            flow_description: Some(flow),
            tos_traffic_class: Some(TosTrafficClass {
                value: 0x28,
                mask: 0xfc,
            }),
            security_parameter_index: Some(0xabcd),
            flow_label: Some(0x12345),
            sdf_filter_id: Some(7),
            rtp_media: vec![],
        },
    );
    // bits 8 to 5 of the first flow label octet are spare: ignored on decode, zero on encode
    let s = decode::<SdfFilter>("00 17 00 05 08 00 f1 23 45").unwrap();
    assert_eq!(s.flow_label, Some(0x12345));
    assert_eq!(encode(&s).unwrap(), hex("00 17 00 05 08 00 01 23 45"));
    assert!(
        encode(&SdfFilter {
            flow_label: Some(0x10_0000),
            ..Default::default()
        })
        .is_err()
    );
    // SMMII: one instance with SSRC and payload type
    rt(
        "00 17 00 0b 20 00 01 00 06 03 aa bb cc dd 63",
        SdfFilter {
            rtp_media: vec![RtpMediaIdentification {
                ssrc: Some(0xaabb_ccdd),
                payload_type: Some(0x63),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    // MID tag with its header extension id
    rt(
        "00 17 00 0a 20 00 01 00 05 0c 02 6d 31 05",
        SdfFilter {
            rtp_media: vec![RtpMediaIdentification {
                media_identification_tag: Some(b"m1".to_vec()),
                rtp_sdes_header_extension_id_for_mid: Some(5),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    // SMMII with a count of 0, a truncated instance
    assert!(decode::<SdfFilter>("00 17 00 03 20 00 00").is_err());
    assert!(
        decode::<SdfFilter>("00 17 00 06 20 00 01 00 09 03")
            .unwrap_err()
            .is_length_error()
    );
    // MIDPI without RHIDMPI or RPTPI is refused on encode
    let bad = SdfFilter {
        rtp_media: vec![RtpMediaIdentification {
            media_identification_tag: Some(b"m".to_vec()),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(encode(&bad).is_err());
    // the empty filter is two octets
    rt("00 17 00 02 00 00", SdfFilter::default());
}

#[test]
fn mac_address_figure_8_2_93_1() {
    let a = Mac::parse("00:11:22:33:44:55").unwrap();
    let b = Mac::parse("66-77-88-99-aa-bb").unwrap();
    let c = Mac([0xcc; 6]);
    assert_eq!(a.to_string(), "00:11:22:33:44:55");
    assert!(
        Mac::parse("00:11:22:33:44").is_err()
            && Mac::parse("00:11:22:33:44:55:66").is_err()
            && Mac::parse("0:1:2:3:4:5").is_err()
    );
    // SOUR bit 1, DEST bit 2, USOU bit 3, UDES bit 4: fields source, destination, upper source, upper destination
    rt(
        "00 85 00 07 01 00 11 22 33 44 55",
        MacAddress {
            source: Some(MacMatch::single(a)),
            destination: None,
        },
    );
    rt(
        "00 85 00 07 02 66 77 88 99 aa bb",
        MacAddress {
            source: None,
            destination: Some(MacMatch::single(b)),
        },
    );
    rt(
        "00 85 00 13 07 00 11 22 33 44 55 66 77 88 99 aa bb cc cc cc cc cc cc",
        MacAddress {
            source: Some(MacMatch::range(a, c)),
            destination: Some(MacMatch::single(b)),
        },
    );
    rt(
        "00 85 00 19 0f 00 11 22 33 44 55 66 77 88 99 aa bb cc cc cc cc cc cc dd dd dd dd dd dd",
        MacAddress {
            source: Some(MacMatch::range(a, c)),
            destination: Some(MacMatch::range(b, Mac([0xdd; 6]))),
        },
    );
    assert!(
        decode::<MacAddress>("00 85 00 07 04 00 11 22 33 44 55").is_err(),
        "USOU without SOUR"
    );
    assert!(encode(&MacAddress::default()).is_err());
    assert!(
        decode::<MacAddress>("00 85 00 04 01 00 11 22")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn vlan_tags_figures_8_2_94_1_and_8_2_95_1() {
    // PCP 5, DEI 1, VID 0x123: octet 5 = 0x07; octet 6 = VID bits 12-9 (1) in bits 8-5, DEI in bit 4, PCP in bits 3-1 -> 0x1d;
    // octet 7 = VID low octet 0x23
    let t = VlanTag {
        pcp: Some(5),
        dei: Some(true),
        vid: Some(0x123),
    };
    rt("00 86 00 03 07 1d 23", CTag(t));
    rt("00 87 00 03 07 1d 23", STag(t));
    // only the VID counts: the PCP and DEI fields are ignored, and not kept
    assert_eq!(
        decode::<CTag>("00 86 00 03 04 ff ff").unwrap(),
        CTag(VlanTag {
            pcp: None,
            dei: None,
            vid: Some(0xfff)
        })
    );
    rt(
        "00 86 00 03 04 f0 ff",
        CTag(VlanTag {
            pcp: None,
            dei: None,
            vid: Some(0xfff),
        }),
    );
    rt(
        "00 87 00 03 01 07 00",
        STag(VlanTag {
            pcp: Some(7),
            dei: None,
            vid: None,
        }),
    );
    rt(
        "00 87 00 03 02 08 00",
        STag(VlanTag {
            pcp: None,
            dei: Some(true),
            vid: None,
        }),
    );
    assert!(
        encode(&CTag(VlanTag::default())).is_err(),
        "at least one flag"
    );
    assert!(
        encode(&CTag(VlanTag {
            vid: Some(4096),
            ..Default::default()
        }))
        .is_err()
    );
    assert!(
        encode(&STag(VlanTag {
            pcp: Some(8),
            ..Default::default()
        }))
        .is_err()
    );
    assert!(
        decode::<STag>("00 87 00 02 07 1d")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn ethernet_ies() {
    rt("00 88 00 02 08 00", Ethertype(0x0800));
    rt("00 8a 00 04 00 00 00 05", EthernetFilterId(5));
    assert!(
        decode::<EthernetFilterProperties>("00 8b 00 01 01")
            .unwrap()
            .contains(EthernetFilterProperties::BIDE)
    );
    assert!(
        decode::<EthernetPduSessionInformation>("00 8e 00 01 01")
            .unwrap()
            .contains(EthernetPduSessionInformation::ETHI)
    );
    rt("00 92 00 04 00 00 01 2c", EthernetInactivityTimer(300));
    let a = Mac([1, 2, 3, 4, 5, 6]);
    let b = Mac([7, 8, 9, 10, 11, 12]);
    let tag = VlanTag {
        pcp: Some(5),
        dei: Some(true),
        vid: Some(0x123),
    };
    // 2 MACs, a C-TAG field of 3 octets, an empty S-TAG field
    rt(
        "00 90 00 12 02 01 02 03 04 05 06 07 08 09 0a 0b 0c 03 07 1d 23 00",
        MacAddressesDetected(MacAddressList {
            addresses: vec![a, b],
            c_tag: Some(tag),
            s_tag: None,
        }),
    );
    rt(
        "00 91 00 0c 01 01 02 03 04 05 06 00 03 07 1d 23",
        MacAddressesRemoved(MacAddressList {
            addresses: vec![a],
            c_tag: None,
            s_tag: Some(tag),
        }),
    );
    // a value that ends after the addresses (no tag length octets) is read as "no tags"
    assert_eq!(
        decode::<MacAddressesDetected>("00 90 00 07 01 01 02 03 04 05 06").unwrap(),
        MacAddressesDetected(MacAddressList {
            addresses: vec![a],
            c_tag: None,
            s_tag: None
        })
    );
    assert!(
        decode::<MacAddressesDetected>("00 90 00 07 02 01 02 03 04 05 06")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn user_id_figure_8_2_101_1() {
    // IMSIF bit 1 and MSISDNF bit 3 -> 0x05
    let u = UserId {
        imsi: Some(hex("21 43 65 87 09 21 43 f5")),
        msisdn: Some(hex("94 71 00 12")),
        ..Default::default()
    };
    rt(
        "00 8d 00 0f 05 08 21 43 65 87 09 21 43 f5 04 94 71 00 12",
        u,
    );
    // PEIF is bit 7, GPSIF bit 6, SUPIF bit 5, NAIF bit 4, IMEIF bit 2
    let all = UserId {
        imsi: Some(vec![1]),
        imei: Some(hex("10 32 54 76 98 10 32 f4")),
        msisdn: Some(vec![3]),
        nai: Some(vec![4]),
        supi: Some(vec![5]),
        gpsi: Some(vec![6]),
        pei: Some(vec![7]),
    };
    rt(
        "00 8d 00 16 7f 01 01 08 10 32 54 76 98 10 32 f4 01 03 01 04 01 05 01 06 01 07",
        all,
    );
    // TBCD: a digit above 9, the filler anywhere but the last half octet, too many or too few digits (TS 29.274 clauses 8.3, 8.10, 8.11)
    let with = |imsi: Option<&str>, imei: Option<&str>, msisdn: Option<&str>| UserId {
        imsi: imsi.map(hex),
        imei: imei.map(hex),
        msisdn: msisdn.map(hex),
        ..UserId::default()
    };
    assert!(encode(&with(Some("21 43 65 87 09 21 43 f5"), None, None)).is_ok());
    assert!(encode(&with(Some("21 43 65 87 09 21 43 65"), None, None)).is_err()); // 16 digits
    assert!(encode(&with(Some("21 4a"), None, None)).is_err()); // a digit above 9
    assert!(encode(&with(Some("21 f3 65"), None, None)).is_err()); // a filler inside
    assert!(encode(&with(Some(""), None, None)).is_err()); // no digit
    assert!(encode(&with(None, Some("10 32 54 76 98 10 32 f4"), None)).is_ok()); // IMEI, 15 digits
    assert!(encode(&with(None, Some("10 32 54 76 98 10 32 54"), None)).is_ok()); // IMEISV, 16 digits
    assert!(encode(&with(None, Some("10 32 54"), None)).is_err());
    assert!(encode(&with(None, None, Some("94 71 00 12"))).is_ok());
    assert!(encode(&with(None, None, Some("94 71 00 1b"))).is_err());
    assert!(encode(&UserId::default()).is_err());
    assert!(
        decode::<UserId>("00 8d 00 03 01 08 21")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn framed_routing_and_multicast() {
    rt(
        "00 99 00 0c 31 30 2e 30 2e 30 2e 30 2f 38 20 31",
        FramedRoute(b"10.0.0.0/8 1".to_vec()),
    );
    rt("00 9a 00 04 00 00 00 00", FramedRouting(0));
    rt("00 9b 00 03 61 62 63", FramedIpv6Route(b"abc".to_vec()));
    // V6 = bit 1, V4 = bit 2, R = bit 3, A = bit 4
    rt("00 bf 00 01 08", IpMulticastAddress::Any);
    rt(
        "00 bf 00 05 02 e0 00 00 01",
        IpMulticastAddress::Ipv4 {
            start: v4("224.0.0.1"),
            end: None,
        },
    );
    rt(
        "00 bf 00 09 06 e0 00 00 01 e0 00 00 09",
        IpMulticastAddress::Ipv4 {
            start: v4("224.0.0.1"),
            end: Some(v4("224.0.0.9")),
        },
    );
    rt(
        &format!("00 bf 00 11 01 {MC6_BYTES}"),
        IpMulticastAddress::Ipv6 {
            start: v6("ff01:db8::1"),
            end: None,
        },
    );
    rt(
        &format!("00 bf 00 21 05 {MC6_BYTES} {MC6_BYTES}"),
        IpMulticastAddress::Ipv6 {
            start: v6("ff01:db8::1"),
            end: Some(v6("ff01:db8::1")),
        },
    );
    assert!(
        decode::<IpMulticastAddress>("00 bf 00 05 0a e0 00 00 01").is_err(),
        "V4 and A together"
    );
    assert!(
        decode::<IpMulticastAddress>("00 bf 00 01 00").is_err(),
        "none of V6, V4, A"
    );
}

#[test]
fn source_ip_number_of_addresses_and_tunnel() {
    // V6 = bit 1, V4 = bit 2, MPL = bit 3
    rt(
        "00 c0 00 06 06 c0 00 02 0a 18",
        SourceIpAddress {
            ipv4: Some(v4("192.0.2.10")),
            ipv6: None,
            mask_prefix_length: Some(24),
        },
    );
    rt(
        &format!("00 c0 00 11 01 {V6_BYTES}"),
        SourceIpAddress {
            ipv4: None,
            ipv6: Some(v6("2001:db8::1")),
            mask_prefix_length: None,
        },
    );
    assert!(
        encode(&SourceIpAddress {
            ipv4: None,
            ipv6: None,
            mask_prefix_length: Some(8)
        })
        .is_err()
    );
    rt(
        "01 0c 00 09 03 00 00 00 05 00 00 00 06",
        NumberOfUeIpAddresses {
            ipv4: Some(5),
            ipv6: Some(6),
        },
    );
    rt(
        "01 0c 00 05 02 00 00 00 06",
        NumberOfUeIpAddresses {
            ipv4: None,
            ipv6: Some(6),
        },
    );
    // Local Ingress Tunnel: V4 = bit 1, V6 = bit 2, CH = bit 3; UDP port first
    rt(
        "01 34 00 07 01 08 68 c0 00 02 01",
        LocalIngressTunnel::Assigned {
            udp_port: 2152,
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        },
    );
    rt(
        "01 34 00 01 06",
        LocalIngressTunnel::Choose {
            ipv4: false,
            ipv6: true,
        },
    );
    assert!(
        encode(&LocalIngressTunnel::Choose {
            ipv4: true,
            ipv6: true
        })
        .is_err(),
        "exactly one of V4 and V6"
    );
    assert!(decode::<LocalIngressTunnel>("01 34 00 02 05 00").is_ok());
}

#[test]
fn tsc_tsn_ies() {
    assert!(
        decode::<CreateBridgeRouterInfo>("00 c2 00 01 03")
            .unwrap()
            .contains(CreateBridgeRouterInfo::RII)
    );
    rt("00 c4 00 04 00 00 00 07", PortNumber(7));
    rt("00 c5 00 04 00 00 01 00", NwTtPortNumber(256));
    rt(
        "00 ca 00 03 01 02 03",
        PortManagementInformationContainer(vec![1, 2, 3]),
    );
    rt(
        "01 0a 00 02 04 05",
        UserPlaneNodeManagementInformationContainer(vec![4, 5]),
    );
    let r = decode::<RequestedClockDriftInformation>("00 cc 00 01 03").unwrap();
    assert!(
        r.contains(RequestedClockDriftInformation::RRTO)
            && r.contains(RequestedClockDriftInformation::RRCR)
    );
    assert!(encode(&RequestedClockDriftInformation::new()).is_err());
    rt("00 ce 00 01 18", TimeDomainNumber(24));
    rt(
        "00 cf 00 08 ff ff ff ff ff ff ff 9c",
        TimeOffsetThreshold(-100),
    );
    rt(
        "00 d0 00 04 ff ff ff 9c",
        CumulativeRateRatioThreshold(-100),
    );
    rt(
        "00 d1 00 08 00 00 00 00 00 00 03 e8",
        TimeOffsetMeasurement(1000),
    );
    rt(
        "00 d2 00 04 00 00 03 e8",
        CumulativeRateRatioMeasurement(1000),
    );
    assert!(
        decode::<ConfiguredTimeDomain>("01 41 00 01 01")
            .unwrap()
            .contains(ConfiguredTimeDomain::CTDI)
    );
    assert!(
        decode::<TimeOffsetThreshold>("00 cf 00 04 00 00 00 01")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn rtp_multiplexed_media_instances_have_one_of_the_three_forms_of_clause_8_2_5() {
    let with = |m: RtpMediaIdentification| SdfFilter {
        rtp_media: vec![m],
        ..SdfFilter::default()
    };
    let ok = |m: RtpMediaIdentification| encode(&with(m)).is_ok();
    // for both (S)RTP and (S)RTCP: the SSRC and/or the Media Identification Tag with its RTP SDES Header Extension ID for MID
    assert!(ok(RtpMediaIdentification {
        ssrc: Some(1),
        ..Default::default()
    }));
    assert!(ok(RtpMediaIdentification {
        media_identification_tag: Some(b"m1".to_vec()),
        rtp_sdes_header_extension_id_for_mid: Some(3),
        ..Default::default()
    }));
    assert!(!ok(RtpMediaIdentification::default()));
    assert!(!ok(RtpMediaIdentification {
        rtp_sdes_header_extension_id_for_mid: Some(3),
        ..Default::default()
    }));
    // for (S)RTCP only: the RTCP Packet Type and at least one of the SSRC and the Media Identification Tag
    assert!(ok(RtpMediaIdentification {
        ssrc: Some(1),
        rtcp_packet_type: Some(200),
        ..Default::default()
    }));
    assert!(ok(RtpMediaIdentification {
        media_identification_tag: Some(b"m1".to_vec()),
        rtcp_packet_type: Some(200),
        ..Default::default()
    }));
    assert!(!ok(RtpMediaIdentification {
        rtcp_packet_type: Some(200),
        ..Default::default()
    }));
    // for (S)RTP only: the Payload Type, the rest optional
    assert!(ok(RtpMediaIdentification {
        payload_type: Some(96),
        ..Default::default()
    }));
    assert!(ok(RtpMediaIdentification {
        payload_type: Some(96),
        ssrc: Some(1),
        ..Default::default()
    }));
    // a Payload Type next to an RTCP Packet Type is none of the forms
    assert!(!ok(RtpMediaIdentification {
        payload_type: Some(96),
        rtcp_packet_type: Some(200),
        ssrc: Some(1),
        ..Default::default()
    }));
}
