//! Step 6 tests (usage reporting, QoS monitoring, N6 delay, XR, MBS, RTP, MoQ, SCONE). Vectors are whole IEs written octet by octet from
//! the figures of clause 8.2.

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

const V6: &str = "20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01";

#[test]
fn volume_ies() {
    // TOVOL bit 1, ULVOL bit 2, DLVOL bit 3; each 8 octets
    let v = VolumeValues {
        total: Some(1000),
        uplink: None,
        downlink: Some(2000),
    };
    rt(
        "00 1f 00 11 05 00 00 00 00 00 00 03 e8 00 00 00 00 00 00 07 d0",
        VolumeThreshold(v),
    );
    rt(
        "00 22 00 09 02 00 00 00 00 00 00 00 05",
        SubsequentVolumeThreshold(VolumeValues {
            uplink: Some(5),
            ..Default::default()
        }),
    );
    rt(
        "00 49 00 09 01 ff ff ff ff ff ff ff ff",
        VolumeQuota(VolumeValues {
            total: Some(u64::MAX),
            ..Default::default()
        }),
    );
    rt(
        "00 79 00 09 04 00 00 00 00 00 00 00 01",
        SubsequentVolumeQuota(VolumeValues {
            downlink: Some(1),
            ..Default::default()
        }),
    );
    assert!(encode(&VolumeThreshold::default()).is_err());
    assert!(
        decode::<VolumeThreshold>("00 1f 00 05 01 00 00 00 00")
            .unwrap_err()
            .is_length_error()
    );
    // TOVOL bit 1, TONOP bit 4
    rt(
        "00 42 00 11 09 00 00 00 00 00 00 03 e8 00 00 00 00 00 00 00 0a",
        VolumeMeasurement {
            total_volume: Some(1000),
            total_packets: Some(10),
            ..Default::default()
        },
    );
    assert!(encode(&VolumeMeasurement::default()).is_err());
    rt(
        "00 48 00 11 03 00 00 00 00 00 00 00 07 00 00 00 00 00 00 00 08",
        DroppedDlTrafficThreshold {
            downlink_packets: Some(7),
            downlink_bytes: Some(8),
        },
    );
}

#[test]
fn numeric_and_time_ies() {
    rt("00 20 00 04 00 00 00 3c", TimeThreshold(60));
    rt("00 23 00 04 00 00 00 3d", SubsequentTimeThreshold(61));
    rt("00 24 00 04 00 00 01 2c", InactivityDetectionTime(300));
    rt("00 40 00 04 00 00 0e 10", MeasurementPeriod(3600));
    rt("00 43 00 04 00 00 00 0a", DurationMeasurement(10));
    rt("00 47 00 04 00 00 00 1e", QuotaHoldingTime(30));
    rt("00 4a 00 04 00 00 00 64", TimeQuota(100));
    rt("00 7a 00 04 00 00 00 65", SubsequentTimeQuota(101));
    rt("00 52 00 04 00 00 00 02", LinkedUrrId(2));
    rt("00 78 00 04 00 00 00 03", AggregatedUrrId(3));
    rt("00 68 00 04 00 00 00 04", UrSeqn(4));
    rt("00 75 00 04 00 00 00 00", UserPlaneInactivityTimer(0));
    rt("00 7d 00 04 00 00 00 05", QueryUrrReference(5));
    rt("00 94 00 04 00 00 00 06", EventQuota(6));
    rt("00 95 00 04 00 00 00 07", EventThreshold(7));
    rt("00 96 00 04 00 00 00 08", SubsequentEventQuota(8));
    rt("00 97 00 04 00 00 00 09", SubsequentEventThreshold(9));
    rt("00 b5 00 04 00 00 00 0a", QuotaValidityTime(10));
    rt("00 b6 00 02 00 0b", NumberOfReports(11));
    rt("01 0d 00 02 00 0c", ValidityTimer(12));
    let t = NtpTimestamp(0xe889_7c30);
    rt("00 21 00 04 e8 89 7c 30", MonitoringTime(t));
    rt("00 45 00 04 e8 89 7c 30", TimeOfFirstPacket(t));
    rt("00 46 00 04 e8 89 7c 30", TimeOfLastPacket(t));
    rt("00 4b 00 04 e8 89 7c 30", StartTime(t));
    rt("00 4c 00 04 e8 89 7c 30", EndTime(t));
    assert!(
        decode::<TimeThreshold>("00 20 00 03 00 00 3c")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn trigger_and_flag_ies() {
    // Reporting Triggers: octet 5 PERIO bit 1, VOLTH bit 2; octet 6 VOLQU bit 1; octet 7 UPINT bit 2
    let r = decode::<ReportingTriggers>("00 25 00 02 03 01").unwrap();
    assert_eq!(r.names(), ["PERIO", "VOLTH", "VOLQU"]);
    assert_eq!(encode(&r).unwrap(), hex("00 25 00 02 03 01"));
    let r7 = ReportingTriggers::new()
        .with(ReportingTriggers::PERIO)
        .with(ReportingTriggers::UPINT);
    assert_eq!(encode(&r7).unwrap(), hex("00 25 00 03 01 00 02"));
    assert!(
        decode::<ReportingTriggers>("00 25 00 01 03")
            .unwrap_err()
            .is_length_error(),
        "two octets at least"
    );
    assert!(encode(&ReportingTriggers::new()).is_err());
    assert_eq!(
        (ReportingTriggers::LIUSA.octet, ReportingTriggers::LIUSA.bit),
        (5, 8)
    );
    assert_eq!(
        (ReportingTriggers::QUVTI.octet, ReportingTriggers::QUVTI.bit),
        (6, 8)
    );
    // Usage Report Trigger: IMMER = 5/8, TERMR = 6/4, EMRRE = 7/5
    let u = UsageReportTrigger::new()
        .with(UsageReportTrigger::IMMER)
        .with(UsageReportTrigger::TERMR);
    assert_eq!(encode(&u).unwrap(), hex("00 3f 00 02 80 08"));
    assert_eq!(
        encode(&UsageReportTrigger::new().with(UsageReportTrigger::EMRRE)).unwrap(),
        hex("00 3f 00 03 00 00 10")
    );
    assert_eq!(
        decode::<UsageReportTrigger>("00 3f 00 02 80 08")
            .unwrap()
            .names(),
        ["IMMER", "TERMR"]
    );
    // Report Type: USAR bit 2, SESR bit 6
    assert_eq!(
        decode::<ReportType>("00 27 00 01 22").unwrap().names(),
        ["USAR", "SESR"]
    );
    assert!(encode(&ReportType::new()).is_err());
    assert_eq!(
        decode::<MeasurementMethod>("00 3e 00 01 03")
            .unwrap()
            .names(),
        ["DURAT", "VOLUM"]
    );
    assert!(encode(&MeasurementMethod::new()).is_err());
    assert_eq!(
        decode::<MeasurementInformation>("00 64 00 01 11")
            .unwrap()
            .names(),
        ["MBQE", "MNOP"]
    );
    assert_eq!(
        decode::<UsageInformation>("00 5a 00 01 0a")
            .unwrap()
            .names(),
        ["AFT", "UBE"]
    );
    assert!(
        decode::<ReportingFlags>("01 2a 00 01 01")
            .unwrap()
            .contains(ReportingFlags::DUPL)
    );
}

#[test]
fn structured_usage_ies() {
    // BTIT 1 (DTP), then the Base Time Interval
    rt(
        "00 73 00 05 01 00 00 00 3c",
        TimeQuotaMechanism {
            base_time_interval_type: TimeQuotaMechanism::DTP,
            base_time_interval: 60,
        },
    );
    rt(
        "00 77 00 0c 00 00 00 00 00 00 00 05 ff ff ff ff",
        Multiplier {
            value_digits: 5,
            exponent: -1,
        },
    );
    rt(
        "00 7e 00 02 80 00",
        AdditionalUsageReportsInformation::MoreWillFollow,
    );
    rt(
        "00 7e 00 02 00 05",
        AdditionalUsageReportsInformation::Total(5),
    );
    rt(
        "00 7e 00 02 12 34",
        AdditionalUsageReportsInformation::Total(0x1234),
    );
    assert!(encode(&AdditionalUsageReportsInformation::Total(0x8000)).is_err());
    rt(
        "00 5c 00 06 02 00 03 61 62 63",
        FlowInformation {
            direction: FlowDirection::UPLINK,
            flow_description: b"abc".to_vec(),
        },
    );
    assert_eq!(
        decode::<FlowInformation>("00 5c 00 06 05 00 03 61 62 63")
            .unwrap()
            .direction,
        FlowDirection::UNSPECIFIED,
        "4 to 7 read as 0"
    );
    rt(
        "00 3d 00 09 03 00 00 02 61 62 00 01 63",
        PfdContents {
            flow_description: Some(b"ab".to_vec()),
            url: Some(b"c".to_vec()),
            ..Default::default()
        },
    );
    // AFD bit 6: an outer length, then entries with their own lengths
    rt(
        "00 3d 00 0b 20 00 00 07 00 02 78 79 00 01 7a",
        PfdContents {
            additional_flow_descriptions: vec![b"xy".to_vec(), b"z".to_vec()],
            ..Default::default()
        },
    );
    // ADNP bit 8: (domain name, protocol) pairs
    rt(
        "00 3d 00 0a 80 00 00 06 00 01 61 00 01 62",
        PfdContents {
            additional_domain_names: vec![(b"a".to_vec(), b"b".to_vec())],
            ..Default::default()
        },
    );
    assert!(
        decode::<PfdContents>("00 3d 00 05 01 00 00 09 61")
            .unwrap_err()
            .is_length_error()
    );
}

#[test]
fn trace_apn_and_small_uris() {
    let p = Plmn::new("001", "01").unwrap();
    assert_eq!(p.0, [0x00, 0xf1, 0x10]);
    assert_eq!((p.mcc().as_str(), p.mnc().as_str()), ("001", "01"));
    let q = Plmn::new("310", "260").unwrap();
    assert_eq!(q.0, [0x13, 0x00, 0x62]);
    assert_eq!((q.mcc().as_str(), q.mnc().as_str()), ("310", "260"));
    assert!(
        Plmn::new("31", "26").is_err()
            && Plmn::new("310", "2").is_err()
            && Plmn::new("3x0", "26").is_err()
    );
    rt(
        "00 98 00 11 00 f1 10 01 02 03 02 05 06 01 01 07 04 c0 00 02 01",
        TraceInformation {
            plmn: p,
            trace_id: [1, 2, 3],
            triggering_events: vec![5, 6],
            session_trace_depth: 1,
            list_of_interfaces: vec![7],
            collection_entity_address: vec![0xc0, 0, 2, 1],
        },
    );
    let apn = ApnDnn::from_dotted("internet.mnc001.mcc001.gprs").unwrap();
    assert_eq!(
        apn.to_dotted().as_deref(),
        Some("internet.mnc001.mcc001.gprs")
    );
    rt(
        "00 9f 00 09 08 69 6e 74 65 72 6e 65 74",
        ApnDnn(hex("08 69 6e 74 65 72 6e 65 74")),
    );
    rt(
        "01 28 00 0c 68 74 74 70 3a 2f 2f 78 2e 79 2f 31",
        EventNotificationUri(b"http://x.y/1".to_vec()),
    );
    rt(
        "01 29 00 02 61 62",
        NotificationCorrelationId(b"ab".to_vec()),
    );
}

#[test]
fn qos_monitoring_ies() {
    rt("00 ea 00 04 00 00 00 0a", AveragePacketDelay(10));
    rt("00 eb 00 04 00 00 00 01", MinimumPacketDelay(1));
    rt("00 ec 00 04 00 00 00 20", MaximumPacketDelay(32));
    rt("00 f6 00 04 00 00 00 05", MinimumWaitTime(5));
    assert_eq!(
        decode::<QosReportTrigger>("00 ed 00 01 05")
            .unwrap()
            .names(),
        ["PER", "IRE"]
    );
    assert_eq!(
        decode::<GtpuPathInterfaceType>("00 f1 00 01 02")
            .unwrap()
            .names(),
        ["N3"]
    );
    // DLPD bit 1, RPPD bit 3, ULDR bit 8; octet 6: DLAB bit 1
    let q = decode::<RequestedQosMonitoring>("00 f3 00 02 85 01").unwrap();
    assert_eq!(q.names(), ["DLPD", "RPPD", "ULDR", "DLAB"]);
    assert_eq!(encode(&q).unwrap(), hex("00 f3 00 02 85 01"));
    assert_eq!(
        decode::<ReportingFrequency>("00 f4 00 01 03")
            .unwrap()
            .names(),
        ["EVETT", "PERIO"]
    );
    // DL bit 1, RP bit 3: downlink and round-trip thresholds
    rt(
        "00 f5 00 09 05 00 00 00 0a 00 00 00 14",
        PacketDelayThresholds {
            downlink_ms: Some(10),
            round_trip_ms: Some(20),
            ..Default::default()
        },
    );
    // DLPD bit 1, ULCI bit 6, DLDR bit 7: delay (4), UL congestion (2), average DL rate (5, kbps)
    rt(
        "00 f8 00 0c 61 00 00 00 0a 13 88 00 00 0f 42 40",
        QosMonitoringMeasurement {
            downlink_delay_ms: Some(10),
            uplink_congestion: Some(5000),
            average_downlink_rate_kbps: Some(1_000_000),
            ..Default::default()
        },
    );
    rt(
        "00 f8 00 01 08",
        QosMonitoringMeasurement {
            packet_delay_measurement_failure: true,
            ..Default::default()
        },
    );
    assert!(
        encode(&QosMonitoringMeasurement {
            packet_delay_measurement_failure: true,
            downlink_delay_ms: Some(1),
            ..Default::default()
        })
        .is_err()
    );
    // DLCI bit 1, ULDR bit 4
    rt(
        "01 5c 00 08 09 00 64 00 00 00 03 e8",
        ReportingThresholds {
            dl_congestion: Some(100),
            ul_rate_kbps: Some(1000),
            ..Default::default()
        },
    );
    rt(
        "01 4f 00 05 00 00 00 00 3c",
        ReportingSuggestionInfo {
            urgency: ReportingSuggestionInfo::DELAY_TOLERANT,
            reporting_time_info: Some(60),
        },
    );
    rt(
        "01 4f 00 01 01",
        ReportingSuggestionInfo {
            urgency: ReportingSuggestionInfo::NON_DELAY_TOLERANT,
            reporting_time_info: None,
        },
    );
    assert!(
        decode::<MeasurementIndication>("01 51 00 01 01")
            .unwrap()
            .contains(MeasurementIndication::DQFI)
    );
    assert!(
        decode::<ReportingControlInformation>("01 85 00 01 01")
            .unwrap()
            .contains(ReportingControlInformation::UELM)
    );
}

#[test]
fn n6_delay_and_security_ies() {
    assert_eq!(
        decode::<MeasurementReportingType>("01 77 00 01 06")
            .unwrap()
            .names(),
        ["EVT", "IRE"]
    );
    assert_eq!(
        decode::<N6DelayMeasurementProtocols>("01 62 00 01 04")
            .unwrap()
            .names(),
        ["STAMP"]
    );
    // MIND bit 1, MAXD bit 2: average, minimum, maximum
    rt(
        "01 65 00 0d 03 00 00 00 0a 00 00 00 05 00 00 00 14",
        N6DelayMeasurementInformation {
            average_ms: 10,
            minimum_ms: Some(5),
            maximum_ms: Some(20),
        },
    );
    rt(
        "01 65 00 05 00 00 00 00 0a",
        N6DelayMeasurementInformation {
            average_ms: 10,
            minimum_ms: None,
            maximum_ms: None,
        },
    );
    rt(
        "01 66 00 05 01 c0 00 02 01",
        MeasurementEndpointAddress {
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        },
    );
    rt(
        &format!("01 66 00 11 02 {V6}"),
        MeasurementEndpointAddress {
            ipv4: None,
            ipv6: Some("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        },
    );
    rt(
        "01 83 00 05 02 c0 00 02 01",
        MoqRelayIpAddress {
            ipv4: Some(v4("192.0.2.1")),
            ipv6: None,
        },
    );
    rt("01 7b 00 02 1f 90", MeasurementEndpointPortNumber(8080));
    rt(
        "01 79 00 02 00 07",
        N6DelayMeasurementControlInformationId(7),
    );
    rt("01 78 00 01 02", N6DelayMeasurementFailureInformation(2));
    rt(
        "01 67 00 02 7b 7d",
        OperatorConfigurableUpfCapability(b"{}".to_vec()),
    );
    assert_eq!(
        decode::<SecurityModeStamp>("01 86 00 01 03")
            .unwrap()
            .names(),
        ["INTP", "CONP"]
    );
    rt("01 87 00 03 01 02 03", HmacKeyStamp(vec![1, 2, 3]));
    rt("01 88 00 04 00 00 00 04", SecurityModeOwampTwamp(4));
    let k = KeyIdAndSharedSecret {
        key_id: b"id".to_vec(),
        shared_secret: b"hunter2".to_vec(),
    };
    rt("01 89 00 0b 02 69 64 07 68 75 6e 74 65 72 32", k.clone());
    // Clause 8.2.276: the Key ID has at most 80 octets.
    let long = KeyIdAndSharedSecret {
        key_id: vec![b'k'; 81],
        shared_secret: b"s".to_vec(),
    };
    assert!(encode(&long).is_err(), "81-octet Key ID refused");
    let ok = KeyIdAndSharedSecret {
        key_id: vec![b'k'; 80],
        shared_secret: b"s".to_vec(),
    };
    assert!(encode(&ok).is_ok());
    let shown = format!("{k:?} {:?}", HmacKeyStamp(b"hunter2".to_vec()));
    assert!(
        !shown.contains("hunter2") && !shown.contains("68, 75") && !shown.contains("68 75"),
        "secrets are not printed: {shown}"
    );
    assert!(
        decode::<SessionReflectorModeStamp>("01 8c 00 01 01")
            .unwrap()
            .contains(SessionReflectorModeStamp::SRM)
    );
}

#[test]
fn xr_traffic_parameter_ies() {
    assert_eq!(
        decode::<TrafficParameterMeasurementIndication>("01 48 00 01 05")
            .unwrap()
            .names(),
        ["ULPMI", "N6JMI"]
    );
    rt(
        "01 45 00 05 01 00 00 00 05",
        TrafficParameterThreshold {
            downlink_n6_jitter_ms: Some(5),
        },
    );
    rt("01 45 00 01 00", TrafficParameterThreshold::default());
    rt(
        "01 46 00 05 00 00 00 00 14",
        DlPeriodicity { periodicity_ms: 20 },
    );
    rt(
        "01 49 00 05 00 00 00 00 21",
        UlPeriodicity { periodicity_ms: 33 },
    );
    rt(
        "01 47 00 0d 01 00 00 00 14 ff ff ff fb 00 00 00 05",
        N6JitterMeasurement {
            downlink: Some(N6JitterRange {
                dl_periodicity_ms: 20,
                lower_ms: -5,
                higher_ms: 5,
            }),
        },
    );
    rt("01 47 00 01 00", N6JitterMeasurement::default());
}

#[test]
fn mbs_ies() {
    // address type 0 + length 4 = octet 0x04; type 1 + length 16 = 0x50
    let ssm4 = MulticastSsm {
        distribution: IpAddr::V4(v4("224.0.0.1")),
        source: IpAddr::V4(v4("192.0.2.1")),
    };
    rt(
        "01 32 00 0f 00 00 00 00 07 04 e0 00 00 01 04 c0 00 02 01",
        MulticastTransportInformation {
            common_teid: 7,
            ssm: ssm4,
        },
    );
    let ssm6 = MulticastSsm {
        distribution: IpAddr::V6("ff3e::1".parse().unwrap()),
        source: IpAddr::V4(v4("192.0.2.1")),
    };
    rt(
        "01 32 00 1b 00 00 00 00 08 50 ff 3e 00 00 00 00 00 00 00 00 00 00 00 00 00 01 04 c0 00 02 01",
        MulticastTransportInformation {
            common_teid: 8,
            ssm: ssm6,
        },
    );
    assert!(
        decode::<MulticastTransportInformation>("01 32 00 0b 00 00 00 00 07 05 e0 00 00 01 00")
            .is_err(),
        "type 0 with length 5"
    );
    // TMGI bit 1, NIDI bit 3: 6 + 6 octets; the last NID octet has its low nibble 0
    rt(
        "01 31 00 0d 05 01 02 03 04 05 06 aa bb cc dd ee f0",
        MbsSessionIdentifier {
            tmgi: Some([1, 2, 3, 4, 5, 6]),
            ssm: None,
            nid: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0]),
        },
    );
    rt(
        "01 31 00 0b 02 04 e0 00 00 01 04 c0 00 02 01",
        MbsSessionIdentifier {
            ssm: Some(ssm4),
            ..Default::default()
        },
    );
    assert!(
        encode(&MbsSessionIdentifier {
            nid: Some([0, 0, 0, 0, 0, 1]),
            ..Default::default()
        })
        .is_err()
    );
    assert_eq!(
        decode::<MbsN4mbReqFlags>("01 33 00 01 05").unwrap().names(),
        ["PLLSSM", "MBS_RESTI"]
    );
    assert_eq!(
        decode::<MbsN4RespFlags>("01 38 00 01 06").unwrap().names(),
        ["JMTI", "N19DTR"]
    );
    rt("01 35 00 02 00 09", MbsUnicastParametersId(9));
    rt("01 3a 00 02 00 0a", AreaSessionId(10));
}

#[test]
fn media_moq_and_misc_ies() {
    rt("01 53 00 01 03", MediaTransportProtocol::MOQT);
    rt("01 56 00 01 02", RtpHeaderExtensionType(2));
    rt("01 57 00 01 05", RtpHeaderExtensionId(5));
    rt("01 58 00 01 60", RtpPayloadType(96));
    rt("01 59 00 01 02", RtpPayloadFormat(2));
    // octet 5: FI bit 1, NPDSI bit 3; octet 6: format 2 (bits 2-1), NPDS bit 4
    rt(
        "01 5d 00 02 05 0a",
        RtpHeaderExtensionAdditionalInformation {
            format_indication: true,
            number_of_pdus_indication: true,
            format: 2,
            number_of_pdus_in_set: true,
            ..Default::default()
        },
    );
    assert_eq!(
        decode::<MoqControlInformation>("01 81 00 01 03")
            .unwrap()
            .names(),
        ["MQREI", "MQRAI"]
    );
    rt("01 84 00 01 01", MediaRelatedInformationTransferInfo(1));
    rt("01 42 00 04 61 62 63 64", Metadata(b"abcd".to_vec()));
    rt("01 50 00 02 01 02", TlContainer(vec![1, 2]));
    rt("01 60 00 03 61 62 63", Uri(b"abc".to_vec()));
    rt("01 92 00 03 61 62 63", BindingIndication(b"abc".to_vec()));
    assert_eq!(
        decode::<SmfChangeReason>("01 7e 00 01 05").unwrap().names(),
        ["MPSNR", "MPSAI"]
    );
    rt("01 8a 00 01 01", RemainingDataReportingIndication(1));
    assert!(
        decode::<ExpeditedTransferIndication>("01 8b 00 01 01")
            .unwrap()
            .contains(ExpeditedTransferIndication::TRUE)
    );
    assert!(encode(&decode::<ExpeditedTransferIndication>("01 8b 00 01 03").unwrap()).is_err());
    assert!(encode(&decode::<ExpeditedTransferIndication>("01 8b 00 01 00").unwrap()).is_err());
    // ULSI bit 1, DLSI bit 2
    rt(
        "01 98 00 09 03 00 00 03 e8 00 00 07 d0",
        SconeThroughputAdvice {
            uplink_kbps: Some(1000),
            downlink_kbps: Some(2000),
        },
    );
    rt(
        "01 61 00 07 01 02 01 02 00 0e 10",
        UeLevelMeasurementsConfiguration {
            job_type: 1,
            measurement_types: vec![1, 2],
            time_period_s: 3600,
        },
    );
    assert!(
        encode(&UeLevelMeasurementsConfiguration {
            job_type: 1,
            measurement_types: vec![],
            time_period_s: 1 << 24
        })
        .is_err()
    );
}

#[test]
fn documented_value_ranges_are_enforced_on_encode() {
    // Clauses 8.2.235, 8.2.282 and 8.2.284: 1 to 255, 1 to 15 and 1 to 255; 0 is not a value.
    assert!(encode(&RtpHeaderExtensionId(0)).is_err());
    assert!(encode(&RtpHeaderExtensionId(1)).is_ok());
    assert!(encode(&NodeLevelRuleId(0)).is_err());
    assert!(encode(&NodeLevelRuleId(255)).is_ok());
    assert!(encode(&PduSetImportanceN6Unmarked(0)).is_err());
    assert!(encode(&PduSetImportanceN6Unmarked(15)).is_ok());
    assert!(encode(&PduSetImportanceN6Unmarked(16)).is_err());
}

#[test]
fn flag_ies_that_need_a_bit_set_refuse_an_empty_value_on_encode() {
    // "At least one bit shall be set to 1" (clauses 8.2.68, 8.2.167, 8.2.168, 8.2.169, 8.2.171, 8.2.240, 8.2.262).
    for (t, name) in [
        (100, "Measurement Information"),
        (243, "Requested QoS Monitoring"),
        (244, "Reporting Frequency"),
        (245, "Packet Delay Thresholds"),
        (248, "QoS Monitoring Measurement"),
        (348, "Reporting Thresholds"),
        (375, "Measurement Reporting Type"),
    ] {
        assert_eq!(pfcp_ie::strict_value(t, &[0]), None, "{name}: no flag set");
    }
    // one bit is enough: Reporting Frequency with PERIO, Packet Delay Thresholds with a downlink value
    assert!(pfcp_ie::strict_value(244, &[2]).is_some());
    assert!(pfcp_ie::strict_value(245, &[1, 0, 0, 0, 5]).is_some());
    // clause 8.2.197: ALBI and UEAI are not set at the same time
    assert!(pfcp_ie::strict_value(289, &[1]).is_some());
    assert!(pfcp_ie::strict_value(289, &[2]).is_some());
    assert_eq!(pfcp_ie::strict_value(289, &[3]), None);
}

#[test]
fn uri_and_base64_ies_are_checked_for_their_text_format_on_encode() {
    // RFC 3986 URIs: the examples of the RFC's clause 1.1.2 and a percent-encoded one
    for ok in [
        "ftp://ftp.is.co.za/rfc/rfc1808.txt",
        "http://www.ietf.org/rfc/rfc2396.txt",
        "ldap://[2001:db8::7]/c=GB?objectClass?one",
        "mailto:John.Doe@example.com",
        "tel:+1-816-555-1212",
        "urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
        "https://nwdaf.example/notify/a%20b?x=1&y=2#frag",
    ] {
        for t in [296u16, 352] {
            assert!(
                pfcp_ie::strict_value(t, ok.as_bytes()).is_some(),
                "{t}: {ok}"
            );
        }
    }
    for bad in [
        &b""[..],
        b"not a uri",
        b"http://a/\x00",
        "http://\u{e9}/".as_bytes(),
        b"http://a/%zz",
        b"http://a/%4",
        b"http://a/<b>",
        b"http://a/\"b\"",
    ] {
        for t in [296u16, 352] {
            assert_eq!(pfcp_ie::strict_value(t, bad), None, "{t}: {bad:?}");
        }
    }
    // base64 (RFC 4648 clause 10 test vectors)
    for ok in [
        "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy",
    ] {
        assert!(pfcp_ie::strict_value(322, ok.as_bytes()).is_some(), "{ok}");
    }
    for bad in ["Zg=", "Zg", "Z===", "=Zg=", "Zm9v!A==", "Zg=a", "Zm 9"] {
        assert_eq!(pfcp_ie::strict_value(322, bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn trace_information_and_apn_dnn_are_checked_for_their_format_on_encode() {
    // Trace Information: 00 f1 10 is MCC 001, MNC 01 (filler as the third MNC digit); the figure of the clause gives the octets
    let ok = "00 f1 10 01 02 03 00 01 00 00";
    assert!(pfcp_ie::strict_value(152, &hex(ok)).is_some());
    // MCC digit above 9, MNC digit above 9, a filler that is not the third MNC digit
    for bad in [
        "0a f1 10 01 02 03 00 01 00 00",
        "00 f1 1a 01 02 03 00 01 00 00",
        "f0 f1 10 01 02 03 00 01 00 00",
        "00 a1 10 01 02 03 00 01 00 00",
    ] {
        assert_eq!(pfcp_ie::strict_value(152, &hex(bad)), None, "{bad}");
    }
    // APN/DNN: DNS label form (TS 23.003 clause 9.1), not a dotted string
    assert!(pfcp_ie::strict_value(159, &hex("08 69 6e 74 65 72 6e 65 74")).is_some());
    assert_eq!(pfcp_ie::strict_value(159, b"internet.apn"), None);
    assert_eq!(pfcp_ie::strict_value(159, &[]), None);
    assert_eq!(pfcp_ie::strict_value(159, &hex("09 69 6e 74")), None);
}

/// Clause 8.2.39, bit 5 (DNP): the Domain Name fields "shall also be present".
#[test]
fn pfd_contents_protocol_needs_the_domain_name() {
    let with = [0x14, 0, 0, 2, b'a', b'b', 0, 2, b'c', b'd'];
    let without = [0x10, 0, 0, 2, b'c', b'd'];
    assert!(pfcp_ie::strict_value(61, &with).is_some());
    assert!(pfcp_ie::strict_value(61, &without).is_none());
}
