//! QoS monitoring, N6 delay measurement, XR traffic parameters, MBS, RTP media, MoQ and the remaining Rel-17 to Rel-20 IEs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::{bits_ie, bytes_ie, int_ie, text_ie};
use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError};

int_ie! {
    /// Average Packet Delay (clause 8.2.162): milliseconds.
    AveragePacketDelay, type 234, "Average Packet Delay", u32
}

int_ie! {
    /// Minimum Packet Delay (clause 8.2.163): milliseconds.
    MinimumPacketDelay, type 235, "Minimum Packet Delay", u32
}

int_ie! {
    /// Maximum Packet Delay (clause 8.2.164): milliseconds.
    MaximumPacketDelay, type 236, "Maximum Packet Delay", u32
}

int_ie! {
    /// Minimum Wait Time (clause 8.2.170): the minimum time in seconds between two reports of event triggered QoS monitoring.
    MinimumWaitTime, type 246, "Minimum Wait Time", u32
}

bitmap_ie! {
    /// QoS Report Trigger (clause 8.2.165).
    QosReportTrigger, type 237, "QoS Report Trigger", min 1;
    /// Bit 1, Periodic Reporting.
    PER = (5, 1);
    /// Bit 2, Event triggered based on Threshold.
    THR = (5, 2);
    /// Bit 3, Immediate Report.
    IRE = (5, 3);
}

bitmap_ie! {
    /// GTP-U Path Interface Type (clause 8.2.166).
    GtpuPathInterfaceType, type 241, "GTP-U Path Interface Type", min 1;
    /// Bit 1, N9.
    N9 = (5, 1);
    /// Bit 2, N3.
    N3 = (5, 2);
}

bitmap_ie! {
    /// Requested QoS Monitoring (clause 8.2.167): which QoS measurements the UPF is requested to perform.
    RequestedQosMonitoring, type 243, "Requested QoS Monitoring", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Requested QoS Monitoring", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// 5/1 Downlink Packet Delay.
    DLPD = (5, 1);
    /// 5/2 Uplink Packet Delay.
    ULPD = (5, 2);
    /// 5/3 Round Trip Packet Delay.
    RPPD = (5, 3);
    /// 5/4 GTP-U Path Monitoring.
    GTPUPM = (5, 4);
    /// 5/5 Downlink Congestion Information.
    DLCI = (5, 5);
    /// 5/6 Uplink Congestion Information.
    ULCI = (5, 6);
    /// 5/7 Downlink Data Rate.
    DLDR = (5, 7);
    /// 5/8 Uplink Data Rate.
    ULDR = (5, 8);
    /// 6/1 Downlink Available Bitrate.
    DLAB = (6, 1);
    /// 6/2 Uplink Available Bitrate.
    ULAB = (6, 2);
}

bitmap_ie! {
    /// Reporting Frequency (clause 8.2.168): how QoS monitoring reports are sent.
    ReportingFrequency, type 244, "Reporting Frequency", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Reporting Frequency", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Event Triggered QoS monitoring reporting.
    EVETT = (5, 1);
    /// Bit 2, Periodic QoS monitoring reporting.
    PERIO = (5, 2);
}

/// Packet Delay Thresholds (clause 8.2.169): thresholds in milliseconds. Flags DL bit 1, UL bit 2, RP bit 3; fields in the order
/// downlink, uplink, round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PacketDelayThresholds {
    pub downlink_ms: Option<u32>,
    pub uplink_ms: Option<u32>,
    pub round_trip_ms: Option<u32>,
}

impl Ie for PacketDelayThresholds {
    const TYPE: u16 = 245;
    const NAME: &'static str = "Packet Delay Thresholds";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let downlink_ms = if f & 1 != 0 { Some(r.u32()?) } else { None };
        let uplink_ms = if f & 2 != 0 { Some(r.u32()?) } else { None };
        let round_trip_ms = if f & 4 != 0 { Some(r.u32()?) } else { None };
        Ok(PacketDelayThresholds {
            downlink_ms,
            uplink_ms,
            round_trip_ms,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.downlink_ms.is_some())
                | u8::from(self.uplink_ms.is_some()) << 1
                | u8::from(self.round_trip_ms.is_some()) << 2,
        );
        for v in [self.downlink_ms, self.uplink_ms, self.round_trip_ms]
            .into_iter()
            .flatten()
        {
            w.put_u32(v);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.downlink_ms.is_none() && self.uplink_ms.is_none() && self.round_trip_ms.is_none() {
            return Err(IeError::invalid(
                "Packet Delay Thresholds",
                "at least one bit shall be set",
            ));
        }
        Ok(())
    }
}

fn read_u40(r: &mut Reader<'_>) -> Result<u64, IeError> {
    Ok(r.bytes(5)?.iter().fold(0u64, |a, &x| a << 8 | u64::from(x)))
}

fn put_u40(w: &mut Writer, v: u64) {
    w.put_bytes(&v.to_be_bytes()[3..]);
}

/// QoS Monitoring Measurement (clause 8.2.171): measurements from the UP function. Flags DLPD bit 1, ULPD bit 2, RPPD bit 3, PLMF bit 4
/// (packet delay measurement failure: then no delay field), DLCI bit 5, ULCI bit 6, DLDR bit 7, ULDR bit 8. Delays are 32 bits in
/// milliseconds, congestion information 16 bits (0 to 10000), average data rates 40 bits in kbps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct QosMonitoringMeasurement {
    pub downlink_delay_ms: Option<u32>,
    pub uplink_delay_ms: Option<u32>,
    pub round_trip_delay_ms: Option<u32>,
    /// PLMF: no timestamp was received in uplink packets for longer than the Measurement Period.
    pub packet_delay_measurement_failure: bool,
    pub downlink_congestion: Option<u16>,
    pub uplink_congestion: Option<u16>,
    pub average_downlink_rate_kbps: Option<u64>,
    pub average_uplink_rate_kbps: Option<u64>,
}

impl Ie for QosMonitoringMeasurement {
    const TYPE: u16 = 248;
    const NAME: &'static str = "QoS Monitoring Measurement";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let bit = |n: u8| f & (1 << n) != 0;
        let downlink_delay_ms = if bit(0) { Some(r.u32()?) } else { None };
        let uplink_delay_ms = if bit(1) { Some(r.u32()?) } else { None };
        let round_trip_delay_ms = if bit(2) { Some(r.u32()?) } else { None };
        let downlink_congestion = if bit(4) { Some(r.u16()?) } else { None };
        let uplink_congestion = if bit(5) { Some(r.u16()?) } else { None };
        let average_downlink_rate_kbps = if bit(6) {
            Some(read_u40(&mut r)?)
        } else {
            None
        };
        let average_uplink_rate_kbps = if bit(7) {
            Some(read_u40(&mut r)?)
        } else {
            None
        };
        Ok(QosMonitoringMeasurement {
            downlink_delay_ms,
            uplink_delay_ms,
            round_trip_delay_ms,
            packet_delay_measurement_failure: bit(3),
            downlink_congestion,
            uplink_congestion,
            average_downlink_rate_kbps,
            average_uplink_rate_kbps,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.downlink_delay_ms.is_some())
                | u8::from(self.uplink_delay_ms.is_some()) << 1
                | u8::from(self.round_trip_delay_ms.is_some()) << 2
                | u8::from(self.packet_delay_measurement_failure) << 3
                | u8::from(self.downlink_congestion.is_some()) << 4
                | u8::from(self.uplink_congestion.is_some()) << 5
                | u8::from(self.average_downlink_rate_kbps.is_some()) << 6
                | u8::from(self.average_uplink_rate_kbps.is_some()) << 7,
        );
        for v in [
            self.downlink_delay_ms,
            self.uplink_delay_ms,
            self.round_trip_delay_ms,
        ]
        .into_iter()
        .flatten()
        {
            w.put_u32(v);
        }
        for v in [self.downlink_congestion, self.uplink_congestion]
            .into_iter()
            .flatten()
        {
            w.put_u16(v);
        }
        for v in [
            self.average_downlink_rate_kbps,
            self.average_uplink_rate_kbps,
        ]
        .into_iter()
        .flatten()
        {
            put_u40(w, v);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if !self.packet_delay_measurement_failure
            && self.downlink_delay_ms.is_none()
            && self.uplink_delay_ms.is_none()
            && self.round_trip_delay_ms.is_none()
            && self.downlink_congestion.is_none()
            && self.uplink_congestion.is_none()
            && self.average_downlink_rate_kbps.is_none()
            && self.average_uplink_rate_kbps.is_none()
        {
            return Err(IeError::invalid(
                "QoS Monitoring Measurement",
                "at least one bit shall be set",
            ));
        }
        if self.packet_delay_measurement_failure
            && (self.downlink_delay_ms.is_some()
                || self.uplink_delay_ms.is_some()
                || self.round_trip_delay_ms.is_some())
        {
            return Err(IeError::invalid(
                "QoS Monitoring Measurement",
                "no delay field with PLMF set",
            ));
        }
        if [
            self.average_downlink_rate_kbps,
            self.average_uplink_rate_kbps,
        ]
        .into_iter()
        .flatten()
        .any(|v| v >= 1 << 40)
        {
            return Err(IeError::invalid(
                "QoS Monitoring Measurement",
                "a data rate is 40 bits",
            ));
        }
        Ok(())
    }
}

/// Reporting Thresholds (clause 8.2.240): thresholds for event triggered QoS monitoring reporting. Flags DLCI bit 1, ULCI bit 2, DLDR
/// bit 3, ULDR bit 4; fields: DL and UL congestion information (16 bits, 0 to 10000), DL and UL data rate (40 bits, kbps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ReportingThresholds {
    pub dl_congestion: Option<u16>,
    pub ul_congestion: Option<u16>,
    pub dl_rate_kbps: Option<u64>,
    pub ul_rate_kbps: Option<u64>,
}

impl Ie for ReportingThresholds {
    const TYPE: u16 = 348;
    const NAME: &'static str = "Reporting Thresholds";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let dl_congestion = if f & 1 != 0 { Some(r.u16()?) } else { None };
        let ul_congestion = if f & 2 != 0 { Some(r.u16()?) } else { None };
        let dl_rate_kbps = if f & 4 != 0 {
            Some(read_u40(&mut r)?)
        } else {
            None
        };
        let ul_rate_kbps = if f & 8 != 0 {
            Some(read_u40(&mut r)?)
        } else {
            None
        };
        Ok(ReportingThresholds {
            dl_congestion,
            ul_congestion,
            dl_rate_kbps,
            ul_rate_kbps,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.dl_congestion.is_some())
                | u8::from(self.ul_congestion.is_some()) << 1
                | u8::from(self.dl_rate_kbps.is_some()) << 2
                | u8::from(self.ul_rate_kbps.is_some()) << 3,
        );
        for v in [self.dl_congestion, self.ul_congestion]
            .into_iter()
            .flatten()
        {
            w.put_u16(v);
        }
        for v in [self.dl_rate_kbps, self.ul_rate_kbps].into_iter().flatten() {
            put_u40(w, v);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.dl_congestion.is_none()
            && self.ul_congestion.is_none()
            && self.dl_rate_kbps.is_none()
            && self.ul_rate_kbps.is_none()
        {
            return Err(IeError::invalid(
                "Reporting Thresholds",
                "at least one bit shall be set",
            ));
        }
        if [self.dl_rate_kbps, self.ul_rate_kbps]
            .into_iter()
            .flatten()
            .any(|v| v >= 1 << 40)
        {
            return Err(IeError::invalid(
                "Reporting Thresholds",
                "a data rate is 40 bits",
            ));
        }
        Ok(())
    }
}

/// Reporting Suggestion Info (clause 8.2.229): how urgent a detected event report is (4 bits: 0 delay tolerant, 1 non delay tolerant)
/// and, for a delay tolerant report, the latest time (Unsigned32) to report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReportingSuggestionInfo {
    pub urgency: u8,
    pub reporting_time_info: Option<u32>,
}

impl ReportingSuggestionInfo {
    pub const DELAY_TOLERANT: u8 = 0;
    pub const NON_DELAY_TOLERANT: u8 = 1;
}

impl Ie for ReportingSuggestionInfo {
    const TYPE: u16 = 335;
    const NAME: &'static str = "Reporting Suggestion Info";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let urgency = r.u8()? & 0x0f;
        let reporting_time_info = if r.remaining() >= 4 {
            Some(r.u32()?)
        } else {
            None
        };
        Ok(ReportingSuggestionInfo {
            urgency,
            reporting_time_info,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.urgency);
        if let Some(t) = self.reporting_time_info {
            w.put_u32(t);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.urgency > 15 {
            Err(IeError::invalid(
                "Reporting Suggestion Info",
                "the urgency is 4 bits",
            ))
        } else {
            Ok(())
        }
    }
}

bitmap_ie! {
    /// Measurement Indication (clause 8.2.231).
    MeasurementIndication, type 337, "Measurement Indication", min 1;
    /// Bit 1, Default QoS Flow Indication: measure the QoS flow of the default QoS rule.
    DQFI = (5, 1);
}

bitmap_ie! {
    /// Reporting Control Information (clause 8.2.272).
    ReportingControlInformation, type 389, "Reporting Control Information", min 1;
    /// Bit 1, UE Level Measurement.
    UELM = (5, 1);
}

bitmap_ie! {
    /// Measurement Reporting Type (clause 8.2.262).
    MeasurementReportingType, type 375, "Measurement Reporting Type", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Measurement Reporting Type", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Periodic Reporting.
    PER = (5, 1);
    /// Bit 2, Event Triggered Reporting.
    EVT = (5, 2);
    /// Bit 3, Immediate Report.
    IRE = (5, 3);
}

bitmap_ie! {
    /// N6 Delay Measurement Protocols (clause 8.2.246): the protocols supported (UPF) or the one to use (SMF: exactly one bit).
    N6DelayMeasurementProtocols, type 354, "N6 Delay Measurement Protocols", min 1;
    /// Bit 1, TWAMP (RFC 5357).
    TWAMP = (5, 1);
    /// Bit 2, OWAMP (RFC 4656).
    OWAMP = (5, 2);
    /// Bit 3, STAMP (RFC 8762).
    STAMP = (5, 3);
    /// Bit 4, another protocol.
    OTHER = (5, 4);
}

/// N6 Delay Measurement Information (clause 8.2.247): the average delay and, optionally, the minimum (MIND bit 1) and maximum (MAXD
/// bit 2) delay, all in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct N6DelayMeasurementInformation {
    pub average_ms: u32,
    pub minimum_ms: Option<u32>,
    pub maximum_ms: Option<u32>,
}

impl Ie for N6DelayMeasurementInformation {
    const TYPE: u16 = 357;
    const NAME: &'static str = "N6 Delay Measurement Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let average_ms = r.u32()?;
        let minimum_ms = if f & 1 != 0 { Some(r.u32()?) } else { None };
        let maximum_ms = if f & 2 != 0 { Some(r.u32()?) } else { None };
        Ok(N6DelayMeasurementInformation {
            average_ms,
            minimum_ms,
            maximum_ms,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.minimum_ms.is_some()) | u8::from(self.maximum_ms.is_some()) << 1);
        w.put_u32(self.average_ms);
        for v in [self.minimum_ms, self.maximum_ms].into_iter().flatten() {
            w.put_u32(v);
        }
        Ok(())
    }
}

macro_rules! addr_pair_flags_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr, v4 $v4:expr, v6 $v6:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            pub ipv4: Option<Ipv4Addr>,
            pub ipv6: Option<Ipv6Addr>,
        }

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                let mut r = Reader::new(data);
                let f = r.u8()?;
                let (ipv4, ipv6) = read_addrs(&mut r, f & $v4 != 0, f & $v6 != 0)?;
                Ok($name { ipv4, ipv6 })
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                w.put_u8(if self.ipv4.is_some() { $v4 } else { 0 } | if self.ipv6.is_some() { $v6 } else { 0 });
                write_addrs(w, self.ipv4, self.ipv6);
                Ok(())
            }

            fn validate(&self) -> Result<(), IeError> {
                if self.ipv4.is_none() && self.ipv6.is_none() {
                    return Err(IeError::invalid($label, "an IPv4 and/or an IPv6 address shall be present"));
                }
                Ok(())
            }
        }
    };
}

addr_pair_flags_ie! {
    /// Measurement Endpoint Address (clause 8.2.248): the N6 delay measurement endpoint. V4 = bit 1, V6 = bit 2; one of them shall be set.
    MeasurementEndpointAddress, type 358, "Measurement Endpoint Address", v4 1, v6 2
}

addr_pair_flags_ie! {
    /// MoQ Relay IP Address (clause 8.2.270). V6 = bit 1, V4 = bit 2.
    MoqRelayIpAddress, type 387, "MoQ Relay IP Address", v4 2, v6 1
}

int_ie! {
    /// Measurement Endpoint Port Number (clause 8.2.265).
    MeasurementEndpointPortNumber, type 379, "Measurement Endpoint Port Number", u16
}

int_ie! {
    /// N6 Delay Measurement Control Information ID (clause 8.2.264): identifies an instance of the control information.
    N6DelayMeasurementControlInformationId, type 377, "N6 Delay Measurement Control Information ID", u16
}

int_ie! {
    /// N6 Delay Measurement Failure Information (clause 8.2.263): a failure cause, 0 unspecified, 1 connection establishment failure,
    /// 2 connection lost, 3 authentication failure; other values are read as unspecified.
    N6DelayMeasurementFailureInformation, type 376, "N6 Delay Measurement Failure Information", u8
}

bytes_ie! {
    /// Operator Configurable UPF Capability (clause 8.2.249): an OpConfiguredCapability (TS 29.571 clause 5.2.2) as an octet string.
    OperatorConfigurableUpfCapability, type 359, "Operator Configurable UPF Capability"
}

bitmap_ie! {
    /// Security Mode (STAMP) (clause 8.2.273): protection of the communication with the measurement endpoint.
    SecurityModeStamp, type 390, "Security Mode (STAMP)", min 1;
    @check |s| { crate::bitmap::fixed_octets("Security Mode (STAMP)", s.octets(), 1) }
    /// Bit 1, Integrity Protection (STAMP authenticated mode).
    INTP = (5, 1);
    /// Bit 2, Confidentiality Protection.
    CONP = (5, 2);
}

/// HMAC Key (STAMP) (clause 8.2.274): the HMAC key (RFC 8762 clause 4.4) as an octet string. Secret material: `Debug` prints only its
/// length.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HmacKeyStamp(pub Vec<u8>);

impl core::fmt::Debug for HmacKeyStamp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HmacKeyStamp(<{} octets>)", self.0.len())
    }
}

impl Ie for HmacKeyStamp {
    const TYPE: u16 = 391;
    const NAME: &'static str = "HMAC Key (STAMP)";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(HmacKeyStamp(data.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.0);
        Ok(())
    }
}

int_ie! {
    /// Security Mode (OWAMP or TWAMP) (clause 8.2.275): the Mode field of RFC 4656 clause 3.1, 32 bits.
    SecurityModeOwampTwamp, type 392, "Security Mode (OWAMP or TWAMP)", u32
}

/// Key ID and Shared Secret (OWAMP or TWAMP) (clause 8.2.276): the Key ID (at most 80 octets in RFC 4656) and the Shared Secret
/// (a UTF-8 passphrase), each with a 1-octet length. Secret material: do not log it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyIdAndSharedSecret {
    pub key_id: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

impl core::fmt::Debug for KeyIdAndSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KeyIdAndSharedSecret {{ key_id: {:02x?}, shared_secret: <{} octets> }}",
            self.key_id,
            self.shared_secret.len()
        )
    }
}

impl Ie for KeyIdAndSharedSecret {
    const TYPE: u16 = 393;
    const NAME: &'static str = "Key ID and Shared Secret (OWAMP or TWAMP)";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let n = usize::from(r.u8()?);
        let key_id = r.bytes(n)?.to_vec();
        let n = usize::from(r.u8()?);
        Ok(KeyIdAndSharedSecret {
            key_id,
            shared_secret: r.bytes(n)?.to_vec(),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let len = |v: &[u8]| {
            u8::try_from(v.len())
                .map_err(|_| IeError::invalid("Key ID and Shared Secret", "longer than 255 octets"))
        };
        if self.key_id.len() > 80 {
            return Err(IeError::invalid(
                "Key ID and Shared Secret",
                "the Key ID is at most 80 octets (clause 8.2.276)",
            ));
        }
        w.put_u8(len(&self.key_id)?);
        w.put_bytes(&self.key_id);
        w.put_u8(len(&self.shared_secret)?);
        w.put_bytes(&self.shared_secret);
        Ok(())
    }
}

bitmap_ie! {
    /// Session Reflector Mode (STAMP) (clause 8.2.279).
    SessionReflectorModeStamp, type 396, "Session Reflector Mode (STAMP)", min 1;
    @check |s| { crate::bitmap::fixed_octets("Session Reflector Mode (STAMP)", s.octets(), 1) }
    /// Bit 1, Session Reflector Mode: 0 stateless, 1 stateful.
    SRM = (5, 1);
}

bitmap_ie! {
    /// Traffic Parameter Measurement Indication (clause 8.2.223).
    TrafficParameterMeasurementIndication, type 328, "Traffic Parameter Measurement Indication", min 1;
    /// Bit 1, UL Periodicity Measurement Indication.
    ULPMI = (5, 1);
    /// Bit 2, DL Periodicity Measurement Indication.
    DLPMI = (5, 2);
    /// Bit 3, N6 Jitter Measurement Indication.
    N6JMI = (5, 3);
}

/// Traffic Parameter Threshold (clause 8.2.220; the text calls it N6 Jitter Threshold): the downlink N6 jitter threshold in
/// milliseconds, present if the DL flag (bit 1) is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TrafficParameterThreshold {
    pub downlink_n6_jitter_ms: Option<u32>,
}

impl Ie for TrafficParameterThreshold {
    const TYPE: u16 = 325;
    const NAME: &'static str = "Traffic Parameter Threshold";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        Ok(TrafficParameterThreshold {
            downlink_n6_jitter_ms: if f & 1 != 0 { Some(r.u32()?) } else { None },
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.downlink_n6_jitter_ms.is_some()));
        if let Some(v) = self.downlink_n6_jitter_ms {
            w.put_u32(v);
        }
        Ok(())
    }
}

macro_rules! periodicity_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            /// The periodicity in milliseconds.
            pub periodicity_ms: u32,
        }

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                let mut r = Reader::new(data);
                r.skip(1)?; // octet 5, spare
                Ok($name { periodicity_ms: r.u32()? })
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                w.put_u8(0);
                w.put_u32(self.periodicity_ms);
                Ok(())
            }
        }
    };
}

periodicity_ie! {
    /// DL Periodicity (clause 8.2.221): the downlink periodicity used to measure N6 jitter. Octet 5 is spare.
    DlPeriodicity, type 326, "DL Periodicity"
}

periodicity_ie! {
    /// UL Periodicity (clause 8.2.224): the uplink periodicity measured by the UP function. Octet 5 is spare.
    UlPeriodicity, type 329, "UL Periodicity"
}

/// N6 Jitter Measurement (clause 8.2.222): present with the DL flag (bit 1): the DL periodicity used and the jitter range over N6
/// (lower and higher bound, signed 32-bit, milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct N6JitterMeasurement {
    pub downlink: Option<N6JitterRange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct N6JitterRange {
    pub dl_periodicity_ms: u32,
    pub lower_ms: i32,
    pub higher_ms: i32,
}

impl Ie for N6JitterMeasurement {
    const TYPE: u16 = 327;
    const NAME: &'static str = "N6 Jitter Measurement";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let downlink = if f & 1 != 0 {
            Some(N6JitterRange {
                dl_periodicity_ms: r.u32()?,
                lower_ms: r.u32()? as i32,
                higher_ms: r.u32()? as i32,
            })
        } else {
            None
        };
        Ok(N6JitterMeasurement { downlink })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.downlink.is_some()));
        if let Some(d) = self.downlink {
            w.put_u32(d.dl_periodicity_ms);
            w.put_u32(d.lower_ms as u32);
            w.put_u32(d.higher_ms as u32);
        }
        Ok(())
    }
}

/// An IPv4 or IPv6 address with the 2-bit type and 6-bit length octet of the Multicast Transport Information (clause 8.2.207): type 0
/// and length 4, or type 1 and length 16; other combinations are not valid.
fn read_typed_addr(r: &mut Reader<'_>) -> Result<IpAddr, IeError> {
    let b = r.u8()?;
    match (b >> 6, b & 0x3f) {
        (0, 4) => Ok(IpAddr::V4(Ipv4Addr::from(r.u32()?))),
        (1, 16) => Ok(IpAddr::V6(read_addrs(r, false, true)?.1.unwrap())),
        _ => Err(IeError::invalid(
            "Multicast Transport Information",
            "Address Type and Address Length do not make an IPv4 or IPv6 address",
        )),
    }
}

fn write_typed_addr(w: &mut Writer, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            w.put_u8(4);
            w.put_bytes(&a.octets());
        }
        IpAddr::V6(a) => {
            w.put_u8(1 << 6 | 16);
            w.put_bytes(&a.octets());
        }
    }
}

/// The multicast distribution address and the source address of a lower layer SSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MulticastSsm {
    pub distribution: IpAddr,
    pub source: IpAddr,
}

/// Multicast Transport Information (clause 8.2.207): the lower layer SSM allocated by the MB-UPF and the Common TEID of the MBS
/// session. Octet 5 is spare; then the C-TEID, the IP multicast distribution address and the IP source address, each address
/// preceded by an octet with a 2-bit address type and 6-bit address length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MulticastTransportInformation {
    pub common_teid: u32,
    pub ssm: MulticastSsm,
}

impl Ie for MulticastTransportInformation {
    const TYPE: u16 = 306;
    const NAME: &'static str = "Multicast Transport Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        r.skip(1)?;
        let common_teid = r.u32()?;
        let distribution = read_typed_addr(&mut r)?;
        let source = read_typed_addr(&mut r)?;
        Ok(MulticastTransportInformation {
            common_teid,
            ssm: MulticastSsm {
                distribution,
                source,
            },
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(0);
        w.put_u32(self.common_teid);
        write_typed_addr(w, self.ssm.distribution);
        write_typed_addr(w, self.ssm.source);
        Ok(())
    }
}

/// MBS Session Identifier (clause 8.2.206). Flags TMGI bit 1, SSMI bit 2, NIDI bit 3; fields: the TMGI (6 octets, octets 3 to 8 of the
/// TS 24.008 Figure 10.5.154), the source specific multicast address (as in the Multicast Transport Information) and the NID (11 hex
/// digits in 6 octets, the low nibble of the last octet 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MbsSessionIdentifier {
    pub tmgi: Option<[u8; 6]>,
    pub ssm: Option<MulticastSsm>,
    pub nid: Option<[u8; 6]>,
}

impl Ie for MbsSessionIdentifier {
    const TYPE: u16 = 305;
    const NAME: &'static str = "MBS Session Identifier";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let six = |r: &mut Reader<'_>| -> Result<[u8; 6], IeError> {
            let mut o = [0u8; 6];
            o.copy_from_slice(r.bytes(6)?);
            Ok(o)
        };
        let tmgi = if f & 1 != 0 { Some(six(&mut r)?) } else { None };
        let ssm = if f & 2 != 0 {
            Some(MulticastSsm {
                distribution: read_typed_addr(&mut r)?,
                source: read_typed_addr(&mut r)?,
            })
        } else {
            None
        };
        let nid = if f & 4 != 0 { Some(six(&mut r)?) } else { None };
        Ok(MbsSessionIdentifier { tmgi, ssm, nid })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.tmgi.is_some())
                | u8::from(self.ssm.is_some()) << 1
                | u8::from(self.nid.is_some()) << 2,
        );
        if let Some(t) = self.tmgi {
            w.put_bytes(&t);
        }
        if let Some(s) = self.ssm {
            write_typed_addr(w, s.distribution);
            write_typed_addr(w, s.source);
        }
        if let Some(n) = self.nid {
            w.put_bytes(&n);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.nid.is_some_and(|n| n[5] & 0x0f != 0) {
            return Err(IeError::invalid(
                "MBS Session Identifier",
                "bits 4 to 1 of the last NID octet shall be 0",
            ));
        }
        Ok(())
    }
}

bitmap_ie! {
    /// MBSN4mbReq-Flags (clause 8.2.208): flags of an N4mb request.
    MbsN4mbReqFlags, type 307, "MBSN4mbReq-Flags", min 1;
    /// Bit 1, Provide Lower Layer SSM: the MB-UPF allocates a lower layer SSM and a Common TEID.
    PLLSSM = (5, 1);
    /// Bit 2, Join MBS Session SSM: the MB-UPF joins the multicast tree towards the SSM address.
    JMBSSM = (5, 2);
    /// Bit 3, MBS Restoration Indication.
    MBS_RESTI = (5, 3);
}

bitmap_ie! {
    /// MBSN4Resp-Flags (clause 8.2.211): flags of an N4 MBS response.
    MbsN4RespFlags, type 312, "MBSN4Resp-Flags", min 1;
    /// Bit 1, New N19mb Downlink Tunnel.
    NN19DT = (5, 1);
    /// Bit 2, Joined N19mb Multicast Tree Indication.
    JMTI = (5, 2);
    /// Bit 3, N19mb Downlink Tunnel Removal.
    N19DTR = (5, 3);
}

int_ie! {
    /// MBS Unicast Parameters ID (clause 8.2.210).
    MbsUnicastParametersId, type 309, "MBS Unicast Parameters ID", u16
}

int_ie! {
    /// Area Session ID (clause 8.2.213).
    AreaSessionId, type 314, "Area Session ID", u16
}

bits_ie! {
    /// Media Transport Protocol (clause 8.2.233, Table 8.2.233-1): 4 bits; 0 unspecified, 1 RTP, 2 SRTP, 3 MOQT.
    MediaTransportProtocol, type 339, "Media Transport Protocol", mask 0x0f
}

impl MediaTransportProtocol {
    pub const UNSPECIFIED: Self = Self(0);
    pub const RTP: Self = Self(1);
    pub const SRTP: Self = Self(2);
    pub const MOQT: Self = Self(3);
}

int_ie! {
    /// RTP Header Extension Type (clause 8.2.234): 1 PDU Set Marking, 2 dynamically changing traffic characteristics, 3 Expedited
    /// Transfer Indication (TS 26.522).
    RtpHeaderExtensionType, type 342, "RTP Header Extension Type", u8
}

int_ie! {
    /// RTP Header Extension ID (clause 8.2.235): 1 to 255 (RFC 8285).
    RtpHeaderExtensionId, type 343, "RTP Header Extension ID", u8, range 1, 255
}

int_ie! {
    /// RTP Payload Type (clause 8.2.236).
    RtpPayloadType, type 344, "RTP Payload Type", u8
}

int_ie! {
    /// RTP Payload Format (clause 8.2.237): 1 H.264 (RFC 6184), 2 H.265 (RFC 7798).
    RtpPayloadFormat, type 345, "RTP Payload Format", u8
}

/// RTP Header Extension Additional Information (clause 8.2.241). Octet 5: FI bit 1, PSSAI bit 2, NPDSI bit 3; octet 6: Format in bits
/// 2 to 1 (1 = 1-byte, 2 = 2-byte format), PSSA bit 3, NPDS bit 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RtpHeaderExtensionAdditionalInformation {
    /// FI: the Format field is meaningful.
    pub format_indication: bool,
    /// PSSAI: the PSSA field is meaningful.
    pub pdu_set_size_active_indication: bool,
    /// NPDSI: the NPDS field is meaningful.
    pub number_of_pdus_indication: bool,
    pub format: u8,
    /// PSSA: the PDU Set size is in every RTP packet's header extension.
    pub pdu_set_size_active: bool,
    /// NPDS: the number of PDUs in the PDU Set is in every RTP packet's header extension.
    pub number_of_pdus_in_set: bool,
}

impl Ie for RtpHeaderExtensionAdditionalInformation {
    const TYPE: u16 = 349;
    const NAME: &'static str = "RTP Header Extension Additional Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let (a, b) = (r.u8()?, r.u8()?);
        Ok(RtpHeaderExtensionAdditionalInformation {
            format_indication: a & 1 != 0,
            pdu_set_size_active_indication: a & 2 != 0,
            number_of_pdus_indication: a & 4 != 0,
            format: b & 3,
            pdu_set_size_active: b & 4 != 0,
            number_of_pdus_in_set: b & 8 != 0,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.format_indication)
                | u8::from(self.pdu_set_size_active_indication) << 1
                | u8::from(self.number_of_pdus_indication) << 2,
        );
        w.put_u8(
            self.format & 3
                | u8::from(self.pdu_set_size_active) << 2
                | u8::from(self.number_of_pdus_in_set) << 3,
        );
        Ok(())
    }
}

bitmap_ie! {
    /// MoQ Control Information (clause 8.2.269).
    MoqControlInformation, type 385, "MoQ Control Information", min 1;
    /// Bit 1, MoQ Relay Enabled Indication.
    MQREI = (5, 1);
    /// Bit 2, MoQ Relay Address Indication: the CP function asks the UP function for a MoQ relay address.
    MQRAI = (5, 2);
}

bits_ie! {
    /// Media Related Information Transfer Info (clause 8.2.271, Table 8.2.271-1): the transferring method, 4 bits; 0 unspecified,
    /// 1 UDP option of the outer UDP datagram.
    MediaRelatedInformationTransferInfo, type 388, "Media Related Information Transfer Info", mask 0x0f
}

text_ie! {
    /// Metadata (clause 8.2.219): base64 text (TS 29.571 clause 5.5.2) of the metadata for traffic on a service function chain. Sending
    /// checks the text format.
    Metadata, type 322, "Metadata", check crate::util::check_base64
}

bytes_ie! {
    /// TL-Container (clause 8.2.230): an opaque Get or Set Request or Response of TS 29.585.
    TlContainer, type 336, "TL-Container"
}

text_ie! {
    /// URI (clause 8.2.244): an RFC 3986 URI as an octet string. Sending checks the characters (no spaces, controls or non-ASCII).
    Uri, type 352, "URI", check crate::util::check_uri
}

bytes_ie! {
    /// Binding Indication (clause 8.2.281): the `3gpp-Sbi-Binding` header value of TS 29.500 clause 5.2.3.2.6, without the header name.
    BindingIndication, type 402, "Binding Indication"
}

bitmap_ie! {
    /// Expedited Transfer Indication (clause 8.2.278): exactly one of TRUE and FALSE is set.
    ExpeditedTransferIndication, type 395, "Expedited Transfer Indication", min 1;
    @check |s| {
        crate::bitmap::fixed_octets("Expedited Transfer Indication", s.octets(), 1)?;
        if s.contains(ExpeditedTransferIndication::TRUE) == s.contains(ExpeditedTransferIndication::FALSE) {
            return Err(IeError::invalid("Expedited Transfer Indication", "exactly one of TRUE and FALSE shall be set"));
        }
        Ok(())
    }
    /// Bit 1, the indication is TRUE.
    TRUE = (5, 1);
    /// Bit 2, the indication is FALSE.
    FALSE = (5, 2);
}

bits_ie! {
    /// Remaining Data Reporting Indication (clause 8.2.277, Table 8.2.277-1): 4 bits; 0 discard the collected data, 1 send it to the
    /// consumer.
    RemainingDataReportingIndication, type 394, "Remaining Data Reporting Indication", mask 0x0f
}

bitmap_ie! {
    /// SMF Change Reason (clause 8.2.267): why the UP function moved the PFCP session to another SMF.
    SmfChangeReason, type 382, "SMF Change Reason", min 1;
    /// Bit 1, Move PFCP Session due to SMF not responding.
    MPSNR = (5, 1);
    /// Bit 2, Move PFCP Session due to SMF Failure.
    MPSSF = (5, 2);
    /// Bit 3, Move PFCP Session As Instructed.
    MPSAI = (5, 3);
}

/// SCONE Throughput Advice (clause 8.2.286): throughput advice in kbps for the Rate Signal of SCONE packets. Flags ULSI bit 1, DLSI bit 2;
/// fields: uplink then downlink, 32 bits each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SconeThroughputAdvice {
    pub uplink_kbps: Option<u32>,
    pub downlink_kbps: Option<u32>,
}

impl Ie for SconeThroughputAdvice {
    const TYPE: u16 = 408;
    const NAME: &'static str = "SCONE Throughput Advice";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let uplink_kbps = if f & 1 != 0 { Some(r.u32()?) } else { None };
        let downlink_kbps = if f & 2 != 0 { Some(r.u32()?) } else { None };
        Ok(SconeThroughputAdvice {
            uplink_kbps,
            downlink_kbps,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.uplink_kbps.is_some()) | u8::from(self.downlink_kbps.is_some()) << 1,
        );
        for v in [self.uplink_kbps, self.downlink_kbps].into_iter().flatten() {
            w.put_u32(v);
        }
        Ok(())
    }
}

/// UE Level Measurements Configuration (clause 8.2.245): the 5GC UE level measurement job (octet 5: 1 = 5GC UE level measurements
/// only, 2 = trace and 5GC UE level measurements; TS 32.422), a count and list of Measurement Type values (TS 28.558), and a 3-octet
/// time period in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UeLevelMeasurementsConfiguration {
    pub job_type: u8,
    pub measurement_types: Vec<u8>,
    /// Seconds, 24 bits.
    pub time_period_s: u32,
}

impl Ie for UeLevelMeasurementsConfiguration {
    const TYPE: u16 = 353;
    const NAME: &'static str = "UE Level Measurements Configuration";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let job_type = r.u8()?;
        let n = r.u8()?;
        let measurement_types = r.bytes(usize::from(n))?.to_vec();
        Ok(UeLevelMeasurementsConfiguration {
            job_type,
            measurement_types,
            time_period_s: r.u24()?,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.job_type);
        w.put_u8(u8::try_from(self.measurement_types.len()).map_err(|_| {
            IeError::invalid(
                "UE Level Measurements Configuration",
                "more than 255 measurement types",
            )
        })?);
        w.put_bytes(&self.measurement_types);
        w.put_u24(self.time_period_s);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.time_period_s > 0x00ff_ffff {
            Err(IeError::invalid(
                "UE Level Measurements Configuration",
                "the time period is 24 bits",
            ))
        } else {
            Ok(())
        }
    }
}
