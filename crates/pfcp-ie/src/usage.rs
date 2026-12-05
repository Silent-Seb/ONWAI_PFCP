//! Usage reporting: thresholds and quotas, triggers, measurements, report type, PFD contents, flow information, trace information and
//! the other IEs of the URR and of usage reports (clauses 8.2.13 to 8.2.19, 8.2.21, 8.2.39 to 8.2.55 and following).

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::{bytes_ie, int_ie, ntp_ie, text_ie};
use crate::{Fqdn, Ie, IeError};

/// The three volume fields of the Volume Threshold, Subsequent Volume Threshold, Volume Quota and Subsequent Volume Quota IEs: flags
/// TOVOL bit 1, ULVOL bit 2, DLVOL bit 3, then total, uplink and downlink as 64-bit octet counts. At least one shall be present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VolumeValues {
    pub total: Option<u64>,
    pub uplink: Option<u64>,
    pub downlink: Option<u64>,
}

impl VolumeValues {
    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let total = if f & 1 != 0 { Some(r.u64()?) } else { None };
        let uplink = if f & 2 != 0 { Some(r.u64()?) } else { None };
        let downlink = if f & 4 != 0 { Some(r.u64()?) } else { None };
        Ok(VolumeValues {
            total,
            uplink,
            downlink,
        })
    }

    fn encode(&self, w: &mut Writer) {
        w.put_u8(
            u8::from(self.total.is_some())
                | u8::from(self.uplink.is_some()) << 1
                | u8::from(self.downlink.is_some()) << 2,
        );
        for v in [self.total, self.uplink, self.downlink]
            .into_iter()
            .flatten()
        {
            w.put_u64(v);
        }
    }

    fn check(&self, ie: &'static str) -> Result<(), IeError> {
        if self.total.is_none() && self.uplink.is_none() && self.downlink.is_none() {
            return Err(IeError::invalid(
                ie,
                "at least one of TOVOL, ULVOL and DLVOL shall be set",
            ));
        }
        Ok(())
    }
}

macro_rules! volume_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub VolumeValues);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(VolumeValues::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w);
                Ok(())
            }

            fn validate(&self) -> Result<(), IeError> {
                self.0.check($label)
            }
        }
    };
}

volume_ie! {
    /// Volume Threshold (clause 8.2.13): the traffic volume thresholds (octets) to monitor.
    VolumeThreshold, type 31, "Volume Threshold"
}

volume_ie! {
    /// Subsequent Volume Threshold (clause 8.2.16): the volume thresholds that apply after the Monitoring Time.
    SubsequentVolumeThreshold, type 34, "Subsequent Volume Threshold"
}

volume_ie! {
    /// Volume Quota (clause 8.2.50): the volume quota (octets) to monitor.
    VolumeQuota, type 73, "Volume Quota"
}

volume_ie! {
    /// Subsequent Volume Quota (clause 8.2.86): the volume quota that applies after the Monitoring Time.
    SubsequentVolumeQuota, type 121, "Subsequent Volume Quota"
}

int_ie! {
    /// Time Threshold (clause 8.2.14): the traffic duration threshold in seconds.
    TimeThreshold, type 32, "Time Threshold", u32
}

int_ie! {
    /// Subsequent Time Threshold (clause 8.2.17): the duration threshold in seconds after the Monitoring Time.
    SubsequentTimeThreshold, type 35, "Subsequent Time Threshold", u32
}

int_ie! {
    /// Inactivity Detection Time (clause 8.2.18): the inactivity period in seconds to monitor.
    InactivityDetectionTime, type 36, "Inactivity Detection Time", u32
}

int_ie! {
    /// Measurement Period (clause 8.2.42): the period in seconds for periodic usage or QoS monitoring reports (or for detecting a QoS
    /// monitoring measurement failure).
    MeasurementPeriod, type 64, "Measurement Period", u32
}

int_ie! {
    /// Duration Measurement (clause 8.2.45): the used time in seconds.
    DurationMeasurement, type 67, "Duration Measurement", u32
}

int_ie! {
    /// Quota Holding Time (clause 8.2.48): the quota holding time in seconds.
    QuotaHoldingTime, type 71, "Quota Holding Time", u32
}

int_ie! {
    /// Time Quota (clause 8.2.51): the time quota in seconds.
    TimeQuota, type 74, "Time Quota", u32
}

int_ie! {
    /// Subsequent Time Quota (clause 8.2.87): the time quota in seconds that applies after the Monitoring Time.
    SubsequentTimeQuota, type 122, "Subsequent Time Quota", u32
}

int_ie! {
    /// Linked URR ID (clause 8.2.55): the URR ID of a linked URR.
    LinkedUrrId, type 82, "Linked URR ID", u32
}

int_ie! {
    /// Aggregated URR ID (clause 8.2.85): a URR ID that belongs to an aggregate.
    AggregatedUrrId, type 120, "Aggregated URR ID", u32
}

int_ie! {
    /// UR-SEQN (clause 8.2.71): the Usage Report Sequence Number, which orders the usage reports of one URR.
    UrSeqn, type 104, "UR-SEQN", u32
}

int_ie! {
    /// User Plane Inactivity Timer (clause 8.2.83): the inactivity period in seconds; 0 stops user plane inactivity detection.
    UserPlaneInactivityTimer, type 117, "User Plane Inactivity Timer", u32
}

int_ie! {
    /// Query URR Reference (clause 8.2.90): the reference of a query request for URRs.
    QueryUrrReference, type 125, "Query URR Reference", u32
}

int_ie! {
    /// Event Quota (clause 8.2.112): the number of events allowed.
    EventQuota, type 148, "Event Quota", u32
}

int_ie! {
    /// Event Threshold (clause 8.2.113): the number of events after which a report is generated.
    EventThreshold, type 149, "Event Threshold", u32
}

int_ie! {
    /// Subsequent Event Quota (clause 8.2.106).
    SubsequentEventQuota, type 150, "Subsequent Event Quota", u32
}

int_ie! {
    /// Subsequent Event Threshold (clause 8.2.107).
    SubsequentEventThreshold, type 151, "Subsequent Event Threshold", u32
}

int_ie! {
    /// Quota Validity Time (clause 8.2.132): the quota validity time in seconds.
    QuotaValidityTime, type 181, "Quota Validity Time", u32
}

int_ie! {
    /// Number of Reports (clause 8.2.133): an Unsigned16 that excludes the first value 0.
    NumberOfReports, type 182, "Number of Reports", u16
}

int_ie! {
    /// Validity Timer (clause 8.2.184): a time interval in seconds.
    ValidityTimer, type 269, "Validity Timer", u16
}

ntp_ie! {
    /// Monitoring Time (clause 8.2.15): when the UP function reapplies the thresholds, as NTP seconds.
    MonitoringTime, type 33, "Monitoring Time"
}

ntp_ie! {
    /// Time of First Packet (clause 8.2.46): the time stamp of the first IP packet of a usage report.
    TimeOfFirstPacket, type 69, "Time of First Packet"
}

ntp_ie! {
    /// Time of Last Packet (clause 8.2.47): the time stamp of the last IP packet of a usage report.
    TimeOfLastPacket, type 70, "Time of Last Packet"
}

ntp_ie! {
    /// Start Time (clause 8.2.52): when the UP function started collecting charging information.
    StartTime, type 75, "Start Time"
}

ntp_ie! {
    /// End Time (clause 8.2.53): when the UP function stopped collecting charging information.
    EndTime, type 76, "End Time"
}

bitmap_ie! {
    /// Reporting Triggers (clause 8.2.19): the events that make the UP function send a usage report. At least one bit shall be set.
    ReportingTriggers, type 37, "Reporting Triggers", min 2;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Reporting Triggers", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// 5/1 Periodic Reporting.
    PERIO = (5, 1);
    /// 5/2 Volume Threshold.
    VOLTH = (5, 2);
    /// 5/3 Time Threshold.
    TIMTH = (5, 3);
    /// 5/4 Quota Holding Time.
    QUHTI = (5, 4);
    /// 5/5 Start of Traffic.
    START = (5, 5);
    /// 5/6 Stop of Traffic.
    STOPT = (5, 6);
    /// 5/7 Dropped DL Traffic Threshold.
    DROTH = (5, 7);
    /// 5/8 Linked Usage Reporting.
    LIUSA = (5, 8);
    /// 6/1 Volume Quota.
    VOLQU = (6, 1);
    /// 6/2 Time Quota.
    TIMQU = (6, 2);
    /// 6/3 Envelope Closure.
    ENVCL = (6, 3);
    /// 6/4 MAC Addresses Reporting.
    MACAR = (6, 4);
    /// 6/5 Event Threshold.
    EVETH = (6, 5);
    /// 6/6 Event Quota.
    EVEQU = (6, 6);
    /// 6/7 IP Multicast Join/Leave.
    IPMJL = (6, 7);
    /// 6/8 Quota Validity Time.
    QUVTI = (6, 8);
    /// 7/1 REport the End Marker Reception.
    REEMR = (7, 1);
    /// 7/2 User Plane Inactivity Timer.
    UPINT = (7, 2);
}

bitmap_ie! {
    /// Usage Report Trigger (clause 8.2.41): why a usage report was generated. At least one bit shall be set.
    UsageReportTrigger, type 63, "Usage Report Trigger", min 2;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Usage Report Trigger", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// 5/1 Periodic Reporting.
    PERIO = (5, 1);
    /// 5/2 Volume Threshold.
    VOLTH = (5, 2);
    /// 5/3 Time Threshold.
    TIMTH = (5, 3);
    /// 5/4 Quota Holding Time.
    QUHTI = (5, 4);
    /// 5/5 Start of Traffic.
    START = (5, 5);
    /// 5/6 Stop of Traffic.
    STOPT = (5, 6);
    /// 5/7 Dropped DL Traffic Threshold.
    DROTH = (5, 7);
    /// 5/8 Immediate Report.
    IMMER = (5, 8);
    /// 6/1 Volume Quota.
    VOLQU = (6, 1);
    /// 6/2 Time Quota.
    TIMQU = (6, 2);
    /// 6/3 Linked Usage Reporting.
    LIUSA = (6, 3);
    /// 6/4 Termination Report.
    TERMR = (6, 4);
    /// 6/5 Monitoring Time.
    MONIT = (6, 5);
    /// 6/6 Envelope Closure.
    ENVCL = (6, 6);
    /// 6/7 MAC Addresses Reporting.
    MACAR = (6, 7);
    /// 6/8 Event Threshold.
    EVETH = (6, 8);
    /// 7/1 Event Quota.
    EVEQU = (7, 1);
    /// 7/2 Termination By UP function Report.
    TEBUR = (7, 2);
    /// 7/3 IP Multicast Join/Leave.
    IPMJL = (7, 3);
    /// 7/4 Quota Validity Time.
    QUVTI = (7, 4);
    /// 7/5 End Marker Reception REport.
    EMRRE = (7, 5);
    /// 7/6 User Plane Inactivity Timer.
    UPINT = (7, 6);
}

bitmap_ie! {
    /// Report Type (clause 8.2.21): the type of a PFCP Session Report Request. At least one bit shall be set.
    ReportType, type 39, "Report Type", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Report Type", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Downlink Data Report.
    DLDR = (5, 1);
    /// Bit 2, Usage Report.
    USAR = (5, 2);
    /// Bit 3, Error Indication Report.
    ERIR = (5, 3);
    /// Bit 4, User Plane Inactivity Report.
    UPIR = (5, 4);
    /// Bit 5, TSC Management Information Report.
    TMIR = (5, 5);
    /// Bit 6, Session Report.
    SESR = (5, 6);
    /// Bit 7, UP Initiated Session Request.
    UISR = (5, 7);
}

bitmap_ie! {
    /// Measurement Method (clause 8.2.40): how usage is measured. At least one bit shall be set.
    MeasurementMethod, type 62, "Measurement Method", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Measurement Method", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Duration.
    DURAT = (5, 1);
    /// Bit 2, Volume.
    VOLUM = (5, 2);
    /// Bit 3, Event.
    EVENT = (5, 3);
}

bitmap_ie! {
    /// Measurement Information (clause 8.2.68): how a URR measures.
    MeasurementInformation, type 100, "Measurement Information", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Measurement Information", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Measurement Before QoS Enforcement.
    MBQE = (5, 1);
    /// Bit 2, Inactive Measurement: the measurement is paused.
    INAM = (5, 2);
    /// Bit 3, Reduced Application Detection Information.
    RADI = (5, 3);
    /// Bit 4, Immediate Start Time Metering.
    ISTM = (5, 4);
    /// Bit 5, Measurement of Number of Packets.
    MNOP = (5, 5);
    /// Bit 6, Send Start Pause of Charging.
    SSPOC = (5, 6);
    /// Bit 7, Applicable for Start of Pause of Charging.
    ASPOC = (5, 7);
    /// Bit 8, Control of Inactive Measurement.
    CIAM = (5, 8);
}

bitmap_ie! {
    /// Usage Information (clause 8.2.59): additional information about a usage report.
    UsageInformation, type 90, "Usage Information", min 1;
    /// Bit 1, usage before a monitoring time.
    BEF = (5, 1);
    /// Bit 2, usage after a monitoring time.
    AFT = (5, 2);
    /// Bit 3, usage after QoS enforcement.
    UAE = (5, 3);
    /// Bit 4, usage before QoS enforcement.
    UBE = (5, 4);
}

bitmap_ie! {
    /// Reporting Flags (clause 8.2.204).
    ReportingFlags, type 298, "Reporting Flags", min 1;
    /// Bit 1, Duplicated notification: also report the event notifications over N4.
    DUPL = (5, 1);
}

/// Volume Measurement (clause 8.2.44): measured volumes and packet counts. Flags TOVOL bit 1, ULVOL bit 2, DLVOL bit 3, TONOP bit 4,
/// ULNOP bit 5, DLNOP bit 6; fields in that order, each 64 bits. At least one shall be present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VolumeMeasurement {
    pub total_volume: Option<u64>,
    pub uplink_volume: Option<u64>,
    pub downlink_volume: Option<u64>,
    pub total_packets: Option<u64>,
    pub uplink_packets: Option<u64>,
    pub downlink_packets: Option<u64>,
}

impl VolumeMeasurement {
    fn fields(&self) -> [Option<u64>; 6] {
        [
            self.total_volume,
            self.uplink_volume,
            self.downlink_volume,
            self.total_packets,
            self.uplink_packets,
            self.downlink_packets,
        ]
    }
}

impl Ie for VolumeMeasurement {
    const TYPE: u16 = 66;
    const NAME: &'static str = "Volume Measurement";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let mut v = [None; 6];
        for (i, slot) in v.iter_mut().enumerate() {
            if f & (1 << i) != 0 {
                *slot = Some(r.u64()?);
            }
        }
        let [
            total_volume,
            uplink_volume,
            downlink_volume,
            total_packets,
            uplink_packets,
            downlink_packets,
        ] = v;
        Ok(VolumeMeasurement {
            total_volume,
            uplink_volume,
            downlink_volume,
            total_packets,
            uplink_packets,
            downlink_packets,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let mut f = 0u8;
        for (i, v) in self.fields().iter().enumerate() {
            f |= u8::from(v.is_some()) << i;
        }
        w.put_u8(f);
        for v in self.fields().into_iter().flatten() {
            w.put_u64(v);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.fields().iter().all(Option::is_none) {
            return Err(IeError::invalid(
                "Volume Measurement",
                "at least one bit shall be set",
            ));
        }
        Ok(())
    }
}

/// Dropped DL Traffic Threshold (clause 8.2.49): the dropped downlink traffic that triggers a report, in packets (DLPA bit 1) and/or
/// bytes (DLBY bit 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DroppedDlTrafficThreshold {
    pub downlink_packets: Option<u64>,
    pub downlink_bytes: Option<u64>,
}

impl Ie for DroppedDlTrafficThreshold {
    const TYPE: u16 = 72;
    const NAME: &'static str = "Dropped DL Traffic Threshold";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let downlink_packets = if f & 1 != 0 { Some(r.u64()?) } else { None };
        let downlink_bytes = if f & 2 != 0 { Some(r.u64()?) } else { None };
        Ok(DroppedDlTrafficThreshold {
            downlink_packets,
            downlink_bytes,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.downlink_packets.is_some())
                | u8::from(self.downlink_bytes.is_some()) << 1,
        );
        for v in [self.downlink_packets, self.downlink_bytes]
            .into_iter()
            .flatten()
        {
            w.put_u64(v);
        }
        Ok(())
    }
}

/// Time Quota Mechanism (clause 8.2.81): how a time quota is measured. Octet 5 holds the Base Time Interval Type in bits 2 to 1
/// (0 = CTP, 1 = DTP), then the Base Time Interval as an Unsigned32 (TS 32.299 clause 7.2.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimeQuotaMechanism {
    pub base_time_interval_type: u8,
    pub base_time_interval: u32,
}

impl TimeQuotaMechanism {
    pub const CTP: u8 = 0;
    pub const DTP: u8 = 1;
}

impl Ie for TimeQuotaMechanism {
    const TYPE: u16 = 115;
    const NAME: &'static str = "Time Quota Mechanism";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        Ok(TimeQuotaMechanism {
            base_time_interval_type: r.u8()? & 3,
            base_time_interval: r.u32()?,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.base_time_interval_type);
        w.put_u32(self.base_time_interval);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.base_time_interval_type > 3 {
            Err(IeError::invalid(
                "Time Quota Mechanism",
                "the type is 2 bits",
            ))
        } else {
            Ok(())
        }
    }
}

/// Multiplier (clause 8.2.84): a credit-control Multiplier, Value-Digits (signed 64-bit) and Exponent (signed 32-bit) as in the
/// Value-Digits and Exponent AVPs (TS 32.299), so the value is `value_digits * 10^exponent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Multiplier {
    pub value_digits: i64,
    pub exponent: i32,
}

impl Ie for Multiplier {
    const TYPE: u16 = 119;
    const NAME: &'static str = "Multiplier";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        Ok(Multiplier {
            value_digits: r.u64()? as i64,
            exponent: r.u32()? as i32,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u64(self.value_digits as u64);
        w.put_u32(self.exponent as u32);
        Ok(())
    }
}

/// Additional Usage Reports Information (clause 8.2.91): either "more usage reports will follow" (AURI = bit 8 of octet 5) or the
/// total number of additional usage reports to be sent, 15 bits (bits 7 to 1 of octet 5 and octet 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdditionalUsageReportsInformation {
    /// AURI = 1; the number is 0 and ignored.
    MoreWillFollow,
    /// AURI = 0.
    Total(u16),
}

impl Ie for AdditionalUsageReportsInformation {
    const TYPE: u16 = 126;
    const NAME: &'static str = "Additional Usage Reports Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let b = r.u16()?;
        Ok(if b & 0x8000 != 0 {
            AdditionalUsageReportsInformation::MoreWillFollow
        } else {
            AdditionalUsageReportsInformation::Total(b)
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match *self {
            AdditionalUsageReportsInformation::MoreWillFollow => w.put_u16(0x8000),
            AdditionalUsageReportsInformation::Total(n) => w.put_u16(n),
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        match *self {
            AdditionalUsageReportsInformation::Total(n) if n > 0x7fff => Err(IeError::invalid(
                "Additional Usage Reports Information",
                "the number is 15 bits",
            )),
            _ => Ok(()),
        }
    }
}

/// Flow direction in a [`FlowInformation`] (Table 8.2.61-1); values 4 to 7 are read as 0 (unspecified).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowDirection(pub u8);

impl FlowDirection {
    pub const UNSPECIFIED: Self = Self(0);
    pub const DOWNLINK: Self = Self(1);
    pub const UPLINK: Self = Self(2);
    pub const BIDIRECTIONAL: Self = Self(3);
}

/// Flow Information (clause 8.2.61): a flow direction (3 bits) and a flow description (TS 29.212 clause 5.4.2) with a 2-octet length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowInformation {
    pub direction: FlowDirection,
    pub flow_description: Vec<u8>,
}

impl Ie for FlowInformation {
    const TYPE: u16 = 92;
    const NAME: &'static str = "Flow Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let d = r.u8()? & 7;
        let n = usize::from(r.u16()?);
        Ok(FlowInformation {
            direction: FlowDirection(if d > 3 { 0 } else { d }),
            flow_description: r.bytes(n)?.to_vec(),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.direction.0);
        w.put_u16(
            u16::try_from(self.flow_description.len())
                .map_err(|_| IeError::invalid("Flow Information", "description too long"))?,
        );
        w.put_bytes(&self.flow_description);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.direction.0 > 3 {
            Err(IeError::invalid(
                "Flow Information",
                "Flow Direction 4 to 7 shall not be sent",
            ))
        } else {
            Ok(())
        }
    }
}

/// PFD Contents (clause 8.2.39): the description of one PFD. Flags: FD bit 1, URL bit 2, DN bit 3, CP bit 4, DNP bit 5, AFD bit 6,
/// AURL bit 7, ADNP bit 8; octet 6 is spare. Every field has a 2-octet length. The additional flow descriptions, URLs and
/// domain-name/protocol pairs are lists inside one field: an outer length, then entries that each carry their own length.
/// A flag whose list is empty is written as clear.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PfdContents {
    pub flow_description: Option<Vec<u8>>,
    pub url: Option<Vec<u8>>,
    pub domain_name: Option<Vec<u8>>,
    pub custom_pfd_content: Option<Vec<u8>>,
    pub domain_name_protocol: Option<Vec<u8>>,
    pub additional_flow_descriptions: Vec<Vec<u8>>,
    pub additional_urls: Vec<Vec<u8>>,
    /// `(domain name, domain name protocol)` pairs.
    pub additional_domain_names: Vec<(Vec<u8>, Vec<u8>)>,
}

fn read_lv(r: &mut Reader<'_>) -> Result<Vec<u8>, IeError> {
    let n = usize::from(r.u16()?);
    Ok(r.bytes(n)?.to_vec())
}

fn write_lv(w: &mut Writer, v: &[u8]) -> Result<(), IeError> {
    w.put_u16(
        u16::try_from(v.len())
            .map_err(|_| IeError::invalid("PFD Contents", "a field is longer than 65535 octets"))?,
    );
    w.put_bytes(v);
    Ok(())
}

impl Ie for PfdContents {
    const TYPE: u16 = 61;
    const NAME: &'static str = "PFD contents";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        r.skip(1)?;
        let bit = |n: u8| f & (1 << n) != 0;
        let mut p = PfdContents::default();
        if bit(0) {
            p.flow_description = Some(read_lv(&mut r)?);
        }
        if bit(1) {
            p.url = Some(read_lv(&mut r)?);
        }
        if bit(2) {
            p.domain_name = Some(read_lv(&mut r)?);
        }
        if bit(3) {
            p.custom_pfd_content = Some(read_lv(&mut r)?);
        }
        if bit(4) {
            p.domain_name_protocol = Some(read_lv(&mut r)?);
        }
        if bit(5) {
            let n = usize::from(r.u16()?);
            let mut sub = r.sub(n)?;
            while !sub.is_empty() {
                p.additional_flow_descriptions.push(read_lv(&mut sub)?);
            }
        }
        if bit(6) {
            let n = usize::from(r.u16()?);
            let mut sub = r.sub(n)?;
            while !sub.is_empty() {
                p.additional_urls.push(read_lv(&mut sub)?);
            }
        }
        if bit(7) {
            let n = usize::from(r.u16()?);
            let mut sub = r.sub(n)?;
            while !sub.is_empty() {
                let name = read_lv(&mut sub)?;
                let proto = read_lv(&mut sub)?;
                p.additional_domain_names.push((name, proto));
            }
        }
        Ok(p)
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.flow_description.is_some())
                | u8::from(self.url.is_some()) << 1
                | u8::from(self.domain_name.is_some()) << 2
                | u8::from(self.custom_pfd_content.is_some()) << 3
                | u8::from(self.domain_name_protocol.is_some()) << 4
                | u8::from(!self.additional_flow_descriptions.is_empty()) << 5
                | u8::from(!self.additional_urls.is_empty()) << 6
                | u8::from(!self.additional_domain_names.is_empty()) << 7,
        );
        w.put_u8(0);
        for f in [
            &self.flow_description,
            &self.url,
            &self.domain_name,
            &self.custom_pfd_content,
            &self.domain_name_protocol,
        ]
        .into_iter()
        .flatten()
        {
            write_lv(w, f)?;
        }
        let list = |w: &mut Writer, items: &[&[u8]]| -> Result<(), IeError> {
            let mut inner = Writer::new();
            for i in items {
                write_lv(&mut inner, i)?;
            }
            write_lv(w, inner.as_slice())
        };
        if !self.additional_flow_descriptions.is_empty() {
            let items: Vec<&[u8]> = self
                .additional_flow_descriptions
                .iter()
                .map(Vec::as_slice)
                .collect();
            list(w, &items)?;
        }
        if !self.additional_urls.is_empty() {
            let items: Vec<&[u8]> = self.additional_urls.iter().map(Vec::as_slice).collect();
            list(w, &items)?;
        }
        if !self.additional_domain_names.is_empty() {
            let items: Vec<&[u8]> = self
                .additional_domain_names
                .iter()
                .flat_map(|(n, p)| [n.as_slice(), p.as_slice()])
                .collect();
            list(w, &items)?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        // Bit 5, DNP: "if this bit is set to 1, the Length of Domain Name and the Domain Name fields shall also be present"
        if self.domain_name_protocol.is_some() && self.domain_name.is_none() {
            return Err(IeError::invalid(
                "PFD Contents",
                "the Domain Name Protocol needs the Domain Name",
            ));
        }
        Ok(())
    }
}

/// A PLMN as the three octets of the Trace Information (clause 8.2.108): MCC digit 2 | MCC digit 1, MNC digit 3 | MCC digit 3,
/// MNC digit 2 | MNC digit 1 (digit 3 of a two-digit MNC is 0xF).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Plmn(pub [u8; 3]);

impl Plmn {
    /// From text such as `"001"` and `"01"` (a 2- or 3-digit MNC).
    pub fn new(mcc: &str, mnc: &str) -> Result<Plmn, IeError> {
        let d = |s: &str| {
            s.bytes()
                .map(|b| {
                    if b.is_ascii_digit() {
                        Ok(b - b'0')
                    } else {
                        Err(IeError::invalid("PLMN", "not a digit"))
                    }
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let (mcc, mnc) = (d(mcc)?, d(mnc)?);
        if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
            return Err(IeError::invalid(
                "PLMN",
                "the MCC has 3 digits and the MNC 2 or 3",
            ));
        }
        let mnc3 = if mnc.len() == 3 { mnc[2] } else { 0xf };
        Ok(Plmn([
            mcc[1] << 4 | mcc[0],
            mnc3 << 4 | mcc[2],
            mnc[1] << 4 | mnc[0],
        ]))
    }

    pub fn mcc(&self) -> String {
        let b = self.0;
        format!("{}{}{}", b[0] & 0xf, b[0] >> 4, b[1] & 0xf)
    }

    pub fn mnc(&self) -> String {
        let b = self.0;
        let third = b[1] >> 4;
        if third == 0xf {
            format!("{}{}", b[2] & 0xf, b[2] >> 4)
        } else {
            format!("{}{}{}", b[2] & 0xf, b[2] >> 4, third)
        }
    }
}

/// Trace Information (clause 8.2.108): trace control and configuration. Octets 5 to 10 are the Trace Reference of TS 32.422 clause 5.6
/// (PLMN and 3-octet Trace ID); then the triggering events, the session trace depth, the list of interfaces and the IP address of the
/// trace collection entity, each variable field with a 1-octet length. The contents of the fields are those of TS 32.422 and are kept
/// as octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TraceInformation {
    pub plmn: Plmn,
    pub trace_id: [u8; 3],
    pub triggering_events: Vec<u8>,
    pub session_trace_depth: u8,
    pub list_of_interfaces: Vec<u8>,
    pub collection_entity_address: Vec<u8>,
}

impl Ie for TraceInformation {
    const TYPE: u16 = 152;
    const NAME: &'static str = "Trace Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let mut plmn = [0u8; 3];
        plmn.copy_from_slice(r.bytes(3)?);
        let mut trace_id = [0u8; 3];
        trace_id.copy_from_slice(r.bytes(3)?);
        let lv = |r: &mut Reader<'_>| -> Result<Vec<u8>, IeError> {
            let n = usize::from(r.u8()?);
            Ok(r.bytes(n)?.to_vec())
        };
        let triggering_events = lv(&mut r)?;
        let session_trace_depth = r.u8()?;
        let list_of_interfaces = lv(&mut r)?;
        let collection_entity_address = lv(&mut r)?;
        Ok(TraceInformation {
            plmn: Plmn(plmn),
            trace_id,
            triggering_events,
            session_trace_depth,
            list_of_interfaces,
            collection_entity_address,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let lv = |w: &mut Writer, v: &[u8]| -> Result<(), IeError> {
            w.put_u8(u8::try_from(v.len()).map_err(|_| {
                IeError::invalid("Trace Information", "a field is longer than 255 octets")
            })?);
            w.put_bytes(v);
            Ok(())
        };
        w.put_bytes(&self.plmn.0);
        w.put_bytes(&self.trace_id);
        lv(w, &self.triggering_events)?;
        w.put_u8(self.session_trace_depth);
        lv(w, &self.list_of_interfaces)?;
        lv(w, &self.collection_entity_address)
    }

    fn validate(&self) -> Result<(), IeError> {
        // MCC and MNC "as in TS 24.008 clause 10.5.1.4": digits 0 to 9; only the third MNC digit may be the filler 1111 (a 2-digit MNC)
        let b = self.plmn.0;
        let digits = [b[0] & 0xf, b[0] >> 4, b[1] & 0xf, b[2] & 0xf, b[2] >> 4];
        if digits.iter().any(|&d| d > 9) || (b[1] >> 4 > 9 && b[1] >> 4 != 0xf) {
            return Err(IeError::invalid(
                "Trace Information",
                "the MCC and MNC are decimal digits (the third MNC digit may be the filler 1111)",
            ));
        }
        Ok(())
    }
}

/// APN/DNN (clause 8.2.117): the full APN or DNN, Network Identifier and Operator Identifier, in DNS label form (TS 23.003 clause 9.1;
/// the NOTE says it is not a dotted string).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ApnDnn(pub Vec<u8>);

impl ApnDnn {
    pub fn from_dotted(name: &str) -> Result<Self, IeError> {
        Ok(ApnDnn(Fqdn::from_dotted(name)?.as_wire().to_vec()))
    }

    /// The dotted form, `None` if the value is not in label form.
    pub fn to_dotted(&self) -> Option<String> {
        Fqdn::from_wire(&self.0).ok().map(|f| f.to_dotted())
    }
}

impl core::fmt::Debug for ApnDnn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.to_dotted() {
            Some(d) => write!(f, "ApnDnn({d})"),
            None => write!(f, "ApnDnn({:02x?})", self.0),
        }
    }
}

impl Ie for ApnDnn {
    const TYPE: u16 = 159;
    const NAME: &'static str = "APN/DNN";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(ApnDnn(data.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.0);
        Ok(())
    }

    /// "The encoding the APN/DNN field follows TS 23.003 clause 9.1": a sequence of labels, each with its length octet.
    fn validate(&self) -> Result<(), IeError> {
        Fqdn::from_wire(&self.0).map(|_| ()).map_err(|_| {
            IeError::invalid("APN/DNN", "not in the label form of TS 23.003 clause 9.1")
        })
    }
}

text_ie! {
    /// Event Notification URI (clause 8.2.202): an RFC 3986 URI as an octet string, where the UPF sends event notifications. Sending
    /// checks the characters (no spaces, controls or non-ASCII).
    EventNotificationUri, type 296, "Event Notification URI", check crate::util::check_uri
}

bytes_ie! {
    /// Notification Correlation ID (clause 8.2.203): the correlation ID to include in UPF event notifications.
    NotificationCorrelationId, type 297, "Notification Correlation ID"
}
