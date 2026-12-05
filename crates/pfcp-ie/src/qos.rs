//! QoS enforcement, marking and rate IEs: Gate Status, MBR, GBR, QER Correlation ID, Transport Level Marking, Packet Rate (+ Status),
//! DL Flow Level Marking, RQI, Averaging Window, Paging Policy Indicator, QER Control Indications / Indications, PDU Set importance,
//! DSCP to PPI mapping.

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::{bits_ie, int_ie};
use crate::{Ie, IeError, NtpTimestamp, TosTrafficClass};

/// One direction of a [`GateStatus`] (Tables 8.2.7-1 and 8.2.7-2). The values 2 and 3 "shall not be sent; if received, shall be
/// interpreted as the value 1", i.e. closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gate {
    Open,
    Closed,
}

/// Gate Status (clause 8.2.7): whether the flow may be forwarded (open) or shall be discarded (closed) per direction. Octet 5: UL gate
/// in bits 4 and 3, DL gate in bits 2 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GateStatus {
    pub ul: Gate,
    pub dl: Gate,
}

impl GateStatus {
    pub const OPEN: GateStatus = GateStatus {
        ul: Gate::Open,
        dl: Gate::Open,
    };
    pub const CLOSED: GateStatus = GateStatus {
        ul: Gate::Closed,
        dl: Gate::Closed,
    };
}

impl Ie for GateStatus {
    const TYPE: u16 = 25;
    const NAME: &'static str = "Gate Status";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let b = Reader::new(data).u8()?;
        let g = |v: u8| if v == 0 { Gate::Open } else { Gate::Closed };
        Ok(GateStatus {
            ul: g(b >> 2 & 3),
            dl: g(b & 3),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let v = |g: Gate| u8::from(g == Gate::Closed);
        w.put_u8(v(self.ul) << 2 | v(self.dl));
        Ok(())
    }
}

fn read_u40(r: &mut Reader<'_>) -> Result<u64, IeError> {
    let b = r.bytes(5)?;
    Ok(b.iter().fold(0u64, |a, &x| a << 8 | u64::from(x)))
}

fn put_u40(w: &mut Writer, v: u64) {
    w.put_bytes(&v.to_be_bytes()[3..]);
}

macro_rules! bitrate_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            /// Uplink, in kilobits per second (1 kbps = 1000 bps), 40 bits.
            pub ul_kbps: u64,
            /// Downlink, in kilobits per second, 40 bits.
            pub dl_kbps: u64,
        }

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                let mut r = Reader::new(data);
                Ok($name { ul_kbps: read_u40(&mut r)?, dl_kbps: read_u40(&mut r)? })
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                put_u40(w, self.ul_kbps);
                put_u40(w, self.dl_kbps);
                Ok(())
            }

            fn validate(&self) -> Result<(), IeError> {
                if self.ul_kbps >= 1 << 40 || self.dl_kbps >= 1 << 40 {
                    return Err(IeError::invalid($label, "a rate is 40 bits (in kbps)"));
                }
                Ok(())
            }
        }
    };
}

bitrate_ie! {
    /// MBR (clause 8.2.8): the maximum bit rate allowed in each direction, as in TS 29.274: 5 octets each, kilobits per second,
    /// rounded up when converted from bits per second.
    Mbr, type 26, "MBR"
}

bitrate_ie! {
    /// GBR (clause 8.2.9): the guaranteed bit rate in each direction; same encoding as [`Mbr`].
    Gbr, type 27, "GBR"
}

int_ie! {
    /// QER Correlation ID (clause 8.2.10): a number the CP function uses to correlate QERs of different PFCP sessions (e.g. for
    /// APN-AMBR). It is not a rule ID.
    QerCorrelationId, type 28, "QER Correlation ID", u32
}

/// Transport Level Marking (clause 8.2.12): the DSCP for UL/DL transport level marking: the ToS/Traffic Class octet and its mask
/// (which shall be 0xFC). The original ECN bits are not changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportLevelMarking(pub TosTrafficClass);

impl Ie for TransportLevelMarking {
    const TYPE: u16 = 30;
    const NAME: &'static str = "Transport Level Marking";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        Ok(TransportLevelMarking(TosTrafficClass {
            value: r.u8()?,
            mask: r.u8()?,
        }))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0.value);
        w.put_u8(self.0.mask);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        // "the second octet shall contain the ToS/Traffic Class mask field, which shall be set to 0xFC"
        if self.0.mask != 0xfc {
            return Err(IeError::invalid(
                "Transport Level Marking",
                "the ToS/Traffic Class mask shall be 0xFC",
            ));
        }
        Ok(())
    }
}

/// A packet limit and the time unit it applies to, in [`PacketRate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RateLimit {
    /// 3 bits (Table 8.2.63.1): 0 = minute, 1 = 6 minutes, 2 = hour, 3 = day, 4 = week; other values are read as 0.
    pub time_unit: u8,
    pub max_packets: u16,
}

impl RateLimit {
    pub const MINUTE: u8 = 0;
    pub const SIX_MINUTES: u8 = 1;
    pub const HOUR: u8 = 2;
    pub const DAY: u8 = 3;
    pub const WEEK: u8 = 4;

    fn read(r: &mut Reader<'_>) -> Result<Self, IeError> {
        Ok(RateLimit {
            time_unit: r.u8()? & 7,
            max_packets: r.u16()?,
        })
    }

    fn write(&self, w: &mut Writer) {
        w.put_u8(self.time_unit & 7);
        w.put_u16(self.max_packets);
    }
}

/// Packet Rate (clause 8.2.63): packet rate limits for uplink and downlink, and the additional ones. Flags: ULPR bit 1, DLPR bit 2,
/// APRC bit 3. The additional limits can only exist for a direction that has a main limit; at least one direction shall be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PacketRate {
    pub uplink: Option<RateLimit>,
    pub downlink: Option<RateLimit>,
    pub additional_uplink: Option<RateLimit>,
    pub additional_downlink: Option<RateLimit>,
}

impl Ie for PacketRate {
    const TYPE: u16 = 94;
    const NAME: &'static str = "Packet Rate";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ul, dl, ap) = (f & 1 != 0, f & 2 != 0, f & 4 != 0);
        let uplink = if ul {
            Some(RateLimit::read(&mut r)?)
        } else {
            None
        };
        let downlink = if dl {
            Some(RateLimit::read(&mut r)?)
        } else {
            None
        };
        let additional_uplink = if ap && ul {
            Some(RateLimit::read(&mut r)?)
        } else {
            None
        };
        let additional_downlink = if ap && dl {
            Some(RateLimit::read(&mut r)?)
        } else {
            None
        };
        Ok(PacketRate {
            uplink,
            downlink,
            additional_uplink,
            additional_downlink,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let ap = self.additional_uplink.is_some() || self.additional_downlink.is_some();
        w.put_u8(
            u8::from(self.uplink.is_some())
                | u8::from(self.downlink.is_some()) << 1
                | u8::from(ap) << 2,
        );
        for l in [
            &self.uplink,
            &self.downlink,
            &self.additional_uplink,
            &self.additional_downlink,
        ]
        .into_iter()
        .flatten()
        {
            l.write(w);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.uplink.is_none() && self.downlink.is_none() {
            return Err(IeError::invalid(
                "Packet Rate",
                "at least one of ULPR and DLPR shall be set",
            ));
        }
        if (self.additional_uplink.is_some() && self.uplink.is_none())
            || (self.additional_downlink.is_some() && self.downlink.is_none())
        {
            return Err(IeError::invalid(
                "Packet Rate",
                "an additional limit needs the main limit of its direction",
            ));
        }
        Ok(())
    }
}

/// Packet Rate Status (clause 8.2.139): how many packets may still be sent within the validity time. Flags: UL bit 1, DL bit 2,
/// APR bit 3. The validity time (8 octets, a full NTP timestamp: seconds and fraction) is present if UL or DL is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PacketRateStatus {
    pub remaining_uplink: Option<u16>,
    pub remaining_additional_uplink: Option<u16>,
    pub remaining_downlink: Option<u16>,
    pub remaining_additional_downlink: Option<u16>,
    /// Rate Control Status Validity Time: the NTP 64-bit timestamp, integer part in the upper 32 bits.
    pub validity_time: Option<u64>,
}

impl PacketRateStatus {
    /// The validity time's seconds as an [`NtpTimestamp`].
    pub fn validity_seconds(&self) -> Option<NtpTimestamp> {
        self.validity_time.map(|t| NtpTimestamp((t >> 32) as u32))
    }
}

impl Ie for PacketRateStatus {
    const TYPE: u16 = 193;
    const NAME: &'static str = "Packet Rate Status";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ul, dl, apr) = (f & 1 != 0, f & 2 != 0, f & 4 != 0);
        let remaining_uplink = if ul { Some(r.u16()?) } else { None };
        let remaining_additional_uplink = if apr && ul { Some(r.u16()?) } else { None };
        let remaining_downlink = if dl { Some(r.u16()?) } else { None };
        let remaining_additional_downlink = if apr && dl { Some(r.u16()?) } else { None };
        let validity_time = if ul || dl { Some(r.u64()?) } else { None };
        Ok(PacketRateStatus {
            remaining_uplink,
            remaining_additional_uplink,
            remaining_downlink,
            remaining_additional_downlink,
            validity_time,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let apr = self.remaining_additional_uplink.is_some()
            || self.remaining_additional_downlink.is_some();
        w.put_u8(
            u8::from(self.remaining_uplink.is_some())
                | u8::from(self.remaining_downlink.is_some()) << 1
                | u8::from(apr) << 2,
        );
        for v in [
            self.remaining_uplink,
            self.remaining_additional_uplink,
            self.remaining_downlink,
            self.remaining_additional_downlink,
        ]
        .into_iter()
        .flatten()
        {
            w.put_u16(v);
        }
        if let Some(t) = self.validity_time {
            w.put_u64(t);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let any = self.remaining_uplink.is_some() || self.remaining_downlink.is_some();
        if (self.remaining_additional_uplink.is_some() && self.remaining_uplink.is_none())
            || (self.remaining_additional_downlink.is_some() && self.remaining_downlink.is_none())
        {
            return Err(IeError::invalid(
                "Packet Rate Status",
                "an additional count needs the main count of its direction",
            ));
        }
        if any != self.validity_time.is_some() {
            return Err(IeError::invalid(
                "Packet Rate Status",
                "the validity time is present exactly when UL or DL is",
            ));
        }
        Ok(())
    }
}

/// DL Flow Level Marking (clause 8.2.66): ToS/Traffic Class (TTC bit 1) and/or Service Class Indicator (SCI bit 2, two octets that are
/// octets 2 and 3 of the GTP-U Service Class Indicator extension header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DlFlowLevelMarking {
    pub tos_traffic_class: Option<TosTrafficClass>,
    pub service_class_indicator: Option<[u8; 2]>,
}

impl Ie for DlFlowLevelMarking {
    const TYPE: u16 = 97;
    const NAME: &'static str = "DL Flow Level Marking";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let tos_traffic_class = if f & 1 != 0 {
            Some(TosTrafficClass {
                value: r.u8()?,
                mask: r.u8()?,
            })
        } else {
            None
        };
        let service_class_indicator = if f & 2 != 0 {
            Some([r.u8()?, r.u8()?])
        } else {
            None
        };
        Ok(DlFlowLevelMarking {
            tos_traffic_class,
            service_class_indicator,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.tos_traffic_class.is_some())
                | u8::from(self.service_class_indicator.is_some()) << 1,
        );
        if let Some(t) = self.tos_traffic_class {
            w.put_u8(t.value);
            w.put_u8(t.mask);
        }
        if let Some(s) = self.service_class_indicator {
            w.put_bytes(&s);
        }
        Ok(())
    }
}

bitmap_ie! {
    /// RQI (clause 8.2.88): Reflective QoS Indicator; set = activate Reflective QoS for the UL, clear = deactivate.
    Rqi, type 123, "RQI", min 1;
    /// Bit 1: activate Reflective QoS.
    RQI = (5, 1);
}

int_ie! {
    /// Averaging Window (clause 8.2.115): the duration in milliseconds over which GFBR/MFBR or the Session-AMBR is calculated.
    AveragingWindow, type 157, "Averaging Window", u32
}

bits_ie! {
    /// Paging Policy Indicator (clause 8.2.116): 0 to 7 (TS 38.415 clause 5.5.3.7).
    PagingPolicyIndicator, type 158, "Paging Policy Indicator", mask 0x07
}

bitmap_ie! {
    /// QER Control Indications (clause 8.2.174).
    QerControlIndications, type 251, "QER Control Indications", min 1;
    /// Bit 1, Rate Control Status Reporting: report the rate control status when the PFCP session is released.
    RCSR = (5, 1);
}

bitmap_ie! {
    /// QER Indications (clause 8.2.216): marking and measurement behaviours of a QER (XR, MBS, SCONE).
    QerIndications, type 319, "QER Indications", min 1;
    /// Bit 1, Insert DL MBS QFI SN in the GTP-U PDU Session Container (MB-UPF).
    IQFISN = (5, 1);
    /// Bit 2, End Of Data Burst Marking Indication.
    EDBMI = (5, 2);
    /// Bit 3, ECN Marking for L4S.
    EML4S = (5, 3);
    /// Bit 4, PDU Set Marking.
    PDUSM = (5, 4);
    /// Bit 5, Data Burst Size Marking Indication.
    DBSMI = (5, 5);
    /// Bit 6, Time to Next Burst Marking Indication.
    TNBMI = (5, 6);
    /// Bit 7, SCONE Marking Indication.
    SCOMI = (5, 7);
}

bitmap_ie! {
    /// Transport Level Marking Indications (clause 8.2.280).
    TransportLevelMarkingIndications, type 398, "Transport Level Marking Indications", min 1;
    @check |s| { crate::bitmap::fixed_octets("Transport Level Marking Indications", s.octets(), 1) }
    /// Bit 1, Transport Level Marking based on the value of the Incoming Packets.
    TLMIP = (5, 1);
}

bitmap_ie! {
    /// PDU Set Importance (clause 8.2.268): which PDU Set importance values (PSI0 to PSI15; 1 is the highest importance, 15 the lowest)
    /// apply. PSI0 to PSI7 are bits 1 to 8 of octet 5, PSI8 to PSI15 bits 1 to 8 of octet 6. At least one bit shall be set.
    PduSetImportance, type 384, "PDU Set Importance", min 2;
    @check |s| {
        crate::bitmap::fixed_octets("PDU Set Importance", s.octets(), 2)?;
        if s.is_empty() {
            return Err(IeError::invalid("PDU Set Importance", "at least one bit shall be set"));
        }
        Ok(())
    }
    PSI0 = (5, 1);
    PSI1 = (5, 2);
    PSI2 = (5, 3);
    PSI3 = (5, 4);
    PSI4 = (5, 5);
    PSI5 = (5, 6);
    PSI6 = (5, 7);
    PSI7 = (5, 8);
    PSI8 = (6, 1);
    PSI9 = (6, 2);
    PSI10 = (6, 3);
    PSI11 = (6, 4);
    PSI12 = (6, 5);
    PSI13 = (6, 6);
    PSI14 = (6, 7);
    PSI15 = (6, 8);
}

bits_ie! {
    /// PDU Set Importance for N6-unmarked PDUs (clause 8.2.282): a PSI value 1 to 15 in the low 4 bits.
    PduSetImportanceN6Unmarked, type 403, "PDU Set Importance for N6-unmarked PDUs", mask 0x0f, range 1, 15
}

/// DSCP to PPI Mapping Information (clause 8.2.214): the DSCP values (each 6 bits, in octets 6 onward) that map to one Paging Policy
/// Indicator (octet 5, 3 bits).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DscpToPpiMappingInformation {
    pub ppi: u8,
    pub dscp_values: Vec<u8>,
}

impl Ie for DscpToPpiMappingInformation {
    const TYPE: u16 = 317;
    const NAME: &'static str = "DSCP to PPI Mapping Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let ppi = r.u8()? & 7;
        let dscp_values = r.rest().iter().map(|b| b & 0x3f).collect();
        Ok(DscpToPpiMappingInformation { ppi, dscp_values })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.ppi);
        w.put_bytes(&self.dscp_values);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ppi > 7 || self.dscp_values.iter().any(|&d| d > 63) {
            return Err(IeError::invalid(
                "DSCP to PPI Mapping Information",
                "PPI is 3 bits and a DSCP 6 bits",
            ));
        }
        // the IE has 2 fixed octets (Table 8.1.2-1): the PPI and at least one DSCP value that maps to it
        if self.dscp_values.is_empty() {
            return Err(IeError::invalid(
                "DSCP to PPI Mapping Information",
                "no DSCP value maps to the PPI",
            ));
        }
        Ok(())
    }
}

int_ie! {
    /// Node Level Rule ID (clause 8.2.284): 1 to 255.
    NodeLevelRuleId, type 406, "Node Level Rule ID", u8, range 1, 255
}

bits_ie! {
    /// Abnormal Traffic Pattern ID (clause 8.2.285): 6 bits. 0 malformed packets, 1 duplicate packets, 2 fragmented packets, 3 DDoS,
    /// 4 to 31 spare, 32 to 63 operator specific.
    AbnormalTrafficPatternId, type 407, "Abnormal Traffic Pattern ID", mask 0x3f
}

impl AbnormalTrafficPatternId {
    pub const MALFORMED_PACKETS: Self = Self(0);
    pub const DUPLICATE_PACKETS: Self = Self(1);
    pub const FRAGMENTED_PACKETS: Self = Self(2);
    pub const DDOS: Self = Self(3);
}

bitmap_ie! {
    /// Mitigation Actions (clause 8.2.283): what to do with traffic that matches an abnormal-traffic rule. At least one bit shall be set.
    MitigationActions, type 405, "Mitigation Actions", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Mitigation Actions", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Drop Traffic.
    DROP = (5, 1);
    /// Bit 2, Throttle Traffic (apply the provisioned bandwidth limitation).
    THRO = (5, 2);
    /// Bit 3, Inhibit Downlink Data Notification.
    IDDN = (5, 3);
}
