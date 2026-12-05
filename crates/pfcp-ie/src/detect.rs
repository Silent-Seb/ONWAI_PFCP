//! Packet detection: the IEs of a PDR's PDI and of its Outer Header Removal: Source Interface, SDF Filter, Application ID, Precedence,
//! UE IP Address, Outer Header Removal, QFI, Traffic Endpoint ID, PDN Type, predefined rules, activation times.

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::{bytes_ie, int_ie, ntp_ie};
use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError};

/// Source Interface (clause 8.2.2, Table 8.2.2-1): where an incoming packet comes from; 4 bits. Note that this table differs from the
/// Destination Interface table: value 4 is "5G VN Internal" here and "LI Function" there. Spare values (5 to 15) are kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceInterface(pub u8);

impl SourceInterface {
    /// Uplink traffic direction.
    pub const ACCESS: SourceInterface = SourceInterface(0);
    /// Downlink traffic direction.
    pub const CORE: SourceInterface = SourceInterface(1);
    pub const SGI_LAN_N6_LAN: SourceInterface = SourceInterface(2);
    pub const CP_FUNCTION: SourceInterface = SourceInterface(3);
    pub const VN_5G_INTERNAL: SourceInterface = SourceInterface(4);
}

impl core::fmt::Debug for SourceInterface {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = match self.0 {
            0 => "Access",
            1 => "Core",
            2 => "SGi-LAN/N6-LAN",
            3 => "CP-function",
            4 => "5G VN Internal",
            _ => "spare",
        };
        write!(f, "SourceInterface({} {n})", self.0)
    }
}

impl Ie for SourceInterface {
    const TYPE: u16 = 20;
    const NAME: &'static str = "Source Interface";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(SourceInterface(Reader::new(data).u8()? & 0x0f))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 15 {
            Err(IeError::invalid(
                "Source Interface",
                "the Interface value is 4 bits",
            ))
        } else {
            Ok(())
        }
    }
}

int_ie! {
    /// Precedence (clause 8.2.11): the relative precedence of a PDR; a lower value is a higher precedence.
    Precedence, type 29, "Precedence", u32
}

bytes_ie! {
    /// Application ID (clause 8.2.6): an OctetString that references an application detection filter in the UP function (TS 29.212).
    ApplicationId, type 24, "Application ID"
}

bytes_ie! {
    /// Application Instance ID (clause 8.2.60): an OctetString that references an application instance whose traffic start or stop is
    /// reported (TS 29.212).
    ApplicationInstanceId, type 91, "Application Instance ID"
}

bytes_ie! {
    /// Activate Predefined Rules (clause 8.2.72): a Predefined Rules Name that refers to one or more predefined rules to activate.
    ActivatePredefinedRules, type 106, "Activate Predefined Rules"
}

bytes_ie! {
    /// Deactivate Predefined Rules (clause 8.2.73): a Predefined Rules Name that refers to predefined rules to deactivate.
    DeactivatePredefinedRules, type 107, "Deactivate Predefined Rules"
}

bytes_ie! {
    /// Predefined Rules Name (clause 8.2.205): the name of predefined rules that are activated in the UP function.
    PredefinedRulesName, type 299, "Predefined Rules Name"
}

ntp_ie! {
    /// Activation Time (clause 8.2.121): when a PDR becomes active, as NTP seconds.
    ActivationTime, type 163, "Activation Time"
}

ntp_ie! {
    /// Deactivation Time (clause 8.2.122): when a PDR becomes inactive, as NTP seconds.
    DeactivationTime, type 164, "Deactivation Time"
}

int_ie! {
    /// Traffic Endpoint ID (clause 8.2.92): 0 to 255.
    TrafficEndpointId, type 131, "Traffic Endpoint ID", u8
}

/// QFI (clause 8.2.89): the QoS Flow Identifier, 6 bits (TS 38.415 clause 5.5.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Qfi(pub u8);

impl Ie for Qfi {
    const TYPE: u16 = 124;
    const NAME: &'static str = "QFI";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(Qfi(Reader::new(data).u8()? & 0x3f))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 63 {
            Err(IeError::invalid("QFI", "the QFI value is 6 bits"))
        } else {
            Ok(())
        }
    }
}

/// PDN Type (clause 8.2.79, Table 8.2.79-1): 3 bits. 0, 6 and 7 "shall not be sent"; they decode (and are kept) but do not encode.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PdnType(pub u8);

impl PdnType {
    pub const IPV4: PdnType = PdnType(1);
    pub const IPV6: PdnType = PdnType(2);
    pub const IPV4V6: PdnType = PdnType(3);
    pub const NON_IP: PdnType = PdnType(4);
    pub const ETHERNET: PdnType = PdnType(5);
}

impl core::fmt::Debug for PdnType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = match self.0 {
            1 => "IPv4",
            2 => "IPv6",
            3 => "IPv4v6",
            4 => "Non-IP",
            5 => "Ethernet",
            _ => "reserved",
        };
        write!(f, "PdnType({} {n})", self.0)
    }
}

impl Ie for PdnType {
    const TYPE: u16 = 113;
    const NAME: &'static str = "PDN Type";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(PdnType(Reader::new(data).u8()? & 0x07))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if (1..=5).contains(&self.0) {
            Ok(())
        } else {
            Err(IeError::invalid(
                "PDN Type",
                "values 0, 6 and 7 shall not be sent",
            ))
        }
    }
}

/// Outer Header Removal Description (clause 8.2.64, Table 8.2.64-1): which outer header the UP function removes. Values 9 to 255 are
/// spare and kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OuterHeaderRemovalDescription(pub u8);

impl OuterHeaderRemovalDescription {
    pub const GTPU_UDP_IPV4: Self = Self(0);
    pub const GTPU_UDP_IPV6: Self = Self(1);
    pub const UDP_IPV4: Self = Self(2);
    pub const UDP_IPV6: Self = Self(3);
    pub const IPV4: Self = Self(4);
    pub const IPV6: Self = Self(5);
    /// GTP-U/UDP/IP, whether IPv4 or IPv6.
    pub const GTPU_UDP_IP: Self = Self(6);
    /// Removal of one VLAN tag (S-TAG or C-TAG).
    pub const VLAN_POP: Self = Self(7);
    /// Removal of two VLAN tags (S-TAG and C-TAG).
    pub const VLAN_POP_POP: Self = Self(8);
}

impl core::fmt::Debug for OuterHeaderRemovalDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = match self.0 {
            0 => "GTP-U/UDP/IPv4",
            1 => "GTP-U/UDP/IPv6",
            2 => "UDP/IPv4",
            3 => "UDP/IPv6",
            4 => "IPv4",
            5 => "IPv6",
            6 => "GTP-U/UDP/IP",
            7 => "VLAN TAG POP",
            8 => "VLAN TAGs POP-POP",
            _ => "spare",
        };
        write!(f, "OuterHeaderRemovalDescription({} {n})", self.0)
    }
}

/// Outer Header Removal (clause 8.2.64): what outer header to strip, and, optionally (octet 6), which GTP-U extension headers to
/// delete instead of storing them for forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OuterHeaderRemoval {
    pub description: OuterHeaderRemovalDescription,
    /// Octet 6, "GTP-U Extension Header Deletion", a bitmask (Table 8.2.64-2); absent if all extension headers shall be stored.
    pub gtpu_extension_header_deletion: Option<u8>,
}

impl OuterHeaderRemoval {
    /// Bit 1 of octet 6: delete the PDU Session Container (5GS to EPS handover data forwarding).
    pub const DELETE_PDU_SESSION_CONTAINER: u8 = 0x01;

    pub fn new(description: OuterHeaderRemovalDescription) -> Self {
        OuterHeaderRemoval {
            description,
            gtpu_extension_header_deletion: None,
        }
    }
}

impl Ie for OuterHeaderRemoval {
    const TYPE: u16 = 95;
    const NAME: &'static str = "Outer Header Removal";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let description = OuterHeaderRemovalDescription(r.u8()?);
        let gtpu_extension_header_deletion = if r.is_empty() { None } else { Some(r.u8()?) };
        Ok(OuterHeaderRemoval {
            description,
            gtpu_extension_header_deletion,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.description.0);
        if let Some(d) = self.gtpu_extension_header_deletion {
            w.put_u8(d);
        }
        Ok(())
    }
}

/// How the IPv6 prefix of a [`UeIpAddress`] is qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ipv6PrefixInfo {
    /// Neither flag: the default /64 prefix.
    Default,
    /// IPv6D: the number of bits allocated for prefix delegation, relative to /64 (a /60 prefix is 4); 0 = the UP function decides.
    Delegation(u8),
    /// IP6PL: the prefix length, e.g. 56 or 72; 128 is an individual address; 0 = the UP function decides.
    Length(u8),
}

/// An address of a [`UeIpAddress`]: given, or to be chosen by the UP function (CHV4 / CHV6, set by the CP function only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UeAddr<A> {
    Address(A),
    Choose,
}

/// UE IP Address (clause 8.2.62). Flags: V6 bit 1, V4 bit 2, S/D bit 3, IPv6D bit 4, CHV4 bit 5, CHV6 bit 6, IP6PL bit 7.
///
/// `Address` and `Choose` per family replace the V4/CHV4 and V6/CHV6 flag pairs, so a value that sets both cannot be built; a received
/// one that does is an error (the layout would be ambiguous), as are IPv6D together with IP6PL and a prefix flag without an IPv6 flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UeIpAddress {
    /// S/D: `false` = source address, `true` = destination address. Only meaningful in a PDI, Create/Update Traffic Endpoint; it is
    /// "set to 0 and ignored by the receiver" elsewhere.
    pub destination: bool,
    pub ipv4: Option<UeAddr<Ipv4Addr>>,
    pub ipv6: Option<UeAddr<Ipv6Addr>>,
    pub ipv6_prefix: Ipv6PrefixInfo,
}

impl UeIpAddress {
    pub fn new() -> Self {
        UeIpAddress {
            destination: false,
            ipv4: None,
            ipv6: None,
            ipv6_prefix: Ipv6PrefixInfo::Default,
        }
    }
}

impl Default for UeIpAddress {
    fn default() -> Self {
        Self::new()
    }
}

impl Ie for UeIpAddress {
    const TYPE: u16 = 93;
    const NAME: &'static str = "UE IP Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (v6, v4, sd, ipv6d, chv4, chv6, ip6pl) = (
            f & 1 != 0,
            f & 2 != 0,
            f & 4 != 0,
            f & 8 != 0,
            f & 16 != 0,
            f & 32 != 0,
            f & 64 != 0,
        );
        let bad = |why| IeError::invalid("UE IP Address", why);
        if v4 && chv4 {
            return Err(bad("V4 and CHV4 are both set"));
        }
        if v6 && chv6 {
            return Err(bad("V6 and CHV6 are both set"));
        }
        if ipv6d && ip6pl {
            return Err(bad("IP6PL applies only when IPv6D is 0"));
        }
        if (ipv6d || ip6pl) && !(v6 || chv6) {
            return Err(bad("IPv6D / IP6PL without an IPv6 address flag"));
        }
        let (a4, a6) = read_addrs(&mut r, v4, v6)?;
        let ipv4 = if chv4 {
            Some(UeAddr::Choose)
        } else {
            a4.map(UeAddr::Address)
        };
        let ipv6 = if chv6 {
            Some(UeAddr::Choose)
        } else {
            a6.map(UeAddr::Address)
        };
        let ipv6_prefix = if ipv6d {
            Ipv6PrefixInfo::Delegation(r.u8()?)
        } else if ip6pl {
            Ipv6PrefixInfo::Length(r.u8()?)
        } else {
            Ipv6PrefixInfo::Default
        };
        Ok(UeIpAddress {
            destination: sd,
            ipv4,
            ipv6,
            ipv6_prefix,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let v4 = matches!(self.ipv4, Some(UeAddr::Address(_)));
        let v6 = matches!(self.ipv6, Some(UeAddr::Address(_)));
        let chv4 = matches!(self.ipv4, Some(UeAddr::Choose));
        let chv6 = matches!(self.ipv6, Some(UeAddr::Choose));
        let (ipv6d, ip6pl) = match self.ipv6_prefix {
            Ipv6PrefixInfo::Default => (false, false),
            Ipv6PrefixInfo::Delegation(_) => (true, false),
            Ipv6PrefixInfo::Length(_) => (false, true),
        };
        w.put_u8(
            u8::from(v6)
                | u8::from(v4) << 1
                | u8::from(self.destination) << 2
                | u8::from(ipv6d) << 3
                | u8::from(chv4) << 4
                | u8::from(chv6) << 5
                | u8::from(ip6pl) << 6,
        );
        write_addrs(
            w,
            match self.ipv4 {
                Some(UeAddr::Address(a)) => Some(a),
                _ => None,
            },
            match self.ipv6 {
                Some(UeAddr::Address(a)) => Some(a),
                _ => None,
            },
        );
        match self.ipv6_prefix {
            Ipv6PrefixInfo::Default => {}
            Ipv6PrefixInfo::Delegation(n) | Ipv6PrefixInfo::Length(n) => w.put_u8(n),
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ipv6_prefix != Ipv6PrefixInfo::Default && self.ipv6.is_none() {
            return Err(IeError::invalid(
                "UE IP Address",
                "an IPv6 prefix qualifier needs an IPv6 address or CHOOSE IPv6",
            ));
        }
        Ok(())
    }
}

/// ToS/Traffic Class and its mask, two octets in an SDF Filter (TS 29.212 clause 5.3.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TosTrafficClass {
    pub value: u8,
    /// A mask of 0xFC selects the DSCP, 0x03 the ECN bits, 0xFF both.
    pub mask: u8,
}

/// (S)RTP Multiplexed Media Identification Information (clause 8.2.5, Figure 8.2.5-2): one instance in an SDF Filter that identifies
/// media flows multiplexed in one (S)RTP/(S)RTCP IP flow. Flags: SSRCPI bit 1, PTPI bit 2, MIDPI bit 3, RHIDMPI bit 4, RPTPI bit 5.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct RtpMediaIdentification {
    pub ssrc: Option<u32>,
    pub payload_type: Option<u8>,
    pub media_identification_tag: Option<Vec<u8>>,
    pub rtp_sdes_header_extension_id_for_mid: Option<u8>,
    pub rtcp_packet_type: Option<u8>,
}

impl RtpMediaIdentification {
    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let ssrc = if f & 1 != 0 { Some(r.u32()?) } else { None };
        let payload_type = if f & 2 != 0 { Some(r.u8()?) } else { None };
        let media_identification_tag = if f & 4 != 0 {
            let n = usize::from(r.u8()?);
            Some(r.bytes(n)?.to_vec())
        } else {
            None
        };
        let rtp_sdes_header_extension_id_for_mid = if f & 8 != 0 { Some(r.u8()?) } else { None };
        let rtcp_packet_type = if f & 16 != 0 { Some(r.u8()?) } else { None };
        Ok(RtpMediaIdentification {
            ssrc,
            payload_type,
            media_identification_tag,
            rtp_sdes_header_extension_id_for_mid,
            rtcp_packet_type,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ssrc.is_some())
                | u8::from(self.payload_type.is_some()) << 1
                | u8::from(self.media_identification_tag.is_some()) << 2
                | u8::from(self.rtp_sdes_header_extension_id_for_mid.is_some()) << 3
                | u8::from(self.rtcp_packet_type.is_some()) << 4,
        );
        if let Some(s) = self.ssrc {
            w.put_u32(s);
        }
        if let Some(p) = self.payload_type {
            w.put_u8(p);
        }
        if let Some(t) = &self.media_identification_tag {
            let n = u8::try_from(t.len()).map_err(|_| {
                IeError::invalid(
                    "SDF Filter",
                    "Media Identification Tag longer than 255 octets",
                )
            })?;
            w.put_u8(n);
            w.put_bytes(t);
        }
        if let Some(i) = self.rtp_sdes_header_extension_id_for_mid {
            w.put_u8(i);
        }
        if let Some(t) = self.rtcp_packet_type {
            w.put_u8(t);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.media_identification_tag.is_some()
            && self.rtcp_packet_type.is_none()
            && self.rtp_sdes_header_extension_id_for_mid.is_none()
        {
            return Err(IeError::invalid(
                "SDF Filter",
                "RHIDMPI shall be set when MIDPI is set and RPTPI is not (Figure 8.2.5-2)",
            ));
        }
        if self.payload_type.is_some_and(|p| p > 127) {
            return Err(IeError::invalid(
                "SDF Filter",
                "RTP payload type is 0 to 127",
            ));
        }
        // the three forms of clause 8.2.5: for (S)RTCP traffic only (the RTCP Packet Type and at least one of the SSRC and the Media
        // Identification Tag), for (S)RTP traffic only (the Payload Type, and optionally the rest), for both (the SSRC and/or the
        // Media Identification Tag with its header extension ID); an instance with both a Payload Type and an RTCP Packet Type is
        // none of them
        let identifies_media = self.ssrc.is_some() || self.media_identification_tag.is_some();
        let ok = match (self.payload_type.is_some(), self.rtcp_packet_type.is_some()) {
            (true, true) => {
                return Err(IeError::invalid(
                    "SDF Filter",
                    "an (S)RTP multiplexed media instance has a Payload Type (RTP) or an RTCP Packet Type (RTCP), not both",
                ));
            }
            (true, false) => true,
            (false, _) => identifies_media,
        };
        if !ok {
            return Err(IeError::invalid(
                "SDF Filter",
                "an (S)RTP multiplexed media instance has the SSRC and/or the Media Identification Tag (and the RTCP Packet Type for RTCP only)",
            ));
        }
        Ok(())
    }
}

/// SDF Filter (clause 8.2.5): one IP flow packet filter. Flags: FD bit 1, TTC bit 2, SPI bit 3, FL bit 4, BID bit 5, SMMII bit 6;
/// octet 6 is spare. The fields follow in the order below.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SdfFilter {
    /// FD: an IPFilterRule as in TS 29.212 clause 5.4.2, e.g. `permit out ip from any to assigned`; octets, not interpreted here.
    pub flow_description: Option<Vec<u8>>,
    pub tos_traffic_class: Option<TosTrafficClass>,
    /// SPI: the IPsec Security Parameter Index.
    pub security_parameter_index: Option<u32>,
    /// FL: the IPv6 flow label, 20 bits.
    pub flow_label: Option<u32>,
    /// BID: the SDF Filter ID of a bidirectional filter (written as for downlink flows).
    pub sdf_filter_id: Option<u32>,
    /// SMMII: one entry per multiplexed media; empty means the flag is not set.
    pub rtp_media: Vec<RtpMediaIdentification>,
}

impl Ie for SdfFilter {
    const TYPE: u16 = 23;
    const NAME: &'static str = "SDF Filter";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        r.skip(1)?; // octet 6, spare
        let mut s = SdfFilter::default();
        if f & 0x01 != 0 {
            let n = usize::from(r.u16()?);
            s.flow_description = Some(r.bytes(n)?.to_vec());
        }
        if f & 0x02 != 0 {
            s.tos_traffic_class = Some(TosTrafficClass {
                value: r.u8()?,
                mask: r.u8()?,
            });
        }
        if f & 0x04 != 0 {
            s.security_parameter_index = Some(r.u32()?);
        }
        if f & 0x08 != 0 {
            s.flow_label = Some(r.u24()? & 0x000f_ffff);
        }
        if f & 0x10 != 0 {
            s.sdf_filter_id = Some(r.u32()?);
        }
        if f & 0x20 != 0 {
            let count = r.u8()?;
            for _ in 0..count {
                let n = usize::from(r.u16()?);
                s.rtp_media
                    .push(RtpMediaIdentification::decode(r.bytes(n)?)?);
            }
            if count == 0 {
                return Err(IeError::invalid(
                    "SDF Filter",
                    "SMMII is set but the number of instances is 0 (shall be at least 1)",
                ));
            }
        }
        Ok(s)
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.flow_description.is_some())
                | u8::from(self.tos_traffic_class.is_some()) << 1
                | u8::from(self.security_parameter_index.is_some()) << 2
                | u8::from(self.flow_label.is_some()) << 3
                | u8::from(self.sdf_filter_id.is_some()) << 4
                | u8::from(!self.rtp_media.is_empty()) << 5,
        );
        w.put_u8(0);
        if let Some(d) = &self.flow_description {
            let n = u16::try_from(d.len()).map_err(|_| {
                IeError::invalid("SDF Filter", "Flow Description longer than 65535 octets")
            })?;
            w.put_u16(n);
            w.put_bytes(d);
        }
        if let Some(t) = self.tos_traffic_class {
            w.put_u8(t.value);
            w.put_u8(t.mask);
        }
        if let Some(s) = self.security_parameter_index {
            w.put_u32(s);
        }
        if let Some(l) = self.flow_label {
            w.put_u24(l);
        }
        if let Some(i) = self.sdf_filter_id {
            w.put_u32(i);
        }
        if !self.rtp_media.is_empty() {
            let count = u8::try_from(self.rtp_media.len())
                .map_err(|_| IeError::invalid("SDF Filter", "more than 255 media instances"))?;
            w.put_u8(count);
            for m in &self.rtp_media {
                let mut one = Writer::new();
                m.encode(&mut one)?;
                let n = u16::try_from(one.len())
                    .map_err(|_| IeError::invalid("SDF Filter", "media instance too long"))?;
                w.put_u16(n);
                w.put_bytes(one.as_slice());
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.flow_label.is_some_and(|l| l > 0x000f_ffff) {
            return Err(IeError::invalid("SDF Filter", "the flow label is 20 bits"));
        }
        self.rtp_media
            .iter()
            .try_for_each(RtpMediaIdentification::validate)
    }
}

bitmap_ie! {
    /// IP version (clause 8.2.177): which IP versions apply. At least one of the two bits shall be set.
    IpVersion, type 258, "IP version", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("IP version", "at least one of V4 and V6 shall be set"));
        }
        Ok(())
    }
    /// Bit 1: IP version 4.
    V4 = (5, 1);
    /// Bit 2: IP version 6.
    V6 = (5, 2);
}
