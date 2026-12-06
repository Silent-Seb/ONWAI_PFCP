//! Forwarding: Apply Action, Outer Header Creation, Redirect Information, Forwarding Policy, Header Enrichment, Proxying, replication
//! and carry-on flags, IP/port replacement, N6 routing and the header handling IEs of clause 5.41.

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::bitmap::{Bit, Bitmap, bitmap_ie};
use crate::macros::{bits_ie, bytes_ie, int_ie};
use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError, VlanTag};

bitmap_ie! {
    /// Apply Action (clause 8.2.26): what the UP function does with the packets of a FAR. One and only one of DROP, FORW, BUFF, IPMA,
    /// IPMD and (FSSM and/or MBSU) shall be set; NOCP and BDPN only with BUFF; DFRT only with FORW; DUPL only with DROP, FORW or BUFF; EDRT
    /// with FORW; DDPN with DROP or BUFF (the "may be set with" sentences of clause 8.2.26).
    ApplyAction, type 44, "Apply Action", min 1;
    @check |s| {
        let one_of = [
            s.contains(ApplyAction::DROP),
            s.contains(ApplyAction::FORW),
            s.contains(ApplyAction::BUFF),
            s.contains(ApplyAction::IPMA),
            s.contains(ApplyAction::IPMD),
            s.contains(ApplyAction::FSSM) || s.contains(ApplyAction::MBSU),
        ];
        if one_of.iter().filter(|&&b| b).count() != 1 {
            return Err(IeError::invalid("Apply Action", "one and only one of DROP, FORW, BUFF, IPMA, IPMD and FSSM/MBSU shall be set"));
        }
        if (s.contains(ApplyAction::NOCP) || s.contains(ApplyAction::BDPN)) && !s.contains(ApplyAction::BUFF) {
            return Err(IeError::invalid("Apply Action", "NOCP and BDPN may only be set together with BUFF"));
        }
        if s.contains(ApplyAction::DFRT) && !s.contains(ApplyAction::FORW) {
            return Err(IeError::invalid("Apply Action", "DFRT may only be set together with FORW"));
        }
        if s.contains(ApplyAction::DUPL)
            && !(s.contains(ApplyAction::DROP) || s.contains(ApplyAction::FORW) || s.contains(ApplyAction::BUFF))
        {
            return Err(IeError::invalid("Apply Action", "DUPL may only be set together with DROP, FORW or BUFF"));
        }
        if s.contains(ApplyAction::EDRT) && !s.contains(ApplyAction::FORW) {
            return Err(IeError::invalid("Apply Action", "EDRT may only be set together with FORW"));
        }
        if s.contains(ApplyAction::DDPN) && !(s.contains(ApplyAction::DROP) || s.contains(ApplyAction::BUFF)) {
            return Err(IeError::invalid("Apply Action", "DDPN may only be set together with DROP or BUFF"));
        }
        Ok(())
    }
    /// 5/1 Drop the packets.
    DROP = (5, 1);
    /// 5/2 Forward the packets.
    FORW = (5, 2);
    /// 5/3 Buffer the packets.
    BUFF = (5, 3);
    /// 5/4 Notify the CP function about the arrival of the first buffered downlink packet.
    NOCP = (5, 4);
    /// 5/5 Duplicate the packets.
    DUPL = (5, 5);
    /// 5/6 IP Multicast Accept (IPTV).
    IPMA = (5, 6);
    /// 5/7 IP Multicast Deny (IPTV).
    IPMD = (5, 7);
    /// 5/8 Duplicate for Redundant Transmission (URLLC).
    DFRT = (5, 8);
    /// 6/1 Eliminate Duplicate packets for Redundant Transmission (URLLC).
    EDRT = (6, 1);
    /// 6/2 Buffered Downlink Packet Notification (DDDS).
    BDPN = (6, 2);
    /// 6/3 Discarded Downlink Packet Notification (DDDS).
    DDPN = (6, 3);
    /// 6/4 Forward packets to lower layer SSM (5MBS).
    FSSM = (6, 4);
    /// 6/5 Forward and replicate MBS data using unicast transport (5MBS).
    MBSU = (6, 5);
}

/// Forwarding Policy (clause 8.2.23): a reference to a forwarding policy pre-configured in the UP function, at most 255 octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ForwardingPolicy(pub Vec<u8>);

impl Ie for ForwardingPolicy {
    const TYPE: u16 = 41;
    const NAME: &'static str = "Forwarding Policy";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let n = usize::from(r.u8()?);
        Ok(ForwardingPolicy(r.bytes(n)?.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let n = u8::try_from(self.0.len())
            .map_err(|_| IeError::invalid("Forwarding Policy", "longer than 255 octets"))?;
        w.put_u8(n);
        w.put_bytes(&self.0);
        Ok(())
    }
}

/// Outer Header Creation (clause 8.2.56): instructions to create an outer header. The two octets of the description are bits you set
/// with the constants below; which of the other fields are present follows from them (TEID with a GTP-U bit, IPv4 with 5/1, 5/3 or 5/5,
/// IPv6 with 5/2, 5/4 or 5/6, port with 5/3 or 5/4, C-TAG with 5/7, S-TAG with 5/8), except that "Low Layer SSM and C-TEID" (6/3) removes
/// TEID, addresses and port. [`Ie::validate`] checks the fields against the description.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OuterHeaderCreation {
    pub description: Bitmap,
    pub teid: Option<u32>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port: Option<u16>,
    pub c_tag: Option<VlanTag>,
    pub s_tag: Option<VlanTag>,
}

impl OuterHeaderCreation {
    pub const GTPU_UDP_IPV4: Bit = Bit::new(5, 1, "GTPU_UDP_IPV4");
    pub const GTPU_UDP_IPV6: Bit = Bit::new(5, 2, "GTPU_UDP_IPV6");
    pub const UDP_IPV4: Bit = Bit::new(5, 3, "UDP_IPV4");
    pub const UDP_IPV6: Bit = Bit::new(5, 4, "UDP_IPV6");
    pub const IPV4: Bit = Bit::new(5, 5, "IPV4");
    pub const IPV6: Bit = Bit::new(5, 6, "IPV6");
    pub const C_TAG: Bit = Bit::new(5, 7, "C_TAG");
    pub const S_TAG: Bit = Bit::new(5, 8, "S_TAG");
    /// 6/1: mark the packet as received from N19 so that it is not forwarded back over N19.
    pub const N19_INDICATION: Bit = Bit::new(6, 1, "N19_INDICATION");
    /// 6/2: mark the packet as received from N6.
    pub const N6_INDICATION: Bit = Bit::new(6, 2, "N6_INDICATION");
    /// 6/3: the MB-UPF creates a GTP-U header with the C-TEID towards the low layer SSM address of the MBS session; no TEID, address or
    /// port fields.
    pub const LOW_LAYER_SSM_AND_C_TEID: Bit = Bit::new(6, 3, "LOW_LAYER_SSM_AND_C_TEID");

    fn empty(description: Bitmap) -> Self {
        OuterHeaderCreation {
            description,
            teid: None,
            ipv4: None,
            ipv6: None,
            port: None,
            c_tag: None,
            s_tag: None,
        }
    }

    fn desc(bits: &[Bit]) -> Bitmap {
        let mut d = Bitmap::from_octets(vec![0, 0]);
        for b in bits {
            d.set(*b, true);
        }
        d
    }

    /// "Low Layer SSM and C-TEID" (description 6/3): the MB-UPF builds the GTP-U header from the lower layer SSM address and the C-TEID it
    /// allocated to the MBS session, so no TEID, address or port is carried.
    pub fn low_layer_ssm_and_c_teid() -> Self {
        Self::empty(Self::desc(&[Self::LOW_LAYER_SSM_AND_C_TEID]))
    }

    /// GTP-U/UDP/IPv4 towards `addr` with `teid`.
    pub fn gtpu_ipv4(teid: u32, addr: Ipv4Addr) -> Self {
        OuterHeaderCreation {
            teid: Some(teid),
            ipv4: Some(addr),
            ..Self::empty(Self::desc(&[Self::GTPU_UDP_IPV4]))
        }
    }

    /// GTP-U/UDP/IPv6 towards `addr` with `teid`.
    pub fn gtpu_ipv6(teid: u32, addr: Ipv6Addr) -> Self {
        OuterHeaderCreation {
            teid: Some(teid),
            ipv6: Some(addr),
            ..Self::empty(Self::desc(&[Self::GTPU_UDP_IPV6]))
        }
    }

    /// UDP/IPv4 towards `addr`:`port`.
    pub fn udp_ipv4(addr: Ipv4Addr, port: u16) -> Self {
        OuterHeaderCreation {
            ipv4: Some(addr),
            port: Some(port),
            ..Self::empty(Self::desc(&[Self::UDP_IPV4]))
        }
    }

    /// UDP/IPv6 towards `addr`:`port`.
    pub fn udp_ipv6(addr: Ipv6Addr, port: u16) -> Self {
        OuterHeaderCreation {
            ipv6: Some(addr),
            port: Some(port),
            ..Self::empty(Self::desc(&[Self::UDP_IPV6]))
        }
    }

    fn expects(&self) -> (bool, bool, bool, bool, bool, bool) {
        let d = &self.description;
        let g = |b: Bit| d.get(b);
        let ssm = g(Self::LOW_LAYER_SSM_AND_C_TEID);
        let teid = !ssm && (g(Self::GTPU_UDP_IPV4) || g(Self::GTPU_UDP_IPV6));
        let v4 = !ssm && (g(Self::GTPU_UDP_IPV4) || g(Self::UDP_IPV4) || g(Self::IPV4));
        let v6 = !ssm && (g(Self::GTPU_UDP_IPV6) || g(Self::UDP_IPV6) || g(Self::IPV6));
        let port = !ssm && (g(Self::UDP_IPV4) || g(Self::UDP_IPV6));
        (teid, v4, v6, port, g(Self::C_TAG), g(Self::S_TAG))
    }
}

impl Ie for OuterHeaderCreation {
    const TYPE: u16 = 84;
    const NAME: &'static str = "Outer Header Creation";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let description = Bitmap::from_octets(vec![r.u8()?, r.u8()?]);
        let mut s = OuterHeaderCreation::empty(description);
        let (teid, v4, v6, port, c, st) = s.expects();
        if teid {
            s.teid = Some(r.u32()?);
        }
        let (a4, a6) = read_addrs(&mut r, v4, v6)?;
        s.ipv4 = a4;
        s.ipv6 = a6;
        if port {
            s.port = Some(r.u16()?);
        }
        if c {
            s.c_tag = Some(VlanTag::decode(r.bytes(3)?)?);
        }
        if st {
            s.s_tag = Some(VlanTag::decode(r.bytes(3)?)?);
        }
        Ok(s)
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.description.padded(2)[..2]);
        if let Some(t) = self.teid {
            w.put_u32(t);
        }
        write_addrs(w, self.ipv4, self.ipv6);
        if let Some(p) = self.port {
            w.put_u16(p);
        }
        if let Some(t) = &self.c_tag {
            t.encode(w)?;
        }
        if let Some(t) = &self.s_tag {
            t.encode(w)?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let (teid, v4, v6, port, c, s) = self.expects();
        let ok = self.teid.is_some() == teid
            && self.ipv4.is_some() == v4
            && self.ipv6.is_some() == v6
            && self.port.is_some() == port
            && self.c_tag.is_some() == c
            && self.s_tag.is_some() == s;
        if !ok {
            return Err(IeError::invalid(
                "Outer Header Creation",
                "the fields present do not match the Outer Header Creation Description",
            ));
        }
        if self.description.is_empty() {
            return Err(IeError::invalid(
                "Outer Header Creation",
                "at least one bit of the description shall be set",
            ));
        }
        Ok(())
    }
}

/// Redirect Address Type (Table 8.2.20-1). Spare values (9 to 15) are kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedirectAddressType(pub u8);

impl RedirectAddressType {
    pub const IPV4: Self = Self(0);
    pub const IPV6: Self = Self(1);
    pub const URL: Self = Self(2);
    pub const SIP_URI: Self = Self(3);
    pub const IPV4_AND_IPV6: Self = Self(4);
    pub const PORT: Self = Self(5);
    pub const IPV4_AND_PORT: Self = Self(6);
    pub const IPV6_AND_PORT: Self = Self(7);
    pub const IPV4_AND_IPV6_AND_PORT: Self = Self(8);

    fn has_other(self) -> bool {
        matches!(self.0, 4 | 8)
    }

    fn has_port(self) -> bool {
        (5..=8).contains(&self.0)
    }
}

impl core::fmt::Debug for RedirectAddressType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = [
            "IPv4",
            "IPv6",
            "URL",
            "SIP URI",
            "IPv4+IPv6",
            "Port",
            "IPv4+Port",
            "IPv6+Port",
            "IPv4+IPv6+Port",
        ];
        match n.get(usize::from(self.0)) {
            Some(n) => write!(f, "RedirectAddressType({} {n})", self.0),
            None => write!(f, "RedirectAddressType({} spare)", self.0),
        }
    }
}

/// Redirect Information (clause 8.2.20): where to send redirected traffic. The server address is UTF-8 text (an address in text form,
/// a URL or a SIP URI, RFC 4006 clauses 8.38 and 8.39). Fields follow the address type: the other address for "IPv4 and IPv6
/// addresses" (types 4 and 8), the port for types 5 to 8.
///
/// **verify:** for type 5 ("Port") the clause says the Redirect Server Address "shall not be present" without saying whether its
/// length field is. Decoding accepts both forms (a value of exactly 3 octets is port only); encoding writes the figure's order, a zero
/// length followed by the port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RedirectInformation {
    pub address_type: RedirectAddressType,
    pub server_address: Vec<u8>,
    pub other_server_address: Option<Vec<u8>>,
    pub port: Option<u16>,
}

impl Ie for RedirectInformation {
    const TYPE: u16 = 38;
    const NAME: &'static str = "Redirect Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let t = RedirectAddressType(r.u8()? & 0x0f);
        let server_address = if t == RedirectAddressType::PORT && r.remaining() == 2 {
            Vec::new()
        } else {
            let n = usize::from(r.u16()?);
            r.bytes(n)?.to_vec()
        };
        let other_server_address = if t.has_other() {
            let n = usize::from(r.u16()?);
            Some(r.bytes(n)?.to_vec())
        } else {
            None
        };
        let port = if t.has_port() { Some(r.u16()?) } else { None };
        Ok(RedirectInformation {
            address_type: t,
            server_address,
            other_server_address,
            port,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let len = |v: &[u8]| {
            u16::try_from(v.len()).map_err(|_| {
                IeError::invalid("Redirect Information", "address longer than 65535 octets")
            })
        };
        w.put_u8(self.address_type.0);
        w.put_u16(len(&self.server_address)?);
        w.put_bytes(&self.server_address);
        if let Some(o) = &self.other_server_address {
            w.put_u16(len(o)?);
            w.put_bytes(o);
        }
        if let Some(p) = self.port {
            w.put_u16(p);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let t = self.address_type;
        if t.0 > 8 {
            return Err(IeError::invalid(
                "Redirect Information",
                "Redirect Address Type 9 to 15 is spare",
            ));
        }
        if t.has_other() != self.other_server_address.is_some()
            || t.has_port() != self.port.is_some()
        {
            return Err(IeError::invalid(
                "Redirect Information",
                "the other address and the port must match the Redirect Address Type",
            ));
        }
        if t == RedirectAddressType::PORT && !self.server_address.is_empty() {
            return Err(IeError::invalid(
                "Redirect Information",
                "type Port carries no server address",
            ));
        }
        Ok(())
    }
}

/// Header Enrichment (clause 8.2.67): a header field to add to HTTP requests. Header Type is 5 bits (0 = HTTP); name and value each have
/// a 1-octet length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderEnrichment {
    pub header_type: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Ie for HeaderEnrichment {
    const TYPE: u16 = 98;
    const NAME: &'static str = "Header Enrichment";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let header_type = r.u8()? & 0x1f;
        let n = usize::from(r.u8()?);
        let name = r.bytes(n)?.to_vec();
        let n = usize::from(r.u8()?);
        let value = r.bytes(n)?.to_vec();
        Ok(HeaderEnrichment {
            header_type,
            name,
            value,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let len = |v: &[u8]| {
            u8::try_from(v.len()).map_err(|_| {
                IeError::invalid("Header Enrichment", "name or value longer than 255 octets")
            })
        };
        w.put_u8(self.header_type);
        w.put_u8(len(&self.name)?);
        w.put_bytes(&self.name);
        w.put_u8(len(&self.value)?);
        w.put_bytes(&self.value);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.header_type > 31 {
            Err(IeError::invalid(
                "Header Enrichment",
                "Header Type is 5 bits",
            ))
        } else {
            Ok(())
        }
    }
}

bitmap_ie! {
    /// Proxying (clause 8.2.97): which Ethernet proxy responses the UPF gives from its local cache.
    Proxying, type 137, "Proxying", min 1;
    /// Bit 1, respond to ARP.
    ARP = (5, 1);
    /// Bit 2, respond to IPv6 Neighbour Solicitation.
    INS = (5, 2);
}

bitmap_ie! {
    /// Packet Replication and Detection Carry-On Information (clause 8.2.130).
    PacketReplicationAndDetectionCarryOnInformation, type 179, "Packet Replication and Detection Carry-On Information", min 1;
    /// Bit 1, do not copy or process packets received from the UE's PDU session address.
    PRIUEAI = (5, 1);
    /// Bit 2, do not copy or process packets received from N19.
    PRIN19I = (5, 2);
    /// Bit 3, do not copy or process packets received from N6.
    PRIN6I = (5, 3);
    /// Bit 4, Detection Carry-On: continue looking up PDRs of other PFCP sessions.
    DCARONI = (5, 4);
}

bytes_ie! {
    /// Data Network Access Identifier (clause 8.2.161): an OctetString that identifies a data network access.
    DataNetworkAccessIdentifier, type 232, "Data Network Access Identifier"
}

/// IP Address and Port Number Replacement (clause 8.2.200): changes the destination and/or source address and UDP port of the inner
/// packet. Flags in octet 5: DIPV4 bit 1, DIPV6 bit 2, DPN bit 3, SIPV4 bit 4, SIPV6 bit 5, SPN bit 6, UMN6RS bit 7. Fields: destination
/// IPv4, IPv6, port, then source IPv4, IPv6, port.
///
/// **verify:** Table 8.1.2-1 gives the IE two fixed octets and the figure labels the flag row "5 to 6", but draws one row. This crate
/// reads octet 6 as spare and writes it as 0; decoding also accepts a value that has only the flag octet (it picks the layout whose
/// length fits the flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct IpAddressAndPortNumberReplacement {
    /// UMN6RS: replace the source address with the Mapped N6 IP address; then no other field is present.
    pub use_mapped_n6_address_for_source: bool,
    pub destination_ipv4: Option<Ipv4Addr>,
    pub destination_ipv6: Option<Ipv6Addr>,
    pub destination_port: Option<u16>,
    pub source_ipv4: Option<Ipv4Addr>,
    pub source_ipv6: Option<Ipv6Addr>,
    pub source_port: Option<u16>,
}

impl Ie for IpAddressAndPortNumberReplacement {
    const TYPE: u16 = 293;
    const NAME: &'static str = "IP Address and Port number Replacement";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let bit = |n: u8| f & (1 << n) != 0;
        let need = 4 * usize::from(bit(0))
            + 16 * usize::from(bit(1))
            + 2 * usize::from(bit(2))
            + 4 * usize::from(bit(3))
            + 16 * usize::from(bit(4))
            + 2 * usize::from(bit(5));
        if r.remaining() > need {
            r.skip(1)?; // octet 6, spare
        }
        let (destination_ipv4, destination_ipv6) = read_addrs(&mut r, bit(0), bit(1))?;
        let destination_port = if bit(2) { Some(r.u16()?) } else { None };
        let (source_ipv4, source_ipv6) = read_addrs(&mut r, bit(3), bit(4))?;
        let source_port = if bit(5) { Some(r.u16()?) } else { None };
        Ok(IpAddressAndPortNumberReplacement {
            use_mapped_n6_address_for_source: bit(6),
            destination_ipv4,
            destination_ipv6,
            destination_port,
            source_ipv4,
            source_ipv6,
            source_port,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.destination_ipv4.is_some())
                | u8::from(self.destination_ipv6.is_some()) << 1
                | u8::from(self.destination_port.is_some()) << 2
                | u8::from(self.source_ipv4.is_some()) << 3
                | u8::from(self.source_ipv6.is_some()) << 4
                | u8::from(self.source_port.is_some()) << 5
                | u8::from(self.use_mapped_n6_address_for_source) << 6,
        );
        w.put_u8(0);
        write_addrs(w, self.destination_ipv4, self.destination_ipv6);
        if let Some(p) = self.destination_port {
            w.put_u16(p);
        }
        write_addrs(w, self.source_ipv4, self.source_ipv6);
        if let Some(p) = self.source_port {
            w.put_u16(p);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let any_addr = self.destination_ipv4.is_some()
            || self.destination_ipv6.is_some()
            || self.source_ipv4.is_some()
            || self.source_ipv6.is_some();
        let any = any_addr || self.destination_port.is_some() || self.source_port.is_some();
        if self.use_mapped_n6_address_for_source && any {
            return Err(IeError::invalid(
                "IP Address and Port number Replacement",
                "no other field may be present when UMN6RS is set",
            ));
        }
        if !self.use_mapped_n6_address_for_source && !any_addr {
            return Err(IeError::invalid(
                "IP Address and Port number Replacement",
                "at least one IP address shall be present unless UMN6RS is set",
            ));
        }
        Ok(())
    }
}

/// DNS Query/Response Filter (clause 8.2.201): a 2-octet length and an octet string that holds a JSON `FqdnPatternMatchingRule`
/// (TS 29.571 clause 5.2.4.23).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsQueryResponseFilter {
    pub domain_name_pattern: Vec<u8>,
}

impl Ie for DnsQueryResponseFilter {
    const TYPE: u16 = 294;
    const NAME: &'static str = "DNS Query/Response Filter";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let n = usize::from(r.u16()?);
        Ok(DnsQueryResponseFilter {
            domain_name_pattern: r.bytes(n)?.to_vec(),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let n = u16::try_from(self.domain_name_pattern.len())
            .map_err(|_| IeError::invalid("DNS Query/Response Filter", "pattern too long"))?;
        w.put_u16(n);
        w.put_bytes(&self.domain_name_pattern);
        Ok(())
    }
}

/// Mapped N6 IP Address (clause 8.2.242): an N6 IPv4 address mapped to a UE IP address, or the CP function's request that the UP
/// function choose one (CHV4 bit 1; V4 bit 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappedN6IpAddress {
    Choose,
    Address(Ipv4Addr),
}

impl Ie for MappedN6IpAddress {
    const TYPE: u16 = 350;
    const NAME: &'static str = "Mapped N6 IP Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        match (f & 1 != 0, f & 2 != 0) {
            (true, false) => Ok(MappedN6IpAddress::Choose),
            (false, true) => Ok(MappedN6IpAddress::Address(Ipv4Addr::from(r.u32()?))),
            _ => Err(IeError::invalid(
                "Mapped N6 IP Address",
                "exactly one of CHV4 and V4 shall be set",
            )),
        }
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match self {
            MappedN6IpAddress::Choose => w.put_u8(1),
            MappedN6IpAddress::Address(a) => {
                w.put_u8(2);
                w.put_bytes(&a.octets());
            }
        }
        Ok(())
    }
}

/// N6 Routing Information (clause 8.2.243): the tunnel endpoints for N6 tunnelling. Flags: SIPV4 bit 1, SIPV6 bit 2, SPO bit 3,
/// DIPV4 bit 4, DIPV6 bit 5, DPO bit 6; fields in the order source IPv4, IPv6, port, destination IPv4, IPv6, port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct N6RoutingInformation {
    pub source_ipv4: Option<Ipv4Addr>,
    pub source_ipv6: Option<Ipv6Addr>,
    pub source_port: Option<u16>,
    pub destination_ipv4: Option<Ipv4Addr>,
    pub destination_ipv6: Option<Ipv6Addr>,
    pub destination_port: Option<u16>,
}

impl Ie for N6RoutingInformation {
    const TYPE: u16 = 351;
    const NAME: &'static str = "N6 Routing Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let bit = |n: u8| f & (1 << n) != 0;
        let (source_ipv4, source_ipv6) = read_addrs(&mut r, bit(0), bit(1))?;
        let source_port = if bit(2) { Some(r.u16()?) } else { None };
        let (destination_ipv4, destination_ipv6) = read_addrs(&mut r, bit(3), bit(4))?;
        let destination_port = if bit(5) { Some(r.u16()?) } else { None };
        Ok(N6RoutingInformation {
            source_ipv4,
            source_ipv6,
            source_port,
            destination_ipv4,
            destination_ipv6,
            destination_port,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.source_ipv4.is_some())
                | u8::from(self.source_ipv6.is_some()) << 1
                | u8::from(self.source_port.is_some()) << 2
                | u8::from(self.destination_ipv4.is_some()) << 3
                | u8::from(self.destination_ipv6.is_some()) << 4
                | u8::from(self.destination_port.is_some()) << 5,
        );
        write_addrs(w, self.source_ipv4, self.source_ipv6);
        if let Some(p) = self.source_port {
            w.put_u16(p);
        }
        write_addrs(w, self.destination_ipv4, self.destination_ipv6);
        if let Some(p) = self.destination_port {
            w.put_u16(p);
        }
        Ok(())
    }
}

/// On-path N6 Connection Information (clause 8.2.261): the AS proxy to connect to. Octet 5: Signaling method in bits 3 to 1
/// (0 unspecified, 1 Connect-UDP), V4 bit 4, V6 bit 5, PN bit 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OnPathN6ConnectionInformation {
    pub signaling_method: u8,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port: Option<u16>,
}

impl OnPathN6ConnectionInformation {
    pub const UNSPECIFIED: u8 = 0;
    pub const CONNECT_UDP: u8 = 1;
}

impl Ie for OnPathN6ConnectionInformation {
    const TYPE: u16 = 374;
    const NAME: &'static str = "On-path N6 Connection Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 0x08 != 0, f & 0x10 != 0)?;
        let port = if f & 0x20 != 0 { Some(r.u16()?) } else { None };
        Ok(OnPathN6ConnectionInformation {
            signaling_method: f & 7,
            ipv4,
            ipv6,
            port,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            self.signaling_method & 7
                | u8::from(self.ipv4.is_some()) << 3
                | u8::from(self.ipv6.is_some()) << 4
                | u8::from(self.port.is_some()) << 5,
        );
        write_addrs(w, self.ipv4, self.ipv6);
        if let Some(p) = self.port {
            w.put_u16(p);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.signaling_method > 7 {
            Err(IeError::invalid(
                "On-path N6 Connection Information",
                "Signaling method is 3 bits",
            ))
        } else {
            Ok(())
        }
    }
}

bitmap_ie! {
    /// Packet Inspection functionality (clause 8.2.250): the packet inspection capabilities of the UPF.
    PacketInspectionFunctionality, type 360, "Packet Inspection functionality", min 1;
    /// Bit 1, IP filter Based packet Detection (SDF Filter IE).
    IPBD = (5, 1);
    /// Bit 2, MAC filter based packet Detection (Ethernet Packet Filter IE).
    MACD = (5, 2);
    /// Bit 3, Deep Packet Inspection Detection.
    DPID = (5, 3);
}

bytes_ie! {
    /// Header Detection Reference (clause 8.2.251): refers to a UPF configuration (`hDetectionReference` of TS 29.514).
    HeaderDetectionReference, type 364, "Header Detection Reference"
}

bytes_ie! {
    /// Header Detection Support Information (clause 8.2.252): dynamic information needed to detect the headers (`hDetectionSuppInfo`).
    HeaderDetectionSupportInformation, type 365, "Header Detection Support Information"
}

int_ie! {
    /// Reporting Endpoint ID (clause 8.2.253).
    ReportingEndpointId, type 366, "Reporting Endpoint ID", u8
}

bytes_ie! {
    /// Header Handling Control Reference (clause 8.2.254): refers to a UPF header handling configuration (`hHndlgCtrlRef`).
    HeaderHandlingControlReference, type 367, "Header Handling Control Reference"
}

bits_ie! {
    /// Header Handling Action (clause 8.2.255, Table 8.2.255-2): 4 bits.
    HeaderHandlingAction, type 368, "Header Handling Action", mask 0x0f
}

impl HeaderHandlingAction {
    /// Detect a header field.
    pub const DETECT: Self = Self(0);
    pub const REMOVE: Self = Self(1);
    pub const REPLACE: Self = Self(2);
    pub const INSERT: Self = Self(3);
}

bytes_ie! {
    /// Header Information (clause 8.2.256): refers to a UPF configuration that says how to identify or build a header field (`hInfo`).
    HeaderInformation, type 369, "Header Information"
}

bytes_ie! {
    /// Header Value (clause 8.2.257): the value of the header field (`hVal`).
    HeaderValue, type 370, "Header Value"
}

bits_ie! {
    /// Header Handling Condition (clause 8.2.258, Table 8.2.258-2): 4 bits.
    HeaderHandlingCondition, type 371, "Header Handling Condition", mask 0x0f
}

impl HeaderHandlingCondition {
    pub const EVERY_MATCH: Self = Self(0);
    pub const FIRST_MATCH_ONLY: Self = Self(1);
}

int_ie! {
    /// Header Handling Control ID (clause 8.2.259).
    HeaderHandlingControlId, type 372, "Header Handling Control ID", u8
}

int_ie! {
    /// Header Handling Control Rule ID (clause 8.2.260).
    HeaderHandlingControlRuleId, type 373, "Header Handling Control Rule ID", u8
}

bitmap_ie! {
    /// Header Handling Reporting Indication (clause 8.2.266).
    HeaderHandlingReportingIndication, type 380, "Header Handling Reporting Indication", min 1;
    /// Bit 1, One Time Report Indication: only the first occurrence per data flow with the same header information is reported.
    OTRI = (5, 1);
}
