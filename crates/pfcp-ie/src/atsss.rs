//! ATSSS (access traffic steering, switching and splitting) and MPQUIC IEs, plus access availability.

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::bits_ie;
use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError, Mac, Qfi};

bits_ie! {
    /// Steering Functionality (clause 8.2.124, Table 8.2.124-1): 4 bits.
    SteeringFunctionality, type 171, "Steering Functionality", mask 0x0f
}

impl SteeringFunctionality {
    pub const ATSSS_LL: Self = Self(0);
    pub const MPTCP: Self = Self(1);
    pub const MPQUIC_UDP: Self = Self(2);
    pub const MPQUIC_IP: Self = Self(3);
    pub const MPQUIC_E: Self = Self(4);
}

bits_ie! {
    /// Steering Mode (clause 8.2.125, Table 8.2.125-1): 4 bits.
    SteeringMode, type 172, "Steering Mode", mask 0x0f
}

impl SteeringMode {
    pub const ACTIVE_STANDBY: Self = Self(0);
    pub const SMALLEST_DELAY: Self = Self(1);
    pub const LOAD_BALANCING: Self = Self(2);
    pub const PRIORITY_BASED: Self = Self(3);
    pub const REDUNDANT: Self = Self(4);
}

bits_ie! {
    /// Priority (clause 8.2.127, Table 8.2.127-1): 4 bits; active / standby access, or high / low priority.
    Priority, type 174, "Priority", mask 0x0f
}

impl Priority {
    pub const ACTIVE: Self = Self(0);
    pub const STANDBY: Self = Self(1);
    pub const NO_STANDBY: Self = Self(2);
    pub const HIGH: Self = Self(3);
    pub const LOW: Self = Self(4);
    pub const PRIMARY: Self = Self(5);
    pub const SECONDARY: Self = Self(6);
}

/// Weight (clause 8.2.126): the percentage of traffic over one access, 0 to 100; other values "shall be considered as 0".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Weight(pub u8);

impl Weight {
    pub fn percent(self) -> u8 {
        if self.0 <= 100 { self.0 } else { 0 }
    }
}

impl Ie for Weight {
    const TYPE: u16 = 173;
    const NAME: &'static str = "Weight";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(Weight(Reader::new(data).u8()?))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 100 {
            return Err(IeError::invalid(
                "Weight",
                "a percentage: 0 to 100 (other values are read as 0, so none is sent)",
            ));
        }
        Ok(())
    }
}

bits_ie! {
    /// Transport Mode (clause 8.2.227, Table 8.2.227-1): 4 bits; 0 datagram mode 1, 1 datagram mode 2, 2 stream mode.
    TransportMode, type 333, "Transport Mode", mask 0x0f
}

bitmap_ie! {
    /// MPTCP Control Information (clause 8.2.154).
    MptcpControlInformation, type 222, "MPTCP Control Information", min 1;
    /// Bit 1, Transport Converter Indication (RFC 8803).
    TCI = (5, 1);
}

bitmap_ie! {
    /// ATSSS-LL Control Information (clause 8.2.155).
    AtsssLlControlInformation, type 223, "ATSSS-LL Control Information", min 1;
    /// Bit 1, the ATSSS-LL steering functionality is required.
    LLI = (5, 1);
}

bitmap_ie! {
    /// ATSSS-LL Information (clause 8.2.160).
    AtsssLlInformation, type 231, "ATSSS-LL Information", min 1;
    /// Bit 1, resources for ATSSS-LL steering have been allocated.
    LLI = (5, 1);
}

bitmap_ie! {
    /// MPQUIC Control Information (clause 8.2.225): the required proxy type. At least one bit shall be set.
    MpquicControlInformation, type 330, "MPQUIC Control Information", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("MPQUIC Control Information", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, CONNECT-UDP.
    CUDP = (5, 1);
    /// Bit 2, CONNECT-IP.
    CIP = (5, 2);
    /// Bit 3, CONNECT-Ethernet.
    CETH = (5, 3);
}

bitmap_ie! {
    /// Multipath Applicable Indication (clause 8.2.181): marks a PDR that detects multipath-capable traffic.
    MultipathApplicableIndication, type 265, "Multipath Applicable Indication", min 1;
    /// Bit 1, MPTCP Applicable Indication.
    MTAI = (5, 1);
    /// Bit 2, MPQUIC Applicable Indication.
    MQAI = (5, 2);
}

bitmap_ie! {
    /// Steering Mode Indicator (clause 8.2.197).
    SteeringModeIndicator, type 289, "Steering Mode Indicator", min 1;
    @check |s| {
        if s.contains(SteeringModeIndicator::ALBI) && s.contains(SteeringModeIndicator::UEAI) {
            return Err(IeError::invalid("Steering Mode Indicator", "ALBI and UEAI shall not both be set"));
        }
        Ok(())
    }
    /// Bit 1, Autonomous Load Balancing Indicator: autonomous load balancing is allowed.
    ALBI = (5, 1);
    /// Bit 2, UE Assistance Indicator: UE-assisted operation is allowed.
    UEAI = (5, 2);
}

bitmap_ie! {
    /// Requested Access Availability Information (clause 8.2.152). At least one bit shall be set.
    RequestedAccessAvailabilityInformation, type 217, "Requested Access Availability Information", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Requested Access Availability Information", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Request to Report Change in Access availability.
    RRCA = (5, 1);
}

/// Access Availability Information (clause 8.2.153): an access type (bits 2-1: 0 = 3GPP, 1 = non-3GPP) and whether it became available
/// (bits 4-3: 0 = unavailable, 1 = available). Spare values are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessAvailabilityInformation {
    pub access_type: u8,
    pub availability_status: u8,
}

impl AccessAvailabilityInformation {
    pub const ACCESS_3GPP: u8 = 0;
    pub const ACCESS_NON_3GPP: u8 = 1;
    pub const BECAME_UNAVAILABLE: u8 = 0;
    pub const BECAME_AVAILABLE: u8 = 1;
}

impl Ie for AccessAvailabilityInformation {
    const TYPE: u16 = 219;
    const NAME: &'static str = "Access Availability Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let b = Reader::new(data).u8()?;
        Ok(AccessAvailabilityInformation {
            access_type: b & 3,
            availability_status: b >> 2 & 3,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.availability_status << 2 | self.access_type);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.access_type > 3 || self.availability_status > 3 {
            return Err(IeError::invalid(
                "Access Availability Information",
                "both fields are 2 bits",
            ));
        }
        Ok(())
    }
}

/// PMF Control Information (clause 8.2.156). Flags: PMFI bit 1, DRTTI bit 2, PQPM bit 3; with PQPM, a count and that many QFIs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PmfControlInformation {
    /// PMFI: the PMF functionality is required.
    pub pmf: bool,
    /// DRTTI: PMF RTT measurements are not allowed.
    pub disallow_rtt: bool,
    /// PQPM: per QoS flow performance measurement applies, over these QoS flows.
    pub per_qos_flow: Option<Vec<Qfi>>,
}

impl Ie for PmfControlInformation {
    const TYPE: u16 = 224;
    const NAME: &'static str = "PMF Control Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let per_qos_flow = if f & 4 != 0 {
            let n = r.u8()?;
            Some(
                (0..n)
                    .map(|_| r.u8().map(|b| Qfi(b & 0x3f)))
                    .collect::<Result<Vec<_>, _>>()?,
            )
        } else {
            None
        };
        Ok(PmfControlInformation {
            pmf: f & 1 != 0,
            disallow_rtt: f & 2 != 0,
            per_qos_flow,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.pmf)
                | u8::from(self.disallow_rtt) << 1
                | u8::from(self.per_qos_flow.is_some()) << 2,
        );
        if let Some(l) = &self.per_qos_flow {
            w.put_u8(
                u8::try_from(l.len()).map_err(|_| {
                    IeError::invalid("PMF Control Information", "more than 255 QFIs")
                })?,
            );
            for q in l {
                w.put_u8(q.0);
            }
        }
        Ok(())
    }
}

/// The address of a multipath proxy in the UPF: MPTCP (clause 8.2.157) or MPQUIC (clause 8.2.226). Flags: V4 bit 1, V6 bit 2; octet 6
/// is the proxy type (for MPTCP the value of TS 24.193 clause 6.1.4), then the port and the address(es).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyAddress {
    pub proxy_type: u8,
    pub port: u16,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl ProxyAddress {
    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let proxy_type = r.u8()?;
        let port = r.u16()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 1 != 0, f & 2 != 0)?;
        Ok(ProxyAddress {
            proxy_type,
            port,
            ipv4,
            ipv6,
        })
    }

    fn encode(&self, w: &mut Writer) {
        w.put_u8(u8::from(self.ipv4.is_some()) | u8::from(self.ipv6.is_some()) << 1);
        w.put_u8(self.proxy_type);
        w.put_u16(self.port);
        write_addrs(w, self.ipv4, self.ipv6);
    }
}

macro_rules! proxy_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub ProxyAddress);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(ProxyAddress::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w);
                Ok(())
            }

            fn validate(&self) -> Result<(), IeError> {
                if self.0.ipv4.is_none() && self.0.ipv6.is_none() {
                    return Err(IeError::invalid($label, "an IPv4 and/or an IPv6 address shall be present"));
                }
                Ok(())
            }
        }
    };
}

proxy_ie! {
    /// MPTCP Address Information (clause 8.2.157): the MPTCP proxy address in the UPF.
    MptcpAddressInformation, type 228, "MPTCP Address Information"
}

proxy_ie! {
    /// MPQUIC Address Information (clause 8.2.226): the MPQUIC proxy address in the UPF.
    MpquicAddressInformation, type 332, "MPQUIC Address Information"
}

/// Link-Specific Multipath IP Address (clause 8.2.158): the link-specific addresses for the 3GPP access (V4 bit 1, V6 bit 2) and the
/// non-3GPP access (NV4 bit 3, NV6 bit 4), in the order 3GPP IPv4, 3GPP IPv6, non-3GPP IPv4, non-3GPP IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LinkSpecificMultipathIpAddress {
    pub ipv4_3gpp: Option<Ipv4Addr>,
    pub ipv6_3gpp: Option<Ipv6Addr>,
    pub ipv4_non_3gpp: Option<Ipv4Addr>,
    pub ipv6_non_3gpp: Option<Ipv6Addr>,
}

impl Ie for LinkSpecificMultipathIpAddress {
    const TYPE: u16 = 229;
    const NAME: &'static str = "Link-Specific Multipath IP Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4_3gpp, ipv6_3gpp) = read_addrs(&mut r, f & 1 != 0, f & 2 != 0)?;
        let (ipv4_non_3gpp, ipv6_non_3gpp) = read_addrs(&mut r, f & 4 != 0, f & 8 != 0)?;
        Ok(LinkSpecificMultipathIpAddress {
            ipv4_3gpp,
            ipv6_3gpp,
            ipv4_non_3gpp,
            ipv6_non_3gpp,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ipv4_3gpp.is_some())
                | u8::from(self.ipv6_3gpp.is_some()) << 1
                | u8::from(self.ipv4_non_3gpp.is_some()) << 2
                | u8::from(self.ipv6_non_3gpp.is_some()) << 3,
        );
        write_addrs(w, self.ipv4_3gpp, self.ipv6_3gpp);
        write_addrs(w, self.ipv4_non_3gpp, self.ipv6_non_3gpp);
        Ok(())
    }
}

/// PMF Address Information (clause 8.2.159): the Performance Measurement Function's address. Flags: V4 bit 1, V6 bit 2, MAC bit 3. With
/// V4 or V6 there is one address of each present family and two ports (3GPP and non-3GPP access); with MAC, two MAC addresses.
///
/// **verify:** the figure draws the two port fields before the MAC addresses, and the text says the ports come "together with" the IPv4
/// or IPv6 address (and are "for IP PDU session"). Here the ports are therefore present only with V4 or V6, and a MAC-only value is the
/// flag octet and the two MAC addresses (13 octets). Wireshark 4.6.9 reads the ports even when only MAC is set, so the two disagree;
/// only a trace of a real implementation settles it. A peer that sends the ports in the MAC-only form would be misread here (its ports
/// taken for the first octets of the first MAC address); the extension octets at the end are tolerated, so no error would show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PmfAddressInformation {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// `(port for 3GPP access, port for non-3GPP access)`, present when an IP address is.
    pub ports: Option<(u16, u16)>,
    /// `(MAC for 3GPP access, MAC for non-3GPP access)`.
    pub macs: Option<(Mac, Mac)>,
}

impl Ie for PmfAddressInformation {
    const TYPE: u16 = 230;
    const NAME: &'static str = "PMF Address Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 1 != 0, f & 2 != 0)?;
        let ports = if f & 3 != 0 {
            Some((r.u16()?, r.u16()?))
        } else {
            None
        };
        let macs = if f & 4 != 0 {
            let mut m = [[0u8; 6]; 2];
            for slot in &mut m {
                slot.copy_from_slice(r.bytes(6)?);
            }
            Some((Mac(m[0]), Mac(m[1])))
        } else {
            None
        };
        Ok(PmfAddressInformation {
            ipv4,
            ipv6,
            ports,
            macs,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ipv4.is_some())
                | u8::from(self.ipv6.is_some()) << 1
                | u8::from(self.macs.is_some()) << 2,
        );
        write_addrs(w, self.ipv4, self.ipv6);
        if let Some((a, b)) = self.ports {
            w.put_u16(a);
            w.put_u16(b);
        }
        if let Some((a, b)) = self.macs {
            w.put_bytes(&a.0);
            w.put_bytes(&b.0);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let ip = self.ipv4.is_some() || self.ipv6.is_some();
        if ip != self.ports.is_some() {
            return Err(IeError::invalid(
                "PMF Address Information",
                "the two ports are present exactly when an IP address is",
            ));
        }
        Ok(())
    }
}

/// Thresholds (clause 8.2.196): an RTT (flag RTT bit 1, 16 bits, milliseconds) and/or a Packet Loss Rate (flag PLR bit 2, 8 bits,
/// percent). At least one shall be present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Thresholds {
    pub rtt_ms: Option<u16>,
    pub packet_loss_rate: Option<u8>,
}

impl Ie for Thresholds {
    const TYPE: u16 = 288;
    const NAME: &'static str = "Thresholds";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let rtt_ms = if f & 1 != 0 { Some(r.u16()?) } else { None };
        let packet_loss_rate = if f & 2 != 0 { Some(r.u8()?) } else { None };
        Ok(Thresholds {
            rtt_ms,
            packet_loss_rate,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.rtt_ms.is_some()) | u8::from(self.packet_loss_rate.is_some()) << 1);
        if let Some(t) = self.rtt_ms {
            w.put_u16(t);
        }
        if let Some(p) = self.packet_loss_rate {
            w.put_u8(p);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.rtt_ms.is_none() && self.packet_loss_rate.is_none() {
            return Err(IeError::invalid(
                "Thresholds",
                "at least one of RTT and PLR shall be set",
            ));
        }
        if self.packet_loss_rate.is_some_and(|p| p > 100) {
            return Err(IeError::invalid(
                "Thresholds",
                "the Packet Loss Rate is a percentage: 0 to 100 (other values are read as 0, so none is sent)",
            ));
        }
        Ok(())
    }
}
