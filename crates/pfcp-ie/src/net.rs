//! Addressing IEs of the PDI and of 5G VN / multicast: Framed routes, IP Multicast Address, Source IP Address, Number of UE IP
//! Addresses, Local Ingress Tunnel.

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::macros::{bytes_ie, int_ie};
use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError};

bytes_ie! {
    /// Framed-Route (clause 8.2.109): the value part of the RADIUS Framed-Route attribute (RFC 2865), an octet string.
    FramedRoute, type 153, "Framed-Route"
}

int_ie! {
    /// Framed-Routing (clause 8.2.110): the value of the RADIUS Framed-Routing attribute (RFC 2865), an unsigned 32-bit integer.
    FramedRouting, type 154, "Framed-Routing", u32
}

bytes_ie! {
    /// Framed-IPv6-Route (clause 8.2.111): the value part of the RADIUS Framed-IPv6-Route attribute (RFC 3162).
    FramedIpv6Route, type 155, "Framed-IPv6-Route"
}

/// IP Multicast Address (clause 8.2.137): one multicast address, a range of them, or any. Flags: V6 bit 1, V4 bit 2, R bit 3, A bit 4;
/// exactly one of V6, V4 and A is set, and R only with V4 or V6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpMulticastAddress {
    /// A = 1: any IP multicast address.
    Any,
    /// V4 (and R, if `end` is `Some`: a range from `start` to `end`).
    Ipv4 {
        start: Ipv4Addr,
        end: Option<Ipv4Addr>,
    },
    /// V6 (and R, if `end` is `Some`).
    Ipv6 {
        start: Ipv6Addr,
        end: Option<Ipv6Addr>,
    },
}

impl Ie for IpMulticastAddress {
    const TYPE: u16 = 191;
    const NAME: &'static str = "IP Multicast Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (v6, v4, range, any) = (f & 1 != 0, f & 2 != 0, f & 4 != 0, f & 8 != 0);
        if u8::from(v6) + u8::from(v4) + u8::from(any) != 1 {
            return Err(IeError::invalid(
                "IP Multicast Address",
                "exactly one of V6, V4 and A shall be set",
            ));
        }
        if any {
            return Ok(IpMulticastAddress::Any);
        }
        if v4 {
            let (s, _) = read_addrs(&mut r, true, false)?;
            let e = if range {
                read_addrs(&mut r, true, false)?.0
            } else {
                None
            };
            return Ok(IpMulticastAddress::Ipv4 {
                start: s.unwrap(),
                end: e,
            });
        }
        let (_, s) = read_addrs(&mut r, false, true)?;
        let e = if range {
            read_addrs(&mut r, false, true)?.1
        } else {
            None
        };
        Ok(IpMulticastAddress::Ipv6 {
            start: s.unwrap(),
            end: e,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match *self {
            IpMulticastAddress::Any => w.put_u8(0x08),
            IpMulticastAddress::Ipv4 { start, end } => {
                w.put_u8(0x02 | u8::from(end.is_some()) << 2);
                write_addrs(w, Some(start), None);
                write_addrs(w, end, None);
            }
            IpMulticastAddress::Ipv6 { start, end } => {
                w.put_u8(0x01 | u8::from(end.is_some()) << 2);
                write_addrs(w, None, Some(start));
                write_addrs(w, None, end);
            }
        }
        Ok(())
    }
}

/// Source IP Address (clause 8.2.138): a source address with an optional mask (IPv4) or prefix length (IPv6), e.g. 24 for
/// 192.0.2.10/24. Flags: V6 bit 1, V4 bit 2, MPL bit 3. At least one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceIpAddress {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub mask_prefix_length: Option<u8>,
}

impl Ie for SourceIpAddress {
    const TYPE: u16 = 192;
    const NAME: &'static str = "Source IP Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 2 != 0, f & 1 != 0)?;
        let mask_prefix_length = if f & 4 != 0 { Some(r.u8()?) } else { None };
        Ok(SourceIpAddress {
            ipv4,
            ipv6,
            mask_prefix_length,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ipv6.is_some())
                | u8::from(self.ipv4.is_some()) << 1
                | u8::from(self.mask_prefix_length.is_some()) << 2,
        );
        write_addrs(w, self.ipv4, self.ipv6);
        if let Some(m) = self.mask_prefix_length {
            w.put_u8(m);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(IeError::invalid(
                "Source IP Address",
                "an IPv4 and/or an IPv6 address shall be present",
            ));
        }
        Ok(())
    }
}

/// Number of UE IP Addresses (clause 8.2.183): how many IPv4 / IPv6 addresses (flags IPv4 bit 1, IPv6 bit 2), 32 bits each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NumberOfUeIpAddresses {
    pub ipv4: Option<u32>,
    pub ipv6: Option<u32>,
}

impl Ie for NumberOfUeIpAddresses {
    const TYPE: u16 = 268;
    const NAME: &'static str = "Number of UE IP Addresses";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let ipv4 = if f & 1 != 0 { Some(r.u32()?) } else { None };
        let ipv6 = if f & 2 != 0 { Some(r.u32()?) } else { None };
        Ok(NumberOfUeIpAddresses { ipv4, ipv6 })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.ipv4.is_some()) | u8::from(self.ipv6.is_some()) << 1);
        if let Some(n) = self.ipv4 {
            w.put_u32(n);
        }
        if let Some(n) = self.ipv6 {
            w.put_u32(n);
        }
        Ok(())
    }
}

/// Local Ingress Tunnel (clause 8.2.209): a UDP/IP tunnel endpoint, given, or to be assigned by the UP function (CH, set by the CP
/// function only). Flags: V4 bit 1, V6 bit 2, CH bit 3. Exactly one of V4 and V6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalIngressTunnel {
    Assigned {
        udp_port: u16,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    },
    /// CH: no port or address; `ipv4` / `ipv6` say which family the UP function shall use.
    Choose { ipv4: bool, ipv6: bool },
}

impl Ie for LocalIngressTunnel {
    const TYPE: u16 = 308;
    const NAME: &'static str = "Local Ingress Tunnel";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (v4, v6, ch) = (f & 1 != 0, f & 2 != 0, f & 4 != 0);
        if ch {
            return Ok(LocalIngressTunnel::Choose { ipv4: v4, ipv6: v6 });
        }
        let udp_port = r.u16()?;
        let (ipv4, ipv6) = read_addrs(&mut r, v4, v6)?;
        Ok(LocalIngressTunnel::Assigned {
            udp_port,
            ipv4,
            ipv6,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match *self {
            LocalIngressTunnel::Assigned {
                udp_port,
                ipv4,
                ipv6,
            } => {
                w.put_u8(u8::from(ipv4.is_some()) | u8::from(ipv6.is_some()) << 1);
                w.put_u16(udp_port);
                write_addrs(w, ipv4, ipv6);
            }
            LocalIngressTunnel::Choose { ipv4, ipv6 } => {
                w.put_u8(u8::from(ipv4) | u8::from(ipv6) << 1 | 4)
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let (v4, v6) = match *self {
            LocalIngressTunnel::Assigned { ipv4, ipv6, .. } => (ipv4.is_some(), ipv6.is_some()),
            LocalIngressTunnel::Choose { ipv4, ipv6 } => (ipv4, ipv6),
        };
        if v4 != v6 {
            Ok(())
        } else {
            Err(IeError::invalid(
                "Local Ingress Tunnel",
                "exactly one of V4 and V6 shall be set",
            ))
        }
    }
}
