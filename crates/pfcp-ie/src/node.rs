//! Node and session identity: Node ID, F-SEID, FQ-CSID, Recovery Time Stamp, Time Stamp, Remote GTP-U Peer and the two small IEs it
//! embeds (Destination Interface, Network Instance).

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Seid, Writer};

use crate::util::{read_addrs, write_addrs};
use crate::{Fqdn, Ie, IeError, NtpTimestamp};

/// Node ID (clause 8.2.38): who a PFCP node is, as an IPv4 address, an IPv6 address or an FQDN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NodeId {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    /// In DNS label form without the trailing zero octet (see [`Fqdn`]).
    Fqdn(Fqdn),
}

impl Ie for NodeId {
    const TYPE: u16 = 60;
    const NAME: &'static str = "Node ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let kind = r.u8()? & 0x0f;
        match kind {
            0 => Ok(NodeId::Ipv4(Ipv4Addr::from(r.u32()?))),
            1 => Ok(NodeId::Ipv6(read_addrs(&mut r, false, true)?.1.unwrap())),
            2 => Ok(NodeId::Fqdn(Fqdn::from_wire(r.rest())?)),
            _ => Err(IeError::invalid(
                "Node ID",
                "Node ID Type 3 to 15 is spare (Table 8.2.38-2)",
            )),
        }
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match self {
            NodeId::Ipv4(a) => {
                w.put_u8(0);
                w.put_bytes(&a.octets());
            }
            NodeId::Ipv6(a) => {
                w.put_u8(1);
                w.put_bytes(&a.octets());
            }
            NodeId::Fqdn(f) => {
                w.put_u8(2);
                w.put_bytes(f.as_wire());
            }
        }
        Ok(())
    }
}

impl From<Ipv4Addr> for NodeId {
    fn from(a: Ipv4Addr) -> Self {
        NodeId::Ipv4(a)
    }
}

impl From<Ipv6Addr> for NodeId {
    fn from(a: Ipv6Addr) -> Self {
        NodeId::Ipv6(a)
    }
}

/// F-SEID (clause 8.2.37): a session endpoint identifier together with the IP address of the node that allocated it. At least one of
/// the two addresses shall be present. Flags: bit 1 = V6, bit 2 = V4 (the reverse of the F-TEID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fseid {
    pub seid: Seid,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl Ie for Fseid {
    const TYPE: u16 = 57;
    const NAME: &'static str = "F-SEID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let flags = r.u8()?;
        let seid = Seid(r.u64()?);
        let (ipv4, ipv6) = read_addrs(&mut r, flags & 0x02 != 0, flags & 0x01 != 0)?;
        Ok(Fseid { seid, ipv4, ipv6 })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.ipv4.is_some()) << 1 | u8::from(self.ipv6.is_some()));
        w.put_u64(self.seid.0);
        write_addrs(w, self.ipv4, self.ipv6);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(IeError::invalid(
                "F-SEID",
                "at least one of V4 and V6 shall be set (clause 8.2.37)",
            ));
        }
        Ok(())
    }
}

/// The node address of an FQ-CSID (clause 8.2.43): Node-ID Type 0, 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsidNodeAddress {
    /// Type 0: a global unicast IPv4 address.
    Ipv4(Ipv4Addr),
    /// Type 1: a global unicast IPv6 address.
    Ipv6(Ipv6Addr),
    /// Type 2: 20 bits `MCC * 1000 + MNC` followed by a 12-bit node number the operator assigns. The raw 32-bit value; see
    /// [`CsidNodeAddress::from_parts`].
    MccMncNode(u32),
}

impl CsidNodeAddress {
    /// A type 2 address from `MCC * 1000 + MNC` (below 2^20) and the operator's 12-bit node number (below 4096).
    pub fn from_parts(mcc_mnc: u32, node: u16) -> Result<Self, IeError> {
        if mcc_mnc >= 1 << 20 || node >= 1 << 12 {
            return Err(IeError::invalid(
                "FQ-CSID",
                "MCC*1000+MNC needs 20 bits and the node number 12 bits",
            ));
        }
        Ok(CsidNodeAddress::MccMncNode(mcc_mnc << 12 | u32::from(node)))
    }

    /// For a type 2 address: `(MCC * 1000 + MNC, node number)`.
    pub fn parts(&self) -> Option<(u32, u16)> {
        match self {
            CsidNodeAddress::MccMncNode(v) => Some((v >> 12, (v & 0xfff) as u16)),
            _ => None,
        }
    }
}

/// Node Type of an FQ-CSID (Table 8.2.43-2). Values 6 to 15 are spare and kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsidNodeType(pub u8);

impl CsidNodeType {
    pub const MME: CsidNodeType = CsidNodeType(0);
    pub const SGW_C: CsidNodeType = CsidNodeType(1);
    pub const PGW_C_SMF: CsidNodeType = CsidNodeType(2);
    pub const EPDG: CsidNodeType = CsidNodeType(3);
    pub const TWAN: CsidNodeType = CsidNodeType(4);
    pub const PGW_U_SGW_U_UPF: CsidNodeType = CsidNodeType(5);
}

/// The content of an FQ-CSID that names a node and its connection set identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CsidSet {
    pub node: CsidNodeAddress,
    /// 0 to 15 CSIDs. More than one only in a PFCP Session Deletion Request; none, with an all-zero node address, in a Session
    /// Modification Request to remove the FQ-CSID of that node type.
    pub csids: Vec<u16>,
    pub node_type: CsidNodeType,
}

/// Fully qualified PDN Connection Set Identifier (clause 8.2.43).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FqCsid {
    /// An FQ-CSID IE with a null length: in a Session Modification Request it removes all the FQ-CSIDs of the session.
    RemoveAll,
    Set(CsidSet),
}

impl Ie for FqCsid {
    const TYPE: u16 = 65;
    const NAME: &'static str = "FQ-CSID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        if data.is_empty() {
            return Ok(FqCsid::RemoveAll);
        }
        let mut r = Reader::new(data);
        let b = r.u8()?;
        let count = usize::from(b & 0x0f);
        let node = match b >> 4 {
            0 => CsidNodeAddress::Ipv4(Ipv4Addr::from(r.u32()?)),
            1 => CsidNodeAddress::Ipv6(read_addrs(&mut r, false, true)?.1.unwrap()),
            2 => CsidNodeAddress::MccMncNode(r.u32()?),
            _ => {
                return Err(IeError::invalid(
                    "FQ-CSID",
                    "FQ-CSID Node-ID Type 3 to 15 is reserved",
                ));
            }
        };
        let csids = (0..count).map(|_| r.u16()).collect::<Result<Vec<_>, _>>()?;
        let node_type = CsidNodeType(r.u8()? & 0x0f);
        Ok(FqCsid::Set(CsidSet {
            node,
            csids,
            node_type,
        }))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let FqCsid::Set(s) = self else { return Ok(()) };
        let (kind, n) = match s.node {
            CsidNodeAddress::Ipv4(_) => (0u8, 4),
            CsidNodeAddress::Ipv6(_) => (1, 16),
            CsidNodeAddress::MccMncNode(_) => (2, 4),
        };
        let _ = n;
        w.put_u8(kind << 4 | s.csids.len() as u8);
        match s.node {
            CsidNodeAddress::Ipv4(a) => w.put_bytes(&a.octets()),
            CsidNodeAddress::Ipv6(a) => w.put_bytes(&a.octets()),
            CsidNodeAddress::MccMncNode(v) => w.put_u32(v),
        }
        for c in &s.csids {
            w.put_u16(*c);
        }
        w.put_u8(s.node_type.0 & 0x0f);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if let FqCsid::Set(s) = self {
            if s.csids.len() > 15 {
                return Err(IeError::invalid(
                    "FQ-CSID",
                    "at most 15 CSIDs fit the 4-bit count",
                ));
            }
            if s.node_type.0 > 15 {
                return Err(IeError::invalid("FQ-CSID", "Node Type is a 4-bit value"));
            }
        }
        Ok(())
    }
}

macro_rules! ntp_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub NtpTimestamp);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(NtpTimestamp(Reader::new(data).u32()?)))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                w.put_u32((self.0).0);
                Ok(())
            }
        }
    };
}

ntp_ie! {
    /// Recovery Time Stamp (clause 8.2.65): when the PFCP entity started, in NTP seconds. A changed value in a later Association Setup
    /// or Heartbeat tells the peer that the node restarted.
    RecoveryTimeStamp, type 96, "Recovery Time Stamp"
}

ntp_ie! {
    /// Time Stamp (clause 8.2.114): the time at which an event or operation occurred, in NTP seconds.
    TimeStamp, type 156, "Time Stamp"
}

/// Destination Interface (clause 8.2.24, Table 8.2.24-1): 4 bits; the constants are the defined values, 6 to 15 are spare and kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DestinationInterface(pub u8);

impl DestinationInterface {
    /// Downlink traffic direction.
    pub const ACCESS: DestinationInterface = DestinationInterface(0);
    /// Uplink traffic direction.
    pub const CORE: DestinationInterface = DestinationInterface(1);
    pub const SGI_LAN_N6_LAN: DestinationInterface = DestinationInterface(2);
    pub const CP_FUNCTION: DestinationInterface = DestinationInterface(3);
    pub const LI_FUNCTION: DestinationInterface = DestinationInterface(4);
    pub const VN_5G_INTERNAL: DestinationInterface = DestinationInterface(5);
}

impl core::fmt::Debug for DestinationInterface {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = match self.0 {
            0 => "Access",
            1 => "Core",
            2 => "SGi-LAN/N6-LAN",
            3 => "CP-Function",
            4 => "LI Function",
            5 => "5G VN Internal",
            _ => "spare",
        };
        write!(f, "DestinationInterface({} {n})", self.0)
    }
}

impl Ie for DestinationInterface {
    const TYPE: u16 = 42;
    const NAME: &'static str = "Destination Interface";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(DestinationInterface(Reader::new(data).u8()? & 0x0f))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 15 {
            Err(IeError::invalid(
                "Destination Interface",
                "the Interface value is 4 bits",
            ))
        } else {
            Ok(())
        }
    }
}

/// Network Instance (clause 8.2.4): an OctetString that identifies a network instance (PDN instance) in the UP function, "encoded as
/// a Domain Name or an Access Point Name as per clause 9.1 of TS 23.003" (**verify**: TS 23.003 is local now, but the choice between
/// the forms is left to the operators; this type does not interpret the bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct NetworkInstance(pub Vec<u8>);

impl NetworkInstance {
    /// A name in DNS label form, e.g. `internet.mnc001.mcc001.gprs`.
    pub fn from_dotted(name: &str) -> Result<Self, IeError> {
        Ok(NetworkInstance(Fqdn::from_dotted(name)?.as_wire().to_vec()))
    }

    /// The dotted form if the value is in DNS label form, `None` if it is anything else (some implementations send plain ASCII).
    pub fn to_dotted(&self) -> Option<String> {
        Fqdn::from_wire(&self.0).ok().map(|f| f.to_dotted())
    }
}

impl core::fmt::Debug for NetworkInstance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.to_dotted() {
            Some(d) => write!(f, "NetworkInstance({d})"),
            None => write!(f, "NetworkInstance({:02x?})", self.0),
        }
    }
}

impl Ie for NetworkInstance {
    const TYPE: u16 = 22;
    const NAME: &'static str = "Network Instance";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(NetworkInstance(data.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.0);
        Ok(())
    }
}

/// Remote GTP-U Peer (clause 8.2.70): a GTP-U peer reported in a path failure/recovery report or restart report, or a peer to monitor.
/// Flags: V6 bit 1, V4 bit 2, DI bit 3, NI bit 4, RTS bit 5. At least one address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemoteGtpuPeer {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub destination_interface: Option<DestinationInterface>,
    pub network_instance: Option<NetworkInstance>,
    /// The Recovery Timestamp of the peer GTP-U entity (encoded as the Time Stamp IE value).
    pub recovery_timestamp: Option<NtpTimestamp>,
}

impl Ie for RemoteGtpuPeer {
    const TYPE: u16 = 103;
    const NAME: &'static str = "Remote GTP-U Peer";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 0x02 != 0, f & 0x01 != 0)?;
        let destination_interface = if f & 0x04 != 0 {
            let n = usize::from(r.u16()?);
            Some(DestinationInterface::decode_value(r.bytes(n)?)?)
        } else {
            None
        };
        let network_instance = if f & 0x08 != 0 {
            let n = usize::from(r.u16()?);
            Some(NetworkInstance::decode_value(r.bytes(n)?)?)
        } else {
            None
        };
        let recovery_timestamp = if f & 0x10 != 0 {
            Some(NtpTimestamp(r.u32()?))
        } else {
            None
        };
        Ok(RemoteGtpuPeer {
            ipv4,
            ipv6,
            destination_interface,
            network_instance,
            recovery_timestamp,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ipv6.is_some())
                | u8::from(self.ipv4.is_some()) << 1
                | u8::from(self.destination_interface.is_some()) << 2
                | u8::from(self.network_instance.is_some()) << 3
                | u8::from(self.recovery_timestamp.is_some()) << 4,
        );
        write_addrs(w, self.ipv4, self.ipv6);
        if let Some(d) = &self.destination_interface {
            w.put_u16(1);
            d.encode_value(w)?;
        }
        if let Some(n) = &self.network_instance {
            let len = u16::try_from(n.0.len())
                .map_err(|_| IeError::invalid("Remote GTP-U Peer", "Network Instance too long"))?;
            w.put_u16(len);
            n.encode_value(w)?;
        }
        if let Some(t) = self.recovery_timestamp {
            w.put_u32(t.0);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(IeError::invalid(
                "Remote GTP-U Peer",
                "either V4 or V6 shall be set (clause 8.2.70)",
            ));
        }
        if let Some(d) = &self.destination_interface {
            d.validate()?;
        }
        Ok(())
    }
}
