//! IEs of the association and node level: SMF/CP addresses, SMF Set ID, UE IP pool, group identifiers, offending IE, vendor-specific
//! node report, 5GS UP node ID, 3GPP interface type.

use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::macros::uint_ie;
use crate::util::{read_addrs, write_addrs};
use crate::{Fqdn, Ie, IeError};

uint_ie! {
    /// Offending IE (clause 8.2.22): the type of the IE that made a request fail (a mandatory or conditional IE that is faulty or missing).
    OffendingIe, type 40, "Offending IE", u16
}

/// Offending IE Information (clause 8.2.185): the type **and value** of the IE that caused a failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OffendingIeInformation {
    pub ie_type: u16,
    pub value: Vec<u8>,
}

impl Ie for OffendingIeInformation {
    const TYPE: u16 = 274;
    const NAME: &'static str = "Offending IE Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        Ok(OffendingIeInformation {
            ie_type: r.u16()?,
            value: r.rest().to_vec(),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u16(self.ie_type);
        w.put_bytes(&self.value);
        Ok(())
    }
}

/// SMF Set ID (clause 8.2.131): the FQDN of an SMF set. Octet 5 is spare, the FQDN is in DNS label form (see [`Fqdn`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SmfSetId(pub Fqdn);

impl Ie for SmfSetId {
    const TYPE: u16 = 180;
    const NAME: &'static str = "SMF Set ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        r.skip(1)?;
        Ok(SmfSetId(Fqdn::from_wire(r.rest())?))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(0);
        w.put_bytes(self.0.as_wire());
        Ok(())
    }
}

/// Alternative SMF IP Address (clause 8.2.129): another SMF of the set the UP function can reselect. V6 = bit 1, V4 = bit 2,
/// PPE (Preferred PFCP Entity) = bit 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlternativeSmfIpAddress {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// PPE: the UPF shall prefer this address when it reselects a PFCP entity (clauses 5.22.2 and 5.22.3).
    pub preferred: bool,
}

impl Ie for AlternativeSmfIpAddress {
    const TYPE: u16 = 178;
    const NAME: &'static str = "Alternative SMF IP Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (ipv4, ipv6) = read_addrs(&mut r, f & 0x02 != 0, f & 0x01 != 0)?;
        Ok(AlternativeSmfIpAddress {
            ipv4,
            ipv6,
            preferred: f & 0x04 != 0,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.ipv6.is_some())
                | u8::from(self.ipv4.is_some()) << 1
                | u8::from(self.preferred) << 2,
        );
        write_addrs(w, self.ipv4, self.ipv6);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(IeError::invalid(
                "Alternative SMF IP Address",
                "an IPv4 and/or an IPv6 address shall be present",
            ));
        }
        Ok(())
    }
}

macro_rules! ip_pair_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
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
                let (ipv4, ipv6) = read_addrs(&mut r, f & 0x02 != 0, f & 0x01 != 0)?;
                Ok($name { ipv4, ipv6 })
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                w.put_u8(u8::from(self.ipv6.is_some()) | u8::from(self.ipv4.is_some()) << 1);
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

ip_pair_ie! {
    /// CP PFCP Entity IP Address (clause 8.2.135): the IP address of the CP PFCP entity (used by a UP function for session restoration).
    /// V6 = bit 1, V4 = bit 2.
    CpPfcpEntityIpAddress, type 185, "CP PFCP Entity IP Address"
}

ip_pair_ie! {
    /// CP IP Address (clause 8.2.199): an IP address of a CP function, e.g. in the PFCP Session Restoration (clause 5.22.4).
    /// V6 = bit 1, V4 = bit 2.
    CpIpAddress, type 292, "CP IP Address"
}

/// UE IP address Pool Identity (clause 8.2.128): the name of an IP pool of the UP function, an OctetString with a 2-octet length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UeIpAddressPoolIdentity(pub Vec<u8>);

impl Ie for UeIpAddressPoolIdentity {
    const TYPE: u16 = 177;
    const NAME: &'static str = "UE IP address Pool Identity";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let n = usize::from(r.u16()?);
        Ok(UeIpAddressPoolIdentity(r.bytes(n)?.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let n = u16::try_from(self.0.len()).map_err(|_| {
            IeError::invalid("UE IP address Pool Identity", "longer than 65535 octets")
        })?;
        w.put_u16(n);
        w.put_bytes(&self.0);
        Ok(())
    }
}

/// Group Id (clause 8.2.198): a globally unique identifier of a group as an OctetString (may be coded like an NfInstanceId, TS 29.571).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupId(pub Vec<u8>);

impl Ie for GroupId {
    const TYPE: u16 = 291;
    const NAME: &'static str = "Group ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(GroupId(data.to_vec()))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.0);
        Ok(())
    }
}

/// Vendor-Specific Node Report Type (clause 8.2.217): which vendor-specific node reports a PFCP Node Report Request carries. The bits
/// after the Enterprise ID mean whatever that vendor or standards body says; at least one shall be set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VendorSpecificNodeReportType {
    pub enterprise_id: u16,
    /// Octet 7 and the following octets; at least one.
    pub bitmask: Vec<u8>,
}

impl Ie for VendorSpecificNodeReportType {
    const TYPE: u16 = 320;
    const NAME: &'static str = "Vendor-Specific Node Report Type";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let enterprise_id = r.u16()?;
        let first = r.u8()?;
        let mut bitmask = vec![first];
        bitmask.extend_from_slice(r.rest());
        Ok(VendorSpecificNodeReportType {
            enterprise_id,
            bitmask,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u16(self.enterprise_id);
        w.put_bytes(&self.bitmask);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.bitmask.iter().all(|&b| b == 0) {
            return Err(IeError::invalid(
                "Vendor-Specific Node Report Type",
                "at least one bit shall be set",
            ));
        }
        Ok(())
    }
}

/// 5GS User Plane Node ID (clause 8.2.143): the Bridge ID (IEEE TSN) or Router ID (DetNet) of a UPF acting as a bridge or router.
/// The BID flag (bit 1) says whether the 64-bit value is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserPlaneNodeId5gs {
    pub node_id: Option<u64>,
}

impl Ie for UserPlaneNodeId5gs {
    const TYPE: u16 = 198;
    const NAME: &'static str = "5GS User Plane Node ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        Ok(UserPlaneNodeId5gs {
            node_id: if f & 1 != 0 { Some(r.u64()?) } else { None },
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(u8::from(self.node_id.is_some()));
        if let Some(v) = self.node_id {
            w.put_u64(v);
        }
        Ok(())
    }
}

/// 3GPP Interface Type (clause 8.2.118, Table 8.2.118-1): the 3GPP interface behind a Source or Destination Interface; a 6-bit value
/// (the figure draws 7 bits for it, the text and Table 8.2.118-1 say 6: bits 8 and 7 are spare). Values 32 to 63 are spare and kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceType3gpp(pub u8);

macro_rules! interface_types {
    ($($id:ident = $v:expr, $text:expr;)*) => {
        impl InterfaceType3gpp {
            $(pub const $id: InterfaceType3gpp = InterfaceType3gpp($v);)*

            /// The name in Table 8.2.118-1, `None` for a spare value.
            pub fn name(self) -> Option<&'static str> {
                match self.0 { $($v => Some($text),)* _ => None }
            }
        }
    };
}

interface_types! {
    S1_U = 0, "S1-U";
    S5_S8_U = 1, "S5/S8-U";
    S4_U = 2, "S4-U";
    S11_U = 3, "S11-U";
    S12 = 4, "S12";
    GN_GP_U = 5, "Gn/Gp-U";
    S2A_U = 6, "S2a-U";
    S2B_U = 7, "S2b-U";
    ENODEB_DL_FORWARDING = 8, "eNodeB GTP-U interface for DL data forwarding";
    ENODEB_UL_FORWARDING = 9, "eNodeB GTP-U interface for UL data forwarding";
    SGW_UPF_DL_FORWARDING = 10, "SGW/UPF GTP-U interface for DL data forwarding";
    N3_3GPP_ACCESS = 11, "N3 3GPP Access";
    N3_TRUSTED_NON_3GPP = 12, "N3 Trusted Non-3GPP Access";
    N3_UNTRUSTED_NON_3GPP = 13, "N3 Untrusted Non-3GPP Access";
    N3_DATA_FORWARDING = 14, "N3 for data forwarding";
    N9 = 15, "N9 (or N9 for non-roaming)";
    SGI = 16, "SGi";
    N6 = 17, "N6";
    N19 = 18, "N19";
    S8_U = 19, "S8-U";
    GP_U = 20, "Gp-U";
    N9_ROAMING = 21, "N9 for roaming";
    IU_U = 22, "Iu-U";
    N9_DATA_FORWARDING = 23, "N9 for data forwarding";
    SXA_U = 24, "Sxa-U";
    SXB_U = 25, "Sxb-U";
    SXC_U = 26, "Sxc-U";
    N4_U = 27, "N4-U";
    SGW_UPF_UL_FORWARDING = 28, "SGW/UPF GTP-U interface for UL data forwarding";
    N6MB_NMB9 = 29, "N6mb/Nmb9";
    N3MB = 30, "N3mb";
    N19MB = 31, "N19mb";
}

impl core::fmt::Debug for InterfaceType3gpp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(n) => write!(f, "InterfaceType3gpp({} {n})", self.0),
            None => write!(f, "InterfaceType3gpp({} spare)", self.0),
        }
    }
}

impl Ie for InterfaceType3gpp {
    const TYPE: u16 = 160;
    const NAME: &'static str = "3GPP Interface Type";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(InterfaceType3gpp(Reader::new(data).u8()? & 0x3f))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 63 {
            Err(IeError::invalid(
                "3GPP Interface Type",
                "the value is 6 bits",
            ))
        } else {
            Ok(())
        }
    }
}
