//! Ethernet PDU sessions and 5G VN (clauses 8.2.93 to 8.2.105, 8.2.101): MAC address, VLAN tags, Ethertype, Ethernet filters,
//! MAC addresses detected / removed, user identity.

use core::fmt;

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::int_ie;
use crate::{Ie, IeError};

/// A 48-bit MAC address, in transmission order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mac({self})")
    }
}

impl Mac {
    /// Parse `aa:bb:cc:dd:ee:ff` (or with `-`).
    pub fn parse(s: &str) -> Result<Mac, IeError> {
        let mut out = [0u8; 6];
        let mut n = 0;
        for part in s.split([':', '-']) {
            if n == 6 || part.len() != 2 {
                return Err(IeError::invalid(
                    "MAC address",
                    "not six pairs of hex digits",
                ));
            }
            out[n] = u8::from_str_radix(part, 16)
                .map_err(|_| IeError::invalid("MAC address", "not hexadecimal"))?;
            n += 1;
        }
        if n != 6 {
            return Err(IeError::invalid(
                "MAC address",
                "not six pairs of hex digits",
            ));
        }
        Ok(Mac(out))
    }

    fn read(r: &mut Reader<'_>) -> Result<Mac, IeError> {
        let b = r.bytes(6)?;
        let mut o = [0u8; 6];
        o.copy_from_slice(b);
        Ok(Mac(o))
    }
}

/// One MAC address, or a range of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacMatch {
    /// The address, or the lower end of the range.
    pub address: Mac,
    /// The upper end of a range (USOU / UDES flag).
    pub upper: Option<Mac>,
}

impl MacMatch {
    pub fn single(address: Mac) -> Self {
        MacMatch {
            address,
            upper: None,
        }
    }

    pub fn range(lower: Mac, upper: Mac) -> Self {
        MacMatch {
            address: lower,
            upper: Some(upper),
        }
    }
}

/// MAC address (clause 8.2.93). Flags: SOUR bit 1, DEST bit 2, USOU bit 3 (the source is a range), UDES bit 4 (the destination is a
/// range). The fields are source, destination, upper source, upper destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MacAddress {
    pub source: Option<MacMatch>,
    pub destination: Option<MacMatch>,
}

impl Ie for MacAddress {
    const TYPE: u16 = 133;
    const NAME: &'static str = "MAC address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (sour, dest, usou, udes) = (f & 1 != 0, f & 2 != 0, f & 4 != 0, f & 8 != 0);
        if (usou && !sour) || (udes && !dest) {
            return Err(IeError::invalid(
                "MAC address",
                "an upper address (USOU / UDES) without its lower address (SOUR / DEST)",
            ));
        }
        let src = if sour { Some(Mac::read(&mut r)?) } else { None };
        let dst = if dest { Some(Mac::read(&mut r)?) } else { None };
        let usrc = if usou { Some(Mac::read(&mut r)?) } else { None };
        let udst = if udes { Some(Mac::read(&mut r)?) } else { None };
        Ok(MacAddress {
            source: src.map(|address| MacMatch {
                address,
                upper: usrc,
            }),
            destination: dst.map(|address| MacMatch {
                address,
                upper: udst,
            }),
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let up = |m: &Option<MacMatch>| m.is_some_and(|m| m.upper.is_some());
        w.put_u8(
            u8::from(self.source.is_some())
                | u8::from(self.destination.is_some()) << 1
                | u8::from(up(&self.source)) << 2
                | u8::from(up(&self.destination)) << 3,
        );
        for m in [&self.source, &self.destination].into_iter().flatten() {
            w.put_bytes(&m.address.0);
        }
        for m in [&self.source, &self.destination].into_iter().flatten() {
            if let Some(u) = m.upper {
                w.put_bytes(&u.0);
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.source.is_none() && self.destination.is_none() {
            return Err(IeError::invalid(
                "MAC address",
                "a MAC address value shall be provided",
            ));
        }
        Ok(())
    }
}

/// A VLAN tag as the C-TAG and S-TAG IEs carry it (clauses 8.2.94 and 8.2.95). This is **not** the IEEE 802.1Q layout (NOTE in both
/// clauses). Octet 5 holds the flags that say which fields count: PCP bit 1, DEI bit 2, VID bit 3. Octet 6: VID bits 12 to 9 in bits 8 to
/// 5, DEI in bit 4, PCP in bits 3 to 1; octet 7: VID bits 8 to 1. A field whose flag is clear "shall be ignored" and is not kept.
/// At least one flag shall be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VlanTag {
    /// Priority Code Point, 0 to 7.
    pub pcp: Option<u8>,
    /// Drop Eligible Indicator.
    pub dei: Option<bool>,
    /// VLAN identifier, 0 to 4095.
    pub vid: Option<u16>,
}

impl VlanTag {
    pub(crate) fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let o6 = r.u8()?;
        let o7 = r.u8()?;
        Ok(VlanTag {
            pcp: (f & 1 != 0).then_some(o6 & 0x07),
            dei: (f & 2 != 0).then_some(o6 & 0x08 != 0),
            vid: (f & 4 != 0).then_some(u16::from(o6 >> 4) << 8 | u16::from(o7)),
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), IeError> {
        self.validate()?;
        let vid = self.vid.unwrap_or(0);
        w.put_u8(
            u8::from(self.pcp.is_some())
                | u8::from(self.dei.is_some()) << 1
                | u8::from(self.vid.is_some()) << 2,
        );
        w.put_u8(
            ((vid >> 8) as u8) << 4 | u8::from(self.dei == Some(true)) << 3 | self.pcp.unwrap_or(0),
        );
        w.put_u8((vid & 0xff) as u8);
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), IeError> {
        if self.pcp.is_none() && self.dei.is_none() && self.vid.is_none() {
            return Err(IeError::invalid(
                "VLAN tag",
                "at least one of PCP, DEI and VID shall be set",
            ));
        }
        if self.pcp.is_some_and(|p| p > 7) || self.vid.is_some_and(|v| v > 0x0fff) {
            return Err(IeError::invalid(
                "VLAN tag",
                "PCP is 3 bits and VID 12 bits",
            ));
        }
        Ok(())
    }
}

macro_rules! vlan_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub VlanTag);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(VlanTag::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w)
            }

            fn validate(&self) -> Result<(), IeError> {
                self.0.validate()
            }
        }
    };
}

vlan_ie! {
    /// C-TAG (clause 8.2.94): the Customer-VLAN tag.
    CTag, type 134, "C-TAG"
}

vlan_ie! {
    /// S-TAG (clause 8.2.95): the Service-VLAN tag.
    STag, type 135, "S-TAG"
}

int_ie! {
    /// Ethertype (clause 8.2.96): an IEEE 802.3 Ethertype, e.g. 0x0800 for IPv4.
    Ethertype, type 136, "Ethertype", u16
}

int_ie! {
    /// Ethernet Filter ID (clause 8.2.98): identifies an Ethernet packet filter within a PFCP session.
    EthernetFilterId, type 138, "Ethernet Filter ID", u32
}

int_ie! {
    /// Ethernet Inactivity Timer (clause 8.2.105): the period in seconds after which a UE MAC address without traffic is inactive.
    EthernetInactivityTimer, type 146, "Ethernet Inactivity Timer", u32
}

bitmap_ie! {
    /// Ethernet Filter Properties (clause 8.2.99).
    EthernetFilterProperties, type 139, "Ethernet Filter Properties", min 1;
    /// Bit 1, Bidirectional Ethernet Filter: the filter with this Ethernet Filter ID is bidirectional.
    BIDE = (5, 1);
}

bitmap_ie! {
    /// Ethernet PDU Session Information (clause 8.2.102).
    EthernetPduSessionInformation, type 142, "Ethernet PDU Session Information", min 1;
    @check |s| {
        if !s.contains(EthernetPduSessionInformation::ETHI) {
            return Err(IeError::invalid("Ethernet PDU Session Information", "the ETHI bit shall be set to 1"));
        }
        Ok(())
    }
    /// Bit 1, Ethernet Indication: refers to all the DL traffic matching the Ethernet PDU session. Shall be set to 1.
    ETHI = (5, 1);
}

/// The content of MAC Addresses Detected / Removed: a list of MACs and the VLAN tags they were seen with (clauses 8.2.103, 8.2.104).
///
/// The two tag fields each have a 1-octet length that is 0 when the tag is absent; a value without them (a sender that ends after the
/// MAC addresses) decodes with no tags, and encoding always writes both length octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MacAddressList {
    pub addresses: Vec<Mac>,
    pub c_tag: Option<VlanTag>,
    pub s_tag: Option<VlanTag>,
}

impl MacAddressList {
    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let n = r.u8()?;
        let addresses = (0..n)
            .map(|_| Mac::read(&mut r))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tag = || -> Result<Option<VlanTag>, IeError> {
            if r.is_empty() {
                return Ok(None);
            }
            let l = usize::from(r.u8()?);
            if l == 0 {
                Ok(None)
            } else {
                VlanTag::decode(r.bytes(l)?).map(Some)
            }
        };
        let c_tag = tag()?;
        let s_tag = tag()?;
        Ok(MacAddressList {
            addresses,
            c_tag,
            s_tag,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), IeError> {
        let n = u8::try_from(self.addresses.len())
            .map_err(|_| IeError::invalid("MAC Addresses", "more than 255 addresses"))?;
        w.put_u8(n);
        for a in &self.addresses {
            w.put_bytes(&a.0);
        }
        for t in [&self.c_tag, &self.s_tag] {
            match t {
                None => w.put_u8(0),
                Some(t) => {
                    w.put_u8(3);
                    t.encode(w)?;
                }
            }
        }
        Ok(())
    }
}

macro_rules! mac_list_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub MacAddressList);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(MacAddressList::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w)
            }

            /// "It shall contain a list of MAC address values": the IE has 7 fixed octets (Table 8.1.2-1), the number and one address.
            fn validate(&self) -> Result<(), IeError> {
                if self.0.addresses.is_empty() {
                    return Err(IeError::invalid($label, "no MAC address in the list"));
                }
                Ok(())
            }
        }
    };
}

mac_list_ie! {
    /// MAC Addresses Detected (clause 8.2.103): UE MAC addresses the UPF detected on an Ethernet PDU session.
    MacAddressesDetected, type 144, "MAC Addresses Detected"
}

mac_list_ie! {
    /// MAC Addresses Removed (clause 8.2.104): UE MAC addresses that have gone (e.g. inactive).
    MacAddressesRemoved, type 145, "MAC Addresses Removed"
}

/// User ID (clause 8.2.101): identities of the user, each present if its flag is set (IMSIF bit 1, IMEIF 2, MSISDNF 3, NAIF 4,
/// SUPIF 5, GPSIF 6, PEIF 7), each with a 1-octet length. The IMSI, IMEI and MSISDN are coded as in TS 29.274 clauses 8.3, 8.10 and
/// 8.11 (BCD), SUPI, GPSI and PEI as the TS 29.571 data types (text), NAI as an RFC 7542 octet string; they are kept as octets here.
/// One or more flags shall be set.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UserId {
    pub imsi: Option<Vec<u8>>,
    pub imei: Option<Vec<u8>>,
    pub msisdn: Option<Vec<u8>>,
    pub nai: Option<Vec<u8>>,
    /// Only a Global Cable Identifier or Global Line Identifier (5GS).
    pub supi: Option<Vec<u8>>,
    /// Only an External Identifier (5GS).
    pub gpsi: Option<Vec<u8>>,
    /// Only a MAC address or Extended Unique Identifier (5GS).
    pub pei: Option<Vec<u8>>,
}

impl UserId {
    fn fields(&self) -> [&Option<Vec<u8>>; 7] {
        [
            &self.imsi,
            &self.imei,
            &self.msisdn,
            &self.nai,
            &self.supi,
            &self.gpsi,
            &self.pei,
        ]
    }
}

impl Ie for UserId {
    const TYPE: u16 = 141;
    const NAME: &'static str = "User ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let mut out = [None, None, None, None, None, None, None];
        for (i, slot) in out.iter_mut().enumerate() {
            if f & (1 << i) != 0 {
                let n = usize::from(r.u8()?);
                *slot = Some(r.bytes(n)?.to_vec());
            }
        }
        let [imsi, imei, msisdn, nai, supi, gpsi, pei] = out;
        Ok(UserId {
            imsi,
            imei,
            msisdn,
            nai,
            supi,
            gpsi,
            pei,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        let mut f = 0u8;
        for (i, v) in self.fields().iter().enumerate() {
            f |= u8::from(v.is_some()) << i;
        }
        w.put_u8(f);
        for v in self.fields().into_iter().flatten() {
            let n = u8::try_from(v.len()).map_err(|_| {
                IeError::invalid("User ID", "an identity is longer than 255 octets")
            })?;
            w.put_u8(n);
            w.put_bytes(v);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.fields().iter().all(|f| f.is_none()) {
            return Err(IeError::invalid(
                "User ID",
                "one or more identities shall be present",
            ));
        }
        // the IMSI, IMEI and MSISDN are TBCD digits as in TS 29.274 clauses 8.3 (at most 15 digits), 8.10 (IMEI 15 or IMEISV 16
        // digits) and 8.11 (an E.164 number, at most 15 digits)
        let check = |value: &Option<Vec<u8>>, min, max| -> Result<(), IeError> {
            match value {
                Some(v) => crate::util::check_tbcd(v, min, max)
                    .map_err(|reason| IeError::invalid("User ID", reason)),
                None => Ok(()),
            }
        };
        check(&self.imsi, 1, 15)?;
        check(&self.imei, 15, 16)?;
        check(&self.msisdn, 1, 15)?;
        Ok(())
    }
}
