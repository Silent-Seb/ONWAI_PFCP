//! L2TP (clause 5.31) and other session-level IEs: RAT Type, RDS, network slice and NF identifiers.

use std::net::{IpAddr, Ipv4Addr};

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::{bytes_ie, int_ie};
use crate::{Ie, IeError};

/// L2TP User Authentication (clause 8.2.187): the proxy authentication AVPs of an L2TP session. Octets 5-6 are the Proxy Authen Type;
/// octet 7 holds the flags PAN bit 1, PAC bit 2, PAR bit 3, PAI bit 4 that say which of name, challenge, response (each with a 1-octet
/// length) and ID follow, in that order.
///
/// **verify:** the figure draws the Proxy Authen ID as one octet, while the RADIUS/L2TP attribute it is "encoded as" (RFC 2661) has a
/// two-octet value; this crate follows the figure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct L2tpUserAuthentication {
    pub proxy_authen_type: u16,
    pub proxy_authen_name: Option<Vec<u8>>,
    pub proxy_authen_challenge: Option<Vec<u8>>,
    pub proxy_authen_response: Option<Vec<u8>>,
    pub proxy_authen_id: Option<u8>,
}

impl L2tpUserAuthentication {
    fn read_field(r: &mut Reader<'_>) -> Result<Vec<u8>, IeError> {
        let n = usize::from(r.u8()?);
        Ok(r.bytes(n)?.to_vec())
    }

    fn write_field(w: &mut Writer, v: &[u8]) -> Result<(), IeError> {
        w.put_u8(u8::try_from(v.len()).map_err(|_| {
            IeError::invalid(
                "L2TP User Authentication",
                "a field is longer than 255 octets",
            )
        })?);
        w.put_bytes(v);
        Ok(())
    }
}

impl Ie for L2tpUserAuthentication {
    const TYPE: u16 = 278;
    const NAME: &'static str = "L2TP User Authentication";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let proxy_authen_type = r.u16()?;
        let f = r.u8()?;
        let proxy_authen_name = if f & 1 != 0 {
            Some(Self::read_field(&mut r)?)
        } else {
            None
        };
        let proxy_authen_challenge = if f & 2 != 0 {
            Some(Self::read_field(&mut r)?)
        } else {
            None
        };
        let proxy_authen_response = if f & 4 != 0 {
            Some(Self::read_field(&mut r)?)
        } else {
            None
        };
        let proxy_authen_id = if f & 8 != 0 { Some(r.u8()?) } else { None };
        Ok(L2tpUserAuthentication {
            proxy_authen_type,
            proxy_authen_name,
            proxy_authen_challenge,
            proxy_authen_response,
            proxy_authen_id,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u16(self.proxy_authen_type);
        w.put_u8(
            u8::from(self.proxy_authen_name.is_some())
                | u8::from(self.proxy_authen_challenge.is_some()) << 1
                | u8::from(self.proxy_authen_response.is_some()) << 2
                | u8::from(self.proxy_authen_id.is_some()) << 3,
        );
        for f in [
            &self.proxy_authen_name,
            &self.proxy_authen_challenge,
            &self.proxy_authen_response,
        ]
        .into_iter()
        .flatten()
        {
            Self::write_field(w, f)?;
        }
        if let Some(i) = self.proxy_authen_id {
            w.put_u8(i);
        }
        Ok(())
    }
}

/// LNS Address (clause 8.2.188): an IPv4 (4 octets) or IPv6 (16 octets) address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LnsAddress(pub IpAddr);

impl Ie for LnsAddress {
    const TYPE: u16 = 280;
    const NAME: &'static str = "LNS Address";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        match data.len() {
            4 => Ok(LnsAddress(IpAddr::from(<[u8; 4]>::try_from(data).unwrap()))),
            16 => Ok(LnsAddress(IpAddr::from(
                <[u8; 16]>::try_from(data).unwrap(),
            ))),
            n => Err(IeError::Length {
                ie: "LNS Address",
                expected: "4 or 16",
                got: n,
            }),
        }
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match self.0 {
            IpAddr::V4(a) => w.put_bytes(&a.octets()),
            IpAddr::V6(a) => w.put_bytes(&a.octets()),
        }
        Ok(())
    }
}

/// Tunnel Preference (clause 8.2.189): a 24-bit value; lower is preferred, 0x000000 most and 0xFFFFFF least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TunnelPreference(pub u32);

impl Ie for TunnelPreference {
    const TYPE: u16 = 281;
    const NAME: &'static str = "Tunnel Preference";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(TunnelPreference(Reader::new(data).u24()?))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u24(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 0x00ff_ffff {
            Err(IeError::invalid(
                "Tunnel Preference",
                "the value is 24 bits",
            ))
        } else {
            Ok(())
        }
    }
}

bytes_ie! {
    /// Calling Number (clause 8.2.190): UTF-8 text that may hold the MSISDN (TS 29.061).
    CallingNumber, type 282, "Calling Number"
}

bytes_ie! {
    /// Called Number (clause 8.2.191): UTF-8 text that may hold the DNN/APN (TS 29.061).
    CalledNumber, type 283, "Called Number"
}

bytes_ie! {
    /// Tunnel Password (clause 8.2.212): the L2TP tunnel password in plain text, UTF-8.
    TunnelPassword, type 313, "Tunnel Password"
}

bitmap_ie! {
    /// L2TP Session Indications (clause 8.2.192): what the UP function shall request from the LNS.
    L2tpSessionIndications, type 284, "L2TP Session Indications", min 1;
    /// Bit 1, Request UE IP Address.
    REUIA = (5, 1);
    /// Bit 2, Request DNS Server Address.
    REDSA = (5, 2);
    /// Bit 3, Request NBNS Server Address.
    RENSA = (5, 3);
}

macro_rules! ipv4_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub Ipv4Addr);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(Ipv4Addr::from(Reader::new(data).u32()?)))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                w.put_bytes(&self.0.octets());
                Ok(())
            }
        }
    };
}

ipv4_ie! {
    /// DNS Server Address (clause 8.2.193): an IPv4 address.
    DnsServerAddress, type 285, "DNS Server Address"
}

ipv4_ie! {
    /// NBNS Server Address (clause 8.2.194): an IPv4 address.
    NbnsServerAddress, type 286, "NBNS Server Address"
}

int_ie! {
    /// Maximum Receive Unit (clause 8.2.195): the link MTU the UE sent in the Protocol Configuration Options.
    MaximumReceiveUnit, type 287, "Maximum Receive Unit", u16
}

bitmap_ie! {
    /// RDS configuration information (clause 8.2.180).
    RdsConfigurationInformation, type 262, "RDS configuration information", min 1;
    /// Bit 1, Reliable Data Service: requested (request) or applied (response).
    RDS = (5, 1);
}

/// RAT Type (clause 8.2.186, Table 8.2.186-1): the RAT type of the PFCP session, one octet. 0 is reserved, 29 to 255 spare (kept).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RatType(pub u8);

macro_rules! rat_types {
    ($($id:ident = $v:expr, $text:expr;)*) => {
        impl RatType {
            $(pub const $id: RatType = RatType($v);)*

            /// The name in Table 8.2.186-1; `None` for the reserved and spare values.
            pub fn name(self) -> Option<&'static str> {
                match self.0 { $($v => Some($text),)* _ => None }
            }
        }
    };
}

rat_types! {
    UTRAN = 1, "UTRAN";
    GERAN = 2, "GERAN";
    WLAN = 3, "WLAN";
    GAN = 4, "GAN";
    HSPA_EVOLUTION = 5, "HSPA Evolution";
    EUTRAN = 6, "EUTRAN (WB-E-UTRAN)";
    VIRTUAL = 7, "Virtual";
    EUTRAN_NB_IOT = 8, "EUTRAN-NB-IoT";
    LTE_M = 9, "LTE-M";
    NR = 10, "NR";
    WB_E_UTRAN_LEO = 11, "WB-E-UTRAN (LEO)";
    WB_E_UTRAN_MEO = 12, "WB-E-UTRAN (MEO)";
    WB_E_UTRAN_GEO = 13, "WB-E-UTRAN (GEO)";
    WB_E_UTRAN_OTHERSAT = 14, "WB-E-UTRAN (OTHERSAT)";
    EUTRAN_NB_IOT_LEO = 15, "EUTRAN-NB-IoT (LEO)";
    EUTRAN_NB_IOT_MEO = 16, "EUTRAN-NB-IoT (MEO)";
    EUTRAN_NB_IOT_GEO = 17, "EUTRAN-NB-IoT (GEO)";
    EUTRAN_NB_IOT_OTHERSAT = 18, "EUTRAN-NB-IoT (OTHERSAT)";
    LTE_M_LEO = 19, "LTE-M (LEO)";
    LTE_M_MEO = 20, "LTE-M (MEO)";
    LTE_M_GEO = 21, "LTE-M (GEO)";
    LTE_M_OTHERSAT = 22, "LTE-M (OTHERSAT)";
    NR_LEO = 23, "NR (LEO)";
    NR_MEO = 24, "NR (MEO)";
    NR_GEO = 25, "NR (GEO)";
    NR_OTHERSAT = 26, "NR (OTHERSAT)";
    NR_REDCAP = 27, "NR-REDCAP";
    NR_EREDCAP = 28, "NR-EREDCAP";
}

impl core::fmt::Debug for RatType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(n) => write!(f, "RatType({} {n})", self.0),
            None => write!(f, "RatType({})", self.0),
        }
    }
}

impl Ie for RatType {
    const TYPE: u16 = 275;
    const NAME: &'static str = "RAT Type";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(RatType(Reader::new(data).u8()?))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 == 0 {
            Err(IeError::invalid("RAT Type", "value 0 is reserved"))
        } else {
            Ok(())
        }
    }
}

/// An S-NSSAI as two fields (clause 8.2.176, TS 23.003 clause 28.4.2): the SST octet and the 3-octet SD. An SD of `0xFFFFFF` means
/// "no SD" in TS 23.003.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Snssai {
    pub sst: u8,
    pub sd: [u8; 3],
}

impl Snssai {
    pub const NO_SD: [u8; 3] = [0xff, 0xff, 0xff];

    /// An S-NSSAI with `sst` and, if given, the 24-bit `sd`. An `sd` above `0xFFFFFF` does not fit the three octets and is refused
    /// (it used to lose its high bits silently); `Some(0xFFFFFF)` is the "no SD" value of TS 23.003 and reads back as `None`.
    pub fn new(sst: u8, sd: Option<u32>) -> Result<Self, IeError> {
        Ok(match sd {
            Some(v) => {
                let [high, a, b, c] = v.to_be_bytes();
                if high != 0 {
                    return Err(IeError::invalid(
                        "S-NSSAI",
                        "the SD has 24 bits; a larger value does not fit",
                    ));
                }
                Snssai { sst, sd: [a, b, c] }
            }
            None => Snssai {
                sst,
                sd: Self::NO_SD,
            },
        })
    }

    /// The SD as a number, `None` if it is the "no SD" value.
    pub fn sd_value(&self) -> Option<u32> {
        (self.sd != Self::NO_SD)
            .then(|| u32::from_be_bytes([0, self.sd[0], self.sd[1], self.sd[2]]))
    }

    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let sst = r.u8()?;
        let mut sd = [0u8; 3];
        sd.copy_from_slice(r.bytes(3)?);
        Ok(Snssai { sst, sd })
    }

    fn encode(&self, w: &mut Writer) {
        w.put_u8(self.sst);
        w.put_bytes(&self.sd);
    }
}

macro_rules! snssai_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub Snssai);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(Snssai::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w);
                Ok(())
            }
        }
    };
}

snssai_ie! {
    /// S-NSSAI (clause 8.2.176): the S-NSSAI of a PDU session.
    SnssaiIe, type 257, "S-NSSAI"
}

snssai_ie! {
    /// HPLMN S-NSSAI (clause 8.2.232): the HPLMN S-NSSAI of a PDU session.
    HplmnSnssai, type 338, "HPLMN S-NSSAI"
}

/// NF Instance ID (clause 8.2.175): the 16-octet NF Instance ID (a UUID) of a UPF.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NfInstanceId(pub [u8; 16]);

impl core::fmt::Debug for NfInstanceId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let b = self.0;
        write!(
            f,
            "NfInstanceId({:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x})",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl Ie for NfInstanceId {
    const TYPE: u16 = 253;
    const NAME: &'static str = "NF Instance ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let mut b = [0u8; 16];
        b.copy_from_slice(r.bytes(16)?);
        Ok(NfInstanceId(b))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_bytes(&self.0);
        Ok(())
    }
}
