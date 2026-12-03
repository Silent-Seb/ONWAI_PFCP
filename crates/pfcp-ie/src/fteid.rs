use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::{Reader, Writer};

use crate::util::{read_addrs, write_addrs};
use crate::{Ie, IeError};

/// F-TEID (clause 8.2.3): a fully qualified GTP-U tunnel endpoint identifier, or the CP function's request that the UP function
/// allocate one. Flags in octet 5: V4 bit 1, V6 bit 2, CH bit 3, CHID bit 4.
///
/// The two forms exclude each other as the specification says: with CHOOSE set, TEID and addresses are absent; without it they are
/// present as the V4/V6 flags say. CHOOSE ID may only accompany CHOOSE (a CHID flag without CH is an error on decode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fteid {
    /// The tunnel endpoint as it is: a TEID (shared by both addresses when both are present) and the address(es).
    Assigned {
        teid: u32,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    },
    /// CH=1, set by the CP function only: "UP function, assign an F-TEID with an IPv4 and/or an IPv6 address". `choose_id` (CHID=1)
    /// makes the UP function give the same F-TEID to all PDRs of the request that carry the same value.
    Choose {
        ipv4: bool,
        ipv6: bool,
        choose_id: Option<u8>,
    },
}

impl Ie for Fteid {
    const TYPE: u16 = 21;
    const NAME: &'static str = "F-TEID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let (v4, v6, ch, chid) = (f & 1 != 0, f & 2 != 0, f & 4 != 0, f & 8 != 0);
        if ch {
            let choose_id = if chid { Some(r.u8()?) } else { None };
            return Ok(Fteid::Choose {
                ipv4: v4,
                ipv6: v6,
                choose_id,
            });
        }
        if chid {
            return Err(IeError::invalid(
                "F-TEID",
                "CHID may only be set together with CH (clause 8.2.3)",
            ));
        }
        let teid = r.u32()?;
        let (ipv4, ipv6) = read_addrs(&mut r, v4, v6)?;
        Ok(Fteid::Assigned { teid, ipv4, ipv6 })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match *self {
            Fteid::Assigned { teid, ipv4, ipv6 } => {
                w.put_u8(u8::from(ipv4.is_some()) | u8::from(ipv6.is_some()) << 1);
                w.put_u32(teid);
                write_addrs(w, ipv4, ipv6);
            }
            Fteid::Choose {
                ipv4,
                ipv6,
                choose_id,
            } => {
                w.put_u8(
                    u8::from(ipv4) | u8::from(ipv6) << 1 | 4 | u8::from(choose_id.is_some()) << 3,
                );
                if let Some(id) = choose_id {
                    w.put_u8(id);
                }
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        let any = match *self {
            Fteid::Assigned { ipv4, ipv6, .. } => ipv4.is_some() || ipv6.is_some(),
            Fteid::Choose { ipv4, ipv6, .. } => ipv4 || ipv6,
        };
        if any {
            Ok(())
        } else {
            Err(IeError::invalid(
                "F-TEID",
                "at least one of V4 and V6 shall be set (clause 8.2.3)",
            ))
        }
    }
}
