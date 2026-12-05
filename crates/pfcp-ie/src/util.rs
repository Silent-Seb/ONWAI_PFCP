//! Small types shared by several IEs: IP address pairs behind V4/V6 flags, FQDNs in DNS label form, NTP seconds.

use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use pfcp_wire::Reader;

use crate::IeError;

/// Read the IPv4 address (if `v4`) and then the IPv6 address (if `v6`), the order every PFCP IE uses.
pub(crate) fn read_addrs(
    r: &mut Reader<'_>,
    v4: bool,
    v6: bool,
) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>), IeError> {
    let a4 = if v4 {
        Some(Ipv4Addr::from(r.u32()?))
    } else {
        None
    };
    let a6 = if v6 {
        let b = r.bytes(16)?;
        let mut o = [0u8; 16];
        o.copy_from_slice(b);
        Some(Ipv6Addr::from(o))
    } else {
        None
    };
    Ok((a4, a6))
}

pub(crate) fn write_addrs(w: &mut pfcp_wire::Writer, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) {
    if let Some(a) = v4 {
        w.put_bytes(&a.octets());
    }
    if let Some(a) = v6 {
        w.put_bytes(&a.octets());
    }
}

/// A fully qualified domain name in the form of RFC 1035 clause 3.1 *without* the trailing zero octet: a sequence of labels, each a
/// length octet (1 to 63) and that many octets. This is how PFCP carries FQDNs (Node ID, SMF Set ID); a dotted string such as
/// `smf.example.org` in the IE is **not** valid (clause 8.2.38 NOTE 1) and is rejected, because its first octet is far above 63.
/// Compression pointers (top bits `11`) are not allowed either.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Fqdn(Vec<u8>);

impl Fqdn {
    /// Longest wire form: a DNS name is at most 255 octets including the root label that is left out here.
    pub const MAX_WIRE_LEN: usize = 254;

    /// Validate the label structure of `wire`.
    pub fn from_wire(wire: &[u8]) -> Result<Fqdn, IeError> {
        let bad = |reason| IeError::invalid("FQDN", reason);
        if wire.is_empty() {
            return Err(bad("empty"));
        }
        if wire.len() > Self::MAX_WIRE_LEN {
            return Err(bad("longer than 254 octets"));
        }
        let mut i = 0;
        while i < wire.len() {
            let l = usize::from(wire[i]);
            if l == 0 {
                return Err(bad(
                    "empty label (a trailing zero octet is not part of the IE)",
                ));
            }
            if l > 63 {
                return Err(bad(
                    "label length above 63: not DNS label encoding (a dotted string?)",
                ));
            }
            i += 1 + l;
        }
        if i != wire.len() {
            return Err(bad("last label runs past the end"));
        }
        Ok(Fqdn(wire.to_vec()))
    }

    /// Encode `smf1.example.org` as labels. Rejects empty labels, labels above 63 octets and non-ASCII text.
    pub fn from_dotted(name: &str) -> Result<Fqdn, IeError> {
        let name = name.strip_suffix('.').unwrap_or(name);
        if !name.is_ascii() {
            return Err(IeError::invalid("FQDN", "not ASCII"));
        }
        let mut wire = Vec::with_capacity(name.len() + 1);
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(IeError::invalid(
                    "FQDN",
                    "empty label or label above 63 octets",
                ));
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        Fqdn::from_wire(&wire)
    }

    /// The octets as they go into the IE.
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// `smf1.example.org` (labels joined with dots; non-ASCII octets are shown escaped).
    pub fn to_dotted(&self) -> String {
        let mut out = String::new();
        let mut i = 0;
        while i < self.0.len() {
            let l = usize::from(self.0[i]);
            if i > 0 {
                out.push('.');
            }
            for &b in &self.0[i + 1..i + 1 + l] {
                if b.is_ascii_graphic() && b != b'.' {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
            i += 1 + l;
        }
        out
    }
}

impl fmt::Debug for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fqdn({})", self.to_dotted())
    }
}

impl fmt::Display for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dotted())
    }
}

/// Seconds as in the first four octets of an NTP 64-bit timestamp (RFC 5905 clause 6): seconds since 00:00:00 UTC on 1 January 1900,
/// modulo 2^32. Used by the Recovery Time Stamp, Time Stamp, Start/End Time and similar IEs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NtpTimestamp(pub u32);

impl NtpTimestamp {
    /// Seconds between 1900-01-01 and 1970-01-01.
    pub const UNIX_OFFSET: u64 = 2_208_988_800;

    /// From seconds since the Unix epoch (modulo 2^32 after adding the offset, so era 0 and era 1 both work).
    pub fn from_unix_secs(secs: u64) -> NtpTimestamp {
        NtpTimestamp((secs.wrapping_add(Self::UNIX_OFFSET) & 0xffff_ffff) as u32)
    }

    /// Seconds since the Unix epoch. The era is chosen as RFC 5905 clause 6 does: a value with the most significant bit set is in era 0
    /// (1968-01-20 to 2036-02-07), one without is in era 1 (2036-02-07 to 2104-02-26).
    pub fn to_unix_secs(self) -> i64 {
        let ntp = if self.0 & 0x8000_0000 != 0 {
            i64::from(self.0)
        } else {
            i64::from(self.0) + (1 << 32)
        };
        ntp - Self::UNIX_OFFSET as i64
    }
}

impl fmt::Debug for NtpTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NtpTimestamp({:#010x} = unix {})",
            self.0,
            self.to_unix_secs()
        )
    }
}

/// Is this an RFC 3986 URI as text: not empty, only the characters that RFC 3986 allows in a URI (unreserved, reserved and the percent
/// sign, no spaces, controls or non-ASCII octets), each percent sign followed by two hexadecimal digits? What it means is not checked.
pub(crate) fn check_uri(data: &[u8]) -> Result<(), &'static str> {
    if data.is_empty() {
        return Err("an empty URI");
    }
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        match c {
            b'%' => {
                if !(data.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && data.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
                {
                    return Err(
                        "a percent sign without two hexadecimal digits (RFC 3986 clause 2.1)",
                    );
                }
                i += 2;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => {}
            b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'!'
            | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => {}
            _ => return Err("a character that RFC 3986 does not allow in a URI"),
        }
        i += 1;
    }
    Ok(())
}

/// Is this base64 text as TS 29.571 clause 5.5.2 says ("base64-encoded characters", the OpenAPI format "byte", RFC 4648 clause 4):
/// the standard alphabet, a length that is a multiple of 4, padding with `=` (at most two) only at the end?
pub(crate) fn check_base64(data: &[u8]) -> Result<(), &'static str> {
    if !data.len().is_multiple_of(4) {
        return Err("base64 text has a multiple of 4 characters (RFC 4648 clause 4)");
    }
    let body = data.len()
        - data
            .iter()
            .rev()
            .take(2)
            .take_while(|&&c| c == b'=')
            .count();
    if data[..body]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
    {
        Ok(())
    } else {
        Err("a character outside the base64 alphabet, or padding before the end")
    }
}

/// Are these octets TBCD digits as TS 29.274 clauses 8.3, 8.10 and 8.11 say: two digits per octet (the first in bits 4 to 1), each 0 to 9,
/// with the filler "1111" allowed only in bits 8 to 5 of the last octet, at least `min_digits` and at most `max_digits` of them?
pub(crate) fn check_tbcd(
    data: &[u8],
    min_digits: usize,
    max_digits: usize,
) -> Result<(), &'static str> {
    let mut digits = 0;
    for (i, &b) in data.iter().enumerate() {
        let (lo, hi) = (b & 0x0f, b >> 4);
        if lo > 9 {
            return Err("a digit above 9 (TBCD)");
        }
        digits += 1;
        if hi == 0x0f && i + 1 == data.len() {
            continue;
        }
        if hi > 9 {
            return Err("a digit above 9 or a filler that is not the last half octet (TBCD)");
        }
        digits += 1;
    }
    if digits < min_digits || digits > max_digits {
        return Err("a number of digits outside the range the specification gives");
    }
    Ok(())
}
