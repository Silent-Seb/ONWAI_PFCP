use core::fmt;

use crate::{Reader, VERSION, WireError, Writer};

/// Session Endpoint Identifier (clause 7.2.2.4.1, 8.2.37): 64 bits chosen by the receiving side of a session.
/// `0` is "the peer's SEID is not available" (clause 7.2.2.4.2), e.g. in a Session Establishment Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Seid(pub u64);

impl fmt::Display for Seid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}", self.0)
    }
}

/// The 24-bit PFCP sequence number (clause 7.2.2.4.1, octets 13-15, or 5-7 without SEID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SeqNo(u32);

impl SeqNo {
    pub const MAX: u32 = 0x00ff_ffff;

    pub fn new(v: u32) -> Result<Self, WireError> {
        if v > Self::MAX {
            return Err(WireError::ValueTooLarge {
                what: "sequence number",
                value: u64::from(v),
                max: u64::from(Self::MAX),
            });
        }
        Ok(SeqNo(v))
    }

    /// Keeps the low 24 bits.
    pub fn wrapping(v: u32) -> Self {
        SeqNo(v & Self::MAX)
    }

    pub fn get(self) -> u32 {
        self.0
    }

    /// The next sequence number; wraps from 2^24-1 to 0.
    pub fn next(self) -> Self {
        SeqNo((self.0 + 1) & Self::MAX)
    }
}

impl fmt::Display for SeqNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The relative priority of a message when the MP flag is set (clause 7.2.2.4.1): 0 is the highest, 15 the lowest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Priority(u8);

impl Priority {
    pub const HIGHEST: Priority = Priority(0);
    pub const LOWEST: Priority = Priority(15);

    pub fn new(v: u8) -> Result<Self, WireError> {
        if v > 15 {
            return Err(WireError::ValueTooLarge {
                what: "message priority",
                value: u64::from(v),
                max: 15,
            });
        }
        Ok(Priority(v))
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

/// The PFCP header (clause 7.2.2). Octet 1: version (bits 8-6), spare, FO (bit 3), MP (bit 2), S (bit 1); octet 2 message type;
/// octets 3-4 length; then, if S, the 8-octet SEID; then the 3-octet sequence number and one octet that is spare, or, if MP is set,
/// holds the message priority in bits 8-5.
///
/// The version is not a field: only version 1 is decoded or encoded ([`WireError::UnsupportedVersion`] otherwise). Spare bits are
/// written as 0 and ignored on decode (so decoding then encoding normalises them; keep the original octets if you need them back,
/// as retransmission does). The length is not a field either: it is computed from the body on encode and checked on decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Message type (Table 7.3-1), not interpreted here.
    pub message_type: u8,
    /// `Some` = S flag set. Node related messages have none, session related messages always have one (value 0 if the peer's is unknown).
    pub seid: Option<Seid>,
    pub seq: SeqNo,
    /// `Some` = MP flag set.
    pub priority: Option<Priority>,
    /// FO flag: another PFCP message follows in the same UDP/IP packet (clause 7.2.1A). [`crate::encode_bundle`] sets it for you.
    pub follow_on: bool,
}

impl Header {
    /// Octets of a header without SEID (Figure 7.2.2.2-1).
    pub const NODE_LEN: usize = 8;
    /// Octets of a header with SEID (Figure 7.2.2.3-1).
    pub const SESSION_LEN: usize = 16;

    /// A node related header (S=0).
    pub fn node(message_type: u8, seq: SeqNo) -> Self {
        Header {
            message_type,
            seid: None,
            seq,
            priority: None,
            follow_on: false,
        }
    }

    /// A session related header (S=1).
    pub fn session(message_type: u8, seid: Seid, seq: SeqNo) -> Self {
        Header {
            message_type,
            seid: Some(seid),
            seq,
            priority: None,
            follow_on: false,
        }
    }

    pub fn with_priority(mut self, p: Priority) -> Self {
        self.priority = Some(p);
        self
    }

    /// Octets this header takes on the wire: 8 or 16.
    pub fn len(&self) -> usize {
        if self.seid.is_some() {
            Self::SESSION_LEN
        } else {
            Self::NODE_LEN
        }
    }

    /// Always false; a header has at least 8 octets (and clippy wants the pair of `len`).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Read the version out of the first octet without decoding anything else.
    pub fn peek_version(buf: &[u8]) -> Option<u8> {
        buf.first().map(|b| b >> 5)
    }

    /// Decode the header at the start of `buf` and return it with the **total length of the message** (header included), as the
    /// Length field states it. `buf` may be longer (bundled messages follow); it must not be shorter.
    pub fn decode(buf: &[u8]) -> Result<(Header, usize), WireError> {
        let (header, declared) = Self::decode_prefix(buf)?;
        let total = 4 + declared;
        if total > buf.len() {
            return Err(WireError::LengthMismatch {
                declared: total,
                actual: buf.len(),
            });
        }
        Ok((header, total))
    }

    /// Decode the header fields (version, flags, message type, SEID, sequence number) and return them with the Length field's value,
    /// **without** checking it against the data that follows. A receiver uses this to answer a request whose length is wrong: the
    /// answer needs the message type and the sequence number (clause 7.6.3).
    pub fn decode_prefix(buf: &[u8]) -> Result<(Header, usize), WireError> {
        if buf.len() < 4 {
            return Err(WireError::TooShortForHeader {
                available: buf.len(),
            });
        }
        let b0 = buf[0];
        let version = b0 >> 5;
        if version != VERSION {
            return Err(WireError::UnsupportedVersion {
                version,
                seq: best_effort_seq(buf),
            });
        }
        let s = b0 & 0x01 != 0;
        let mp = b0 & 0x02 != 0;
        let fo = b0 & 0x04 != 0;
        let header_len = if s { Self::SESSION_LEN } else { Self::NODE_LEN };
        if buf.len() < header_len {
            return Err(WireError::TooShortForHeader {
                available: buf.len(),
            });
        }
        let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if declared < header_len - 4 {
            return Err(WireError::LengthTooSmall {
                declared,
                minimum: header_len - 4,
            });
        }
        let mut r = Reader::new(&buf[..header_len]);
        r.skip(4)?;
        let seid = if s { Some(Seid(r.u64()?)) } else { None };
        let seq = SeqNo(r.u24()?);
        let last = r.u8()?;
        let priority = if mp { Some(Priority(last >> 4)) } else { None };
        Ok((
            Header {
                message_type: buf[1],
                seid,
                seq,
                priority,
                follow_on: fo,
            },
            declared,
        ))
    }

    /// Append the header for a body of `body_len` octets.
    pub fn encode(&self, body_len: usize, w: &mut Writer) -> Result<(), WireError> {
        let length = self.len() - 4 + body_len;
        let length = u16::try_from(length).map_err(|_| WireError::ValueTooLarge {
            what: "message length",
            value: length as u64,
            max: u64::from(u16::MAX),
        })?;
        let mut b0 = VERSION << 5;
        if self.seid.is_some() {
            b0 |= 0x01;
        }
        if self.priority.is_some() {
            b0 |= 0x02;
        }
        if self.follow_on {
            b0 |= 0x04;
        }
        w.put_u8(b0);
        w.put_u8(self.message_type);
        w.put_u16(length);
        if let Some(s) = self.seid {
            w.put_u64(s.0);
        }
        w.put_u24(self.seq.0);
        w.put_u8(self.priority.map_or(0, |p| p.0 << 4));
        Ok(())
    }
}

/// The sequence number of a message of an unknown version, read as if it were version 1 (for the Version Not Supported Response).
fn best_effort_seq(buf: &[u8]) -> Option<SeqNo> {
    let off = if buf[0] & 0x01 != 0 { 12 } else { 4 };
    let b = buf.get(off..off + 3)?;
    Some(SeqNo(u32::from_be_bytes([0, b[0], b[1], b[2]])))
}
