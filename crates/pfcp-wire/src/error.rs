use core::fmt;

use crate::SeqNo;

/// Everything that can go wrong at the wire layer. Each variant maps to the handling clause 7.6 prescribes; the mapping to a Cause
/// value and a response is done by the layer above (this crate does not know Cause values).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// A read wanted `needed` octets and only `available` were left.
    Truncated { needed: usize, available: usize },
    /// Shorter than the PFCP header it announces (clause 7.6.3: silently discard).
    TooShortForHeader { available: usize },
    /// The version in the first octet is not 1 (clause 7.6.2: answer with a Version Not Supported Response and discard).
    /// `seq` is the sequence number read **assuming the version-1 layout**, for the response; it is only a best effort.
    UnsupportedVersion { version: u8, seq: Option<SeqNo> },
    /// The header's Length field says the message ends at `declared` octets, but `actual` octets are there
    /// (clause 7.6.3: a request is answered with Cause "Invalid Length"; for a response the retransmissions stop).
    LengthMismatch { declared: usize, actual: usize },
    /// The header's Length field is smaller than the rest of the header (sequence number, SEID, spare).
    LengthTooSmall { declared: usize, minimum: usize },
    /// Fewer than 4 octets are left where an IE header (type and length) should be.
    IeHeaderTruncated { available: usize },
    /// An IE announces more content than is left (clause 7.6.7: Cause "Invalid length" with the type of the offending IE).
    IeLength {
        ie_type: u16,
        declared: usize,
        available: usize,
    },
    /// A vendor-specific IE too short to hold its Enterprise ID.
    VendorIeTooShort { ie_type: u16, declared: usize },
    /// The Follow-On flag is set on the last message of the datagram (clause 7.2.2.4.1 says another message must follow).
    FollowOnWithoutMessage,
    /// A value does not fit its field (24-bit sequence number, 4-bit priority, 16-bit lengths).
    ValueTooLarge {
        what: &'static str,
        value: u64,
        max: u64,
    },
    /// A vendor flag and an IE type that disagree: types from 32768 carry an Enterprise ID, lower types do not.
    VendorMismatch { ie_type: u16 },
    /// A message the caller wants to bundle together with others carries a SEID-less (node related) header; clause 6.5
    /// forbids bundling node related messages.
    NodeMessageInBundle,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use WireError::*;
        match self {
            Truncated { needed, available } => {
                write!(f, "truncated: {needed} octets wanted, {available} left")
            }
            TooShortForHeader { available } => {
                write!(f, "{available} octets are too short for a PFCP header")
            }
            UnsupportedVersion { version, .. } => write!(f, "unsupported PFCP version {version}"),
            LengthMismatch { declared, actual } => {
                write!(
                    f,
                    "header length says {declared} octets, {actual} are present"
                )
            }
            LengthTooSmall { declared, minimum } => {
                write!(
                    f,
                    "header length says {declared} octets, the header alone needs {minimum}"
                )
            }
            IeHeaderTruncated { available } => {
                write!(f, "{available} octets left, an IE header needs 4")
            }
            IeLength {
                ie_type,
                declared,
                available,
            } => {
                write!(
                    f,
                    "IE type {ie_type} announces {declared} octets, {available} are left"
                )
            }
            VendorIeTooShort { ie_type, declared } => {
                write!(
                    f,
                    "vendor-specific IE type {ie_type} has length {declared}, its Enterprise ID alone needs 2"
                )
            }
            FollowOnWithoutMessage => {
                f.write_str("Follow-On flag set but no further message in the datagram")
            }
            ValueTooLarge { what, value, max } => {
                write!(f, "{what} {value} exceeds the maximum {max}")
            }
            VendorMismatch { ie_type } => {
                write!(
                    f,
                    "IE type {ie_type}: the vendor-specific range and the Enterprise ID do not agree"
                )
            }
            NodeMessageInBundle => {
                f.write_str("node related messages are not bundled (clause 6.5)")
            }
        }
    }
}

impl std::error::Error for WireError {}
