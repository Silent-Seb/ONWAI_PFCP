//! The PFCP wire layer of 3GPP TS 29.244 (Rel-20): what is on the UDP payload, without knowing what any message or IE *means*.
//!
//! * [`Reader`] / [`Writer`]: big-endian octet access with explicit bounds errors (no panics on short input).
//! * [`Header`]: the message header of clause 7.2.2 in its node-related form (S=0, 8 octets) and its session-related form
//!   (S=1, SEID, 16 octets), the 24-bit [`SeqNo`], the message [`Priority`] (MP flag) and the Follow-On flag.
//! * [`Datagram`]: splits one UDP payload into its messages, including **bundled** messages (clauses 6.5 and 7.2.1A).
//! * [`RawIe`] / [`IeRef`]: the TLV of clause 8.1.1, 3GPP-defined (type 0-32767) and **vendor-specific** (type 32768-65535 with an
//!   Enterprise ID); [`parse_ies`] reads any message body or grouped-IE value. An IE this crate or a layer above does not understand is a
//!   `RawIe` and re-encodes byte-identical (clause 7.6.1: unknown optional IEs are skipped, not rejected).
//! * [`RawMessage`]: header plus IEs, the type-agnostic form of any PFCP message.
//!
//! Nothing here is specific to 4G (Sxa/Sxb/Sxc) or 5G (N4): the header and the TLV are the same on every reference point.
//!
//! The crate is `#![forbid(unsafe_code)]`, has no dependencies and never reads a clock or a socket.

mod error;
mod header;
mod ie;
mod message;
mod reader;
mod writer;

pub use error::WireError;
pub use header::{Header, Priority, Seid, SeqNo};
pub use ie::{IeIter, IeRef, RawIe, parse_ies, read_ie};
pub use message::{Datagram, Frame, RawMessage, encode_bundle};
pub use reader::Reader;
pub use writer::Writer;

/// The PFCP protocol version in the first octet of the header (clause 7.2.2.4.1): decimal 1.
pub const VERSION: u8 = 1;

/// UDP destination port of a PFCP request (clause 4.2.2). A response goes to the request's *source* port (clause 4.2.3).
pub const PFCP_PORT: u16 = 8805;

/// First IE type value of the vendor-specific range (clause 8.1.1): bit 8 of the first octet of the IE is set.
pub const VENDOR_IE_TYPE_MIN: u16 = 0x8000;
