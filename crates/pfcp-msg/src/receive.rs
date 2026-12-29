//! Receiving a UDP payload as clause 7.6 prescribes.

use pfcp_ie::{Cause, Ie};
use pfcp_wire::{Datagram, Frame, Header, RawIe, SeqNo, WireError, parse_ies};

use crate::message::{is_request, is_session_related};
use crate::validate::{check_message_ies, mandatory_failure};
use crate::{BadRequest, Body, Ctx, Finding, Interface, Message, MessageType, MsgErrorKind};

/// Something about a message that did not stop it from being used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Note {
    /// The SEID flag of the header does not fit the message type (`expected` is what it should be).
    SeidFlag { expected: bool },
    /// The Follow-On flag was set on the last message of the datagram.
    FollowOnWithoutMessage,
    /// A node related message has the MP flag set. Clause 7.2.2.2 gives it MP = 0 (the header has no priority field, the octet is
    /// spare), so the priority read from it is not a priority. It is kept in the header so that the message is written back unchanged.
    PriorityOnNodeMessage,
    /// A node related message came in a datagram with other messages: "PFCP node related messages shall not be bundled" (clause 6.5).
    NodeMessageBundled,
}

/// A message that can be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    pub message: Message,
    /// What clauses 7.6.8 to 7.6.10 want logged: IEs not defined here, repeated, malformed optional ones, IEs of another interface.
    pub findings: Vec<Finding>,
    pub notes: Vec<Note>,
    /// The message exactly as received (header and IEs). Keep it to match a retransmitted request with its cached response.
    pub raw: Vec<u8>,
}

/// A response that carries a rejecting Cause (64 and above) and lacks IEs that clause 7.2.3.2 does not require in a rejection, so it
/// cannot be a typed [`Body`]. The IEs it has are kept raw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedResponse {
    pub header: Header,
    pub cause: Cause,
    /// The type of the IE the Offending IE IE names, if present.
    pub offending_ie: Option<u16>,
    pub ies: Vec<RawIe>,
    pub raw: Vec<u8>,
}

/// A response that cannot be used (clauses 7.6.3, 7.6.6, 7.6.7): stop retransmitting the request with the same sequence number and
/// tell the application. Nothing is sent back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadResponse {
    pub header: Header,
    pub cause: Cause,
    pub offending_ie: Option<u16>,
}

/// Why a datagram or message was dropped without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Discard {
    /// Shorter than a header (clause 7.6.3).
    TooShort,
    /// An unknown message type (clause 7.6.4).
    UnknownMessageType(u8),
    /// A known message type that is not defined on this reference point (clause 7.6.5).
    NotOnInterface(u8),
}

/// The outcome for one message of a datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// Boxed: a message is large.
    Delivered(Box<Delivered>),
    RejectedResponse(RejectedResponse),
    /// A request that cannot be used: answer with [`BadRequest::response`].
    BadRequest(BadRequest),
    BadResponse(BadResponse),
    /// The peer speaks another PFCP version: answer with [`Message::version_not_supported`] (with `seq` if it could be read) and
    /// drop the message (clause 7.6.2).
    VersionNotSupported {
        version: u8,
        seq: Option<SeqNo>,
    },
    Discarded(Discard),
}

fn cause_of(ies: &[RawIe]) -> Option<Cause> {
    ies.iter()
        .find(|ie| ie.ie_type == Cause::TYPE)
        .and_then(|ie| Cause::decode_value(&ie.data).ok())
}

fn bad(header: Header, cause: Cause, offending_ie: Option<u16>) -> Received {
    if is_request(header.message_type) {
        Received::BadRequest(BadRequest {
            header,
            cause,
            offending_ie,
            respond: header.message_type != MessageType::HEARTBEAT_REQUEST.0,
        })
    } else {
        Received::BadResponse(BadResponse {
            header,
            cause,
            offending_ie,
        })
    }
}

fn frame(
    f: &Frame<'_>,
    interface: Interface,
    trailing_octets: bool,
    fo_dangling: bool,
    bundled: bool,
) -> Received {
    let h = f.header;
    let t = h.message_type;
    if MessageType(t).name().is_none() {
        return Received::Discarded(Discard::UnknownMessageType(t));
    }
    if !MessageType(t).applies(interface) {
        return Received::Discarded(Discard::NotOnInterface(t));
    }
    if trailing_octets {
        return bad(h, Cause::INVALID_LENGTH, None);
    }
    let ies = match parse_ies(f.body) {
        Ok(ies) => ies,
        Err(e) => {
            let offending = match e {
                WireError::IeLength { ie_type, .. }
                | WireError::VendorIeTooShort { ie_type, .. } => Some(ie_type),
                _ => None,
            };
            return bad(h, Cause::INVALID_LENGTH, offending);
        }
    };
    let mut notes = Vec::new();
    if h.seid.is_some() != is_session_related(t) {
        notes.push(Note::SeidFlag {
            expected: is_session_related(t),
        });
    }
    if fo_dangling {
        notes.push(Note::FollowOnWithoutMessage);
    }
    if !is_session_related(t) {
        if h.priority.is_some() {
            notes.push(Note::PriorityOnNodeMessage);
        }
        if bundled || h.follow_on {
            notes.push(Note::NodeMessageBundled);
        }
    }
    let rejection = !is_request(t) && cause_of(&ies).is_some_and(|c| c.is_rejection());
    let check = check_message_ies(t, &ies, interface);
    if let (Some(m), false) = (check.missing.first(), rejection) {
        return bad(h, m.cause, Some(m.ie_type));
    }
    let mut ctx = Ctx::new();
    match Body::decode(t, &ies, &mut ctx) {
        Ok(_) if !rejection && mandatory_failure(t, &ctx.findings, interface).is_some() => {
            let (cause, ie) = mandatory_failure(t, &ctx.findings, interface).expect("checked");
            bad(h, cause, Some(ie))
        }
        Ok(body) => {
            let mut findings = check.findings;
            findings.extend(ctx.findings);
            Received::Delivered(Box::new(Delivered {
                message: Message { header: h, body },
                findings,
                notes,
                raw: f.raw.to_vec(),
            }))
        }
        Err(e) if rejection && e.kind == MsgErrorKind::MissingMandatory => {
            Received::RejectedResponse(RejectedResponse {
                header: h,
                cause: cause_of(&ies).expect("a rejection has a cause"),
                offending_ie: ies
                    .iter()
                    .find(|ie| ie.ie_type == pfcp_ie::OffendingIe::TYPE)
                    .and_then(|ie| pfcp_ie::OffendingIe::decode_value(&ie.data).ok())
                    .map(|o| o.0),
                ies,
                raw: f.raw.to_vec(),
            })
        }
        Err(e) => bad(h, e.cause(), Some(e.ie_type).filter(|&t| t != 0)),
    }
}

/// Take a UDP payload apart and apply clause 7.6 to every message in it (bundled messages are handled as if they came alone, clause
/// 6.5). The result has one entry per message, plus one for a problem that is not a message's (a datagram too short for a header, an
/// unsupported version).
///
/// What is **not** checked, because it needs state or knowledge of the peer: conditional presence, whether the message type is
/// expected in this direction, and whether an association exists. IEs that the tables do not define for `interface` are reported in
/// [`Delivered::findings`] but not removed.
pub fn receive(buf: &[u8], interface: Interface) -> Vec<Received> {
    let d = Datagram::parse(buf);
    let n = d.frames.len();
    let mut out = Vec::with_capacity(n + 1);
    let offset: usize = d.frames.iter().map(|f| f.raw.len()).sum();
    let last_has_fo = d.frames.last().is_some_and(|f| f.header.follow_on);
    let mut rest_error = d.error.clone();
    for (i, f) in d.frames.iter().enumerate() {
        let last = i + 1 == n;
        // octets after the last message: the datagram is longer than the Length field says (clause 7.6.3)
        let trailing =
            last && !last_has_fo && matches!(d.error, Some(WireError::LengthMismatch { .. }));
        let dangling = last && matches!(d.error, Some(WireError::FollowOnWithoutMessage));
        if (trailing && last) || dangling {
            rest_error = None;
        }
        out.push(frame(f, interface, trailing, dangling, n > 1));
    }
    if let Some(e) = rest_error {
        out.push(match e {
            WireError::UnsupportedVersion { version, seq } => {
                Received::VersionNotSupported { version, seq }
            }
            WireError::TooShortForHeader { .. } => Received::Discarded(Discard::TooShort),
            // the next message is longer than what is left (or its Length is too small for its own header): answer it if we can tell
            // what it is
            _ => match Header::decode_prefix(&buf[offset..]) {
                Ok((h, _)) => {
                    // the type is judged as for any other message: one that is unknown or not defined here is dropped, not answered
                    let t = h.message_type;
                    if MessageType(t).name().is_none() {
                        Received::Discarded(Discard::UnknownMessageType(t))
                    } else if !MessageType(t).applies(interface) {
                        Received::Discarded(Discard::NotOnInterface(t))
                    } else {
                        bad(h, Cause::INVALID_LENGTH, None)
                    }
                }
                Err(WireError::UnsupportedVersion { version, seq }) => {
                    Received::VersionNotSupported { version, seq }
                }
                Err(_) => Received::Discarded(Discard::TooShort),
            },
        });
    }
    out
}
