use pfcp_ie::{Cause, Ie, IeError, OffendingIe};
use pfcp_wire::{Header, RawIe, Seid, SeqNo, Writer, parse_ies};

use crate::validate::Check;
use crate::{Body, Finding, Interface, MessageType, MsgError, check_message_ies};

/// Message types that start a procedure (clause 7.3): the ones whose name ends in "Request". A response is the request's type plus 1.
pub fn is_request(message_type: u8) -> bool {
    matches!(
        message_type,
        1 | 3 | 5 | 7 | 9 | 12 | 14 | 16 | 50 | 52 | 54 | 56
    )
}

/// Session related messages (50 to 57) carry a SEID in the header; node related messages (1 to 17) do not (clause 7.2.2.4.1).
pub fn is_session_related(message_type: u8) -> bool {
    (50..=57).contains(&message_type)
}

/// A PFCP message: the header and the typed body.
///
/// `header.message_type` is always replaced by the body's type when encoding, so they cannot disagree on the wire. The header's
/// length is computed, not stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub body: Body,
}

/// Why a message could not be sent as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// The message could not be encoded.
    Encode(MsgError),
    /// The message type does not exist on that reference point (Table 7.3-1).
    NotOnInterface {
        message_type: u8,
        interface: Interface,
    },
    /// Mandatory IEs for that reference point are missing.
    Missing(Vec<crate::Missing>),
    /// IEs that the tables do not define for that reference point are present.
    NotApplicable(Vec<Finding>),
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SendError::Encode(e) => write!(f, "{e}"),
            SendError::NotOnInterface {
                message_type,
                interface,
            } => write!(
                f,
                "message type {message_type} does not exist on {}",
                interface.name()
            ),
            SendError::Missing(m) => write!(
                f,
                "mandatory IEs missing: {:?}",
                m.iter().map(|m| m.ie_type).collect::<Vec<_>>()
            ),
            SendError::NotApplicable(v) => write!(
                f,
                "IEs not applicable on this interface: {:?}",
                v.iter().map(|f| f.ie_type).collect::<Vec<_>>()
            ),
        }
    }
}

impl std::error::Error for SendError {}

fn header_error(why: &'static str) -> MsgError {
    MsgError::malformed("PFCP header", 0, IeError::invalid("PFCP header", why))
}

impl Message {
    /// A node related message (no SEID).
    pub fn node(seq: SeqNo, body: Body) -> Self {
        Message {
            header: Header::node(body.message_type(), seq),
            body,
        }
    }

    /// A session related message. `seid` is the **peer's** SEID, or 0 if it is not known (clause 7.2.2.4.2: the Session Establishment
    /// Request always has 0).
    pub fn session(seid: Seid, seq: SeqNo, body: Body) -> Self {
        Message {
            header: Header::session(body.message_type(), seid, seq),
            body,
        }
    }

    /// The Version Not Supported Response for a message of an unsupported version (clause 7.4.4.7): only the header, with the sequence
    /// number of the message it answers and our version, 1.
    pub fn version_not_supported(seq: SeqNo) -> Self {
        Message::node(
            seq,
            Body::VersionNotSupportedResponse(crate::VersionNotSupportedResponse::new()),
        )
    }

    pub fn message_type(&self) -> u8 {
        self.body.message_type()
    }

    pub fn is_request(&self) -> bool {
        is_request(self.message_type())
    }

    pub fn is_session_related(&self) -> bool {
        is_session_related(self.message_type())
    }

    /// The body's IEs as raw IEs, in the order of the specification's table.
    pub fn ies(&self) -> Result<Vec<RawIe>, MsgError> {
        let mut w = Writer::new();
        self.body.encode_ies(&mut w)?;
        parse_ies(w.as_slice()).map_err(|e| MsgError::malformed("PFCP message", 0, e))
    }

    /// The Cause IE of the message, if it has one.
    pub fn cause(&self) -> Option<Cause> {
        self.ies()
            .ok()?
            .iter()
            .find(|ie| ie.ie_type == Cause::TYPE)
            .and_then(|ie| Cause::from_raw(ie).ok())
    }

    fn encode_one(&self, follow_on: bool) -> Result<Vec<u8>, MsgError> {
        let t = self.message_type();
        if !matches!(self.body, Body::Unknown { .. })
            && self.header.seid.is_some() != is_session_related(t)
        {
            return Err(header_error(if is_session_related(t) {
                "a session related message needs a SEID"
            } else {
                "a node related message has no SEID"
            }));
        }
        // "The PFCP message header for the node related messages shall not contain the SEID field" and has MP = 0 (clause 7.2.2.2): the
        // message priority is a field of the session header only
        if !matches!(self.body, Body::Unknown { .. })
            && self.header.priority.is_some()
            && !is_session_related(t)
        {
            return Err(header_error(
                "a node related message has no message priority (MP = 0)",
            ));
        }
        let mut h = self.header;
        h.message_type = t;
        h.follow_on = follow_on;
        let mut body = Writer::new();
        self.body.encode_ies(&mut body)?;
        let mut out = Writer::new();
        h.encode(body.len(), &mut out)
            .map_err(|e| MsgError::malformed("PFCP header", 0, e))?;
        out.put_bytes(body.as_slice());
        Ok(out.into_vec())
    }

    /// Encode the message (header, then the IEs in the order of the specification's table, then the `extra` ones). The flags must fit
    /// the type: a session related message needs a SEID, a node related one has none and no message priority.
    pub fn encode(&self) -> Result<Vec<u8>, MsgError> {
        self.encode_one(false)
    }

    /// The checks the receiving side would make, run on this message: mandatory IEs missing for `interface`, IEs not defined for it.
    pub fn check(&self, interface: Interface) -> Result<Check, MsgError> {
        let ies = self.ies()?;
        Ok(check_message_ies(self.message_type(), &ies, interface))
    }

    /// Like [`Message::encode`], but refuses a message that `interface` does not have, that lacks a mandatory IE of that interface or
    /// that carries an IE that interface does not define. Conditional IEs are checked when the message itself holds the condition (see
    /// [`crate::check_message_ies`]) and when a response's Cause alone decides it, not when the condition needs state (see [`crate::check_cause_conditions`]).
    pub fn encode_for(&self, interface: Interface) -> Result<Vec<u8>, SendError> {
        let t = self.message_type();
        if !MessageType(t).applies(interface) {
            return Err(SendError::NotOnInterface {
                message_type: t,
                interface,
            });
        }
        let ies = self.ies().map_err(SendError::Encode)?;
        let mut c = check_message_ies(t, &ies, interface);
        // the conditional IEs that depend on the Cause alone (UP F-SEID with success, Offending IE with a missing or faulty IE, ...)
        c.missing
            .extend(crate::check_cause_conditions(t, &ies, interface));
        if !c.missing.is_empty() {
            return Err(SendError::Missing(c.missing));
        }
        if !c.findings.is_empty() {
            return Err(SendError::NotApplicable(c.findings));
        }
        self.encode().map_err(SendError::Encode)
    }
}

/// Several session related messages in one UDP payload (clauses 6.5, 7.2.1A). The FO flag is set on all but the last. Node related
/// messages cannot be bundled.
pub fn encode_bundle(messages: &[Message]) -> Result<Vec<u8>, MsgError> {
    let mut out = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        if !m.is_session_related() {
            return Err(header_error(
                "node related messages are not bundled (clause 6.5)",
            ));
        }
        out.extend_from_slice(&m.encode_one(i + 1 < messages.len())?);
    }
    Ok(out)
}

/// What to send back for a request that could not be used (clause 7.6): a response of the request's type plus 1 with a Cause and, for the
/// errors that name an IE, the Offending IE. See [`BadRequest::response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadRequest {
    /// The header of the request (its sequence number goes into the response, and whether it had a SEID decides the response's form).
    pub header: Header,
    pub cause: Cause,
    pub offending_ie: Option<u16>,
    /// False for the Heartbeat Request: clause 7.6 exempts it from error responses.
    pub respond: bool,
}

impl BadRequest {
    /// The response to send, or `None` if none is due. `own_ies` are the IEs the response type needs besides the Cause and the
    /// Offending IE: clause 7.2.3.2 lets a rejection carry only the Cause, **except** for the Node ID and the Offending IE, but some
    /// response types also have a mandatory plain field such as the Recovery Time Stamp; give those here (the call fails with
    /// "mandatory IE missing" if a plain field is still absent). `seid` is the peer's SEID if known: a session related response uses
    /// it, or 0 (clause 7.2.2.4.2).
    pub fn response(
        &self,
        own_ies: Vec<RawIe>,
        seid: Option<Seid>,
    ) -> Option<Result<Message, MsgError>> {
        if !self.respond {
            return None;
        }
        Some(self.build(own_ies, seid))
    }

    fn build(&self, own_ies: Vec<RawIe>, seid: Option<Seid>) -> Result<Message, MsgError> {
        let t = self.header.message_type + 1;
        let mut ies = vec![
            self.cause
                .to_raw()
                .map_err(|e| MsgError::malformed("response", Cause::TYPE, e))?,
        ];
        if let Some(o) = self.offending_ie {
            ies.push(
                OffendingIe(o)
                    .to_raw()
                    .map_err(|e| MsgError::malformed("response", OffendingIe::TYPE, e))?,
            );
        }
        ies.extend(own_ies);
        let body = Body::decode(t, &ies, &mut crate::Ctx::new())?;
        let header = match self.header.seid {
            Some(_) => Header::session(t, seid.unwrap_or(Seid(0)), self.header.seq),
            None => Header::node(t, self.header.seq),
        };
        Ok(Message { header, body })
    }
}
