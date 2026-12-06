//! PFCP messages and grouped information elements of 3GPP TS 29.244 (Rel-20), **generated** from the tables of the specification
//! (`specs/model`, by `cargo xtask gen`). Do not edit `src/generated/`.
//!
//! * Every message (clauses 7.4 and 7.5) is a struct, e.g. [`SessionEstablishmentRequest`]; every grouped IE (clause 7.5.x tables) is
//!   a struct too, e.g. [`CreatePdr`]. Their fields are the rows of the table, with leaf IEs from `pfcp-ie`.
//! * A field is a plain value if the IE is mandatory on every reference point, an `Option` otherwise, and a `Vec` if the IE may be
//!   repeated. Which IEs apply to which of Sxa, Sxb, Sxc, N4 and N4mb is in each type's `FIELDS` ([`FieldSpec::appl`]).
//! * Every struct has an `extra` list: the IEs that were not used (unknown, unexpected, repeated, or malformed optional ones) kept
//!   exactly as received, so that relaying a message loses nothing.
//! * [`Grouped::decode_ies`] / [`Grouped::encode_ies`] convert between the IE list of a body and the struct; problems that leave the
//!   message usable are collected in a [`Ctx`] as [`Finding`]s (clauses 7.6.8 to 7.6.10), a missing or malformed mandatory IE is a
//!   [`MsgError`] that names the offending IE (clause 7.6.6, 7.6.7). Encoding writes the IEs in the order of the specification's table.
//! * [`Body`] is one value of any message type; [`MessageType`] and [`IeType`] name the numbers.
//!
//! **The message layer:** [`Message`] is a header and a [`Body`]; [`receive()`](fn@receive) takes a UDP payload apart per clause 7.6 (version,
//! length, unknown/unexpected message, missing or malformed IEs, bundling) and returns one [`Received`] per message; [`BadRequest`] builds
//! the error response; [`Message::encode_for`] refuses what an interface does not define; [`check_message_ies`] validates IEs against
//! the per-interface tables.

mod error;
mod generated;
mod group;
mod interface;
mod message;
mod receive;
mod validate;

pub use error::{Ctx, Finding, FindingKind, MsgError, MsgErrorKind};
pub use generated::*;
pub use group::{
    FieldSpec, Grouped, Member, Presence, Slots, decode_group, encode_group, encode_raw, roundtrip,
};
pub use interface::Interface;
pub use message::{BadRequest, Message, SendError, encode_bundle, is_request, is_session_related};
pub use pfcp_ie as ie;
pub use pfcp_wire as wire;
pub use receive::{BadResponse, Delivered, Discard, Note, Received, RejectedResponse, receive};
pub use validate::{Check, Missing, check_cause_conditions, check_message_ies};
