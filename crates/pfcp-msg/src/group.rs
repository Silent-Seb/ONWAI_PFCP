//! The machinery the generated message and grouped-IE types use: field descriptions, the [`Member`] and [`Grouped`] traits and the
//! [`Slots`] helper that sorts the IEs of a message body into fields.

use pfcp_ie::Ie;
use pfcp_wire::{RawIe, Writer, parse_ies};

use crate::{Ctx, FindingKind, Interface, MsgError};

/// Presence of an IE in the table of its message or grouped IE (clause 7.2.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Presence {
    Mandatory,
    Conditional,
    Optional,
    ConditionalOptional,
}

/// One row of a message or grouped-IE table, as the generator read it from the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// The Rust field name.
    pub field: &'static str,
    /// The IE name of Table 8.1.2-1.
    pub name: &'static str,
    pub ie_type: u16,
    /// The presence given by the table. A field is a plain value (not an `Option`) only if it is mandatory on every interface; see
    /// [`FieldSpec::required`].
    pub presence: Presence,
    /// The IE may occur several times (a `Vec` field). Derived from the Condition/Comment text; the spec has no multiplicity column.
    pub multi: bool,
    /// Applicability on Sxa, Sxb, Sxc, N4, N4mb (the "Appl." columns).
    pub appl: [bool; 5],
    /// The IE is itself a grouped IE.
    pub grouped: bool,
    /// The generated field is a plain value, not an `Option` or `Vec`.
    pub required: bool,
}

impl FieldSpec {
    pub fn applies(&self, i: Interface) -> bool {
        i.applies_in(&self.appl)
    }

    /// Is the IE defined on every reference point `i` stands for (a mandatory IE is required only then)?
    pub fn applies_everywhere(&self, i: Interface) -> bool {
        i.applies_everywhere_in(&self.appl)
    }
}

/// A value that is one IE of its parent: a leaf IE of `pfcp-ie` or a generated grouped IE.
pub trait Member: Sized {
    const IE_TYPE: u16;

    fn decode_member(ie: &RawIe, parent: &'static str, ctx: &mut Ctx) -> Result<Self, MsgError>;

    fn encode_member(&self, parent: &'static str, w: &mut Writer) -> Result<(), MsgError>;
}

impl<T: Ie> Member for T {
    const IE_TYPE: u16 = T::TYPE;

    fn decode_member(ie: &RawIe, parent: &'static str, _ctx: &mut Ctx) -> Result<Self, MsgError> {
        T::decode_value(&ie.data).map_err(|e| MsgError::malformed(parent, T::TYPE, e))
    }

    fn encode_member(&self, parent: &'static str, w: &mut Writer) -> Result<(), MsgError> {
        self.encode(w)
            .map_err(|e| MsgError::malformed(parent, T::TYPE, e))
    }
}

/// A message body or a grouped IE: a list of IEs with typed fields (generated).
pub trait Grouped: Sized {
    const NAME: &'static str;
    const FIELDS: &'static [FieldSpec];

    /// Sort `ies` into the fields. Problems that leave the parent usable are recorded in `ctx`; a missing or malformed mandatory IE is
    /// an error.
    fn decode_ies(ies: &[RawIe], ctx: &mut Ctx) -> Result<Self, MsgError>;

    /// Write the IEs in the order of the specification's table, then the `extra` ones.
    fn encode_ies(&self, w: &mut Writer) -> Result<(), MsgError>;

    /// The IEs that were not used (unknown, unexpected, repeated, or malformed optional ones), exactly as received.
    fn extra(&self) -> &[RawIe];
}

/// Decode the value of a grouped IE (what a generated `Member` impl calls).
pub fn decode_group<G: Grouped>(
    ie: &RawIe,
    ie_type: u16,
    parent: &'static str,
    ctx: &mut Ctx,
) -> Result<G, MsgError> {
    let ies = parse_ies(&ie.data).map_err(|e| MsgError::malformed(parent, ie_type, e))?;
    G::decode_ies(&ies, ctx)
}

/// Encode a grouped IE with its header.
pub fn encode_group<G: Grouped>(
    g: &G,
    ie_type: u16,
    parent: &'static str,
    w: &mut Writer,
) -> Result<(), MsgError> {
    w.ie_try(ie_type, |w| g.encode_ies(w))
        .map_err(|e: MsgError| {
            if e.parent.is_empty() {
                MsgError {
                    parent,
                    ie_type,
                    kind: e.kind,
                }
            } else {
                e
            }
        })
}

/// Write an IE that is kept raw.
pub fn encode_raw(ie: &RawIe, parent: &'static str, w: &mut Writer) -> Result<(), MsgError> {
    ie.encode(w)
        .map_err(|e| MsgError::malformed(parent, ie.ie_type, e))
}

impl From<pfcp_wire::WireError> for MsgError {
    fn from(e: pfcp_wire::WireError) -> Self {
        MsgError::malformed("", 0, e)
    }
}

/// The IEs of the PFCP Session Modification Request itself (not of an "Update ..." group) that the specification removes with a null
/// length: the Trace Information ("a Trace Information with a null length indicates that the trace session shall be deactivated", clause
/// 5.15) and the UE Level Measurements Configuration (clause 5.15A: "to stop the UE level measurement while continuing the trace
/// session"). An empty one is a removal, not a malformed IE.
const NULL_LENGTH_IN_MODIFICATION: [u16; 2] = [
    <pfcp_ie::TraceInformation as Ie>::TYPE,
    <pfcp_ie::UeLevelMeasurementsConfiguration as Ie>::TYPE,
];

/// Sorts the IEs of one body into fields while decoding.
#[derive(Debug)]
pub struct Slots<'a> {
    ies: &'a [RawIe],
    used: Vec<bool>,
    parent: &'static str,
    fields: &'static [FieldSpec],
}

impl<'a> Slots<'a> {
    pub fn new(ies: &'a [RawIe], parent: &'static str, fields: &'static [FieldSpec]) -> Self {
        Slots {
            ies,
            used: vec![false; ies.len()],
            parent,
            fields,
        }
    }

    fn of_type(&self, ie_type: u16) -> Vec<usize> {
        (0..self.ies.len())
            .filter(|&i| !self.used[i] && self.ies[i].ie_type == ie_type)
            .collect()
    }

    fn note_repeats(&self, idx: &[usize], ctx: &mut Ctx) {
        for &i in idx.iter().skip(1) {
            ctx.note(self.parent, self.ies[i].ie_type, FindingKind::Repeated);
        }
    }

    /// A mandatory field: the first IE of the type, which has to be there and well-formed.
    pub fn required<T: Member>(&mut self, ctx: &mut Ctx) -> Result<T, MsgError> {
        let idx = self.of_type(T::IE_TYPE);
        let Some(&first) = idx.first() else {
            return Err(MsgError::missing(self.parent, T::IE_TYPE));
        };
        let v = T::decode_member(&self.ies[first], self.parent, ctx)?;
        self.used[first] = true;
        self.note_repeats(&idx, ctx);
        Ok(v)
    }

    /// What to report for the IE at `i` that did not decode: an IE with no content inside an "Update ..." grouped IE is a removal
    /// (clauses 5.2.1, 5.6.3), anything else is malformed.
    fn failure(&self, i: usize, e: MsgError) -> FindingKind {
        if self.ies[i].data.is_empty()
            && (self.parent.starts_with("Update ")
                || crate::validate::is_null_length_in_pdi(self.parent, self.ies[i].ie_type)
                || (self.parent == "PFCP Session Modification Request"
                    && NULL_LENGTH_IN_MODIFICATION.contains(&self.ies[i].ie_type)))
        {
            return FindingKind::NullLength;
        }
        FindingKind::Malformed(match e.kind {
            crate::MsgErrorKind::Malformed(ie) => ie,
            crate::MsgErrorKind::MissingMandatory => {
                pfcp_ie::IeError::invalid("grouped IE", "a mandatory IE inside is missing")
            }
        })
    }

    /// An optional field: the first IE of the type; if it is malformed it is treated as absent and kept raw.
    pub fn optional<T: Member>(&mut self, ctx: &mut Ctx) -> Option<T> {
        let idx = self.of_type(T::IE_TYPE);
        let first = *idx.first()?;
        self.note_repeats(&idx, ctx);
        match T::decode_member(&self.ies[first], self.parent, ctx) {
            Ok(v) => {
                self.used[first] = true;
                Some(v)
            }
            Err(e) => {
                let kind = self.failure(first, e);
                ctx.note(self.parent, T::IE_TYPE, kind);
                None
            }
        }
    }

    /// A repeatable field: every IE of the type; malformed ones are skipped (kept raw).
    pub fn many<T: Member>(&mut self, ctx: &mut Ctx) -> Vec<T> {
        let mut out = Vec::new();
        for i in self.of_type(T::IE_TYPE) {
            match T::decode_member(&self.ies[i], self.parent, ctx) {
                Ok(v) => {
                    self.used[i] = true;
                    out.push(v);
                }
                Err(e) => {
                    let kind = self.failure(i, e);
                    ctx.note(self.parent, T::IE_TYPE, kind);
                }
            }
        }
        out
    }

    /// The IEs nobody took, in their original order. Those whose type no field has are reported as [`FindingKind::NotDefinedHere`].
    pub fn finish(self, ctx: &mut Ctx) -> Vec<RawIe> {
        let mut extra = Vec::new();
        for (i, ie) in self.ies.iter().enumerate() {
            if self.used[i] {
                continue;
            }
            if !self.fields.iter().any(|f| f.ie_type == ie.ie_type) {
                ctx.note(self.parent, ie.ie_type, FindingKind::NotDefinedHere);
            }
            extra.push(ie.clone());
        }
        extra
    }
}

/// Decode `data` (the concatenated IEs of a body) as `G`, encode it again and return the octets and the findings. For tests and fuzzing.
pub fn roundtrip<G: Grouped>(data: &[u8]) -> Result<(Vec<u8>, Vec<crate::Finding>), MsgError> {
    let ies = parse_ies(data).map_err(|e| MsgError::malformed(G::NAME, 0, e))?;
    let mut ctx = Ctx::new();
    let g = G::decode_ies(&ies, &mut ctx)?;
    let mut w = Writer::new();
    g.encode_ies(&mut w)?;
    Ok((w.into_vec(), ctx.findings))
}
