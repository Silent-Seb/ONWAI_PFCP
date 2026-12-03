use pfcp_wire::{IeRef, RawIe, Writer};

use crate::IeError;

/// A leaf IE: a Rust type for the *value* of one information element of TS 29.244 clause 8.2, with its codec.
///
/// Policy shared by every implementation:
/// * **Decoding is lenient.** Spare bits are ignored, octets beyond the defined layout (the "present only if explicitly specified"
///   extension octets of later releases) are skipped, and flag combinations the spec forbids are accepted when the layout is still
///   unambiguous; call [`Ie::validate`] (the message layer does, for mandatory IEs) to find them.
/// * **Encoding is strict.** [`Ie::encode`] validates first, writes spare bits as 0 and no extension octets.
/// * Where a layout carries bits we do not name (the feature and flag bitmaps), the whole value is kept, so decode then encode gives the
///   same octets.
pub trait Ie: Sized {
    /// The IE type value of Table 8.1.2-1.
    const TYPE: u16;
    /// The name of Table 8.1.2-1.
    const NAME: &'static str;

    /// Decode the value, i.e. the octets after the 4-octet IE header.
    fn decode_value(data: &[u8]) -> Result<Self, IeError>;

    /// Append the value (no IE header).
    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError>;

    /// Checks of the "shall" rules a decoder lets through (see the trait documentation). The default accepts everything.
    fn validate(&self) -> Result<(), IeError> {
        Ok(())
    }

    /// Decode an IE borrowed from a message; fails with [`IeError::WrongType`] for another IE type.
    fn decode(ie: &IeRef<'_>) -> Result<Self, IeError> {
        if ie.ie_type != Self::TYPE || ie.enterprise_id.is_some() {
            return Err(IeError::WrongType {
                expected: Self::TYPE,
                got: ie.ie_type,
            });
        }
        Self::decode_value(ie.data)
    }

    /// Append the whole IE: header and value.
    fn encode(&self, w: &mut Writer) -> Result<(), IeError> {
        self.validate()?;
        w.ie_try(Self::TYPE, |w| self.encode_value(w))
    }

    /// The IE as a [`RawIe`], for a message that is a list of raw IEs.
    fn to_raw(&self) -> Result<RawIe, IeError> {
        let mut v = Writer::new();
        self.validate()?;
        self.encode_value(&mut v)?;
        Ok(RawIe::new(Self::TYPE, v.into_vec())?)
    }

    fn from_raw(raw: &RawIe) -> Result<Self, IeError> {
        Self::decode(&raw.as_ref())
    }
}
