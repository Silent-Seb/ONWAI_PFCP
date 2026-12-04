use core::fmt;

use pfcp_wire::WireError;

/// Why an IE value could not be decoded or encoded.
///
/// For the receiver, clause 7.6 sorts these into two Cause values: [`IeError::is_length_error`] is "Invalid length" (68), anything else
/// that makes a *mandatory* IE unusable is "Mandatory IE incorrect" (69); an optional IE with such an error is treated as absent
/// (clause 7.6.8). The layer that knows which IE is mandatory makes that call, not this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IeError {
    /// The wire layer: a read past the end of the value (the IE is shorter than its layout) or an IE that does not fit its Length.
    Wire(WireError),
    /// The value is not a length this IE can have.
    Length {
        ie: &'static str,
        expected: &'static str,
        got: usize,
    },
    /// The value is of the right size but means something the specification excludes: a reserved value, a flag combination that
    /// "shall not" occur, a missing mandatory part, malformed text.
    Invalid {
        ie: &'static str,
        reason: &'static str,
    },
    /// [`crate::Ie::decode`] was given an IE of another type.
    WrongType { expected: u16, got: u16 },
}

impl IeError {
    pub fn invalid(ie: &'static str, reason: &'static str) -> Self {
        IeError::Invalid { ie, reason }
    }

    /// True for the errors that clause 7.6.7 calls "invalid length".
    pub fn is_length_error(&self) -> bool {
        matches!(
            self,
            IeError::Length { .. }
                | IeError::Wire(
                    WireError::Truncated { .. }
                        | WireError::IeLength { .. }
                        | WireError::IeHeaderTruncated { .. }
                        | WireError::VendorIeTooShort { .. }
                )
        )
    }
}

impl From<WireError> for IeError {
    fn from(e: WireError) -> Self {
        IeError::Wire(e)
    }
}

impl fmt::Display for IeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IeError::Wire(e) => write!(f, "{e}"),
            IeError::Length { ie, expected, got } => {
                write!(f, "{ie}: length {got}, expected {expected}")
            }
            IeError::Invalid { ie, reason } => write!(f, "{ie}: {reason}"),
            IeError::WrongType { expected, got } => write!(
                f,
                "IE type {got} given to the decoder of IE type {expected}"
            ),
        }
    }
}

impl std::error::Error for IeError {}
