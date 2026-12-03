use pfcp_wire::Writer;

use crate::{Ie, IeError};

/// Cause (clause 8.2.1, Table 8.2.1-1): the result of a request, in every response message.
///
/// The value is kept as received, so a value of a later release survives; the constants are the values of Table 8.2.1-1.
/// Value 0 is reserved: [`Cause::decode_value`] rejects it ("treated as an invalid IE").
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cause(pub u8);

macro_rules! causes {
    ($( $(#[$m:meta])* $id:ident = $v:expr, $text:expr; )*) => {
        impl Cause {
            $( $(#[$m])* pub const $id: Cause = Cause($v); )*

            /// The meaning of a value of Table 8.2.1-1, or `None` for a spare value.
            pub fn name(self) -> Option<&'static str> {
                match self.0 { $( $v => Some($text), )* _ => None }
            }
        }
    };
}

causes! {
    /// 1: the request was accepted.
    REQUEST_ACCEPTED = 1, "Request accepted (success)";
    /// 2: returned by the UP function in a Session Deletion Response when it has more usage reports to send.
    MORE_USAGE_REPORT_TO_SEND = 2, "More Usage Report to send";
    /// 3: partial acceptance (PSUCC / PAPFD features).
    REQUEST_PARTIALLY_ACCEPTED = 3, "Request partially accepted";
    REQUEST_REJECTED = 64, "Request rejected (reason not specified)";
    SESSION_CONTEXT_NOT_FOUND = 65, "Session context not found";
    MANDATORY_IE_MISSING = 66, "Mandatory IE missing";
    CONDITIONAL_IE_MISSING = 67, "Conditional IE missing";
    INVALID_LENGTH = 68, "Invalid length";
    MANDATORY_IE_INCORRECT = 69, "Mandatory IE incorrect";
    INVALID_FORWARDING_POLICY = 70, "Invalid Forwarding Policy";
    INVALID_F_TEID_ALLOCATION_OPTION = 71, "Invalid F-TEID allocation option";
    NO_ESTABLISHED_PFCP_ASSOCIATION = 72, "No established PFCP Association";
    RULE_CREATION_MODIFICATION_FAILURE = 73, "Rule creation/modification Failure";
    PFCP_ENTITY_IN_CONGESTION = 74, "PFCP entity in congestion";
    NO_RESOURCES_AVAILABLE = 75, "No resources available";
    SERVICE_NOT_SUPPORTED = 76, "Service not supported";
    SYSTEM_FAILURE = 77, "System failure";
    REDIRECTION_REQUESTED = 78, "Redirection Requested";
    ALL_DYNAMIC_ADDRESSES_ARE_OCCUPIED = 79, "All dynamic addresses are occupied";
    UNKNOWN_PRE_DEFINED_RULE = 80, "Unknown Pre-defined Rule";
    UNKNOWN_APPLICATION_ID = 81, "Unknown Application ID";
    L2TP_TUNNEL_ESTABLISHMENT_FAILURE = 82, "L2TP tunnel Establishment failure";
    L2TP_SESSION_ESTABLISHMENT_FAILURE = 83, "L2TP session Establishment failure";
    L2TP_TUNNEL_RELEASE = 84, "L2TP tunnel release";
    L2TP_SESSION_RELEASE = 85, "L2TP session release";
    PFCP_SESSION_RESTORATION_FAILURE = 86, "PFCP session restoration failure due to requested resource not available";
    L2TP_TUNNEL_AUTH_FAILURE = 87, "L2TP tunnel Establishment failure - Tunnel Auth Failure";
    L2TP_SESSION_AUTH_FAILURE = 88, "L2TP Session Establishment failure - Session Auth Failure";
    L2TP_LNS_NOT_REACHABLE = 89, "L2TP tunnel Establishment failure - LNS not reachable";
    PFD_CONTENTS_SYNTAX_ERROR = 90, "PFD Contents Syntax Error";
    PFD_CONTENTS_SEMANTICS_ERROR = 91, "PFD Contents Semantics Error";
    PFD_APPLICATION_ID_UNKNOWN = 92, "PFD Application Id Unknown";
}

impl Cause {
    /// 1 to 63: an acceptance. Spare values in the range are "interpreted as an unspecified acceptance cause" (Table 8.2.1-1 NOTE 1).
    pub fn is_acceptance(self) -> bool {
        (1..=63).contains(&self.0)
    }

    /// 64 to 255: a rejection. Spare values in the range are rejections of an unspecified kind (NOTE 2).
    pub fn is_rejection(self) -> bool {
        self.0 >= 64
    }
}

impl core::fmt::Debug for Cause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(n) => write!(f, "Cause({} {n})", self.0),
            None => write!(f, "Cause({} spare)", self.0),
        }
    }
}

impl Ie for Cause {
    const TYPE: u16 = 19;
    const NAME: &'static str = "Cause";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let v = *data.first().ok_or(IeError::Length {
            ie: "Cause",
            expected: "at least 1",
            got: 0,
        })?;
        if v == 0 {
            return Err(IeError::invalid(
                "Cause",
                "value 0 is reserved (Table 8.2.1-1)",
            ));
        }
        Ok(Cause(v))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 == 0 {
            Err(IeError::invalid(
                "Cause",
                "value 0 is reserved and shall not be sent",
            ))
        } else {
            Ok(())
        }
    }
}
