use core::fmt;

use pfcp_ie::{Cause, IeError};

/// A problem that makes a message or grouped IE unusable: a mandatory IE is missing or malformed. `parent` names the message or
/// grouped IE that was being read and `ie_type` is the IE type of the offender (the "Offending IE" of the response, clause 7.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgError {
    pub parent: &'static str,
    pub ie_type: u16,
    pub kind: MsgErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MsgErrorKind {
    /// A mandatory IE (clause 7.6.6) is absent.
    MissingMandatory,
    /// A mandatory IE (or the whole grouped content) could not be decoded or encoded.
    Malformed(IeError),
}

impl MsgError {
    pub fn missing(parent: &'static str, ie_type: u16) -> Self {
        MsgError {
            parent,
            ie_type,
            kind: MsgErrorKind::MissingMandatory,
        }
    }

    pub fn malformed(parent: &'static str, ie_type: u16, e: impl Into<IeError>) -> Self {
        MsgError {
            parent,
            ie_type,
            kind: MsgErrorKind::Malformed(e.into()),
        }
    }

    /// The Cause the clause 7.6 response to a request with this error carries: "Mandatory IE missing" (66), "Invalid length" (68) or
    /// "Mandatory IE incorrect" (69).
    pub fn cause(&self) -> Cause {
        match &self.kind {
            MsgErrorKind::MissingMandatory => Cause::MANDATORY_IE_MISSING,
            MsgErrorKind::Malformed(e) if e.is_length_error() => Cause::INVALID_LENGTH,
            MsgErrorKind::Malformed(_) => Cause::MANDATORY_IE_INCORRECT,
        }
    }
}

impl fmt::Display for MsgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            MsgErrorKind::MissingMandatory => write!(
                f,
                "{}: mandatory IE type {} missing",
                self.parent, self.ie_type
            ),
            MsgErrorKind::Malformed(e) => {
                write!(f, "{}: IE type {}: {e}", self.parent, self.ie_type)
            }
        }
    }
}

impl std::error::Error for MsgError {}

/// What was noticed about an IE that did not stop the decoding (clauses 7.6.8 to 7.6.10). The IE itself is kept in the `extra` list of
/// its parent, byte-identical, so nothing is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindingKind {
    /// An optional or conditional IE could not be decoded: it is treated as absent (clause 7.6.8).
    Malformed(IeError),
    /// An IE with a null length inside an "Update ..." grouped IE: the specification's way to remove what the IE provisioned (clauses
    /// 5.2.1, 5.6.3: "updating the Rule including the IEs to be removed with a null length", a URR ID or QER ID with length 0 in an
    /// Update PDR). It is not malformed: the typed field is empty and the IE stays in `extra`, byte-identical, for the receiver to act on.
    NullLength,
    /// The IE type occurs again where repetition is not specified: only the first is used (clause 7.6.10).
    Repeated,
    /// The IE type is not one this message or grouped IE defines: unknown, or known but unexpected here (clauses 7.6.1, 7.6.9).
    NotDefinedHere,
    /// The IE is defined for this message or grouped IE but not on the reference point it arrived on (the "Appl." columns). It is
    /// reported, not removed: the typed field holds it.
    NotOnThisInterface(crate::Interface),
    /// The IE is present together with the IE of this type, which the specification excludes ("When this IE is present, the Transport
    /// Level Marking IE shall not be present", Table 7.5.2.3-2; the Query URR IE next to the QAURR flag of the PFCPSMReq-Flags, Table
    /// 7.5.4.1-1 NOTE 3). Both stay in their fields.
    ExcludedBy(u16),
    /// The IE occurs more often than its table allows (the value is the most instances): up to 16 MAC addresses in an Ethernet Packet
    /// Filter, two UE IP address Pool Identities in a Create PDR, two MPQUIC Address Informations, two Access Availability
    /// Informations. Clause 7.6.10: "only the contents of specified repeated information elements shall be handled". All instances stay
    /// in their field, the receiver uses the first ones.
    TooManyInstances(usize),
    /// The IE is in a response whose Cause rejects the request. Clause 7.2.3.2: "Only the Cause IE at message level shall be included
    /// in the response if the Cause contains a value that indicates that the request is not accepted", except the Node ID, the Offending
    /// IE and (in session related messages) the Load Control Information, Overload Control Information and Failed Rule ID IEs, and the
    /// Alternative SMF IP Address of a rejection with the Cause "Redirection Requested" (Table 7.5.9.1-1). An IE the
    /// table makes mandatory stays allowed, since the typed message cannot leave it out. It is reported, not removed.
    InRejection,
    /// A Create or Update FAR, URR or QER carries a predefined rule ID (bit 8 of the ID set). Clause 5.2.1: "If the CP function activates
    /// the traffic handling policies by including predefined FAR/URR/QER ID(s), i.e. where bit 8 is set to "1", then Create/Update
    /// FAR/URR/QER IE(s) that shares the same ID shall not be present." It is reported, not removed.
    PredefinedIdInRule,
    /// A Priority of a Forwarding Action Information of a Create MAR that its Steering Mode does not allow (Table 7.5.2.8-2, NOTE 2:
    /// "Active", "Standby" or "No Standby" for Active-Standby, "High" or "Low" for Priority-based, "Primary" or "Secondary" for
    /// Redundant).
    PriorityNotForSteeringMode,
    /// The Priority of the 3GPP and of the Non-3GPP Access Forwarding Action Information of a Create MAR is the same (Table 7.5.2.8-2,
    /// NOTE 2: "shall set different values"; for the Redundant mode only if both carry the Priority IE).
    PriorityNotDifferent,
    /// An N6 Delay Measurement Protocols IE the SMF sends to say which protocol to use has not exactly one protocol bit set (clause
    /// 8.2.246: "One and only one bit shall be set to "1" when this IE is used by the SMF to indicate the N6 delay measurement protocol
    /// to use"; several bits are for the UPF's list of supported protocols). Judged in the N6 Delay Measurement Control Information and
    /// the Protocol Specific Configuration Parameters.
    NotOneProtocol,
    /// The Threshold Values of a Create MAR with the Redundant mode carry both the RTT and the Packet Loss Rate (Table 7.5.2.8-1: "If
    /// the Steering Mode is Redundant, either a (maximum) RTT or a (maximum) Packet Loss Rate may be provided, but not both").
    ThresholdsNotOne,
    /// The Weights of the Forwarding Action Informations of a Create MAR with the Load Balancing mode do not sum up to 100 (Table
    /// 7.5.2.8-2, NOTE 1: "need to sum up to 100"). Reported on the Create MAR.
    WeightsNotHundred,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub parent: &'static str,
    pub ie_type: u16,
    pub kind: FindingKind,
}

/// Collects the [`Finding`]s of one decoding.
#[derive(Debug, Default, Clone)]
pub struct Ctx {
    pub findings: Vec<Finding>,
}

impl Ctx {
    pub fn new() -> Self {
        Ctx::default()
    }

    pub(crate) fn note(&mut self, parent: &'static str, ie_type: u16, kind: FindingKind) {
        self.findings.push(Finding {
            parent,
            ie_type,
            kind,
        });
    }
}
