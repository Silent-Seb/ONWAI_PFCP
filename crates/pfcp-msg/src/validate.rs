//! Checks of a list of IEs against the tables of the specification for one reference point: which mandatory IEs are missing and which
//! IEs do not belong on this interface. This works on the raw IE list, so it sees mandatory IEs that are `Option` fields of the
//! generated types because they do not apply on every interface (e.g. Precedence is mandatory on N4 and absent on Sxa).

use pfcp_ie::{Cause, Ie};
use pfcp_wire::{RawIe, parse_ies};

use crate::{FieldSpec, Finding, FindingKind, GROUPED, Interface, MESSAGES, Presence};

/// A mandatory IE that is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing {
    pub ie_type: u16,
    /// "Mandatory IE missing" (66) where the IE is mandatory all the way down from the message, "Conditional IE missing" (67) where it
    /// is a mandatory part of an IE that is itself not mandatory: clause 7.2.3.2 makes such an IE conditional for the receiver.
    pub cause: Cause,
}

/// The outcome of [`check_message_ies`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Check {
    pub missing: Vec<Missing>,
    pub findings: Vec<Finding>,
}

/// The grouped IEs that the specification removes by sending them with a null length: the Clock Drift, GTP-U Path QoS and N6 Delay
/// Measurement control information of an Association Update (clauses 5.24.5, 5.26.4, 5.33.8) and the Redundant Transmission
/// Forwarding Parameters of a FAR (clause 5.24.2).
const NULL_LENGTH_REMOVES: [u16; 4] = [
    <crate::ClockDriftControlInformation as crate::Member>::IE_TYPE,
    <crate::GtpUPathQosControlInformation as crate::Member>::IE_TYPE,
    <crate::N6DelayMeasurementControlInformation as crate::Member>::IE_TYPE,
    <crate::RedundantTransmissionForwardingParameters as crate::Member>::IE_TYPE,
];

/// The grouped IEs that are removed by providing an instance with only its ID, as (the IE type of the group, the IE type of its ID):
/// the N6 Delay Measurement Control Information (clause 5.33.8.2) and the Header Handling Reporting Control Info (clause 5.41.2).
const ID_ONLY_REMOVES: [(u16, u16); 2] = [
    (
        <crate::N6DelayMeasurementControlInformation as crate::Member>::IE_TYPE,
        <pfcp_ie::N6DelayMeasurementControlInformationId as pfcp_ie::Ie>::TYPE,
    ),
    (
        <crate::HeaderHandlingReportingControlInfo as crate::Member>::IE_TYPE,
        <pfcp_ie::ReportingEndpointId as pfcp_ie::Ie>::TYPE,
    ),
];

/// Pairs of IEs of one grouped IE of which the specification forbids the second when the first is there: (the group, the IE that
/// excludes, the IE that is excluded). "When this IE [Extended Transport Level Marking] is present, the Transport Level Marking IE
/// shall not be present" (Table 7.5.2.3-2 of the Forwarding Parameters). Conditions that need other state (such as the steering mode)
/// are not here.
const EXCLUSIONS: [(&str, u16, u16); 1] = [(
    "Forwarding Parameters",
    <crate::ExtendedTransportLevelMarking as crate::Member>::IE_TYPE,
    <pfcp_ie::TransportLevelMarking as pfcp_ie::Ie>::TYPE,
)];

/// Groups of which at least one of the listed IEs shall be present, though each of them is conditional: "NOTE: Either the N6 Delay
/// Measurement Information IE or the N6 Delay Measurement Failure Information IE shall be present" (Table 7.4.5.1.8-1) and "NOTE: Either a
/// Measurement Period or a Traffic Parameter Threshold shall be present" (Table 7.5.2.9-5). Absent all of them, the first is reported as
/// a conditional IE that is missing.
const AT_LEAST_ONE_OF: [(&str, [u16; 2]); 2] = [
    (
        "N6 Delay Measurement Report (PFCP Node Report Request)",
        [
            <pfcp_ie::N6DelayMeasurementInformation as pfcp_ie::Ie>::TYPE,
            <pfcp_ie::N6DelayMeasurementFailureInformation as pfcp_ie::Ie>::TYPE,
        ],
    ),
    (
        "Traffic Parameter Measurement Control Information",
        [
            <pfcp_ie::MeasurementPeriod as pfcp_ie::Ie>::TYPE,
            <pfcp_ie::TrafficParameterThreshold as pfcp_ie::Ie>::TYPE,
        ],
    ),
];

/// Does the content of a grouped IE hold nothing but the IE of type `id`?
fn is_only(data: &[u8], id: u16) -> bool {
    parse_ies(data).is_ok_and(|inner| inner.len() == 1 && inner[0].ie_type == id)
}

pub(crate) fn message_fields(message_type: u8) -> Option<(&'static str, &'static [FieldSpec])> {
    MESSAGES
        .binary_search_by_key(&message_type, |m| m.message_type)
        .ok()
        .map(|i| (MESSAGES[i].name, MESSAGES[i].fields))
}

pub(crate) fn group_fields(ie_type: u16) -> Option<(&'static str, &'static [FieldSpec])> {
    GROUPED
        .binary_search_by_key(&ie_type, |g| g.ie_type)
        .ok()
        .map(|i| (GROUPED[i].name, GROUPED[i].fields))
}

/// Check the IEs of a message of type `message_type` for `interface`. Conditional IEs are not checked (their conditions need state, a
/// permanent limit of a stateless codec); mandatory ones are, at any depth, for the grouped IEs that are present.
pub fn check_message_ies(message_type: u8, ies: &[RawIe], interface: Interface) -> Check {
    let mut c = Check::default();
    if let Some((name, fields)) = message_fields(message_type) {
        check_fields(name, fields, ies, interface, true, &mut c);
        check_rejection(message_type, name, fields, ies, interface, &mut c);
    }
    c
}

/// Clause 7.2.3.2: a response that rejects the request carries the Cause and nothing else but the Node ID, the Offending IE and, in a
/// session related message, the Load Control Information, Overload Control Information and Failed Rule ID. IEs that the table makes
/// mandatory (a Recovery Time Stamp, say) are left alone: the typed message needs them.
fn check_rejection(
    message_type: u8,
    parent: &'static str,
    fields: &'static [FieldSpec],
    ies: &[RawIe],
    i: Interface,
    c: &mut Check,
) {
    let rejected = !crate::is_request(message_type)
        && ies
            .iter()
            .find(|ie| ie.ie_type == Cause::TYPE)
            .and_then(|ie| Cause::decode_value(&ie.data).ok())
            .is_some_and(Cause::is_rejection);
    if !rejected {
        return;
    }
    let session = crate::is_session_related(message_type);
    let allowed = |t: u16| {
        t == Cause::TYPE
            || t == pfcp_ie::NodeId::TYPE
            || t == pfcp_ie::OffendingIe::TYPE
            || (session
                && (t == <crate::LoadControlInformation as crate::Member>::IE_TYPE
                    || t == <crate::OverloadControlInformation as crate::Member>::IE_TYPE
                    || t == pfcp_ie::FailedRuleId::TYPE))
    };
    for ie in ies {
        let mandatory = fields.iter().any(|f| {
            f.ie_type == ie.ie_type && f.presence == Presence::Mandatory && f.applies_everywhere(i)
        });
        if !allowed(ie.ie_type) && !mandatory {
            c.findings.push(Finding {
                parent,
                ie_type: ie.ie_type,
                kind: FindingKind::InRejection,
            });
        }
    }
}

fn check_fields(
    parent: &'static str,
    fields: &'static [FieldSpec],
    ies: &[RawIe],
    i: Interface,
    chain_mandatory: bool,
    c: &mut Check,
) {
    for &(group, excluding, excluded) in &EXCLUSIONS {
        if parent == group
            && ies.iter().any(|ie| ie.ie_type == excluding)
            && ies.iter().any(|ie| ie.ie_type == excluded)
        {
            c.findings.push(Finding {
                parent,
                ie_type: excluded,
                kind: FindingKind::ExcludedBy(excluding),
            });
        }
    }
    for &(group, any_of) in &AT_LEAST_ONE_OF {
        if parent == group && !ies.iter().any(|ie| any_of.contains(&ie.ie_type)) {
            c.missing.push(Missing {
                ie_type: any_of[0],
                cause: Cause::CONDITIONAL_IE_MISSING,
            });
        }
    }
    for f in fields {
        let mut present = ies.iter().filter(|ie| ie.ie_type == f.ie_type).peekable();
        if present.peek().is_none() {
            if f.presence == Presence::Mandatory && f.applies_everywhere(i) {
                let cause = if chain_mandatory {
                    Cause::MANDATORY_IE_MISSING
                } else {
                    Cause::CONDITIONAL_IE_MISSING
                };
                c.missing.push(Missing {
                    ie_type: f.ie_type,
                    cause,
                });
            }
            continue;
        }
        if !f.applies(i) {
            c.findings.push(Finding {
                parent,
                ie_type: f.ie_type,
                kind: FindingKind::NotOnThisInterface(i),
            });
        }
        if f.grouped {
            let Some((name, inner_fields)) = group_fields(f.ie_type) else {
                continue;
            };
            // only the first instance counts unless the IE is repeatable
            for ie in present.take(if f.multi { usize::MAX } else { 1 }) {
                // a grouped IE with a null length is, for the few IEs below, how the CP function removes what it provisioned before: nothing
                // inside it is missing, it is a removal (the null length of other IEs is not defined, and an Update FAR without its FAR ID
                // is a request with a conditional IE missing)
                // inside an Update rule of a PFCP Session Modification Request every IE is removed that way (clause 5.2.1: "updating the Rule
                // including the IEs to be removed with a null length")
                if ie.data.is_empty()
                    && (NULL_LENGTH_REMOVES.contains(&f.ie_type) || parent.starts_with("Update "))
                {
                    continue;
                }
                // an instance with only its ID stops what that instance provisioned (clauses 5.33.8.2, 5.41.2)
                if ID_ONLY_REMOVES
                    .iter()
                    .any(|&(group, id)| f.ie_type == group && is_only(&ie.data, id))
                {
                    continue;
                }
                if let Ok(inner) = parse_ies(&ie.data) {
                    check_fields(
                        name,
                        inner_fields,
                        &inner,
                        i,
                        chain_mandatory && f.presence == Presence::Mandatory,
                        c,
                    );
                }
            }
        }
    }
}

/// A mandatory IE that is there but cannot be decoded is not "absent": the request has to be rejected (clauses 7.6.7, 7.6.8: "Invalid
/// length" or "Mandatory IE incorrect" with the type of the IE). `findings` are what the lenient decoder noted. Only IEs that are
/// mandatory all the way down from the message count: an IE inside an optional or conditional grouped IE is optional or conditional for the
/// receiver (clause 7.2.3.2), and a malformed one of those is treated as absent.
pub(crate) fn mandatory_failure(
    message_type: u8,
    findings: &[Finding],
    i: Interface,
) -> Option<(Cause, u16)> {
    let (name, fields) = message_fields(message_type)?;
    // the grouped IEs reached through mandatory members only, with their fields
    let mut chain: Vec<(&'static str, &'static [FieldSpec])> = vec![(name, fields)];
    let mut at = 0;
    while at < chain.len() {
        let fields = chain[at].1;
        at += 1;
        for f in fields {
            if f.grouped
                && f.presence == Presence::Mandatory
                && f.applies_everywhere(i)
                && let Some((n, inner)) = group_fields(f.ie_type)
                && !chain.iter().any(|(c, _)| *c == n)
            {
                chain.push((n, inner));
            }
        }
    }
    for finding in findings {
        let FindingKind::Malformed(e) = &finding.kind else {
            continue;
        };
        let Some((_, fields)) = chain.iter().find(|(n, _)| *n == finding.parent) else {
            continue;
        };
        let mandatory = fields.iter().any(|f| {
            f.ie_type == finding.ie_type
                && f.presence == Presence::Mandatory
                && f.applies_everywhere(i)
        });
        if mandatory {
            let cause = if e.is_length_error() {
                Cause::INVALID_LENGTH
            } else {
                Cause::MANDATORY_IE_INCORRECT
            };
            return Some((cause, finding.ie_type));
        }
    }
    None
}
