//! Checks of a list of IEs against the tables of the specification for one reference point: which mandatory IEs are missing and which
//! IEs do not belong on this interface. This works on the raw IE list, so it sees mandatory IEs that are `Option` fields of the
//! generated types because they do not apply on every interface (e.g. Precedence is mandatory on N4 and absent on Sxa).

use pfcp_ie::Cause;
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
    }
    c
}

fn check_fields(
    parent: &'static str,
    fields: &'static [FieldSpec],
    ies: &[RawIe],
    i: Interface,
    chain_mandatory: bool,
    c: &mut Check,
) {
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
