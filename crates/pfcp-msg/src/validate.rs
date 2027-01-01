//! Checks of a list of IEs against the tables of the specification for one reference point: which mandatory IEs are missing and which
//! IEs do not belong on this interface. This works on the raw IE list, so it sees mandatory IEs that are `Option` fields of the
//! generated types because they do not apply on every interface (e.g. Precedence is mandatory on N4 and absent on Sxa).

use pfcp_ie::{Cause, Ie, Qfi, TrafficEndpointId};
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

/// The Redundant Transmission Parameters of the PDI with a null length remove the local F-TEID for redundant transmission: "request the
/// UPF to remove the local F-TEID for redundant transmission by updating the PDI or the Traffic Endpoint in UL PDR with a null length
/// Redundant Transmission Detection Parameters IE" (clause 5.24.2). The PDI is one table for the Create PDR and the Update PDR, so a
/// null length one in a Create PDR is let through too (it provisions nothing).
pub(crate) fn is_null_length_in_pdi(parent: &str, ie_type: u16) -> bool {
    parent == "PDI" && ie_type == <crate::RedundantTransmissionParameters as crate::Member>::IE_TYPE
}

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
/// shall not be present" (Table 7.5.2.3-2 of the Forwarding Parameters). Conditions that need other state are not here (the steering
/// mode is judged by `check_mar`).
const EXCLUSIONS: [(&str, u16, u16); 7] = [
    (
        "Forwarding Parameters",
        <crate::ExtendedTransportLevelMarking as crate::Member>::IE_TYPE,
        <pfcp_ie::TransportLevelMarking as pfcp_ie::Ie>::TYPE,
    ),
    // "This IE shall not be present if Traffic Endpoint ID is present" (Table 7.5.2.2-2 of the PDI, also in the Update PDR): the
    // Local F-TEID, the Local Ingress Tunnel, the Network Instance and the UE IP Address (the QFI only when the Traffic Endpoint has the
    // QFIs: see `check_traffic_endpoint_qfi`)
    (
        "PDI",
        <pfcp_ie::TrafficEndpointId as pfcp_ie::Ie>::TYPE,
        <pfcp_ie::Fteid as pfcp_ie::Ie>::TYPE,
    ),
    (
        "PDI",
        <pfcp_ie::TrafficEndpointId as pfcp_ie::Ie>::TYPE,
        <pfcp_ie::LocalIngressTunnel as pfcp_ie::Ie>::TYPE,
    ),
    (
        "PDI",
        <pfcp_ie::TrafficEndpointId as pfcp_ie::Ie>::TYPE,
        <pfcp_ie::NetworkInstance as pfcp_ie::Ie>::TYPE,
    ),
    (
        "PDI",
        <pfcp_ie::TrafficEndpointId as pfcp_ie::Ie>::TYPE,
        <pfcp_ie::UeIpAddress as pfcp_ie::Ie>::TYPE,
    ),
    // "NOTE 3: SDF Filter IE(s) shall not be present if Ethernet Packet Filter IE(s) is present" (Table 7.5.2.2-2 of the PDI)
    (
        "PDI",
        <crate::EthernetPacketFilter as crate::Member>::IE_TYPE,
        <pfcp_ie::SdfFilter as pfcp_ie::Ie>::TYPE,
    ),
    // "NOTE 2: The Threshold Values IE and the Steering Mode Indicator IE shall not be present together" (Table 7.5.2.8-1).
    (
        "Create MAR",
        <pfcp_ie::Thresholds as pfcp_ie::Ie>::TYPE,
        <pfcp_ie::SteeringModeIndicator as pfcp_ie::Ie>::TYPE,
    ),
];

/// IEs whose number of instances the table limits, as (the group, the IE, the most instances): "This IE may be present up to 16 times"
/// (the MAC address of an Ethernet Packet Filter, Table 7.5.2.2-3); "Two IEs with the same IE type shall be present to represent UE IPv4
/// Address Pool Identity and UE IPv6 Address Pool Identity" (Create PDR); "Two IEs with the same IE type may be included" (the MPQUIC
/// Address Information of the MPQUIC Parameters); "Two IEs with the same IE type may be present to report changes of access availability
/// for both 3GPP and non-3GPP accesses" (the Access Availability Information of a Session Modification Request) and "Up to two IEs"
/// (the Access Availability Report). Clause 7.6.10 keeps only that many; the ones beyond are reported as `TooManyInstances`.
const MAX_REPEATS: [(&str, u16, usize); 5] = [
    (
        "Ethernet Packet Filter",
        <pfcp_ie::MacAddress as pfcp_ie::Ie>::TYPE,
        16,
    ),
    (
        "Create PDR",
        <pfcp_ie::UeIpAddressPoolIdentity as pfcp_ie::Ie>::TYPE,
        2,
    ),
    (
        "MPQUIC Parameters",
        <pfcp_ie::MpquicAddressInformation as pfcp_ie::Ie>::TYPE,
        2,
    ),
    (
        "PFCP Session Modification Request",
        <pfcp_ie::AccessAvailabilityInformation as pfcp_ie::Ie>::TYPE,
        2,
    ),
    (
        "Access Availability Report",
        <pfcp_ie::AccessAvailabilityInformation as pfcp_ie::Ie>::TYPE,
        2,
    ),
];

/// The IE that is only allowed with some values of another IE of its group, as (the group, the IE, the IE that decides, the values of it
/// that allow the IE): the Transport Mode "shall be present ... if the Steering Functionality is set to the MPQUIC-UDP, MPQUIC-IP or
/// MPQUIC-E functionality. In all other cases, this IE shall be absent" (Table 7.5.2.8-1). The value is in the low nibble of the first
/// octet. A group without the deciding IE is not judged. A breach is reported as `ExcludedBy` the deciding IE.
const ONLY_WITH_VALUE: [(&str, u16, u16, &[u8]); 1] = [(
    "Create MAR",
    <pfcp_ie::TransportMode as pfcp_ie::Ie>::TYPE,
    <pfcp_ie::SteeringFunctionality as pfcp_ie::Ie>::TYPE,
    &[2, 3, 4],
)];

/// Groups of which at least one of the listed IEs shall be present, though each of them is conditional: "NOTE: Either the N6 Delay
/// Measurement Information IE or the N6 Delay Measurement Failure Information IE shall be present" (Table 7.4.5.1.8-1) and "NOTE: Either a
/// Measurement Period or a Traffic Parameter Threshold shall be present" (Table 7.5.2.9-5). Absent all of them, the first is reported as
/// a conditional IE that is missing.
const AT_LEAST_ONE_OF: [(&str, [u16; 2]); 3] = [
    (
        "N6 Delay Measurement Report (PFCP Node Report Request)",
        [
            <pfcp_ie::N6DelayMeasurementInformation as pfcp_ie::Ie>::TYPE,
            <pfcp_ie::N6DelayMeasurementFailureInformation as pfcp_ie::Ie>::TYPE,
        ],
    ),
    (
        "GTP-U Path QoS Control Information",
        [
            <pfcp_ie::RemoteGtpuPeer as pfcp_ie::Ie>::TYPE,
            <pfcp_ie::GtpuPathInterfaceType as pfcp_ie::Ie>::TYPE,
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

/// When a trigger is there in a group, another IE of that group is required, whatever the state: (the group, the trigger, the IE).
/// "RTP Header Extension ID: shall be present if the RTP Header Extension Type IE is present" (Table 7.5.2.2-8); "RTP Payload Type:
/// shall be present when the RTP Payload Format is present" (Table 7.5.2.2-9); "MBS Multicast Parameters: shall be present when the Apply
/// Action is set to FSSM", "Add MBS Unicast Parameters: ... MBSU" (Table 7.5.2.3-1); "Forwarding Policy: shall be present if the
/// Destination Interface IE is set to SGi-LAN / N6-LAN" (Table 7.5.2.3-2). Conditions that need the state of the receiver, or the
/// Update forms ("only if it is changed"), are not here.
#[derive(Clone, Copy)]
enum Trigger {
    /// An IE of this type is in the group.
    Present(u16),
    /// The IE of this type has a bit of this mask in the octet of this index of its value (a flag of the Apply Action, the Report Type or
    /// the Node Report Type).
    Bit(u16, usize, u8),
    /// The Destination Interface (type 42) has this value.
    DestinationInterface(u8),
    /// The IE of this type has, in the low nibble of its first octet, one of these values.
    ValueIn(u16, &'static [u8]),
    /// Both of these are there.
    Both(&'static Trigger, &'static Trigger),
    /// At least one of these is there.
    Either(&'static Trigger, &'static Trigger),
    /// This is not there.
    Not(&'static Trigger),
}

/// The rules the CP function provisions (Create / Update) have a dynamic ID: with bit 8 of the ID set it names a rule predefined in the
/// UP function, and "Create/Update FAR/URR/QER IE(s) that shares the same ID shall not be present" (clause 5.2.1). (The group, the
/// IE type of its ID.)
const DYNAMIC_ID_ONLY: [(&str, u16); 6] = [
    ("Create FAR", <pfcp_ie::FarId as pfcp_ie::Ie>::TYPE),
    ("Update FAR", <pfcp_ie::FarId as pfcp_ie::Ie>::TYPE),
    ("Create URR", <pfcp_ie::UrrId as pfcp_ie::Ie>::TYPE),
    ("Update URR", <pfcp_ie::UrrId as pfcp_ie::Ie>::TYPE),
    ("Create QER", <pfcp_ie::QerId as pfcp_ie::Ie>::TYPE),
    ("Update QER", <pfcp_ie::QerId as pfcp_ie::Ie>::TYPE),
];

/// An IE that its group may not have while a trigger is there, as (the group, the trigger, the IE that is excluded, the type of the IE
/// that excludes it, for the report): "NOTE 3: The QAURR (Query All URRs) flag in the PFCP SMReq-Flags IE and the Query URR IE are
/// exclusive from each other in a PFCP Session Modification Request" (Table 7.5.4.1-1). A breach is `ExcludedBy` the excluding IE.
const EXCLUDED_BY_TRIGGER: [(&str, Trigger, u16, u16); 1] = [(
    "PFCP Session Modification Request",
    Trigger::Bit(<pfcp_ie::PfcpSmReqFlags as pfcp_ie::Ie>::TYPE, 0, 0x04),
    <crate::QueryUrr as crate::Member>::IE_TYPE,
    <pfcp_ie::PfcpSmReqFlags as pfcp_ie::Ie>::TYPE,
)];

/// A Usage Report with a trigger that is none of START (octet 5 bit 5), STOPT (octet 5 bit 6) and MACAR (octet 6 bit 7).
const USAGE_REPORT_WITH_TIMES: Trigger = Trigger::Both(
    &Trigger::Present(<pfcp_ie::UsageReportTrigger as pfcp_ie::Ie>::TYPE),
    &Trigger::Not(&Trigger::Either(
        &Trigger::Bit(<pfcp_ie::UsageReportTrigger as pfcp_ie::Ie>::TYPE, 0, 0x30),
        &Trigger::Bit(<pfcp_ie::UsageReportTrigger as pfcp_ie::Ie>::TYPE, 1, 0x40),
    )),
);

const REQUIRES: &[(&str, Trigger, u16)] = &[
    // "Measurement Period: shall be present if the QoS Report Trigger indicates periodic reporting" (Table 7.4.4.1.3-1) and "... if the
    // Measurement Reporting Type indicates periodic reporting" (Table 7.4.4.1.4-1)
    (
        "GTP-U Path QoS Control Information",
        Trigger::Bit(<pfcp_ie::QosReportTrigger as pfcp_ie::Ie>::TYPE, 0, 0x01),
        <pfcp_ie::MeasurementPeriod as pfcp_ie::Ie>::TYPE,
    ),
    (
        "N6 Delay Measurement Control Information",
        Trigger::Bit(
            <pfcp_ie::MeasurementReportingType as pfcp_ie::Ie>::TYPE,
            0,
            0x01,
        ),
        <pfcp_ie::MeasurementPeriod as pfcp_ie::Ie>::TYPE,
    ),
    // Table 7.5.2.9-3: "Reporting Thresholds: shall be present if the Reporting Frequency indicates event triggered QoS monitoring
    // reporting is used and the Requested QoS Monitoring indicates UL and/or DL congestion information monitoring or UL and/or DL data
    // rate monitoring"; "Measurement Period: shall be present if Periodic QoS monitoring reporting or, for packet delay monitoring, if
    // Event Triggered QoS monitoring reporting is required". The Update SRR sends the full set again (Table 7.5.4.20-1).
    (
        "QoS Monitoring per QoS flow Control Information",
        Trigger::Both(
            &Trigger::Bit(<pfcp_ie::ReportingFrequency as pfcp_ie::Ie>::TYPE, 0, 0x01),
            &Trigger::Bit(
                <pfcp_ie::RequestedQosMonitoring as pfcp_ie::Ie>::TYPE,
                0,
                0xf0,
            ),
        ),
        <pfcp_ie::ReportingThresholds as pfcp_ie::Ie>::TYPE,
    ),
    (
        "QoS Monitoring per QoS flow Control Information",
        Trigger::Either(
            &Trigger::Bit(<pfcp_ie::ReportingFrequency as pfcp_ie::Ie>::TYPE, 0, 0x02),
            &Trigger::Both(
                &Trigger::Bit(<pfcp_ie::ReportingFrequency as pfcp_ie::Ie>::TYPE, 0, 0x01),
                &Trigger::Bit(
                    <pfcp_ie::RequestedQosMonitoring as pfcp_ie::Ie>::TYPE,
                    0,
                    0x07,
                ),
            ),
        ),
        <pfcp_ie::MeasurementPeriod as pfcp_ie::Ie>::TYPE,
    ),
    // "Start Time" and "End Time: shall be present, except if the Usage Report Trigger indicates 'Start of Traffic', 'Stop of Traffic' or
    // 'MAC Addresses Reporting'" (Tables 7.5.5.2-1, 7.5.7.2-1, 7.5.8.3-1)
    (
        "Usage Report (Session Modification Response)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::StartTime as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Usage Report (Session Modification Response)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::EndTime as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Usage Report (Session Deletion Response)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::StartTime as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Usage Report (Session Deletion Response)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::EndTime as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Usage Report (Session Report Request)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::StartTime as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Usage Report (Session Report Request)",
        USAGE_REPORT_WITH_TIMES,
        <pfcp_ie::EndTime as pfcp_ie::Ie>::TYPE,
    ),
    // Not here: "Forwarding Parameters: shall be present when the Apply Action requests the packets to be forwarded" (Table 7.5.2.3-1).
    // A capture of a real SMF and UPF sends a Create FAR with FORW and no Forwarding Parameters (and the UPF accepts it), so the rule
    // would reject traffic that is in use; it is left to the application.
    (
        "Create MAR",
        Trigger::ValueIn(
            <pfcp_ie::SteeringFunctionality as pfcp_ie::Ie>::TYPE,
            &[2, 3, 4],
        ),
        <pfcp_ie::TransportMode as pfcp_ie::Ie>::TYPE,
    ),
    (
        "RTP Header Extension Information",
        Trigger::Present(342),
        343,
    ),
    ("RTP Payload Information", Trigger::Present(345), 344),
    (
        "Create FAR",
        Trigger::Bit(44, 1, 0x08),
        <crate::MbsMulticastParameters as crate::Member>::IE_TYPE,
    ),
    (
        "Create FAR",
        Trigger::Bit(44, 1, 0x10),
        <crate::AddMbsUnicastParameters as crate::Member>::IE_TYPE,
    ),
    (
        "Forwarding Parameters",
        Trigger::DestinationInterface(2),
        41,
    ),
    // "Duplicating Parameters: shall be present when the Apply Action requests the packets to be duplicated" (DUPL; Sxa, Sxb) and
    // "Redundant Transmission Forwarding Parameters: shall be present when the Apply Action requests the packets to be duplicated for
    // redundant transmission and the Forwarding Parameters IE is included" (DFRT; N4). The IE is required only where the table applies it.
    (
        "Create FAR",
        Trigger::Bit(44, 0, 0x10),
        <crate::DuplicatingParameters as crate::Member>::IE_TYPE,
    ),
    (
        "Create FAR",
        Trigger::Both(
            &Trigger::Bit(44, 0, 0x80),
            &Trigger::Present(<crate::ForwardingParameters as crate::Member>::IE_TYPE),
        ),
        <crate::RedundantTransmissionForwardingParameters as crate::Member>::IE_TYPE,
    ),
    // "NW-TT Port Number: when PMIC IE is present, this IE shall contain the related NW-TT Port Number" (Tables 7.5.4.18-1, 7.5.4.18-2 and
    // 7.5.8.x: the TSC Management Information IE of a modification request and response and of a report request)
    (
        "TSC Management Information IE within PFCP Session Modification Request",
        Trigger::Present(<pfcp_ie::PortManagementInformationContainer as pfcp_ie::Ie>::TYPE),
        <pfcp_ie::NwTtPortNumber as pfcp_ie::Ie>::TYPE,
    ),
    (
        "TSC Management Information IE within PFCP Session Modification Response",
        Trigger::Present(<pfcp_ie::PortManagementInformationContainer as pfcp_ie::Ie>::TYPE),
        <pfcp_ie::NwTtPortNumber as pfcp_ie::Ie>::TYPE,
    ),
    (
        "TSC Management Information IE within PFCP Session Report Request",
        Trigger::Present(<pfcp_ie::PortManagementInformationContainer as pfcp_ie::Ie>::TYPE),
        <pfcp_ie::NwTtPortNumber as pfcp_ie::Ie>::TYPE,
    ),
    // the Node Report Type (101) of a Node Report Request: UPFR, UPRR, CKDR, GPQR, PURR, VSR, N6DR (Table 7.4.5.1.1-1)
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x01), 102),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x02), 187),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x04), 205),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x08), 239),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x10), 315),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x20), 320),
    ("PFCP Node Report Request", Trigger::Bit(101, 0, 0x40), 356),
    // the Report Type (39) of a Session Report Request: DLDR, USAR, ERIR, TMIR, SESR (Table 7.5.8.1-1)
    ("PFCP Session Report Request", Trigger::Bit(39, 0, 0x01), 83),
    ("PFCP Session Report Request", Trigger::Bit(39, 0, 0x02), 80),
    ("PFCP Session Report Request", Trigger::Bit(39, 0, 0x04), 99),
    (
        "PFCP Session Report Request",
        Trigger::Bit(39, 0, 0x10),
        201,
    ),
    (
        "PFCP Session Report Request",
        Trigger::Bit(39, 0, 0x20),
        214,
    ),
];

fn triggered(t: Trigger, ies: &[RawIe]) -> bool {
    match t {
        Trigger::Present(ty) => ies.iter().any(|ie| ie.ie_type == ty),
        Trigger::Bit(ty, i, mask) => ies
            .iter()
            .any(|ie| ie.ie_type == ty && ie.data.get(i).is_some_and(|b| b & mask != 0)),
        Trigger::Both(a, b) => triggered(*a, ies) && triggered(*b, ies),
        Trigger::Either(a, b) => triggered(*a, ies) || triggered(*b, ies),
        Trigger::Not(a) => !triggered(*a, ies),
        Trigger::ValueIn(ty, values) => ies.iter().any(|ie| {
            ie.ie_type == ty
                && ie
                    .data
                    .first()
                    .is_some_and(|b| values.contains(&(b & 0x0f)))
        }),
        Trigger::DestinationInterface(v) => ies
            .iter()
            .any(|ie| ie.ie_type == 42 && ie.data.first().is_some_and(|b| b & 0x0f == v)),
    }
}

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

/// Check the IEs of a message of type `message_type` for `interface`. Mandatory IEs are checked at any depth, for the grouped IEs that
/// are present, and so are the conditional IEs whose condition is in the message itself (a trigger and its companion IE, a report flag
/// and its report, "at least one of", exclusions, a rejection that carries more than the Cause, a predefined rule ID in a Create or
/// Update rule). The conditions that need state (what the request asked for, what the peer supports) are a permanent limit of a
/// stateless codec and are not checked.
pub fn check_message_ies(message_type: u8, ies: &[RawIe], interface: Interface) -> Check {
    let mut c = Check::default();
    if let Some((name, fields)) = message_fields(message_type) {
        check_fields(name, fields, ies, interface, true, &mut c);
        check_rejection(message_type, name, fields, ies, interface, &mut c);
        check_traffic_endpoint_qfi(ies, &mut c);
    }
    c
}

/// The conditional IEs of a response whose condition is the Cause alone, so that a stateless codec can check them when it sends:
/// (the Causes, the IE) with the IE present in the message's table. "UP F-SEID: shall be present if the cause is set to Request accepted
/// (success)" (Table 7.5.3.1-1); "Offending IE: shall be included if the rejection is due to a conditional or mandatory IE missing or
/// faulty" (Causes 66, 67 and 69; not 68, Invalid length, which also answers a message whose own length is wrong, where no IE is at fault: clause 7.6.3); "Failed Rule ID: ... a rejection due to a rule creation or modification failure" (Cause 73); "Partial
/// Failure Information" and "PFD Partial Failure Information: ... if the Cause IE indicates partial acceptance" (Cause 3).
///
/// The third value is the one message type the rule is for, `0` for any: the F-SEID IE type is also the CP F-SEID of other responses.
const CAUSE_CONDITIONS: [(&[u8], u16, u8); 5] = [
    (&[1], 57, 51),
    (&[66, 67, 69], 40, 0),
    (&[73], 114, 0),
    (&[3], 272, 0),
    (&[3], 397, 0),
];

/// The IEs of the cause-decided table that a response lacks. Used when sending only: a received response without them is still usable, and
/// the other conditional IEs need state, so [`check_message_ies`] does not report them.
pub fn check_cause_conditions(
    message_type: u8,
    ies: &[RawIe],
    interface: Interface,
) -> Vec<Missing> {
    let Some((_, fields)) = message_fields(message_type) else {
        return Vec::new();
    };
    if crate::is_request(message_type) {
        return Vec::new();
    }
    let Some(cause) = ies
        .iter()
        .find(|ie| ie.ie_type == Cause::TYPE)
        .and_then(|ie| Cause::decode_value(&ie.data).ok())
    else {
        return Vec::new();
    };
    CAUSE_CONDITIONS
        .iter()
        .filter(|(causes, ie_type, only)| {
            causes.contains(&cause.0)
                && (*only == 0 || *only == message_type)
                && fields
                    .iter()
                    .any(|f| f.ie_type == *ie_type && f.applies(interface))
                && !ies.iter().any(|ie| ie.ie_type == *ie_type)
        })
        .map(|&(_, ie_type, _)| Missing {
            ie_type,
            cause: Cause::CONDITIONAL_IE_MISSING,
        })
        .collect()
}

/// "This IE [QFI] shall not be present if Traffic Endpoint ID is present and the QFI(s) are included in the Traffic Endpoint" (Table
/// 7.5.2.2-2 of the PDI). Judged where the message itself creates or updates that Traffic Endpoint with QFIs; one that an earlier
/// message created needs the state of the session.
fn check_traffic_endpoint_qfi(ies: &[RawIe], c: &mut Check) {
    let inner = |ie: &RawIe| parse_ies(&ie.data).unwrap_or_default();
    let of_type = |ie_type: u16| ies.iter().filter(move |ie| ie.ie_type == ie_type);
    let with_qfi: Vec<Vec<u8>> = of_type(<crate::CreateTrafficEndpoint as crate::Member>::IE_TYPE)
        .chain(of_type(
            <crate::UpdateTrafficEndpoint as crate::Member>::IE_TYPE,
        ))
        .map(inner)
        .filter(|endpoint| endpoint.iter().any(|ie| ie.ie_type == Qfi::TYPE))
        .flatten()
        .filter(|ie| ie.ie_type == TrafficEndpointId::TYPE)
        .map(|ie| ie.data)
        .collect();
    if with_qfi.is_empty() {
        return;
    }
    let pdrs = of_type(<crate::CreatePdr as crate::Member>::IE_TYPE)
        .chain(of_type(<crate::UpdatePdr as crate::Member>::IE_TYPE));
    for pdi in pdrs
        .flat_map(inner)
        .filter(|ie| ie.ie_type == <crate::Pdi as crate::Member>::IE_TYPE)
    {
        let pdi = inner(&pdi);
        if pdi.iter().any(|ie| ie.ie_type == Qfi::TYPE)
            && pdi
                .iter()
                .any(|ie| ie.ie_type == TrafficEndpointId::TYPE && with_qfi.contains(&ie.data))
        {
            c.findings.push(Finding {
                parent: "PDI",
                ie_type: Qfi::TYPE,
                kind: FindingKind::ExcludedBy(TrafficEndpointId::TYPE),
            });
        }
    }
}

/// Clause 7.2.3.2: a response that rejects the request carries the Cause and nothing else but the Node ID, the Offending IE and, in a
/// session related message, the Load Control Information, Overload Control Information and Failed Rule ID; and, for the Cause
/// "Redirection Requested", the Alternative SMF IP Address that says where to redirect (Table 7.5.9.1-1). IEs that the table makes
/// mandatory (a Recovery Time Stamp, say) are left alone: the typed message needs them.
fn check_rejection(
    message_type: u8,
    parent: &'static str,
    fields: &'static [FieldSpec],
    ies: &[RawIe],
    i: Interface,
    c: &mut Check,
) {
    let cause = if crate::is_request(message_type) {
        None
    } else {
        ies.iter()
            .find(|ie| ie.ie_type == Cause::TYPE)
            .and_then(|ie| Cause::decode_value(&ie.data).ok())
            .filter(|c| c.is_rejection())
    };
    let Some(cause) = cause else {
        return;
    };
    let session = crate::is_session_related(message_type);
    let allowed = |t: u16| {
        t == Cause::TYPE
            || t == pfcp_ie::NodeId::TYPE
            || t == pfcp_ie::OffendingIe::TYPE
            // "Alternative SMF IP Address: may be set by the SMF if ... the Cause IE indicates "Redirection Requested" ... the IP address
            // of the new SMF to contact" (Table 7.5.9.1-1, clause 5.22): the rejection that redirects carries where to go
            || (cause == Cause::REDIRECTION_REQUESTED
                && t == <pfcp_ie::AlternativeSmfIpAddress as pfcp_ie::Ie>::TYPE)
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

/// The groups in which the SMF sends the N6 Delay Measurement Protocols IE to indicate the protocol to use, with its type: "One and only
/// one bit shall be set to "1" when this IE is used by the SMF to indicate the N6 delay measurement protocol to use" (clause 8.2.246).
const ONE_PROTOCOL: [(&str, u16); 2] = [
    (
        "N6 Delay Measurement Control Information",
        <pfcp_ie::N6DelayMeasurementProtocols as pfcp_ie::Ie>::TYPE,
    ),
    (
        "Protocol Specific Configuration Parameters",
        <pfcp_ie::N6DelayMeasurementProtocols as pfcp_ie::Ie>::TYPE,
    ),
];

/// The rules of Table 7.5.2.8-2 / -3 (the Forwarding Action Information of a Create MAR) that need the Steering Mode of the MAR: the
/// Weight "shall be present if steering mode is set to Load Balancing" and the Weights "need to sum up to 100" (NOTE 1); the Priority
/// "shall be present if the steering mode is set to Active-Standby or Priority-based", has the values the mode allows, and is different
/// for the two accesses (NOTE 2); the Threshold Values of the Redundant mode have an RTT or a Packet Loss Rate, "but not both". Without a Steering Mode in the MAR nothing is judged.
fn check_mar(ies: &[RawIe], c: &mut Check) {
    const AFAI: [(u16, &str); 2] = [
        (166, "3GPP Access Forwarding Action Information"),
        (167, "Non-3GPP Access Forwarding Action Information"),
    ];
    const WEIGHT: u16 = 173;
    const PRIORITY: u16 = 174;
    let Some(mode) = ies
        .iter()
        .find(|ie| ie.ie_type == 172)
        .and_then(|ie| ie.data.first())
        .map(|b| b & 0x0f)
    else {
        return;
    };
    if mode == 4
        && ies
            .iter()
            .any(|ie| ie.ie_type == 288 && ie.data.first().is_some_and(|f| f & 3 == 3))
    {
        c.findings.push(Finding {
            parent: "Create MAR",
            ie_type: 288,
            kind: FindingKind::ThresholdsNotOne,
        });
    }
    // (the parent, the Weight, the Priority) of each access that is provisioned
    let mut accesses = Vec::new();
    for &(ty, name) in &AFAI {
        let Some(ie) = ies.iter().find(|ie| ie.ie_type == ty) else {
            continue;
        };
        let Ok(inner) = parse_ies(&ie.data) else {
            continue;
        };
        let first = |t: u16| {
            inner
                .iter()
                .find(|x| x.ie_type == t)
                .map(|x| x.data.first().copied().unwrap_or(0))
        };
        accesses.push((name, first(WEIGHT), first(PRIORITY).map(|p| p & 0x0f)));
    }
    let miss = |c: &mut Check, ie_type| {
        let m = Missing {
            ie_type,
            cause: Cause::CONDITIONAL_IE_MISSING,
        };
        if !c.missing.contains(&m) {
            c.missing.push(m);
        }
    };
    let allowed: &[u8] = match mode {
        0 => &[0, 1, 2],
        3 => &[3, 4],
        4 => &[5, 6],
        _ => &[],
    };
    for &(name, weight, priority) in &accesses {
        if mode == 2 && weight.is_none() {
            miss(c, WEIGHT);
        }
        if matches!(mode, 0 | 3) && priority.is_none() {
            miss(c, PRIORITY);
        }
        if priority.is_some_and(|p| !allowed.is_empty() && !allowed.contains(&p)) {
            c.findings.push(Finding {
                parent: name,
                ie_type: PRIORITY,
                kind: FindingKind::PriorityNotForSteeringMode,
            });
        }
    }
    if let [(_, _, Some(a)), (_, _, Some(b))] = accesses[..]
        && a == b
    {
        c.findings.push(Finding {
            parent: AFAI[1].1,
            ie_type: PRIORITY,
            kind: FindingKind::PriorityNotDifferent,
        });
    }
    if mode == 2
        && !accesses.is_empty()
        && accesses.iter().all(|a| a.1.is_some())
        && accesses
            .iter()
            .map(|a| u32::from(a.1.unwrap_or(0)))
            .sum::<u32>()
            != 100
    {
        c.findings.push(Finding {
            parent: "Create MAR",
            ie_type: WEIGHT,
            kind: FindingKind::WeightsNotHundred,
        });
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
    if parent == "Create MAR" {
        check_mar(ies, c);
    }
    for &(group, ie_type, most) in &MAX_REPEATS {
        if parent == group && ies.iter().filter(|ie| ie.ie_type == ie_type).count() > most {
            c.findings.push(Finding {
                parent,
                ie_type,
                kind: FindingKind::TooManyInstances(most),
            });
        }
    }
    for &(group, ie_type) in &ONE_PROTOCOL {
        if parent == group {
            for ie in ies.iter().filter(|ie| ie.ie_type == ie_type) {
                // the four protocol bits of octet 5; an IE too short for that is reported as malformed where it is decoded
                if ie
                    .data
                    .first()
                    .is_some_and(|b| (b & 0x0f).count_ones() != 1)
                {
                    c.findings.push(Finding {
                        parent,
                        ie_type,
                        kind: FindingKind::NotOneProtocol,
                    });
                }
            }
        }
    }
    for &(group, ie, decider, values) in &ONLY_WITH_VALUE {
        if parent == group
            && ies.iter().any(|x| x.ie_type == ie)
            && ies.iter().any(|x| x.ie_type == decider)
            && !triggered(Trigger::ValueIn(decider, values), ies)
        {
            c.findings.push(Finding {
                parent,
                ie_type: ie,
                kind: FindingKind::ExcludedBy(decider),
            });
        }
    }
    for &(group, trigger, excluded, by) in &EXCLUDED_BY_TRIGGER {
        if parent == group && triggered(trigger, ies) && ies.iter().any(|ie| ie.ie_type == excluded)
        {
            c.findings.push(Finding {
                parent,
                ie_type: excluded,
                kind: FindingKind::ExcludedBy(by),
            });
        }
    }
    for &(group, id) in &DYNAMIC_ID_ONLY {
        if parent == group
            && ies
                .iter()
                .any(|ie| ie.ie_type == id && ie.data.first().is_some_and(|b| b & 0x80 != 0))
        {
            c.findings.push(Finding {
                parent,
                ie_type: id,
                kind: FindingKind::PredefinedIdInRule,
            });
        }
    }
    for &(group, trigger, needed) in REQUIRES {
        if parent == group
            && triggered(trigger, ies)
            && !ies.iter().any(|ie| ie.ie_type == needed)
            && fields.iter().any(|f| f.ie_type == needed && f.applies(i))
        {
            c.missing.push(Missing {
                ie_type: needed,
                cause: Cause::CONDITIONAL_IE_MISSING,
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
                    && (NULL_LENGTH_REMOVES.contains(&f.ie_type)
                        || parent.starts_with("Update ")
                        || is_null_length_in_pdi(parent, f.ie_type))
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
