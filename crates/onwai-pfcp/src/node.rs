use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use pfcp_msg::Interface;
use pfcp_msg::ie::{
    AlternativeSmfIpAddress, Cause, CpFunctionFeatures, Ie, NodeId, NtpTimestamp, OffendingIe,
    PfcpAsReqFlags, PfcpAsRspFlags, PfcpAssociationReleaseRequest, PfcpAuReqFlags,
    RecoveryTimeStamp, SmfSetId, TimerState, UpFunctionFeatures,
};
use pfcp_msg::wire::{Header, Priority, Seid, SeqNo};
use pfcp_msg::{
    ApplicationIdPfds, AssociationReleaseRequest, AssociationReleaseResponse,
    AssociationSetupRequest, AssociationSetupResponse, AssociationUpdateRequest,
    AssociationUpdateResponse, BadRequest, Body, Delivered, Discard, Finding, HeartbeatRequest,
    HeartbeatResponse, Message, NodeReportRequest, NodeReportResponse, PfcpSessionChangeInfo,
    PfdManagementRequest, PfdManagementResponse, Received, SendError, SessionDeletionResponse,
    SessionEstablishmentResponse, SessionModificationResponse, SessionReportResponse,
    SessionSetDeletionRequest, SessionSetDeletionResponse, SessionSetModificationRequest,
    SessionSetModificationResponse, encode_bundle, is_request, is_session_related, receive,
};

use crate::config::after;
use crate::load::{Class, Inclusion, LoadAdvertiser, OverloadChange, PeerLoad};
use crate::{Config, PfdStore, Role};

/// Names a request that waits for the application's answer ([`Node::respond`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// A request this node sent and waits for the answer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequestKind {
    Heartbeat,
    AssociationSetup,
    AssociationUpdate,
    AssociationRelease,
    NodeReport,
    PfdManagement,
    SessionSetDeletion,
    SessionSetModification,
    /// A session related request (message type in the field), sent with [`Node::send_session_request`].
    Session(u8),
}

/// The features a peer announced in the Association procedures (clauses 8.2.25 and 8.2.58): a UP function sends the first, a CP function
/// the second.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerFeatures {
    pub up: Option<UpFunctionFeatures>,
    pub cp: Option<CpFunctionFeatures>,
}

/// What a UP function reported about the use of the UE IP addresses of a network instance and/or pool (UE IP Address Usage Information,
/// clause 5.21.3.2): the latest report, valid until its timer runs out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeIpUsage {
    pub network_instance: Option<pfcp_msg::ie::NetworkInstance>,
    pub pool: Option<pfcp_msg::ie::UeIpAddressPoolIdentity>,
    pub s_nssai: Option<pfcp_msg::ie::SnssaiIe>,
    /// The UE IP Address Usage Sequence Number: a report with a smaller or equal one is ignored.
    pub sequence: u32,
    /// Percent of the configured addresses that are in use (the UE IP Address Usage Metric).
    pub metric: u8,
    /// The total number of UE IPv4 and IPv6 addresses configured.
    pub ipv4_addresses: Option<u32>,
    pub ipv6_addresses: Option<u32>,
    /// When the report stops being valid ([`Event::UeIpUsageExpired`]).
    pub valid_until: Instant,
}

/// The Association Setup message of the peer that made the association, as received: the Request of a peer that set it up, the Response
/// of a peer that we set it up with. It holds what the features do not say: the UPF Instance ID, the UE IP address pool information, the
/// operator configurable UPF capabilities, the packet inspection capabilities, the STAMP / TWAMP settings, ...
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupMessage {
    Request(Box<AssociationSetupRequest>),
    Response(Box<AssociationSetupResponse>),
}

/// What a UP function said about itself in the Association messages besides its features, as the CP function has to keep it: set by the
/// Association Setup Request or Response and, for each part, **replaced** by an Association Update Request or Response that carries it
/// (clause 6.2.7.3.2: the packet inspection functionalities and the operator configurable UPF capabilities; the UE IP address pool
/// information and the N6 delay measurement protocols are overwritten the same way).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpfCapabilities {
    pub upf_instance_id: Option<pfcp_msg::ie::NfInstanceId>,
    pub ue_ip_address_pools: Vec<pfcp_msg::UeIpAddressPoolInformation>,
    pub n6_delay_measurement_protocols: Option<pfcp_msg::ie::N6DelayMeasurementProtocols>,
    pub operator_capabilities: Vec<pfcp_msg::ie::OperatorConfigurableUpfCapability>,
    pub packet_inspection: Option<pfcp_msg::ie::PacketInspectionFunctionality>,
}

impl UpfCapabilities {
    /// Replace the parts that an update carries.
    fn replace_with(
        &mut self,
        pools: &[pfcp_msg::UeIpAddressPoolInformation],
        n6: &Option<pfcp_msg::ie::N6DelayMeasurementProtocols>,
        operator: &[pfcp_msg::ie::OperatorConfigurableUpfCapability],
        inspection: &Option<pfcp_msg::ie::PacketInspectionFunctionality>,
    ) {
        if !pools.is_empty() {
            self.ue_ip_address_pools = pools.to_vec();
        }
        if n6.is_some() {
            self.n6_delay_measurement_protocols = n6.clone();
        }
        if !operator.is_empty() {
            self.operator_capabilities = operator.to_vec();
        }
        if inspection.is_some() {
            self.packet_inspection = inspection.clone();
        }
    }
}

/// What a CP function asked of the UP function in the Association messages and the UP function has to keep (clauses 5.24.5, 5.26.4,
/// 7.4.4.1 and 7.4.4.3): the control information of the clock drift reporting and of the monitoring of the GTP-U paths, **replaced** by the
/// one of an Association Update Request that carries it; an IE with a null length stops the reporting or the monitoring (the list is empty
/// then).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpControl {
    pub clock_drift: Vec<pfcp_msg::ClockDriftControlInformation>,
    pub gtp_u_path_qos: Vec<pfcp_msg::GtpUPathQosControlInformation>,
    /// The N6 delay measurements the CP function asked for, one instance per N6 Delay Measurement Control Information ID (clause 5.33.8.2).
    pub n6_delay: Vec<pfcp_msg::N6DelayMeasurementControlInformation>,
}

impl CpControl {
    fn replace_with(
        &mut self,
        clock_drift: &[pfcp_msg::ClockDriftControlInformation],
        gtp_u_path_qos: &[pfcp_msg::GtpUPathQosControlInformation],
        n6_delay: &[pfcp_msg::N6DelayMeasurementControlInformation],
    ) {
        // an IE with a null length decodes to a group with nothing in it: it stops the reporting or the monitoring
        if stop_of(clock_drift) {
            self.clock_drift.clear();
        } else if !clock_drift.is_empty() {
            self.clock_drift = clock_drift.to_vec();
        }
        if stop_of(gtp_u_path_qos) {
            self.gtp_u_path_qos.clear();
        } else if !gtp_u_path_qos.is_empty() {
            self.gtp_u_path_qos = gtp_u_path_qos.to_vec();
        }
        // N6 delay measurements: a null length stops all of them, an instance with only its ID stops that one, an instance with more
        // replaces the one with the same ID or starts a new one; the instances an update does not mention stay (clause 5.33.8.2)
        if stop_of(n6_delay) {
            self.n6_delay.clear();
            return;
        }
        for new in n6_delay {
            let id = new.n6_delay_measurement_control_information_id;
            let only_id = pfcp_msg::N6DelayMeasurementControlInformation {
                n6_delay_measurement_control_information_id: id,
                ..Default::default()
            } == *new;
            self.n6_delay
                .retain(|old| old.n6_delay_measurement_control_information_id != id);
            if !only_id {
                self.n6_delay.push(new.clone());
            }
        }
    }
}

/// Does the list hold a group with nothing in it, which is what an IE with a null length decodes to?
fn stop_of<T: Default + PartialEq>(v: &[T]) -> bool {
    v.iter().any(|c| *c == T::default())
}

/// What the node knows about an established association.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssociationInfo {
    /// Where requests to the peer go: its IP address and the PFCP port.
    pub peer: SocketAddr,
    /// The peer's Node ID, which identifies the association (clause 6.2.6.2.2).
    pub node_id: NodeId,
    pub features: PeerFeatures,
    /// The Recovery Time Stamp the peer last signalled in a Heartbeat message.
    pub remote_recovery_time_stamp: Option<NtpTimestamp>,
    /// We sent the Association Setup Request.
    pub we_initiated: bool,
    pub established_at: Instant,
    /// The SMF set the peer said it belongs to (SMF Set ID IE of a CP function on N4 / N4mb, clause 5.22.3).
    pub smf_set_id: Option<SmfSetId>,
    /// The other SMFs or PFCP entities of the peer's SMF set that the peer named (Alternative SMF IP Address IEs, clauses 5.22.2 and
    /// 5.22.3), with the PPE flag as sent. The requests of those addresses are taken as coming from this association.
    pub alternative_smf_ips: Vec<AlternativeSmfIpAddress>,
    /// The peer's Association Setup Request or Response that made the association (what is not in `features`: UPF Instance ID, UE IP
    /// address pools, operator configurable UPF capabilities, packet inspection capabilities, ...). Association Update Requests are
    /// delivered by [`Event::AssociationUpdated`] and are not merged into it.
    pub setup: Option<SetupMessage>,
    /// What the UP function said about itself besides its features, kept up to date by its setup and update messages.
    pub capabilities: UpfCapabilities,
    /// What the CP function asked of the UP function that is to be kept (UP function).
    pub control: CpControl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DownReason {
    /// The CP function released it and we are the UP function (clause 6.2.8.3).
    ReleasedByPeer,
    /// We released it (Association Release Response with success).
    ReleasedByUs,
    /// Heartbeat Requests went unanswered.
    PathFailure,
    /// A Heartbeat showed a newer Recovery Time Stamp: the peer restarted and lost the association and its sessions.
    PeerRestarted,
    /// The UP function's graceful release period ran out without a release request (clause 6.2.7.3.1).
    GracefulReleaseExpired,
    /// The UP function sent the Association Update Request with the URSS flag and no release request came within
    /// [`Config::urss_release_timer`] (clause 6.2.7.3.1).
    UrssTimerExpired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetupFailure {
    /// The peer answered with a rejecting Cause.
    Rejected(Cause),
    TimedOut,
    /// The peer answered with a Version Not Supported Response.
    VersionNotSupported,
    /// The peer's answer could not be used (Cause: what we would have answered).
    Unusable(Cause),
    /// The peer accepted, but we are at [`Config::max_associations`] and keep no association with it.
    LimitReached,
}

/// Why a request we sent did not get a usable answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    TimedOut,
    VersionNotSupported,
    /// The response was unusable (clauses 7.6.3, 7.6.6, 7.6.7); `Cause` is what its defect amounts to.
    Unusable(Cause),
    /// The association with the peer ended (path failure, restart of the peer, release) while the request was waiting for its
    /// response, which cannot be expected any more.
    AssociationEnded,
}

/// Something the application should know or do.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// An association is established (either side initiated it). `replaced_existing`: an association with the same Node ID existed and was
    /// overwritten; the PFCP sessions of it are to be kept only if `session_retention_requested` (the request had a PFCP Session
    /// Retention Information IE; then our response carries PSREI = 1). Otherwise delete them (clause 6.2.6.2.2).
    AssociationUp {
        peer: SocketAddr,
        node_id: NodeId,
        features: PeerFeatures,
        we_initiated: bool,
        replaced_existing: bool,
        session_retention_requested: bool,
    },
    /// An Association Setup Request was refused (Cause 75) because the node is at [`Config::max_associations`]. No association exists.
    AssociationRefused { peer: SocketAddr, node_id: NodeId },
    /// We sent an Association Setup Request and it did not lead to an association.
    AssociationSetupFailed {
        peer: SocketAddr,
        reason: SetupFailure,
    },
    /// A UP function reported (or updated) the use of its UE IP addresses (clause 5.21.3.2); [`Node::ue_ip_usage`] has all the reports in force.
    UeIpUsageUpdated { peer: SocketAddr, usage: UeIpUsage },
    /// The validity timer of a UE IP address usage report ran out: the report is forgotten.
    UeIpUsageExpired { peer: SocketAddr, usage: UeIpUsage },
    /// The peer updated the association (new features, release request, ...). The stored features are already updated.
    AssociationUpdated {
        peer: SocketAddr,
        request: Box<AssociationUpdateRequest>,
    },
    AssociationDown {
        peer: SocketAddr,
        node_id: NodeId,
        reason: DownReason,
    },
    /// The Recovery Time Stamp of a peer increased: it restarted. The association is deleted (an `AssociationDown` follows).
    PeerRestarted {
        peer: SocketAddr,
        previous: NtpTimestamp,
        current: NtpTimestamp,
    },
    /// Heartbeats to the peer went unanswered (an `AssociationDown` follows).
    PathFailure { peer: SocketAddr },
    /// A PFCP Node Report Request: answer with [`Node::respond`].
    NodeReport {
        id: RequestId,
        peer: SocketAddr,
        request: Box<NodeReportRequest>,
    },
    /// A PFCP Session Set Deletion Request: delete the sessions, then answer with [`Node::respond`].
    SessionSetDeletion {
        id: RequestId,
        peer: SocketAddr,
        request: Box<SessionSetDeletionRequest>,
    },
    /// A PFCP Session Set Modification Request: answer with [`Node::respond`].
    SessionSetModification {
        id: RequestId,
        peer: SocketAddr,
        request: Box<SessionSetModificationRequest>,
    },
    /// The PFDs changed (UP function). An empty list means all were deleted.
    PfdsUpdated {
        peer: SocketAddr,
        applications: Vec<Vec<u8>>,
    },
    /// A session related message from an associated peer. Requests carry an `id`; answer them with [`Node::respond_session`].
    Session {
        id: Option<RequestId>,
        peer: SocketAddr,
        delivered: Box<Delivered>,
    },
    /// The response to a request we sent (its Cause may be a rejection).
    Response {
        peer: SocketAddr,
        kind: RequestKind,
        message: Box<Message>,
    },
    /// A request we sent got no usable answer.
    RequestFailed {
        peer: SocketAddr,
        /// The sequence number of the request (header, 24 bits).
        seq: SeqNo,
        kind: RequestKind,
        failure: Failure,
    },
    /// A message that was dropped: unknown or unexpected type, wrong direction, a response nobody asked for, a stale heartbeat.
    Discarded { from: SocketAddr, why: Dropped },
    /// What clauses 7.6.8 to 7.6.10 say to log about a message that was used.
    Findings {
        from: SocketAddr,
        findings: Vec<Finding>,
    },
    /// An outgoing message could not be encoded (a bug or an invalid application request).
    SendFailed { to: SocketAddr, error: String },
    /// A request arrived again (a retransmission of the peer, clause 6.4). `answered`: we had answered it and sent the same response
    /// again; otherwise the application has not answered yet and the retransmission was dropped. The request was not processed twice.
    DuplicateRequest {
        from: SocketAddr,
        seq: SeqNo,
        message_type: u8,
        answered: bool,
    },
    /// Load Control Information of a UP function (clause 6.2.3): use it for the selection of UP functions. Only new information
    /// (a more recent sequence number) is reported.
    LoadUpdated {
        peer: SocketAddr,
        sequence: u32,
        /// Percent, 0 to 100.
        metric: u8,
    },
    /// Overload Control Information (clause 6.2.4): requests to `peer` are throttled by `reduction` percent from now on, for
    /// `valid_for`.
    OverloadUpdated {
        peer: SocketAddr,
        sequence: u32,
        reduction: u8,
        /// `None`: until further notice.
        valid_for: Option<Duration>,
        /// The information is for the whole node (flag AOCI) and not for the PFCP entity of the session's UP F-SEID address.
        node_scope: bool,
    },
    /// The overload of `peer` is over: it said so (reduction 0) or the period of validity ran out. Throttling stops.
    OverloadEnded { peer: SocketAddr, expired: bool },
}

/// Why a message was dropped ([`Event::Discarded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dropped {
    Message(Discard),
    /// A message type that this role does not receive (clause 7.6.5).
    Direction(u8),
    /// A request (its message type) that was refused with Cause 75 because a limit is reached: [`Config::max_deferred_requests`] or
    /// [`Config::max_pfd_applications`].
    Busy(u8),
    /// A response without a matching request (clause 7.6.5): late, duplicated or unsolicited.
    UnexpectedResponse(u8),
    /// A Heartbeat with a Recovery Time Stamp older than the stored one (TS 23.007 clause 19A).
    StaleRecoveryTimeStamp,
    /// A node related message other than Heartbeat and Association Setup from a peer with no association: answered with Cause 72.
    NoAssociation(u8),
    /// The datagram's source address cannot be a PFCP peer (unspecified, multicast or the IPv4 limited broadcast address): it is
    /// forged, and an answer would go to many hosts or nowhere. Nothing is answered and no peer is recorded.
    BadSource,
}

/// What the node wants done.
#[derive(Debug, Clone, PartialEq)]
pub enum Output {
    /// Send this UDP payload to this address.
    Send {
        to: SocketAddr,
        data: Vec<u8>,
    },
    Event(Event),
}

/// Why the application's request could not be carried out.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum NodeError {
    /// No association with that peer (and the call needs one).
    NoAssociation(IpAddr),
    /// A request of that kind to that peer is already waiting for its answer.
    AlreadyPending(RequestKind),
    /// The role of this node may not send that message (clause 6.2).
    WrongRole(Role),
    /// [`Node::respond`] with an id that is not waiting: answered already, never issued, the peer's association ended meanwhile, or
    /// [`Config::response_cache_ttl`] has passed since the request arrived (the peer has stopped retransmitting it by then).
    UnknownRequest(RequestId),
    /// The node is at [`Config::max_associations`] and the peer is not one it has an association with.
    AssociationLimit { max: usize },
    /// The procedure needs a feature the peer did not announce (the Association Setup or Update of the peer carries the features).
    FeatureNotSupported { peer: IpAddr, feature: &'static str },
    /// The UP function announced that it will shut down gracefully (clause 5.8.2): a CP function does not establish new PFCP sessions on it.
    PeerShuttingDown(IpAddr),
    /// The address cannot be a PFCP peer: unspecified, multicast, the IPv4 limited broadcast address, or UDP port 0.
    InvalidPeer(SocketAddr),
    /// The message is invalid for the interface or could not be encoded.
    Send(SendError),
    /// Not a session related request (the message type is given), which is what [`Node::send_session_request`] sends.
    NotASessionRequest(u8),
    /// [`Node::respond_session`] with a response of another type than the request needs (clause 7.4: a request is answered by the
    /// message with the next type).
    WrongResponse { expected: u8, got: u8 },
    /// The peer asked for a traffic reduction (Overload Control, clause 6.2.4) and this request was among those to be thrown away
    /// (message throttling, clause 6.2.4.4). Redirect it to another UP function or fail it as if the peer had rejected it.
    Throttled {
        peer: IpAddr,
        /// The reduction in force, percent.
        reduction: u8,
    },
}

impl core::fmt::Display for NodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NodeError::NoAssociation(ip) => write!(f, "no PFCP association with {ip}"),
            NodeError::AlreadyPending(k) => {
                write!(f, "a {k:?} request is already waiting for its response")
            }
            NodeError::WrongRole(r) => write!(f, "a {r:?} node does not send this message"),
            NodeError::UnknownRequest(id) => {
                write!(f, "no request {id:?} is waiting for an answer")
            }
            NodeError::InvalidPeer(a) => write!(f, "{a} cannot be a PFCP peer"),
            NodeError::AssociationLimit { max } => {
                write!(f, "the limit of {max} PFCP associations is reached")
            }
            NodeError::FeatureNotSupported { peer, feature } => {
                write!(f, "{peer} did not announce the {feature} feature")
            }
            NodeError::PeerShuttingDown(ip) => {
                write!(
                    f,
                    "{ip} announced a graceful shutdown: no new PFCP sessions"
                )
            }
            NodeError::Send(e) => write!(f, "{e}"),
            NodeError::NotASessionRequest(t) => {
                write!(f, "message type {t} is not a session related request")
            }
            NodeError::WrongResponse { expected, got } => {
                write!(
                    f,
                    "the request needs a response of type {expected}, not {got}"
                )
            }
            NodeError::Throttled { peer, reduction } => {
                write!(f, "throttled: {peer} asked for {reduction}% less requests")
            }
        }
    }
}

impl std::error::Error for NodeError {}

struct Assoc {
    info: AssociationInfo,
    aliases: Vec<IpAddr>,
    /// Other addresses of the peer's SMF set that may send requests on this association (Alternative SMF IP Address IEs, clause 5.22.2).
    alternatives: Vec<IpAddr>,
    next_hb: Instant,
    /// Heartbeat Requests in a row that got no response after their retransmissions.
    missed: u32,
    /// UP function: when it releases the association by itself, and why (the graceful release period or the URSS timer ran out).
    release_deadline: Option<(Instant, DownReason)>,
    /// The peer said it will shut down gracefully (an Association Update Request with the SARR flag): a CP function sends it no new
    /// PFCP session (clause 5.8.2).
    peer_shutting_down: bool,
    /// CP function: the UE IP address usage reports of the peer that are in force.
    ue_ip_usage: Vec<UeIpUsage>,
    /// CP function: what the UP function said about its load, and the throttle towards it.
    load: PeerLoad,
    /// UP function: the sequence numbers of the Load and Overload Control Information the peer was given last.
    sent_lci: Option<u32>,
    sent_oci: Option<u32>,
}

/// A request waiting for its response (the sending queue of clause 6.4).
struct Pending {
    ip: IpAddr,
    to: SocketAddr,
    seq: SeqNo,
    kind: RequestKind,
    /// When T1 runs out next.
    next_retry: Instant,
    /// Retransmissions so far.
    retries: u32,
    /// The request as first sent: retransmissions are these very octets (clause 6.4).
    wire: Vec<u8>,
}

struct Deferred {
    from: SocketAddr,
    header: Header,
    /// The request, re-encoded, to tell a retransmission from a new request with the same sequence number.
    fingerprint: Option<Vec<u8>>,
    /// After this the request is forgotten ([`Config::response_cache_ttl`] after it arrived): the peer has given up retransmitting it.
    expires: Instant,
}

/// A response kept to answer retransmissions of its request (clause 6.4).
struct Cached {
    wire: Vec<u8>,
    /// The request it answered, re-encoded; `None` for requests that were malformed.
    fingerprint: Option<Vec<u8>>,
    expires: Instant,
    /// Position in `Node::cache_order`.
    serial: u64,
}

/// (peer address, sequence number, request message type).
type CacheKey = (SocketAddr, u32, u8);

/// The request being handled, so the response it produces is cached under it.
struct Answering {
    key: CacheKey,
    fingerprint: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Fine,
    Restarted(NtpTimestamp),
    Stale,
}

/// The node level procedures of one PFCP entity (one [`Config::interface`], one [`Config::role`]).
pub struct Node {
    cfg: Config,
    assocs: Vec<Assoc>,
    pending: Vec<Pending>,
    deferred: BTreeMap<RequestId, Deferred>,
    next_id: u64,
    seq: u32,
    out: VecDeque<Output>,
    pfds: PfdStore,
    /// The latest time the caller told us (for the expiry of cached responses).
    now: Option<Instant>,
    cache: BTreeMap<CacheKey, Cached>,
    /// The cached responses in the order they were stored (their `serial`): all live equally long, so this is also the order of their
    /// expiry, which makes pruning and eviction cost what is removed, not the size of the cache.
    cache_order: BTreeMap<u64, CacheKey>,
    cache_serial: u64,
    next_prune: Option<Instant>,
    answering: Option<Answering>,
    advertiser: LoadAdvertiser,
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("role", &self.cfg.role)
            .field("associations", &self.assocs.len())
            .field("pending", &self.pending.len())
            .finish()
    }
}

/// Can a PFCP peer have this address? Not the unspecified address, a multicast address or the IPv4 limited broadcast address.
fn usable_address(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST))
}

/// The smallest T1 and heartbeat interval the node works with: a smaller [`Config::t1`] or [`HeartbeatConfig::interval`] is raised to it.
pub(crate) const MIN_T1: Duration = Duration::from_millis(1);

/// How often the datagrams make the node look for expired responses (a timer call always does).
const PRUNE_EVERY: Duration = Duration::from_millis(100);

/// `addr` with another port, everything else (the scope id of a link-local IPv6 address) kept.
fn with_port(mut addr: SocketAddr, port: u16) -> SocketAddr {
    addr.set_port(port);
    addr
}

/// The message type of the response to a request of this kind (clause 7.3, the type after the request's).
fn response_type(kind: RequestKind) -> u8 {
    match kind {
        RequestKind::Heartbeat => 2,
        RequestKind::AssociationSetup => 6,
        RequestKind::AssociationUpdate => 8,
        RequestKind::AssociationRelease => 10,
        RequestKind::NodeReport => 13,
        RequestKind::PfdManagement => 4,
        RequestKind::SessionSetDeletion => 15,
        RequestKind::SessionSetModification => 17,
        RequestKind::Session(t) => t.saturating_add(1),
    }
}

fn timer_duration(t: pfcp_msg::ie::TimerValue) -> Option<Duration> {
    match t.state() {
        TimerState::Running(d) => Some(d),
        _ => None,
    }
}

impl Node {
    pub fn new(cfg: Config) -> Node {
        let advertiser = LoadAdvertiser::new(cfg.load_min_step);
        let mut cfg = cfg;
        // a T1 of zero would send all `1 + n1` transmissions of a request at the same instant, and with a large N1 `poll_timeout`
        // would never move on
        cfg.t1 = cfg.t1.max(MIN_T1);
        // a heartbeat interval of zero would probe again the instant a response arrives: two nodes would answer each other for ever
        // without the clock moving
        cfg.heartbeat.interval = cfg.heartbeat.interval.max(MIN_T1);
        Node {
            cfg,
            assocs: Vec::new(),
            pending: Vec::new(),
            deferred: BTreeMap::new(),
            next_id: 1,
            seq: 0,
            out: VecDeque::new(),
            pfds: PfdStore::default(),
            now: None,
            cache: BTreeMap::new(),
            cache_order: BTreeMap::new(),
            cache_serial: 0,
            next_prune: None,
            answering: None,
            advertiser,
        }
    }

    /// How many responses are kept to answer retransmissions now (at most [`Config::max_cached_responses`]).
    pub fn cached_responses(&self) -> usize {
        self.cache.len()
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The PFDs stored by the PFD Management procedure (UP function).
    pub fn pfds(&self) -> &PfdStore {
        &self.pfds
    }

    /// The established associations.
    pub fn associations(&self) -> impl Iterator<Item = &AssociationInfo> {
        self.assocs.iter().map(|a| &a.info)
    }

    pub fn association(&self, ip: IpAddr) -> Option<&AssociationInfo> {
        self.assoc_idx(ip).map(|i| &self.assocs[i].info)
    }

    /// The next thing the node wants done, oldest first.
    pub fn poll_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// Everything the node wants done now.
    pub fn drain_output(&mut self) -> Vec<Output> {
        self.out.drain(..).collect()
    }

    /// When [`Node::handle_timeout`] has to be called next, if there is anything to wait for.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut t: Option<Instant> = None;
        let mut min = |x: Instant| t = Some(t.map_or(x, |c| c.min(x)));
        for a in &self.assocs {
            if !self.heartbeat_pending(a.info.peer.ip()) {
                min(a.next_hb);
            }
            if let Some((d, _)) = &a.release_deadline {
                min(*d);
            }
            if let Some(d) = a.load.valid_until() {
                min(d);
            }
            for u in &a.ue_ip_usage {
                min(u.valid_until);
            }
        }
        for p in &self.pending {
            min(p.next_retry);
        }
        t
    }

    // ---- plumbing ----

    fn event(&mut self, e: Event) {
        self.out.push_back(Output::Event(e));
    }

    fn next_seq(&mut self) -> SeqNo {
        self.seq = (self.seq + 1) & SeqNo::MAX;
        SeqNo::wrapping(self.seq)
    }

    fn assoc_idx(&self, ip: IpAddr) -> Option<usize> {
        self.assocs.iter().position(|a| {
            a.info.peer.ip() == ip || a.aliases.contains(&ip) || a.alternatives.contains(&ip)
        })
    }

    /// Send a message. A response is also kept, to answer a retransmission of its request with the same octets (clause 6.4).
    fn send(&mut self, to: SocketAddr, msg: &Message) {
        match msg.encode() {
            Ok(data) => {
                self.remember_response(to, msg, &data);
                self.out.push_back(Output::Send { to, data });
            }
            Err(e) => self.event(Event::SendFailed {
                to,
                error: e.to_string(),
            }),
        }
    }

    fn remember_response(&mut self, to: SocketAddr, msg: &Message, data: &[u8]) {
        let t = msg.message_type();
        // the Version Not Supported Response answers no particular request type
        if is_request(t) || t == 11 {
            return;
        }
        let Some(now) = self.now else { return };
        let key = (to, msg.header.seq.get(), t - 1);
        let fingerprint = self
            .answering
            .as_ref()
            .filter(|a| a.key == key)
            .and_then(|a| a.fingerprint.clone());
        if let Some(old) = self.cache.remove(&key) {
            self.cache_order.remove(&old.serial);
        }
        if self.cache.len() >= self.cfg.max_cached_responses {
            // all entries live equally long, so the one that expires first is the one that was kept longest
            if let Some((_, oldest)) = self.cache_order.pop_first() {
                self.cache.remove(&oldest);
            }
        }
        if self.cfg.max_cached_responses == 0 {
            return;
        }
        self.cache_serial += 1;
        let serial = self.cache_serial;
        self.cache_order.insert(serial, key);
        self.cache.insert(
            key,
            Cached {
                wire: data.to_vec(),
                fingerprint,
                expires: after(now, self.cache_ttl()),
                serial,
            },
        );
    }

    /// Forget what has expired: the oldest cached responses and requests waiting for the application (they are stored in the order of
    /// their expiry), so the cost is what is removed.
    fn prune_cache(&mut self, now: Instant) {
        while let Some((&serial, key)) = self.cache_order.first_key_value() {
            if self.cache.get(key).is_some_and(|c| now < c.expires) {
                break;
            }
            let key = *key;
            self.cache_order.remove(&serial);
            self.cache.remove(&key);
        }
        while let Some((_, d)) = self.deferred.first_key_value() {
            if now < d.expires {
                break;
            }
            self.deferred.pop_first();
        }
        self.next_prune = Some(after(now, PRUNE_EVERY));
    }

    /// [`Node::prune_cache`] for the datagrams: at most every [`PRUNE_EVERY`]. An entry is not used after it expired in any case
    /// ([`Node::duplicate`], [`Node::respond`] look at its time).
    fn prune_cache_lazily(&mut self, now: Instant) {
        if self.next_prune.is_none_or(|t| now >= t) {
            self.prune_cache(now);
        }
    }

    /// Is `header` a retransmission of a request we answered (answer it again) or are answering (drop it)? Then it was dealt with.
    /// `fingerprint`: the request re-encoded; a request with the same sequence number and other content is a new one (a peer that
    /// restarted starts counting again).
    fn duplicate(&mut self, from: SocketAddr, header: &Header, fingerprint: Option<&[u8]>) -> bool {
        let t = header.message_type;
        if !is_request(t) {
            return false;
        }
        let key = (from, header.seq.get(), t);
        let same = |stored: &Option<Vec<u8>>| match (stored, fingerprint) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        };
        let live = |expires: Instant| self.now.is_none_or(|n| n < expires);
        if let Some(c) = self.cache.get(&key)
            && live(c.expires)
            && same(&c.fingerprint)
        {
            let data = c.wire.clone();
            self.out.push_back(Output::Send { to: from, data });
            self.event(Event::DuplicateRequest {
                from,
                seq: header.seq,
                message_type: t,
                answered: true,
            });
            return true;
        }
        if self.deferred.values().any(|d| {
            live(d.expires)
                && d.from == from
                && d.header.seq == header.seq
                && d.header.message_type == t
                && same(&d.fingerprint)
        }) {
            self.event(Event::DuplicateRequest {
                from,
                seq: header.seq,
                message_type: t,
                answered: false,
            });
            return true;
        }
        false
    }

    /// Does a datagram from `from` come from where the request `p` was sent? Requests and responses are matched on the IP address and the
    /// UDP port (clause 6.4); a response leaves from the port its request was sent to (clause 4.2.3). [`Config::match_response_port`]
    /// switches the port check off for peers that answer from another port.
    fn response_comes_from(&self, p: &Pending, from: SocketAddr) -> bool {
        p.ip == from.ip() && (!self.cfg.match_response_port || p.to.port() == from.port())
    }

    /// The request that a response of type `t` with sequence number `seq` from `from` answers: the sequence number alone is not enough,
    /// the response must also be the one of that request's type (clause 7.6.5: a response that does not fit is dropped). A Version
    /// Not Supported Response (type 11) answers any request.
    fn pending_for(&self, from: SocketAddr, seq: SeqNo, t: u8) -> Option<usize> {
        self.pending.iter().position(|p| {
            self.response_comes_from(p, from)
                && p.seq == seq
                && (t == 11 || t == response_type(p.kind))
        })
    }

    fn heartbeat_pending(&self, ip: IpAddr) -> bool {
        self.pending
            .iter()
            .any(|p| p.ip == ip && p.kind == RequestKind::Heartbeat)
    }

    /// Put a request in the sending queue (clause 6.4) and return its octets; the caller sends them, alone or bundled.
    fn queue_request(
        &mut self,
        now: Instant,
        to: SocketAddr,
        kind: RequestKind,
        msg: &Message,
    ) -> Result<Vec<u8>, NodeError> {
        self.now = Some(now);
        let ip = to.ip();
        if !matches!(kind, RequestKind::Session(_))
            && self.pending.iter().any(|p| p.ip == ip && p.kind == kind)
        {
            return Err(NodeError::AlreadyPending(kind));
        }
        let wire = msg
            .encode_for(self.cfg.interface)
            .map_err(NodeError::Send)?;
        self.pending.push(Pending {
            ip,
            to,
            seq: msg.header.seq,
            kind,
            next_retry: after(now, self.cfg.t1),
            retries: 0,
            wire: wire.clone(),
        });
        Ok(wire)
    }

    fn send_request(
        &mut self,
        now: Instant,
        to: SocketAddr,
        kind: RequestKind,
        body: Body,
    ) -> Result<SeqNo, NodeError> {
        let seq = self.next_seq();
        let msg = Message::node(seq, body);
        let wire = self.queue_request(now, to, kind, &msg)?;
        self.out.push_back(Output::Send { to, data: wire });
        Ok(seq)
    }

    fn rts(&self) -> RecoveryTimeStamp {
        RecoveryTimeStamp(self.cfg.recovery_time_stamp)
    }

    /// The response to a request of type `request_type` that carries `cause` (and, where the type has a field for it, the Offending IE).
    fn typed_response(
        &self,
        request: &Header,
        cause: Cause,
        offending: Option<u16>,
    ) -> Option<Message> {
        let t = request.message_type;
        let node = self.cfg.node_id.clone();
        let off = offending.map(OffendingIe);
        let body = match t {
            1 => Body::HeartbeatResponse(HeartbeatResponse::new(self.rts())),
            3 => {
                let mut r = PfdManagementResponse::new();
                r.cause = Some(cause);
                r.offending = off;
                Body::PfdManagementResponse(r)
            }
            5 => {
                let mut r = AssociationSetupResponse::new(node, cause, self.rts());
                if let Some(o) = off {
                    r.extra.push(o.to_raw().ok()?);
                }
                Body::AssociationSetupResponse(r)
            }
            7 => {
                let mut r = AssociationUpdateResponse::new(node, cause);
                if let Some(o) = off {
                    r.extra.push(o.to_raw().ok()?);
                }
                Body::AssociationUpdateResponse(r)
            }
            9 => {
                let mut r = AssociationReleaseResponse::new(node, cause);
                if let Some(o) = off {
                    r.extra.push(o.to_raw().ok()?);
                }
                Body::AssociationReleaseResponse(r)
            }
            12 => {
                let mut r = NodeReportResponse::new(node, cause);
                r.offending = off;
                Body::NodeReportResponse(r)
            }
            14 => {
                let mut r = SessionSetDeletionResponse::new();
                r.node_id = Some(node);
                r.cause = Some(cause);
                r.offending = off;
                Body::SessionSetDeletionResponse(r)
            }
            16 => {
                let mut r = SessionSetModificationResponse::new();
                r.node_id = Some(node);
                r.cause = Some(cause);
                r.offending = off;
                Body::SessionSetModificationResponse(r)
            }
            50 => {
                let mut r = SessionEstablishmentResponse::new(node, cause);
                r.offending = off;
                Body::SessionEstablishmentResponse(r)
            }
            52 => {
                let mut r = SessionModificationResponse::new(cause);
                r.offending = off;
                Body::SessionModificationResponse(r)
            }
            54 => {
                let mut r = SessionDeletionResponse::new(cause);
                r.offending = off;
                Body::SessionDeletionResponse(r)
            }
            56 => {
                let mut r = SessionReportResponse::new(cause);
                r.offending = off;
                Body::SessionReportResponse(r)
            }
            _ => return None,
        };
        let rt = t + 1;
        let mut header = if is_session_related(rt) {
            Header::session(rt, Seid(0), request.seq)
        } else {
            Header::node(rt, request.seq)
        };
        // the same message priority as in the request (clause 6.2.4.5.2); the header of a node related message has no priority (MP = 0,
        // Figure 7.2.2.2-1), even if a peer set one in its request
        if is_session_related(rt) {
            header.priority = request.priority;
        }
        Some(Message { header, body })
    }

    fn reply_with(
        &mut self,
        to: SocketAddr,
        request: &Header,
        cause: Cause,
        offending: Option<u16>,
    ) {
        if let Some(m) = self.typed_response(request, cause, offending) {
            self.send(to, &m);
        }
    }

    /// Does this node put the SMF set information of its configuration into the Association Setup messages (a CP function on N4 / N4mb,
    /// where the IEs exist)?
    fn sends_smf_set(&self) -> bool {
        self.cfg.role == Role::ControlPlane
            && matches!(self.cfg.interface, Interface::N4 | Interface::N4mb)
    }

    /// Our own features for the Association messages.
    fn own_features(&self) -> (Option<UpFunctionFeatures>, Option<CpFunctionFeatures>) {
        match self.cfg.role {
            Role::UserPlane => (Some(self.cfg.up_features.clone()), None),
            Role::ControlPlane => (None, Some(self.cfg.cp_features.clone())),
        }
    }

    fn verdict(&mut self, idx: usize, rts: NtpTimestamp) -> Verdict {
        let a = &mut self.assocs[idx];
        match a.info.remote_recovery_time_stamp {
            None => {
                a.info.remote_recovery_time_stamp = Some(rts);
                Verdict::Fine
            }
            Some(old) if rts.to_unix_secs() > old.to_unix_secs() => {
                a.info.remote_recovery_time_stamp = Some(rts);
                Verdict::Restarted(old)
            }
            Some(old) if rts.to_unix_secs() < old.to_unix_secs() => Verdict::Stale,
            Some(_) => Verdict::Fine,
        }
    }

    fn remove_assoc(&mut self, idx: usize, reason: DownReason) {
        let a = self.assocs.remove(idx);
        let ip = a.info.peer.ip();
        // requests that wait for the peer's response get none now. A Heartbeat belongs to the association; an Association Setup does
        // not (it is how an association is made again), so it stays.
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.ip == ip && p.kind != RequestKind::AssociationSetup);
        self.pending = kept;
        // requests of the peer that the application has not answered: nobody is waiting for the answer any more
        self.deferred.retain(|_, d| d.from.ip() != ip);
        self.event(Event::AssociationDown {
            peer: a.info.peer,
            node_id: a.info.node_id,
            reason,
        });
        for p in gone
            .into_iter()
            .filter(|p| p.kind != RequestKind::Heartbeat)
        {
            self.event(Event::RequestFailed {
                seq: p.seq,
                peer: p.to,
                kind: p.kind,
                failure: Failure::AssociationEnded,
            });
        }
    }

    // ---- application commands ----

    /// Start the Association Setup procedure towards `peer` (a CP function towards a UP function, or the other way round, clause 6.2.6).
    /// `build` may add information to the request, which already carries our Node ID, Recovery Time Stamp and features.
    pub fn setup_association_with(
        &mut self,
        now: Instant,
        peer: SocketAddr,
        build: impl FnOnce(&mut AssociationSetupRequest),
    ) -> Result<SeqNo, NodeError> {
        if !usable_address(peer.ip()) || peer.port() == 0 {
            return Err(NodeError::InvalidPeer(peer));
        }
        // refuse early what the answer could not be used for (a peer we already have an association with is replaced, not added)
        if self.assocs.len() >= self.cfg.max_associations && self.assoc_idx(peer.ip()).is_none() {
            return Err(NodeError::AssociationLimit {
                max: self.cfg.max_associations,
            });
        }
        let mut req = AssociationSetupRequest::new(self.cfg.node_id.clone(), self.rts());
        (req.up_function_features, req.cp_function_features) = self.own_features();
        if self.cfg.role == Role::UserPlane {
            req.upf_instance_id = self.cfg.upf_instance_id;
            req.packet_inspection_functionality = self.cfg.packet_inspection.clone();
            req.operator_configurable_upf_capability = self.cfg.operator_capabilities.clone();
            if self.cfg.uupsi {
                req.pfcpasreq_flags = Some(PfcpAsReqFlags::new().with(PfcpAsReqFlags::UUPSI));
            }
        }
        if self.sends_smf_set() {
            req.smf_set_id = self.cfg.smf_set_id.clone();
            req.alternative_smf_ip_address = self.cfg.alternative_smf_ips.clone();
        }
        build(&mut req);
        self.send_request(
            now,
            peer,
            RequestKind::AssociationSetup,
            Body::AssociationSetupRequest(req),
        )
    }

    /// [`Node::setup_association_with`] without additions.
    pub fn setup_association(
        &mut self,
        now: Instant,
        peer: SocketAddr,
    ) -> Result<SeqNo, NodeError> {
        self.setup_association_with(now, peer, |_| {})
    }

    /// Whether we and the peer of association `idx` announced the Enhanced PFCP Association Release feature (EPFAR).
    fn epfar_on_both_sides(&self, idx: usize) -> bool {
        let peer = &self.assocs[idx].info.features;
        match self.cfg.role {
            Role::ControlPlane => {
                self.cfg.cp_features.contains(CpFunctionFeatures::EPFAR)
                    && peer
                        .up
                        .as_ref()
                        .is_some_and(|f| f.contains(UpFunctionFeatures::EPFAR))
            }
            Role::UserPlane => {
                self.cfg.up_features.contains(UpFunctionFeatures::EPFAR)
                    && peer
                        .cp
                        .as_ref()
                        .is_some_and(|f| f.contains(CpFunctionFeatures::EPFAR))
            }
        }
    }

    fn established(&self, ip: IpAddr) -> Result<usize, NodeError> {
        self.assoc_idx(ip).ok_or(NodeError::NoAssociation(ip))
    }

    /// Send an Association Update Request to an associated peer (clause 6.2.7). `build` receives the request with our Node ID filled in
    /// and our features, which it can change or extend (release request, graceful release period, flags, ...). A UP function that asks for
    /// its association to be released with a Graceful Release Period releases it by itself when the period passes. The URSS flag and
    /// the release preparation flag (PARPS) belong to the Enhanced PFCP Association Release: they are refused with
    /// [`NodeError::FeatureNotSupported`] unless both sides announced EPFAR (clauses 5.18, 6.2.7).
    pub fn update_association(
        &mut self,
        now: Instant,
        peer: IpAddr,
        build: impl FnOnce(&mut AssociationUpdateRequest),
    ) -> Result<SeqNo, NodeError> {
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        let mut req = AssociationUpdateRequest::new(self.cfg.node_id.clone());
        (req.up_function_features, req.cp_function_features) = self.own_features();
        build(&mut req);
        let urss = req
            .pfcp_association_release_request
            .as_ref()
            .is_some_and(|r| r.contains(PfcpAssociationReleaseRequest::URSS));
        // the release preparation and the URSS flag belong to the Enhanced PFCP Association Release, "when both the CP function and the
        // UP function support the EPFAR feature" (clauses 5.18, 6.2.7.2.1, 6.2.7.3.1)
        let enhanced_release = urss
            || req
                .pfcpaureq_flags
                .as_ref()
                .is_some_and(|f| f.contains(PfcpAuReqFlags::PARPS));
        if enhanced_release && !self.epfar_on_both_sides(idx) {
            return Err(NodeError::FeatureNotSupported {
                peer,
                feature: "EPFAR",
            });
        }
        let grace = req
            .pfcp_association_release_request
            .as_ref()
            .filter(|r| r.contains(PfcpAssociationReleaseRequest::SARR))
            .and(req.graceful_release_period.as_ref())
            .and_then(|g| timer_duration(g.0));
        let seq = self.send_request(
            now,
            to,
            RequestKind::AssociationUpdate,
            Body::AssociationUpdateRequest(req),
        )?;
        if self.cfg.role == Role::UserPlane {
            // the graceful release period, or, with the URSS flag, the configurable timer (clause 6.2.7.3.1)
            let deadline = match (grace, urss, self.cfg.urss_release_timer) {
                (Some(d), _, _) => Some((after(now, d), DownReason::GracefulReleaseExpired)),
                (None, true, Some(t)) => Some((after(now, t), DownReason::UrssTimerExpired)),
                _ => None,
            };
            if deadline.is_some() {
                self.assocs[idx].release_deadline = deadline;
            }
        }
        Ok(seq)
    }

    /// Release the association (CP function only, clause 6.2.8). The association is deleted when the response arrives.
    pub fn release_association(&mut self, now: Instant, peer: IpAddr) -> Result<SeqNo, NodeError> {
        if self.cfg.role != Role::ControlPlane {
            return Err(NodeError::WrongRole(self.cfg.role));
        }
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        let req = AssociationReleaseRequest::new(self.cfg.node_id.clone());
        self.send_request(
            now,
            to,
            RequestKind::AssociationRelease,
            Body::AssociationReleaseRequest(req),
        )
    }

    /// Report something that is not about one session to the CP function (UP function only, clause 6.2.9). Our Node ID is filled in.
    pub fn send_node_report(
        &mut self,
        now: Instant,
        peer: IpAddr,
        mut report: NodeReportRequest,
    ) -> Result<SeqNo, NodeError> {
        if self.cfg.role != Role::UserPlane {
            return Err(NodeError::WrongRole(self.cfg.role));
        }
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        report.node_id = self.cfg.node_id.clone();
        self.send_request(
            now,
            to,
            RequestKind::NodeReport,
            Body::NodeReportRequest(report),
        )
    }

    /// Provision PFDs in the UP function (CP function only, clause 6.2.5). An empty list deletes all the PFDs provisioned earlier.
    pub fn provision_pfds(
        &mut self,
        now: Instant,
        peer: IpAddr,
        applications: Vec<ApplicationIdPfds>,
    ) -> Result<SeqNo, NodeError> {
        if self.cfg.role != Role::ControlPlane {
            return Err(NodeError::WrongRole(self.cfg.role));
        }
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        let mut req = PfdManagementRequest::new();
        req.application_id_pfds = applications;
        self.send_request(
            now,
            to,
            RequestKind::PfdManagement,
            Body::PfdManagementRequest(req),
        )
    }

    /// Ask the peer to delete the PFCP sessions affected by a partial failure (clause 7.4.6; either role). `fq_csids` identify them.
    pub fn delete_session_set(
        &mut self,
        now: Instant,
        peer: IpAddr,
        fq_csids: Vec<pfcp_msg::ie::FqCsid>,
    ) -> Result<SeqNo, NodeError> {
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        let mut req = SessionSetDeletionRequest::new();
        req.node_id = Some(self.cfg.node_id.clone());
        req.fq_csid = fq_csids;
        self.send_request(
            now,
            to,
            RequestKind::SessionSetDeletion,
            Body::SessionSetDeletionRequest(req),
        )
    }

    /// Ask the UP function to send the Session Report Requests of PFCP sessions to another SMF (CP function only, clause 7.4.7).
    pub fn modify_session_set(
        &mut self,
        now: Instant,
        peer: IpAddr,
        info: Vec<PfcpSessionChangeInfo>,
    ) -> Result<SeqNo, NodeError> {
        if self.cfg.role != Role::ControlPlane {
            return Err(NodeError::WrongRole(self.cfg.role));
        }
        let idx = self.established(peer)?;
        // "This procedure shall only be performed if the UP function indicated support of the RESPS feature" (clause 7.4.7.1)
        if !self.assocs[idx]
            .info
            .features
            .up
            .as_ref()
            .is_some_and(|f| f.contains(UpFunctionFeatures::RESPS))
        {
            return Err(NodeError::FeatureNotSupported {
                peer,
                feature: "RESPS",
            });
        }
        let to = self.assocs[idx].info.peer;
        let mut req = SessionSetModificationRequest::new();
        req.node_id = Some(self.cfg.node_id.clone());
        req.pfcp_session_change_info = info;
        self.send_request(
            now,
            to,
            RequestKind::SessionSetModification,
            Body::SessionSetModificationRequest(req),
        )
    }

    /// Answer a request that an [`Event`] delivered with an `id`, with the given Cause (`Cause::REQUEST_ACCEPTED` for success).
    pub fn respond(&mut self, id: RequestId, cause: Cause) -> Result<(), NodeError> {
        let d = self
            .deferred
            .remove(&id)
            .ok_or(NodeError::UnknownRequest(id))?;
        if self.now.is_some_and(|n| n >= d.expires) {
            // not yet pruned, but the peer has stopped retransmitting it
            return Err(NodeError::UnknownRequest(id));
        }
        self.answering = Some(Answering {
            key: (d.from, d.header.seq.get(), d.header.message_type),
            fingerprint: d.fingerprint,
        });
        self.reply_with(d.from, &d.header, cause, None);
        self.answering = None;
        Ok(())
    }

    /// How long a response is kept and a request may wait for the application: [`Config::response_cache_ttl`], but never less than our own
    /// retransmission horizon `(1 + N1) × T1`, since a peer that retransmits like us is silent only after that.
    fn cache_ttl(&self) -> Duration {
        let horizon = self.cfg.t1.saturating_mul(self.cfg.n1.saturating_add(1));
        self.cfg.response_cache_ttl.max(horizon)
    }

    /// Refuse a request because a limit is reached (Cause 75).
    fn busy(&mut self, from: SocketAddr, header: &Header) {
        self.reply_with(from, header, Cause::NO_RESOURCES_AVAILABLE, None);
        self.event(Event::Discarded {
            from,
            why: Dropped::Busy(header.message_type),
        });
    }

    /// Keep a request that waits for the application's answer; `None` if [`Config::max_deferred_requests`] are waiting already.
    fn defer(&mut self, now: Instant, from: SocketAddr, header: Header) -> Option<RequestId> {
        if self.deferred.len() >= self.cfg.max_deferred_requests {
            return None;
        }
        let id = RequestId(self.next_id);
        self.next_id += 1;
        let fingerprint = self.answering.as_ref().and_then(|a| a.fingerprint.clone());
        self.deferred.insert(
            id,
            Deferred {
                from,
                header,
                fingerprint,
                expires: after(now, self.cache_ttl()),
            },
        );
        Some(id)
    }

    // ---- input ----

    /// A UDP payload arrived from `from`.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.now = Some(now);
        self.prune_cache_lazily(now);
        if !usable_address(from.ip()) {
            self.event(Event::Discarded {
                from,
                why: Dropped::BadSource,
            });
            return;
        }
        for r in receive(data, self.cfg.interface) {
            match r {
                Received::Delivered(d) => self.on_delivered(now, from, *d),
                Received::BadRequest(b) => self.on_bad_request(from, b),
                Received::BadResponse(b) => {
                    let cause = b.cause;
                    self.fail_pending(
                        from,
                        b.header.seq,
                        b.header.message_type,
                        |kind| match kind {
                            RequestKind::AssociationSetup => (
                                Some(SetupFailure::Unusable(cause)),
                                Failure::Unusable(cause),
                            ),
                            _ => (None, Failure::Unusable(cause)),
                        },
                    );
                }
                Received::RejectedResponse(r) => self.on_rejected_response(from, r),
                Received::VersionNotSupported { seq: Some(seq), .. } => {
                    let m = Message::version_not_supported(seq);
                    self.send(from, &m);
                }
                Received::VersionNotSupported { seq: None, .. } => {}
                Received::Discarded(why) => self.event(Event::Discarded {
                    from,
                    why: Dropped::Message(why),
                }),
                // an outcome of `receive` that this node does not know (the enum can grow): nothing to do with it
                _ => {}
            }
        }
    }

    fn on_bad_request(&mut self, from: SocketAddr, b: BadRequest) {
        // a Heartbeat Request is exempt from the error responses of clause 7.6 (a Heartbeat Response has no Cause), but "it shall reply
        // with a Heartbeat Response" to any Heartbeat Request (clause 6.2.2.2): one whose Recovery Time Stamp is missing or malformed
        // still tells that the peer is alive and is answered; it cannot take part in the restart detection
        if b.header.message_type == pfcp_msg::MessageType::HEARTBEAT_REQUEST.0
            && b.header.seid.is_none()
        {
            if self.duplicate(from, &b.header, None) {
                return;
            }
            if let Some(i) = self.assoc_idx(from.ip()) {
                self.assocs[i].missed = 0;
            }
            let m = Message::node(
                b.header.seq,
                Body::HeartbeatResponse(HeartbeatResponse::new(self.rts())),
            );
            self.send(from, &m);
            return;
        }
        if !b.respond {
            self.event(Event::Discarded {
                from,
                why: Dropped::Message(Discard::TooShort),
            });
            return;
        }
        if self.duplicate(from, &b.header, None) {
            return;
        }
        self.reply_with(from, &b.header, b.cause, b.offending_ie);
    }

    /// Remove the pending request answered by (`from`, `seq`) and report it as failed. `f` maps the kind to the setup failure (for an
    /// Association Setup) and the general failure.
    fn fail_pending(
        &mut self,
        from: SocketAddr,
        seq: SeqNo,
        t: u8,
        f: impl Fn(RequestKind) -> (Option<SetupFailure>, Failure),
    ) {
        // a heartbeat response that cannot be used is a miss, which the timer counts
        let Some(i) = self.pending_for(from, seq, t) else {
            return;
        };
        let p = self.pending.remove(i);
        let (setup, failure) = f(p.kind);
        match (p.kind, setup) {
            (RequestKind::AssociationSetup, Some(s)) => self.event(Event::AssociationSetupFailed {
                peer: p.to,
                reason: s,
            }),
            _ => self.event(Event::RequestFailed {
                seq: p.seq,
                peer: p.to,
                kind: p.kind,
                failure,
            }),
        }
    }

    fn on_rejected_response(&mut self, from: SocketAddr, r: pfcp_msg::RejectedResponse) {
        let Some(i) = self.pending_for(from, r.header.seq, r.header.message_type) else {
            self.event(Event::Discarded {
                from,
                why: Dropped::UnexpectedResponse(r.header.message_type),
            });
            return;
        };
        let p = self.pending.remove(i);
        if p.kind == RequestKind::AssociationSetup {
            self.event(Event::AssociationSetupFailed {
                peer: p.to,
                reason: SetupFailure::Rejected(r.cause),
            });
        } else {
            self.event(Event::RequestFailed {
                seq: p.seq,
                peer: p.to,
                kind: p.kind,
                failure: Failure::Unusable(r.cause),
            });
        }
    }

    fn on_delivered(&mut self, now: Instant, from: SocketAddr, d: Delivered) {
        let fingerprint = is_request(d.message.message_type())
            .then(|| d.message.encode().ok())
            .flatten();
        if self.duplicate(from, &d.message.header, fingerprint.as_deref()) {
            return;
        }
        self.answering = Some(Answering {
            key: (from, d.message.header.seq.get(), d.message.message_type()),
            fingerprint,
        });
        self.dispatch(now, from, d);
        self.answering = None;
    }

    fn dispatch(&mut self, now: Instant, from: SocketAddr, d: Delivered) {
        if !d.findings.is_empty() {
            self.event(Event::Findings {
                from,
                findings: d.findings.clone(),
            });
        }
        let t = d.message.message_type();
        let header = d.message.header;
        // direction (clause 7.6.5)
        if !self.accepts(t) {
            self.event(Event::Discarded {
                from,
                why: Dropped::Direction(t),
            });
            return;
        }
        match &d.message.body {
            Body::HeartbeatRequest(r) => self.on_heartbeat_request(now, from, header, r),
            Body::HeartbeatResponse(r) => self.on_heartbeat_response(now, from, header, r),
            Body::AssociationSetupRequest(r) => self.on_setup_request(now, from, header, r),
            Body::AssociationSetupResponse(_)
            | Body::AssociationUpdateResponse(_)
            | Body::AssociationReleaseResponse(_)
            | Body::NodeReportResponse(_)
            | Body::PfdManagementResponse(_)
            | Body::SessionSetDeletionResponse(_)
            | Body::SessionSetModificationResponse(_)
            | Body::VersionNotSupportedResponse(_) => self.on_response(now, from, d),
            body => {
                // everything else needs an association (clause 5.8.3)
                let Some(idx) = self.assoc_idx(from.ip()) else {
                    if is_request(t) {
                        // "The UP function always accepts a PFCP Association Release Request" (clause 6.2.8.3): the association the CP
                        // function wants gone is not there, so the request is accepted; refusing it would leave the CP function
                        // holding an association the UP function has lost
                        let cause = if matches!(body, Body::AssociationReleaseRequest(_)) {
                            Cause::REQUEST_ACCEPTED
                        } else {
                            Cause::NO_ESTABLISHED_PFCP_ASSOCIATION
                        };
                        self.reply_with(from, &header, cause, None);
                    }
                    self.event(Event::Discarded {
                        from,
                        why: Dropped::NoAssociation(t),
                    });
                    return;
                };
                let peer = self.assocs[idx].info.peer;
                match body {
                    Body::AssociationUpdateRequest(r) => {
                        self.on_update_request(now, idx, from, header, r)
                    }
                    Body::AssociationReleaseRequest(r) => {
                        self.on_release_request(from, header, r, idx)
                    }
                    Body::PfdManagementRequest(r) => {
                        self.on_pfd_management(from, header, idx, r, &d.findings);
                    }
                    Body::NodeReportRequest(r) => {
                        let Some(id) = self.defer(now, from, header) else {
                            self.busy(from, &header);
                            return;
                        };
                        self.event(Event::NodeReport {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    Body::SessionSetDeletionRequest(r) => {
                        let Some(id) = self.defer(now, from, header) else {
                            self.busy(from, &header);
                            return;
                        };
                        self.event(Event::SessionSetDeletion {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    Body::SessionSetModificationRequest(r) => {
                        let Some(id) = self.defer(now, from, header) else {
                            self.busy(from, &header);
                            return;
                        };
                        self.event(Event::SessionSetModification {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    _ if is_session_related(t) => {
                        // the Recovery Time Stamp of a Session Establishment Request belongs to the entity of the address in its CP F-SEID
                        // and is compared like the one of a Heartbeat (TS 23.007 clause 19A)
                        if let Body::SessionEstablishmentRequest(r) = &d.message.body
                            && let Some(rts) = &r.recovery_time_stamp
                        {
                            let owner = [
                                r.cp_f_seid.ipv4.map(IpAddr::V4),
                                r.cp_f_seid.ipv6.map(IpAddr::V6),
                            ]
                            .into_iter()
                            .flatten()
                            .find_map(|ip| self.assoc_idx(ip))
                            .unwrap_or(idx);
                            match self.verdict(owner, rts.0) {
                                // an older stamp: the request overtook a newer message, it is dropped (not answered)
                                Verdict::Stale => {
                                    self.event(Event::Discarded {
                                        from,
                                        why: Dropped::StaleRecoveryTimeStamp,
                                    });
                                    return;
                                }
                                // the peer restarted and did not set the association up again: it is gone, the request is refused
                                // (Cause 72) and the peer has to set it up
                                Verdict::Restarted(old) => {
                                    self.peer_restarted(owner, old, rts.0);
                                    self.reply_with(
                                        from,
                                        &header,
                                        Cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                                        None,
                                    );
                                    self.event(Event::Discarded {
                                        from,
                                        why: Dropped::NoAssociation(t),
                                    });
                                    return;
                                }
                                Verdict::Fine => {}
                            }
                        }
                        self.scan_load(now, idx, &d.message.body);
                        if is_request(t) {
                            let Some(id) = self.defer(now, from, header) else {
                                self.busy(from, &header);
                                return;
                            };
                            self.event(Event::Session {
                                id: Some(id),
                                peer,
                                delivered: Box::new(d),
                            });
                        } else {
                            self.on_response(now, from, d);
                        }
                    }
                    _ => self.event(Event::Discarded {
                        from,
                        why: Dropped::Message(Discard::NotOnInterface(t)),
                    }),
                }
            }
        }
    }

    /// Which messages this role receives: the requests that are sent towards it and the responses to the requests it sends (the
    /// direction of every message of clauses 7.4 and 7.5).
    fn accepts(&self, t: u8) -> bool {
        const BOTH: [u8; 9] = [1, 2, 5, 6, 7, 8, 11, 14, 15];
        match self.cfg.role {
            Role::UserPlane => {
                BOTH.contains(&t) || matches!(t, 3 | 9 | 16 | 50 | 52 | 54 | 13 | 57)
            }
            Role::ControlPlane => {
                BOTH.contains(&t) || matches!(t, 12 | 56 | 4 | 10 | 17 | 51 | 53 | 55)
            }
        }
    }

    /// The association of `ip` also takes requests from the other SMFs of its SMF set (clause 5.22.2: "the UPF shall allow the related PFCP
    /// request to come from any other SMF from the same SMF set"), which the Alternative SMF IP Address IEs of the Association Setup or
    /// Update Request name. N4 and N4mb only. An address that already leads to another association stays with that one.
    fn set_smf_set(
        &mut self,
        ip: IpAddr,
        set_id: Option<&SmfSetId>,
        alternatives: &[AlternativeSmfIpAddress],
    ) {
        const MAX: usize = 64;
        if !matches!(self.cfg.interface, Interface::N4 | Interface::N4mb) {
            return;
        }
        let Some(idx) = self.assoc_idx(ip) else {
            return;
        };
        if let Some(id) = set_id {
            self.assocs[idx].info.smf_set_id = Some(id.clone());
        }
        if alternatives.is_empty() {
            return;
        }
        self.assocs[idx].info.alternative_smf_ips = alternatives.to_vec();
        let mut list: Vec<IpAddr> = Vec::new();
        for a in alternatives {
            for addr in [a.ipv4.map(IpAddr::V4), a.ipv6.map(IpAddr::V6)]
                .into_iter()
                .flatten()
            {
                let taken = self.assocs.iter().enumerate().any(|(i, x)| {
                    i != idx
                        && (x.info.peer.ip() == addr
                            || x.aliases.contains(&addr)
                            || x.alternatives.contains(&addr))
                });
                if !taken && !list.contains(&addr) && list.len() < MAX {
                    list.push(addr);
                }
            }
        }
        self.assocs[idx].alternatives = list;
    }

    /// Would an association with `ip` and `node_id` be one more than [`Config::max_associations`] allows? (One that replaces an existing
    /// association does not count.)
    fn over_limit(&self, ip: IpAddr, node_id: &NodeId) -> bool {
        self.assocs.len() >= self.cfg.max_associations
            && !self
                .assocs
                .iter()
                .any(|a| a.info.peer.ip() == ip || &a.info.node_id == node_id)
    }

    /// Make `ip` an associated peer, replacing an association with the same IP address or Node ID. `Some(true)` if one was replaced,
    /// `None` if that would exceed [`Config::max_associations`] (nothing is changed then).
    fn establish(
        &mut self,
        now: Instant,
        addr: SocketAddr,
        node_id: NodeId,
        features: PeerFeatures,
        we_initiated: bool,
    ) -> Option<bool> {
        let ip = addr.ip();
        if self.over_limit(ip, &node_id) {
            return None;
        }
        let before = self.assocs.len();
        self.assocs
            .retain(|a| a.info.peer.ip() != ip && a.info.node_id != node_id);
        let replaced = self.assocs.len() != before;
        let mut aliases = Vec::new();
        if let NodeId::Ipv4(a) = &node_id {
            aliases.push(IpAddr::V4(*a));
        }
        if let NodeId::Ipv6(a) = &node_id {
            aliases.push(IpAddr::V6(*a));
        }
        self.assocs.push(Assoc {
            info: AssociationInfo {
                peer: addr,
                node_id,
                features,
                remote_recovery_time_stamp: None,
                we_initiated,
                established_at: now,
                smf_set_id: None,
                alternative_smf_ips: Vec::new(),
                setup: None,
                capabilities: UpfCapabilities::default(),
                control: CpControl::default(),
            },
            aliases,
            alternatives: Vec::new(),
            next_hb: after(now, self.cfg.heartbeat.interval),
            missed: 0,
            release_deadline: None,
            peer_shutting_down: false,
            ue_ip_usage: Vec::new(),
            load: PeerLoad::default(),
            sent_lci: None,
            sent_oci: None,
        });
        Some(replaced)
    }

    fn on_heartbeat_request(
        &mut self,
        now: Instant,
        from: SocketAddr,
        header: Header,
        r: &HeartbeatRequest,
    ) {
        // the stamp belongs to the entity at the source address of the message, or, when a NAT device sits in between, at the address of
        // the Source IP Address IE (TS 23.007 clause 19A)
        let owner = r
            .source_ip_address
            .as_ref()
            .and_then(|s| s.ipv4.map(IpAddr::V4).or(s.ipv6.map(IpAddr::V6)))
            .unwrap_or(from.ip());
        let idx = self.assoc_idx(owner);
        let mut restarted = None;
        if let Some(i) = idx {
            match self.verdict(i, r.recovery_time_stamp.0) {
                // a message that overtook a newer one: discard it, do not answer (TS 23.007 clause 19A)
                Verdict::Stale => {
                    self.event(Event::Discarded {
                        from,
                        why: Dropped::StaleRecoveryTimeStamp,
                    });
                    return;
                }
                Verdict::Restarted(old) => restarted = Some(old),
                Verdict::Fine => {}
            }
        }
        // the path to the sender works
        if let Some(i) = self.assoc_idx(from.ip()) {
            self.assocs[i].missed = 0;
        }
        // a heartbeat is always answered, from known peers or not (clause 6.2.2.2)
        let m = Message::node(
            header.seq,
            Body::HeartbeatResponse(HeartbeatResponse::new(self.rts())),
        );
        self.send(from, &m);
        if let (Some(i), Some(old)) = (idx, restarted) {
            self.peer_restarted(i, old, r.recovery_time_stamp.0);
        }
        let _ = now;
    }

    fn peer_restarted(&mut self, idx: usize, previous: NtpTimestamp, current: NtpTimestamp) {
        let peer = self.assocs[idx].info.peer;
        self.event(Event::PeerRestarted {
            peer,
            previous,
            current,
        });
        self.remove_assoc(idx, DownReason::PeerRestarted);
    }

    fn on_heartbeat_response(
        &mut self,
        now: Instant,
        from: SocketAddr,
        header: Header,
        r: &HeartbeatResponse,
    ) {
        let waiting = self.assoc_idx(from.ip()).and_then(|i| {
            let ip = self.assocs[i].info.peer.ip();
            self.pending
                .iter()
                .position(|p| {
                    p.kind == RequestKind::Heartbeat
                        && p.ip == ip
                        && p.seq == header.seq
                        && (!self.cfg.match_response_port || p.to.port() == from.port())
                })
                .map(|k| (i, k))
        });
        let Some((i, k)) = waiting else {
            self.event(Event::Discarded {
                from,
                why: Dropped::UnexpectedResponse(2),
            });
            return;
        };
        self.pending.remove(k);
        self.assocs[i].missed = 0;
        self.assocs[i].next_hb = after(now, self.cfg.heartbeat.interval);
        match self.verdict(i, r.recovery_time_stamp.0) {
            Verdict::Stale => self.event(Event::Discarded {
                from,
                why: Dropped::StaleRecoveryTimeStamp,
            }),
            Verdict::Restarted(old) => self.peer_restarted(i, old, r.recovery_time_stamp.0),
            Verdict::Fine => {}
        }
    }

    fn on_setup_request(
        &mut self,
        now: Instant,
        from: SocketAddr,
        header: Header,
        r: &AssociationSetupRequest,
    ) {
        if self.cfg.role == Role::ControlPlane && !self.cfg.accept_up_initiated_setup {
            self.reply_with(from, &header, Cause::REQUEST_REJECTED, None);
            return;
        }
        let features = PeerFeatures {
            up: r.up_function_features.clone(),
            cp: r.cp_function_features.clone(),
        };
        let Some(replaced) = self.establish(
            now,
            with_port(from, self.cfg.pfcp_port),
            r.node_id.clone(),
            features.clone(),
            false,
        ) else {
            self.reply_with(from, &header, Cause::NO_RESOURCES_AVAILABLE, None);
            self.event(Event::AssociationRefused {
                peer: with_port(from, self.cfg.pfcp_port),
                node_id: r.node_id.clone(),
            });
            return;
        };
        self.set_smf_set(
            from.ip(),
            r.smf_set_id.as_ref(),
            &r.alternative_smf_ip_address,
        );
        if let Some(i) = self.assoc_idx(from.ip()) {
            let a = &mut self.assocs[i].info;
            a.setup = Some(SetupMessage::Request(Box::new(r.clone())));
            a.control.replace_with(
                &r.clock_drift_control_information,
                &r.gtp_u_path_qos_control_information,
                &r.n6_delay_measurement_control_information,
            );
            a.capabilities = UpfCapabilities {
                upf_instance_id: r.upf_instance_id,
                ue_ip_address_pools: r.ue_ip_address_pool_information.clone(),
                n6_delay_measurement_protocols: r.n6_delay_measurement_protocols.clone(),
                operator_capabilities: r.operator_configurable_upf_capability.clone(),
                packet_inspection: r.packet_inspection_functionality.clone(),
            };
        }
        let retention = r.pfcp_session_retention_information.is_some();
        let mut resp = AssociationSetupResponse::new(
            self.cfg.node_id.clone(),
            Cause::REQUEST_ACCEPTED,
            self.rts(),
        );
        (resp.up_function_features, resp.cp_function_features) = self.own_features();
        let mut flags = PfcpAsRspFlags::new();
        if retention && replaced {
            flags.insert(PfcpAsRspFlags::PSREI);
        }
        if self.cfg.role == Role::UserPlane {
            resp.upf_instance_id = self.cfg.upf_instance_id;
            resp.packet_inspection_functionality = self.cfg.packet_inspection.clone();
            resp.operator_configurable_upf_capability = self.cfg.operator_capabilities.clone();
            if self.cfg.uupsi {
                flags.insert(PfcpAsRspFlags::UUPSI);
            }
        }
        if self.sends_smf_set() {
            resp.smf_set_id = self.cfg.smf_set_id.clone();
            resp.alternative_smf_ip_address = self.cfg.alternative_smf_ips.clone();
        }
        if !flags.is_empty() {
            resp.pfcpasrsp_flags = Some(flags);
        }
        let m = Message::node(header.seq, Body::AssociationSetupResponse(resp));
        self.send(from, &m);
        self.event(Event::AssociationUp {
            peer: with_port(from, self.cfg.pfcp_port),
            node_id: r.node_id.clone(),
            features,
            we_initiated: false,
            replaced_existing: replaced,
            session_retention_requested: retention,
        });
    }

    /// The UE IP address usage reports that the UP function `peer` sent and that are still valid (CP function, clause 5.21.3.2).
    pub fn ue_ip_usage(&self, peer: IpAddr) -> &[UeIpUsage] {
        self.assoc_idx(peer)
            .map_or(&[], |i| self.assocs[i].ue_ip_usage.as_slice())
    }

    /// Take the UE IP Address Usage Information of an Association Update Request or Response (CP function with the UIAUR feature): the
    /// latest report per network instance, pool and S-NSSAI is kept while its validity timer runs; one with a smaller or equal sequence
    /// number than the stored one is ignored (clause 5.21.3.2).
    fn take_ue_ip_usage(
        &mut self,
        now: Instant,
        idx: usize,
        infos: &[pfcp_msg::UeIpAddressUsageInformation],
    ) {
        if self.cfg.role != Role::ControlPlane
            || !self.cfg.cp_features.contains(CpFunctionFeatures::UIAUR)
        {
            return;
        }
        let peer = self.assocs[idx].info.peer;
        for i in infos {
            let (Some(seq), Some(metric), Some(validity), Some(counts)) = (
                i.ue_ip_address_usage_sequence_number,
                i.ue_ip_address_usage_metric,
                i.validity_timer,
                i.number_of_ue_ip_addresses,
            ) else {
                continue;
            };
            let usage = UeIpUsage {
                network_instance: i.network_instance.clone(),
                pool: i.ue_ip_address_pool_id.clone(),
                s_nssai: i.s_nssai,
                sequence: seq.0,
                metric: metric.percent(),
                ipv4_addresses: counts.ipv4,
                ipv6_addresses: counts.ipv6,
                valid_until: after(now, Duration::from_secs(u64::from(validity.0))),
            };
            let stored = &mut self.assocs[idx].ue_ip_usage;
            let same = |u: &UeIpUsage| {
                u.network_instance == usage.network_instance
                    && u.pool == usage.pool
                    && u.s_nssai == usage.s_nssai
            };
            match stored.iter().position(same) {
                Some(p) if !crate::load::newer(usage.sequence, stored[p].sequence) => continue,
                Some(p) => stored[p] = usage.clone(),
                None => stored.push(usage.clone()),
            }
            self.event(Event::UeIpUsageUpdated { peer, usage });
        }
    }

    fn on_update_request(
        &mut self,
        now: Instant,
        idx: usize,
        from: SocketAddr,
        header: Header,
        r: &AssociationUpdateRequest,
    ) {
        if self.assocs[idx].info.node_id != r.node_id {
            self.reply_with(from, &header, Cause::NO_ESTABLISHED_PFCP_ASSOCIATION, None);
            return;
        }
        let a = &mut self.assocs[idx];
        if r.pfcp_association_release_request
            .as_ref()
            .is_some_and(|f| f.contains(PfcpAssociationReleaseRequest::SARR))
        {
            a.peer_shutting_down = true;
        }
        if r.up_function_features.is_some() {
            a.info.features.up = r.up_function_features.clone();
        }
        if r.cp_function_features.is_some() {
            a.info.features.cp = r.cp_function_features.clone();
        }
        let peer = a.info.peer;
        self.set_smf_set(
            peer.ip(),
            r.smf_set_id.as_ref(),
            &r.alternative_smf_ip_address,
        );
        // the UP function reports that all non-zero usage reports have been sent (URSS, EPFAR supported by both): the CP function
        // answers and then immediately releases the association (clause 6.2.7.3.2)
        let release_now = self.cfg.role == Role::ControlPlane
            && r.pfcp_association_release_request
                .as_ref()
                .is_some_and(|f| f.contains(PfcpAssociationReleaseRequest::URSS))
            && self.cfg.cp_features.contains(CpFunctionFeatures::EPFAR)
            && self.assocs[idx]
                .info
                .features
                .up
                .as_ref()
                .is_some_and(|f| f.contains(UpFunctionFeatures::EPFAR));
        // a request to release within a grace period without URSS: a CP function should release before it runs out, after collecting
        // the usage reports it wants; nothing is forced here, the application decides (Event::AssociationUpdated carries the request)
        let m = Message::node(
            header.seq,
            Body::AssociationUpdateResponse(AssociationUpdateResponse::new(
                self.cfg.node_id.clone(),
                Cause::REQUEST_ACCEPTED,
            )),
        );
        self.send(from, &m);
        self.take_ue_ip_usage(now, idx, &r.ue_ip_address_usage_information);
        self.assocs[idx].info.control.replace_with(
            &r.clock_drift_control_information,
            &r.gtp_u_path_qos_control_information,
            &r.n6_delay_measurement_control_information,
        );
        self.assocs[idx].info.capabilities.replace_with(
            &r.ue_ip_address_pool_information,
            &r.n6_delay_measurement_protocols,
            &r.operator_configurable_upf_capability,
            &r.packet_inspection_functionality,
        );
        self.event(Event::AssociationUpdated {
            peer,
            request: Box::new(r.clone()),
        });
        if release_now {
            // an error means a release is under way already
            let _ = self.release_association(now, peer.ip());
        }
    }

    /// PFD Management (clause 6.2.5.3). An Application ID's PFDs IE that cannot be decoded is not "absent": it is a failed provisioning.
    /// Without the PAPFD feature on both sides the whole request is refused and nothing changes; with it the other applications are
    /// stored and the response says "Request partially accepted" with a PFD Partial Failure Information per failed application
    /// (clause 5.42). An IE whose Application ID cannot be read cannot be reported, so the request is refused then too.
    fn on_pfd_management(
        &mut self,
        from: SocketAddr,
        header: Header,
        idx: usize,
        r: &pfcp_msg::PfdManagementRequest,
        findings: &[Finding],
    ) {
        use pfcp_msg::{Ctx, FindingKind, Member, PfdPartialFailureInformation};
        let peer = self.assocs[idx].info.peer;
        // what failed: the IE, the reason, and the Application ID if it can still be read
        let mut failed: Vec<(Option<pfcp_msg::ie::ApplicationId>, Cause)> = Vec::new();
        for ie in r.extra.iter().filter(|ie| ie.ie_type == 58) {
            let cause = match ApplicationIdPfds::decode_member(
                ie,
                "PFCP PFD Management Request",
                &mut Ctx::default(),
            ) {
                Err(e) => e.cause(),
                // decodable here although the request did not use it (a repeated IE would not be in `extra` as type 58 otherwise)
                Ok(_) => Cause::MANDATORY_IE_INCORRECT,
            };
            let id = pfcp_msg::wire::parse_ies(&ie.data).ok().and_then(|ies| {
                ies.iter()
                    .find(|i| i.ie_type == pfcp_msg::ie::ApplicationId::TYPE)
                    .and_then(|i| pfcp_msg::ie::ApplicationId::decode_value(&i.data).ok())
            });
            failed.push((id, cause));
        }
        // an application with a PFD context that lost its mandatory PFD Contents (it could not be decoded) failed too: it is not stored
        let lost = |findings: &[Finding]| {
            findings.iter().find_map(|f| match &f.kind {
                FindingKind::Malformed(e) if f.ie_type == 61 => Some(if e.is_length_error() {
                    Cause::INVALID_LENGTH
                } else {
                    Cause::MANDATORY_IE_INCORRECT
                }),
                _ => None,
            })
        };
        let mut good: Vec<ApplicationIdPfds> = Vec::new();
        for a in &r.application_id_pfds {
            if a.pfd_context.iter().any(|c| c.pfd_contents.is_empty()) {
                failed.push((
                    a.application_id.clone(),
                    lost(findings).unwrap_or(Cause::MANDATORY_IE_INCORRECT),
                ));
            } else {
                good.push(a.clone());
            }
        }
        if !failed.is_empty() {
            let papfd = self.cfg.up_features.contains(UpFunctionFeatures::PAPFD)
                && self.assocs[idx]
                    .info
                    .features
                    .cp
                    .as_ref()
                    .is_some_and(|f| f.contains(CpFunctionFeatures::PAPFD));
            let reportable = failed.iter().all(|(id, _)| id.is_some());
            if !(papfd && reportable && !good.is_empty()) {
                // refused as a whole: nothing was stored (an empty list would have deleted every PFD)
                self.reply_with(from, &header, failed[0].1, Some(58));
                return;
            }
        }
        if self.pfds.would_hold(&good) > self.cfg.max_pfd_applications {
            self.busy(from, &header);
            return;
        }
        let changed = self.pfds.apply(&good);
        let mut resp = PfdManagementResponse::new();
        if failed.is_empty() {
            resp.cause = Some(Cause::REQUEST_ACCEPTED);
        } else {
            resp.cause = Some(Cause::REQUEST_PARTIALLY_ACCEPTED);
            for (id, cause) in failed {
                let mut f = PfdPartialFailureInformation::new();
                f.application_id = id;
                f.failure_cause = Some(cause);
                resp.pfd_partial_failure_information.push(f);
            }
        }
        let m = Message::node(header.seq, Body::PfdManagementResponse(resp));
        self.send(from, &m);
        self.event(Event::PfdsUpdated {
            peer,
            applications: changed,
        });
    }

    fn on_release_request(
        &mut self,
        from: SocketAddr,
        header: Header,
        _r: &AssociationReleaseRequest,
        idx: usize,
    ) {
        // the UP function always accepts (clause 6.2.8.3)
        let m = Message::node(
            header.seq,
            Body::AssociationReleaseResponse(AssociationReleaseResponse::new(
                self.cfg.node_id.clone(),
                Cause::REQUEST_ACCEPTED,
            )),
        );
        self.send(from, &m);
        self.remove_assoc(idx, DownReason::ReleasedByPeer);
    }

    fn on_response(&mut self, now: Instant, from: SocketAddr, d: Delivered) {
        let seq = d.message.header.seq;
        let Some(i) = self.pending_for(from, seq, d.message.message_type()) else {
            self.event(Event::Discarded {
                from,
                why: Dropped::UnexpectedResponse(d.message.message_type()),
            });
            return;
        };
        let p = self.pending.remove(i);
        if let Body::VersionNotSupportedResponse(_) = d.message.body {
            if p.kind == RequestKind::AssociationSetup {
                self.event(Event::AssociationSetupFailed {
                    peer: p.to,
                    reason: SetupFailure::VersionNotSupported,
                });
            } else {
                self.event(Event::RequestFailed {
                    seq: p.seq,
                    peer: p.to,
                    kind: p.kind,
                    failure: Failure::VersionNotSupported,
                });
            }
            return;
        }
        let cause = d.message.cause();
        let accepted = cause.is_some_and(|c| c.is_acceptance());
        match (&d.message.body, p.kind) {
            (Body::AssociationSetupResponse(r), RequestKind::AssociationSetup) => {
                if !accepted {
                    self.event(Event::AssociationSetupFailed {
                        peer: p.to,
                        reason: SetupFailure::Rejected(r.cause),
                    });
                    return;
                }
                let features = PeerFeatures {
                    up: r.up_function_features.clone(),
                    cp: r.cp_function_features.clone(),
                };
                // clause 6.2.6.2.2 for the UP side applies to the peer: it overwrote an association of the same Node ID; for us there is
                // nothing to retain, a new association starts
                let Some(replaced) =
                    self.establish(now, p.to, r.node_id.clone(), features.clone(), true)
                else {
                    // several setups were under way and the limit was reached by the others
                    self.event(Event::AssociationSetupFailed {
                        peer: p.to,
                        reason: SetupFailure::LimitReached,
                    });
                    return;
                };
                self.set_smf_set(
                    p.to.ip(),
                    r.smf_set_id.as_ref(),
                    &r.alternative_smf_ip_address,
                );
                if let Some(i) = self.assoc_idx(p.to.ip()) {
                    let a = &mut self.assocs[i].info;
                    a.setup = Some(SetupMessage::Response(Box::new(r.clone())));
                    a.capabilities = UpfCapabilities {
                        upf_instance_id: r.upf_instance_id,
                        ue_ip_address_pools: r.ue_ip_address_pool_information.clone(),
                        n6_delay_measurement_protocols: r.n6_delay_measurement_protocols.clone(),
                        operator_capabilities: r.operator_configurable_upf_capability.clone(),
                        packet_inspection: r.packet_inspection_functionality.clone(),
                    };
                }
                let retained = r
                    .pfcpasrsp_flags
                    .as_ref()
                    .is_some_and(|f| f.contains(PfcpAsRspFlags::PSREI));
                self.event(Event::AssociationUp {
                    peer: p.to,
                    node_id: r.node_id.clone(),
                    features,
                    we_initiated: true,
                    replaced_existing: replaced,
                    session_retention_requested: retained,
                });
            }
            (_, RequestKind::AssociationRelease) => {
                if accepted && let Some(i) = self.assoc_idx(p.ip) {
                    self.remove_assoc(i, DownReason::ReleasedByUs);
                }
                self.event(Event::Response {
                    peer: p.to,
                    kind: p.kind,
                    message: Box::new(d.message),
                });
            }
            (Body::AssociationUpdateResponse(r), RequestKind::AssociationUpdate) => {
                if accepted && let Some(i) = self.assoc_idx(p.ip) {
                    self.take_ue_ip_usage(now, i, &r.ue_ip_address_usage_information);
                    self.assocs[i].info.capabilities.replace_with(
                        &[],
                        &r.n6_delay_measurement_protocols,
                        &r.operator_configurable_upf_capability,
                        &r.packet_inspection_functionality,
                    );
                }
                self.event(Event::Response {
                    peer: p.to,
                    kind: p.kind,
                    message: Box::new(d.message),
                });
            }
            _ => self.event(Event::Response {
                peer: p.to,
                kind: p.kind,
                message: Box::new(d.message),
            }),
        }
    }

    // ---- time ----

    fn send_heartbeat(&mut self, now: Instant, idx: usize) {
        let seq = self.next_seq();
        let to = self.assocs[idx].info.peer;
        let m = Message::node(
            seq,
            Body::HeartbeatRequest(HeartbeatRequest::new(self.rts())),
        );
        // a Heartbeat Request is a request like the others: T1/N1 apply, and it counts as missed when they run out
        match self.queue_request(now, to, RequestKind::Heartbeat, &m) {
            Ok(data) => self.out.push_back(Output::Send { to, data }),
            Err(e) => self.event(Event::SendFailed {
                to,
                error: e.to_string(),
            }),
        }
    }

    /// Time has passed: send due Heartbeat Requests, retransmit the requests whose T1 ran out, give up on those that used up N1,
    /// end overloads whose period of validity is over.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = Some(now);
        self.prune_cache(now);
        let mut i = 0;
        while i < self.assocs.len() {
            if let Some((_, why)) = self.assocs[i]
                .release_deadline
                .clone()
                .filter(|(d, _)| now >= *d)
            {
                self.remove_assoc(i, why);
                continue;
            }
            let expired: Vec<UeIpUsage> = {
                let a = &mut self.assocs[i];
                let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut a.ue_ip_usage)
                    .into_iter()
                    .partition(|u| now >= u.valid_until);
                a.ue_ip_usage = kept;
                gone
            };
            for usage in expired {
                let peer = self.assocs[i].info.peer;
                self.event(Event::UeIpUsageExpired { peer, usage });
            }
            if self.assocs[i].load.expire(now) {
                let peer = self.assocs[i].info.peer;
                self.event(Event::OverloadEnded {
                    peer,
                    expired: true,
                });
            }
            let ip = self.assocs[i].info.peer.ip();
            if !self.heartbeat_pending(ip) && now >= self.assocs[i].next_hb {
                self.assocs[i].next_hb = after(now, self.cfg.heartbeat.interval);
                self.send_heartbeat(now, i);
            }
            i += 1;
        }
        // retransmissions (clause 6.4): the same octets, every T1, at most N1 times; then the transfer is unsuccessful
        let mut given_up = Vec::new();
        let mut k = 0;
        while k < self.pending.len() {
            let p = &mut self.pending[k];
            if now < p.next_retry {
                k += 1;
            } else if p.retries < self.cfg.n1 {
                p.retries += 1;
                p.next_retry = after(now, self.cfg.t1);
                let (to, data) = (p.to, p.wire.clone());
                self.out.push_back(Output::Send { to, data });
                k += 1;
            } else {
                given_up.push(self.pending.remove(k));
            }
        }
        for p in given_up {
            self.give_up(now, p);
        }
    }

    /// A request used up its retransmissions.
    fn give_up(&mut self, now: Instant, p: Pending) {
        match p.kind {
            RequestKind::Heartbeat => {
                let Some(i) = self.assoc_idx(p.ip) else {
                    return;
                };
                self.assocs[i].missed += 1;
                if self.assocs[i].missed >= self.cfg.heartbeat.miss_limit {
                    let peer = self.assocs[i].info.peer;
                    self.event(Event::PathFailure { peer });
                    self.remove_assoc(i, DownReason::PathFailure);
                } else {
                    self.send_heartbeat(now, i);
                }
            }
            RequestKind::AssociationSetup => self.event(Event::AssociationSetupFailed {
                peer: p.to,
                reason: SetupFailure::TimedOut,
            }),
            kind => self.event(Event::RequestFailed {
                seq: p.seq,
                peer: p.to,
                kind,
                failure: Failure::TimedOut,
            }),
        }
    }
}

/// How a session related request is sent ([`Node::send_session_request`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendOptions {
    /// The relative message priority for the header (clause 7.2.2.4.1, 0 highest, 15 lowest); `None`: the MP flag is not set. Whether
    /// to use it is operator policy (clause 6.2.4.5.2).
    pub priority: Option<Priority>,
    /// How important the request is if the peer asks for a traffic reduction (clause 6.2.4.5.1).
    pub class: Class,
}

/// A session related request to send ([`Node::send_session_request`], [`Node::send_session_requests`]).
#[derive(Debug, Clone)]
pub struct SessionRequest {
    /// The SEID the peer chose for the session, or 0 if it has none yet (a Session Establishment Request always has 0, clause
    /// 7.2.2.4.2).
    pub seid: Seid,
    pub body: Body,
    pub options: SendOptions,
}

impl SessionRequest {
    pub fn new(seid: Seid, body: Body) -> Self {
        SessionRequest {
            seid,
            body,
            options: SendOptions::default(),
        }
    }

    /// Set the message priority of the header.
    pub fn priority(mut self, p: Priority) -> Self {
        self.options.priority = Some(p);
        self
    }

    /// Set the class for message throttling.
    pub fn class(mut self, c: Class) -> Self {
        self.options.class = c;
        self
    }
}

impl Node {
    // ---- session requests, bundling ----

    /// Send a session related request to an associated peer (a CP function sends Session Establishment, Modification and Deletion
    /// Requests, a UP function Session Report Requests). The request is queued like the others: it is retransmitted every T1, at
    /// most N1 times, and ends as [`Event::Response`] (with [`RequestKind::Session`]) or [`Event::RequestFailed`].
    ///
    /// A CP function **throttles** the request if the peer asked for a traffic reduction (Overload Control, clause 6.2.4.4): the
    /// request is not sent and [`NodeError::Throttled`] says so. A UP function includes its Load/Overload Control Information.
    pub fn send_session_request(
        &mut self,
        now: Instant,
        peer: IpAddr,
        req: SessionRequest,
    ) -> Result<SeqNo, NodeError> {
        let idx = self.established(peer)?;
        let (seq, _, wire) = self.prepare_session(now, idx, req)?;
        let to = self.assocs[idx].info.peer;
        self.out.push_back(Output::Send { to, data: wire });
        Ok(seq)
    }

    /// Send several session related requests to one peer. If both sides announced the BUNDL feature they travel bundled in as few UDP
    /// payloads as [`Config::max_bundle_len`] allows (clause 6.5), otherwise one by one. Each request has its own sequence number and
    /// outcome and is retransmitted on its own. The results are in the order of `reqs`.
    pub fn send_session_requests(
        &mut self,
        now: Instant,
        peer: IpAddr,
        reqs: Vec<SessionRequest>,
    ) -> Result<Vec<Result<SeqNo, NodeError>>, NodeError> {
        let idx = self.established(peer)?;
        let to = self.assocs[idx].info.peer;
        let mut results = Vec::with_capacity(reqs.len());
        let mut accepted: Vec<(Message, Vec<u8>)> = Vec::new();
        for req in reqs {
            match self.prepare_session(now, idx, req) {
                Ok((seq, msg, wire)) => {
                    results.push(Ok(seq));
                    accepted.push((msg, wire));
                }
                Err(e) => results.push(Err(e)),
            }
        }
        if !self.bundling_enabled(peer) {
            for (_, data) in accepted {
                self.out.push_back(Output::Send { to, data });
            }
            return Ok(results);
        }
        let mut group: Vec<(Message, Vec<u8>)> = Vec::new();
        let mut len = 0;
        for item in accepted {
            if !group.is_empty() && len + item.1.len() > self.cfg.max_bundle_len {
                self.send_group(to, std::mem::take(&mut group));
                len = 0;
            }
            len += item.1.len();
            group.push(item);
        }
        self.send_group(to, group);
        Ok(results)
    }

    fn send_group(&mut self, to: SocketAddr, group: Vec<(Message, Vec<u8>)>) {
        let bundle = match group.as_slice() {
            [] => return,
            [(_, one)] => Some(one.clone()),
            many => {
                let msgs: Vec<Message> = many.iter().map(|(m, _)| m.clone()).collect();
                encode_bundle(&msgs).ok()
            }
        };
        match bundle {
            Some(data) => self.out.push_back(Output::Send { to, data }),
            // cannot happen for messages that encoded alone; fall back to separate payloads
            None => {
                for (_, data) in group {
                    self.out.push_back(Output::Send { to, data });
                }
            }
        }
    }

    /// May session related messages to `peer` be bundled: both sides announced the BUNDL feature (clause 6.5).
    pub fn bundling_enabled(&self, peer: IpAddr) -> bool {
        let Some(i) = self.assoc_idx(peer) else {
            return false;
        };
        let f = &self.assocs[i].info.features;
        match self.cfg.role {
            Role::ControlPlane => {
                self.cfg.cp_features.contains(CpFunctionFeatures::BUNDL)
                    && f.up
                        .as_ref()
                        .is_some_and(|u| u.contains(UpFunctionFeatures::BUNDL))
            }
            Role::UserPlane => {
                self.cfg.up_features.contains(UpFunctionFeatures::BUNDL)
                    && f.cp
                        .as_ref()
                        .is_some_and(|c| c.contains(CpFunctionFeatures::BUNDL))
            }
        }
    }

    /// Check, throttle, number and queue one session request; the caller sends the returned octets.
    fn prepare_session(
        &mut self,
        now: Instant,
        idx: usize,
        req: SessionRequest,
    ) -> Result<(SeqNo, Message, Vec<u8>), NodeError> {
        let SessionRequest {
            seid,
            mut body,
            options,
        } = req;
        let t = body.message_type();
        if !(is_session_related(t) && is_request(t)) {
            return Err(NodeError::NotASessionRequest(t));
        }
        let allowed = match self.cfg.role {
            Role::ControlPlane => matches!(t, 50 | 52 | 54),
            Role::UserPlane => t == 56,
        };
        if !allowed {
            return Err(NodeError::WrongRole(self.cfg.role));
        }
        let to = self.assocs[idx].info.peer;
        if self.cfg.role == Role::ControlPlane {
            if t == 50 && self.assocs[idx].peer_shutting_down {
                return Err(NodeError::PeerShuttingDown(to.ip()));
            }
            let load = &mut self.assocs[idx].load;
            let reduction = load.reduction(now);
            if !load.admit(now, options.class) {
                return Err(NodeError::Throttled {
                    peer: to.ip(),
                    reduction,
                });
            }
        }
        self.attach_load_information(to.ip(), &mut body);
        // a CP function may include its Recovery Time Stamp in the Session Establishment Request (clause 6.3.2.2, TS 23.007 clause 19A):
        // the UP function can tell from it that the CP function restarted. The IE is not defined on N4mb.
        if let Body::SessionEstablishmentRequest(r) = &mut body
            && r.recovery_time_stamp.is_none()
            && self.cfg.interface != Interface::N4mb
        {
            r.recovery_time_stamp = Some(RecoveryTimeStamp(self.cfg.recovery_time_stamp));
        }
        let seq = self.next_seq();
        let mut msg = Message::session(seid, seq, body);
        msg.header.priority = options.priority;
        let wire = self.queue_request(now, to, RequestKind::Session(t), &msg)?;
        Ok((seq, msg, wire))
    }

    // ---- load and overload control ----

    /// UP function: report the current load, 0 to 100 percent (clause 6.2.3). It is advertised to the CP functions from the next
    /// message that can carry it. A change smaller than [`Config::load_min_step`] is not advertised (returns false).
    pub fn set_load(&mut self, metric: u8) -> bool {
        self.advertiser.set_load(metric)
    }

    /// UP function: ask the CP functions to reduce their requests by `reduction` percent for `validity` (clause 6.2.4); call it
    /// again before `validity` runs out to extend. See [`LoadAdvertiser::set_overload`].
    pub fn set_overload(&mut self, reduction: u8, validity: Duration, node_scope: bool) {
        self.advertiser
            .set_overload(reduction, validity, node_scope);
    }

    /// UP function: the overload is over (advertises a reduction of 0).
    pub fn clear_overload(&mut self) {
        self.advertiser.clear_overload();
    }

    /// What this node advertises.
    pub fn advertised(&self) -> &LoadAdvertiser {
        &self.advertiser
    }

    /// What the UP function `peer` said about its load, and the statistics of the throttle towards it (CP function).
    pub fn peer_load(&self, peer: IpAddr) -> Option<&PeerLoad> {
        self.assoc_idx(peer).map(|i| &self.assocs[i].load)
    }

    /// UP function: add the Load and Overload Control Information to a message that can carry it (Session Establishment, Modification
    /// and Deletion Responses and the Session Report Request), as [`Config::load_inclusion`] says. [`Node::send_session_request`]
    /// does this by itself; the application calls it for the responses it builds. Information that is already in the message is left.
    pub fn attach_load_information(&mut self, peer: IpAddr, body: &mut Body) {
        if self.cfg.role != Role::UserPlane {
            return;
        }
        let (lci, oci) = match body {
            Body::SessionEstablishmentResponse(r) => (
                &mut r.load_control_information,
                &mut r.overload_control_information,
            ),
            Body::SessionModificationResponse(r) => (
                &mut r.load_control_information,
                &mut r.overload_control_information,
            ),
            Body::SessionDeletionResponse(r) => (
                &mut r.load_control_information,
                &mut r.overload_control_information,
            ),
            Body::SessionReportRequest(r) => (
                &mut r.load_control_information,
                &mut r.overload_control_information,
            ),
            _ => return,
        };
        let Some(idx) = self.assoc_idx(peer) else {
            return;
        };
        let a = &mut self.assocs[idx];
        let every = self.cfg.load_inclusion == Inclusion::EveryMessage;
        if lci.is_none()
            && let Some(l) = self.advertiser.lci()
        {
            let seq = l.load_control_sequence_number.0;
            if every || a.sent_lci != Some(seq) {
                *lci = Some(l);
                a.sent_lci = Some(seq);
            }
        }
        if oci.is_none()
            && let Some(o) = self.advertiser.oci()
        {
            let seq = o.overload_control_sequence_number.0;
            if every || a.sent_oci != Some(seq) {
                *oci = Some(o);
                a.sent_oci = Some(seq);
            }
        }
    }

    /// CP function: take the Load/Overload Control Information of a message from a UP function.
    fn scan_load(&mut self, now: Instant, idx: usize, body: &Body) {
        let (lci, oci) = match body {
            Body::SessionEstablishmentResponse(r) => {
                (&r.load_control_information, &r.overload_control_information)
            }
            Body::SessionModificationResponse(r) => {
                (&r.load_control_information, &r.overload_control_information)
            }
            Body::SessionDeletionResponse(r) => {
                (&r.load_control_information, &r.overload_control_information)
            }
            Body::SessionReportRequest(r) => {
                (&r.load_control_information, &r.overload_control_information)
            }
            _ => return,
        };
        if self.cfg.role != Role::ControlPlane {
            return;
        }
        let peer = self.assocs[idx].info.peer;
        if let Some(l) = lci
            && self.assocs[idx].load.on_lci(l)
        {
            self.event(Event::LoadUpdated {
                peer,
                sequence: l.load_control_sequence_number.0,
                metric: l.load_metric.percent(),
            });
        }
        if let Some(o) = oci {
            match self.assocs[idx].load.on_oci(now, o) {
                OverloadChange::Applied(info) => self.event(Event::OverloadUpdated {
                    peer,
                    sequence: info.sequence,
                    reduction: info.reduction,
                    valid_for: info.valid_until.map(|t| t.saturating_duration_since(now)),
                    node_scope: info.node_scope,
                }),
                OverloadChange::Ended => self.event(Event::OverloadEnded {
                    peer,
                    expired: false,
                }),
                OverloadChange::Ignored | OverloadChange::Quiet => {}
            }
        }
    }
}

impl Node {
    /// Answer a session related request that [`Event::Session`] delivered with an `id`: `body` is the response (Session Establishment,
    /// Modification, Deletion or Report Response), `remote_seid` the SEID for its header (the peer's: the SEID of the CP function's
    /// F-SEID for an establishment, otherwise the one stored with the session; 0 if there is none, see [`crate::SessionIds`]).
    ///
    /// The response copies the sequence number and the message priority of the request (clause 6.2.4.5.2), carries the UP function's
    /// Load/Overload Control Information (see [`Node::attach_load_information`]), is checked against the tables of the node's
    /// interface and is kept to answer retransmissions of the request. If it is not valid the request stays open and the error says
    /// what is wrong. A Session Establishment or Modification Response with Cause "Request partially accepted" is refused with
    /// [`NodeError::FeatureNotSupported`] unless the CP function announced the PSUCC feature (clause 5.2.9).
    pub fn respond_session(
        &mut self,
        id: RequestId,
        remote_seid: Seid,
        mut body: Body,
    ) -> Result<(), NodeError> {
        let (from, header) = {
            let d = self
                .deferred
                .get(&id)
                .filter(|d| self.now.is_none_or(|n| n < d.expires))
                .ok_or(NodeError::UnknownRequest(id))?;
            (d.from, d.header)
        };
        let request_type = header.message_type;
        if !is_session_related(request_type) {
            return Err(NodeError::NotASessionRequest(request_type));
        }
        let got = body.message_type();
        if got != request_type + 1 {
            return Err(NodeError::WrongResponse {
                expected: request_type + 1,
                got,
            });
        }
        self.attach_load_information(from.ip(), &mut body);
        let mut msg = Message::session(remote_seid, header.seq, body);
        msg.header.priority = header.priority;
        // "Request partially accepted" answers a Session Establishment or Modification Request only if the CP function announced the PSUCC
        // feature (clauses 5.2.9, 6.3.2.3, 6.3.3.3, Table 8.2.1-1); without it the UP function rejects the request
        if matches!(request_type, 50 | 52)
            && msg.cause() == Some(Cause::REQUEST_PARTIALLY_ACCEPTED)
            && !self.assoc_idx(from.ip()).is_some_and(|i| {
                self.assocs[i]
                    .info
                    .features
                    .cp
                    .as_ref()
                    .is_some_and(|f| f.contains(CpFunctionFeatures::PSUCC))
            })
        {
            return Err(NodeError::FeatureNotSupported {
                peer: from.ip(),
                feature: "PSUCC",
            });
        }
        msg.encode_for(self.cfg.interface)
            .map_err(NodeError::Send)?;
        let d = self.deferred.remove(&id).expect("checked above");
        self.answering = Some(Answering {
            key: (d.from, header.seq.get(), request_type),
            fingerprint: d.fingerprint,
        });
        self.send(from, &msg);
        self.answering = None;
        Ok(())
    }
}
