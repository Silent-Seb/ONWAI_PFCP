use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use pfcp_msg::ie::{
    Cause, CpFunctionFeatures, Ie, NodeId, NtpTimestamp, OffendingIe, PfcpAsReqFlags,
    PfcpAsRspFlags, PfcpAssociationReleaseRequest, RecoveryTimeStamp, TimerState,
    UpFunctionFeatures,
};
use pfcp_msg::wire::{Header, Seid, SeqNo};
use pfcp_msg::{
    ApplicationIdPfds, AssociationReleaseRequest, AssociationReleaseResponse,
    AssociationSetupRequest, AssociationSetupResponse, AssociationUpdateRequest,
    AssociationUpdateResponse, BadRequest, Body, Delivered, Discard, Finding, HeartbeatRequest,
    HeartbeatResponse, Message, NodeReportRequest, NodeReportResponse, PfcpSessionChangeInfo,
    PfdManagementRequest, PfdManagementResponse, Received, SendError, SessionDeletionResponse,
    SessionEstablishmentResponse, SessionModificationResponse, SessionReportResponse,
    SessionSetDeletionRequest, SessionSetDeletionResponse, SessionSetModificationRequest,
    SessionSetModificationResponse, is_request, is_session_related, receive,
};

use crate::{Config, PfdStore, Role};

/// Names a request that waits for the application's answer ([`Node::respond`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// A request this node sent and waits for the answer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestKind {
    Heartbeat,
    AssociationSetup,
    AssociationUpdate,
    AssociationRelease,
    NodeReport,
    PfdManagement,
    SessionSetDeletion,
    SessionSetModification,
}

/// The features a peer announced in the Association procedures (clauses 8.2.25 and 8.2.58): a UP function sends the first, a CP function
/// the second.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerFeatures {
    pub up: Option<UpFunctionFeatures>,
    pub cp: Option<CpFunctionFeatures>,
}

/// What the node knows about an established association.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupFailure {
    /// The peer answered with a rejecting Cause.
    Rejected(Cause),
    TimedOut,
    /// The peer answered with a Version Not Supported Response.
    VersionNotSupported,
    /// The peer's answer could not be used (Cause: what we would have answered).
    Unusable(Cause),
}

/// Why a request we sent did not get a usable answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    TimedOut,
    VersionNotSupported,
    /// The response was unusable (clauses 7.6.3, 7.6.6, 7.6.7); `Cause` is what its defect amounts to.
    Unusable(Cause),
}

/// Something the application should know or do.
#[derive(Debug, Clone, PartialEq)]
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
    /// We sent an Association Setup Request and it did not lead to an association.
    AssociationSetupFailed {
        peer: SocketAddr,
        reason: SetupFailure,
    },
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
    /// A session related message from an associated peer. Requests carry an `id`; the session procedures answer them (step 11).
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
}

/// Why a message was dropped ([`Event::Discarded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    Message(Discard),
    /// A message type that this role does not receive (clause 7.6.5).
    Direction(u8),
    /// A response without a matching request (clause 7.6.5): late, duplicated or unsolicited.
    UnexpectedResponse(u8),
    /// A Heartbeat with a Recovery Time Stamp older than the stored one (TS 23.007 clause 19A).
    StaleRecoveryTimeStamp,
    /// A node related message other than Heartbeat and Association Setup from a peer with no association: answered with Cause 72.
    NoAssociation(u8),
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
pub enum NodeError {
    /// No association with that peer (and the call needs one).
    NoAssociation(IpAddr),
    /// A request of that kind to that peer is already waiting for its answer.
    AlreadyPending(RequestKind),
    /// The role of this node may not send that message (clause 6.2).
    WrongRole(Role),
    /// [`Node::respond`] with an id that is not waiting (answered already, or never issued).
    UnknownRequest(RequestId),
    /// The message is invalid for the interface or could not be encoded.
    Send(SendError),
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
            NodeError::Send(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for NodeError {}

struct Assoc {
    info: AssociationInfo,
    aliases: Vec<IpAddr>,
    next_hb: Instant,
    hb: Option<(SeqNo, Instant)>,
    missed: u32,
    release_deadline: Option<Instant>,
}

struct Pending {
    ip: IpAddr,
    to: SocketAddr,
    seq: SeqNo,
    kind: RequestKind,
    deadline: Instant,
    /// The request as sent (kept for the retransmission of step 10).
    #[allow(dead_code)]
    wire: Vec<u8>,
}

struct Deferred {
    from: SocketAddr,
    header: Header,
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

fn timer_duration(t: pfcp_msg::ie::TimerValue) -> Option<Duration> {
    match t.state() {
        TimerState::Running(d) => Some(d),
        _ => None,
    }
}

impl Node {
    pub fn new(cfg: Config) -> Node {
        Node {
            cfg,
            assocs: Vec::new(),
            pending: Vec::new(),
            deferred: BTreeMap::new(),
            next_id: 1,
            seq: 0,
            out: VecDeque::new(),
            pfds: PfdStore::default(),
        }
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
            min(a.hb.map_or(a.next_hb, |(_, d)| d));
            if let Some(d) = a.release_deadline {
                min(d);
            }
        }
        for p in &self.pending {
            min(p.deadline);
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
        self.assocs
            .iter()
            .position(|a| a.info.peer.ip() == ip || a.aliases.contains(&ip))
    }

    fn send(&mut self, to: SocketAddr, msg: &Message) {
        match msg.encode() {
            Ok(data) => self.out.push_back(Output::Send { to, data }),
            Err(e) => self.event(Event::SendFailed {
                to,
                error: e.to_string(),
            }),
        }
    }

    fn send_request(
        &mut self,
        now: Instant,
        to: SocketAddr,
        kind: RequestKind,
        body: Body,
    ) -> Result<SeqNo, NodeError> {
        let ip = to.ip();
        if self.pending.iter().any(|p| p.ip == ip && p.kind == kind) {
            return Err(NodeError::AlreadyPending(kind));
        }
        let seq = self.next_seq();
        let msg = Message::node(seq, body);
        let wire = msg
            .encode_for(self.cfg.interface)
            .map_err(NodeError::Send)?;
        self.pending.push(Pending {
            ip,
            to,
            seq,
            kind,
            deadline: now + self.cfg.response_timeout,
            wire: wire.clone(),
        });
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
        let header = if is_session_related(rt) {
            Header::session(rt, Seid(0), request.seq)
        } else {
            Header::node(rt, request.seq)
        };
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
        self.pending.retain(|p| p.ip != ip);
        self.event(Event::AssociationDown {
            peer: a.info.peer,
            node_id: a.info.node_id,
            reason,
        });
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

    fn established(&self, ip: IpAddr) -> Result<usize, NodeError> {
        self.assoc_idx(ip).ok_or(NodeError::NoAssociation(ip))
    }

    /// Send an Association Update Request to an associated peer (clause 6.2.7). `build` receives the request with our Node ID filled in
    /// and our features, which it can change or extend (release request, graceful release period, flags, ...). A UP function that asks for
    /// its association to be released with a Graceful Release Period releases it by itself when the period passes.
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
        if let (Some(d), Role::UserPlane) = (grace, self.cfg.role) {
            self.assocs[idx].release_deadline = Some(now + d);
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
        self.reply_with(d.from, &d.header, cause, None);
        Ok(())
    }

    fn defer(&mut self, from: SocketAddr, header: Header) -> RequestId {
        let id = RequestId(self.next_id);
        self.next_id += 1;
        self.deferred.insert(id, Deferred { from, header });
        id
    }

    // ---- input ----

    /// A UDP payload arrived from `from`.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        for r in receive(data, self.cfg.interface) {
            match r {
                Received::Delivered(d) => self.on_delivered(now, from, *d),
                Received::BadRequest(b) => self.on_bad_request(from, b),
                Received::BadResponse(b) => {
                    let cause = b.cause;
                    self.fail_pending(from, b.header.seq, |kind| match kind {
                        RequestKind::AssociationSetup => (
                            Some(SetupFailure::Unusable(cause)),
                            Failure::Unusable(cause),
                        ),
                        _ => (None, Failure::Unusable(cause)),
                    });
                }
                Received::RejectedResponse(r) => self.on_rejected_response(from, r),
                Received::VersionNotSupported { seq, .. } => {
                    if let Some(seq) = seq {
                        let m = Message::version_not_supported(seq);
                        self.send(from, &m);
                    }
                }
                Received::Discarded(why) => self.event(Event::Discarded {
                    from,
                    why: Dropped::Message(why),
                }),
            }
        }
    }

    fn on_bad_request(&mut self, from: SocketAddr, b: BadRequest) {
        if !b.respond {
            self.event(Event::Discarded {
                from,
                why: Dropped::Message(Discard::TooShort),
            });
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
        f: impl Fn(RequestKind) -> (Option<SetupFailure>, Failure),
    ) {
        // a heartbeat response that cannot be used is a miss, which the timer counts
        let Some(i) = self
            .pending
            .iter()
            .position(|p| p.ip == from.ip() && p.seq == seq)
        else {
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
                peer: p.to,
                kind: p.kind,
                failure,
            }),
        }
    }

    fn on_rejected_response(&mut self, from: SocketAddr, r: pfcp_msg::RejectedResponse) {
        let Some(i) = self
            .pending
            .iter()
            .position(|p| p.ip == from.ip() && p.seq == r.header.seq)
        else {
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
                peer: p.to,
                kind: p.kind,
                failure: Failure::Unusable(r.cause),
            });
        }
    }

    fn on_delivered(&mut self, now: Instant, from: SocketAddr, d: Delivered) {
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
                        self.reply_with(
                            from,
                            &header,
                            Cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                            None,
                        );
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
                        let changed = self.pfds.apply(&r.application_id_pfds);
                        let mut resp = PfdManagementResponse::new();
                        resp.cause = Some(Cause::REQUEST_ACCEPTED);
                        let m = Message::node(header.seq, Body::PfdManagementResponse(resp));
                        self.send(from, &m);
                        self.event(Event::PfdsUpdated {
                            peer,
                            applications: changed,
                        });
                    }
                    Body::NodeReportRequest(r) => {
                        let id = self.defer(from, header);
                        self.event(Event::NodeReport {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    Body::SessionSetDeletionRequest(r) => {
                        let id = self.defer(from, header);
                        self.event(Event::SessionSetDeletion {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    Body::SessionSetModificationRequest(r) => {
                        let id = self.defer(from, header);
                        self.event(Event::SessionSetModification {
                            id,
                            peer,
                            request: Box::new(r.clone()),
                        });
                    }
                    _ if is_session_related(t) => {
                        let id = is_request(t).then(|| self.defer(from, header));
                        self.event(Event::Session {
                            id,
                            peer,
                            delivered: Box::new(d),
                        });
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

    /// Make `ip` an associated peer, replacing an association with the same IP address or Node ID. True if one was replaced.
    fn establish(
        &mut self,
        now: Instant,
        ip: IpAddr,
        port: u16,
        node_id: NodeId,
        features: PeerFeatures,
        we_initiated: bool,
    ) -> bool {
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
                peer: SocketAddr::new(ip, port),
                node_id,
                features,
                remote_recovery_time_stamp: None,
                we_initiated,
                established_at: now,
            },
            aliases,
            next_hb: now + self.cfg.heartbeat.interval,
            hb: None,
            missed: 0,
            release_deadline: None,
        });
        replaced
    }

    fn on_heartbeat_request(
        &mut self,
        now: Instant,
        from: SocketAddr,
        header: Header,
        r: &HeartbeatRequest,
    ) {
        let idx = self.assoc_idx(from.ip());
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
        let Some(i) = self
            .assoc_idx(from.ip())
            .filter(|&i| self.assocs[i].hb.is_some_and(|(s, _)| s == header.seq))
        else {
            self.event(Event::Discarded {
                from,
                why: Dropped::UnexpectedResponse(2),
            });
            return;
        };
        self.assocs[i].hb = None;
        self.assocs[i].missed = 0;
        self.assocs[i].next_hb = now + self.cfg.heartbeat.interval;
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
        let replaced = self.establish(
            now,
            from.ip(),
            self.cfg.pfcp_port,
            r.node_id.clone(),
            features.clone(),
            false,
        );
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
        if !flags.is_empty() {
            resp.pfcpasrsp_flags = Some(flags);
        }
        let m = Message::node(header.seq, Body::AssociationSetupResponse(resp));
        self.send(from, &m);
        self.event(Event::AssociationUp {
            peer: SocketAddr::new(from.ip(), self.cfg.pfcp_port),
            node_id: r.node_id.clone(),
            features,
            we_initiated: false,
            replaced_existing: replaced,
            session_retention_requested: retention,
        });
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
        if r.up_function_features.is_some() {
            a.info.features.up = r.up_function_features.clone();
        }
        if r.cp_function_features.is_some() {
            a.info.features.cp = r.cp_function_features.clone();
        }
        let peer = a.info.peer;
        // the peer asked for the association to end within a grace period: a CP function should release before it runs out; nothing
        // is forced here, the application decides (Event::AssociationUpdated carries the request)
        let _ = now;
        let m = Message::node(
            header.seq,
            Body::AssociationUpdateResponse(AssociationUpdateResponse::new(
                self.cfg.node_id.clone(),
                Cause::REQUEST_ACCEPTED,
            )),
        );
        self.send(from, &m);
        self.event(Event::AssociationUpdated {
            peer,
            request: Box::new(r.clone()),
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
        let Some(i) = self
            .pending
            .iter()
            .position(|p| p.ip == from.ip() && p.seq == seq)
        else {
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
                let replaced = self.establish(
                    now,
                    p.to.ip(),
                    p.to.port(),
                    r.node_id.clone(),
                    features.clone(),
                    true,
                );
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
        self.assocs[idx].hb = Some((seq, now + self.cfg.heartbeat.timeout));
        self.send(to, &m);
    }

    /// Time has passed: send due Heartbeat Requests, count the missed ones, expire requests that got no answer.
    pub fn handle_timeout(&mut self, now: Instant) {
        let limit = self.cfg.heartbeat.miss_limit;
        let mut i = 0;
        while i < self.assocs.len() {
            if self.assocs[i].release_deadline.is_some_and(|d| now >= d) {
                self.remove_assoc(i, DownReason::GracefulReleaseExpired);
                continue;
            }
            match self.assocs[i].hb {
                Some((_, deadline)) if now >= deadline => {
                    self.assocs[i].hb = None;
                    self.assocs[i].missed += 1;
                    if self.assocs[i].missed >= limit {
                        let peer = self.assocs[i].info.peer;
                        self.event(Event::PathFailure { peer });
                        self.remove_assoc(i, DownReason::PathFailure);
                        continue;
                    }
                    self.send_heartbeat(now, i);
                }
                None if now >= self.assocs[i].next_hb => {
                    self.assocs[i].next_hb = now + self.cfg.heartbeat.interval;
                    self.send_heartbeat(now, i);
                }
                _ => {}
            }
            i += 1;
        }
        let mut k = 0;
        while k < self.pending.len() {
            if now >= self.pending[k].deadline {
                let p = self.pending.remove(k);
                if p.kind == RequestKind::AssociationSetup {
                    self.event(Event::AssociationSetupFailed {
                        peer: p.to,
                        reason: SetupFailure::TimedOut,
                    });
                } else {
                    self.event(Event::RequestFailed {
                        peer: p.to,
                        kind: p.kind,
                        failure: Failure::TimedOut,
                    });
                }
            } else {
                k += 1;
            }
        }
    }
}
