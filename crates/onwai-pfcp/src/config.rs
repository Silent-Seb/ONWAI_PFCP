use core::time::Duration;
use std::net::SocketAddr;
use std::time::Instant;

use pfcp_msg::Interface;
use pfcp_msg::ie::{
    AlternativeSmfIpAddress, CpFunctionFeatures, NfInstanceId, NodeId, NtpTimestamp,
    OperatorConfigurableUpfCapability, PacketInspectionFunctionality, SmfSetId, UpFunctionFeatures,
};

/// Which side of the CP/UP split a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// SMF, SGW-C, PGW-C, TDF-C.
    ControlPlane,
    /// UPF, SGW-U, PGW-U, TDF-U.
    UserPlane,
}

impl Role {
    pub fn peer(self) -> Role {
        match self {
            Role::ControlPlane => Role::UserPlane,
            Role::UserPlane => Role::ControlPlane,
        }
    }
}

/// How the node probes the liveness of its peers (clauses 6.2.2 and 5.8.2, TS 23.007 clause 20). The specification leaves the numbers to
/// the implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatConfig {
    /// Time between Heartbeat Requests to a peer. Values below 1 ms are raised to 1 ms.
    pub interval: Duration,
    /// This many Heartbeat Requests in a row that got no response, each after its T1/N1 retransmissions ([`Config::t1`],
    /// [`Config::n1`], clause 6.4), mean the path is down: the association is deleted.
    pub miss_limit: u32,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        HeartbeatConfig {
            interval: Duration::from_secs(30),
            miss_limit: 1,
        }
    }
}

/// Everything a [`crate::Node`] needs to know about itself.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    pub role: Role,
    /// The reference point the node's peers are on (validation of what arrives and what is sent). A node that serves several keeps one
    /// [`crate::Node`] per interface.
    pub interface: Interface,
    /// Our Node ID, used in every node related message after the association is set up (clause 5.8.1).
    pub node_id: NodeId,
    /// When this PFCP entity started (the Recovery Time Stamp, TS 23.007 clause 19A). It must be larger after a restart.
    pub recovery_time_stamp: NtpTimestamp,
    /// The features we support, sent in the Association procedures: a CP function sends `cp_features`, a UP function `up_features`.
    pub cp_features: CpFunctionFeatures,
    pub up_features: UpFunctionFeatures,
    pub heartbeat: HeartbeatConfig,
    /// T1 of clause 6.4: how long to wait for the response to a request before retransmitting it. Implementation specific in the
    /// specification; the default is 3 s, as for the GTP control plane. A value below 1 ms is raised to 1 ms by [`crate::Node::new`]
    /// (a T1 of zero would send every retransmission at once).
    pub t1: Duration,
    /// N1 of clause 6.4: how many times a request is retransmitted before the transfer is reported as unsuccessful ("if the total
    /// number of retry attempts is less than N1 times"). The request is thus sent at most `1 + n1` times and the failure is reported
    /// `(1 + n1) × t1` after the first transmission. Default 3.
    pub n1: u32,
    /// How long the response to a request is kept to answer retransmissions of that request again instead of processing them twice
    /// (clause 6.4). Set it above `(1 + n1) × t1` of the peers; the node never keeps a response for less than its own `(1 + n1) × t1`, whatever
    /// is set here. It is also how long the application has to answer a request that an
    /// event delivered with an id ([`crate::Node::respond`], [`crate::Node::respond_session`]): after that the request is forgotten, so a
    /// request nobody answers does not stay in memory. Default 30 s.
    pub response_cache_ttl: Duration,
    /// UP function: after sending an Association Update Request with the URSS flag (all non-zero usage reports sent, clause 6.2.7.3.1)
    /// and no Graceful Release Period, release the association by itself if no Association Release Request has come within this time
    /// ([`crate::DownReason::UrssTimerExpired`]). The specification calls the timer configurable and leaves its value open; `None`
    /// (the default) never releases by itself.
    pub urss_release_timer: Option<Duration>,
    /// The most associations the node keeps at the same time. An Association Setup Request from a peer that would be one more is
    /// answered with Cause 75 "No resources available" (and reported as [`crate::Event::AssociationRefused`]); our own setup towards
    /// one more peer fails with [`crate::NodeError::AssociationLimit`]. A peer that already has an association (same IP address or
    /// Node ID) replaces it and is never refused. PFCP has no authentication of its own, so without a cap any source address that
    /// sends a valid Association Setup Request would get an entry. Default 1024 (ours; set it to what your deployment has, with room
    /// for growth); `usize::MAX` means no cap.
    pub max_associations: usize,
    /// The most responses the node keeps to answer retransmissions ([`Config::response_cache_ttl`]). When the cache is full the entry
    /// that was kept longest is dropped to make room: a retransmission of the request it answered is then processed again, as if it
    /// were new. Default 10 000 (ours; one entry is a response of a few hundred octets); `usize::MAX` means no cap.
    pub max_cached_responses: usize,
    /// A response is matched to its request by the peer's IP address **and UDP port** as well as the sequence number (clause 6.4); the
    /// response has to come from the port the request was sent to (clause 4.2.3). Set it to `false` for a peer that answers from another
    /// port (a violation of clause 4.2.3): only the IP address is compared then. Default `true`.
    pub match_response_port: bool,
    /// How many requests may wait for the application's answer at once (node report, session set and session related requests that an
    /// event delivered with a [`crate::RequestId`]). One more is answered with Cause 75 and reported as
    /// [`crate::Dropped::Busy`]. Default 10 000 (ours); `usize::MAX` means no cap.
    pub max_deferred_requests: usize,
    /// How many Application Identifiers a UP function stores PFDs for. A PFD Management Request that would exceed it is answered with
    /// Cause 75 and changes nothing. Default 10 000 (ours); `usize::MAX` means no cap.
    pub max_pfd_applications: usize,
    /// The largest UDP payload of bundled messages (clause 6.5); bundles are split to fit. Default 1400 octets.
    pub max_bundle_len: usize,
    /// How a UP function includes its Load/Overload Control Information (clauses 6.2.3.3.3 and 6.2.4.3.3).
    pub load_inclusion: crate::Inclusion,
    /// A UP function advertises a new load metric only if it moved by at least this many percentage points (clause 6.2.3.3.2.2: 5 or
    /// more is reasonable). Default 5.
    pub load_min_step: u8,
    /// The port to send requests to unless told otherwise: 8805 (clause 4.2.2).
    pub pfcp_port: u16,
    /// CP role: accept Association Setup Requests that a UP function initiates (clause 6.2.6.3; optional for a CP function).
    pub accept_up_initiated_setup: bool,
    /// UP role: the UPF is configured for IPUPS (flag UUPSI in the Association Setup messages).
    pub uupsi: bool,
    /// UP role: optional information for the Association Setup Request and Response.
    pub upf_instance_id: Option<NfInstanceId>,
    pub packet_inspection: Option<PacketInspectionFunctionality>,
    pub operator_capabilities: Vec<OperatorConfigurableUpfCapability>,
    /// CP role on N4 / N4mb: the SMF set this SMF belongs to, sent in the Association Setup Request and Response (clause 5.22.3: the SMF
    /// Set ID IE with the MPAS feature, which you announce in `cp_features`). `None`: not sent.
    pub smf_set_id: Option<SmfSetId>,
    /// CP role on N4 / N4mb: the addresses of the other SMFs, or of other PFCP entities of this SMF, that a UP function may use
    /// (clauses 5.22.2, 5.22.3), sent in the Association Setup Request and Response.
    pub alternative_smf_ips: Vec<AlternativeSmfIpAddress>,
}

impl Config {
    /// A configuration with the defaults: no features, the standard port, 30 s heartbeats.
    pub fn new(
        role: Role,
        interface: Interface,
        node_id: NodeId,
        recovery_time_stamp: NtpTimestamp,
    ) -> Self {
        Config {
            role,
            interface,
            node_id,
            recovery_time_stamp,
            cp_features: CpFunctionFeatures::new(),
            up_features: UpFunctionFeatures::new(),
            heartbeat: HeartbeatConfig::default(),
            t1: Duration::from_secs(3),
            n1: 3,
            response_cache_ttl: Duration::from_secs(30),
            urss_release_timer: None,
            max_associations: 1024,
            max_cached_responses: 10_000,
            match_response_port: true,
            max_deferred_requests: 10_000,
            max_pfd_applications: 10_000,
            max_bundle_len: 1400,
            load_inclusion: crate::Inclusion::default(),
            load_min_step: 5,
            pfcp_port: pfcp_msg::wire::PFCP_PORT,
            accept_up_initiated_setup: true,
            uupsi: false,
            upf_instance_id: None,
            packet_inspection: None,
            operator_capabilities: Vec::new(),
            smf_set_id: None,
            alternative_smf_ips: Vec::new(),
        }
    }

    /// The address to send requests to for a peer at `ip` when no port is given.
    pub fn default_peer(&self, ip: std::net::IpAddr) -> SocketAddr {
        SocketAddr::new(ip, self.pfcp_port)
    }
}

/// `now + d` for any `d`: a duration that does not fit (`Duration::MAX` as "never") gives a time far in the future instead of the panic
/// of `Instant`'s `+`.
pub(crate) fn after(now: Instant, d: Duration) -> Instant {
    now.checked_add(d)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 24 * 3600)))
        .unwrap_or(now)
}
