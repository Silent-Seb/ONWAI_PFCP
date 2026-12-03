use core::time::Duration;
use std::net::SocketAddr;

use pfcp_msg::Interface;
use pfcp_msg::ie::{
    CpFunctionFeatures, NfInstanceId, NodeId, NtpTimestamp, OperatorConfigurableUpfCapability,
    PacketInspectionFunctionality, UpFunctionFeatures,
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
    /// Time between Heartbeat Requests to a peer.
    pub interval: Duration,
    /// How long a Heartbeat Request may stay unanswered before it counts as missed. (Step 10 replaces this by the T1/N1 retransmission
    /// of clause 6.4: a request that exhausted its retransmissions is one miss.)
    pub timeout: Duration,
    /// This many missed Heartbeat Requests in a row mean the path is down: the association is deleted.
    pub miss_limit: u32,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        HeartbeatConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            miss_limit: 3,
        }
    }
}

/// Everything a [`crate::Node`] needs to know about itself.
#[derive(Debug, Clone)]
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
    /// How long a request other than a Heartbeat Request may stay unanswered before the procedure fails. (Replaced by T1/N1 in step 10.)
    pub response_timeout: Duration,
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
            response_timeout: Duration::from_secs(5),
            pfcp_port: pfcp_msg::wire::PFCP_PORT,
            accept_up_initiated_setup: true,
            uupsi: false,
            upf_instance_id: None,
            packet_inspection: None,
            operator_capabilities: Vec::new(),
        }
    }

    /// The address to send requests to for a peer at `ip` when no port is given.
    pub fn default_peer(&self, ip: std::net::IpAddr) -> SocketAddr {
        SocketAddr::new(ip, self.pfcp_port)
    }
}
