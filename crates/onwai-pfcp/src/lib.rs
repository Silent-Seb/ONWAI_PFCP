//! PFCP node procedures of 3GPP TS 29.244 clause 6.2 as a **sans-IO state machine**: a [`Node`] takes datagrams and the current time and
//! produces datagrams to send and [`Event`]s. It owns no socket and reads no clock, so every procedure and timer is testable with a
//! simulated clock; `onwai-pfcp-udp` (step 12) drives it with tokio.
//!
//! What it does (step 9):
//! * **Heartbeat** (6.2.2): answers every Heartbeat Request, even from unknown peers; probes every associated peer; counts missed
//!   responses; declares a path failure after a configurable number of misses.
//! * **Restart detection** (TS 23.007 clause 19A): compares the Recovery Time Stamp of Heartbeat messages with the one stored for the
//!   peer: larger means the peer restarted ([`Event::PeerRestarted`], the association is deleted), smaller means a stale message
//!   (discarded). The Recovery Time Stamp of Association Setup messages is ignored, as that clause says.
//! * **Association Setup** (6.2.6), initiated by either side; an existing association for the same Node ID is overwritten.
//!   **Association Update** (6.2.7) including release preparation, graceful release period and URSS. **Association Release** (6.2.8).
//! * **PFD Management** (6.2.5): the UP function stores the PFDs per application.
//! * **Node Report** (6.2.9), **Session Set Deletion** and **Session Set Modification**: delivered to the application as events that
//!   it answers with [`Node::respond`].
//! * Session related messages from a peer without association are rejected with Cause 72 (clause 5.8.3); from an associated peer they
//!   are delivered as [`Event::Session`] (the session procedures are step 11).
//! * Messages that make no sense in their direction (a Node Report Request sent to a UP function) are dropped (clause 7.6.5).
//!
//! **Not yet** (step 10): retransmission (T1/N1) and duplicate detection, load and overload control. Until then a request that is not
//! answered within [`Config::response_timeout`] simply fails with [`Event::RequestFailed`].
//!
//! A peer is identified by its **IP address**: the association is found from the source address of its datagrams whatever the source
//! port, and our requests go to port 8805 (or the port given to [`Node::setup_association`]).

mod config;
mod node;
mod pfd;

pub use config::{Config, HeartbeatConfig, Role};
pub use node::{
    AssociationInfo, DownReason, Dropped, Event, Failure, Node, NodeError, Output, PeerFeatures,
    RequestId, RequestKind, SetupFailure,
};
pub use pfcp_msg as msg;
pub use pfd::PfdStore;
