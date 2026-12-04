//! PFCP node procedures of 3GPP TS 29.244 clause 6.2 as a **sans-IO state machine**: a [`Node`] takes datagrams and the current time and
//! produces datagrams to send and [`Event`]s. It owns no socket and reads no clock, so every procedure and timer is testable with a
//! simulated clock; `onwai-pfcp-udp` drives it with tokio.
//!
//! Node procedures:
//! * **Heartbeat** (6.2.2): answers every Heartbeat Request, even from unknown peers; probes every associated peer; counts missed
//!   responses; declares a path failure after a configurable number of misses.
//! * **Restart detection** (TS 23.007 clause 19A): compares the Recovery Time Stamp of Heartbeat messages with the one stored for the
//!   peer: larger means the peer restarted ([`Event::PeerRestarted`], the association is deleted), smaller means a stale message
//!   (discarded). The Recovery Time Stamp of Association Setup messages is ignored, as that clause says.
//! * **Association Setup** (6.2.6), initiated by either side; an existing association for the same Node ID is overwritten.
//!   **Association Update** (6.2.7) including release preparation, graceful release period and URSS (a CP function releases at once when the UP
//!   function reports all usage reports sent, with EPFAR on both sides; the UP function can release by itself after [`Config::urss_release_timer`]). **Association Release** (6.2.8).
//! * **PFD Management** (6.2.5): the UP function stores the PFDs per application.
//! * **Node Report** (6.2.9), **Session Set Deletion** and **Session Set Modification**: delivered to the application as events that
//!   it answers with [`Node::respond`].
//! * Session related messages from a peer without association are rejected with Cause 72 (clause 5.8.3); from an associated peer they
//!   are delivered as [`Event::Session`] (see the session procedures below).
//! * Messages that make no sense in their direction (a Node Report Request sent to a UP function) are dropped (clause 7.6.5).
//!
//! Reliability and load:
//! * **Retransmission** (6.4): every request is queued; T1 ([`Config::t1`]) after the last transmission it is sent again with the very
//!   same octets, at most N1 ([`Config::n1`]) times; then it fails with [`Event::RequestFailed`] (or `AssociationSetupFailed(TimedOut)`).
//!   A Heartbeat Request is one of these: it counts as missed when its retransmissions are used up.
//! * **Duplicate requests**: a request that arrives again is not processed again; the response we sent is sent again ([`Event::DuplicateRequest`])
//!   for [`Config::response_cache_ttl`], and a retransmission of a request the application has not answered yet is dropped (the application
//!   has [`Config::response_cache_ttl`] to answer, and a request of a peer whose association ends is forgotten at once). A request with
//!   the same sequence number but other content is a new request (a peer that restarted counts again).
//! * **Limits on state**: [`Config::max_associations`] (more peers are answered with Cause 75, [`Event::AssociationRefused`]) and
//!   [`Config::max_cached_responses`] (the oldest cached response is dropped when the cache is full).
//! * **Session requests** ([`Node::send_session_request`]) with the message priority of the header, and **bundling** (6.5) of several of them
//!   in one UDP payload when both sides announced BUNDL ([`Node::send_session_requests`]).
//! * **Load Control** (6.2.3) and **Overload Control** (6.2.4): a UP function advertises ([`Node::set_load`], [`Node::set_overload`]; the
//!   information is added to the messages that carry it), a CP function stores it per peer ([`Node::peer_load`], events
//!   [`Event::LoadUpdated`], [`Event::OverloadUpdated`], [`Event::OverloadEnded`]) and **throttles** its requests with the "Loss"
//!   algorithm of Annex A.1 and the message prioritization of 6.2.4.5 ([`NodeError::Throttled`], [`Class`]).
//!
//! Session procedures: [`Node::respond_session`] answers a delivered session request with a response that the application built
//! (it copies the sequence number and priority of the request, is checked against the tables of the interface, is kept for
//! retransmissions and carries the UP function's Load/Overload Control Information); [`SessionIds`] applies the SEID rules of clause
//! 7.2.2.4.2; the [`profile`] module assembles the messages of 4G CUPS ([`profile::eps`]) and 5GS ([`profile::fivegs`]). The session and
//! rule state stays with the application.
//!
//! A peer is identified by its **IP address**: the association is found from the source address of its datagrams whatever the source
//! port, and our requests go to port 8805 (or the port given to [`Node::setup_association`]). A **response** is matched to its request by the
//! peer's IP address *and* UDP port and the sequence number (clause 6.4; [`Config::match_response_port`] switches the port check off).

mod config;
mod load;
mod node;
mod pfd;
pub mod profile;
mod session;

pub use config::{Config, HeartbeatConfig, Role};
pub use load::{
    Class, Inclusion, LoadAdvertiser, LoadInfo, OverloadChange, OverloadInfo, PeerLoad,
    ThrottleStats, timer_from_duration,
};
pub use node::{
    AssociationInfo, CpControl, DownReason, Dropped, Event, Failure, Node, NodeError, Output,
    PeerFeatures, RequestId, RequestKind, SendOptions, SessionRequest, SetupFailure, SetupMessage,
    UeIpUsage, UpfCapabilities,
};
pub use pfcp_msg as msg;
pub use pfd::PfdStore;
pub use session::SessionIds;
