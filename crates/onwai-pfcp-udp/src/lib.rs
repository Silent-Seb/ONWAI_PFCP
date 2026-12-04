//! A tokio UDP endpoint for PFCP: it owns a socket and an [`onwai_pfcp::Node`] and runs the node's loop (datagrams in, timers, datagrams
//! out) on a task, so an application only sees futures and events.
//!
//! ```no_run
//! # async fn demo() -> Result<(), onwai_pfcp_udp::Error> {
//! use onwai_pfcp::{Config, Role};
//! use onwai_pfcp::msg::{Interface, ie::{NodeId, NtpTimestamp}};
//! use onwai_pfcp_udp::Endpoint;
//!
//! let cfg = Config::new(Role::ControlPlane, Interface::N4, NodeId::Ipv4([192, 0, 2, 1].into()), NtpTimestamp(0xe000_0000));
//! let mut smf = Endpoint::bind("192.0.2.1:8805".parse().unwrap(), cfg).await?;
//! let upf = smf.setup_association("192.0.2.2:8805".parse().unwrap()).await?;   // resolves when the association is up
//! while let Some(event) = smf.next_event().await {                               // everything not answered by a future
//!     println!("{event:?}");
//! }
//! # Ok(()) }
//! ```
//!
//! * **Requests** (`setup_association`, `send_session_request`, `provision_pfds`, ...) are futures that end with the response
//!   [`Message`](onwai_pfcp::msg::Message) or an [`Error`]; T1/N1 retransmission, duplicate handling, heartbeats, restart detection,
//!   throttling and bundling are the node's and need nothing from the caller.
//! * **Events** that no future consumed (requests of the peer that the application must answer, `PeerRestarted`, `PathFailure`,
//!   `LoadUpdated`, ...) come from [`Endpoint::next_event`]. Drain it: from 4096 waiting events on the ones that only report discarded datagrams, findings, duplicates or state that the node holds (PFDs, load and overload information) are dropped, from 65 536 on every event (counted by [`Endpoint::dropped_events`]; [`Endpoint::set_event_limits`] changes the limits); read what was missed with [`Endpoint::with_node`]. Requests of the peer carry a
//!   `RequestId`; answer with [`Endpoint::respond`] or [`Endpoint::respond_session`].
//! * [`Endpoint::with_node`] runs a closure on the node for anything that has no method here (load and overload advertising, reading
//!   the association table, ...).
//! * Time comes from tokio's clock, so tests can pause it. [`Impairment`] drops datagrams, for tests of the retransmissions.
//!
//! One endpoint is one [`Interface`](onwai_pfcp::msg::Interface) and one [`Role`](onwai_pfcp::Role); peers are identified by IP address
//! (see `onwai-pfcp`). The socket may be IPv4 or IPv6; on a socket bound to `[::]` that also carries IPv4 (dual stack, the Linux default)
//! IPv4 peers are addressed and reported as plain IPv4 addresses, not as `::ffff:a.b.c.d`.
//!
//! A response leaves from the socket, and the kernel chooses its source address. Clause 4.3.3 wants the destination address of the request
//! there; the two differ only on a host with several addresses when the socket is bound to a wildcard address (reading the destination
//! of a datagram needs `IP_PKTINFO`, which needs `unsafe`). Bind to the address the peers use.

mod endpoint;
mod error;

pub use endpoint::{Endpoint, Impairment};
pub use error::Error;
pub use onwai_pfcp as pfcp;
