use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use onwai_pfcp::msg::ie::Cause;
use onwai_pfcp::msg::wire::{Seid, SeqNo};
use onwai_pfcp::msg::{
    ApplicationIdPfds, AssociationSetupRequest, AssociationUpdateRequest, Body, Message,
    NodeReportRequest, PfcpSessionChangeInfo, SessionSetDeletionRequest,
};
use onwai_pfcp::{
    AssociationInfo, Config, Event, Failure, Node, NodeError, Output, RequestId, RequestKind,
    SessionRequest, SetupFailure,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant as TokioInstant;

use crate::Error;

type Predicate = Arc<dyn Fn(SocketAddr, &[u8]) -> bool + Send + Sync>;

/// Datagrams to throw away, to test what happens when the network loses them: the predicates get the peer address and the UDP payload
/// and answer true to drop it. Neither is set by default.
#[derive(Clone, Default)]
pub struct Impairment {
    /// Applied to every datagram before it is sent.
    pub drop_outgoing: Option<Predicate>,
    /// Applied to every datagram that arrives, before the node sees it.
    pub drop_incoming: Option<Predicate>,
}

impl core::fmt::Debug for Impairment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Impairment")
            .field("drop_outgoing", &self.drop_outgoing.is_some())
            .field("drop_incoming", &self.drop_incoming.is_some())
            .finish()
    }
}

type Exec = Box<dyn FnOnce(&mut Node, Instant) + Send>;
type Start = Box<dyn FnOnce(&mut Node, Instant) -> Result<Key, NodeError> + Send>;

type StartMany =
    Box<dyn FnOnce(&mut Node, Instant) -> Result<Vec<Result<Key, NodeError>>, NodeError> + Send>;

enum Command {
    Exec(Exec),
    /// Several requests started together (bundled session requests): one reply per request, in order.
    Requests {
        start: StartMany,
        replies: Vec<oneshot::Sender<Result<Event, Error>>>,
    },
    Request {
        start: Start,
        reply: oneshot::Sender<Result<Event, Error>>,
    },
}

/// What a waiting future waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// A node level request: at most one of a kind is outstanding per peer.
    Node(IpAddr, RequestKind),
    /// A session request, by sequence number.
    Session(IpAddr, SeqNo),
}

/// A datagram from one of the extra sockets (its index, the sender, the octets), or the error that ended the reading of one.
type ExtraDatagram = Result<(usize, SocketAddr, Vec<u8>), (usize, std::io::Error)>;

/// The task: a node, its socket and the futures waiting for answers.
struct Driver {
    node: Node,
    socket: UdpSocket,
    commands: mpsc::Receiver<Command>,
    events: mpsc::UnboundedSender<Event>,
    queue: Arc<Queue>,
    waiters: Vec<(Key, oneshot::Sender<Result<Event, Error>>)>,
    impairment: Impairment,
    /// The socket is an IPv6 one (see [`to_wire`]).
    v6: bool,
    /// More sockets, each bound to one local address, for a host with several (see [`Endpoint::bind_all`]): `(socket, is IPv6)`. Their
    /// datagrams arrive through `extra_rx`, read by one task per socket.
    extras: Vec<(Arc<UdpSocket>, bool)>,
    extra_rx: mpsc::Receiver<ExtraDatagram>,
    extra_tasks: Vec<JoinHandle<()>>,
    /// The socket (0: the first, `n`: `extras[n - 1]`) the last datagram of a peer came in on: the response, and what follows, leaves from
    /// there, so its source address is the destination address of the request (clause 4.3.3).
    routes: std::collections::HashMap<SocketAddr, usize>,
}

/// How many events wait for the application, and how many were dropped.
#[derive(Debug)]
struct Queue {
    queued: AtomicUsize,
    dropped: AtomicU64,
    soft: AtomicUsize,
    hard: AtomicUsize,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            queued: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            soft: AtomicUsize::new(SOFT_LIMIT),
            hard: AtomicUsize::new(HARD_LIMIT),
        }
    }
}

/// When this many events wait for the application, the events that only report something that was dropped, repeated or that the
/// application can read from the node (a datagram that was discarded, findings about a message, a duplicate request, the PFDs, load or
/// overload information that a peer sent) are not queued any more: anyone who can send datagrams to the port could otherwise fill the memory
/// with them.
const SOFT_LIMIT: usize = 4096;

/// When this many events wait, **no** event is queued any more: an application that has not read 65 536 events is not following the node,
/// and a peer that sets up its association again and again (nothing authenticates the datagram) must not be able to use the memory up.
/// The application finds out from [`Endpoint::dropped_events`] and reads the state it missed from the node ([`Endpoint::with_node`]).
const HARD_LIMIT: usize = 65_536;

/// Events that say what the application can also read from the node, or that only note something that was thrown away.
fn is_droppable(e: &Event) -> bool {
    matches!(
        e,
        Event::Discarded { .. }
            | Event::Findings { .. }
            | Event::DuplicateRequest { .. }
            | Event::PfdsUpdated { .. }
            | Event::LoadUpdated { .. }
            | Event::OverloadUpdated { .. }
            | Event::OverloadEnded { .. }
            | Event::UeIpUsageUpdated { .. }
            | Event::UeIpUsageExpired { .. }
            | Event::SendFailed { .. }
    )
}

fn now() -> Instant {
    TokioInstant::now().into_std()
}

/// A socket bound to an IPv6 address (`[::]`) also carries IPv4 when the host lets it (dual stack): the packets of IPv4 peers arrive
/// with IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`). The node keys its peers by address, so they are turned back into plain IPv4
/// addresses here, where they come in, and mapped again where an IPv4 peer is sent to.
fn from_wire(addr: SocketAddr) -> SocketAddr {
    // an IPv4-mapped address is the IPv4 address; any other IPv6 address is kept whole, with its scope id (a link-local peer cannot be
    // reached without it)
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}

/// The address to give to `send_to` on `socket` for the peer `to`: an IPv4 peer is addressed as an IPv4-mapped address on an IPv6 socket.
fn to_wire(socket_is_v6: bool, to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V4(v4) if socket_is_v6 => {
            SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
        }
        other => other,
    }
}

impl Driver {
    async fn run(mut self) {
        let mut buf = vec![0u8; 65_536];
        // why the socket stopped working, if it did: the futures still waiting are told
        let mut failure: Option<std::io::Error> = None;
        loop {
            self.flush().await;
            let deadline = self.node.poll_timeout();
            let sleep = tokio::time::sleep_until(match deadline {
                Some(t) => TokioInstant::from_std(t),
                None => TokioInstant::now() + std::time::Duration::from_secs(86_400),
            });
            tokio::pin!(sleep);
            tokio::select! {
                received = self.socket.recv_from(&mut buf) => match received {
                    Ok((n, from)) => self.datagram(0, from_wire(from), &buf[..n]),
                    // an ICMP error from an earlier send, no datagram
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => {}
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                },
                extra = self.extra_rx.recv(), if !self.extras.is_empty() => match extra {
                    Some(Ok((idx, from, data))) => self.datagram(idx, from_wire(from), &data),
                    Some(Err((_, e))) => {
                        failure = Some(e);
                        break;
                    }
                    None => {}
                },
                command = self.commands.recv() => match command {
                    Some(c) => self.command(c),
                    None => break,
                },
                () = &mut sleep, if deadline.is_some() => self.node.handle_timeout(now()),
            }
        }
        for t in &self.extra_tasks {
            t.abort();
        }
        // the futures still waiting learn that the endpoint is gone, and why if the socket failed
        for (_, w) in self.waiters.drain(..) {
            let _ = w.send(Err(match &failure {
                Some(e) => Error::Io(std::io::Error::new(e.kind(), e.to_string())),
                None => Error::Closed,
            }));
        }
    }

    /// Queue an event for the application (see [`SOFT_LIMIT`] and [`HARD_LIMIT`]).
    fn emit(&self, e: Event) {
        let queued = self.queue.queued.load(Ordering::Relaxed);
        if queued >= self.queue.hard.load(Ordering::Relaxed)
            || (is_droppable(&e) && queued >= self.queue.soft.load(Ordering::Relaxed))
        {
            self.queue.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.queue.queued.fetch_add(1, Ordering::Relaxed);
        let _ = self.events.send(e);
    }

    /// A datagram from `from` came in on socket `idx`.
    fn datagram(&mut self, idx: usize, from: SocketAddr, data: &[u8]) {
        if !self.extras.is_empty() {
            if self.routes.len() >= 10_000 {
                // anyone can send from any address: the table is not allowed to grow without bound (a peer that is forgotten is found
                // again with its next datagram)
                self.routes.clear();
            }
            self.routes.insert(from, idx);
        }
        let dropped = self
            .impairment
            .drop_incoming
            .as_ref()
            .is_some_and(|f| f(from, data));
        if !dropped {
            self.node.handle_datagram(now(), from, data);
        }
    }

    /// The socket to send to `to` from: the one its last datagram came in on, else the first one of its address family.
    fn socket_for(&self, to: SocketAddr) -> usize {
        if let Some(&i) = self.routes.get(&to) {
            return i;
        }
        let is_v6 = |i: usize| {
            if i == 0 {
                self.v6
            } else {
                self.extras[i - 1].1
            }
        };
        (0..=self.extras.len())
            .find(|&i| is_v6(i) == to.is_ipv6())
            .unwrap_or(0)
    }

    fn command(&mut self, c: Command) {
        match c {
            Command::Exec(f) => f(&mut self.node, now()),
            Command::Requests { start, replies } => {
                self.waiters.retain(|(_, w)| !w.is_closed());
                match start(&mut self.node, now()) {
                    Ok(keys) => {
                        for (key, reply) in keys.into_iter().zip(replies) {
                            match key {
                                Ok(k) => self.waiters.push((k, reply)),
                                Err(e) => {
                                    let _ = reply.send(Err(Error::Node(e)));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        for reply in replies {
                            let _ = reply.send(Err(Error::Node(e.clone())));
                        }
                    }
                }
            }
            Command::Request { start, reply } => match start(&mut self.node, now()) {
                Ok(key) => {
                    // futures that were dropped no longer wait
                    self.waiters.retain(|(_, w)| !w.is_closed());
                    self.waiters.push((key, reply));
                }
                Err(e) => {
                    let _ = reply.send(Err(Error::Node(e)));
                }
            },
        }
    }

    /// Send what the node wants sent and route its events.
    async fn flush(&mut self) {
        while let Some(o) = self.node.poll_output() {
            match o {
                Output::Send { to, data } => {
                    let dropped = self
                        .impairment
                        .drop_outgoing
                        .as_ref()
                        .is_some_and(|f| f(to, &data));
                    if !dropped {
                        // a datagram that cannot be sent is a lost datagram: the retransmissions are the remedy
                        let i = self.socket_for(to);
                        let _ = if i == 0 {
                            self.socket.send_to(&data, to_wire(self.v6, to)).await
                        } else {
                            let (s, v6) = &self.extras[i - 1];
                            s.send_to(&data, to_wire(*v6, to)).await
                        };
                    }
                }
                Output::Event(e) => self.route(e),
            }
        }
    }

    fn route(&mut self, e: Event) {
        let (key, result) = match &e {
            Event::AssociationUp {
                peer,
                we_initiated: true,
                ..
            } => (Key::Node(peer.ip(), RequestKind::AssociationSetup), Ok(())),
            Event::AssociationSetupFailed { peer, reason } => (
                Key::Node(peer.ip(), RequestKind::AssociationSetup),
                Err(match reason {
                    SetupFailure::Rejected(c) => Error::Rejected(*c),
                    SetupFailure::TimedOut => Error::TimedOut,
                    SetupFailure::VersionNotSupported => Error::VersionNotSupported,
                    SetupFailure::Unusable(c) => Error::Unusable(*c),
                    SetupFailure::LimitReached => Error::Node(NodeError::AssociationLimit {
                        max: self.node.config().max_associations,
                    }),
                    other => Error::Failed(format!("{other:?}")),
                }),
            ),
            Event::Response {
                peer,
                kind,
                message,
            } => (key_of(peer.ip(), *kind, message.header.seq), Ok(())),
            Event::RequestFailed {
                peer,
                kind,
                seq,
                failure,
            } => (
                key_of(peer.ip(), *kind, *seq),
                Err(match failure {
                    Failure::TimedOut => Error::TimedOut,
                    Failure::VersionNotSupported => Error::VersionNotSupported,
                    Failure::Unusable(c) => Error::Unusable(*c),
                    Failure::AssociationEnded => Error::AssociationEnded,
                    other => Error::Failed(format!("{other:?}")),
                }),
            ),
            _ => {
                self.emit(e);
                return;
            }
        };
        match self.waiters.iter().position(|(k, _)| *k == key) {
            Some(i) => {
                let (_, w) = self.waiters.swap_remove(i);
                if w.is_closed() {
                    // the future was dropped (a timeout around it, say): the outcome is the application's event
                    self.emit(e);
                } else {
                    let _ = w.send(result.map(|()| e));
                }
            }
            // nobody waits (the future was dropped, or a peer's association setup): the application gets the event
            None => {
                self.emit(e);
            }
        }
    }
}

fn key_of(ip: IpAddr, kind: RequestKind, seq: SeqNo) -> Key {
    match kind {
        RequestKind::Session(_) => Key::Session(ip, seq),
        k => Key::Node(ip, k),
    }
}

/// A PFCP endpoint: a UDP socket and a [`Node`] on a tokio task. Dropping the endpoint stops the task and closes the socket.
#[derive(Debug)]
pub struct Endpoint {
    commands: mpsc::Sender<Command>,
    events: mpsc::UnboundedReceiver<Event>,
    queue: Arc<Queue>,
    local: SocketAddr,
    locals: Vec<SocketAddr>,
    task: JoinHandle<()>,
}

impl Endpoint {
    /// Bind a socket at `addr` (port 8805 for a real node, clause 4.2.2) and start the node.
    pub async fn bind(addr: SocketAddr, cfg: Config) -> std::io::Result<Endpoint> {
        Endpoint::from_socket(UdpSocket::bind(addr).await?, cfg)
    }

    /// Start the node on a socket that is already bound.
    pub fn from_socket(socket: UdpSocket, cfg: Config) -> std::io::Result<Endpoint> {
        Endpoint::with_impairment(socket, cfg, Impairment::default())
    }

    /// Bind one socket for each of `addrs` (all on the same port, 8805 for a real node) and run one node on all of them. A host with
    /// several addresses needs this when it must answer **from the address the request was sent to** (clause 4.3.3): a socket bound to
    /// the wildcard address lets the system choose the source address, which is another one on some hosts. A response, and every later
    /// message to the same peer, leaves from the socket its last datagram came in on; a peer that has not sent anything yet is sent to
    /// from the first socket of its address family. The first address is the one [`Endpoint::local_addr`] returns.
    pub async fn bind_all(addrs: &[SocketAddr], cfg: Config) -> std::io::Result<Endpoint> {
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no address to bind",
            ));
        }
        let mut sockets = Vec::with_capacity(addrs.len());
        for a in addrs {
            sockets.push(UdpSocket::bind(a).await?);
        }
        Endpoint::from_sockets(sockets, cfg)
    }

    /// [`Endpoint::bind_all`] on sockets that are bound already.
    pub fn from_sockets(sockets: Vec<UdpSocket>, cfg: Config) -> std::io::Result<Endpoint> {
        Endpoint::with_sockets(sockets, cfg, Impairment::default())
    }

    /// [`Endpoint::from_socket`] with datagrams being dropped (tests).
    pub fn with_impairment(
        socket: UdpSocket,
        cfg: Config,
        impairment: Impairment,
    ) -> std::io::Result<Endpoint> {
        Endpoint::with_sockets(vec![socket], cfg, impairment)
    }

    /// [`Endpoint::from_sockets`] with datagrams being dropped (tests).
    pub fn with_sockets(
        sockets: Vec<UdpSocket>,
        cfg: Config,
        impairment: Impairment,
    ) -> std::io::Result<Endpoint> {
        let mut sockets = sockets.into_iter();
        let Some(socket) = sockets.next() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no socket",
            ));
        };
        let local = socket.local_addr()?;
        let mut locals = vec![local];
        // bounded: a task that cannot hand its datagram over waits, and the system drops what arrives meanwhile, as it does for the first socket
        let (extra_tx, extra_rx) = mpsc::channel(256);
        let mut extras = Vec::new();
        let mut extra_tasks = Vec::new();
        for s in sockets {
            locals.push(s.local_addr()?);
            let idx = extras.len() + 1;
            let v6 = s.local_addr()?.is_ipv6();
            let s = Arc::new(s);
            extras.push((s.clone(), v6));
            let tx = extra_tx.clone();
            extra_tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    match s.recv_from(&mut buf).await {
                        Ok((n, from)) => {
                            if tx.send(Ok((idx, from, buf[..n].to_vec()))).await.is_err() {
                                return;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::ConnectionReset
                            ) => {}
                        Err(e) => {
                            let _ = tx.send(Err((idx, e))).await;
                            return;
                        }
                    }
                }
            }));
        }
        let (commands, command_rx) = mpsc::channel(256);
        let (event_tx, events) = mpsc::unbounded_channel();
        let queue = Arc::new(Queue::default());
        let driver = Driver {
            node: Node::new(cfg),
            socket,
            commands: command_rx,
            events: event_tx,
            queue: queue.clone(),
            waiters: Vec::new(),
            impairment,
            v6: local.is_ipv6(),
            extras,
            extra_rx,
            extra_tasks,
            routes: std::collections::HashMap::new(),
        };
        let task = tokio::spawn(driver.run());
        Ok(Endpoint {
            commands,
            events,
            queue,
            local,
            locals,
            task,
        })
    }

    /// The address the socket is bound to (the first one, for an endpoint on several sockets).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The addresses of all the sockets, the first one first ([`Endpoint::bind_all`]).
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.locals
    }

    /// The next event that no future consumed; `None` after shutdown.
    pub async fn next_event(&mut self) -> Option<Event> {
        let e = self.events.recv().await;
        if e.is_some() {
            self.queue.queued.fetch_sub(1, Ordering::Relaxed);
        }
        e
    }

    /// An event that is already there.
    pub fn try_next_event(&mut self) -> Option<Event> {
        let e = self.events.try_recv().ok();
        if e.is_some() {
            self.queue.queued.fetch_sub(1, Ordering::Relaxed);
        }
        e
    }

    /// How many events were not queued because the application left too many of them unread. From 4096 waiting events on, the ones
    /// that only report discarded datagrams, findings, duplicate requests or state that can be read from the node (PFDs, load and overload
    /// information, send failures) are dropped; from 65 536 on, every event. Read the state that was missed with
    /// [`Endpoint::with_node`].
    pub fn dropped_events(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }

    /// Change the two limits of the event queue (4096 and 65 536 by default, see [`Endpoint::dropped_events`]).
    pub fn set_event_limits(&self, droppable_from: usize, all_from: usize) {
        self.queue.soft.store(droppable_from, Ordering::Relaxed);
        self.queue.hard.store(all_from, Ordering::Relaxed);
    }

    /// Stop the task and wait for it, which closes the socket.
    pub async fn shutdown(self) {
        drop(self.commands);
        let _ = self.task.await;
    }

    /// Run `f` on the node (inside the task, with the current time) and return what it returns. Anything it makes the node send goes
    /// out right after.
    pub async fn with_node<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Node, Instant) -> R + Send + 'static,
    ) -> Result<R, Error> {
        let (tx, rx) = oneshot::channel();
        let cmd = Command::Exec(Box::new(move |node, now| {
            let _ = tx.send(f(node, now));
        }));
        self.commands.send(cmd).await.map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)
    }

    /// Start a request with `start` (which returns what to wait for) and wait for its outcome.
    async fn request(
        &self,
        start: impl FnOnce(&mut Node, Instant) -> Result<Key, NodeError> + Send + 'static,
    ) -> Result<Event, Error> {
        let (reply, rx) = oneshot::channel();
        let cmd = Command::Request {
            start: Box::new(start),
            reply,
        };
        self.commands.send(cmd).await.map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
    }

    async fn response(
        &self,
        start: impl FnOnce(&mut Node, Instant) -> Result<Key, NodeError> + Send + 'static,
    ) -> Result<Message, Error> {
        match self.request(start).await? {
            Event::Response { message, .. } => Ok(*message),
            _ => Err(Error::Closed),
        }
    }

    // ---- node procedures ----

    /// Set up the association with the node at `peer` (clause 6.2.6). Ends when the association is up, with what is known about it.
    pub async fn setup_association(&self, peer: SocketAddr) -> Result<AssociationInfo, Error> {
        self.setup_association_with(peer, |_| {}).await
    }

    /// [`Endpoint::setup_association`] with `build` adding to the request, which already carries our Node ID, Recovery Time Stamp and
    /// features (see [`onwai_pfcp::Node::setup_association_with`]).
    pub async fn setup_association_with(
        &self,
        peer: SocketAddr,
        build: impl FnOnce(&mut AssociationSetupRequest) + Send + 'static,
    ) -> Result<AssociationInfo, Error> {
        self.request(move |n, now| {
            n.setup_association_with(now, peer, build)?;
            Ok(Key::Node(peer.ip(), RequestKind::AssociationSetup))
        })
        .await?;
        self.with_node(move |n, _| n.association(peer.ip()).cloned())
            .await?
            .ok_or(Error::Closed)
    }

    /// Release the association (CP function, clause 6.2.8); ends with the response.
    pub async fn release_association(&self, peer: IpAddr) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.release_association(now, peer)?;
            Ok(Key::Node(peer, RequestKind::AssociationRelease))
        })
        .await
    }

    /// Send an Association Update Request (clause 6.2.7); `build` fills it in.
    pub async fn update_association(
        &self,
        peer: IpAddr,
        build: impl FnOnce(&mut AssociationUpdateRequest) + Send + 'static,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.update_association(now, peer, build)?;
            Ok(Key::Node(peer, RequestKind::AssociationUpdate))
        })
        .await
    }

    /// Provision PFDs in the UP function (CP function, clause 6.2.5).
    pub async fn provision_pfds(
        &self,
        peer: IpAddr,
        applications: Vec<ApplicationIdPfds>,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.provision_pfds(now, peer, applications)?;
            Ok(Key::Node(peer, RequestKind::PfdManagement))
        })
        .await
    }

    /// Send a Node Report Request (UP function, clause 6.2.9).
    pub async fn send_node_report(
        &self,
        peer: IpAddr,
        report: NodeReportRequest,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.send_node_report(now, peer, report)?;
            Ok(Key::Node(peer, RequestKind::NodeReport))
        })
        .await
    }

    /// Ask the peer to delete the sessions of a partial failure (clause 7.4.6).
    pub async fn delete_session_set(
        &self,
        peer: IpAddr,
        request: SessionSetDeletionRequest,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.delete_session_set(now, peer, request.fq_csid)?;
            Ok(Key::Node(peer, RequestKind::SessionSetDeletion))
        })
        .await
    }

    /// Ask the UP function to send the Session Report Requests of PFCP sessions to another SMF (CP function, clause 7.4.7).
    pub async fn modify_session_set(
        &self,
        peer: IpAddr,
        info: Vec<PfcpSessionChangeInfo>,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            n.modify_session_set(now, peer, info)?;
            Ok(Key::Node(peer, RequestKind::SessionSetModification))
        })
        .await
    }

    // ---- sessions ----

    /// Send a session related request (see [`onwai_pfcp::Node::send_session_request`]) and wait for the response. A throttled request
    /// ends at once with `Error::Node(NodeError::Throttled { .. })`.
    pub async fn send_session_request(
        &self,
        peer: IpAddr,
        request: SessionRequest,
    ) -> Result<Message, Error> {
        self.response(move |n, now| {
            let seq = n.send_session_request(now, peer, request)?;
            Ok(Key::Session(peer, seq))
        })
        .await
    }

    /// Send several session related requests to one peer, bundled in as few datagrams as possible if both sides announced the BUNDL
    /// feature (see [`onwai_pfcp::Node::send_session_requests`]), and wait for all the responses. The outcome of each request is in the
    /// order of `requests` (each has its own `Err`, e.g. `NoAssociation` or `Throttled`); the call itself fails only if the endpoint is closed.
    pub async fn send_session_requests(
        &self,
        peer: IpAddr,
        requests: Vec<SessionRequest>,
    ) -> Result<Vec<Result<Message, Error>>, Error> {
        let mut replies = Vec::with_capacity(requests.len());
        let mut receivers = Vec::with_capacity(requests.len());
        for _ in &requests {
            let (tx, rx) = oneshot::channel();
            replies.push(tx);
            receivers.push(rx);
        }
        let start: StartMany = Box::new(move |n, now| {
            let seqs = n.send_session_requests(now, peer, requests)?;
            Ok(seqs
                .into_iter()
                .map(|r| r.map(|seq| Key::Session(peer, seq)))
                .collect())
        });
        self.commands
            .send(Command::Requests { start, replies })
            .await
            .map_err(|_| Error::Closed)?;
        let mut out = Vec::with_capacity(receivers.len());
        for rx in receivers {
            out.push(match rx.await.map_err(|_| Error::Closed)? {
                Ok(Event::Response { message, .. }) => Ok(*message),
                Ok(_) => Err(Error::Closed),
                Err(e) => Err(e),
            });
        }
        Ok(out)
    }

    /// Answer a request that an event delivered with an id (node report, session set deletion or modification) with a Cause.
    pub async fn respond(&self, id: RequestId, cause: Cause) -> Result<(), Error> {
        self.with_node(move |n, _| n.respond(id, cause))
            .await?
            .map_err(Error::Node)
    }

    /// Answer a session related request (see [`onwai_pfcp::Node::respond_session`]).
    pub async fn respond_session(
        &self,
        id: RequestId,
        remote_seid: Seid,
        body: Body,
    ) -> Result<(), Error> {
        self.with_node(move |n, _| n.respond_session(id, remote_seid, body))
            .await?
            .map_err(Error::Node)
    }
}
