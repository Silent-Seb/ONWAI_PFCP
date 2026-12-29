//! Run a CP function and a UP function against each other in memory (no sockets, a simulated clock) and write every datagram they
//! exchange to a classic pcap file (Ethernet, IPv4, UDP port 8805), so that other tools can look at what this library sends:
//! `tools/check_wireshark.py` has Wireshark's dissector decode it. The run covers association setup, heartbeats, PFD management, a PDU
//! session (establishment with Load and Overload Control Information in the response, modification, downlink data notification,
//! deletion with usage report), bundled requests, a retransmission after a lost response, a Node Report and the association release.
//!
//! `cargo run -p onwai-pfcp --example dump_pcap -- out.pcap`

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use onwai_pfcp::msg::ie::*;
use onwai_pfcp::msg::wire::{Priority, Seid};
use onwai_pfcp::msg::{
    ApplicationIdPfds, Body, CreatedPdr, Interface, NodeReportRequest, PfdContext,
    SessionDeletionResponse, SessionEstablishmentResponse, SessionModificationResponse,
    SessionReportResponse,
};
use onwai_pfcp::profile::{Tunnel, fivegs, rules};
use onwai_pfcp::{Class, Config, Event, Node, Output, Role, SessionIds, SessionRequest};

/// A Node Report Request with a user plane path failure report: the UPFR flag needs the report (Table 7.4.5.1.1-1).
fn path_failure_report(node: NodeId) -> NodeReportRequest {
    let mut report = NodeReportRequest::new(node, NodeReportType::new().with(NodeReportType::UPFR));
    let mut failure = onwai_pfcp::msg::UserPlanePathFailureReport::new();
    failure.remote_gtp_u_peer.push(RemoteGtpuPeer {
        ipv4: Some("192.0.2.9".parse().unwrap()),
        ipv6: None,
        destination_interface: None,
        network_instance: None,
        recovery_timestamp: None,
    });
    report.user_plane_path_failure_report = Some(failure);
    report
}

struct Frame {
    at: Duration,
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

struct Peer {
    addr: SocketAddr,
    node: Node,
    events: VecDeque<Event>,
}

struct Net {
    t0: Instant,
    now: Instant,
    cp: Peer,
    up: Peer,
    frames: Vec<Frame>,
    /// lose the next datagram(s) sent by the UP function
    lose_from_up: usize,
}

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)), 8805)
}

fn peer(n: u8, role: Role, f: impl FnOnce(&mut Config)) -> Peer {
    let mut cfg = Config::new(
        role,
        Interface::N4,
        NodeId::Ipv4(Ipv4Addr::new(192, 0, 2, n)),
        NtpTimestamp(0xe000_0000 + u32::from(n)),
    );
    f(&mut cfg);
    Peer {
        addr: addr(n),
        node: Node::new(cfg),
        events: VecDeque::new(),
    }
}

impl Net {
    /// Move datagrams until the network is quiet.
    fn settle(&mut self) {
        for _ in 0..100 {
            let mut moved = false;
            for cp_side in [true, false] {
                let (me, other) = if cp_side {
                    (&mut self.cp, &mut self.up)
                } else {
                    (&mut self.up, &mut self.cp)
                };
                while let Some(o) = me.node.poll_output() {
                    match o {
                        Output::Send { to, data } => {
                            self.frames.push(Frame {
                                at: self.now - self.t0,
                                from: me.addr,
                                to,
                                data: data.clone(),
                            });
                            if !cp_side && self.lose_from_up > 0 {
                                self.lose_from_up -= 1;
                            } else {
                                other.node.handle_datagram(self.now, me.addr, &data);
                                moved = true;
                            }
                        }
                        Output::Event(e) => me.events.push_back(e),
                    }
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the nodes keep talking");
    }

    fn advance(&mut self, d: Duration) {
        self.now += d;
        self.cp.node.handle_timeout(self.now);
        self.up.node.handle_timeout(self.now);
        self.settle();
    }

    /// The UP function's application: answer the session requests it was handed.
    fn up_app(&mut self, ids: &mut Option<SessionIds>) {
        while let Some(e) = self.up.events.pop_front() {
            let Event::Session {
                id: Some(id),
                delivered,
                ..
            } = e
            else {
                continue;
            };
            let (remote, body) = match &delivered.message.body {
                Body::SessionEstablishmentRequest(r) => {
                    let s = SessionIds::from_establishment_request(Seid(0x2001), r);
                    *ids = Some(s);
                    let mut resp = SessionEstablishmentResponse::new(
                        NodeId::Ipv4(Ipv4Addr::new(192, 0, 2, 2)),
                        Cause::REQUEST_ACCEPTED,
                    );
                    resp.up_f_seid = Some(Fseid {
                        seid: s.local,
                        ipv4: Some(Ipv4Addr::new(192, 0, 2, 2)),
                        ipv6: None,
                    });
                    let mut c = CreatedPdr::new();
                    c.pdr_id = Some(PdrId(1));
                    c.f_teid.push(Fteid::Assigned {
                        teid: 0x0100_0001,
                        ipv4: Some(Ipv4Addr::new(192, 0, 2, 2)),
                        ipv6: None,
                    });
                    resp.created_pdr.push(c);
                    (s.response_seid(), Body::SessionEstablishmentResponse(resp))
                }
                Body::SessionModificationRequest(_) => (
                    ids.unwrap().response_seid(),
                    Body::SessionModificationResponse(SessionModificationResponse::new(
                        Cause::REQUEST_ACCEPTED,
                    )),
                ),
                Body::SessionDeletionRequest(_) => {
                    let mut d = SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED);
                    d.usage_report.push(fivegs::final_usage_report(
                        1,
                        1,
                        VolumeMeasurement {
                            total_volume: Some(4096),
                            uplink_volume: Some(1024),
                            downlink_volume: Some(3072),
                            ..Default::default()
                        },
                        (NtpTimestamp(1_000), NtpTimestamp(2_000)),
                    ));
                    (
                        ids.unwrap().response_seid(),
                        Body::SessionDeletionResponse(d),
                    )
                }
                _ => continue,
            };
            self.up.node.respond_session(id, remote, body).unwrap();
        }
    }

    /// The CP function's application: answer what the UP function asks.
    fn cp_app(&mut self, ids: &SessionIds) {
        while let Some(e) = self.cp.events.pop_front() {
            match e {
                Event::Session {
                    id: Some(id),
                    delivered,
                    ..
                } if matches!(delivered.message.body, Body::SessionReportRequest(_)) => {
                    self.cp
                        .node
                        .respond_session(
                            id,
                            ids.response_seid(),
                            Body::SessionReportResponse(SessionReportResponse::new(
                                Cause::REQUEST_ACCEPTED,
                            )),
                        )
                        .unwrap();
                }
                Event::NodeReport { id, .. } => {
                    self.cp.node.respond(id, Cause::REQUEST_ACCEPTED).unwrap();
                }
                _ => {}
            }
        }
    }
}

fn checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in h.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_pcap(path: &str, frames: &[Frame]) -> std::io::Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&[2, 0, 4, 0]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    for (i, f) in frames.iter().enumerate() {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (f.from.ip(), f.to.ip()) else {
            continue;
        };
        let udp_len = 8 + f.data.len();
        let mut ip = vec![0x45, 0, 0, 0, 0, i as u8, 0x40, 0, 64, 17, 0, 0];
        ip[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        ip.extend_from_slice(&src.octets());
        ip.extend_from_slice(&dst.octets());
        let c = checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut pkt = vec![
            0x02,
            0,
            0,
            0,
            0,
            dst.octets()[3],
            0x02,
            0,
            0,
            0,
            0,
            src.octets()[3],
            0x08,
            0,
        ];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&f.from.port().to_be_bytes());
        pkt.extend_from_slice(&f.to.port().to_be_bytes());
        pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]); // no UDP checksum
        pkt.extend_from_slice(&f.data);
        let secs = f.at.as_secs() as u32 + 1_700_000_000;
        out.extend_from_slice(&secs.to_le_bytes());
        out.extend_from_slice(&(f.at.subsec_micros()).to_le_bytes());
        out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        out.extend_from_slice(&pkt);
    }
    std::fs::write(path, out)
}

fn main() -> std::io::Result<()> {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: dump_pcap OUT.pcap");
        std::process::exit(2);
    };
    let t0 = Instant::now();
    let mut net = Net {
        t0,
        now: t0,
        cp: peer(1, Role::ControlPlane, |c| {
            c.cp_features = CpFunctionFeatures::new()
                .with(CpFunctionFeatures::LOAD)
                .with(CpFunctionFeatures::OVRL)
                .with(CpFunctionFeatures::BUNDL);
            c.t1 = Duration::from_secs(1);
            // the SMF set of this SMF and another SMF of the set: carried by the Association Setup Request (clauses 5.22.2, 5.22.3)
            c.smf_set_id = Some(SmfSetId(Fqdn::from_dotted("set1.smfset.example").unwrap()));
            c.alternative_smf_ips = vec![AlternativeSmfIpAddress {
                ipv4: Some(Ipv4Addr::new(192, 0, 2, 11)),
                ipv6: None,
                preferred: true,
            }];
        }),
        up: peer(2, Role::UserPlane, |c| {
            c.up_features = UpFunctionFeatures::new()
                .with(UpFunctionFeatures::FTUP)
                .with(UpFunctionFeatures::PFDM)
                .with(UpFunctionFeatures::BUNDL);
        }),
        frames: Vec::new(),
        lose_from_up: 0,
    };
    let (up_addr, up_ip) = (net.up.addr, net.up.addr.ip());
    let (mut ids, mut up_ids) = (SessionIds::new(Seid(0x1001)), None);

    // association, a heartbeat each way, PFD management
    net.cp.node.setup_association(net.now, up_addr).unwrap();
    net.settle();
    net.advance(Duration::from_secs(30));
    let mut app = ApplicationIdPfds::new();
    app.application_id = Some(ApplicationId(b"video".to_vec()));
    let mut ctx = PfdContext::new();
    ctx.pfd_contents.push(PfdContents {
        url: Some(b"http://video.example.net/*".to_vec()),
        ..Default::default()
    });
    app.pfd_context.push(ctx);
    net.cp
        .node
        .provision_pfds(net.now, up_ip, vec![app])
        .unwrap();
    net.settle();

    // a session: the UP function is a little loaded and asks for 10% less requests for a minute
    net.up.node.set_load(40);
    net.up.node.set_overload(10, Duration::from_secs(60), false);
    let pdu = fivegs::PduSession {
        smf_node_id: NodeId::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        smf_f_seid: Fseid {
            seid: ids.local,
            ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ipv6: None,
        },
        dnn: "internet",
        pdn_type: PdnType::IPV4,
        ue_ip: rules::ue_ipv4_choose(),
        s_nssai: Some(Snssai::new(1, Some(0x010203)).expect("a valid S-NSSAI")),
        qfi: 9,
        n3_local: rules::choose_teid(true, false),
        gnb: None,
        session_ambr_kbps: Some((100_000, 200_000)),
        volume_threshold: Some(10_000_000),
    };
    let est = fivegs::pdu_session_establishment(&pdu).expect("valid DNN");
    net.cp
        .node
        .send_session_request(
            net.now,
            up_ip,
            ids.request(Body::SessionEstablishmentRequest(est)),
        )
        .unwrap();
    net.settle();
    net.up_app(&mut up_ids);
    net.settle();
    for e in net.cp.events.drain(..) {
        if let Event::Response { message, .. } = e
            && let Body::SessionEstablishmentResponse(r) = &message.body
        {
            ids.learn_from_response(r);
        }
    }
    let gnb = Tunnel::new(0xabcd, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));

    // a modification with a high message priority; the UP function answers and then reports downlink data
    net.cp
        .node
        .send_session_request(
            net.now,
            up_ip,
            ids.request(Body::SessionModificationRequest(fivegs::gnb_tunnel_update(
                gnb,
            )))
            .priority(Priority::new(2).unwrap())
            .class(Class::Priority),
        )
        .unwrap();
    net.settle();
    net.up_app(&mut up_ids);
    net.settle();
    net.up
        .node
        .send_session_request(
            net.now,
            net.cp.addr.ip(),
            SessionRequest::new(
                up_ids.unwrap().request_seid(),
                Body::SessionReportRequest(fivegs::downlink_data_notification(2, Some(9))),
            ),
        )
        .unwrap();
    net.settle();
    net.cp_app(&ids);
    net.settle();

    // two requests bundled in one datagram; the UP function's first response is lost, so the CP function retransmits the first request
    // and the UP function answers it again with the same octets
    let bundle = vec![
        ids.request(Body::SessionModificationRequest(fivegs::gnb_tunnel_update(
            gnb,
        ))),
        ids.request(Body::SessionModificationRequest(fivegs::gnb_tunnel_update(
            gnb,
        ))),
    ];
    net.cp
        .node
        .send_session_requests(net.now, up_ip, bundle)
        .unwrap();
    net.lose_from_up = 1;
    net.settle();
    net.up_app(&mut up_ids);
    net.settle();
    net.advance(Duration::from_secs(1));

    // a node report, then the deletion with the final usage report, then the release
    net.up
        .node
        .send_node_report(
            net.now,
            net.cp.addr.ip(),
            path_failure_report(NodeId::Ipv4(Ipv4Addr::new(192, 0, 2, 2))),
        )
        .unwrap();
    net.settle();
    net.cp_app(&ids);
    net.settle();
    net.cp
        .node
        .send_session_request(
            net.now,
            up_ip,
            ids.request(Body::SessionDeletionRequest(fivegs::session_deletion())),
        )
        .unwrap();
    net.settle();
    net.up_app(&mut up_ids);
    net.settle();
    net.cp.node.release_association(net.now, up_ip).unwrap();
    net.settle();

    write_pcap(&path, &net.frames)?;
    println!("{} datagrams written to {path}", net.frames.len());
    Ok(())
}
