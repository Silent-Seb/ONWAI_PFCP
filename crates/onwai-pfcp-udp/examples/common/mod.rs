//! The behaviour of the simulators, shared by the example programs and by `tests/loopback.rs`.
//!
//! * [`serve_up`]: a UP function (UPF, SGW-U, PGW-U) that accepts associations and sessions. It allocates a TEID for every CHOOSE F-TEID,
//!   answers modifications and deletions of the sessions it knows (Cause 65 for the others), returns a final usage report for sessions
//!   that had a URR, and reports downlink data for a session right after its first modification.
//! * [`run_cp`]: a CP function (SMF, SGW-C) that runs one session through its life: association, establishment, modification with the
//!   access side tunnel, the downlink data notification, deletion, release.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use onwai_pfcp::msg::ie::*;
use onwai_pfcp::msg::wire::Seid;
use onwai_pfcp::msg::{
    Body, CreatedPdr, Interface, SessionDeletionResponse, SessionEstablishmentResponse,
    SessionModificationResponse,
};
use onwai_pfcp::profile::{Tunnel, eps, fivegs, rules};
use onwai_pfcp::{Event, SessionIds, SessionRequest};
use onwai_pfcp_udp::{Endpoint, Error};

fn v4(addr: IpAddr) -> Option<std::net::Ipv4Addr> {
    match addr {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    }
}

fn v6(addr: IpAddr) -> Option<std::net::Ipv6Addr> {
    match addr {
        IpAddr::V4(_) => None,
        IpAddr::V6(a) => Some(a),
    }
}

struct Session {
    ids: SessionIds,
    had_urr: bool,
    reported: bool,
}

/// Run a UP function on `ep` until the endpoint is dropped or shut down (the loop ends when it has no more events).
pub async fn serve_up(mut ep: Endpoint, verbose: bool) {
    let local_ip = ep.local_addr().ip();
    let node_id = ep
        .with_node(|n, _| n.config().node_id.clone())
        .await
        .expect("endpoint running");
    let mut sessions: HashMap<Seid, Session> = HashMap::new();
    let (mut next_seid, mut next_teid) = (0x2000u64, 0x0100_0000u32);
    while let Some(event) = ep.next_event().await {
        if verbose {
            println!("[up] {event:?}");
        }
        match event {
            Event::Session {
                id: Some(id),
                peer,
                delivered,
            } => {
                let header = delivered.message.header;
                let (remote, body) = match &delivered.message.body {
                    Body::SessionEstablishmentRequest(r) => {
                        next_seid += 1;
                        let local = Seid(next_seid);
                        let ids = SessionIds::from_establishment_request(local, r);
                        let mut resp = SessionEstablishmentResponse::new(
                            node_id.clone(),
                            Cause::REQUEST_ACCEPTED,
                        );
                        resp.up_f_seid = Some(Fseid {
                            seid: local,
                            ipv4: v4(local_ip),
                            ipv6: v6(local_ip),
                        });
                        for pdr in &r.create_pdr {
                            if matches!(pdr.pdi.local_f_teid, Some(Fteid::Choose { .. })) {
                                next_teid += 1;
                                let mut created = CreatedPdr::new();
                                created.pdr_id = Some(pdr.pdr_id);
                                created.f_teid.push(Fteid::Assigned {
                                    teid: next_teid,
                                    ipv4: v4(local_ip),
                                    ipv6: v6(local_ip),
                                });
                                resp.created_pdr.push(created);
                            }
                        }
                        sessions.insert(
                            local,
                            Session {
                                ids,
                                had_urr: !r.create_urr.is_empty(),
                                reported: false,
                            },
                        );
                        (
                            ids.response_seid(),
                            Body::SessionEstablishmentResponse(resp),
                        )
                    }
                    Body::SessionModificationRequest(_) => {
                        let Some(s) = header.seid.and_then(|s| sessions.get_mut(&s)) else {
                            unknown(
                                &ep,
                                id,
                                Body::SessionModificationResponse(
                                    SessionModificationResponse::new(
                                        Cause::SESSION_CONTEXT_NOT_FOUND,
                                    ),
                                ),
                            )
                            .await;
                            continue;
                        };
                        let first = !s.reported;
                        s.reported = true;
                        let ids = s.ids;
                        let resp = SessionModificationResponse::new(Cause::REQUEST_ACCEPTED);
                        ep.respond_session(
                            id,
                            ids.response_seid(),
                            Body::SessionModificationResponse(resp),
                        )
                        .await
                        .expect("respond");
                        if first {
                            // downlink data arrived for the session: tell the CP function (fire and forget, the response is an event)
                            let report = fivegs::downlink_data_notification(2, Some(9));
                            let request = SessionRequest::new(
                                ids.request_seid(),
                                Body::SessionReportRequest(report),
                            );
                            let ip = peer.ip();
                            ep.with_node(move |n, now| n.send_session_request(now, ip, request))
                                .await
                                .expect("running")
                                .expect("report request");
                        }
                        continue;
                    }
                    Body::SessionDeletionRequest(_) => {
                        let Some(s) = header.seid.and_then(|s| sessions.remove(&s)) else {
                            unknown(
                                &ep,
                                id,
                                Body::SessionDeletionResponse(SessionDeletionResponse::new(
                                    Cause::SESSION_CONTEXT_NOT_FOUND,
                                )),
                            )
                            .await;
                            continue;
                        };
                        let mut resp = SessionDeletionResponse::new(Cause::REQUEST_ACCEPTED);
                        if s.had_urr {
                            resp.usage_report.push(fivegs::final_usage_report(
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
                        }
                        (s.ids.response_seid(), Body::SessionDeletionResponse(resp))
                    }
                    _ => continue,
                };
                ep.respond_session(id, remote, body).await.expect("respond");
            }
            Event::NodeReport { id, .. }
            | Event::SessionSetDeletion { id, .. }
            | Event::SessionSetModification { id, .. } => {
                let _ = ep.respond(id, Cause::REQUEST_ACCEPTED).await;
            }
            _ => {}
        }
    }
}

async fn unknown(ep: &Endpoint, id: onwai_pfcp::RequestId, body: Body) {
    // clause 7.2.2.4.2: the SEID of the peer is not known for a session we do not have
    ep.respond_session(id, Seid(0), body)
        .await
        .expect("respond");
}

/// What [`run_cp`] saw.
#[derive(Debug)]
pub struct Outcome {
    pub up_seid: Seid,
    /// The TEID the UP function allocated for the access side tunnel.
    pub teid: u32,
    /// Total octets of the final usage report, if the session had a URR.
    pub usage_octets: Option<u64>,
    /// The UP function reported downlink data after the modification.
    pub downlink_data_reported: bool,
}

/// Run one session on `cp` against the UP function at `up`: association, establishment, modification, downlink data notification,
/// deletion, release. `interface` picks the rules: N4 gets the PDU session builders (with a URR), Sxa the SGW-U ones.
pub async fn run_cp(
    cp: &mut Endpoint,
    up: SocketAddr,
    interface: Interface,
    verbose: bool,
) -> Result<Outcome, Error> {
    let cp_ip = cp.local_addr().ip();
    let node_id = cp.with_node(|n, _| n.config().node_id.clone()).await?;
    let info = cp.setup_association(up).await?;
    if verbose {
        println!("[cp] association with {:?} up", info.node_id);
    }
    let f_seid = Fseid {
        seid: Seid(0x1001),
        ipv4: v4(cp_ip),
        ipv6: v6(cp_ip),
    };
    let mut ids = SessionIds::new(f_seid.seid);
    let gnb = Tunnel::new(0xabcd, "198.51.100.9".parse().unwrap());
    let (establish, update) = match interface {
        Interface::Sxa => (
            Body::SessionEstablishmentRequest(eps::sxa_session_establishment(&eps::SgwBearer {
                sgw_c_node_id: node_id,
                sgw_c_f_seid: f_seid,
                s1u_local: rules::choose_teid(true, false),
                s5u_local: rules::choose_teid(true, false),
                pgw: Tunnel::new(0x5000_0001, "192.0.2.50".parse().unwrap()),
                enb: None,
            })),
            Body::SessionModificationRequest(eps::downlink_tunnel_update(gnb)),
        ),
        _ => (
            Body::SessionEstablishmentRequest(
                fivegs::pdu_session_establishment(&fivegs::PduSession {
                    smf_node_id: node_id,
                    smf_f_seid: f_seid,
                    dnn: "internet",
                    pdn_type: PdnType::IPV4,
                    ue_ip: rules::ue_ipv4_choose(),
                    s_nssai: Some(Snssai::new(1, Some(0x010203)).expect("a valid S-NSSAI")),
                    qfi: 9,
                    n3_local: rules::choose_teid(true, false),
                    gnb: None,
                    session_ambr_kbps: Some((100_000, 200_000)),
                    volume_threshold: Some(10_000_000),
                })
                .expect("valid DNN"),
            ),
            Body::SessionModificationRequest(fivegs::gnb_tunnel_update(gnb)),
        ),
    };

    let response = cp
        .send_session_request(up.ip(), ids.request(establish))
        .await?;
    let Body::SessionEstablishmentResponse(r) = &response.body else {
        return Err(Error::Closed);
    };
    ids.learn_from_response(r);
    let teid = r
        .created_pdr
        .iter()
        .flat_map(|c| &c.f_teid)
        .find_map(|f| match f {
            Fteid::Assigned { teid, .. } => Some(*teid),
            Fteid::Choose { .. } => None,
        })
        .unwrap_or(0);
    let up_seid = ids.remote.unwrap_or(Seid(0));
    if verbose {
        println!("[cp] session established: UP SEID {up_seid}, TEID {teid:#x}");
    }

    cp.send_session_request(up.ip(), ids.request(update))
        .await?;
    if verbose {
        println!("[cp] session modified");
    }

    // the UP function now reports downlink data
    let mut reported = false;
    while let Some(event) = cp.next_event().await {
        if let Event::Session {
            id: Some(id),
            delivered,
            ..
        } = event
            && let Body::SessionReportRequest(r) = &delivered.message.body
        {
            reported = r.report_type.contains(ReportType::DLDR);
            cp.respond_session(
                id,
                ids.response_seid(),
                Body::SessionReportResponse(onwai_pfcp::msg::SessionReportResponse::new(
                    Cause::REQUEST_ACCEPTED,
                )),
            )
            .await?;
            break;
        }
    }
    if verbose {
        println!("[cp] downlink data reported: {reported}");
    }

    let response = cp
        .send_session_request(
            up.ip(),
            ids.request(Body::SessionDeletionRequest(match interface {
                Interface::Sxa => eps::session_deletion(),
                _ => fivegs::session_deletion(),
            })),
        )
        .await?;
    let usage_octets = match &response.body {
        Body::SessionDeletionResponse(d) => d
            .usage_report
            .first()
            .and_then(|u| u.volume_measurement)
            .and_then(|v| v.total_volume),
        _ => None,
    };
    if verbose {
        println!("[cp] session deleted, usage {usage_octets:?}");
    }
    cp.release_association(up.ip()).await?;
    if verbose {
        println!("[cp] association released");
    }
    Ok(Outcome {
        up_seid,
        teid,
        usage_octets,
        downlink_data_reported: reported,
    })
}

/// A node configuration for the simulators: the node ID is the IPv4 address of the socket, the Recovery Time Stamp the clock.
pub fn config(
    role: onwai_pfcp::Role,
    interface: Interface,
    local: SocketAddr,
    peer_port: u16,
) -> onwai_pfcp::Config {
    let node_id = match local.ip() {
        IpAddr::V4(a) => NodeId::Ipv4(a),
        IpAddr::V6(a) => NodeId::Ipv6(a),
    };
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut cfg =
        onwai_pfcp::Config::new(role, interface, node_id, NtpTimestamp::from_unix_secs(secs));
    cfg.pfcp_port = peer_port;
    cfg
}

/// The socket address in an argument (or the default), or a usage message and exit: `--help` exits 0, anything that is not an address 2.
fn address_arg(arg: Option<String>, default: &str, usage: &str) -> SocketAddr {
    let text = arg.unwrap_or_else(|| default.to_string());
    if text == "--help" || text == "-h" {
        println!("{usage}");
        std::process::exit(0);
    }
    text.parse()
        .unwrap_or_else(|_| usage_error(&format!("{text:?} is not a socket address"), usage))
}

fn usage_error(what: &str, usage: &str) -> ! {
    eprintln!("{what}\n{usage}");
    std::process::exit(2);
}

/// `main` of a UP function simulator: `[bind address] [CP function port]`; runs until killed.
pub async fn up_main(interface: Interface, default_bind: &str) {
    let mut args = std::env::args().skip(1);
    let usage = "usage: [bind address, e.g. 127.0.0.2:8805] [CP function port]";
    let bind = address_arg(args.next(), default_bind, usage);
    let cp_port: u16 = args.next().map_or(8805, |p| {
        p.parse()
            .unwrap_or_else(|_| usage_error("not a port", usage))
    });
    let cfg = config(onwai_pfcp::Role::UserPlane, interface, bind, cp_port);
    let ep = Endpoint::bind(bind, cfg).await.expect("bind");
    println!("UP function on {} ({interface:?})", ep.local_addr());
    serve_up(ep, true).await;
}

/// `main` of a CP function simulator: `[UP function address] [bind address]`; exits 0 if the session ran through, 1 otherwise.
pub async fn cp_main(
    interface: Interface,
    default_up: &str,
    default_bind: &str,
) -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let usage =
        "usage: [UP function address, e.g. 127.0.0.2:8805] [bind address, e.g. 127.0.0.1:8805]";
    let up = address_arg(args.next(), default_up, usage);
    let bind = address_arg(args.next(), default_bind, usage);
    let cfg = config(onwai_pfcp::Role::ControlPlane, interface, bind, 8805);
    let mut ep = Endpoint::bind(bind, cfg).await.expect("bind");
    println!(
        "CP function on {} ({interface:?}), UP function {up}",
        ep.local_addr()
    );
    // the UP function may start a moment later than we do
    let mut result = run_cp(&mut ep, up, interface, true).await;
    for _ in 0..10 {
        if !matches!(result, Err(Error::TimedOut)) {
            break;
        }
        result = run_cp(&mut ep, up, interface, true).await;
    }
    match result {
        Ok(o) => {
            println!("done: {o:?}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
