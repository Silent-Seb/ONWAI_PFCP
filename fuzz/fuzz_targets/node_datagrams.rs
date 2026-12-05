//! The node procedures under arbitrary input: a script of datagrams from two peers, passing time and answers to the application's
//! questions. No panic; and what the node sends is received by a node of the same kind as a message (never a "bad request": the library
//! does not send what its own receiver rejects).
//!
//! Script: records `op, …`. `0`/`1`: a datagram from peer A/B (`len:u16 BE`, then `len` octets). `2`: time passes (`secs:u8`) and the
//! timers are run. `3`: answer the oldest open request with Cause 1. `4`: ask for an association with peer A. `5`: an Association Update
//! towards A (flags and a graceful release period from the next two octets). `6`: release the association with A. `7`: `set_load`.
//! `8`: `set_overload`. `9`: `clear_overload`. `10`: one or three session requests to A (SEID, priority and class from the next
//! octets; three are sent together, which bundles them if both sides agreed). `11`: a Node Report to A. `12`: a Session Set
//! Deletion Request to A. `13`: PFD provisioning (an empty list) towards A. `14`: time jumps ahead by 10 years. The first two octets of
//! the input choose the role (bit 0 of the first) and the reference point, and the first octet also switches on small limits on associations and cached responses (see the code); the high bits of the second octet set T1 and the heartbeat interval to zero (the node raises them) and N1 to its maximum; after every step the limits hold.
#![no_main]

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use onwai_pfcp::msg::ie::{
    Cause, GracefulReleasePeriod, NodeId, NodeReportType, NtpTimestamp, PfcpAssociationReleaseRequest,
    TimerValue,
};
use onwai_pfcp::msg::wire::{Priority, Seid};
use onwai_pfcp::msg::{Body, Interface, NodeReportRequest, Received, receive};
use onwai_pfcp::profile::fivegs;
use onwai_pfcp::{Class, Config, Event, Node, Output, RequestId, Role, SessionRequest};

const INTERFACES: [Interface; 6] = [
    Interface::Sxa,
    Interface::Sxb,
    Interface::Sxc,
    Interface::N4,
    Interface::N4mb,
    Interface::SxaSxb,
];

fn peer(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::from([10, 0, 0, n]), 8805)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let role = if data[0] & 1 == 0 { Role::ControlPlane } else { Role::UserPlane };
    let interface = INTERFACES[usize::from(data[1]) % INTERFACES.len()];
    let mut script = &data[2..];

    let mut cfg = Config::new(
        role,
        interface,
        NodeId::Ipv4([10, 0, 0, 1].into()),
        NtpTimestamp(0xe000_0000),
    );
    // small limits (bit 1: on associations, 1 to 4; bit 2: on cached responses, 0 to 7) so that the refusal and the eviction are reached
    if data[0] & 2 != 0 {
        cfg.max_associations = 1 + usize::from(data[0] >> 2 & 3);
    }
    if data[0] & 16 != 0 {
        cfg.max_cached_responses = usize::from(data[0] >> 5 & 7);
    }
    // degenerate timers: the node must cope (T1 and the heartbeat interval are raised to 1 ms)
    if data[1] & 0x10 != 0 {
        cfg.t1 = Duration::ZERO;
    }
    if data[1] & 0x20 != 0 {
        cfg.heartbeat.interval = Duration::ZERO;
    }
    if data[1] & 0x40 != 0 {
        cfg.n1 = u32::MAX;
    }
    let mut node = Node::new(cfg);
    let mut now = Instant::now();
    let mut open: Vec<RequestId> = Vec::new();

    let step = |node: &mut Node, open: &mut Vec<RequestId>| {
        while let Some(out) = node.poll_output() {
            match out {
                Output::Send { data, .. } => {
                    for r in receive(&data, interface) {
                        match r {
                            Received::Delivered(_) | Received::RejectedResponse(_) => {}
                            other => panic!("the node sent what its own receiver refuses ({other:?}): {data:02x?}"),
                        }
                    }
                }
                Output::Event(
                    Event::NodeReport { id, .. }
                    | Event::SessionSetDeletion { id, .. }
                    | Event::SessionSetModification { id, .. }
                    | Event::Session { id: Some(id), .. },
                ) => open.push(id),
                Output::Event(_) => {}
            }
        }
        assert!(node.cached_responses() <= node.config().max_cached_responses);
        assert!(node.associations().count() <= node.config().max_associations);
    };

    while let Some((&op, rest)) = script.split_first() {
        script = rest;
        match op % 15 {
            op @ (0 | 1) => {
                if script.len() < 2 {
                    break;
                }
                let len = usize::from(u16::from_be_bytes([script[0], script[1]])).min(script.len() - 2);
                let (datagram, rest) = script[2..].split_at(len);
                script = rest;
                node.handle_datagram(now, peer(2 + op), datagram);
            }
            2 => {
                let Some((&secs, rest)) = script.split_first() else { break };
                script = rest;
                now += Duration::from_secs(u64::from(secs));
                node.handle_timeout(now);
                let _ = node.poll_timeout();
            }
            3 => {
                if !open.is_empty() {
                    let id = open.remove(0);
                    let _ = node.respond(id, Cause::REQUEST_ACCEPTED);
                }
            }
            4 => {
                let _ = node.setup_association(now, peer(2));
            }
            5 => {
                let (Some(&flags), Some(&grace)) = (script.first(), script.get(1)) else { break };
                script = &script[2..];
                let _ = node.update_association(now, peer(2).ip(), |r| {
                    let mut f = PfcpAssociationReleaseRequest::new();
                    for (bit, b) in [
                        (PfcpAssociationReleaseRequest::SARR, 1),
                        (PfcpAssociationReleaseRequest::URSS, 2),
                    ] {
                        if flags & b != 0 {
                            f.insert(bit);
                        }
                    }
                    if !f.is_empty() {
                        r.pfcp_association_release_request = Some(f);
                    }
                    if flags & 4 != 0
                        && let Ok(t) = TimerValue::new(flags >> 5, grace & 0x1f)
                    {
                        r.graceful_release_period = Some(GracefulReleasePeriod(t));
                    }
                });
            }
            6 => {
                let _ = node.release_association(now, peer(2).ip());
            }
            7 => {
                let Some((&m, rest)) = script.split_first() else { break };
                script = rest;
                let _ = node.set_load(m);
            }
            8 => {
                let (Some(&reduction), Some(&secs)) = (script.first(), script.get(1)) else { break };
                script = &script[2..];
                node.set_overload(reduction, Duration::from_secs(u64::from(secs)), reduction & 1 != 0);
            }
            9 => node.clear_overload(),
            10 => {
                let (Some(&seid), Some(&opts)) = (script.first(), script.get(1)) else { break };
                script = &script[2..];
                let class = match opts & 3 {
                    0 => Class::Low,
                    1 => Class::Priority,
                    _ => Class::Normal,
                };
                let make = |n: u8| {
                    let mut r = SessionRequest::new(
                        Seid(u64::from(seid.wrapping_add(n))),
                        Body::SessionDeletionRequest(fivegs::session_deletion()),
                    )
                    .class(class);
                    if opts & 4 != 0
                        && let Ok(p) = Priority::new(opts >> 4)
                    {
                        r = r.priority(p);
                    }
                    r
                };
                if opts & 8 != 0 {
                    let _ = node.send_session_requests(now, peer(2).ip(), vec![make(0), make(1), make(2)]);
                } else {
                    let _ = node.send_session_request(now, peer(2).ip(), make(0));
                }
            }
            12 => {
                let csid = onwai_pfcp::msg::ie::FqCsid::Set(onwai_pfcp::msg::ie::CsidSet {
                    node: onwai_pfcp::msg::ie::CsidNodeAddress::Ipv4([10, 0, 0, 1].into()),
                    csids: vec![1, 2],
                    node_type: onwai_pfcp::msg::ie::CsidNodeType::PGW_C_SMF,
                });
                let _ = node.delete_session_set(now, peer(2).ip(), vec![csid]);
            }
            13 => {
                let _ = node.provision_pfds(now, peer(2).ip(), Vec::new());
            }
            14 => {
                now += Duration::from_secs(315_360_000);
                node.handle_timeout(now);
                let _ = node.poll_timeout();
            }
            _ => {
                let report = NodeReportRequest::new(
                    NodeId::Ipv4([10, 0, 0, 1].into()),
                    NodeReportType::new().with(NodeReportType::UPFR),
                );
                let _ = node.send_node_report(now, peer(2).ip(), report);
            }
        }
        step(&mut node, &mut open);
    }
});
