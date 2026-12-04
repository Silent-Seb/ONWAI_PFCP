//! The node procedures under arbitrary input: a script of datagrams from two peers, passing time and answers to the application's
//! questions. No panic; and what the node sends is received by a node of the same kind as a message (never a "bad request": the library
//! does not send what its own receiver rejects).
//!
//! Script: records `op, …`. `0`/`1`: a datagram from peer A/B (`len:u16 BE`, then `len` octets). `2`: time passes (`secs:u8`) and the
//! timers are run. `3`: answer the oldest open request with Cause 1. `4`: ask for an association with peer A. The first two octets of
//! the input choose the role (bit 0 of the first) and the reference point, and the first octet also switches on small limits on associations and cached responses (see the code); after every step the limits hold.
#![no_main]

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use onwai_pfcp::msg::ie::{Cause, NodeId, NtpTimestamp};
use onwai_pfcp::msg::{Interface, Received, receive};
use onwai_pfcp::{Config, Event, Node, Output, RequestId, Role};

const INTERFACES: [Interface; 5] = [
    Interface::Sxa,
    Interface::Sxb,
    Interface::Sxc,
    Interface::N4,
    Interface::N4mb,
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
        match op % 5 {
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
            _ => {
                let _ = node.setup_association(now, peer(2));
            }
        }
        step(&mut node, &mut open);
    }
});
