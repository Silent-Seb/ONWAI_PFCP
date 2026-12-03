//! Build a PFCP Session Establishment Request for N4 (SMF side), send it "over the wire" (a byte vector), receive it as the UPF would and
//! answer a bad request. Run with `cargo run -p pfcp-msg --example n4_session_establishment`.

use pfcp_msg::ie::*;
use pfcp_msg::wire::{Seid, SeqNo};
use pfcp_msg::*;

fn main() {
    // --- SMF side: one PDR (uplink from the access, remove the GTP-U header) and one FAR (forward to the core) ---
    let smf_node = NodeId::Ipv4("192.0.2.10".parse().unwrap());
    let cp_f_seid = Fseid {
        seid: Seid(0x1001),
        ipv4: Some("192.0.2.10".parse().unwrap()),
        ipv6: None,
    };
    let mut req = SessionEstablishmentRequest::new(smf_node, cp_f_seid);

    let mut pdi = Pdi::new(SourceInterface::ACCESS);
    pdi.local_f_teid = Some(Fteid::Choose {
        ipv4: true,
        ipv6: false,
        choose_id: None,
    }); // the UPF allocates the TEID
    let mut pdr = CreatePdr::new(PdrId(1), pdi);
    pdr.precedence = Some(Precedence(255));
    pdr.outer_header_removal = Some(OuterHeaderRemoval::new(
        OuterHeaderRemovalDescription::GTPU_UDP_IPV4,
    ));
    pdr.far_id = Some(FarId(1));
    req.create_pdr.push(pdr);

    let mut far = CreateFar::new(FarId(1), ApplyAction::new().with(ApplyAction::FORW));
    let mut fwd = ForwardingParameters::new();
    fwd.destination_interface = Some(DestinationInterface::CORE);
    fwd.network_instance = Some(NetworkInstance::from_dotted("internet").unwrap());
    far.forwarding_parameters = Some(fwd);
    req.create_far.push(far);

    // the Session Establishment Request carries SEID 0: the UPF's SEID is not known yet (clause 7.2.2.4.2)
    let msg = Message::session(
        Seid(0),
        SeqNo::new(1).unwrap(),
        Body::SessionEstablishmentRequest(req),
    );
    let datagram = msg.encode_for(Interface::N4).expect("a valid N4 message");
    println!(
        "SMF sends {} octets: {:02x?}",
        datagram.len(),
        &datagram[..16]
    );

    // --- UPF side ---
    for received in receive(&datagram, Interface::N4) {
        match received {
            Received::Delivered(d) => {
                let Body::SessionEstablishmentRequest(r) = &d.message.body else {
                    unreachable!()
                };
                println!(
                    "UPF got {} from {:?}: {} PDR, {} FAR, {} findings",
                    d.message.body.name(),
                    r.node_id,
                    r.create_pdr.len(),
                    r.create_far.len(),
                    d.findings.len()
                );
            }
            other => println!("UPF: {other:?}"),
        }
    }

    // --- a broken request: the same message without any Create PDR (mandatory on every interface) ---
    let mut broken = msg.clone();
    if let Body::SessionEstablishmentRequest(r) = &mut broken.body {
        r.create_pdr.clear();
    }
    let datagram = broken.encode().unwrap();
    if let Some(Received::BadRequest(bad)) = receive(&datagram, Interface::N4).into_iter().next() {
        println!(
            "UPF rejects: Cause {:?}, offending IE type {:?}",
            bad.cause, bad.offending_ie
        );
        let upf_node = NodeId::Ipv4("192.0.2.20".parse().unwrap());
        let own_ies = vec![upf_node.to_raw().unwrap()];
        if let Some(Ok(reply)) = bad.response(own_ies, Some(Seid(0x1001))) {
            println!(
                "UPF answers {} with Cause {:?}",
                reply.body.name(),
                reply.cause()
            );
        }
    }
}
