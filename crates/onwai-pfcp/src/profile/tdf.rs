//! Sxc (TS 23.214, TS 29.244 clauses 5.4 and 5.2): a TDF-C controls a TDF-U, the user plane function that detects applications in the traffic
//! of a UE and reports their start and stop, enforces gating and bit rates and measures usage, **without tunnels**: the packets of the
//! UE pass through the TDF-U between the PGW-U and the packet data network.
//!
//! ```text
//!   PGW-U --(Gi)--> [TDF-U] --(SGi)--> PDN
//!        Access PDR1 (UE IP as source)      -> FAR1 Core
//!        Core   PDR2 (UE IP as destination) -> FAR2 Access
//! ```
//!
//! Rule IDs are fixed: PDR 1 / FAR 1 uplink, PDR 2 / FAR 2 downlink, QER 1, URR 1. **verify:** which URR triggers a given operator's TDF
//! needs for the (un)solicited application reporting of clause 5.4.11 is configuration, the builder only offers Start and Stop of Traffic;
//! use the generated types for anything else. Every message built here is checked against the Sxc tables by the tests.

use pfcp_msg::ie::{
    ApplicationId, DestinationInterface, Fseid, MeasurementMethod, NetworkInstance, NodeId, PdrId,
    Precedence, ReportingTriggers, SourceInterface, UeIpAddress, UrrId,
};
use pfcp_msg::{CreatePdr, CreateUrr, Pdi, SessionEstablishmentRequest};

use super::rules;

/// What the TDF-C asks of the TDF-U for one TDF session.
#[derive(Debug, Clone)]
pub struct TdfSession {
    pub tdf_c_node_id: NodeId,
    pub tdf_c_f_seid: Fseid,
    /// The UE's address, as the TDF session is tied to it. `None`: a session for unsolicited application reporting that is not linked to a
    /// UE (clause 5.4.11: the PDI then has no UE IP address).
    pub ue_ip: Option<UeIpAddress>,
    /// The application to detect (the Application ID of the ADC rule); `None` detects all traffic of the UE.
    pub application_id: Option<ApplicationId>,
    /// The network instance of the packet data network side, if the TDF-U serves several.
    pub network_instance: Option<NetworkInstance>,
    /// Maximum bit rates in kbps (uplink, downlink) for the session (a QER); `None`: no limit.
    pub mbr_kbps: Option<(u64, u64)>,
    /// Report the start and the stop of the traffic (a URR with the triggers Start of Traffic and Stop of Traffic).
    pub report_traffic_start_stop: bool,
}

fn pdr(
    id: u16,
    source: SourceInterface,
    destination_address: bool,
    s: &TdfSession,
    far: u32,
) -> CreatePdr {
    let mut pdi = Pdi::new(source);
    pdi.network_instance = s
        .network_instance
        .clone()
        .filter(|_| source == SourceInterface::CORE);
    if let Some(mut ue) = s.ue_ip {
        // the UE is the destination of what comes from the packet data network (clause 8.2.62, S/D flag)
        ue.destination = destination_address;
        pdi.ue_ip_address.push(ue);
    }
    pdi.application_id = s.application_id.clone();
    let mut pdr = CreatePdr::new(PdrId(id), pdi);
    pdr.precedence = Some(Precedence(255));
    pdr.far_id = Some(pfcp_msg::ie::FarId(far));
    pdr
}

/// The Session Establishment Request of the TDF-C (clause 7.5.2, Sxc).
pub fn sxc_session_establishment(s: &TdfSession) -> SessionEstablishmentRequest {
    let mut req = SessionEstablishmentRequest::new(s.tdf_c_node_id.clone(), s.tdf_c_f_seid);
    let mut ul = pdr(1, SourceInterface::ACCESS, false, s, 1);
    let mut dl = pdr(2, SourceInterface::CORE, true, s, 2);
    if s.mbr_kbps.is_some() {
        for p in [&mut ul, &mut dl] {
            p.qer_id.push(pfcp_msg::ie::QerId(1));
        }
        req.create_qer.push(rules::qer(1, s.mbr_kbps, None, None));
    }
    if s.report_traffic_start_stop {
        for p in [&mut ul, &mut dl] {
            p.urr_id.push(UrrId(1));
        }
        req.create_urr.push(CreateUrr::new(
            UrrId(1),
            MeasurementMethod::new().with(MeasurementMethod::VOLUM),
            ReportingTriggers::new()
                .with(ReportingTriggers::START)
                .with(ReportingTriggers::STOPT),
        ));
    }
    req.create_pdr = vec![ul, dl];
    req.create_far.push(rules::forward_far(
        1,
        DestinationInterface::CORE,
        s.network_instance.as_ref(),
        None,
    ));
    req.create_far.push(rules::forward_far(
        2,
        DestinationInterface::ACCESS,
        None,
        None,
    ));
    req
}
