//! 4G CUPS (TS 23.214): the sessions of the SGW-U and the PGW-U, with the control plane in the SGW-C and PGW-C (Sxa and Sxb). Sxc (a TDF-U) has its own
//! builder in [`super::tdf`].
//!
//! The tunnel model of an EPS bearer in the user plane function:
//!
//! ```text
//!   eNodeB --S1-U--> [SGW-U] --S5/S8-U--> [PGW-U] --SGi--> PDN
//!        Access PDR1 -> FAR1 Core        Access PDR1 -> FAR1 Core
//!        Core   PDR2 -> FAR2 Access      Core   PDR2 -> FAR2 Access
//! ```
//!
//! Rule IDs are fixed: PDR 1 / FAR 1 uplink, PDR 2 / FAR 2 downlink, QER 1, URR 1.

use pfcp_msg::ie::IeError;
use pfcp_msg::ie::{
    ApnDnn, DestinationInterface, Fseid, Fteid, NetworkInstance, NodeId, PdnType, SourceInterface,
    UeIpAddress,
};
use pfcp_msg::wire::Seid;
use pfcp_msg::{SessionDeletionRequest, SessionEstablishmentRequest, SessionModificationRequest};

use super::rules::{self, Tunnel};

/// What the SGW-C asks of the SGW-U for one bearer (Sxa).
#[derive(Debug, Clone)]
pub struct SgwBearer {
    pub sgw_c_node_id: NodeId,
    pub sgw_c_f_seid: Fseid,
    /// The S1-U tunnel end point of the SGW-U (uplink from the eNodeB): CHOOSE ([`rules::choose_teid`]) or assigned.
    pub s1u_local: Fteid,
    /// The S5/S8-U tunnel end point of the SGW-U (downlink from the PGW-U).
    pub s5u_local: Fteid,
    /// The S5/S8-U tunnel end point of the PGW-U (uplink destination).
    pub pgw: Tunnel,
    /// The S1-U tunnel end point of the eNodeB; `None` until the Modify Bearer Request gives it: the downlink packets are then
    /// buffered (the SGW-C is notified of the first one, which makes it page the UE).
    pub enb: Option<Tunnel>,
}

/// The Session Establishment Request of the SGW-C for a bearer (clause 7.5.2, Sxa).
pub fn sxa_session_establishment(b: &SgwBearer) -> SessionEstablishmentRequest {
    let mut req = SessionEstablishmentRequest::new(b.sgw_c_node_id.clone(), b.sgw_c_f_seid);
    let mut ul = rules::tunnel_pdr(1, 255, SourceInterface::ACCESS, b.s1u_local, 1);
    let mut dl = rules::tunnel_pdr(2, 255, SourceInterface::CORE, b.s5u_local, 2);
    // Precedence and QERs are not part of Sxa (Tables 7.5.2.2-1 and 7.5.2.1-1: they apply to Sxb, Sxc and N4): the SGW-U has two
    // tunnels and forwards, the bit rates are enforced by the PGW-U
    ul.precedence = None;
    dl.precedence = None;
    req.create_pdr = vec![ul, dl];
    req.create_far.push(rules::forward_far(
        1,
        DestinationInterface::CORE,
        None,
        Some(b.pgw),
    ));
    req.create_far.push(match b.enb {
        Some(t) => rules::forward_far(2, DestinationInterface::ACCESS, None, Some(t)),
        None => rules::hold_far(2, true),
    });
    req
}

/// What the PGW-C asks of the PGW-U for one PDN connection's bearer (Sxb).
#[derive(Debug, Clone)]
pub struct PgwBearer<'a> {
    pub pgw_c_node_id: NodeId,
    pub pgw_c_f_seid: Fseid,
    /// The access point name; also the network instance of the SGi side.
    pub apn: &'a str,
    pub pdn_type: PdnType,
    /// The UE's address: assigned by the PGW-C ([`rules::ue_ipv4`]) or to be chosen by the PGW-U ([`rules::ue_ipv4_choose`]).
    pub ue_ip: UeIpAddress,
    /// The S5/S8-U tunnel end point of the PGW-U (uplink from the SGW-U).
    pub s5u_local: Fteid,
    /// The S5/S8-U tunnel end point of the SGW-U; `None` until known.
    pub sgw: Option<Tunnel>,
    pub mbr_kbps: Option<(u64, u64)>,
    pub gbr_kbps: Option<(u64, u64)>,
    /// Report to the PGW-C after this many octets in total (for charging).
    pub volume_threshold: Option<u64>,
}

/// The Session Establishment Request of the PGW-C for a bearer (clause 7.5.2, Sxb).
pub fn sxb_session_establishment(
    b: &PgwBearer<'_>,
) -> Result<SessionEstablishmentRequest, IeError> {
    rules::check_pdn_type(b.pdn_type, &b.ue_ip)?;
    let apn = NetworkInstance::from_dotted(b.apn)?;
    let mut req = SessionEstablishmentRequest::new(b.pgw_c_node_id.clone(), b.pgw_c_f_seid);
    req.apn_dnn = Some(ApnDnn::from_dotted(b.apn)?);
    req.pdn_type = Some(b.pdn_type);
    let mut ul = rules::tunnel_pdr(1, 255, SourceInterface::ACCESS, b.s5u_local, 1);
    let mut dl = rules::downlink_pdr(2, 255, Some(&apn), Some(b.ue_ip), 2);
    for p in [&mut ul, &mut dl] {
        p.qer_id.push(pfcp_msg::ie::QerId(1));
    }
    if let Some(v) = b.volume_threshold {
        for p in [&mut ul, &mut dl] {
            p.urr_id.push(pfcp_msg::ie::UrrId(1));
        }
        req.create_urr.push(rules::volume_urr(1, v));
    }
    req.create_pdr = vec![ul, dl];
    req.create_far.push(rules::forward_far(
        1,
        DestinationInterface::CORE,
        Some(&apn),
        None,
    ));
    req.create_far.push(match b.sgw {
        Some(t) => rules::forward_far(2, DestinationInterface::ACCESS, None, Some(t)),
        None => rules::hold_far(2, true),
    });
    req.create_qer
        .push(rules::qer(1, b.mbr_kbps, b.gbr_kbps, None));
    Ok(req)
}

/// The Session Modification Request that gives the user plane function the tunnel for the downlink once the peer's TEID is known (the
/// eNodeB's after the Modify Bearer Request on S11, the SGW-U's after the Create Session Response on S5/S8): the downlink FAR (2)
/// forwards from now on.
pub fn downlink_tunnel_update(tunnel: Tunnel) -> SessionModificationRequest {
    let mut m = SessionModificationRequest::new();
    m.update_far.push(rules::update_downlink_far(
        2,
        DestinationInterface::ACCESS,
        tunnel,
    ));
    m
}

/// The Session Deletion Request (clause 7.5.6): carries nothing; the SEID of the header says which session, the response brings the
/// final usage reports.
pub fn session_deletion() -> SessionDeletionRequest {
    SessionDeletionRequest::new()
}

/// The SEID for the header of the first message of a session: always 0 (clause 7.2.2.4.2).
pub const ESTABLISHMENT_SEID: Seid = Seid(0);
