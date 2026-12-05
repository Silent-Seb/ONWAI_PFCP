//! Rule builders shared by the 4G and 5G helpers.

use std::net::{IpAddr, Ipv4Addr};

use pfcp_msg::ie::{
    ApplyAction, DestinationInterface, FarId, Fteid, GateStatus, Gbr, Mbr, MeasurementMethod,
    NetworkInstance, OuterHeaderCreation, OuterHeaderRemoval, OuterHeaderRemovalDescription, PdrId,
    Precedence, QerId, Qfi, ReportingTriggers, SourceInterface, UeAddr, UeIpAddress, UrrId,
    VolumeThreshold, VolumeValues,
};
use pfcp_msg::ie::{IeError, PdnType};
use pfcp_msg::{CreateFar, CreatePdr, CreateQer, CreateUrr, ForwardingParameters, Pdi};

/// A GTP-U tunnel end point of the peer: the TEID and address that the user plane sends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tunnel {
    pub teid: u32,
    pub addr: IpAddr,
}

impl Tunnel {
    pub fn new(teid: u32, addr: IpAddr) -> Self {
        Tunnel { teid, addr }
    }

    /// The Outer Header Creation that puts a GTP-U/UDP/IP header towards this tunnel (clause 8.2.56).
    pub fn outer_header(&self) -> OuterHeaderCreation {
        match self.addr {
            IpAddr::V4(a) => OuterHeaderCreation::gtpu_ipv4(self.teid, a),
            IpAddr::V6(a) => OuterHeaderCreation::gtpu_ipv6(self.teid, a),
        }
    }
}

/// An F-TEID that asks the UP function to allocate the TEID and address (CHOOSE, clause 8.2.3) for IPv4 and/or IPv6.
pub fn choose_teid(ipv4: bool, ipv6: bool) -> Fteid {
    Fteid::Choose {
        ipv4,
        ipv6,
        choose_id: None,
    }
}

/// The Outer Header Removal that matches the GTP-U tunnel of `local`: a GTP-U/UDP/IP header of the IP version(s) it has.
fn removal_for(local: &Fteid) -> OuterHeaderRemoval {
    let v6_only = match local {
        Fteid::Assigned { ipv4, ipv6, .. } => ipv4.is_none() && ipv6.is_some(),
        Fteid::Choose { ipv4, ipv6, .. } => !*ipv4 && *ipv6,
    };
    OuterHeaderRemoval::new(if v6_only {
        OuterHeaderRemovalDescription::GTPU_UDP_IPV6
    } else {
        OuterHeaderRemovalDescription::GTPU_UDP_IPV4
    })
}

/// A PDR for the packets that arrive in a GTP-U tunnel at `local` from the access side (uplink, S1-U or N3, or the S5/S8-U tunnel
/// towards the PGW-U): source interface Access, the tunnel header removed, then handled by `far`.
pub fn tunnel_pdr(
    pdr_id: u16,
    precedence: u32,
    source: SourceInterface,
    local: Fteid,
    far: u32,
) -> CreatePdr {
    let mut pdi = Pdi::new(source);
    pdi.local_f_teid = Some(local);
    let mut pdr = CreatePdr::new(PdrId(pdr_id), pdi);
    pdr.precedence = Some(Precedence(precedence));
    pdr.outer_header_removal = Some(removal_for(&local));
    pdr.far_id = Some(FarId(far));
    pdr
}

/// A PDR for the packets that come from the core side, such as the SGi or N6 network, for the UE address `ue_ip` (the **destination**
/// address of these packets, hence the S/D flag of the UE IP Address IE is set, clause 8.2.62) in the network instance `network`.
pub fn downlink_pdr(
    pdr_id: u16,
    precedence: u32,
    network: Option<&NetworkInstance>,
    ue_ip: Option<UeIpAddress>,
    far: u32,
) -> CreatePdr {
    let mut pdi = Pdi::new(SourceInterface::CORE);
    pdi.network_instance = network.cloned();
    if let Some(mut ue) = ue_ip {
        ue.destination = true;
        pdi.ue_ip_address.push(ue);
    }
    let mut pdr = CreatePdr::new(PdrId(pdr_id), pdi);
    pdr.precedence = Some(Precedence(precedence));
    pdr.far_id = Some(FarId(far));
    pdr
}

/// A UE IP Address with an IPv4 address (to match or to assign).
pub fn ue_ipv4(addr: Ipv4Addr) -> UeIpAddress {
    let mut ue = UeIpAddress::new();
    ue.ipv4 = Some(UeAddr::Address(addr));
    ue
}

/// Does the UE IP Address fit the PDN type (clause 8.2.79 for the types)? An IPv4 session has an IPv4 address and no IPv6 one, an
/// IPv6 session the other way round, an IPv4v6 session at least one of them; the builders of this module are for these IP types (a
/// Non-IP or Ethernet session has no UE IP Address in its rules).
pub fn check_pdn_type(pdn_type: PdnType, ue: &UeIpAddress) -> Result<(), IeError> {
    let (v4, v6) = (ue.ipv4.is_some(), ue.ipv6.is_some());
    let ok = match pdn_type {
        PdnType::IPV4 => v4 && !v6,
        PdnType::IPV6 => v6 && !v4,
        PdnType::IPV4V6 => v4 || v6,
        _ => {
            return Err(IeError::invalid(
                "PDN Type",
                "the session builders are for IPv4, IPv6 and IPv4v6 sessions",
            ));
        }
    };
    if ok {
        Ok(())
    } else {
        Err(IeError::invalid(
            "UE IP Address",
            "does not fit the PDN type (IPv4: an IPv4 address only; IPv6: an IPv6 address only; IPv4v6: at least one)",
        ))
    }
}

/// A UE IP Address that asks the UP function to allocate an IPv4 address (CHOOSE).
pub fn ue_ipv4_choose() -> UeIpAddress {
    let mut ue = UeIpAddress::new();
    ue.ipv4 = Some(UeAddr::Choose);
    ue
}

/// A FAR that forwards to `destination`, optionally into the network instance `network` and through a GTP-U tunnel (`tunnel`).
pub fn forward_far(
    far_id: u32,
    destination: DestinationInterface,
    network: Option<&NetworkInstance>,
    tunnel: Option<Tunnel>,
) -> CreateFar {
    let mut far = CreateFar::new(FarId(far_id), ApplyAction::new().with(ApplyAction::FORW));
    let mut fwd = ForwardingParameters::new();
    fwd.destination_interface = Some(destination);
    fwd.network_instance = network.cloned();
    fwd.outer_header_creation = tunnel.map(|t| t.outer_header());
    far.forwarding_parameters = Some(fwd);
    far
}

/// A FAR that drops (`buffer == false`) or buffers (`true`, with the CP function notified of the first downlink packet) the packets, for
/// the time the tunnel towards the access side is not known (clause 5.2.1, Apply Action).
pub fn hold_far(far_id: u32, buffer: bool) -> CreateFar {
    let action = if buffer {
        ApplyAction::new()
            .with(ApplyAction::BUFF)
            .with(ApplyAction::NOCP)
    } else {
        ApplyAction::new().with(ApplyAction::DROP)
    };
    CreateFar::new(FarId(far_id), action)
}

/// A QER with open gates and the given maximum and guaranteed bit rates (kbps, uplink then downlink) and, in 5GS, the QFI.
pub fn qer(
    qer_id: u32,
    mbr_kbps: Option<(u64, u64)>,
    gbr_kbps: Option<(u64, u64)>,
    qfi: Option<u8>,
) -> CreateQer {
    let mut q = CreateQer::new();
    q.qer_id = Some(QerId(qer_id));
    q.gate_status = Some(GateStatus::OPEN);
    q.maximum_bitrate = mbr_kbps.map(|(ul_kbps, dl_kbps)| Mbr { ul_kbps, dl_kbps });
    q.guaranteed_bitrate = gbr_kbps.map(|(ul_kbps, dl_kbps)| Gbr { ul_kbps, dl_kbps });
    q.qos_flow_identifier = qfi.map(Qfi);
    q
}

/// A URR that measures the volume and reports when `total_octets` have been transferred (reporting trigger VOLTH).
pub fn volume_urr(urr_id: u32, total_octets: u64) -> CreateUrr {
    let mut urr = CreateUrr::new(
        UrrId(urr_id),
        MeasurementMethod::new().with(MeasurementMethod::VOLUM),
        ReportingTriggers::new().with(ReportingTriggers::VOLTH),
    );
    urr.volume_threshold = Some(VolumeThreshold(VolumeValues {
        total: Some(total_octets),
        uplink: None,
        downlink: None,
    }));
    urr
}

/// The update of a downlink FAR once the tunnel towards the access side is known (the eNodeB's S1-U TEID after the Modify Bearer
/// Request, the gNB's N3 TEID after the PDU Session Resource Setup Response): forward to `destination` through `tunnel`. If the FAR
/// was dropping or buffering the packets, this makes it forward (clause 7.5.4.3, Update FAR).
pub fn update_downlink_far(
    far_id: u32,
    destination: DestinationInterface,
    tunnel: Tunnel,
) -> pfcp_msg::UpdateFar {
    let mut far = pfcp_msg::UpdateFar::new(FarId(far_id));
    far.apply_action = Some(ApplyAction::new().with(ApplyAction::FORW));
    let mut p = pfcp_msg::UpdateForwardingParameters::new();
    p.destination_interface = Some(destination);
    p.outer_header_creation = Some(tunnel.outer_header());
    far.update_forwarding_parameters = Some(p);
    far
}
