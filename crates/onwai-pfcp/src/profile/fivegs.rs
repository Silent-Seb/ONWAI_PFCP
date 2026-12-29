//! 5GS (TS 23.501, 23.502): the N4 messages of the SMF towards the UPF for a PDU session, and the reports of the UPF.
//!
//! Rule IDs of the PDU session builder: PDR 1 / FAR 1 uplink (N3 to N6), PDR 2 / FAR 2 downlink (N6 to N3), QER 1 for the session and
//! flow, URR 1 for the volume.

use pfcp_msg::ie::IeError;
use pfcp_msg::ie::{
    ApnDnn, DestinationInterface, EndTime, Fseid, Fteid, NetworkInstance, NodeId, NtpTimestamp,
    PdnType, QerId, Qfi, ReportType, Snssai, SnssaiIe, SourceInterface, StartTime, UeIpAddress,
    UrSeqn, UrrId, UsageReportTrigger, VolumeMeasurement,
};
use pfcp_msg::ie::{PdrId, Precedence};
use pfcp_msg::{
    CreateFar, CreatePdr, DownlinkDataReport, SessionDeletionRequest, SessionEstablishmentRequest,
    SessionModificationRequest, SessionReportRequest, UsageReportSessionDeletionResponse,
    UsageReportSessionReportRequest,
};

use super::rules::{self, Tunnel};

/// What the SMF asks of the UPF for a PDU session.
#[derive(Debug, Clone)]
pub struct PduSession<'a> {
    pub smf_node_id: NodeId,
    pub smf_f_seid: Fseid,
    pub dnn: &'a str,
    pub pdn_type: PdnType,
    /// The UE's address: assigned by the SMF ([`rules::ue_ipv4`]) or chosen by the UPF ([`rules::ue_ipv4_choose`]).
    pub ue_ip: UeIpAddress,
    pub s_nssai: Option<Snssai>,
    /// The QoS flow of the default QoS rule.
    pub qfi: u8,
    /// The N3 tunnel end point of the UPF (uplink from the gNB): CHOOSE or assigned.
    pub n3_local: Fteid,
    /// The N3 tunnel end point of the gNB; `None` until the PDU Session Resource Setup Response gives it: downlink packets are
    /// buffered meanwhile.
    pub gnb: Option<Tunnel>,
    /// Session-AMBR in kbps (uplink, downlink), enforced by the UPF through the QER.
    pub session_ambr_kbps: Option<(u64, u64)>,
    /// Report to the SMF after this many octets in total.
    pub volume_threshold: Option<u64>,
}

/// The Session Establishment Request of the SMF (clause 7.5.2, N4).
pub fn pdu_session_establishment(
    s: &PduSession<'_>,
) -> Result<SessionEstablishmentRequest, IeError> {
    rules::check_pdn_type(s.pdn_type, &s.ue_ip)?;
    let dnn = NetworkInstance::from_dotted(s.dnn)?;
    let mut req = SessionEstablishmentRequest::new(s.smf_node_id.clone(), s.smf_f_seid);
    req.apn_dnn = Some(ApnDnn::from_dotted(s.dnn)?);
    req.pdn_type = Some(s.pdn_type);
    req.s_nssai = s.s_nssai.map(SnssaiIe);
    let mut ul = rules::tunnel_pdr(1, 255, SourceInterface::ACCESS, s.n3_local, 1);
    ul.pdi.qfi.push(Qfi(s.qfi));
    ul.pdi.network_instance = None;
    let mut dl = rules::downlink_pdr(2, 255, Some(&dnn), Some(s.ue_ip), 2);
    dl.pdi.qfi.push(Qfi(s.qfi));
    for p in [&mut ul, &mut dl] {
        p.qer_id.push(QerId(1));
    }
    if let Some(v) = s.volume_threshold {
        for p in [&mut ul, &mut dl] {
            p.urr_id.push(UrrId(1));
        }
        req.create_urr.push(rules::volume_urr(1, v));
    }
    req.create_pdr = vec![ul, dl];
    req.create_far.push(rules::forward_far(
        1,
        DestinationInterface::CORE,
        Some(&dnn),
        None,
    ));
    req.create_far.push(match s.gnb {
        Some(t) => rules::forward_far(2, DestinationInterface::ACCESS, None, Some(t)),
        None => rules::hold_far(2, true),
    });
    req.create_qer
        .push(rules::qer(1, s.session_ambr_kbps, None, Some(s.qfi)));
    Ok(req)
}

/// The Session Modification Request after the PDU Session Resource Setup Response: the gNB's N3 tunnel is known, the downlink FAR (2)
/// forwards from now on.
pub fn gnb_tunnel_update(gnb: Tunnel) -> SessionModificationRequest {
    let mut m = SessionModificationRequest::new();
    m.update_far.push(rules::update_downlink_far(
        2,
        DestinationInterface::ACCESS,
        gnb,
    ));
    m
}

/// A branch of an **uplink classifier** (clause 5.2.4 of TS 23.501, UL CL): uplink packets from the access side that match `flow`
/// (an IPFilterRule such as `permit out ip from any to 198.51.100.0/24`) are sent into the local data network `local_dnn`, while the
/// rest follows the PDR 1 / FAR 1 of the PDU session. The PDR has a better (smaller) precedence than PDR 1.
///
/// Returns the PDR (ID `pdr_id`) and the FAR (ID `far_id`) to add to the session in a Session Modification Request.
pub fn ul_cl_branch(
    pdr_id: u16,
    far_id: u32,
    n3_local: Fteid,
    flow: &str,
    local_dnn: &str,
    qfi: u8,
) -> Result<(CreatePdr, CreateFar), IeError> {
    let local = NetworkInstance::from_dotted(local_dnn)?;
    let mut pdr = rules::tunnel_pdr(pdr_id, 100, SourceInterface::ACCESS, n3_local, far_id);
    pdr.pdi.qfi.push(Qfi(qfi));
    pdr.pdi.sdf_filter.push(pfcp_msg::ie::SdfFilter {
        flow_description: Some(flow.as_bytes().to_vec()),
        ..Default::default()
    });
    pdr.precedence = Some(Precedence(100));
    pdr.pdr_id = PdrId(pdr_id);
    pdr.qer_id.push(QerId(1));
    let far = rules::forward_far(far_id, DestinationInterface::CORE, Some(&local), None);
    Ok((pdr, far))
}

/// The Session Deletion Request of the SMF: carries nothing, the header SEID names the session.
pub fn session_deletion() -> SessionDeletionRequest {
    SessionDeletionRequest::new()
}

/// A volume usage report for a URR (clause 7.5.8.3 / 7.5.7.2): `trigger` says why it is sent, `seqn` is the report's sequence number
/// for this URR (UR-SEQN, starting at 0), the volumes are in octets. `period` is when the collection of the information started and
/// ended (Start Time, End Time): "shall be present, except if the Usage Report Trigger indicates 'Start of Traffic', 'Stop of Traffic'
/// or 'MAC Addresses Reporting'" (Table 7.5.8.3-1), so pass `None` only for those triggers (the message is refused otherwise).
pub fn usage_report(
    urr: u32,
    seqn: u32,
    trigger: UsageReportTrigger,
    volume: VolumeMeasurement,
    period: Option<(NtpTimestamp, NtpTimestamp)>,
) -> UsageReportSessionReportRequest {
    let mut u = UsageReportSessionReportRequest::new(UrrId(urr), UrSeqn(seqn), trigger);
    u.volume_measurement = Some(volume);
    if let Some((start, end)) = period {
        u.start_time = Some(StartTime(start));
        u.end_time = Some(EndTime(end));
    }
    u
}

/// The usage report of the Session Deletion Response (the final report of a URR, trigger TERMR). `period` is the Start Time and End Time
/// of the collection, which this report always carries (Table 7.5.7.2-1).
pub fn final_usage_report(
    urr: u32,
    seqn: u32,
    volume: VolumeMeasurement,
    period: (NtpTimestamp, NtpTimestamp),
) -> UsageReportSessionDeletionResponse {
    let mut u = UsageReportSessionDeletionResponse::new(
        UrrId(urr),
        UrSeqn(seqn),
        UsageReportTrigger::new().with(UsageReportTrigger::TERMR),
    );
    u.volume_measurement = Some(volume);
    u.start_time = Some(StartTime(period.0));
    u.end_time = Some(EndTime(period.1));
    u
}

/// The Session Report Request that tells the SMF that downlink data arrived for a session without a downlink path (the UE is idle):
/// report type DLDR, the PDR that received it and the QFI of the flow (clause 7.5.8.2). The SMF then has the AMF page the UE.
pub fn downlink_data_notification(pdr_id: u16, qfi: Option<u8>) -> SessionReportRequest {
    let mut r = SessionReportRequest::new(ReportType::new().with(ReportType::DLDR));
    let mut d = DownlinkDataReport::new();
    d.pdr_id.push(PdrId(pdr_id));
    if let Some(q) = qfi {
        d.downlink_data_service_information
            .push(pfcp_msg::ie::DownlinkDataServiceInformation {
                paging_policy_indication: None,
                qfi: Some(Qfi(q)),
                ..Default::default()
            });
    }
    r.downlink_data_report = Some(d);
    r
}

/// The Session Report Request with usage reports (report type USAR), sent when a URR's trigger fires.
pub fn usage_notification(reports: Vec<UsageReportSessionReportRequest>) -> SessionReportRequest {
    let mut r = SessionReportRequest::new(ReportType::new().with(ReportType::USAR));
    r.usage_report = reports;
    r
}
