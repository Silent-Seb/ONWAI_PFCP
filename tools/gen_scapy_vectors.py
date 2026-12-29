#!/usr/bin/env python3
"""Make crates/pfcp-msg/tests/vectors/scapy.txt: PFCP messages built with scapy's PFCP layer, an implementation that is independent of
this library (it is not used by any test; the vectors are committed). The messages are chosen and filled in from the clauses of
TS 29.244, not from scapy's examples.

    PYTHONPATH=<dir with scapy unzipped> python3 tools/gen_scapy_vectors.py > crates/pfcp-msg/tests/vectors/scapy.txt

scapy is GPL-2.0: only its output (octets, no code) is committed. The host has no pip: unzip the wheel of scapy 2.8.0 from PyPI
(sha256 abf855145ee829a42b2eb28983cd6a0a52b12a31d3f861cb7be36791195ed9aa) and point PYTHONPATH at it. (`-I` ignores PYTHONPATH:
run as `PYTHONPATH=... python3 tools/gen_scapy_vectors.py` unless the unzipped scapy is on sys.path another way.)

Line format: `<name> | <interface> | <hex>`; the interface is the reference point whose tables the message follows.
"""
import sys

from scapy.contrib.pfcp import *  # noqa: F401,F403


MESSAGES = {
    1: PFCPHeartbeatRequest, 2: PFCPHeartbeatResponse, 5: PFCPAssociationSetupRequest, 6: PFCPAssociationSetupResponse,
    9: PFCPAssociationReleaseRequest, 50: PFCPSessionEstablishmentRequest, 51: PFCPSessionEstablishmentResponse,
    52: PFCPSessionModificationRequest, 53: PFCPSessionModificationResponse, 54: PFCPSessionDeletionRequest,
    55: PFCPSessionDeletionResponse, 56: PFCPSessionReportRequest, 57: PFCPSessionReportResponse,
}  # noqa: F405


def node(seq, mt, *ies, seid=None, mp=None):
    """The datagram of message type `mt` with these IEs (a header with SEID if `seid` is given)."""
    p = PFCP(version=1, S=0 if seid is None else 1, message_type=mt, seq=seq, seid=seid or 0)
    if mp is not None:
        p.MP = 1
        p.priority = mp
    return bytes(p / MESSAGES[mt](IE_list=list(ies)))


def out(name, interface, data):
    print(f"{name} | {interface} | {data.hex()}")


NODE_CP = IE_NodeId(id_type=0, ipv4="192.0.2.1")
NODE_UP = IE_NodeId(id_type=0, ipv4="192.0.2.2")
FSEID_CP = IE_FSEID(v4=1, seid=0x1001, ipv4="192.0.2.1")
FSEID_UP = IE_FSEID(v4=1, seid=0x2001, ipv4="192.0.2.2")


def n4_establishment():
    ul_pdi = IE_PDI(IE_list=[
        IE_SourceInterface(interface="Access"),
        IE_FTEID(V4=1, TEID=0x01000001, ipv4="192.0.2.2"),
        IE_NetworkInstance(instance=b"internet"),
        IE_QFI(QFI=9),
    ])
    dl_pdi = IE_PDI(IE_list=[
        IE_SourceInterface(interface="Core"),
        IE_NetworkInstance(instance=b"internet"),
        IE_UE_IP_Address(V4=1, SD=1, ipv4="10.45.0.7"),
        IE_QFI(QFI=9),
    ])
    pdrs = [
        IE_CreatePDR(IE_list=[IE_PDR_Id(id=1), IE_Precedence(precedence=255), ul_pdi,
                              IE_OuterHeaderRemoval(header=0), IE_FAR_Id(id=1), IE_URR_Id(id=1), IE_QER_Id(id=1)]),
        IE_CreatePDR(IE_list=[IE_PDR_Id(id=2), IE_Precedence(precedence=255), dl_pdi,
                              IE_FAR_Id(id=2), IE_URR_Id(id=1), IE_QER_Id(id=1)]),
    ]
    fars = [
        IE_CreateFAR(IE_list=[IE_FAR_Id(id=1), IE_ApplyAction(FORW=1), IE_ForwardingParameters(IE_list=[
            IE_DestinationInterface(interface="Core"), IE_NetworkInstance(instance=b"internet")])]),
        IE_CreateFAR(IE_list=[IE_FAR_Id(id=2), IE_ApplyAction(BUFF=1, NOCP=1)]),
    ]
    qer = IE_CreateQER(IE_list=[IE_QER_Id(id=1), IE_GateStatus(ul="OPEN", dl="OPEN"), IE_MBR(ul=100000, dl=200000), IE_QFI(QFI=9)])
    urr = IE_CreateURR(IE_list=[IE_URR_Id(id=1), IE_MeasurementMethod(VOLUM=1), IE_ReportingTriggers(volume_threshold=1),
                                IE_VolumeThreshold(TOVOL=1, total=10_000_000)])
    return node(1, 50, NODE_CP, FSEID_CP, *pdrs, *fars, qer, urr, IE_PDNType(pdn_type=1),  # scapy 2.8.0 names 0 "IPv4"; Table 8.2.79-1 says 1
                IE_APN_DNN(apn_dnn=b"internet"), seid=0)


def sxa_establishment():
    ul = IE_CreatePDR(IE_list=[IE_PDR_Id(id=1), IE_PDI(IE_list=[IE_SourceInterface(interface="Access"),
                               IE_FTEID(V4=1, CH=1)]), IE_OuterHeaderRemoval(header=0), IE_FAR_Id(id=1)])
    dl = IE_CreatePDR(IE_list=[IE_PDR_Id(id=2), IE_PDI(IE_list=[IE_SourceInterface(interface="Core"),
                               IE_FTEID(V4=1, CH=1)]), IE_OuterHeaderRemoval(header=0), IE_FAR_Id(id=2)])
    far1 = IE_CreateFAR(IE_list=[IE_FAR_Id(id=1), IE_ApplyAction(FORW=1), IE_ForwardingParameters(IE_list=[
        IE_DestinationInterface(interface="Core"),
        IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=0x50000001, ipv4="192.0.2.50")])])
    far2 = IE_CreateFAR(IE_list=[IE_FAR_Id(id=2), IE_ApplyAction(BUFF=1, NOCP=1)])
    return node(1, 50, NODE_CP, FSEID_CP, ul, dl, far1, far2, seid=0)


def main():
    # node related
    out("heartbeat_request", "N4", node(1, 1, IE_RecoveryTimeStamp(timestamp=0xE0000001)))
    out("heartbeat_response", "N4", node(1, 2, IE_RecoveryTimeStamp(timestamp=0xE0000002)))
    out("association_setup_request_cp", "N4", node(2, 5, NODE_CP, IE_RecoveryTimeStamp(timestamp=0xE0000001),
                                                    IE_CPFunctionFeatures(LOAD=1, OVRL=1)))
    out("association_setup_response_up", "N4", node(2, 6, NODE_UP, IE_Cause(cause=1), IE_RecoveryTimeStamp(timestamp=0xE0000002),
                                                     IE_UPFunctionFeatures(FTUP=1, PFDM=1)))
    out("association_release_request", "N4", node(3, 9, NODE_CP))
    # session related
    out("session_establishment_request_n4", "N4", n4_establishment())
    out("session_establishment_request_sxa", "Sxa", sxa_establishment())
    out("session_establishment_response", "N4", node(1, 51, IE_Cause(cause=1), NODE_UP, FSEID_UP,
        IE_CreatedPDR(IE_list=[IE_PDR_Id(id=1), IE_FTEID(V4=1, TEID=0x01000001, ipv4="192.0.2.2")]), seid=0x1001))
    out("session_establishment_rejection", "N4", node(1, 51, IE_Cause(cause=69), NODE_UP, IE_OffendingIE(type=1), seid=0x1001))
    out("session_modification_request", "N4", node(2, 52, IE_UpdateFAR(IE_list=[IE_FAR_Id(id=2), IE_ApplyAction(FORW=1),
        IE_UpdateForwardingParameters(IE_list=[IE_DestinationInterface(interface="Access"),
            IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=0xABCD, ipv4="198.51.100.9")])]), seid=0x2001))
    out("session_modification_response", "N4", node(2, 53, IE_Cause(cause=1), seid=0x1001))
    out("session_report_request_dldr", "N4", node(5, 56, IE_ReportType(DLDR=1), IE_DownlinkDataReport(IE_list=[
        IE_PDR_Id(id=2), IE_DownlinkDataServiceInformation(QFII=1, qfi_val=9)]), seid=0x1001))
    out("session_report_request_usar_load_overload", "N4", node(6, 56, IE_ReportType(USAR=1),
        IE_UsageReport_SRR(IE_list=[IE_URR_Id(id=1), IE_UR_SEQN(number=0), IE_UsageReportTrigger(VOLTH=1),
                                    IE_StartTime(timestamp=1000), IE_EndTime(timestamp=2000),
                                    IE_VolumeMeasurement(TOVOL=1, ULVOL=1, DLVOL=1, total=3000, uplink=1000, downlink=2000)]),
        IE_LoadControlInformation(IE_list=[IE_SequenceNumber(number=7), IE_Metric(metric=40)]),
        IE_OverloadControlInformation(IE_list=[IE_SequenceNumber(number=3), IE_Metric(metric=20),
                                               IE_Timer(timer_unit="1 minute", timer_value=2)]),
        seid=0x1001, mp=3))
    out("session_report_response", "N4", node(5, 57, IE_Cause(cause=1), seid=0x2001))
    out("session_deletion_request", "N4", node(3, 54, seid=0x2001))
    out("session_deletion_response_usage", "N4", node(3, 55, IE_Cause(cause=1),
        IE_UsageReport_SDR(IE_list=[IE_URR_Id(id=1), IE_UR_SEQN(number=1), IE_UsageReportTrigger(TERMR=1),
                                    IE_StartTime(timestamp=1000), IE_EndTime(timestamp=2000),
                                    IE_VolumeMeasurement(TOVOL=1, total=4096)]), seid=0x1001))


if __name__ == "__main__":
    main()
