//! The IEs that are a set of flag bits: the per-message `PFCP..-Flags` IEs, OCI Flags, PFCP Association Release Request and Node
//! Report Type. Each is a [`Bitmap`](crate::Bitmap) newtype with one constant per bit of the specification (`PfcpSmReqFlags::DROBU`),
//! so unnamed and spare bits survive a decode/encode round trip.

use crate::IeError;
use crate::bitmap::bitmap_ie;

bitmap_ie! {
    /// PFCPSMReq-Flags (clause 8.2.31): flags of the PFCP Session Modification Request.
    PfcpSmReqFlags, type 49, "PFCPSMReq-Flags", min 1;
    @check |s| {
        if s.contains(PfcpSmReqFlags::SUMPC) && s.contains(PfcpSmReqFlags::RUMUC) {
            return Err(IeError::invalid("PFCPSMReq-Flags", "SUMPC and RUMUC shall not both be set (clause 8.2.31)"));
        }
        Ok(())
    }
    /// Bit 1, Drop Buffered Packets: drop everything buffered for the session before applying the FARs' Apply Action.
    DROBU = (5, 1);
    /// Bit 2, Send End Marker Packets towards the old F-TEID when switching to the new one.
    SNDEM = (5, 2);
    /// Bit 3, Query All URRs: return immediate usage reports for all URRs of the session.
    QAURR = (5, 3);
    /// Bit 4, Stop of Usage Measurement to Pause Charging (URRs with ASPOC).
    SUMPC = (5, 4);
    /// Bit 5, Resume of Usage Measurement to Un-pause of Charging (URRs with ASPOC).
    RUMUC = (5, 5);
    /// Bit 6, Delete All DL N3mb and/or N19mb F-TEIDs (MB-UPF).
    DETEID = (5, 6);
    /// Bit 7, HR-SBO Mode (V-UPF acting as local PSA).
    HRSBOM = (5, 7);
}

bitmap_ie! {
    /// PFCPSRRsp-Flags (clause 8.2.32): flags of the PFCP Session Report Response.
    PfcpSrRspFlags, type 50, "PFCPSRRsp-Flags", min 1;
    /// Bit 1, Drop Buffered Packets.
    DROBU = (5, 1);
}

bitmap_ie! {
    /// PFCPSRReq-Flags (clause 8.2.119): flags of the PFCP Session Report Request.
    PfcpSrReqFlags, type 161, "PFCPSRReq-Flags", min 1;
    /// Bit 1, PFCP Session Deleted By the UP function.
    PSDBU = (5, 1);
    /// Bit 2, Pending UL Payload Packet to CP function.
    PPPCP = (5, 2);
}

bitmap_ie! {
    /// PFCPAUReq-Flags (clause 8.2.120): flags of the PFCP Association Update Request.
    PfcpAuReqFlags, type 162, "PFCPAUReq-Flags", min 1;
    /// Bit 1, PFCP Association Release Preparation Start.
    PARPS = (5, 1);
}

bitmap_ie! {
    /// PFCPASRsp-Flags (clause 8.2.134): flags of the PFCP Association Setup Response.
    PfcpAsRspFlags, type 184, "PFCPASRsp-Flags", min 1;
    /// Bit 1, PFCP Session Retained Indication.
    PSREI = (5, 1);
    /// Bit 2, UPF configured for IPUPS Indication.
    UUPSI = (5, 2);
}

bitmap_ie! {
    /// PFCPSEReq-Flags (clause 8.2.136): flags of the PFCP Session Establishment Request.
    PfcpSeReqFlags, type 186, "PFCPSEReq-Flags", min 1;
    /// Bit 1, Restoration Indication: the session to establish restores an existing one.
    RESTI = (5, 1);
    /// Bit 2, Stop of Usage Measurement to Pause Charging.
    SUMPC = (5, 2);
    /// Bit 3, HR-SBO Mode.
    HRSBOM = (5, 3);
    /// Bit 4, Exclude PFCP session from Restoration Indication.
    EPRI = (5, 4);
}

bitmap_ie! {
    /// PFCPASReq-Flags (clause 8.2.178): flags of the PFCP Association Setup Request.
    PfcpAsReqFlags, type 259, "PFCPASReq-Flags", min 1;
    /// Bit 1, UPF configured for IPUPS Indication.
    UUPSI = (5, 1);
}

bitmap_ie! {
    /// PFCPSDRsp-Flags (clause 8.2.215): flags of the PFCP Session Report Response (sent by the CP function).
    PfcpSdRspFlags, type 318, "PFCPSDRsp-Flags", min 1;
    /// Bit 1, Pending Usage Reports Unacknowledged.
    PURU = (5, 1);
}

bitmap_ie! {
    /// OCI Flags (clause 8.2.76): flags for overload control information.
    OciFlags, type 110, "OCI Flags", min 1;
    /// Bit 1, Associate OCI with Node ID.
    AOCI = (5, 1);
}

bitmap_ie! {
    /// PFCP Association Release Request (clause 8.2.77): the UP function asks to release the association.
    PfcpAssociationReleaseRequest, type 111, "PFCP Association Release Request", min 1;
    /// Bit 1, PFCP Association Release Request: the UP function requests the release of the PFCP association.
    SARR = (5, 1);
    /// Bit 2, non-zero Usage Reports for the affected sessions Sent.
    URSS = (5, 2);
}

bitmap_ie! {
    /// Node Report Type (clause 8.2.69): which report a PFCP Node Report Request carries. At least one bit shall be set.
    NodeReportType, type 101, "Node Report Type", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Node Report Type", "at least one bit shall be set (clause 8.2.69)"));
        }
        Ok(())
    }
    /// Bit 1, User Plane Path Failure Report.
    UPFR = (5, 1);
    /// Bit 2, User Plane Path Recovery Report.
    UPRR = (5, 2);
    /// Bit 3, Clock Drift Report.
    CKDR = (5, 3);
    /// Bit 4, GTP-U Path QoS Report.
    GPQR = (5, 4);
    /// Bit 5, peer GTP-U entity Restart Report.
    PURR = (5, 5);
    /// Bit 6, Vendor-Specific Report.
    VSR = (5, 6);
    /// Bit 7, N6 Delay Measurement Report.
    N6DR = (5, 7);
}
