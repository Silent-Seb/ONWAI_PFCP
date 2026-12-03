//! Time Sensitive Communication / TSN / DetNet bridge and router information (clauses 8.2.140 to 8.2.150, 8.2.218) and the two opaque
//! management containers.

use crate::IeError;
use crate::bitmap::bitmap_ie;
use crate::macros::{bytes_ie, int_ie};

bitmap_ie! {
    /// Create Bridge/Router Info (clause 8.2.140): asks the UPF to report bridge or router information.
    CreateBridgeRouterInfo, type 194, "Create Bridge/Router Info", min 1;
    /// Bit 1, Bridge Information Indication: report a DS-TT port number and the 5GS User Plane Node ID.
    BII = (5, 1);
    /// Bit 2, Router Information Indication: report a port number for the PDU Session and the 5GS User Plane Node ID.
    RII = (5, 2);
}

int_ie! {
    /// Port Number (clause 8.2.141): for TSN an Unsigned16 in octets 7-8 with octets 5-6 zero, for DetNet an Unsigned32; read as one
    /// 32-bit value either way.
    PortNumber, type 196, "Port Number", u32
}

int_ie! {
    /// NW-TT Port Number (clause 8.2.142): same encoding as [`PortNumber`].
    NwTtPortNumber, type 197, "NW-TT Port Number", u32
}

bytes_ie! {
    /// Port Management Information Container (clause 8.2.144): an opaque Port management message of TS 24.539 clause 8.
    PortManagementInformationContainer, type 202, "Port Management Information Container"
}

bytes_ie! {
    /// User Plane Node Management Information Container (clause 8.2.182): an opaque User plane node management message of TS 24.539
    /// clause 9.
    UserPlaneNodeManagementInformationContainer, type 266, "User Plane Node Management Information Container"
}

bitmap_ie! {
    /// Requested Clock Drift Information (clause 8.2.145): which clock drift information to report. At least one bit shall be set.
    RequestedClockDriftInformation, type 204, "Requested Clock Drift Information", min 1;
    @check |s| {
        if s.is_empty() {
            return Err(IeError::invalid("Requested Clock Drift Information", "at least one bit shall be set"));
        }
        Ok(())
    }
    /// Bit 1, Request to Report Time Offset (when the Time Offset Threshold is exceeded).
    RRTO = (5, 1);
    /// Bit 2, Request to Report Cumulative RateRatio (when the cumulative RateRatio Threshold is exceeded).
    RRCR = (5, 2);
}

int_ie! {
    /// Time Domain Number (clause 8.2.146): an external timing domain number.
    TimeDomainNumber, type 206, "Time Domain Number", u8
}

int_ie! {
    /// Time Offset Threshold (clause 8.2.147): a signed 64-bit value in nanoseconds.
    TimeOffsetThreshold, type 207, "Time Offset Threshold", i64
}

int_ie! {
    /// Cumulative rateRatio Threshold (clause 8.2.148): the IEEE 802.1AS-2020 cumulativeRateRatio, an Integer32 equal to
    /// `(rateRatio - 1.0) * 2^41`.
    CumulativeRateRatioThreshold, type 208, "Cumulative rateRatio Threshold", i32
}

int_ie! {
    /// Time Offset Measurement (clause 8.2.149): the offset between the 5GS clock and the external time domain, signed 64-bit
    /// nanoseconds.
    TimeOffsetMeasurement, type 209, "Time Offset Measurement", i64
}

int_ie! {
    /// Cumulative rateRatio Measurement (clause 8.2.150): the measured IEEE 802.1AS-2020 cumulativeRateRatio, an Integer32.
    CumulativeRateRatioMeasurement, type 210, "Cumulative rateRatio Measurement", i32
}

bitmap_ie! {
    /// Configured Time Domain (clause 8.2.218).
    ConfiguredTimeDomain, type 321, "Configured Time Domain", min 1;
    /// Bit 1, Configured Time Domain Indicator: the Time Domain Number configured to the NW-TT(s) is used.
    CTDI = (5, 1);
}
