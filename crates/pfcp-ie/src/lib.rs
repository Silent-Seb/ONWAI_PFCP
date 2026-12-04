//! The leaf information elements of PFCP (3GPP TS 29.244 clause 8.2), one Rust type per IE with its encoder and decoder.
//!
//! Every IE implements [`Ie`]: a `TYPE` (Table 8.1.2-1), `decode_value` / `encode_value` for the octets after the 4-octet IE header,
//! and `decode` / `encode` that handle the header. Grouped IEs (messages, "Create PDR", ...) are not here; the generated `pfcp-msg`
//! crate builds them from these.
//!
//! All 284 non-grouped IE types of Table 8.1.2-1 are here ([`IMPLEMENTED`] lists them): identity, node and association level IEs
//! ([`Cause`], [`NodeId`], [`Fseid`], [`Fteid`], [`FqCsid`], [`RecoveryTimeStamp`], [`UpFunctionFeatures`] / [`CpFunctionFeatures`] with
//! every bit of the Rel-20 tables), packet detection, forwarding and QoS, usage reporting and monitoring, ATSSS, MBS, TSC/TSN and the
//! rest. Each type's documentation quotes its clause and figure. Where the specification is ambiguous the doc says **verify** and the
//! decoder is tolerant ([`RedirectInformation`] port form, IP Address and Port Number Replacement, L2TP Proxy Authen ID).
//!
//! Policy (see [`Ie`]): decoding is lenient (spare bits ignored, extension octets skipped, unnamed bits of flag and feature IEs kept),
//! encoding is strict (spare bits 0, `validate` first). `#![forbid(unsafe_code)]`.

mod atsss;
mod basic;
mod bitmap;
mod buffering;
mod cause;
mod detect;
mod error;
mod ethernet;
mod features;
mod flags;
mod forwarding;
mod fteid;
mod ie;
mod l2tp;
mod macros;
mod misc;
mod monitoring;
mod net;
mod node;
mod qos;
mod tsc;
mod usage;
mod util;

pub use atsss::*;
pub use basic::*;
pub use bitmap::{Bit, Bitmap};
pub use buffering::*;
pub use cause::Cause;
pub use detect::*;
pub use error::IeError;
pub use ethernet::*;
pub use features::{CpFunctionFeatures, UpFunctionFeatures};
pub use flags::*;
pub use forwarding::*;
pub use fteid::Fteid;
pub use ie::Ie;
pub use l2tp::*;
pub use misc::*;
pub use monitoring::*;
pub use net::*;
pub use node::*;
pub use qos::*;
pub use tsc::*;
pub use usage::*;
pub use util::{Fqdn, NtpTimestamp};

/// Reads a value strictly as an IE of type `T` would be sent: decode, [`Ie::validate`], encode. `None` if it is not valid.
fn strict<T: Ie>(data: &[u8]) -> Option<Vec<u8>> {
    let v = T::decode_value(data).ok()?;
    v.validate().ok()?;
    let mut w = pfcp_wire::Writer::new();
    v.encode_value(&mut w).ok()?;
    Some(w.into_vec())
}

fn normalise<T: Ie>(data: &[u8]) -> Result<Vec<u8>, IeError> {
    let v = T::decode_value(data)?;
    let mut w = pfcp_wire::Writer::new();
    v.encode_value(&mut w)?;
    Ok(w.into_vec())
}

macro_rules! registry {
    ($($t:ident),* $(,)?) => {
        /// Every leaf IE this crate implements as `(IE type value, name)`. `tests/model.rs` checks each entry against Table 8.1.2-1,
        /// that none is listed twice, and that every defined non-grouped IE type is here.
        pub const IMPLEMENTED: &[(u16, &str)] = &[ $( (<$t as Ie>::TYPE, <$t as Ie>::NAME) ),* ];

        /// The Rust type name of every leaf IE, by IE type value (what the generator of `pfcp-msg` writes into its structs).
        pub const RUST_TYPE_NAMES: &[(u16, &str)] = &[ $( (<$t as Ie>::TYPE, stringify!($t)) ),* ];

        /// Decode the *value* of the IE of type `ie_type` and encode it again, without validating (what a decoder-then-relay would do).
        /// `None` for a type this crate has no leaf codec for (an unknown or grouped IE). Used by the property tests and the fuzz targets:
        /// for any input it must return, never panic, and normalising twice gives the same octets as once.
        pub fn roundtrip_value(ie_type: u16, data: &[u8]) -> Option<Result<Vec<u8>, IeError>> {
            Some(match ie_type {
                $( <$t as Ie>::TYPE => normalise::<$t>(data), )*
                _ => return None,
            })
        }

        /// The octets `data` stand for if they are a **valid** value of the IE of type `ie_type` (decoded, validated, re-encoded);
        /// `None` if the type is unknown or the value is not valid.
        pub fn strict_value(ie_type: u16, data: &[u8]) -> Option<Vec<u8>> {
            match ie_type {
                $( <$t as Ie>::TYPE => strict::<$t>(data), )*
                _ => None,
            }
        }
    };
}

registry![
    AbnormalTrafficPatternId,
    AccessAvailabilityInformation,
    ActivatePredefinedRules,
    ActivationTime,
    AdditionalUsageReportsInformation,
    AggregatedUrrId,
    AlternativeSmfIpAddress,
    ApnDnn,
    ApplicationId,
    ApplicationInstanceId,
    ApplyAction,
    AreaSessionId,
    AtsssLlControlInformation,
    AtsssLlInformation,
    AveragePacketDelay,
    AveragingWindow,
    BarId,
    BindingIndication,
    CTag,
    CalledNumber,
    CallingNumber,
    Cause,
    ConfiguredTimeDomain,
    CpFunctionFeatures,
    CpIpAddress,
    CpPfcpEntityIpAddress,
    CreateBridgeRouterInfo,
    CumulativeRateRatioMeasurement,
    CumulativeRateRatioThreshold,
    DataNetworkAccessIdentifier,
    DataStatus,
    DeactivatePredefinedRules,
    DeactivationTime,
    DestinationInterface,
    DlBufferingDuration,
    DlBufferingSuggestedPacketCount,
    DlDataPacketsSize,
    DlFlowLevelMarking,
    DlPeriodicity,
    DnsQueryResponseFilter,
    DnsServerAddress,
    DownlinkDataNotificationDelay,
    DownlinkDataServiceInformation,
    DroppedDlTrafficThreshold,
    DscpToPpiMappingInformation,
    DurationMeasurement,
    EndTime,
    EthernetFilterId,
    EthernetFilterProperties,
    EthernetInactivityTimer,
    EthernetPduSessionInformation,
    Ethertype,
    EventNotificationUri,
    EventQuota,
    EventThreshold,
    ExpeditedTransferIndication,
    ExtendedDlBufferingNotificationPolicy,
    FailedRuleId,
    FarId,
    FlowInformation,
    ForwardingPolicy,
    FqCsid,
    FramedIpv6Route,
    FramedRoute,
    FramedRouting,
    Fseid,
    Fteid,
    GateStatus,
    Gbr,
    GracefulReleasePeriod,
    GroupId,
    GtpuPathInterfaceType,
    HeaderDetectionReference,
    HeaderDetectionSupportInformation,
    HeaderEnrichment,
    HeaderHandlingAction,
    HeaderHandlingCondition,
    HeaderHandlingControlId,
    HeaderHandlingControlReference,
    HeaderHandlingControlRuleId,
    HeaderHandlingReportingIndication,
    HeaderInformation,
    HeaderValue,
    HmacKeyStamp,
    HplmnSnssai,
    InactivityDetectionTime,
    InterfaceType3gpp,
    IpAddressAndPortNumberReplacement,
    IpMulticastAddress,
    IpVersion,
    KeyIdAndSharedSecret,
    L2tpSessionIndications,
    L2tpUserAuthentication,
    LinkSpecificMultipathIpAddress,
    LinkedUrrId,
    LnsAddress,
    LocalIngressTunnel,
    MacAddress,
    MacAddressesDetected,
    MacAddressesRemoved,
    MappedN6IpAddress,
    MarId,
    MaximumPacketDelay,
    MaximumReceiveUnit,
    Mbr,
    MbsN4RespFlags,
    MbsN4mbReqFlags,
    MbsSessionIdentifier,
    MbsUnicastParametersId,
    MeasurementEndpointAddress,
    MeasurementEndpointPortNumber,
    MeasurementIndication,
    MeasurementInformation,
    MeasurementMethod,
    MeasurementPeriod,
    MeasurementReportingType,
    MediaRelatedInformationTransferInfo,
    MediaTransportProtocol,
    Metadata,
    Metric,
    MinimumPacketDelay,
    MinimumWaitTime,
    MitigationActions,
    MonitoringTime,
    MoqControlInformation,
    MoqRelayIpAddress,
    MpquicAddressInformation,
    MpquicControlInformation,
    MptcpAddressInformation,
    MptcpControlInformation,
    MtEdtControlInformation,
    MtSdtControlInformation,
    MulticastTransportInformation,
    MultipathApplicableIndication,
    Multiplier,
    N6DelayMeasurementControlInformationId,
    N6DelayMeasurementFailureInformation,
    N6DelayMeasurementInformation,
    N6DelayMeasurementProtocols,
    N6JitterMeasurement,
    N6RoutingInformation,
    NbnsServerAddress,
    NetworkInstance,
    NfInstanceId,
    NodeId,
    NodeLevelRuleId,
    NodeReportType,
    NotificationCorrelationId,
    NumberOfReports,
    NumberOfUeIpAddresses,
    NwTtPortNumber,
    OciFlags,
    OffendingIe,
    OffendingIeInformation,
    OnPathN6ConnectionInformation,
    OperatorConfigurableUpfCapability,
    OuterHeaderCreation,
    OuterHeaderRemoval,
    PacketDelayThresholds,
    PacketInspectionFunctionality,
    PacketRate,
    PacketRateStatus,
    PacketReplicationAndDetectionCarryOnInformation,
    PagingPolicyIndicator,
    PdnType,
    PdrId,
    PduSetImportance,
    PduSetImportanceN6Unmarked,
    PfcpAsReqFlags,
    PfcpAsRspFlags,
    PfcpAssociationReleaseRequest,
    PfcpAuReqFlags,
    PfcpSdRspFlags,
    PfcpSeReqFlags,
    PfcpSmReqFlags,
    PfcpSrReqFlags,
    PfcpSrRspFlags,
    PfdContents,
    PmfAddressInformation,
    PmfControlInformation,
    PortManagementInformationContainer,
    PortNumber,
    Precedence,
    PredefinedRulesName,
    Priority,
    Proxying,
    QerControlIndications,
    QerCorrelationId,
    QerId,
    QerIndications,
    Qfi,
    QosMonitoringMeasurement,
    QosReportTrigger,
    QueryUrrReference,
    QuotaHoldingTime,
    QuotaValidityTime,
    RatType,
    RdsConfigurationInformation,
    RecoveryTimeStamp,
    RedirectInformation,
    RemainingDataReportingIndication,
    RemoteGtpuPeer,
    ReportType,
    ReportingControlInformation,
    ReportingEndpointId,
    ReportingFlags,
    ReportingFrequency,
    ReportingSuggestionInfo,
    ReportingThresholds,
    ReportingTriggers,
    RequestedAccessAvailabilityInformation,
    RequestedClockDriftInformation,
    RequestedQosMonitoring,
    Rqi,
    RtpHeaderExtensionAdditionalInformation,
    RtpHeaderExtensionId,
    RtpHeaderExtensionType,
    RtpPayloadFormat,
    RtpPayloadType,
    STag,
    SconeThroughputAdvice,
    SdfFilter,
    SecurityModeOwampTwamp,
    SecurityModeStamp,
    SequenceNumber,
    SessionReflectorModeStamp,
    SmfChangeReason,
    SmfSetId,
    SnssaiIe,
    SourceInterface,
    SourceIpAddress,
    SrrId,
    StartTime,
    SteeringFunctionality,
    SteeringMode,
    SteeringModeIndicator,
    SubsequentEventQuota,
    SubsequentEventThreshold,
    SubsequentTimeQuota,
    SubsequentTimeThreshold,
    SubsequentVolumeQuota,
    SubsequentVolumeThreshold,
    SuggestedBufferingPacketsCount,
    Thresholds,
    TimeDomainNumber,
    TimeOfFirstPacket,
    TimeOfLastPacket,
    TimeOffsetMeasurement,
    TimeOffsetThreshold,
    TimeQuota,
    TimeQuotaMechanism,
    TimeStamp,
    TimeThreshold,
    Timer,
    TlContainer,
    TraceInformation,
    TrafficEndpointId,
    TrafficParameterMeasurementIndication,
    TrafficParameterThreshold,
    TransportLevelMarking,
    TransportLevelMarkingIndications,
    TransportMode,
    TunnelPassword,
    TunnelPreference,
    UeIpAddress,
    UeIpAddressPoolIdentity,
    UeLevelMeasurementsConfiguration,
    UlPeriodicity,
    UpFunctionFeatures,
    UrSeqn,
    Uri,
    UrrId,
    UsageInformation,
    UsageReportTrigger,
    UserId,
    UserPlaneInactivityTimer,
    UserPlaneNodeId5gs,
    UserPlaneNodeManagementInformationContainer,
    ValidityTimer,
    VendorSpecificNodeReportType,
    VolumeMeasurement,
    VolumeQuota,
    VolumeThreshold,
    Weight,
];

/// A valid value (octets after the IE header) of the leaf IE of type `ie_type`, for tests: the first one a deterministic search finds, or
/// a hand-written seed for the types whose valid values are too rare to find by chance (FQDN based ones). `None` for a type with no
/// leaf codec. The same type always gives the same value.
pub fn sample_value(ie_type: u16) -> Option<Vec<u8>> {
    if let Some((_, hex)) = SEEDS.iter().find(|(t, _)| *t == ie_type) {
        let data: Vec<u8> = hex
            .split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect();
        return strict_value(ie_type, &data);
    }
    let mut x = 0x2545_f491_4f6c_dd1d_u64 ^ u64::from(ie_type).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..200_000u32 {
        let len = (next() % 24) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if round % 2 == 0 && !data.is_empty() {
            data[0] &= 0x0f;
        }
        if let Some(v) = strict_value(ie_type, &data) {
            return Some(v);
        }
    }
    None
}

/// Hand-written valid values for IEs whose valid values a random search practically never hits (`(type, hex octets of the value)`).
const SEEDS: &[(u16, &str)] = &[
    // Multicast Transport Information: C-TEID 7, distribution 224.0.0.1, source 192.0.2.1
    (306, "00 00 00 00 07 04 e0 00 00 01 04 c0 00 02 01"),
];
