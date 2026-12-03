//! The leaf information elements of PFCP (3GPP TS 29.244 clause 8.2), one Rust type per IE with its encoder and decoder.
//!
//! Every IE implements [`Ie`]: a `TYPE` (Table 8.1.2-1), `decode_value` / `encode_value` for the octets after the 4-octet IE header,
//! and `decode` / `encode` that handle the header. Grouped IEs (messages, "Create PDR", ...) are not here; the generated `pfcp-msg`
//! crate builds them from these.
//!
//! **Step 3 of the plan** (this part): identity, node and association level IEs: [`Cause`], [`NodeId`], [`Fseid`], [`Fteid`],
//! [`FqCsid`], [`RecoveryTimeStamp`], [`UpFunctionFeatures`] / [`CpFunctionFeatures`] (every bit of the Rel-20 tables), the
//! `PFCP..-Flags` IEs, [`NodeReportType`], [`RemoteGtpuPeer`], timers and sequence numbers, the rule identifiers and
//! [`FailedRuleId`], SMF/CP addresses and a few more. Steps 4 to 6 add the rest.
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
mod net;
mod node;
mod qos;
mod tsc;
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
pub use net::*;
pub use node::*;
pub use qos::*;
pub use tsc::*;
pub use util::{Fqdn, NtpTimestamp};

/// Every leaf IE this crate implements as `(IE type value, name)`. `tests/model.rs` checks each entry against Table 8.1.2-1 and that
/// none is listed twice; step 6 uses it to prove that every defined IE type has a codec. Add new IEs here.
pub const IMPLEMENTED: &[(u16, &str)] = &[
    (
        <AbnormalTrafficPatternId as Ie>::TYPE,
        <AbnormalTrafficPatternId as Ie>::NAME,
    ),
    (
        <AccessAvailabilityInformation as Ie>::TYPE,
        <AccessAvailabilityInformation as Ie>::NAME,
    ),
    (
        <ActivatePredefinedRules as Ie>::TYPE,
        <ActivatePredefinedRules as Ie>::NAME,
    ),
    (<ActivationTime as Ie>::TYPE, <ActivationTime as Ie>::NAME),
    (
        <AlternativeSmfIpAddress as Ie>::TYPE,
        <AlternativeSmfIpAddress as Ie>::NAME,
    ),
    (<ApplicationId as Ie>::TYPE, <ApplicationId as Ie>::NAME),
    (
        <ApplicationInstanceId as Ie>::TYPE,
        <ApplicationInstanceId as Ie>::NAME,
    ),
    (<ApplyAction as Ie>::TYPE, <ApplyAction as Ie>::NAME),
    (
        <AtsssLlControlInformation as Ie>::TYPE,
        <AtsssLlControlInformation as Ie>::NAME,
    ),
    (
        <AtsssLlInformation as Ie>::TYPE,
        <AtsssLlInformation as Ie>::NAME,
    ),
    (<AveragingWindow as Ie>::TYPE, <AveragingWindow as Ie>::NAME),
    (<BarId as Ie>::TYPE, <BarId as Ie>::NAME),
    (<CTag as Ie>::TYPE, <CTag as Ie>::NAME),
    (<CalledNumber as Ie>::TYPE, <CalledNumber as Ie>::NAME),
    (<CallingNumber as Ie>::TYPE, <CallingNumber as Ie>::NAME),
    (<Cause as Ie>::TYPE, <Cause as Ie>::NAME),
    (
        <ConfiguredTimeDomain as Ie>::TYPE,
        <ConfiguredTimeDomain as Ie>::NAME,
    ),
    (
        <CpFunctionFeatures as Ie>::TYPE,
        <CpFunctionFeatures as Ie>::NAME,
    ),
    (<CpIpAddress as Ie>::TYPE, <CpIpAddress as Ie>::NAME),
    (
        <CpPfcpEntityIpAddress as Ie>::TYPE,
        <CpPfcpEntityIpAddress as Ie>::NAME,
    ),
    (
        <CreateBridgeRouterInfo as Ie>::TYPE,
        <CreateBridgeRouterInfo as Ie>::NAME,
    ),
    (
        <CumulativeRateRatioMeasurement as Ie>::TYPE,
        <CumulativeRateRatioMeasurement as Ie>::NAME,
    ),
    (
        <CumulativeRateRatioThreshold as Ie>::TYPE,
        <CumulativeRateRatioThreshold as Ie>::NAME,
    ),
    (
        <DataNetworkAccessIdentifier as Ie>::TYPE,
        <DataNetworkAccessIdentifier as Ie>::NAME,
    ),
    (<DataStatus as Ie>::TYPE, <DataStatus as Ie>::NAME),
    (
        <DeactivatePredefinedRules as Ie>::TYPE,
        <DeactivatePredefinedRules as Ie>::NAME,
    ),
    (
        <DeactivationTime as Ie>::TYPE,
        <DeactivationTime as Ie>::NAME,
    ),
    (
        <DestinationInterface as Ie>::TYPE,
        <DestinationInterface as Ie>::NAME,
    ),
    (
        <DlBufferingDuration as Ie>::TYPE,
        <DlBufferingDuration as Ie>::NAME,
    ),
    (
        <DlBufferingSuggestedPacketCount as Ie>::TYPE,
        <DlBufferingSuggestedPacketCount as Ie>::NAME,
    ),
    (
        <DlDataPacketsSize as Ie>::TYPE,
        <DlDataPacketsSize as Ie>::NAME,
    ),
    (
        <DlFlowLevelMarking as Ie>::TYPE,
        <DlFlowLevelMarking as Ie>::NAME,
    ),
    (
        <DnsQueryResponseFilter as Ie>::TYPE,
        <DnsQueryResponseFilter as Ie>::NAME,
    ),
    (
        <DnsServerAddress as Ie>::TYPE,
        <DnsServerAddress as Ie>::NAME,
    ),
    (
        <DownlinkDataNotificationDelay as Ie>::TYPE,
        <DownlinkDataNotificationDelay as Ie>::NAME,
    ),
    (
        <DownlinkDataServiceInformation as Ie>::TYPE,
        <DownlinkDataServiceInformation as Ie>::NAME,
    ),
    (
        <DscpToPpiMappingInformation as Ie>::TYPE,
        <DscpToPpiMappingInformation as Ie>::NAME,
    ),
    (
        <EthernetFilterId as Ie>::TYPE,
        <EthernetFilterId as Ie>::NAME,
    ),
    (
        <EthernetFilterProperties as Ie>::TYPE,
        <EthernetFilterProperties as Ie>::NAME,
    ),
    (
        <EthernetInactivityTimer as Ie>::TYPE,
        <EthernetInactivityTimer as Ie>::NAME,
    ),
    (
        <EthernetPduSessionInformation as Ie>::TYPE,
        <EthernetPduSessionInformation as Ie>::NAME,
    ),
    (<Ethertype as Ie>::TYPE, <Ethertype as Ie>::NAME),
    (
        <ExtendedDlBufferingNotificationPolicy as Ie>::TYPE,
        <ExtendedDlBufferingNotificationPolicy as Ie>::NAME,
    ),
    (<FailedRuleId as Ie>::TYPE, <FailedRuleId as Ie>::NAME),
    (<FarId as Ie>::TYPE, <FarId as Ie>::NAME),
    (
        <ForwardingPolicy as Ie>::TYPE,
        <ForwardingPolicy as Ie>::NAME,
    ),
    (<FqCsid as Ie>::TYPE, <FqCsid as Ie>::NAME),
    (<FramedIpv6Route as Ie>::TYPE, <FramedIpv6Route as Ie>::NAME),
    (<FramedRoute as Ie>::TYPE, <FramedRoute as Ie>::NAME),
    (<FramedRouting as Ie>::TYPE, <FramedRouting as Ie>::NAME),
    (<Fseid as Ie>::TYPE, <Fseid as Ie>::NAME),
    (<Fteid as Ie>::TYPE, <Fteid as Ie>::NAME),
    (<GateStatus as Ie>::TYPE, <GateStatus as Ie>::NAME),
    (<Gbr as Ie>::TYPE, <Gbr as Ie>::NAME),
    (
        <GracefulReleasePeriod as Ie>::TYPE,
        <GracefulReleasePeriod as Ie>::NAME,
    ),
    (<GroupId as Ie>::TYPE, <GroupId as Ie>::NAME),
    (
        <HeaderDetectionReference as Ie>::TYPE,
        <HeaderDetectionReference as Ie>::NAME,
    ),
    (
        <HeaderDetectionSupportInformation as Ie>::TYPE,
        <HeaderDetectionSupportInformation as Ie>::NAME,
    ),
    (
        <HeaderEnrichment as Ie>::TYPE,
        <HeaderEnrichment as Ie>::NAME,
    ),
    (
        <HeaderHandlingAction as Ie>::TYPE,
        <HeaderHandlingAction as Ie>::NAME,
    ),
    (
        <HeaderHandlingCondition as Ie>::TYPE,
        <HeaderHandlingCondition as Ie>::NAME,
    ),
    (
        <HeaderHandlingControlId as Ie>::TYPE,
        <HeaderHandlingControlId as Ie>::NAME,
    ),
    (
        <HeaderHandlingControlReference as Ie>::TYPE,
        <HeaderHandlingControlReference as Ie>::NAME,
    ),
    (
        <HeaderHandlingControlRuleId as Ie>::TYPE,
        <HeaderHandlingControlRuleId as Ie>::NAME,
    ),
    (
        <HeaderHandlingReportingIndication as Ie>::TYPE,
        <HeaderHandlingReportingIndication as Ie>::NAME,
    ),
    (
        <HeaderInformation as Ie>::TYPE,
        <HeaderInformation as Ie>::NAME,
    ),
    (<HeaderValue as Ie>::TYPE, <HeaderValue as Ie>::NAME),
    (<HplmnSnssai as Ie>::TYPE, <HplmnSnssai as Ie>::NAME),
    (
        <InterfaceType3gpp as Ie>::TYPE,
        <InterfaceType3gpp as Ie>::NAME,
    ),
    (
        <IpAddressAndPortNumberReplacement as Ie>::TYPE,
        <IpAddressAndPortNumberReplacement as Ie>::NAME,
    ),
    (
        <IpMulticastAddress as Ie>::TYPE,
        <IpMulticastAddress as Ie>::NAME,
    ),
    (<IpVersion as Ie>::TYPE, <IpVersion as Ie>::NAME),
    (
        <L2tpSessionIndications as Ie>::TYPE,
        <L2tpSessionIndications as Ie>::NAME,
    ),
    (
        <L2tpUserAuthentication as Ie>::TYPE,
        <L2tpUserAuthentication as Ie>::NAME,
    ),
    (
        <LinkSpecificMultipathIpAddress as Ie>::TYPE,
        <LinkSpecificMultipathIpAddress as Ie>::NAME,
    ),
    (<LnsAddress as Ie>::TYPE, <LnsAddress as Ie>::NAME),
    (
        <LocalIngressTunnel as Ie>::TYPE,
        <LocalIngressTunnel as Ie>::NAME,
    ),
    (<MacAddress as Ie>::TYPE, <MacAddress as Ie>::NAME),
    (
        <MacAddressesDetected as Ie>::TYPE,
        <MacAddressesDetected as Ie>::NAME,
    ),
    (
        <MacAddressesRemoved as Ie>::TYPE,
        <MacAddressesRemoved as Ie>::NAME,
    ),
    (
        <MappedN6IpAddress as Ie>::TYPE,
        <MappedN6IpAddress as Ie>::NAME,
    ),
    (<MarId as Ie>::TYPE, <MarId as Ie>::NAME),
    (
        <MaximumReceiveUnit as Ie>::TYPE,
        <MaximumReceiveUnit as Ie>::NAME,
    ),
    (<Mbr as Ie>::TYPE, <Mbr as Ie>::NAME),
    (<Metric as Ie>::TYPE, <Metric as Ie>::NAME),
    (
        <MitigationActions as Ie>::TYPE,
        <MitigationActions as Ie>::NAME,
    ),
    (
        <MpquicAddressInformation as Ie>::TYPE,
        <MpquicAddressInformation as Ie>::NAME,
    ),
    (
        <MpquicControlInformation as Ie>::TYPE,
        <MpquicControlInformation as Ie>::NAME,
    ),
    (
        <MptcpAddressInformation as Ie>::TYPE,
        <MptcpAddressInformation as Ie>::NAME,
    ),
    (
        <MptcpControlInformation as Ie>::TYPE,
        <MptcpControlInformation as Ie>::NAME,
    ),
    (
        <MtEdtControlInformation as Ie>::TYPE,
        <MtEdtControlInformation as Ie>::NAME,
    ),
    (
        <MtSdtControlInformation as Ie>::TYPE,
        <MtSdtControlInformation as Ie>::NAME,
    ),
    (
        <MultipathApplicableIndication as Ie>::TYPE,
        <MultipathApplicableIndication as Ie>::NAME,
    ),
    (
        <N6RoutingInformation as Ie>::TYPE,
        <N6RoutingInformation as Ie>::NAME,
    ),
    (
        <NbnsServerAddress as Ie>::TYPE,
        <NbnsServerAddress as Ie>::NAME,
    ),
    (<NetworkInstance as Ie>::TYPE, <NetworkInstance as Ie>::NAME),
    (<NfInstanceId as Ie>::TYPE, <NfInstanceId as Ie>::NAME),
    (<NodeId as Ie>::TYPE, <NodeId as Ie>::NAME),
    (<NodeLevelRuleId as Ie>::TYPE, <NodeLevelRuleId as Ie>::NAME),
    (<NodeReportType as Ie>::TYPE, <NodeReportType as Ie>::NAME),
    (
        <NumberOfUeIpAddresses as Ie>::TYPE,
        <NumberOfUeIpAddresses as Ie>::NAME,
    ),
    (<NwTtPortNumber as Ie>::TYPE, <NwTtPortNumber as Ie>::NAME),
    (<OciFlags as Ie>::TYPE, <OciFlags as Ie>::NAME),
    (<OffendingIe as Ie>::TYPE, <OffendingIe as Ie>::NAME),
    (
        <OffendingIeInformation as Ie>::TYPE,
        <OffendingIeInformation as Ie>::NAME,
    ),
    (
        <OnPathN6ConnectionInformation as Ie>::TYPE,
        <OnPathN6ConnectionInformation as Ie>::NAME,
    ),
    (
        <OuterHeaderCreation as Ie>::TYPE,
        <OuterHeaderCreation as Ie>::NAME,
    ),
    (
        <OuterHeaderRemoval as Ie>::TYPE,
        <OuterHeaderRemoval as Ie>::NAME,
    ),
    (
        <PacketInspectionFunctionality as Ie>::TYPE,
        <PacketInspectionFunctionality as Ie>::NAME,
    ),
    (<PacketRate as Ie>::TYPE, <PacketRate as Ie>::NAME),
    (
        <PacketRateStatus as Ie>::TYPE,
        <PacketRateStatus as Ie>::NAME,
    ),
    (
        <PacketReplicationAndDetectionCarryOnInformation as Ie>::TYPE,
        <PacketReplicationAndDetectionCarryOnInformation as Ie>::NAME,
    ),
    (
        <PagingPolicyIndicator as Ie>::TYPE,
        <PagingPolicyIndicator as Ie>::NAME,
    ),
    (<PdnType as Ie>::TYPE, <PdnType as Ie>::NAME),
    (<PdrId as Ie>::TYPE, <PdrId as Ie>::NAME),
    (
        <PduSetImportance as Ie>::TYPE,
        <PduSetImportance as Ie>::NAME,
    ),
    (
        <PduSetImportanceN6Unmarked as Ie>::TYPE,
        <PduSetImportanceN6Unmarked as Ie>::NAME,
    ),
    (<PfcpAsReqFlags as Ie>::TYPE, <PfcpAsReqFlags as Ie>::NAME),
    (<PfcpAsRspFlags as Ie>::TYPE, <PfcpAsRspFlags as Ie>::NAME),
    (
        <PfcpAssociationReleaseRequest as Ie>::TYPE,
        <PfcpAssociationReleaseRequest as Ie>::NAME,
    ),
    (<PfcpAuReqFlags as Ie>::TYPE, <PfcpAuReqFlags as Ie>::NAME),
    (<PfcpSdRspFlags as Ie>::TYPE, <PfcpSdRspFlags as Ie>::NAME),
    (<PfcpSeReqFlags as Ie>::TYPE, <PfcpSeReqFlags as Ie>::NAME),
    (<PfcpSmReqFlags as Ie>::TYPE, <PfcpSmReqFlags as Ie>::NAME),
    (<PfcpSrReqFlags as Ie>::TYPE, <PfcpSrReqFlags as Ie>::NAME),
    (<PfcpSrRspFlags as Ie>::TYPE, <PfcpSrRspFlags as Ie>::NAME),
    (
        <PmfAddressInformation as Ie>::TYPE,
        <PmfAddressInformation as Ie>::NAME,
    ),
    (
        <PmfControlInformation as Ie>::TYPE,
        <PmfControlInformation as Ie>::NAME,
    ),
    (
        <PortManagementInformationContainer as Ie>::TYPE,
        <PortManagementInformationContainer as Ie>::NAME,
    ),
    (<PortNumber as Ie>::TYPE, <PortNumber as Ie>::NAME),
    (<Precedence as Ie>::TYPE, <Precedence as Ie>::NAME),
    (
        <PredefinedRulesName as Ie>::TYPE,
        <PredefinedRulesName as Ie>::NAME,
    ),
    (<Priority as Ie>::TYPE, <Priority as Ie>::NAME),
    (<Proxying as Ie>::TYPE, <Proxying as Ie>::NAME),
    (
        <QerControlIndications as Ie>::TYPE,
        <QerControlIndications as Ie>::NAME,
    ),
    (
        <QerCorrelationId as Ie>::TYPE,
        <QerCorrelationId as Ie>::NAME,
    ),
    (<QerId as Ie>::TYPE, <QerId as Ie>::NAME),
    (<QerIndications as Ie>::TYPE, <QerIndications as Ie>::NAME),
    (<Qfi as Ie>::TYPE, <Qfi as Ie>::NAME),
    (<RatType as Ie>::TYPE, <RatType as Ie>::NAME),
    (
        <RdsConfigurationInformation as Ie>::TYPE,
        <RdsConfigurationInformation as Ie>::NAME,
    ),
    (
        <RecoveryTimeStamp as Ie>::TYPE,
        <RecoveryTimeStamp as Ie>::NAME,
    ),
    (
        <RedirectInformation as Ie>::TYPE,
        <RedirectInformation as Ie>::NAME,
    ),
    (<RemoteGtpuPeer as Ie>::TYPE, <RemoteGtpuPeer as Ie>::NAME),
    (
        <ReportingEndpointId as Ie>::TYPE,
        <ReportingEndpointId as Ie>::NAME,
    ),
    (
        <RequestedAccessAvailabilityInformation as Ie>::TYPE,
        <RequestedAccessAvailabilityInformation as Ie>::NAME,
    ),
    (
        <RequestedClockDriftInformation as Ie>::TYPE,
        <RequestedClockDriftInformation as Ie>::NAME,
    ),
    (<Rqi as Ie>::TYPE, <Rqi as Ie>::NAME),
    (<STag as Ie>::TYPE, <STag as Ie>::NAME),
    (<SdfFilter as Ie>::TYPE, <SdfFilter as Ie>::NAME),
    (<SequenceNumber as Ie>::TYPE, <SequenceNumber as Ie>::NAME),
    (<SmfSetId as Ie>::TYPE, <SmfSetId as Ie>::NAME),
    (<SnssaiIe as Ie>::TYPE, <SnssaiIe as Ie>::NAME),
    (<SourceInterface as Ie>::TYPE, <SourceInterface as Ie>::NAME),
    (<SourceIpAddress as Ie>::TYPE, <SourceIpAddress as Ie>::NAME),
    (<SrrId as Ie>::TYPE, <SrrId as Ie>::NAME),
    (
        <SteeringFunctionality as Ie>::TYPE,
        <SteeringFunctionality as Ie>::NAME,
    ),
    (<SteeringMode as Ie>::TYPE, <SteeringMode as Ie>::NAME),
    (
        <SteeringModeIndicator as Ie>::TYPE,
        <SteeringModeIndicator as Ie>::NAME,
    ),
    (
        <SuggestedBufferingPacketsCount as Ie>::TYPE,
        <SuggestedBufferingPacketsCount as Ie>::NAME,
    ),
    (<Thresholds as Ie>::TYPE, <Thresholds as Ie>::NAME),
    (
        <TimeDomainNumber as Ie>::TYPE,
        <TimeDomainNumber as Ie>::NAME,
    ),
    (
        <TimeOffsetMeasurement as Ie>::TYPE,
        <TimeOffsetMeasurement as Ie>::NAME,
    ),
    (
        <TimeOffsetThreshold as Ie>::TYPE,
        <TimeOffsetThreshold as Ie>::NAME,
    ),
    (<TimeStamp as Ie>::TYPE, <TimeStamp as Ie>::NAME),
    (<Timer as Ie>::TYPE, <Timer as Ie>::NAME),
    (
        <TrafficEndpointId as Ie>::TYPE,
        <TrafficEndpointId as Ie>::NAME,
    ),
    (
        <TransportLevelMarking as Ie>::TYPE,
        <TransportLevelMarking as Ie>::NAME,
    ),
    (
        <TransportLevelMarkingIndications as Ie>::TYPE,
        <TransportLevelMarkingIndications as Ie>::NAME,
    ),
    (<TransportMode as Ie>::TYPE, <TransportMode as Ie>::NAME),
    (<TunnelPassword as Ie>::TYPE, <TunnelPassword as Ie>::NAME),
    (
        <TunnelPreference as Ie>::TYPE,
        <TunnelPreference as Ie>::NAME,
    ),
    (<UeIpAddress as Ie>::TYPE, <UeIpAddress as Ie>::NAME),
    (
        <UeIpAddressPoolIdentity as Ie>::TYPE,
        <UeIpAddressPoolIdentity as Ie>::NAME,
    ),
    (
        <UpFunctionFeatures as Ie>::TYPE,
        <UpFunctionFeatures as Ie>::NAME,
    ),
    (<UrrId as Ie>::TYPE, <UrrId as Ie>::NAME),
    (<UserId as Ie>::TYPE, <UserId as Ie>::NAME),
    (
        <UserPlaneNodeId5gs as Ie>::TYPE,
        <UserPlaneNodeId5gs as Ie>::NAME,
    ),
    (
        <UserPlaneNodeManagementInformationContainer as Ie>::TYPE,
        <UserPlaneNodeManagementInformationContainer as Ie>::NAME,
    ),
    (
        <VendorSpecificNodeReportType as Ie>::TYPE,
        <VendorSpecificNodeReportType as Ie>::NAME,
    ),
    (<Weight as Ie>::TYPE, <Weight as Ie>::NAME),
];
