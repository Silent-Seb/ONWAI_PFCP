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

/// Every leaf IE this crate implements as `(IE type value, name)`. `tests/model.rs` checks each entry against Table 8.1.2-1, that none
/// is listed twice, and that every defined non-grouped IE type is here. Add new IEs here and in [`roundtrip_value`].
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
        <AdditionalUsageReportsInformation as Ie>::TYPE,
        <AdditionalUsageReportsInformation as Ie>::NAME,
    ),
    (<AggregatedUrrId as Ie>::TYPE, <AggregatedUrrId as Ie>::NAME),
    (
        <AlternativeSmfIpAddress as Ie>::TYPE,
        <AlternativeSmfIpAddress as Ie>::NAME,
    ),
    (<ApnDnn as Ie>::TYPE, <ApnDnn as Ie>::NAME),
    (<ApplicationId as Ie>::TYPE, <ApplicationId as Ie>::NAME),
    (
        <ApplicationInstanceId as Ie>::TYPE,
        <ApplicationInstanceId as Ie>::NAME,
    ),
    (<ApplyAction as Ie>::TYPE, <ApplyAction as Ie>::NAME),
    (<AreaSessionId as Ie>::TYPE, <AreaSessionId as Ie>::NAME),
    (
        <AtsssLlControlInformation as Ie>::TYPE,
        <AtsssLlControlInformation as Ie>::NAME,
    ),
    (
        <AtsssLlInformation as Ie>::TYPE,
        <AtsssLlInformation as Ie>::NAME,
    ),
    (
        <AveragePacketDelay as Ie>::TYPE,
        <AveragePacketDelay as Ie>::NAME,
    ),
    (<AveragingWindow as Ie>::TYPE, <AveragingWindow as Ie>::NAME),
    (<BarId as Ie>::TYPE, <BarId as Ie>::NAME),
    (
        <BindingIndication as Ie>::TYPE,
        <BindingIndication as Ie>::NAME,
    ),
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
    (<DlPeriodicity as Ie>::TYPE, <DlPeriodicity as Ie>::NAME),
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
        <DroppedDlTrafficThreshold as Ie>::TYPE,
        <DroppedDlTrafficThreshold as Ie>::NAME,
    ),
    (
        <DscpToPpiMappingInformation as Ie>::TYPE,
        <DscpToPpiMappingInformation as Ie>::NAME,
    ),
    (
        <DurationMeasurement as Ie>::TYPE,
        <DurationMeasurement as Ie>::NAME,
    ),
    (<EndTime as Ie>::TYPE, <EndTime as Ie>::NAME),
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
        <EventNotificationUri as Ie>::TYPE,
        <EventNotificationUri as Ie>::NAME,
    ),
    (<EventQuota as Ie>::TYPE, <EventQuota as Ie>::NAME),
    (<EventThreshold as Ie>::TYPE, <EventThreshold as Ie>::NAME),
    (
        <ExpeditedTransferIndication as Ie>::TYPE,
        <ExpeditedTransferIndication as Ie>::NAME,
    ),
    (
        <ExtendedDlBufferingNotificationPolicy as Ie>::TYPE,
        <ExtendedDlBufferingNotificationPolicy as Ie>::NAME,
    ),
    (<FailedRuleId as Ie>::TYPE, <FailedRuleId as Ie>::NAME),
    (<FarId as Ie>::TYPE, <FarId as Ie>::NAME),
    (<FlowInformation as Ie>::TYPE, <FlowInformation as Ie>::NAME),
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
        <GtpuPathInterfaceType as Ie>::TYPE,
        <GtpuPathInterfaceType as Ie>::NAME,
    ),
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
    (<HmacKeyStamp as Ie>::TYPE, <HmacKeyStamp as Ie>::NAME),
    (<HplmnSnssai as Ie>::TYPE, <HplmnSnssai as Ie>::NAME),
    (
        <InactivityDetectionTime as Ie>::TYPE,
        <InactivityDetectionTime as Ie>::NAME,
    ),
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
        <KeyIdAndSharedSecret as Ie>::TYPE,
        <KeyIdAndSharedSecret as Ie>::NAME,
    ),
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
    (<LinkedUrrId as Ie>::TYPE, <LinkedUrrId as Ie>::NAME),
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
        <MaximumPacketDelay as Ie>::TYPE,
        <MaximumPacketDelay as Ie>::NAME,
    ),
    (
        <MaximumReceiveUnit as Ie>::TYPE,
        <MaximumReceiveUnit as Ie>::NAME,
    ),
    (<Mbr as Ie>::TYPE, <Mbr as Ie>::NAME),
    (<MbsN4RespFlags as Ie>::TYPE, <MbsN4RespFlags as Ie>::NAME),
    (<MbsN4mbReqFlags as Ie>::TYPE, <MbsN4mbReqFlags as Ie>::NAME),
    (
        <MbsSessionIdentifier as Ie>::TYPE,
        <MbsSessionIdentifier as Ie>::NAME,
    ),
    (
        <MbsUnicastParametersId as Ie>::TYPE,
        <MbsUnicastParametersId as Ie>::NAME,
    ),
    (
        <MeasurementEndpointAddress as Ie>::TYPE,
        <MeasurementEndpointAddress as Ie>::NAME,
    ),
    (
        <MeasurementEndpointPortNumber as Ie>::TYPE,
        <MeasurementEndpointPortNumber as Ie>::NAME,
    ),
    (
        <MeasurementIndication as Ie>::TYPE,
        <MeasurementIndication as Ie>::NAME,
    ),
    (
        <MeasurementInformation as Ie>::TYPE,
        <MeasurementInformation as Ie>::NAME,
    ),
    (
        <MeasurementMethod as Ie>::TYPE,
        <MeasurementMethod as Ie>::NAME,
    ),
    (
        <MeasurementPeriod as Ie>::TYPE,
        <MeasurementPeriod as Ie>::NAME,
    ),
    (
        <MeasurementReportingType as Ie>::TYPE,
        <MeasurementReportingType as Ie>::NAME,
    ),
    (
        <MediaRelatedInformationTransferInfo as Ie>::TYPE,
        <MediaRelatedInformationTransferInfo as Ie>::NAME,
    ),
    (
        <MediaTransportProtocol as Ie>::TYPE,
        <MediaTransportProtocol as Ie>::NAME,
    ),
    (<Metadata as Ie>::TYPE, <Metadata as Ie>::NAME),
    (<Metric as Ie>::TYPE, <Metric as Ie>::NAME),
    (
        <MinimumPacketDelay as Ie>::TYPE,
        <MinimumPacketDelay as Ie>::NAME,
    ),
    (<MinimumWaitTime as Ie>::TYPE, <MinimumWaitTime as Ie>::NAME),
    (
        <MitigationActions as Ie>::TYPE,
        <MitigationActions as Ie>::NAME,
    ),
    (<MonitoringTime as Ie>::TYPE, <MonitoringTime as Ie>::NAME),
    (
        <MoqControlInformation as Ie>::TYPE,
        <MoqControlInformation as Ie>::NAME,
    ),
    (
        <MoqRelayIpAddress as Ie>::TYPE,
        <MoqRelayIpAddress as Ie>::NAME,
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
        <MulticastTransportInformation as Ie>::TYPE,
        <MulticastTransportInformation as Ie>::NAME,
    ),
    (
        <MultipathApplicableIndication as Ie>::TYPE,
        <MultipathApplicableIndication as Ie>::NAME,
    ),
    (<Multiplier as Ie>::TYPE, <Multiplier as Ie>::NAME),
    (
        <N6DelayMeasurementControlInformationId as Ie>::TYPE,
        <N6DelayMeasurementControlInformationId as Ie>::NAME,
    ),
    (
        <N6DelayMeasurementFailureInformation as Ie>::TYPE,
        <N6DelayMeasurementFailureInformation as Ie>::NAME,
    ),
    (
        <N6DelayMeasurementInformation as Ie>::TYPE,
        <N6DelayMeasurementInformation as Ie>::NAME,
    ),
    (
        <N6DelayMeasurementProtocols as Ie>::TYPE,
        <N6DelayMeasurementProtocols as Ie>::NAME,
    ),
    (
        <N6JitterMeasurement as Ie>::TYPE,
        <N6JitterMeasurement as Ie>::NAME,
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
        <NotificationCorrelationId as Ie>::TYPE,
        <NotificationCorrelationId as Ie>::NAME,
    ),
    (<NumberOfReports as Ie>::TYPE, <NumberOfReports as Ie>::NAME),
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
        <OperatorConfigurableUpfCapability as Ie>::TYPE,
        <OperatorConfigurableUpfCapability as Ie>::NAME,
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
        <PacketDelayThresholds as Ie>::TYPE,
        <PacketDelayThresholds as Ie>::NAME,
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
    (<PfdContents as Ie>::TYPE, <PfdContents as Ie>::NAME),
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
    (
        <QosMonitoringMeasurement as Ie>::TYPE,
        <QosMonitoringMeasurement as Ie>::NAME,
    ),
    (
        <QosReportTrigger as Ie>::TYPE,
        <QosReportTrigger as Ie>::NAME,
    ),
    (
        <QueryUrrReference as Ie>::TYPE,
        <QueryUrrReference as Ie>::NAME,
    ),
    (
        <QuotaHoldingTime as Ie>::TYPE,
        <QuotaHoldingTime as Ie>::NAME,
    ),
    (
        <QuotaValidityTime as Ie>::TYPE,
        <QuotaValidityTime as Ie>::NAME,
    ),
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
    (
        <RemainingDataReportingIndication as Ie>::TYPE,
        <RemainingDataReportingIndication as Ie>::NAME,
    ),
    (<RemoteGtpuPeer as Ie>::TYPE, <RemoteGtpuPeer as Ie>::NAME),
    (<ReportType as Ie>::TYPE, <ReportType as Ie>::NAME),
    (
        <ReportingControlInformation as Ie>::TYPE,
        <ReportingControlInformation as Ie>::NAME,
    ),
    (
        <ReportingEndpointId as Ie>::TYPE,
        <ReportingEndpointId as Ie>::NAME,
    ),
    (<ReportingFlags as Ie>::TYPE, <ReportingFlags as Ie>::NAME),
    (
        <ReportingFrequency as Ie>::TYPE,
        <ReportingFrequency as Ie>::NAME,
    ),
    (
        <ReportingSuggestionInfo as Ie>::TYPE,
        <ReportingSuggestionInfo as Ie>::NAME,
    ),
    (
        <ReportingThresholds as Ie>::TYPE,
        <ReportingThresholds as Ie>::NAME,
    ),
    (
        <ReportingTriggers as Ie>::TYPE,
        <ReportingTriggers as Ie>::NAME,
    ),
    (
        <RequestedAccessAvailabilityInformation as Ie>::TYPE,
        <RequestedAccessAvailabilityInformation as Ie>::NAME,
    ),
    (
        <RequestedClockDriftInformation as Ie>::TYPE,
        <RequestedClockDriftInformation as Ie>::NAME,
    ),
    (
        <RequestedQosMonitoring as Ie>::TYPE,
        <RequestedQosMonitoring as Ie>::NAME,
    ),
    (<Rqi as Ie>::TYPE, <Rqi as Ie>::NAME),
    (
        <RtpHeaderExtensionAdditionalInformation as Ie>::TYPE,
        <RtpHeaderExtensionAdditionalInformation as Ie>::NAME,
    ),
    (
        <RtpHeaderExtensionId as Ie>::TYPE,
        <RtpHeaderExtensionId as Ie>::NAME,
    ),
    (
        <RtpHeaderExtensionType as Ie>::TYPE,
        <RtpHeaderExtensionType as Ie>::NAME,
    ),
    (
        <RtpPayloadFormat as Ie>::TYPE,
        <RtpPayloadFormat as Ie>::NAME,
    ),
    (<RtpPayloadType as Ie>::TYPE, <RtpPayloadType as Ie>::NAME),
    (<STag as Ie>::TYPE, <STag as Ie>::NAME),
    (
        <SconeThroughputAdvice as Ie>::TYPE,
        <SconeThroughputAdvice as Ie>::NAME,
    ),
    (<SdfFilter as Ie>::TYPE, <SdfFilter as Ie>::NAME),
    (
        <SecurityModeOwampTwamp as Ie>::TYPE,
        <SecurityModeOwampTwamp as Ie>::NAME,
    ),
    (
        <SecurityModeStamp as Ie>::TYPE,
        <SecurityModeStamp as Ie>::NAME,
    ),
    (<SequenceNumber as Ie>::TYPE, <SequenceNumber as Ie>::NAME),
    (
        <SessionReflectorModeStamp as Ie>::TYPE,
        <SessionReflectorModeStamp as Ie>::NAME,
    ),
    (<SmfChangeReason as Ie>::TYPE, <SmfChangeReason as Ie>::NAME),
    (<SmfSetId as Ie>::TYPE, <SmfSetId as Ie>::NAME),
    (<SnssaiIe as Ie>::TYPE, <SnssaiIe as Ie>::NAME),
    (<SourceInterface as Ie>::TYPE, <SourceInterface as Ie>::NAME),
    (<SourceIpAddress as Ie>::TYPE, <SourceIpAddress as Ie>::NAME),
    (<SrrId as Ie>::TYPE, <SrrId as Ie>::NAME),
    (<StartTime as Ie>::TYPE, <StartTime as Ie>::NAME),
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
        <SubsequentEventQuota as Ie>::TYPE,
        <SubsequentEventQuota as Ie>::NAME,
    ),
    (
        <SubsequentEventThreshold as Ie>::TYPE,
        <SubsequentEventThreshold as Ie>::NAME,
    ),
    (
        <SubsequentTimeQuota as Ie>::TYPE,
        <SubsequentTimeQuota as Ie>::NAME,
    ),
    (
        <SubsequentTimeThreshold as Ie>::TYPE,
        <SubsequentTimeThreshold as Ie>::NAME,
    ),
    (
        <SubsequentVolumeQuota as Ie>::TYPE,
        <SubsequentVolumeQuota as Ie>::NAME,
    ),
    (
        <SubsequentVolumeThreshold as Ie>::TYPE,
        <SubsequentVolumeThreshold as Ie>::NAME,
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
        <TimeOfFirstPacket as Ie>::TYPE,
        <TimeOfFirstPacket as Ie>::NAME,
    ),
    (
        <TimeOfLastPacket as Ie>::TYPE,
        <TimeOfLastPacket as Ie>::NAME,
    ),
    (
        <TimeOffsetMeasurement as Ie>::TYPE,
        <TimeOffsetMeasurement as Ie>::NAME,
    ),
    (
        <TimeOffsetThreshold as Ie>::TYPE,
        <TimeOffsetThreshold as Ie>::NAME,
    ),
    (<TimeQuota as Ie>::TYPE, <TimeQuota as Ie>::NAME),
    (
        <TimeQuotaMechanism as Ie>::TYPE,
        <TimeQuotaMechanism as Ie>::NAME,
    ),
    (<TimeStamp as Ie>::TYPE, <TimeStamp as Ie>::NAME),
    (<TimeThreshold as Ie>::TYPE, <TimeThreshold as Ie>::NAME),
    (<Timer as Ie>::TYPE, <Timer as Ie>::NAME),
    (<TlContainer as Ie>::TYPE, <TlContainer as Ie>::NAME),
    (
        <TraceInformation as Ie>::TYPE,
        <TraceInformation as Ie>::NAME,
    ),
    (
        <TrafficEndpointId as Ie>::TYPE,
        <TrafficEndpointId as Ie>::NAME,
    ),
    (
        <TrafficParameterMeasurementIndication as Ie>::TYPE,
        <TrafficParameterMeasurementIndication as Ie>::NAME,
    ),
    (
        <TrafficParameterThreshold as Ie>::TYPE,
        <TrafficParameterThreshold as Ie>::NAME,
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
        <UeLevelMeasurementsConfiguration as Ie>::TYPE,
        <UeLevelMeasurementsConfiguration as Ie>::NAME,
    ),
    (<UlPeriodicity as Ie>::TYPE, <UlPeriodicity as Ie>::NAME),
    (
        <UpFunctionFeatures as Ie>::TYPE,
        <UpFunctionFeatures as Ie>::NAME,
    ),
    (<UrSeqn as Ie>::TYPE, <UrSeqn as Ie>::NAME),
    (<Uri as Ie>::TYPE, <Uri as Ie>::NAME),
    (<UrrId as Ie>::TYPE, <UrrId as Ie>::NAME),
    (
        <UsageInformation as Ie>::TYPE,
        <UsageInformation as Ie>::NAME,
    ),
    (
        <UsageReportTrigger as Ie>::TYPE,
        <UsageReportTrigger as Ie>::NAME,
    ),
    (<UserId as Ie>::TYPE, <UserId as Ie>::NAME),
    (
        <UserPlaneInactivityTimer as Ie>::TYPE,
        <UserPlaneInactivityTimer as Ie>::NAME,
    ),
    (
        <UserPlaneNodeId5gs as Ie>::TYPE,
        <UserPlaneNodeId5gs as Ie>::NAME,
    ),
    (
        <UserPlaneNodeManagementInformationContainer as Ie>::TYPE,
        <UserPlaneNodeManagementInformationContainer as Ie>::NAME,
    ),
    (<ValidityTimer as Ie>::TYPE, <ValidityTimer as Ie>::NAME),
    (
        <VendorSpecificNodeReportType as Ie>::TYPE,
        <VendorSpecificNodeReportType as Ie>::NAME,
    ),
    (
        <VolumeMeasurement as Ie>::TYPE,
        <VolumeMeasurement as Ie>::NAME,
    ),
    (<VolumeQuota as Ie>::TYPE, <VolumeQuota as Ie>::NAME),
    (<VolumeThreshold as Ie>::TYPE, <VolumeThreshold as Ie>::NAME),
    (<Weight as Ie>::TYPE, <Weight as Ie>::NAME),
];

fn normalise<T: Ie>(data: &[u8]) -> Result<Vec<u8>, IeError> {
    let v = T::decode_value(data)?;
    let mut w = pfcp_wire::Writer::new();
    v.encode_value(&mut w)?;
    Ok(w.into_vec())
}

/// Decode the *value* of the IE of type `ie_type` and encode it again, without validating (what a decoder-then-relay would do).
/// `None` for a type this crate has no leaf codec for (an unknown or grouped IE). Used by the property tests and the fuzz targets: for
/// any input it must return, never panic, and `normalise(normalise(x)) == normalise(x)`.
pub fn roundtrip_value(ie_type: u16, data: &[u8]) -> Option<Result<Vec<u8>, IeError>> {
    Some(match ie_type {
        <AbnormalTrafficPatternId as Ie>::TYPE => normalise::<AbnormalTrafficPatternId>(data),
        <AccessAvailabilityInformation as Ie>::TYPE => {
            normalise::<AccessAvailabilityInformation>(data)
        }
        <ActivatePredefinedRules as Ie>::TYPE => normalise::<ActivatePredefinedRules>(data),
        <ActivationTime as Ie>::TYPE => normalise::<ActivationTime>(data),
        <AdditionalUsageReportsInformation as Ie>::TYPE => {
            normalise::<AdditionalUsageReportsInformation>(data)
        }
        <AggregatedUrrId as Ie>::TYPE => normalise::<AggregatedUrrId>(data),
        <AlternativeSmfIpAddress as Ie>::TYPE => normalise::<AlternativeSmfIpAddress>(data),
        <ApnDnn as Ie>::TYPE => normalise::<ApnDnn>(data),
        <ApplicationId as Ie>::TYPE => normalise::<ApplicationId>(data),
        <ApplicationInstanceId as Ie>::TYPE => normalise::<ApplicationInstanceId>(data),
        <ApplyAction as Ie>::TYPE => normalise::<ApplyAction>(data),
        <AreaSessionId as Ie>::TYPE => normalise::<AreaSessionId>(data),
        <AtsssLlControlInformation as Ie>::TYPE => normalise::<AtsssLlControlInformation>(data),
        <AtsssLlInformation as Ie>::TYPE => normalise::<AtsssLlInformation>(data),
        <AveragePacketDelay as Ie>::TYPE => normalise::<AveragePacketDelay>(data),
        <AveragingWindow as Ie>::TYPE => normalise::<AveragingWindow>(data),
        <BarId as Ie>::TYPE => normalise::<BarId>(data),
        <BindingIndication as Ie>::TYPE => normalise::<BindingIndication>(data),
        <CTag as Ie>::TYPE => normalise::<CTag>(data),
        <CalledNumber as Ie>::TYPE => normalise::<CalledNumber>(data),
        <CallingNumber as Ie>::TYPE => normalise::<CallingNumber>(data),
        <Cause as Ie>::TYPE => normalise::<Cause>(data),
        <ConfiguredTimeDomain as Ie>::TYPE => normalise::<ConfiguredTimeDomain>(data),
        <CpFunctionFeatures as Ie>::TYPE => normalise::<CpFunctionFeatures>(data),
        <CpIpAddress as Ie>::TYPE => normalise::<CpIpAddress>(data),
        <CpPfcpEntityIpAddress as Ie>::TYPE => normalise::<CpPfcpEntityIpAddress>(data),
        <CreateBridgeRouterInfo as Ie>::TYPE => normalise::<CreateBridgeRouterInfo>(data),
        <CumulativeRateRatioMeasurement as Ie>::TYPE => {
            normalise::<CumulativeRateRatioMeasurement>(data)
        }
        <CumulativeRateRatioThreshold as Ie>::TYPE => {
            normalise::<CumulativeRateRatioThreshold>(data)
        }
        <DataNetworkAccessIdentifier as Ie>::TYPE => normalise::<DataNetworkAccessIdentifier>(data),
        <DataStatus as Ie>::TYPE => normalise::<DataStatus>(data),
        <DeactivatePredefinedRules as Ie>::TYPE => normalise::<DeactivatePredefinedRules>(data),
        <DeactivationTime as Ie>::TYPE => normalise::<DeactivationTime>(data),
        <DestinationInterface as Ie>::TYPE => normalise::<DestinationInterface>(data),
        <DlBufferingDuration as Ie>::TYPE => normalise::<DlBufferingDuration>(data),
        <DlBufferingSuggestedPacketCount as Ie>::TYPE => {
            normalise::<DlBufferingSuggestedPacketCount>(data)
        }
        <DlDataPacketsSize as Ie>::TYPE => normalise::<DlDataPacketsSize>(data),
        <DlFlowLevelMarking as Ie>::TYPE => normalise::<DlFlowLevelMarking>(data),
        <DlPeriodicity as Ie>::TYPE => normalise::<DlPeriodicity>(data),
        <DnsQueryResponseFilter as Ie>::TYPE => normalise::<DnsQueryResponseFilter>(data),
        <DnsServerAddress as Ie>::TYPE => normalise::<DnsServerAddress>(data),
        <DownlinkDataNotificationDelay as Ie>::TYPE => {
            normalise::<DownlinkDataNotificationDelay>(data)
        }
        <DownlinkDataServiceInformation as Ie>::TYPE => {
            normalise::<DownlinkDataServiceInformation>(data)
        }
        <DroppedDlTrafficThreshold as Ie>::TYPE => normalise::<DroppedDlTrafficThreshold>(data),
        <DscpToPpiMappingInformation as Ie>::TYPE => normalise::<DscpToPpiMappingInformation>(data),
        <DurationMeasurement as Ie>::TYPE => normalise::<DurationMeasurement>(data),
        <EndTime as Ie>::TYPE => normalise::<EndTime>(data),
        <EthernetFilterId as Ie>::TYPE => normalise::<EthernetFilterId>(data),
        <EthernetFilterProperties as Ie>::TYPE => normalise::<EthernetFilterProperties>(data),
        <EthernetInactivityTimer as Ie>::TYPE => normalise::<EthernetInactivityTimer>(data),
        <EthernetPduSessionInformation as Ie>::TYPE => {
            normalise::<EthernetPduSessionInformation>(data)
        }
        <Ethertype as Ie>::TYPE => normalise::<Ethertype>(data),
        <EventNotificationUri as Ie>::TYPE => normalise::<EventNotificationUri>(data),
        <EventQuota as Ie>::TYPE => normalise::<EventQuota>(data),
        <EventThreshold as Ie>::TYPE => normalise::<EventThreshold>(data),
        <ExpeditedTransferIndication as Ie>::TYPE => normalise::<ExpeditedTransferIndication>(data),
        <ExtendedDlBufferingNotificationPolicy as Ie>::TYPE => {
            normalise::<ExtendedDlBufferingNotificationPolicy>(data)
        }
        <FailedRuleId as Ie>::TYPE => normalise::<FailedRuleId>(data),
        <FarId as Ie>::TYPE => normalise::<FarId>(data),
        <FlowInformation as Ie>::TYPE => normalise::<FlowInformation>(data),
        <ForwardingPolicy as Ie>::TYPE => normalise::<ForwardingPolicy>(data),
        <FqCsid as Ie>::TYPE => normalise::<FqCsid>(data),
        <FramedIpv6Route as Ie>::TYPE => normalise::<FramedIpv6Route>(data),
        <FramedRoute as Ie>::TYPE => normalise::<FramedRoute>(data),
        <FramedRouting as Ie>::TYPE => normalise::<FramedRouting>(data),
        <Fseid as Ie>::TYPE => normalise::<Fseid>(data),
        <Fteid as Ie>::TYPE => normalise::<Fteid>(data),
        <GateStatus as Ie>::TYPE => normalise::<GateStatus>(data),
        <Gbr as Ie>::TYPE => normalise::<Gbr>(data),
        <GracefulReleasePeriod as Ie>::TYPE => normalise::<GracefulReleasePeriod>(data),
        <GroupId as Ie>::TYPE => normalise::<GroupId>(data),
        <GtpuPathInterfaceType as Ie>::TYPE => normalise::<GtpuPathInterfaceType>(data),
        <HeaderDetectionReference as Ie>::TYPE => normalise::<HeaderDetectionReference>(data),
        <HeaderDetectionSupportInformation as Ie>::TYPE => {
            normalise::<HeaderDetectionSupportInformation>(data)
        }
        <HeaderEnrichment as Ie>::TYPE => normalise::<HeaderEnrichment>(data),
        <HeaderHandlingAction as Ie>::TYPE => normalise::<HeaderHandlingAction>(data),
        <HeaderHandlingCondition as Ie>::TYPE => normalise::<HeaderHandlingCondition>(data),
        <HeaderHandlingControlId as Ie>::TYPE => normalise::<HeaderHandlingControlId>(data),
        <HeaderHandlingControlReference as Ie>::TYPE => {
            normalise::<HeaderHandlingControlReference>(data)
        }
        <HeaderHandlingControlRuleId as Ie>::TYPE => normalise::<HeaderHandlingControlRuleId>(data),
        <HeaderHandlingReportingIndication as Ie>::TYPE => {
            normalise::<HeaderHandlingReportingIndication>(data)
        }
        <HeaderInformation as Ie>::TYPE => normalise::<HeaderInformation>(data),
        <HeaderValue as Ie>::TYPE => normalise::<HeaderValue>(data),
        <HmacKeyStamp as Ie>::TYPE => normalise::<HmacKeyStamp>(data),
        <HplmnSnssai as Ie>::TYPE => normalise::<HplmnSnssai>(data),
        <InactivityDetectionTime as Ie>::TYPE => normalise::<InactivityDetectionTime>(data),
        <InterfaceType3gpp as Ie>::TYPE => normalise::<InterfaceType3gpp>(data),
        <IpAddressAndPortNumberReplacement as Ie>::TYPE => {
            normalise::<IpAddressAndPortNumberReplacement>(data)
        }
        <IpMulticastAddress as Ie>::TYPE => normalise::<IpMulticastAddress>(data),
        <IpVersion as Ie>::TYPE => normalise::<IpVersion>(data),
        <KeyIdAndSharedSecret as Ie>::TYPE => normalise::<KeyIdAndSharedSecret>(data),
        <L2tpSessionIndications as Ie>::TYPE => normalise::<L2tpSessionIndications>(data),
        <L2tpUserAuthentication as Ie>::TYPE => normalise::<L2tpUserAuthentication>(data),
        <LinkSpecificMultipathIpAddress as Ie>::TYPE => {
            normalise::<LinkSpecificMultipathIpAddress>(data)
        }
        <LinkedUrrId as Ie>::TYPE => normalise::<LinkedUrrId>(data),
        <LnsAddress as Ie>::TYPE => normalise::<LnsAddress>(data),
        <LocalIngressTunnel as Ie>::TYPE => normalise::<LocalIngressTunnel>(data),
        <MacAddress as Ie>::TYPE => normalise::<MacAddress>(data),
        <MacAddressesDetected as Ie>::TYPE => normalise::<MacAddressesDetected>(data),
        <MacAddressesRemoved as Ie>::TYPE => normalise::<MacAddressesRemoved>(data),
        <MappedN6IpAddress as Ie>::TYPE => normalise::<MappedN6IpAddress>(data),
        <MarId as Ie>::TYPE => normalise::<MarId>(data),
        <MaximumPacketDelay as Ie>::TYPE => normalise::<MaximumPacketDelay>(data),
        <MaximumReceiveUnit as Ie>::TYPE => normalise::<MaximumReceiveUnit>(data),
        <Mbr as Ie>::TYPE => normalise::<Mbr>(data),
        <MbsN4RespFlags as Ie>::TYPE => normalise::<MbsN4RespFlags>(data),
        <MbsN4mbReqFlags as Ie>::TYPE => normalise::<MbsN4mbReqFlags>(data),
        <MbsSessionIdentifier as Ie>::TYPE => normalise::<MbsSessionIdentifier>(data),
        <MbsUnicastParametersId as Ie>::TYPE => normalise::<MbsUnicastParametersId>(data),
        <MeasurementEndpointAddress as Ie>::TYPE => normalise::<MeasurementEndpointAddress>(data),
        <MeasurementEndpointPortNumber as Ie>::TYPE => {
            normalise::<MeasurementEndpointPortNumber>(data)
        }
        <MeasurementIndication as Ie>::TYPE => normalise::<MeasurementIndication>(data),
        <MeasurementInformation as Ie>::TYPE => normalise::<MeasurementInformation>(data),
        <MeasurementMethod as Ie>::TYPE => normalise::<MeasurementMethod>(data),
        <MeasurementPeriod as Ie>::TYPE => normalise::<MeasurementPeriod>(data),
        <MeasurementReportingType as Ie>::TYPE => normalise::<MeasurementReportingType>(data),
        <MediaRelatedInformationTransferInfo as Ie>::TYPE => {
            normalise::<MediaRelatedInformationTransferInfo>(data)
        }
        <MediaTransportProtocol as Ie>::TYPE => normalise::<MediaTransportProtocol>(data),
        <Metadata as Ie>::TYPE => normalise::<Metadata>(data),
        <Metric as Ie>::TYPE => normalise::<Metric>(data),
        <MinimumPacketDelay as Ie>::TYPE => normalise::<MinimumPacketDelay>(data),
        <MinimumWaitTime as Ie>::TYPE => normalise::<MinimumWaitTime>(data),
        <MitigationActions as Ie>::TYPE => normalise::<MitigationActions>(data),
        <MonitoringTime as Ie>::TYPE => normalise::<MonitoringTime>(data),
        <MoqControlInformation as Ie>::TYPE => normalise::<MoqControlInformation>(data),
        <MoqRelayIpAddress as Ie>::TYPE => normalise::<MoqRelayIpAddress>(data),
        <MpquicAddressInformation as Ie>::TYPE => normalise::<MpquicAddressInformation>(data),
        <MpquicControlInformation as Ie>::TYPE => normalise::<MpquicControlInformation>(data),
        <MptcpAddressInformation as Ie>::TYPE => normalise::<MptcpAddressInformation>(data),
        <MptcpControlInformation as Ie>::TYPE => normalise::<MptcpControlInformation>(data),
        <MtEdtControlInformation as Ie>::TYPE => normalise::<MtEdtControlInformation>(data),
        <MtSdtControlInformation as Ie>::TYPE => normalise::<MtSdtControlInformation>(data),
        <MulticastTransportInformation as Ie>::TYPE => {
            normalise::<MulticastTransportInformation>(data)
        }
        <MultipathApplicableIndication as Ie>::TYPE => {
            normalise::<MultipathApplicableIndication>(data)
        }
        <Multiplier as Ie>::TYPE => normalise::<Multiplier>(data),
        <N6DelayMeasurementControlInformationId as Ie>::TYPE => {
            normalise::<N6DelayMeasurementControlInformationId>(data)
        }
        <N6DelayMeasurementFailureInformation as Ie>::TYPE => {
            normalise::<N6DelayMeasurementFailureInformation>(data)
        }
        <N6DelayMeasurementInformation as Ie>::TYPE => {
            normalise::<N6DelayMeasurementInformation>(data)
        }
        <N6DelayMeasurementProtocols as Ie>::TYPE => normalise::<N6DelayMeasurementProtocols>(data),
        <N6JitterMeasurement as Ie>::TYPE => normalise::<N6JitterMeasurement>(data),
        <N6RoutingInformation as Ie>::TYPE => normalise::<N6RoutingInformation>(data),
        <NbnsServerAddress as Ie>::TYPE => normalise::<NbnsServerAddress>(data),
        <NetworkInstance as Ie>::TYPE => normalise::<NetworkInstance>(data),
        <NfInstanceId as Ie>::TYPE => normalise::<NfInstanceId>(data),
        <NodeId as Ie>::TYPE => normalise::<NodeId>(data),
        <NodeLevelRuleId as Ie>::TYPE => normalise::<NodeLevelRuleId>(data),
        <NodeReportType as Ie>::TYPE => normalise::<NodeReportType>(data),
        <NotificationCorrelationId as Ie>::TYPE => normalise::<NotificationCorrelationId>(data),
        <NumberOfReports as Ie>::TYPE => normalise::<NumberOfReports>(data),
        <NumberOfUeIpAddresses as Ie>::TYPE => normalise::<NumberOfUeIpAddresses>(data),
        <NwTtPortNumber as Ie>::TYPE => normalise::<NwTtPortNumber>(data),
        <OciFlags as Ie>::TYPE => normalise::<OciFlags>(data),
        <OffendingIe as Ie>::TYPE => normalise::<OffendingIe>(data),
        <OffendingIeInformation as Ie>::TYPE => normalise::<OffendingIeInformation>(data),
        <OnPathN6ConnectionInformation as Ie>::TYPE => {
            normalise::<OnPathN6ConnectionInformation>(data)
        }
        <OperatorConfigurableUpfCapability as Ie>::TYPE => {
            normalise::<OperatorConfigurableUpfCapability>(data)
        }
        <OuterHeaderCreation as Ie>::TYPE => normalise::<OuterHeaderCreation>(data),
        <OuterHeaderRemoval as Ie>::TYPE => normalise::<OuterHeaderRemoval>(data),
        <PacketDelayThresholds as Ie>::TYPE => normalise::<PacketDelayThresholds>(data),
        <PacketInspectionFunctionality as Ie>::TYPE => {
            normalise::<PacketInspectionFunctionality>(data)
        }
        <PacketRate as Ie>::TYPE => normalise::<PacketRate>(data),
        <PacketRateStatus as Ie>::TYPE => normalise::<PacketRateStatus>(data),
        <PacketReplicationAndDetectionCarryOnInformation as Ie>::TYPE => {
            normalise::<PacketReplicationAndDetectionCarryOnInformation>(data)
        }
        <PagingPolicyIndicator as Ie>::TYPE => normalise::<PagingPolicyIndicator>(data),
        <PdnType as Ie>::TYPE => normalise::<PdnType>(data),
        <PdrId as Ie>::TYPE => normalise::<PdrId>(data),
        <PduSetImportance as Ie>::TYPE => normalise::<PduSetImportance>(data),
        <PduSetImportanceN6Unmarked as Ie>::TYPE => normalise::<PduSetImportanceN6Unmarked>(data),
        <PfcpAsReqFlags as Ie>::TYPE => normalise::<PfcpAsReqFlags>(data),
        <PfcpAsRspFlags as Ie>::TYPE => normalise::<PfcpAsRspFlags>(data),
        <PfcpAssociationReleaseRequest as Ie>::TYPE => {
            normalise::<PfcpAssociationReleaseRequest>(data)
        }
        <PfcpAuReqFlags as Ie>::TYPE => normalise::<PfcpAuReqFlags>(data),
        <PfcpSdRspFlags as Ie>::TYPE => normalise::<PfcpSdRspFlags>(data),
        <PfcpSeReqFlags as Ie>::TYPE => normalise::<PfcpSeReqFlags>(data),
        <PfcpSmReqFlags as Ie>::TYPE => normalise::<PfcpSmReqFlags>(data),
        <PfcpSrReqFlags as Ie>::TYPE => normalise::<PfcpSrReqFlags>(data),
        <PfcpSrRspFlags as Ie>::TYPE => normalise::<PfcpSrRspFlags>(data),
        <PfdContents as Ie>::TYPE => normalise::<PfdContents>(data),
        <PmfAddressInformation as Ie>::TYPE => normalise::<PmfAddressInformation>(data),
        <PmfControlInformation as Ie>::TYPE => normalise::<PmfControlInformation>(data),
        <PortManagementInformationContainer as Ie>::TYPE => {
            normalise::<PortManagementInformationContainer>(data)
        }
        <PortNumber as Ie>::TYPE => normalise::<PortNumber>(data),
        <Precedence as Ie>::TYPE => normalise::<Precedence>(data),
        <PredefinedRulesName as Ie>::TYPE => normalise::<PredefinedRulesName>(data),
        <Priority as Ie>::TYPE => normalise::<Priority>(data),
        <Proxying as Ie>::TYPE => normalise::<Proxying>(data),
        <QerControlIndications as Ie>::TYPE => normalise::<QerControlIndications>(data),
        <QerCorrelationId as Ie>::TYPE => normalise::<QerCorrelationId>(data),
        <QerId as Ie>::TYPE => normalise::<QerId>(data),
        <QerIndications as Ie>::TYPE => normalise::<QerIndications>(data),
        <Qfi as Ie>::TYPE => normalise::<Qfi>(data),
        <QosMonitoringMeasurement as Ie>::TYPE => normalise::<QosMonitoringMeasurement>(data),
        <QosReportTrigger as Ie>::TYPE => normalise::<QosReportTrigger>(data),
        <QueryUrrReference as Ie>::TYPE => normalise::<QueryUrrReference>(data),
        <QuotaHoldingTime as Ie>::TYPE => normalise::<QuotaHoldingTime>(data),
        <QuotaValidityTime as Ie>::TYPE => normalise::<QuotaValidityTime>(data),
        <RatType as Ie>::TYPE => normalise::<RatType>(data),
        <RdsConfigurationInformation as Ie>::TYPE => normalise::<RdsConfigurationInformation>(data),
        <RecoveryTimeStamp as Ie>::TYPE => normalise::<RecoveryTimeStamp>(data),
        <RedirectInformation as Ie>::TYPE => normalise::<RedirectInformation>(data),
        <RemainingDataReportingIndication as Ie>::TYPE => {
            normalise::<RemainingDataReportingIndication>(data)
        }
        <RemoteGtpuPeer as Ie>::TYPE => normalise::<RemoteGtpuPeer>(data),
        <ReportType as Ie>::TYPE => normalise::<ReportType>(data),
        <ReportingControlInformation as Ie>::TYPE => normalise::<ReportingControlInformation>(data),
        <ReportingEndpointId as Ie>::TYPE => normalise::<ReportingEndpointId>(data),
        <ReportingFlags as Ie>::TYPE => normalise::<ReportingFlags>(data),
        <ReportingFrequency as Ie>::TYPE => normalise::<ReportingFrequency>(data),
        <ReportingSuggestionInfo as Ie>::TYPE => normalise::<ReportingSuggestionInfo>(data),
        <ReportingThresholds as Ie>::TYPE => normalise::<ReportingThresholds>(data),
        <ReportingTriggers as Ie>::TYPE => normalise::<ReportingTriggers>(data),
        <RequestedAccessAvailabilityInformation as Ie>::TYPE => {
            normalise::<RequestedAccessAvailabilityInformation>(data)
        }
        <RequestedClockDriftInformation as Ie>::TYPE => {
            normalise::<RequestedClockDriftInformation>(data)
        }
        <RequestedQosMonitoring as Ie>::TYPE => normalise::<RequestedQosMonitoring>(data),
        <Rqi as Ie>::TYPE => normalise::<Rqi>(data),
        <RtpHeaderExtensionAdditionalInformation as Ie>::TYPE => {
            normalise::<RtpHeaderExtensionAdditionalInformation>(data)
        }
        <RtpHeaderExtensionId as Ie>::TYPE => normalise::<RtpHeaderExtensionId>(data),
        <RtpHeaderExtensionType as Ie>::TYPE => normalise::<RtpHeaderExtensionType>(data),
        <RtpPayloadFormat as Ie>::TYPE => normalise::<RtpPayloadFormat>(data),
        <RtpPayloadType as Ie>::TYPE => normalise::<RtpPayloadType>(data),
        <STag as Ie>::TYPE => normalise::<STag>(data),
        <SconeThroughputAdvice as Ie>::TYPE => normalise::<SconeThroughputAdvice>(data),
        <SdfFilter as Ie>::TYPE => normalise::<SdfFilter>(data),
        <SecurityModeOwampTwamp as Ie>::TYPE => normalise::<SecurityModeOwampTwamp>(data),
        <SecurityModeStamp as Ie>::TYPE => normalise::<SecurityModeStamp>(data),
        <SequenceNumber as Ie>::TYPE => normalise::<SequenceNumber>(data),
        <SessionReflectorModeStamp as Ie>::TYPE => normalise::<SessionReflectorModeStamp>(data),
        <SmfChangeReason as Ie>::TYPE => normalise::<SmfChangeReason>(data),
        <SmfSetId as Ie>::TYPE => normalise::<SmfSetId>(data),
        <SnssaiIe as Ie>::TYPE => normalise::<SnssaiIe>(data),
        <SourceInterface as Ie>::TYPE => normalise::<SourceInterface>(data),
        <SourceIpAddress as Ie>::TYPE => normalise::<SourceIpAddress>(data),
        <SrrId as Ie>::TYPE => normalise::<SrrId>(data),
        <StartTime as Ie>::TYPE => normalise::<StartTime>(data),
        <SteeringFunctionality as Ie>::TYPE => normalise::<SteeringFunctionality>(data),
        <SteeringMode as Ie>::TYPE => normalise::<SteeringMode>(data),
        <SteeringModeIndicator as Ie>::TYPE => normalise::<SteeringModeIndicator>(data),
        <SubsequentEventQuota as Ie>::TYPE => normalise::<SubsequentEventQuota>(data),
        <SubsequentEventThreshold as Ie>::TYPE => normalise::<SubsequentEventThreshold>(data),
        <SubsequentTimeQuota as Ie>::TYPE => normalise::<SubsequentTimeQuota>(data),
        <SubsequentTimeThreshold as Ie>::TYPE => normalise::<SubsequentTimeThreshold>(data),
        <SubsequentVolumeQuota as Ie>::TYPE => normalise::<SubsequentVolumeQuota>(data),
        <SubsequentVolumeThreshold as Ie>::TYPE => normalise::<SubsequentVolumeThreshold>(data),
        <SuggestedBufferingPacketsCount as Ie>::TYPE => {
            normalise::<SuggestedBufferingPacketsCount>(data)
        }
        <Thresholds as Ie>::TYPE => normalise::<Thresholds>(data),
        <TimeDomainNumber as Ie>::TYPE => normalise::<TimeDomainNumber>(data),
        <TimeOfFirstPacket as Ie>::TYPE => normalise::<TimeOfFirstPacket>(data),
        <TimeOfLastPacket as Ie>::TYPE => normalise::<TimeOfLastPacket>(data),
        <TimeOffsetMeasurement as Ie>::TYPE => normalise::<TimeOffsetMeasurement>(data),
        <TimeOffsetThreshold as Ie>::TYPE => normalise::<TimeOffsetThreshold>(data),
        <TimeQuota as Ie>::TYPE => normalise::<TimeQuota>(data),
        <TimeQuotaMechanism as Ie>::TYPE => normalise::<TimeQuotaMechanism>(data),
        <TimeStamp as Ie>::TYPE => normalise::<TimeStamp>(data),
        <TimeThreshold as Ie>::TYPE => normalise::<TimeThreshold>(data),
        <Timer as Ie>::TYPE => normalise::<Timer>(data),
        <TlContainer as Ie>::TYPE => normalise::<TlContainer>(data),
        <TraceInformation as Ie>::TYPE => normalise::<TraceInformation>(data),
        <TrafficEndpointId as Ie>::TYPE => normalise::<TrafficEndpointId>(data),
        <TrafficParameterMeasurementIndication as Ie>::TYPE => {
            normalise::<TrafficParameterMeasurementIndication>(data)
        }
        <TrafficParameterThreshold as Ie>::TYPE => normalise::<TrafficParameterThreshold>(data),
        <TransportLevelMarking as Ie>::TYPE => normalise::<TransportLevelMarking>(data),
        <TransportLevelMarkingIndications as Ie>::TYPE => {
            normalise::<TransportLevelMarkingIndications>(data)
        }
        <TransportMode as Ie>::TYPE => normalise::<TransportMode>(data),
        <TunnelPassword as Ie>::TYPE => normalise::<TunnelPassword>(data),
        <TunnelPreference as Ie>::TYPE => normalise::<TunnelPreference>(data),
        <UeIpAddress as Ie>::TYPE => normalise::<UeIpAddress>(data),
        <UeIpAddressPoolIdentity as Ie>::TYPE => normalise::<UeIpAddressPoolIdentity>(data),
        <UeLevelMeasurementsConfiguration as Ie>::TYPE => {
            normalise::<UeLevelMeasurementsConfiguration>(data)
        }
        <UlPeriodicity as Ie>::TYPE => normalise::<UlPeriodicity>(data),
        <UpFunctionFeatures as Ie>::TYPE => normalise::<UpFunctionFeatures>(data),
        <UrSeqn as Ie>::TYPE => normalise::<UrSeqn>(data),
        <Uri as Ie>::TYPE => normalise::<Uri>(data),
        <UrrId as Ie>::TYPE => normalise::<UrrId>(data),
        <UsageInformation as Ie>::TYPE => normalise::<UsageInformation>(data),
        <UsageReportTrigger as Ie>::TYPE => normalise::<UsageReportTrigger>(data),
        <UserId as Ie>::TYPE => normalise::<UserId>(data),
        <UserPlaneInactivityTimer as Ie>::TYPE => normalise::<UserPlaneInactivityTimer>(data),
        <UserPlaneNodeId5gs as Ie>::TYPE => normalise::<UserPlaneNodeId5gs>(data),
        <UserPlaneNodeManagementInformationContainer as Ie>::TYPE => {
            normalise::<UserPlaneNodeManagementInformationContainer>(data)
        }
        <ValidityTimer as Ie>::TYPE => normalise::<ValidityTimer>(data),
        <VendorSpecificNodeReportType as Ie>::TYPE => {
            normalise::<VendorSpecificNodeReportType>(data)
        }
        <VolumeMeasurement as Ie>::TYPE => normalise::<VolumeMeasurement>(data),
        <VolumeQuota as Ie>::TYPE => normalise::<VolumeQuota>(data),
        <VolumeThreshold as Ie>::TYPE => normalise::<VolumeThreshold>(data),
        <Weight as Ie>::TYPE => normalise::<Weight>(data),
        _ => return None,
    })
}
