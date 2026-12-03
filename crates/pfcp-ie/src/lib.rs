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

mod basic;
mod bitmap;
mod cause;
mod detect;
mod error;
mod ethernet;
mod features;
mod flags;
mod fteid;
mod ie;
mod macros;
mod misc;
mod net;
mod node;
mod tsc;
mod util;

pub use basic::*;
pub use bitmap::{Bit, Bitmap};
pub use cause::Cause;
pub use detect::*;
pub use error::IeError;
pub use ethernet::*;
pub use features::{CpFunctionFeatures, UpFunctionFeatures};
pub use flags::*;
pub use fteid::Fteid;
pub use ie::Ie;
pub use misc::*;
pub use net::*;
pub use node::*;
pub use tsc::*;
pub use util::{Fqdn, NtpTimestamp};

/// Every leaf IE this crate implements as `(IE type value, name)`. `tests/model.rs` checks each entry against Table 8.1.2-1 and that
/// none is listed twice; step 6 uses it to prove that every defined IE type has a codec. Add new IEs here.
pub const IMPLEMENTED: &[(u16, &str)] = &[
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
    (<BarId as Ie>::TYPE, <BarId as Ie>::NAME),
    (<CTag as Ie>::TYPE, <CTag as Ie>::NAME),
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
    (<FailedRuleId as Ie>::TYPE, <FailedRuleId as Ie>::NAME),
    (<FarId as Ie>::TYPE, <FarId as Ie>::NAME),
    (<FqCsid as Ie>::TYPE, <FqCsid as Ie>::NAME),
    (<FramedIpv6Route as Ie>::TYPE, <FramedIpv6Route as Ie>::NAME),
    (<FramedRoute as Ie>::TYPE, <FramedRoute as Ie>::NAME),
    (<FramedRouting as Ie>::TYPE, <FramedRouting as Ie>::NAME),
    (<Fseid as Ie>::TYPE, <Fseid as Ie>::NAME),
    (<Fteid as Ie>::TYPE, <Fteid as Ie>::NAME),
    (
        <GracefulReleasePeriod as Ie>::TYPE,
        <GracefulReleasePeriod as Ie>::NAME,
    ),
    (<GroupId as Ie>::TYPE, <GroupId as Ie>::NAME),
    (
        <InterfaceType3gpp as Ie>::TYPE,
        <InterfaceType3gpp as Ie>::NAME,
    ),
    (
        <IpMulticastAddress as Ie>::TYPE,
        <IpMulticastAddress as Ie>::NAME,
    ),
    (<IpVersion as Ie>::TYPE, <IpVersion as Ie>::NAME),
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
    (<MarId as Ie>::TYPE, <MarId as Ie>::NAME),
    (<Metric as Ie>::TYPE, <Metric as Ie>::NAME),
    (<NetworkInstance as Ie>::TYPE, <NetworkInstance as Ie>::NAME),
    (<NodeId as Ie>::TYPE, <NodeId as Ie>::NAME),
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
        <OuterHeaderRemoval as Ie>::TYPE,
        <OuterHeaderRemoval as Ie>::NAME,
    ),
    (<PdnType as Ie>::TYPE, <PdnType as Ie>::NAME),
    (<PdrId as Ie>::TYPE, <PdrId as Ie>::NAME),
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
        <PortManagementInformationContainer as Ie>::TYPE,
        <PortManagementInformationContainer as Ie>::NAME,
    ),
    (<PortNumber as Ie>::TYPE, <PortNumber as Ie>::NAME),
    (<Precedence as Ie>::TYPE, <Precedence as Ie>::NAME),
    (
        <PredefinedRulesName as Ie>::TYPE,
        <PredefinedRulesName as Ie>::NAME,
    ),
    (<QerId as Ie>::TYPE, <QerId as Ie>::NAME),
    (<Qfi as Ie>::TYPE, <Qfi as Ie>::NAME),
    (
        <RecoveryTimeStamp as Ie>::TYPE,
        <RecoveryTimeStamp as Ie>::NAME,
    ),
    (<RemoteGtpuPeer as Ie>::TYPE, <RemoteGtpuPeer as Ie>::NAME),
    (
        <RequestedClockDriftInformation as Ie>::TYPE,
        <RequestedClockDriftInformation as Ie>::NAME,
    ),
    (<STag as Ie>::TYPE, <STag as Ie>::NAME),
    (<SdfFilter as Ie>::TYPE, <SdfFilter as Ie>::NAME),
    (<SequenceNumber as Ie>::TYPE, <SequenceNumber as Ie>::NAME),
    (<SmfSetId as Ie>::TYPE, <SmfSetId as Ie>::NAME),
    (<SourceInterface as Ie>::TYPE, <SourceInterface as Ie>::NAME),
    (<SourceIpAddress as Ie>::TYPE, <SourceIpAddress as Ie>::NAME),
    (<SrrId as Ie>::TYPE, <SrrId as Ie>::NAME),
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
];
