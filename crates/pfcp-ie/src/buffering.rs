//! Downlink data buffering and notification: Downlink Data Service Information, notification delay, buffering counts, DL data size,
//! MT-EDT / MT-SDT control, extended notification policy, data status.

use pfcp_wire::{Reader, Writer};

use crate::bitmap::bitmap_ie;
use crate::macros::int_ie;
use crate::{Ie, IeError, Qfi};

/// Downlink Data Service Information (clause 8.2.27): paging policy, QFI and downlink data size reported with a downlink data
/// notification. Flags: PPI bit 1, QFII bit 2, DLPSI bit 3; then, if present, the PPI value (6 bits: a DSCP), the QFI and the 16-bit size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DownlinkDataServiceInformation {
    /// The Paging Policy Indication value: the DSCP of the packet from the PGW (RFC 2474), 6 bits.
    pub paging_policy_indication: Option<u8>,
    pub qfi: Option<Qfi>,
    /// The sum of DL data packet sizes in bytes (DL Data Packets Size).
    pub dl_data_packets_size: Option<u16>,
}

impl Ie for DownlinkDataServiceInformation {
    const TYPE: u16 = 45;
    const NAME: &'static str = "Downlink Data Service Information";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let f = r.u8()?;
        let paging_policy_indication = if f & 1 != 0 {
            Some(r.u8()? & 0x3f)
        } else {
            None
        };
        let qfi = if f & 2 != 0 {
            Some(Qfi(r.u8()? & 0x3f))
        } else {
            None
        };
        let dl_data_packets_size = if f & 4 != 0 { Some(r.u16()?) } else { None };
        Ok(DownlinkDataServiceInformation {
            paging_policy_indication,
            qfi,
            dl_data_packets_size,
        })
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(
            u8::from(self.paging_policy_indication.is_some())
                | u8::from(self.qfi.is_some()) << 1
                | u8::from(self.dl_data_packets_size.is_some()) << 2,
        );
        if let Some(p) = self.paging_policy_indication {
            w.put_u8(p);
        }
        if let Some(q) = self.qfi {
            w.put_u8(q.0);
        }
        if let Some(s) = self.dl_data_packets_size {
            w.put_u16(s);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.paging_policy_indication.is_some_and(|p| p > 63)
            || self.qfi.is_some_and(|q| q.0 > 63)
        {
            return Err(IeError::invalid(
                "Downlink Data Service Information",
                "the PPI value and the QFI are 6 bits",
            ));
        }
        Ok(())
    }
}

int_ie! {
    /// Downlink Data Notification Delay (clause 8.2.28): the delay, in multiples of 50 ms, between a downlink packet and its
    /// notification to the CP function; 0 clears a previously set delay.
    DownlinkDataNotificationDelay, type 46, "Downlink Data Notification Delay", u8
}

impl DownlinkDataNotificationDelay {
    /// The delay in milliseconds.
    pub fn millis(self) -> u32 {
        u32::from(self.0) * 50
    }
}

/// DL Buffering Suggested Packet Count (clause 8.2.30): the maximum number of downlink packets to buffer. The value takes the number of
/// octets the Length says, one or two (so 0 to 65535); encoding uses one octet when the value fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DlBufferingSuggestedPacketCount(pub u16);

impl Ie for DlBufferingSuggestedPacketCount {
    const TYPE: u16 = 48;
    const NAME: &'static str = "DL Buffering Suggested Packet Count";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        match data {
            [a] => Ok(Self(u16::from(*a))),
            [a, b] => Ok(Self(u16::from_be_bytes([*a, *b]))),
            _ => Err(IeError::Length {
                ie: "DL Buffering Suggested Packet Count",
                expected: "1 or 2",
                got: data.len(),
            }),
        }
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match u8::try_from(self.0) {
            Ok(b) => w.put_u8(b),
            Err(_) => w.put_u16(self.0),
        }
        Ok(())
    }
}

int_ie! {
    /// Suggested Buffering Packets Count (clause 8.2.100): the number of UL and DL packets to buffer while waiting for the CP function,
    /// 0 to 255.
    SuggestedBufferingPacketsCount, type 140, "Suggested Buffering Packets Count", u8
}

int_ie! {
    /// DL Data Packets Size (clause 8.2.173): the sum of downlink data packet sizes in bytes that triggers a Downlink Data Report.
    DlDataPacketsSize, type 250, "DL Data Packets Size", u16
}

bitmap_ie! {
    /// MT-EDT Control Information (clause 8.2.172).
    MtEdtControlInformation, type 249, "MT-EDT Control Information", min 1;
    /// Bit 1, Reporting DL data packets Size Indication.
    RDSI = (5, 1);
}

bitmap_ie! {
    /// MT-SDT Control Information (clause 8.2.239): like MT-EDT, per QoS flow.
    MtSdtControlInformation, type 347, "MT-SDT Control Information", min 1;
    /// Bit 1, Reporting DL data packets Size Indication (sum per QoS flow).
    RDSI = (5, 1);
}

bitmap_ie! {
    /// Extended DL Buffering Notification Policy (clause 8.2.238).
    ExtendedDlBufferingNotificationPolicy, type 346, "Extended DL Buffering Notification Policy", min 1;
    /// Bit 1, Extended DL Buffer Notification: notify the first buffered DL packet of each QoS flow for the DL Buffering Duration.
    EDBN = (5, 1);
}

bitmap_ie! {
    /// Data Status (clause 8.2.179): what happened to the first downlink packet (downlink data delivery status).
    DataStatus, type 260, "Data Status", min 1;
    /// Bit 1, the first DL packet was discarded.
    DROP = (5, 1);
    /// Bit 2, the first DL packet was received and buffered.
    BUFF = (5, 2);
}
