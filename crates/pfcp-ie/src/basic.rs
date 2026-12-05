//! Single-value IEs: Sequence Number, Metric, Timer, Graceful Release Period and the rule identifiers.

use core::time::Duration;

use pfcp_wire::{Reader, Writer};

use crate::macros::int_ie;
use crate::{Ie, IeError};

int_ie! {
    /// Sequence Number (clause 8.2.33): an Unsigned32 that sequences load control and overload control information (see the
    /// Load Control Sequence Number and Overload Control Sequence Number IEs of clauses 7.5.3.3 and 7.5.3.4; this is IE type 52,
    /// it is **not** the 24-bit sequence number of the PFCP header).
    SequenceNumber, type 52, "Sequence Number", u32
}

/// Metric (clause 8.2.34): a percentage, 0 to 100; "other values shall be considered as 0". The value is kept as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Metric(pub u8);

impl Metric {
    /// The percentage: the value if it is at most 100, else 0.
    pub fn percent(self) -> u8 {
        if self.0 <= 100 { self.0 } else { 0 }
    }
}

impl Ie for Metric {
    const TYPE: u16 = 53;
    const NAME: &'static str = "Metric";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        Ok(Metric(Reader::new(data).u8()?))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        w.put_u8(self.0);
        Ok(())
    }

    fn validate(&self) -> Result<(), IeError> {
        if self.0 > 100 {
            return Err(IeError::invalid(
                "Metric",
                "a percentage: 0 to 100 (other values are read as 0, so none is sent)",
            ));
        }
        Ok(())
    }
}

/// What a [`TimerValue`] means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerState {
    /// Unit and value both zero: the timer is stopped.
    Stopped,
    /// Unit 7: the timer is infinite.
    Infinite,
    Running(Duration),
}

/// The octet shared by the Timer and Graceful Release Period IEs (Tables 8.2.35.1 and 8.2.78.1): a 3-bit unit (bits 8 to 6) and a
/// 5-bit value (bits 5 to 1).
///
/// Units: 0 = 2 seconds, 1 = 1 minute, 2 = 10 minutes, 3 = 1 hour, 4 = 10 hours, 7 = infinite; other units "shall be interpreted as
/// multiples of 1 minute". Both fields are kept as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimerValue {
    pub unit: u8,
    pub value: u8,
}

impl TimerValue {
    pub const UNIT_2_SECONDS: u8 = 0;
    pub const UNIT_1_MINUTE: u8 = 1;
    pub const UNIT_10_MINUTES: u8 = 2;
    pub const UNIT_1_HOUR: u8 = 3;
    pub const UNIT_10_HOURS: u8 = 4;
    pub const UNIT_INFINITE: u8 = 7;

    pub fn new(unit: u8, value: u8) -> Result<Self, IeError> {
        if unit > 7 || value > 31 {
            return Err(IeError::invalid("Timer", "unit is 3 bits and value 5 bits"));
        }
        Ok(TimerValue { unit, value })
    }

    pub fn state(self) -> TimerState {
        match (self.unit, self.value) {
            (0, 0) => TimerState::Stopped,
            (7, _) => TimerState::Infinite,
            (u, v) => {
                let step = match u {
                    0 => 2,
                    2 => 600,
                    3 => 3600,
                    4 => 36_000,
                    _ => 60, // unit 1 and the reserved units 5 and 6
                };
                TimerState::Running(Duration::from_secs(step * u64::from(v)))
            }
        }
    }

    fn decode(data: &[u8]) -> Result<Self, IeError> {
        let b = Reader::new(data).u8()?;
        Ok(TimerValue {
            unit: b >> 5,
            value: b & 0x1f,
        })
    }

    fn encode(self, w: &mut Writer) -> Result<(), IeError> {
        if self.unit > 7 || self.value > 31 {
            return Err(IeError::invalid("Timer", "unit is 3 bits and value 5 bits"));
        }
        w.put_u8(self.unit << 5 | self.value);
        Ok(())
    }
}

macro_rules! timer_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub TimerValue);

        impl Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, IeError> {
                Ok($name(TimerValue::decode(data)?))
            }

            fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
                self.0.encode(w)
            }
        }
    };
}

timer_ie! {
    /// Timer (clause 8.2.35): a GPRS-style timer, e.g. the timer of the load/overload control information.
    Timer, type 55, "Timer"
}

timer_ie! {
    /// Graceful Release Period (clause 8.2.78): how long the graceful release of a PFCP association may take.
    GracefulReleasePeriod, type 112, "Graceful Release Period"
}

timer_ie! {
    /// DL Buffering Duration (clause 8.2.29): how long the UP function shall buffer downlink packets; a timer value as in the Timer IE.
    DlBufferingDuration, type 47, "DL Buffering Duration"
}

int_ie! {
    /// PDR ID (clause 8.2.36): the identifier of a Packet Detection Rule within a PFCP session.
    PdrId, type 56, "PDR ID", u16
}

int_ie! {
    /// FAR ID (clause 8.2.74): Forwarding Action Rule ID. Bit 8 of the first octet marks a rule predefined in the UP function.
    FarId, type 108, "FAR ID", u32
}

int_ie! {
    /// QER ID (clause 8.2.75): QoS Enforcement Rule ID. Bit 8 of the first octet marks a predefined rule.
    QerId, type 109, "QER ID", u32
}

int_ie! {
    /// URR ID (clause 8.2.54): Usage Reporting Rule ID. Bit 8 of the first octet marks a predefined rule.
    UrrId, type 81, "URR ID", u32
}

int_ie! {
    /// BAR ID (clause 8.2.57): Buffering Action Rule ID.
    BarId, type 88, "BAR ID", u8
}

int_ie! {
    /// MAR ID (clause 8.2.123): Multi-Access Rule ID.
    MarId, type 170, "MAR ID", u16
}

int_ie! {
    /// SRR ID (clause 8.2.151): Session Reporting Rule ID.
    SrrId, type 215, "SRR ID", u8
}

macro_rules! predefined_bit {
    ($($name:ident),*) => {$(
        impl $name {
            const PREDEFINED: u32 = 1 << 31;

            /// Bit 8 of octet 5: the rule is predefined in the UP function (else the CP function provisioned it).
            pub fn is_predefined(self) -> bool {
                self.0 & Self::PREDEFINED != 0
            }

            /// The identifier without the predefined bit.
            pub fn value(self) -> u32 {
                self.0 & !Self::PREDEFINED
            }

            pub fn predefined(value: u32) -> Self {
                $name(value & !Self::PREDEFINED | Self::PREDEFINED)
            }

            pub fn dynamic(value: u32) -> Self {
                $name(value & !Self::PREDEFINED)
            }
        }
    )*};
}
predefined_bit!(FarId, QerId, UrrId);

/// A rule identifier of one of the seven rule kinds, as in the Failed Rule ID IE (Table 8.2.80-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleId {
    Pdr(PdrId),
    Far(FarId),
    Qer(QerId),
    Urr(UrrId),
    Bar(BarId),
    Mar(MarId),
    Srr(SrrId),
}

/// Failed Rule ID (clause 8.2.80): the rule that could not be created or modified (partial failure information).
///
/// A Rule ID Type of 7 to 31 "shall not be sent; if received, shall be interpreted as the value 1", i.e. a FAR, and is decoded so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailedRuleId(pub RuleId);

impl Ie for FailedRuleId {
    const TYPE: u16 = 114;
    const NAME: &'static str = "Failed Rule ID";

    fn decode_value(data: &[u8]) -> Result<Self, IeError> {
        let mut r = Reader::new(data);
        let kind = r.u8()? & 0x1f;
        let id = match kind {
            0 => RuleId::Pdr(PdrId(r.u16()?)),
            2 => RuleId::Qer(QerId(r.u32()?)),
            3 => RuleId::Urr(UrrId(r.u32()?)),
            4 => RuleId::Bar(BarId(r.u8()?)),
            5 => RuleId::Mar(MarId(r.u16()?)),
            6 => RuleId::Srr(SrrId(r.u8()?)),
            _ => RuleId::Far(FarId(r.u32()?)), // 1, and 7 to 31 by the rule of the clause
        };
        Ok(FailedRuleId(id))
    }

    fn encode_value(&self, w: &mut Writer) -> Result<(), IeError> {
        match self.0 {
            RuleId::Pdr(i) => {
                w.put_u8(0);
                w.put_u16(i.0);
            }
            RuleId::Far(i) => {
                w.put_u8(1);
                w.put_u32(i.0);
            }
            RuleId::Qer(i) => {
                w.put_u8(2);
                w.put_u32(i.0);
            }
            RuleId::Urr(i) => {
                w.put_u8(3);
                w.put_u32(i.0);
            }
            RuleId::Bar(i) => {
                w.put_u8(4);
                w.put_u8(i.0);
            }
            RuleId::Mar(i) => {
                w.put_u8(5);
                w.put_u16(i.0);
            }
            RuleId::Srr(i) => {
                w.put_u8(6);
                w.put_u8(i.0);
            }
        }
        Ok(())
    }
}
