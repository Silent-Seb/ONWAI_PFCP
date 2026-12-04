//! Load Control (TS 29.244 clause 6.2.3) and Overload Control (clause 6.2.4) bookkeeping.
//!
//! * [`LoadAdvertiser`]: what a **UP function** tells its peers: the Load Control Information (a load metric) and the Overload
//!   Control Information (a requested traffic reduction with a period of validity), each with its own sequence number.
//! * [`PeerLoad`]: what a **CP function** stores about one UP function, and the **"Loss" throttling** of Annex A.1 with the message
//!   prioritization of clause 6.2.4.5.
//!
//! Nothing here reads a clock: every method that depends on time is given the `Instant`.

use std::time::{Duration, Instant};

use pfcp_msg::ie::{Metric, OciFlags, SequenceNumber, Timer, TimerState, TimerValue};
use pfcp_msg::{LoadControlInformation, OverloadControlInformation};

/// How important a request is when the CP function has to throttle (clause 6.2.4.5.1). The classes are thrown away in the order
/// `Low`, `Normal`, `Priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Class {
    /// Priority traffic (eMPS) and emergency services: the last to be throttled, "exempted from throttling due to PFCP overload
    /// control up to the point where the requested traffic reduction cannot be achieved without throttling the priority traffic".
    Priority,
    /// Everything that is not marked otherwise.
    #[default]
    Normal,
    /// Messages of low relative priority (for example derived from the APN, QCI, ARP or Low Access Priority Indicator of the session):
    /// they are considered for throttling first.
    Low,
}

impl Class {
    /// All classes, in the order of [`Class::index`].
    pub const ALL: [Class; 3] = [Class::Priority, Class::Normal, Class::Low];

    /// 0 for `Priority`, 1 for `Normal`, 2 for `Low`: the index into [`ThrottleStats`].
    pub fn index(self) -> usize {
        match self {
            Class::Priority => 0,
            Class::Normal => 1,
            Class::Low => 2,
        }
    }
}

/// How often a UP function includes its Load/Overload Control Information (clauses 6.2.3.3.3 and 6.2.4.3.3: the choice is the
/// sender's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Inclusion {
    /// In every message that can carry it. A receiver that already has the instance ignores it (same sequence number).
    #[default]
    EveryMessage,
    /// Towards a peer only when it has not been given the current instance yet.
    OnChange,
}

/// The Load Control Information and Overload Control Information a UP function advertises.
///
/// The Load Control Sequence Number is incremented whenever the information changes, and the Overload Control Sequence Number whenever
/// a new instance is issued (clauses 6.2.3.3.2.1 and 6.2.4.3.2.1); both start at 1.
#[derive(Debug, Clone)]
pub struct LoadAdvertiser {
    min_step: u8,
    load: Option<(u32, u8)>,
    overload: Option<OverloadState>,
    overload_seq: u32,
}

#[derive(Debug, Clone, Copy)]
struct OverloadState {
    seq: u32,
    reduction: u8,
    validity: TimerValue,
    node_scope: bool,
}

impl LoadAdvertiser {
    /// `min_step`: a new load metric is advertised only if it differs from the advertised one by at least this much (clause
    /// 6.2.3.3.2.2: "5 or more units" is reasonable, variations of 1 or 2 should not be advertised). 0 and 100 are always advertised.
    pub fn new(min_step: u8) -> Self {
        LoadAdvertiser {
            min_step,
            load: None,
            overload: None,
            overload_seq: 0,
        }
    }

    /// Report the current load, 0 to 100 (more is taken as 100). True if it is advertised from now on (the sequence number was
    /// incremented).
    pub fn set_load(&mut self, metric: u8) -> bool {
        let metric = metric.min(100);
        let Some((seq, old)) = self.load else {
            self.load = Some((1, metric));
            return true;
        };
        let edge = metric == 0 || metric == 100;
        if metric == old || (metric.abs_diff(old) < self.min_step.max(1) && !edge) {
            return false;
        }
        self.load = Some((seq.wrapping_add(1), metric));
        true
    }

    /// Ask the peers to reduce their requests by `reduction` percent (0 to 100) for `validity`. Every call is a new instance with an
    /// incremented sequence number, which restarts the period of validity at the receivers; call it again to extend an overload that
    /// persists (clause 6.2.4.3.2.1, note 1). `node_scope`: the information belongs to the Node ID of this UP function (flag AOCI)
    /// rather than to the PFCP entity of the session's UP F-SEID address.
    pub fn set_overload(&mut self, reduction: u8, validity: Duration, node_scope: bool) {
        self.overload_seq = self.overload_seq.wrapping_add(1);
        self.overload = Some(OverloadState {
            seq: self.overload_seq,
            reduction: reduction.min(100),
            validity: timer_from_duration(validity),
            node_scope,
        });
    }

    /// Tell the peers that the overload ceased: a new instance with a reduction of 0 (clause 6.2.4.3.2.3), which is advertised
    /// until the next [`LoadAdvertiser::set_overload`]. Nothing happens if no overload was advertised.
    pub fn clear_overload(&mut self) {
        if let Some(o) = self.overload
            && o.reduction != 0
        {
            self.set_overload(0, timer_duration(o.validity), o.node_scope);
        }
    }

    /// The current Load Control Information IE, if any load was reported.
    pub fn lci(&self) -> Option<LoadControlInformation> {
        self.load
            .map(|(seq, m)| LoadControlInformation::new(SequenceNumber(seq), Metric(m)))
    }

    /// The current Overload Control Information IE, if any overload was reported.
    pub fn oci(&self) -> Option<OverloadControlInformation> {
        self.overload.map(|o| {
            let mut i = OverloadControlInformation::new(
                SequenceNumber(o.seq),
                Metric(o.reduction),
                Timer(o.validity),
            );
            if o.node_scope {
                i.overload_control_information_flags = Some(OciFlags::new().with(OciFlags::AOCI));
            }
            i
        })
    }

    /// The sequence numbers of the Load and Overload Control Information now advertised.
    pub fn sequence_numbers(&self) -> (Option<u32>, Option<u32>) {
        (self.load.map(|l| l.0), self.overload.map(|o| o.seq))
    }
}

/// The smallest Timer IE value (clause 8.2.35) that lasts at least `d`; durations that do not fit are capped at 310 hours.
pub fn timer_from_duration(d: Duration) -> TimerValue {
    let secs = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    for (unit, step) in [(0u8, 2u64), (1, 60), (2, 600), (3, 3600), (4, 36_000)] {
        let v = secs.div_ceil(step);
        if v <= 31 {
            return TimerValue {
                unit,
                value: v.max(1) as u8,
            };
        }
    }
    TimerValue { unit: 4, value: 31 }
}

fn timer_duration(t: TimerValue) -> Duration {
    match t.state() {
        TimerState::Running(d) => d,
        _ => Duration::ZERO,
    }
}

/// `new` is more recent than `old` as a 32-bit serial number (it wraps around, clauses 6.2.3.3.2.1 and 6.2.4.3.2.1).
pub(crate) fn newer(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) < 0x8000_0000
}

/// The Load Control Information last received from a UP function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadInfo {
    pub sequence: u32,
    /// 0 to 100 percent.
    pub metric: u8,
}

/// The Overload Control Information last received from a UP function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverloadInfo {
    pub sequence: u32,
    /// The requested traffic reduction, 0 to 100 percent (an Overload Reduction Metric above 100 is taken as 0).
    pub reduction: u8,
    /// When the period of validity ends; `None`: it does not (Timer value "infinity").
    pub valid_until: Option<Instant>,
    /// The flag AOCI was set: the information belongs to the Node ID of the UP function.
    pub node_scope: bool,
}

/// How many requests of each class were offered to the throttle and how many it threw away, indexed by [`Class::index`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ThrottleStats {
    pub offered: [u64; 3],
    pub throttled: [u64; 3],
}

impl ThrottleStats {
    /// The share of requests of `class` that were throttled, in percent (0 if none were offered).
    pub fn percent_throttled(&self, class: Class) -> f64 {
        let i = class.index();
        if self.offered[i] == 0 {
            0.0
        } else {
            100.0 * self.throttled[i] as f64 / self.offered[i] as f64
        }
    }
}

/// What a received Overload Control Information IE did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverloadChange {
    /// Same or older sequence number: nothing changes and the period of validity is not restarted (clause 6.2.4.3.2.1).
    Ignored,
    /// A new instance with a reduction above 0 applies from now on.
    Applied(OverloadInfo),
    /// A new instance with a reduction of 0 ended an overload that was in force.
    Ended,
    /// A new instance with a reduction of 0 and no overload in force.
    Quiet,
}

/// What a CP function knows about the load of one UP function, and the throttle for the requests it sends there.
#[derive(Debug, Clone, Default)]
pub struct PeerLoad {
    load: Option<LoadInfo>,
    overload: Option<OverloadInfo>,
    stats: ThrottleStats,
    episode: ThrottleStats,
}

impl PeerLoad {
    /// The load information in force.
    pub fn load(&self) -> Option<LoadInfo> {
        self.load
    }

    /// The overload information last received (which may have expired: use [`PeerLoad::reduction`]).
    pub fn overload(&self) -> Option<OverloadInfo> {
        self.overload
    }

    /// The traffic reduction in force at `now`, in percent: 0 without overload information, after it ended, or after its period of
    /// validity ran out.
    pub fn reduction(&self, now: Instant) -> u8 {
        match self.overload {
            Some(o) if o.valid_until.is_none_or(|t| now < t) => o.reduction,
            _ => 0,
        }
    }

    /// Statistics of the throttle since the node started.
    pub fn stats(&self) -> ThrottleStats {
        self.stats
    }

    /// Take a Load Control Information IE. True if it is more recent than the stored one and replaces it (clause 6.2.3.3.1: "the
    /// receiver shall overwrite ... if the new load control information is more recent ... as indicated by the Load Control Sequence
    /// Number"; a lower number after a restart of the peer is handled by the association being new).
    pub fn on_lci(&mut self, lci: &LoadControlInformation) -> bool {
        let seq = lci.load_control_sequence_number.0;
        if self.load.is_some_and(|l| !newer(seq, l.sequence)) {
            return false;
        }
        self.load = Some(LoadInfo {
            sequence: seq,
            metric: lci.load_metric.percent(),
        });
        true
    }

    /// Take an Overload Control Information IE received at `now` (clause 6.2.4.3).
    pub fn on_oci(&mut self, now: Instant, oci: &OverloadControlInformation) -> OverloadChange {
        let seq = oci.overload_control_sequence_number.0;
        // stored information is only compared with while it is still valid
        let in_force = self.reduction(now) > 0;
        if let Some(o) = self.overload
            && o.valid_until.is_none_or(|t| now < t)
            && !newer(seq, o.sequence)
        {
            return OverloadChange::Ignored;
        }
        let reduction = oci.overload_reduction_metric.percent();
        let valid_until = match oci.period_of_validity.0.state() {
            TimerState::Running(d) => Some(crate::config::after(now, d)),
            TimerState::Infinite => None,
            // a stopped timer is a period of validity of zero
            TimerState::Stopped => Some(now),
        };
        let info = OverloadInfo {
            sequence: seq,
            reduction,
            valid_until,
            node_scope: oci
                .overload_control_information_flags
                .as_ref()
                .is_some_and(|f| f.contains(OciFlags::AOCI)),
        };
        self.overload = Some(info);
        // a new instance means a new traffic mix to measure
        self.episode = ThrottleStats::default();
        if reduction > 0 {
            OverloadChange::Applied(info)
        } else if in_force {
            OverloadChange::Ended
        } else {
            OverloadChange::Quiet
        }
    }

    /// The period of validity of the overload information ended by `now`. True if an overload was in force and is not any more.
    pub fn expire(&mut self, now: Instant) -> bool {
        match self.overload {
            Some(o) if o.reduction > 0 && o.valid_until.is_some_and(|t| now >= t) => {
                self.overload = None;
                self.episode = ThrottleStats::default();
                true
            }
            _ => false,
        }
    }

    /// When the overload information in force ends, if it does.
    pub fn valid_until(&self) -> Option<Instant> {
        self.overload
            .filter(|o| o.reduction > 0)
            .and_then(|o| o.valid_until)
    }

    /// Decide whether a request of `class` may be sent at `now` or is **throttled**: the "Loss" algorithm of clause 6.2.4.4.2 and
    /// Annex A.1.
    ///
    /// Annex A.1 selects at random by the indicated percentage and lets an implementation throw away low priority messages first, as
    /// long as the total reduction is the requested one ("in the 50-50 distribution of high priority and low priority messages, 20%
    /// reduction to low priority messages and 0% reduction to high priority messages need to be applied in order to achieve the
    /// effective reduction in traffic by 10%"). This implementation does that without a random source: it counts the requests offered
    /// since the overload information was received, shares the `reduction` percent of them out over the classes from `Low` to
    /// `Priority` (each class can absorb at most the requests it offered) and throws a request away when its class has not yet used its
    /// share. The result is the requested reduction to the message, in the proportions of the example.
    ///
    /// Returns true if the request may be sent.
    pub fn admit(&mut self, now: Instant, class: Class) -> bool {
        let c = class.index();
        self.stats.offered[c] += 1;
        self.episode.offered[c] += 1;
        let reduction = u64::from(self.reduction(now));
        if reduction == 0 {
            return true;
        }
        let total: u64 = self.episode.offered.iter().sum();
        // the budget in hundredths of a message
        let mut budget = reduction * total;
        let mut share = [0u64; 3];
        for cls in [Class::Low, Class::Normal, Class::Priority] {
            let i = cls.index();
            let take = budget.min(self.episode.offered[i] * 100);
            share[i] = take / 100;
            budget -= take;
        }
        if self.episode.throttled[c] < share[c] {
            self.episode.throttled[c] += 1;
            self.stats.throttled[c] += 1;
            false
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers_wrap() {
        assert!(newer(2, 1));
        assert!(!newer(1, 1));
        assert!(!newer(1, 2));
        assert!(newer(0, u32::MAX));
        assert!(!newer(u32::MAX, 0));
    }

    #[test]
    fn timer_values_round_up() {
        let d = |s| timer_duration(timer_from_duration(Duration::from_secs(s)));
        assert_eq!(d(2), Duration::from_secs(2));
        assert_eq!(d(3), Duration::from_secs(4));
        assert_eq!(d(62), Duration::from_secs(62));
        assert_eq!(d(63), Duration::from_secs(120));
        assert_eq!(d(3600), Duration::from_secs(3600));
        assert_eq!(timer_from_duration(Duration::from_secs(60)).unit, 0);
    }
}
