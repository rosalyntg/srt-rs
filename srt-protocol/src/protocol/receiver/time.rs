use std::time::Instant;

use stats::OnlineStats;

use crate::{
    packet::{TimeSpan, TimeStamp},
    protocol::time::TimeBase,
};

#[derive(Debug, Clone)]
pub struct SynchronizedRemoteClock {
    drift_deviation_tolerance: TimeSpan,
    time_base: TimeBase,
    last_monotonic_instant: Option<Instant>,
    state: SyncState,
}

/// Synchronization proceeds in two phases. Timestamps arrive in
/// unauthenticated control packets, so an arbitrary single sample may not
/// anchor the clock: a corrupted timestamp would silently shift every TSBPD
/// release. The clock stays unanchored (and the receive buffer must not
/// release anything) until either a sample lands close enough to the
/// handshake-derived base to be credible on its own
/// ([`SynchronizedRemoteClock::PLAUSIBLE_START`]), or three samples agree
/// within [`SynchronizedRemoteClock::ANCHOR_AGREEMENT`] (the base itself may
/// be off after a slow, lossy handshake — but a corrupted minority cannot
/// agree). After the anchor, only the long-run windowed, deviation-gated
/// drift tracking adjusts the clock.
#[derive(Debug, Clone)]
enum SyncState {
    /// Drifts relative to the pristine base, awaiting a credible anchor.
    Collecting(Vec<i64>),
    Tracking(OnlineStats),
}

#[derive(Debug, Eq, PartialEq)]
pub struct ClockAdjustment {
    pub mean: TimeSpan,
    pub stddev: TimeSpan,
}

impl SynchronizedRemoteClock {
    const MAX_SAMPLES: usize = 1_000;
    /// The base is handshake-derived (`socket_start_time` ≈ remote clock
    /// origin ± RTT/2), so a single sample within this bound of it is credible
    /// on its own and anchors the clock immediately — no startup latency.
    const PLAUSIBLE_START: i64 = 200_000; // µs
    /// Three collected samples whose drifts agree this closely anchor the clock.
    const ANCHOR_AGREEMENT: i64 = 50_000; // µs
    /// Bound on the collection buffer under sustained inconsistency.
    const MAX_COLLECTED: usize = 64;
    const DRIFT_DEVIATION_TOLERANCE: TimeSpan = TimeSpan::from_millis(5);

    pub fn new(now: Instant) -> Self {
        Self {
            // TODO: Drift deviation tolerance should be parameterized.
            //       It wasn't in the reference implementation, but I added it because the reference
            //       implementation is susceptible to invalid clock adjustments during periods of
            //       acute network latency
            drift_deviation_tolerance: Self::DRIFT_DEVIATION_TOLERANCE,
            time_base: TimeBase::new(now),
            last_monotonic_instant: None,
            state: SyncState::Collecting(Vec::new()),
        }
    }

    /// Whether enough consistent timestamp samples have been seen to trust
    /// the clock. Until then TSBPD has no defensible mapping of remote
    /// timestamps to local time, and the receive buffer must not release.
    pub fn is_anchored(&self) -> bool {
        !matches!(self.state, SyncState::Collecting(_))
    }

    pub fn synchronize(&mut self, now: Instant, ts: TimeStamp) -> Option<ClockAdjustment> {
        let drift = self.time_base.timestamp_from(now) - ts;
        match &mut self.state {
            SyncState::Collecting(drifts) => {
                let micros = i64::from(drift.as_micros());
                drifts.push(micros);
                if drifts.len() > Self::MAX_COLLECTED {
                    drifts.remove(0);
                }
                let anchor = if micros.abs() <= Self::PLAUSIBLE_START {
                    // a sample near the handshake-derived base is credible on
                    // its own; a corrupted timestamp would land far from it
                    Some(micros)
                } else {
                    // the base itself may be off (e.g. a slow, lossy
                    // handshake): accept three mutually agreeing samples
                    // wherever they sit — a corrupted minority cannot agree
                    let mut sorted = drifts.clone();
                    sorted.sort_unstable();
                    sorted
                        .windows(3)
                        .find(|w| w[2] - w[0] <= Self::ANCHOR_AGREEMENT)
                        .map(|w| w[1])
                };
                if let Some(anchor) = anchor {
                    self.time_base
                        .adjust(now, TimeSpan::from_micros(anchor as i32));
                    self.state = SyncState::Tracking(OnlineStats::new());
                }
                None
            }
            SyncState::Tracking(stats) => {
                stats.add(drift.as_micros());
                if stats.len() < Self::MAX_SAMPLES {
                    return None;
                }

                let stddev = TimeSpan::from_micros(stats.stddev() as i32);
                let mean = TimeSpan::from_micros(stats.mean() as i32);

                self.state = SyncState::Tracking(OnlineStats::new());
                if stddev > self.drift_deviation_tolerance {
                    // the window is too noisy to trust as a drift CORRECTION,
                    // but the epoch must still advance: the circular 32-bit
                    // mapping is only valid while the reference pair stays
                    // within ~35.8 minutes of current time, and a sustained-
                    // jitter link may never produce a trustworthy window
                    // (zero drift leaves the mapping identical — this is a
                    // pure re-centering)
                    self.time_base.adjust(now, TimeSpan::ZERO);
                    return None;
                }

                self.time_base.adjust(now, mean);
                Some(ClockAdjustment { mean, stddev })
            }
        }
    }

    pub fn monotonic_instant_from(&mut self, ts: TimeStamp) -> Instant {
        let instant = self.time_base.instant_from(ts);
        match self.last_monotonic_instant {
            Some(last) if last >= instant => last,
            _ => {
                self.last_monotonic_instant = Some(instant);
                instant
            }
        }
    }

    pub fn instant_from(&self, ts: TimeStamp) -> Instant {
        self.time_base.instant_from(ts)
    }
}

#[cfg(test)]
mod synchronized_remote_clock {
    use std::{cmp::Ordering, time::Duration};

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn sustained_jitter_does_not_starve_the_wrap_reference() {
        // the circular 32-bit timestamp mapping is only valid while the
        // reference pair stays within ~35.8 minutes of the timestamps being
        // mapped. The reference must therefore advance at every completed
        // tracking window even when the drift CORRECTION is withheld (stddev
        // above tolerance) — a sustained-jitter link that never passes the
        // gate must not starve the epoch until instant_from wraps (~36
        // minutes in, mapped instants jump back ~71.6 minutes: TSBPD chaos)
        let start = Instant::now() + TimeSpan::MAX;
        let mut clock = SynchronizedRemoteClock::new(start);

        // anchor honestly at t=0 (ts runs exactly with our clock)
        clock.synchronize(start, TimeStamp::MIN);

        // 40 virtual minutes of samples, one per 100ms, alternating ±11ms
        // jitter: every 1000-sample window has stddev ≈ 11ms > the 5ms gate,
        // so no drift correction is ever applied
        let mut now = start;
        let mut ts = TimeStamp::MIN;
        let step = Duration::from_millis(100);
        let total_samples = (40 * 60 * 1000) / 100; // 40 min at 100ms
        for i in 0..total_samples {
            now += step;
            ts = ts + TimeSpan::from_micros(step.as_micros() as i32);
            let jitter = TimeSpan::from_millis(if i % 2 == 0 { 11 } else { -11 });
            let adjustment = clock.synchronize(now + jitter, ts);
            assert_eq!(
                adjustment, None,
                "the jitter must keep the drift gate closed (sample {i})"
            );
        }

        // a current timestamp must map to (approximately) the current instant
        let mapped = clock.instant_from(ts);
        let error = if mapped > now {
            mapped - now
        } else {
            now - mapped
        };
        assert!(
            error < Duration::from_secs(1),
            "wrap reference starved: a current timestamp maps {error:?} away \
             ({} min of uptime)",
            40
        );
    }

    #[test]
    fn poisoned_first_sample_is_corrected() {
        // control-packet timestamps are unauthenticated: a corrupted first
        // sample far from the handshake-derived base is not credible and must
        // not anchor the TSBPD clock — the next honest sample anchors instead
        let start = Instant::now() + TimeSpan::MAX;
        let mut clock = SynchronizedRemoteClock::new(start);

        // corrupted first control packet: timestamp ~900ms in the remote future
        clock.synchronize(start, TimeStamp::MIN + TimeSpan::from_micros(900_000));

        // honest samples: the remote clock runs exactly with ours (ts == elapsed)
        for i in 1..=16u32 {
            let now = start + Duration::from_millis(u64::from(i));
            clock.synchronize(now, TimeStamp::MIN + TimeSpan::from_millis(i as i32));
        }

        let ts = TimeStamp::MIN + TimeSpan::from_millis(20);
        let expected = start + Duration::from_millis(20);
        let instant = clock.instant_from(ts);
        let error = if instant > expected {
            instant - expected
        } else {
            expected - instant
        };
        assert!(
            error < Duration::from_millis(5),
            "clock still poisoned by the corrupted first sample: off by {error:?}"
        );
    }

    proptest! {
        #[test]
        // the drift domain keeps the first sample's measured drift
        // (−100s base offset + drift) far outside PLAUSIBLE_START: this
        // test exercises the three-agreeing-samples fallback anchor. The
        // plausible-first-sample fast path is covered by
        // poisoned_first_sample_is_corrected and the srt-tokio
        // single_packet_tsbpd integration test.
        fn synchronize(drift_micros in -40_000_000i32..40_000_000) {
            const MAX_SAMPLES: i32 = 1000;
            let drift = TimeSpan::from_micros(drift_micros / 2);
            let start = Instant::now() + TimeSpan::MAX;
            let start_ts = TimeStamp::from_micros(100_000_000);
            let mut clock = SynchronizedRemoteClock::new(start);

            let adjustment = clock.synchronize(start, start_ts);
            prop_assert_eq!(adjustment, None, "a single unauthenticated sample must not anchor the clock");
            prop_assert!(!clock.is_anchored(), "a single unauthenticated sample must not anchor the clock");

            // the clock anchors on the median of the first 3 agreeing samples;
            // a warm-up window (16 samples) then refines on the running median,
            // after which windows of MAX_SAMPLES adjust on the mean. With a
            // constant drift the anchor absorbs all of it, so the first full
            // tracking window reports a zero adjustment.
            // pre-loop sample + 2 ticks = 3 agreeing samples when the constant
            // drift keeps the pre-loop sample within the agreement band;
            // otherwise the pre-loop outlier is outvoted one tick later
            let anchor_tick: i32 = if i64::from(drift.as_micros().abs()) <= 50_000 { 2 } else { 3 };
            let first_window = anchor_tick + MAX_SAMPLES;
            for tick_ts in 1..(first_window + 2) {
                let tick = Duration::from_micros(tick_ts as u64);
                let now = start + tick + drift;
                let now_ts = start_ts + TimeSpan::from_micros(tick_ts);

                let adjustment = clock.synchronize(now, now_ts);
                match tick_ts.cmp(&first_window) {
                    Ordering::Equal => prop_assert_eq!(adjustment, Some(ClockAdjustment { mean: TimeSpan::ZERO, stddev: TimeSpan::ZERO }), "the clock should be adjusted after {} samples", first_window),
                    _ => prop_assert_eq!(adjustment, None, "the clock should only report an adjustment at {} samples: tick_ts = {}", first_window, tick_ts),
                }

                if tick_ts >= anchor_tick {
                    prop_assert!(clock.is_anchored(), "three agreeing samples anchor the clock: tick_ts = {}", tick_ts);
                    let instant = clock.instant_from(now_ts);
                    prop_assert_eq!(instant, now, "the anchor should absorb a constant drift: tick_ts = {}", tick_ts);
                } else {
                    prop_assert!(!clock.is_anchored(), "the clock must not anchor before three agreeing samples: tick_ts = {}", tick_ts);
                }
            }

            // simulate drift variance outside tolerance (+/- 5ms)
            let variance_start = first_window + 2;
            for tick_ts in variance_start..(variance_start + MAX_SAMPLES + 1) {
                let tick = Duration::from_micros(tick_ts as u64);
                let now = start + tick + drift;
                let now_ts = start_ts + TimeSpan::from_micros(tick_ts);

                assert_eq!(
                    clock.synchronize(now, now_ts - TimeSpan::from_micros((tick_ts % 2) * 11000)),
                    None); // constant 5ms drift variance

                let instant = clock.instant_from(now_ts);
                prop_assert_eq!(instant, now, "the clock should not be adjusted: tick_ts = {}", tick_ts);
            }
        }
    }

    proptest! {
        #[test]
        fn monotonic_instant(drift_micros: i32) {
            let drift = TimeSpan::from_micros(drift_micros / 2);
            let start = Instant::now() + TimeSpan::MAX;
            let start_ts = TimeStamp::from_micros(100_000_000);
            let mut clock = SynchronizedRemoteClock::new(start);
            clock.synchronize(start, start_ts);

            let mut last_monotonic_instant = clock.monotonic_instant_from(start_ts);

            for tick_ts in 1..1002 {
                let tick = Duration::from_micros(tick_ts as u64);
                let now = start + tick + drift;
                let now_ts = start_ts + TimeSpan::from_micros(tick_ts);
                clock.synchronize(now, now_ts);

                let monotonic_instant = clock.monotonic_instant_from(now_ts);

                prop_assert!(monotonic_instant >= last_monotonic_instant);
                last_monotonic_instant = monotonic_instant;
            }
        }
    }
}
