//! Deterministic 1D value noise and a correlated fault model built on it.
//!
//! Real networks don't lose packets i.i.d.: loss comes in bursts and delay drifts
//! in waves. [`ValueNoise1d`] produces a smooth, seeded function of virtual time —
//! fully reproducible from a `u64` seed, no dependencies — and
//! [`CorrelatedLossSimulation`] maps two independent noise channels onto an
//! instantaneous loss probability and a drifting delay mean, exposing the same
//! `next_packet_schedule` interface as
//! [`RandomLossSimulation`](super::RandomLossSimulation).
//!
//! A loss burst (e.g. 200ms at high loss probability) stresses SRT very
//! differently from scattered loss at the same average rate: retransmissions
//! within the latency budget start failing, exercising TLPKTDROP, repeated NAK
//! reports, and the latency envelope at its edges.

use std::time::{Duration, Instant};

use rand::prelude::*;
use rand_distr::Normal;

/// Smooth, deterministic noise over time: seeded lattice values at fixed
/// intervals, smoothstep-interpolated between them. Output is in `[-1, 1]`.
#[derive(Debug, Clone)]
pub struct ValueNoise1d {
    seed: u64,
    /// Lattice spacing: the timescale over which conditions change.
    period: Duration,
}

impl ValueNoise1d {
    pub fn new(seed: u64, period: Duration) -> Self {
        Self { seed, period }
    }

    /// The seeded lattice value at integer coordinate `i`, in `[-1, 1]`.
    fn lattice(&self, i: i64) -> f64 {
        // splitmix64-style seeded hash: deterministic across platforms
        let mut h = self
            .seed
            .wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        (h as f64 / u64::MAX as f64) * 2.0 - 1.0
    }

    /// Sample the noise at an offset from the simulation start.
    pub fn sample(&self, t: Duration) -> f64 {
        let x = t.as_secs_f64() / self.period.as_secs_f64();
        let i = x.floor() as i64;
        let frac = x - x.floor();
        // smoothstep interpolation keeps the derivative continuous
        let weight = frac * frac * (3.0 - 2.0 * frac);
        self.lattice(i) * (1.0 - weight) + self.lattice(i + 1) * weight
    }
}

/// A fault model with temporally-correlated loss and delay:
///
/// - loss probability: `clamp(base_loss + loss_amplitude × noise₁(t), 0, 1)` —
///   negative noise excursions give loss-free stretches, positive ones give bursts
/// - delay mean: `max(base_delay + delay_amplitude × noise₂(t), 1ms)` — congestion
///   waves; per-packet jitter remains Normal around the drifting mean, so wire
///   reordering is preserved
///
/// Deterministic: both noise channels derive from `seed`, and the per-packet
/// draws come from the seeded `rng`.
pub struct CorrelatedLossSimulation {
    pub start: Instant,
    pub rng: StdRng,
    pub loss_noise: ValueNoise1d,
    pub delay_noise: ValueNoise1d,
    pub base_loss: f64,
    pub loss_amplitude: f64,
    pub base_delay: Duration,
    pub delay_amplitude: Duration,
    pub jitter: Normal<f64>,
}

impl CorrelatedLossSimulation {
    pub fn new(
        seed: u64,
        start: Instant,
        base_loss: f64,
        loss_amplitude: f64,
        base_delay: Duration,
        delay_amplitude: Duration,
        burst_period: Duration,
    ) -> Self {
        Self {
            start,
            rng: StdRng::seed_from_u64(seed),
            // independent channels: different derived seeds
            loss_noise: ValueNoise1d::new(seed ^ 0xA5A5_A5A5_A5A5_A5A5, burst_period),
            delay_noise: ValueNoise1d::new(seed ^ 0x5A5A_5A5A_5A5A_5A5A, burst_period * 4),
            base_loss,
            loss_amplitude,
            base_delay,
            delay_amplitude,
            jitter: Normal::new(0.0, base_delay.as_secs_f64() * 0.05).unwrap(),
        }
    }

    pub fn loss_probability(&self, now: Instant) -> f64 {
        let t = now.saturating_duration_since(self.start);
        (self.base_loss + self.loss_amplitude * self.loss_noise.sample(t)).clamp(0.0, 1.0)
    }

    pub fn delay_mean(&self, now: Instant) -> Duration {
        let t = now.saturating_duration_since(self.start);
        let drift = self.delay_amplitude.as_secs_f64() * self.delay_noise.sample(t);
        Duration::from_secs_f64((self.base_delay.as_secs_f64() + drift).max(0.001))
    }

    /// Same interface as `RandomLossSimulation::next_packet_schedule`.
    pub fn next_packet_schedule(&mut self, now: Instant) -> Option<Instant> {
        let p = self.loss_probability(now);
        if self.rng.gen_bool(p) {
            return None;
        }
        let delay = self.delay_mean(now).as_secs_f64() + self.jitter.sample(&mut self.rng);
        Some(now + Duration::from_secs_f64(delay.max(0.0005)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_is_deterministic_and_bounded() {
        let a = ValueNoise1d::new(42, Duration::from_millis(200));
        let b = ValueNoise1d::new(42, Duration::from_millis(200));
        for i in 0..1000 {
            let t = Duration::from_millis(i * 7);
            let sample = a.sample(t);
            assert_eq!(sample, b.sample(t));
            assert!((-1.0..=1.0).contains(&sample));
        }
        // a different seed produces a different function
        let c = ValueNoise1d::new(43, Duration::from_millis(200));
        assert!((0..100).any(|i| {
            let t = Duration::from_millis(i * 31);
            a.sample(t) != c.sample(t)
        }));
    }

    #[test]
    fn schedule_is_deterministic() {
        let start = Instant::now();
        let make = || {
            CorrelatedLossSimulation::new(
                7,
                start,
                0.02,
                0.15,
                Duration::from_millis(100),
                Duration::from_millis(50),
                Duration::from_millis(500),
            )
        };
        let (mut a, mut b) = (make(), make());
        for i in 0..2000 {
            let now = start + Duration::from_millis(i);
            assert_eq!(a.next_packet_schedule(now), b.next_packet_schedule(now));
        }
    }
}
