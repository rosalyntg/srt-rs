//! Verdict types: what the oracle reports after a run.
//!
//! Three severities, matching the three kinds of statement the envelope makes:
//!
//! - **Hard violations** — a HARD (or applicable CONDITIONAL) clause failed:
//!   the implementation left the envelope. [`Report::assert_ok`] panics on these.
//! - **Soft breaches** — a SOFT clause (a tolerance) was exceeded: logged and
//!   collected so soak runs can tighten tolerances with evidence, never a failure.
//! - **Observations** — sightings of *known deviations* (the `D*` table in the
//!   module docs) or of behavior the envelope cannot attribute from the wire
//!   (e.g. a delivery gap with no sender DropRequest, attributed to receiver-side
//!   TLPKTDROP). Informational.

use std::time::Duration;

/// Grade of an envelope clause, following the source-corpus convention:
/// HARD = stated as invariant/definitional, CONDITIONAL = holds only under
/// stated option/fault settings (resolved to Hard-or-disabled at construction),
/// SOFT = tolerance/hedged ("approximately", "close to constant").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    Hard,
    Conditional,
    Soft,
}

/// Envelope clause identifiers. Each maps to one documented check function in
/// the family modules; the rustdoc on that function is the clause's normative text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum Clause {
    Int1,
    Int2,
    Int3,
    Int4,
    Int5,
    Ord1,
    Ord2,
    Lat1,
    Lat2,
    Lat3,
    Comp1,
    Comp2,
    Comp3,
    Comp4,
    Comp5,
    Qui1,
    Qui2,
    Qui3,
    Qui4,
    Con1,
    Con2,
    Con3,
    Con4,
    Con5,
}

/// A clause failure with enough context to debug the run.
#[derive(Debug, Clone)]
pub struct Violation {
    pub clause: Clause,
    /// Offset from the simulation start (None for terminal accounting checks).
    pub at: Option<Duration>,
    /// "expected vs actual", with packet identity where applicable.
    pub detail: String,
}

/// A known-deviation sighting or unattributable-behavior note. Never a failure.
#[derive(Debug, Clone)]
pub struct Observation {
    /// Deviation id from the module-doc table ("D9", "D15", …) or a short tag.
    pub tag: &'static str,
    pub detail: String,
}

/// Terminal tallies, for cross-checking against a test's own bookkeeping.
#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub app_sends: usize,
    /// Sends that could still have been delivered when the receiver closed.
    ///
    /// Equal to `app_sends` for a connection that lives to carry the whole
    /// stream. Lower when the receiver died mid-stream, which an application
    /// cannot see: it goes on submitting into a dead socket, so `app_sends`
    /// counts submissions the connection was never alive to carry. Computed by
    /// [`super::completeness::delivery_progress`] from COMP-5's own rule.
    pub deliverable_sends: usize,
    pub app_deliveries: usize,
    pub delivered_gap_packets: usize,
    pub tail_undelivered: usize,
    pub originals_emitted: u64,
    pub retransmits_emitted: u64,
    pub drop_request_ranges: usize,
    pub km_refresh_requests: u64,
    pub max_latency_seen: Option<Duration>,
    pub min_latency_seen: Option<Duration>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub hard: Vec<Violation>,
    pub soft: Vec<Violation>,
    pub observations: Vec<Observation>,
    pub summary: Summary,
}

impl Report {
    pub(super) fn violation(
        &mut self,
        grade: Grade,
        clause: Clause,
        at: Option<Duration>,
        detail: String,
    ) {
        let violation = Violation { clause, at, detail };
        match grade {
            Grade::Hard | Grade::Conditional => self.hard.push(violation),
            Grade::Soft => self.soft.push(violation),
        }
    }

    pub(super) fn observe(&mut self, tag: &'static str, detail: String) {
        self.observations.push(Observation { tag, detail });
    }

    /// Panics with a formatted list of hard violations; logs soft breaches and
    /// observations via `log` so soak runs keep a record.
    pub fn assert_ok(&self) {
        for breach in &self.soft {
            log::warn!(
                "envelope soft breach {:?} at {:?}: {}",
                breach.clause,
                breach.at,
                breach.detail
            );
        }
        for observation in &self.observations {
            log::info!(
                "envelope observation [{}]: {}",
                observation.tag,
                observation.detail
            );
        }

        if !self.hard.is_empty() {
            let mut message = format!("envelope violated: {} hard violation(s)\n", self.hard.len());
            for violation in &self.hard {
                message.push_str(&format!(
                    "  {:?} at {:?}: {}\n",
                    violation.clause, violation.at, violation.detail
                ));
            }
            message.push_str(&format!("summary: {:?}", self.summary));
            panic!("{message}");
        }
    }
}
