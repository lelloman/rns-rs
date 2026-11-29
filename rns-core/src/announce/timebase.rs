//! The timebase throttle of `Destination.announce` (upstream bd1024ff).
//!
//! An announce carries its emission time in whole seconds in the last five
//! bytes of its random blob, and path selection only replaces a path with
//! an announce whose timebase is strictly newer. A second announce emitted
//! in the same second is therefore timebase-equivalent to the first: a node
//! that already holds the first ignores it. Upstream records the timebase of
//! every announce a destination builds (`announce_timebase`), defers an
//! emission that is not a path response by [`TIMEBASE_DEFERRAL_SECS`] when
//! it would repeat that timebase, and drops any further one while that
//! deferral waits (`timebase_deferred_waiting`).
//!
//! Upstream keeps this state on each `Destination` object; native
//! destinations are plain values, so a node keeps it here per destination
//! hash. The caller supplies the clock and runs the deferred retry.

use alloc::collections::BTreeMap;

/// How long a timebase-equivalent announce is deferred, in seconds: the
/// `time.sleep(2.5)` of upstream's deferral job.
pub const TIMEBASE_DEFERRAL_SECS: f64 = 2.5;

/// What `Destination.announce` does with an emission that is not a path
/// response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Its second is newer than the last timebase built: emit it now.
    Emit,
    /// Timebase-equivalent, and no deferral waits: retry it after
    /// [`TIMEBASE_DEFERRAL_SECS`]. The retry passes [`AnnounceTimebases::admit`]
    /// again, then calls [`AnnounceTimebases::finish_deferral`].
    Defer,
    /// Timebase-equivalent while a deferral already waits: drop it.
    Drop,
}

#[derive(Debug, Default, Clone, Copy)]
struct Entry {
    /// `announce_timebase`: the emission second of the latest announce
    /// built for the destination, 0 before the first.
    timebase: u64,
    /// `timebase_deferred_waiting`.
    deferred_waiting: bool,
}

/// The announce timebases of a node's local destinations.
///
/// An entry outlives the deregistration of its destination; a destination
/// registered again continues from the timebase it last emitted.
#[derive(Debug, Default, Clone)]
pub struct AnnounceTimebases {
    entries: BTreeMap<[u8; 16], Entry>,
}

impl AnnounceTimebases {
    /// `self.announce_timebase = announce_timebase`: an announce with this
    /// emission second was built for `dest_hash`. Every freshly built
    /// announce records it, path responses included.
    pub fn record(&mut self, dest_hash: [u8; 16], timebase: u64) {
        self.entries.entry(dest_hash).or_default().timebase = timebase;
    }

    /// The gate at the top of `Destination.announce` for an emission that
    /// is not a path response, at `now_secs` (`int(time.time())`). A
    /// deferral marks the destination as waiting until
    /// [`finish_deferral`](Self::finish_deferral).
    pub fn admit(&mut self, dest_hash: &[u8; 16], now_secs: u64) -> Admission {
        let Some(entry) = self.entries.get_mut(dest_hash) else {
            return Admission::Emit;
        };
        if now_secs > entry.timebase {
            return Admission::Emit;
        }
        if entry.deferred_waiting {
            return Admission::Drop;
        }
        entry.deferred_waiting = true;
        Admission::Defer
    }

    /// The `finally` of upstream's deferral job: the deferred retry ran, so
    /// a later timebase-equivalent emission may be deferred again.
    pub fn finish_deferral(&mut self, dest_hash: &[u8; 16]) {
        if let Some(entry) = self.entries.get_mut(dest_hash) {
            entry.deferred_waiting = false;
        }
    }

    /// The recorded timebase of `dest_hash`, 0 when none was built.
    pub fn timebase(&self, dest_hash: &[u8; 16]) -> u64 {
        self.entries
            .get(dest_hash)
            .map_or(0, |entry| entry.timebase)
    }
}

/// The emission second of an announce built at `now` seconds since the
/// epoch, as its random blob encodes it: `int(time.time())`.
pub fn emission_secs(now: f64) -> u64 {
    if now.is_finite() && now > 0.0 {
        now as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEST: [u8; 16] = [7; 16];

    #[test]
    fn a_destination_without_a_timebase_emits() {
        let mut timebases = AnnounceTimebases::default();
        assert_eq!(timebases.admit(&DEST, 0), Admission::Emit);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Emit);
        assert_eq!(timebases.timebase(&DEST), 0);
    }

    #[test]
    fn only_a_strictly_newer_second_emits() {
        let mut timebases = AnnounceTimebases::default();
        timebases.record(DEST, 100);
        assert_eq!(timebases.admit(&DEST, 101), Admission::Emit);
        assert_eq!(timebases.admit(&[8; 16], 100), Admission::Emit);
        // `int(time.time()) <= self.announce_timebase`: the same second,
        // and a clock that went back, are both timebase-equivalent.
        assert_eq!(timebases.admit(&DEST, 100), Admission::Defer);
        timebases.finish_deferral(&DEST);
        assert_eq!(timebases.admit(&DEST, 99), Admission::Defer);
    }

    #[test]
    fn one_deferral_waits_and_further_emissions_drop() {
        let mut timebases = AnnounceTimebases::default();
        timebases.record(DEST, 100);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Defer);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Drop);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Drop);
        // The deferred retry passes the gate while still waiting: in a
        // newer second it emits, in the same one it drops.
        assert_eq!(timebases.admit(&DEST, 101), Admission::Emit);
        timebases.finish_deferral(&DEST);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Defer);
    }

    #[test]
    fn recording_does_not_release_a_waiting_deferral() {
        let mut timebases = AnnounceTimebases::default();
        timebases.record(DEST, 100);
        assert_eq!(timebases.admit(&DEST, 100), Admission::Defer);
        timebases.record(DEST, 101);
        assert_eq!(timebases.timebase(&DEST), 101);
        assert_eq!(timebases.admit(&DEST, 101), Admission::Drop);
    }

    #[test]
    fn the_deferral_and_clock_are_upstreams() {
        assert_eq!(TIMEBASE_DEFERRAL_SECS, 2.5);
        assert_eq!(emission_secs(1_700_000_000.9), 1_700_000_000);
        assert_eq!(emission_secs(f64::NAN), 0);
        assert_eq!(emission_secs(-1.0), 0);
    }
}
