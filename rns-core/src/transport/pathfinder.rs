use super::tables::{PathEntry, PathSet};
use super::types::UnresponsivePathRecovery;
use crate::constants;

/// Extract emission timestamp from bytes `[5:10]` of a random_blob (big-endian u64).
pub fn timebase_from_random_blob(blob: &[u8; 10]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[3..8].copy_from_slice(&blob[5..10]);
    u64::from_be_bytes(bytes)
}

/// Maximum emission timestamp across all random blobs.
pub fn timebase_from_random_blobs(blobs: &[[u8; 10]]) -> u64 {
    let mut timebase: u64 = 0;
    for blob in blobs {
        let emitted = timebase_from_random_blob(blob);
        if emitted > timebase {
            timebase = emitted;
        }
    }
    timebase
}

/// How far into the future (relative to our own clock) an announce emission
/// time may lie before we stop trusting it for path selection.
///
/// Bytes 5..10 of an announce's random blob carry its emission time in
/// seconds. Path selection only lets a newer announce displace an existing
/// path when its emission time is strictly greater than the path's timebase
/// (Transport.py, inbound announce handling, ~2236-2296). rns-rs releases
/// before 0.4.0 filled all ten bytes of some built-in announces (probe
/// responder, management, blackhole, interface discovery) randomly, which
/// yields "emission times" around 1e12 s, i.e. tens of thousands of years in
/// the future. Third-party nodes cached those announces and keep serving them
/// as path responses; once such a path is installed, no genuine announce can
/// ever beat its timebase, so it sticks until it expires (up to a week) and
/// fresh direct path responses are rejected.
///
/// One day comfortably covers ordinary clock skew between nodes while still
/// rejecting such garbage values. **This deliberately deviates from the
/// Python reference implementation**, which trusts any emission time, and
/// only applies under `unresponsive_path_recovery = native`: `upstream`
/// trusts any emission time as upstream does (see
/// [`selection_emission_time`]).
pub const MAX_EMISSION_TIME_SKEW_SECS: u64 = 86_400;

/// Whether `emitted` (seconds since the epoch, from a random blob) is a
/// plausible emission time given our current time `now`.
///
/// See [`MAX_EMISSION_TIME_SKEW_SECS`].
pub fn is_plausible_emission_time(emitted: u64, now: f64) -> bool {
    (emitted as f64) <= now + MAX_EMISSION_TIME_SKEW_SECS as f64
}

/// The emission time to use when comparing an incoming announce against
/// existing paths: implausibly-future values are treated as unknown (0), so
/// they can never win on timestamp.
///
/// See [`MAX_EMISSION_TIME_SKEW_SECS`].
pub fn trusted_emission_time(emitted: u64, now: f64) -> u64 {
    if is_plausible_emission_time(emitted, now) {
        emitted
    } else {
        0
    }
}

/// Like [`timebase_from_random_blobs`], but ignores blobs whose emission
/// time is implausibly far in the future, so a cached garbage announce
/// cannot pin a path's timebase above every genuine announce.
///
/// See [`MAX_EMISSION_TIME_SKEW_SECS`].
pub fn trusted_timebase_from_random_blobs(blobs: &[[u8; 10]], now: f64) -> u64 {
    blobs
        .iter()
        .map(timebase_from_random_blob)
        .filter(|emitted| is_plausible_emission_time(*emitted, now))
        .max()
        .unwrap_or(0)
}

/// Whether an announce for a destination with no stored path is a copy of
/// an announce the node already stored as that destination's path
/// (`unresponsive_path_recovery = native` only).
///
/// Removing a path also forgets the random blobs it held: when it expires,
/// when its interface goes away, or when it is culled as never used. The next
/// copy of the same announce, looped through the network over any number of
/// hops up to `PATHFINDER_M`, would then be taken as a first path and
/// rebroadcast, and every other node that also removed its path does the
/// same, so old announces keep circulating and paths are rebuilt from them
/// with inflated hop counts. Upstream behaves that way; native path mode
/// instead remembers the newest emission time it stored a path from
/// (`known_emitted`) and rejects an announce emitted no later than that. The
/// caller exempts path responses and announces it waits for, so a removed
/// path can still be found again through a path request.
pub fn is_forgotten_announce_copy(
    known_emitted: Option<u64>,
    announce_emitted: u64,
    now: f64,
) -> bool {
    known_emitted
        .is_some_and(|known| known > 0 && trusted_emission_time(announce_emitted, now) <= known)
}

/// The emission time path selection compares under `recovery`: with
/// `native`, [`trusted_emission_time`]; with `upstream`, `emitted` itself,
/// as upstream has no plausibility filter.
pub fn selection_emission_time(emitted: u64, now: f64, recovery: UnresponsivePathRecovery) -> u64 {
    match recovery {
        UnresponsivePathRecovery::Native => trusted_emission_time(emitted, now),
        UnresponsivePathRecovery::Upstream => emitted,
    }
}

/// A path's timebase as path selection compares it under `recovery`: with
/// `native`, [`trusted_timebase_from_random_blobs`]; with `upstream`,
/// [`timebase_from_random_blobs`], as upstream has no plausibility filter.
pub fn selection_timebase_from_random_blobs(
    blobs: &[[u8; 10]],
    now: f64,
    recovery: UnresponsivePathRecovery,
) -> u64 {
    match recovery {
        UnresponsivePathRecovery::Native => trusted_timebase_from_random_blobs(blobs, now),
        UnresponsivePathRecovery::Upstream => timebase_from_random_blobs(blobs),
    }
}

/// Extract the random_blob from announce packet data.
///
/// Located at offset `KEYSIZE/8 + NAME_HASH_LENGTH/8` = 64 + 10 = 74,
/// length 10 bytes.
pub fn extract_random_blob(packet_data: &[u8]) -> Option<[u8; 10]> {
    let offset = constants::KEYSIZE / 8 + constants::NAME_HASH_LENGTH / 8;
    packet_data.get(offset..)?.first_chunk().copied()
}

/// Verdict of [`should_update_path`] on an announce.
#[derive(Debug, PartialEq, Eq)]
pub enum PathDecision {
    /// Store the announced path.
    Add,
    /// Store the announced path, accepted only because the current path is
    /// unresponsive: a table insertion that is not rebroadcast (upstream
    /// 8c73e203).
    AddForUnresponsive,
    /// Keep the existing path.
    Reject,
}

/// Upstream `Transport.announce_prefilter` (the held-announce keep test of
/// 85d36979, shared with inbound preprocessing since 096e6726): whether an
/// announce for a destination that already has `existing` as its path could
/// still update it. One emitted before the path's newest random blob cannot;
/// one emitted at the same time can only if it arrived on an interface of
/// higher gravity, or if the path is unresponsive. `path_gravity` is the
/// gravity of the path's receiving interface, `None` when that interface is
/// gone, which keeps the announce as upstream does for a path without one.
///
/// Emission times are compared as path selection compares them under
/// `recovery` ([`selection_emission_time`]), so with `native` an
/// implausibly-future emission time counts as unknown.
pub fn announce_prefilter(
    existing: &PathEntry,
    announce_emitted_ts: u64,
    announce_gravity: i64,
    path_gravity: Option<i64>,
    path_is_unresponsive: bool,
    now: f64,
    recovery: UnresponsivePathRecovery,
) -> bool {
    let Some(path_gravity) = path_gravity else {
        return true;
    };
    let path_timebase = selection_timebase_from_random_blobs(&existing.random_blobs, now, recovery);
    let announce_emitted_ts = selection_emission_time(announce_emitted_ts, now, recovery);
    if announce_emitted_ts > path_timebase {
        return true;
    }
    if announce_emitted_ts < path_timebase {
        return false;
    }
    if announce_gravity > path_gravity {
        return true;
    }
    path_is_unresponsive
}

/// Full path update decision tree from Transport.py:1604-1686.
///
/// Determines whether an incoming announce should update the path table.
///
/// Emission times implausibly far in the future (see
/// [`MAX_EMISSION_TIME_SKEW_SECS`]) are ignored both in the stored blobs and
/// in the incoming announce, deliberately deviating from Python.
pub fn should_update_path(
    existing: Option<&PathEntry>,
    announce_hops: u8,
    announce_emitted_ts: u64,
    random_blob: &[u8; 10],
    path_is_unresponsive: bool,
    now: f64,
    prefer_shorter_path: bool,
) -> PathDecision {
    // Hop limit
    if announce_hops > constants::PATHFINDER_M {
        return PathDecision::Reject;
    }

    let existing = match existing {
        None => return PathDecision::Add,
        Some(e) => e,
    };

    // Deliberate deviation from Transport.py: distrust implausibly-future
    // emission times so that announces with random emission bytes (pre-0.4.0
    // rns-rs) can neither pin a path nor win on timestamp. They can still be
    // accepted where Python ignores the timestamp (first path, shorter path
    // with prefer_shorter_path, expired path).
    let path_timebase = trusted_timebase_from_random_blobs(&existing.random_blobs, now);
    let announce_emitted_ts = trusted_emission_time(announce_emitted_ts, now);
    let blob_is_new = !existing.random_blobs.contains(random_blob);

    if announce_hops <= existing.hops {
        // Accept strictly shorter path even with duplicate blob
        if prefer_shorter_path && announce_hops < existing.hops {
            return PathDecision::Add;
        }
        // Equal or fewer hops: accept if new blob AND newer emission
        if blob_is_new && announce_emitted_ts > path_timebase {
            return PathDecision::Add;
        }
        // Same emission + unresponsive path: accept for path recovery.
        // Upstream has no such case for an equal or lower hop count; like
        // its lenient case for more hops it only updates the table.
        if announce_emitted_ts == path_timebase && path_is_unresponsive {
            return PathDecision::AddForUnresponsive;
        }
        PathDecision::Reject
    } else {
        // More hops than existing path
        let path_expired = now >= existing.expires;

        if path_expired && blob_is_new {
            return PathDecision::Add;
        }

        if announce_emitted_ts > path_timebase && blob_is_new {
            return PathDecision::Add;
        }

        // Upstream's lenient insertion: only updates the table.
        if announce_emitted_ts == path_timebase && path_is_unresponsive {
            return PathDecision::AddForUnresponsive;
        }

        PathDecision::Reject
    }
}

/// Upstream Transport.py's path table decision (at cff4d03f, `inbound`,
/// the announce branch) for an announce against a destination's single path
/// `existing` (`unresponsive_path_recovery = upstream`).
///
/// Over the same or fewer hops, a new announce emitted after the path's
/// newest random blob is taken, and so is one emitted at that time (heard
/// before or not) that arrived on an interface of higher gravity than the
/// path's (`path_gravity` and `announce_gravity`, either `None` when
/// unknown, which upstream treats as no replacement). Over more hops, an
/// expired path takes any new announce; otherwise a new announce emitted
/// later is taken, and one emitted at the path's emission time (upstream's
/// scan of the path's random blobs, which stops at the first that reaches
/// the announce's emission time) is upstream's lenient insertion for an
/// unresponsive path, [`PathDecision::AddForUnresponsive`], whether or not
/// it was heard before. Any emission time is trusted, as upstream trusts it
/// (no [`MAX_EMISSION_TIME_SKEW_SECS`] filter).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct input of upstream's announce acceptance decision"
)]
pub fn upstream_path_decision(
    existing: &PathEntry,
    announce_hops: u8,
    announce_emitted_ts: u64,
    random_blob: &[u8; 10],
    path_is_unresponsive: bool,
    path_gravity: Option<i64>,
    announce_gravity: Option<i64>,
    now: f64,
) -> PathDecision {
    if announce_hops > constants::PATHFINDER_M {
        return PathDecision::Reject;
    }
    let blob_is_new = !existing.random_blobs.contains(random_blob);
    let new_blob = |accept: bool| {
        if accept && blob_is_new {
            PathDecision::Add
        } else {
            PathDecision::Reject
        }
    };
    if announce_hops <= existing.hops {
        let path_timebase = timebase_from_random_blobs(&existing.random_blobs);
        if blob_is_new && announce_emitted_ts > path_timebase {
            return PathDecision::Add;
        }
        let higher_gravity = matches!(
            (path_gravity, announce_gravity),
            (Some(path), Some(announce)) if announce > path
        );
        if higher_gravity && announce_emitted_ts == path_timebase {
            return PathDecision::Add;
        }
        return PathDecision::Reject;
    }
    let mut path_announce_emitted = 0;
    for blob in &existing.random_blobs {
        path_announce_emitted = path_announce_emitted.max(timebase_from_random_blob(blob));
        if path_announce_emitted >= announce_emitted_ts {
            break;
        }
    }
    // An expired path takes any new announce and nothing else.
    if now >= existing.expires || announce_emitted_ts > path_announce_emitted {
        new_blob(true)
    } else if announce_emitted_ts == path_announce_emitted && path_is_unresponsive {
        PathDecision::AddForUnresponsive
    } else {
        PathDecision::Reject
    }
}

/// Decision for multi-path announce processing.
#[derive(Debug, PartialEq, Eq)]
pub enum MultiPathDecision {
    /// Replace/update the primary path (or the path with the same next_hop).
    ReplacePrimary,
    /// Accept as an alternative path via a new next_hop.
    AddAlternative,
    /// Replace the primary path as [`MultiPathDecision::ReplacePrimary`]
    /// does, accepted only because the path is unresponsive: a table
    /// insertion that is not rebroadcast (upstream 8c73e203).
    RecoverUnresponsive,
    /// `unresponsive_path_recovery = upstream`: replace the primary path
    /// whatever the announce's next hop, as upstream replaces its single
    /// path. `rebroadcast` is false for upstream's lenient insertion for an
    /// unresponsive path (8c73e203).
    ReplaceAsUpstream {
        /// Whether the announce is rebroadcast.
        rebroadcast: bool,
    },
    /// Reject this announce.
    Reject,
}

/// Multi-path aware announce decision.
///
/// Determines whether an incoming announce should update the primary path,
/// be stored as an alternative, or be rejected.
///
/// - No existing `PathSet` → `ReplacePrimary` (first path for this dest)
/// - Random blob stored on a path through another next hop → `Reject`, or
///   `ReplacePrimary` for a shorter route with `prefer_shorter_path`
/// - Same `next_hop` exists in the set → delegate to `should_update_path`
///   against **that** specific path entry
/// - New `next_hop` → accept as `AddAlternative` if the blob is genuinely
///   new (not in any stored path's blobs), the emission timestamp is valid
///   and the set keeps the path rather than drop it at capacity
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct input of the announce acceptance decision, on the announce hot path"
)]
pub fn decide_announce_multipath(
    existing_set: Option<&PathSet>,
    announce_hops: u8,
    announce_emitted_ts: u64,
    random_blob: &[u8; 10],
    next_hop: &[u8; 16],
    path_is_unresponsive: bool,
    now: f64,
    prefer_shorter_path: bool,
) -> MultiPathDecision {
    decide_announce_multipath_with_gravity(
        existing_set,
        announce_hops,
        announce_emitted_ts,
        random_blob,
        next_hop,
        path_is_unresponsive,
        now,
        prefer_shorter_path,
        None,
        None,
        UnresponsivePathRecovery::Native,
    )
}

/// Multi-path announce decision with interface gravity context.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct input of the announce acceptance decision, on the announce hot path"
)]
pub fn decide_announce_multipath_with_gravity(
    existing_set: Option<&PathSet>,
    announce_hops: u8,
    announce_emitted_ts: u64,
    random_blob: &[u8; 10],
    next_hop: &[u8; 16],
    path_is_unresponsive: bool,
    now: f64,
    prefer_shorter_path: bool,
    current_gravity: Option<i64>,
    announce_gravity: Option<i64>,
    recovery: UnresponsivePathRecovery,
) -> MultiPathDecision {
    // Hop limit
    if announce_hops > constants::PATHFINDER_M {
        return MultiPathDecision::Reject;
    }

    let path_set = match existing_set {
        None => return MultiPathDecision::ReplacePrimary,
        Some(ps) if ps.is_empty() => return MultiPathDecision::ReplacePrimary,
        Some(ps) => ps,
    };

    // `unresponsive_path_recovery = upstream`: upstream's decision against
    // the primary path, which an accepted announce replaces. Only
    // `prefer_shorter_path` still takes a strictly shorter announce, as it
    // would for any path.
    if recovery == UnresponsivePathRecovery::Upstream {
        if let Some(primary) = path_set
            .primary()
            .filter(|primary| !(prefer_shorter_path && announce_hops < primary.hops))
        {
            return match upstream_path_decision(
                primary,
                announce_hops,
                announce_emitted_ts,
                random_blob,
                path_is_unresponsive,
                current_gravity,
                announce_gravity,
                now,
            ) {
                PathDecision::Add => MultiPathDecision::ReplaceAsUpstream { rebroadcast: true },
                PathDecision::AddForUnresponsive => {
                    MultiPathDecision::ReplaceAsUpstream { rebroadcast: false }
                }
                PathDecision::Reject => MultiPathDecision::Reject,
            };
        }
    }

    if is_higher_gravity_replacement(
        path_set,
        announce_hops,
        announce_emitted_ts,
        now,
        current_gravity,
        announce_gravity,
        recovery,
    ) {
        return MultiPathDecision::ReplacePrimary;
    }

    let all_blobs = path_set.all_random_blobs();

    // An announce already stored on any of the destination's paths, as
    // upstream's single path holds every random blob it accepted. A copy that
    // looped back through the network, whichever next hop it now arrives
    // through, is rejected rather than taken and rebroadcast again.
    let same_next_hop = path_set.find_by_next_hop(next_hop);
    let seen_on_another_path = all_blobs.contains(random_blob)
        && same_next_hop.is_none_or(|path| !path.random_blobs.contains(random_blob));
    if seen_on_another_path {
        return known_announce_decision(
            path_set,
            &all_blobs,
            announce_hops,
            announce_emitted_ts,
            now,
            prefer_shorter_path,
        );
    }

    // Check if there's already a path with the same next_hop
    if let Some(existing_path) = same_next_hop {
        let decision = should_update_path(
            Some(existing_path),
            announce_hops,
            announce_emitted_ts,
            random_blob,
            path_is_unresponsive,
            now,
            prefer_shorter_path,
        );
        match decision {
            PathDecision::Add => MultiPathDecision::ReplacePrimary,
            PathDecision::AddForUnresponsive => MultiPathDecision::RecoverUnresponsive,
            PathDecision::Reject => MultiPathDecision::Reject,
        }
    } else {
        // New next_hop with a genuinely new blob.
        // Deliberate deviation from Transport.py: see MAX_EMISSION_TIME_SKEW_SECS.
        let max_timebase = trusted_timebase_from_random_blobs(&all_blobs, now);
        if trusted_emission_time(announce_emitted_ts, now) < max_timebase {
            return MultiPathDecision::Reject;
        }
        // An alternative that ranks below every stored path at capacity
        // would be dropped as soon as it is stored. It is rejected instead:
        // taking it would rebroadcast an announce the table does not keep,
        // and forget its random blob, so every later copy of it, looped
        // through the network over ever more hops, would be taken and
        // rebroadcast again.
        if path_set.would_keep_new_path(announce_hops, now) {
            MultiPathDecision::AddAlternative
        } else {
            MultiPathDecision::Reject
        }
    }
}

/// Decision for an announce whose random blob is already stored on one of
/// the destination's paths, arriving through a next hop that has not
/// stored it.
///
/// An announce already seen, over fewer hops than the primary path: the same
/// emission reaching this node by a shorter route. `prefer_shorter_path`
/// takes it, as `should_update_path` does for the same next hop; otherwise a
/// newer copy that first arrived over a long route pins that route until the
/// next announce. Upstream keeps the path, so without the option the
/// announce is rejected.
fn known_announce_decision(
    path_set: &PathSet,
    all_blobs: &[[u8; 10]],
    announce_hops: u8,
    announce_emitted_ts: u64,
    now: f64,
    prefer_shorter_path: bool,
) -> MultiPathDecision {
    let shorter = path_set
        .primary()
        .is_some_and(|primary| announce_hops < primary.hops);
    let not_older = trusted_emission_time(announce_emitted_ts, now)
        >= trusted_timebase_from_random_blobs(all_blobs, now);
    if prefer_shorter_path && shorter && not_older {
        MultiPathDecision::ReplacePrimary
    } else {
        MultiPathDecision::Reject
    }
}

/// Whether a same-emission announce should replace the primary path solely
/// because it arrived on an interface with higher gravity.
///
/// With `recovery = native`, implausibly-future emission times (see
/// [`MAX_EMISSION_TIME_SKEW_SECS`]) only match an identical raw value, never
/// a genuine timebase; with `upstream` the emission time is compared with
/// the path's newest random blob, as upstream compares it.
pub fn is_higher_gravity_replacement(
    path_set: &PathSet,
    announce_hops: u8,
    announce_emitted_ts: u64,
    now: f64,
    current_gravity: Option<i64>,
    announce_gravity: Option<i64>,
    recovery: UnresponsivePathRecovery,
) -> bool {
    let (Some(primary), Some(current_gravity), Some(announce_gravity)) =
        (path_set.primary(), current_gravity, announce_gravity)
    else {
        return false;
    };
    let same_emission = match recovery {
        UnresponsivePathRecovery::Native => is_same_emission(primary, announce_emitted_ts, now),
        UnresponsivePathRecovery::Upstream => {
            announce_emitted_ts == timebase_from_random_blobs(&primary.random_blobs)
        }
    };
    announce_hops <= primary.hops && same_emission && announce_gravity > current_gravity
}

/// Whether an announce emitted at `announce_emitted_ts` carries the same
/// emission time as `path`'s newest random blob, for the higher-gravity
/// replacement.
///
/// Deliberate deviation from Transport.py (see
/// [`MAX_EMISSION_TIME_SKEW_SECS`]): a plausible emission time is compared
/// against the timebase of the plausible blobs only. An implausible one only
/// matches the exact same raw value, i.e. the very same (garbage) emission
/// re-heard, so it can never displace a path learned from a genuine, more
/// recent announce.
fn is_same_emission(path: &PathEntry, announce_emitted_ts: u64, now: f64) -> bool {
    if is_plausible_emission_time(announce_emitted_ts, now) {
        announce_emitted_ts == trusted_timebase_from_random_blobs(&path.random_blobs, now)
    } else {
        announce_emitted_ts == timebase_from_random_blobs(&path.random_blobs)
    }
}

#[cfg(test)]
mod tests {
    use super::super::types::InterfaceId;
    use super::*;

    fn make_blob(timebase: u64) -> [u8; 10] {
        let mut blob = [0u8; 10];
        let bytes = timebase.to_be_bytes();
        // timebase is stored in blob[5..10] = last 5 bytes of u64
        blob[5..10].copy_from_slice(&bytes[3..8]);
        blob
    }

    fn make_path_entry(hops: u8, blobs: &[[u8; 10]], expires: f64) -> PathEntry {
        PathEntry {
            timestamp: 1000.0,
            next_hop: [0xAA; 16],
            hops,
            expires,
            random_blobs: blobs.to_vec(),
            receiving_interface: InterfaceId(1),
            packet_hash: [0xBB; 32],
            used: 0.0,
            announce_raw: None,
        }
    }

    #[test]
    fn announce_prefilter_keeps_only_announces_that_could_update_the_path() {
        // Upstream `Transport.announce_prefilter` (85d36979, 096e6726).
        let path = make_path_entry(2, &[make_blob(1000), make_blob(900)], 99_999.0);
        let now = 5000.0;
        let native = UnresponsivePathRecovery::Native;
        let keeps = |emitted: u64, gravity: i64, unresponsive: bool| {
            announce_prefilter(&path, emitted, gravity, Some(0), unresponsive, now, native)
        };
        // Emitted after the path's newest random blob.
        assert!(keeps(1001, 0, false));
        // Emitted before it.
        assert!(!keeps(999, 0, false));
        assert!(!keeps(999, 5, true));
        // Emitted at the same time: higher gravity, or an unresponsive path.
        assert!(!keeps(1000, 0, false));
        assert!(keeps(1000, 1, false));
        assert!(keeps(1000, 0, true));
        // The path's receiving interface is gone.
        assert!(announce_prefilter(&path, 999, 0, None, false, now, native));
        // An implausibly-future emission time counts as unknown, except
        // under `upstream`, which trusts it as upstream does.
        let far_future = (now as u64) + MAX_EMISSION_TIME_SKEW_SECS + 1;
        assert!(!announce_prefilter(
            &path,
            far_future,
            0,
            Some(0),
            false,
            now,
            native
        ));
        assert!(announce_prefilter(
            &path,
            far_future,
            0,
            Some(0),
            false,
            now,
            UnresponsivePathRecovery::Upstream
        ));
        // ... and a path pinned by one keeps an announce only under `native`.
        let pinned = make_path_entry(2, &[make_blob(far_future)], 99_999.0);
        for (recovery, kept) in [(native, true), (UnresponsivePathRecovery::Upstream, false)] {
            assert_eq!(
                announce_prefilter(&pinned, 1001, 0, Some(0), false, now, recovery),
                kept,
                "{recovery:?}"
            );
        }
    }

    #[test]
    fn test_timebase_extraction() {
        let blob = make_blob(12345);
        assert_eq!(timebase_from_random_blob(&blob), 12345);
    }

    #[test]
    fn test_timebase_from_multiple_blobs() {
        let b1 = make_blob(100);
        let b2 = make_blob(200);
        let b3 = make_blob(50);
        assert_eq!(timebase_from_random_blobs(&[b1, b2, b3]), 200);
    }

    #[test]
    fn test_timebase_empty_blobs() {
        assert_eq!(timebase_from_random_blobs(&[]), 0);
    }

    #[test]
    fn test_extract_random_blob() {
        // Need at least 74 + 10 = 84 bytes
        let mut data = [0u8; 100];
        // Put a known blob at offset 74
        data[74..84].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let blob = extract_random_blob(&data).unwrap();
        assert_eq!(blob, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn test_extract_random_blob_too_short() {
        let data = [0u8; 80]; // too short
        assert!(extract_random_blob(&data).is_none());
    }

    // --- Decision tree tests ---

    #[test]
    fn test_no_existing_path_always_add() {
        let blob = make_blob(100);
        assert_eq!(
            should_update_path(None, 3, 100, &blob, false, 1000.0, false),
            PathDecision::Add
        );
    }

    #[test]
    fn test_hop_limit_reject() {
        let blob = make_blob(100);
        assert_eq!(
            should_update_path(None, 129, 100, &blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_fewer_hops_new_blob_newer_emission_add() {
        let old_blob = make_blob(100);
        let new_blob = make_blob(200);
        let entry = make_path_entry(5, &[old_blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 200, &new_blob, false, 1000.0, false),
            PathDecision::Add
        );
    }

    #[test]
    fn test_fewer_hops_duplicate_blob_reject() {
        let blob = make_blob(100);
        let entry = make_path_entry(5, &[blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 200, &blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_fewer_hops_same_emission_unresponsive_is_a_table_insertion() {
        let old_blob = make_blob(100);
        let mut different_blob = [0u8; 10];
        different_blob[0] = 0xFF;
        different_blob[5..10].copy_from_slice(&100u64.to_be_bytes()[3..8]);

        let entry = make_path_entry(5, &[old_blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 100, &different_blob, true, 1000.0, false),
            PathDecision::AddForUnresponsive
        );
    }

    #[test]
    fn test_fewer_hops_same_emission_responsive_reject() {
        let old_blob = make_blob(100);
        let mut different_blob = [0u8; 10];
        different_blob[0] = 0xFF;
        different_blob[5..10].copy_from_slice(&100u64.to_be_bytes()[3..8]);

        let entry = make_path_entry(5, &[old_blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 100, &different_blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_more_hops_expired_path_new_blob_add() {
        let old_blob = make_blob(100);
        let new_blob = make_blob(50); // older emission but path expired
        let entry = make_path_entry(2, &[old_blob], 500.0); // expires at 500

        assert_eq!(
            should_update_path(Some(&entry), 5, 50, &new_blob, false, 600.0, false), // now > expires
            PathDecision::Add
        );
    }

    #[test]
    fn test_more_hops_not_expired_older_emission_reject() {
        let old_blob = make_blob(200);
        let new_blob = make_blob(100);
        let entry = make_path_entry(2, &[old_blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 5, 100, &new_blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_more_hops_newer_emission_new_blob_add() {
        let old_blob = make_blob(100);
        let new_blob = make_blob(200);
        let entry = make_path_entry(2, &[old_blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 5, 200, &new_blob, false, 1000.0, false),
            PathDecision::Add
        );
    }

    #[test]
    fn test_more_hops_same_emission_unresponsive_is_a_table_insertion() {
        let old_blob = make_blob(100);
        let mut different_blob = [0u8; 10];
        different_blob[0] = 0xFF;
        different_blob[5..10].copy_from_slice(&100u64.to_be_bytes()[3..8]);

        let entry = make_path_entry(2, &[old_blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 5, 100, &different_blob, true, 1000.0, false),
            PathDecision::AddForUnresponsive
        );
    }

    #[test]
    fn upstream_unresponsive_decision_scans_blobs_as_upstream() {
        // Upstream's scan of the path's random blobs stops at the first
        // that brings their running maximum to the announce's emission
        // time or past it, so "the same emission" depends on blob order.
        let entry = |blobs: &[[u8; 10]], expires: f64| make_path_entry(2, blobs, expires);
        let known = make_blob(1000);
        let decide = |path: &PathEntry, hops: u8, blob: &[u8; 10]| {
            upstream_path_decision(
                path,
                hops,
                timebase_from_random_blob(blob),
                blob,
                true,
                None,
                None,
                2000.0,
            )
        };
        let older_first = entry(&[known, make_blob(1100)], 9999.0);
        let newer_first = entry(&[make_blob(1100), known], 9999.0);
        assert_eq!(
            decide(&older_first, 5, &known),
            PathDecision::AddForUnresponsive
        );
        assert_eq!(decide(&newer_first, 5, &known), PathDecision::Reject);
        // A new announce emitted at the path's emission time is lenient too.
        let mut same_time = make_blob(1000);
        same_time[0] = 0xFF;
        assert_eq!(
            decide(&entry(&[known], 9999.0), 5, &same_time),
            PathDecision::AddForUnresponsive
        );
        // Over the same or fewer hops only a newer new announce is taken.
        assert_eq!(
            decide(&entry(&[known], 9999.0), 2, &known),
            PathDecision::Reject
        );
        assert_eq!(
            decide(&entry(&[known], 9999.0), 1, &make_blob(1001)),
            PathDecision::Add
        );
        // An expired path takes only a new announce.
        assert_eq!(
            decide(&entry(&[known], 1500.0), 5, &known),
            PathDecision::Reject
        );
        assert_eq!(
            decide(&entry(&[known], 1500.0), 5, &make_blob(900)),
            PathDecision::Add
        );
    }

    #[test]
    fn upstream_path_decision_for_a_responsive_path() {
        let known = make_blob(1000);
        let path = make_path_entry(2, &[known], 9999.0);
        let decide = |hops: u8, blob: &[u8; 10], gravities: (Option<i64>, Option<i64>)| {
            upstream_path_decision(
                &path,
                hops,
                timebase_from_random_blob(blob),
                blob,
                false,
                gravities.0,
                gravities.1,
                2000.0,
            )
        };
        // A newer new announce, over more hops or not.
        assert_eq!(decide(5, &make_blob(1001), (None, None)), PathDecision::Add);
        assert_eq!(decide(2, &make_blob(1001), (None, None)), PathDecision::Add);
        // The same announce: over more hops only an unresponsive path
        // takes it; over as many hops a higher-gravity interface does.
        assert_eq!(decide(5, &known, (None, None)), PathDecision::Reject);
        assert_eq!(decide(2, &known, (Some(0), Some(0))), PathDecision::Reject);
        assert_eq!(decide(2, &known, (Some(0), Some(1))), PathDecision::Add);
        assert_eq!(decide(2, &known, (None, Some(1))), PathDecision::Reject);
        assert_eq!(decide(5, &known, (Some(0), Some(1))), PathDecision::Reject);
        // An older new announce.
        assert_eq!(
            decide(1, &make_blob(999), (None, None)),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_more_hops_same_emission_responsive_reject() {
        let old_blob = make_blob(100);
        let mut different_blob = [0u8; 10];
        different_blob[0] = 0xFF;
        different_blob[5..10].copy_from_slice(&100u64.to_be_bytes()[3..8]);

        let entry = make_path_entry(2, &[old_blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 5, 100, &different_blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_more_hops_duplicate_blob_reject() {
        let blob = make_blob(200);
        let entry = make_path_entry(2, &[blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 5, 200, &blob, false, 1000.0, false),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_equal_hops_new_blob_newer_emission_add() {
        let old_blob = make_blob(100);
        let new_blob = make_blob(200);
        let entry = make_path_entry(3, &[old_blob], 9999.0);

        assert_eq!(
            should_update_path(Some(&entry), 3, 200, &new_blob, false, 1000.0, false),
            PathDecision::Add
        );
    }

    // --- prefer_shorter_path tests ---

    #[test]
    fn test_prefer_shorter_path_strictly_fewer_hops_duplicate_blob_add() {
        let blob = make_blob(100);
        let entry = make_path_entry(5, &[blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 100, &blob, false, 1000.0, true),
            PathDecision::Add
        );
    }

    #[test]
    fn test_prefer_shorter_path_equal_hops_duplicate_blob_reject() {
        // Equal hops with same blob: no benefit, still rejected
        let blob = make_blob(100);
        let entry = make_path_entry(3, &[blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 3, 100, &blob, false, 1000.0, true),
            PathDecision::Reject
        );
    }

    #[test]
    fn test_prefer_shorter_path_more_hops_duplicate_blob_reject() {
        // More hops: prefer_shorter_path does not help
        let blob = make_blob(100);
        let entry = make_path_entry(2, &[blob], 9999.0);
        assert_eq!(
            should_update_path(Some(&entry), 5, 100, &blob, false, 1000.0, true),
            PathDecision::Reject
        );
    }

    // --- MultiPathDecision tests ---

    #[test]
    fn test_multipath_no_existing_set_replace_primary() {
        let blob = make_blob(100);
        assert_eq!(
            decide_announce_multipath(None, 3, 100, &blob, &[0xBB; 16], false, 1000.0, false),
            MultiPathDecision::ReplacePrimary
        );
    }

    #[test]
    fn test_multipath_same_nexthop_update() {
        let blob_old = make_blob(100);
        let blob_new = make_blob(200);
        let entry = make_path_entry(3, &[blob_old], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        // Same next_hop, newer blob → ReplacePrimary
        assert_eq!(
            decide_announce_multipath(
                Some(&ps),
                2,
                200,
                &blob_new,
                &[0xAA; 16],
                false,
                1000.0,
                false
            ),
            MultiPathDecision::ReplacePrimary
        );
    }

    #[test]
    fn test_multipath_same_nexthop_reject() {
        let blob = make_blob(100);
        let entry = make_path_entry(3, &[blob], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        // Same next_hop, same blob → Reject
        assert_eq!(
            decide_announce_multipath(Some(&ps), 3, 100, &blob, &[0xAA; 16], false, 1000.0, false),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn test_multipath_new_nexthop_novel_blob_add_alternative() {
        let blob_existing = make_blob(100);
        let blob_new = make_blob(200);
        let entry = make_path_entry(3, &[blob_existing], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        // Different next_hop, novel blob, newer emission → AddAlternative
        assert_eq!(
            decide_announce_multipath(
                Some(&ps),
                4,
                200,
                &blob_new,
                &[0xCC; 16],
                false,
                1000.0,
                false
            ),
            MultiPathDecision::AddAlternative
        );
    }

    #[test]
    fn test_multipath_new_nexthop_known_blob_reject() {
        let blob = make_blob(100);
        let entry = make_path_entry(3, &[blob], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        // Different next_hop but blob already known → Reject
        assert_eq!(
            decide_announce_multipath(Some(&ps), 4, 100, &blob, &[0xCC; 16], false, 1000.0, false),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn known_announce_over_a_shorter_route_replaces_the_primary_with_prefer_shorter_path() {
        // relay-b, 2026-11-16: an announce first arrived over 4 hops, and the
        // same announce then arrived directly. With prefer_shorter_path the
        // direct route wins; without it the path stays, as upstream.
        let blob = make_blob(100);
        let ps = PathSet::from_single(make_path_entry(4, &[blob], 9999.0), 1);
        let decide = |hops, prefer| {
            decide_announce_multipath(
                Some(&ps),
                hops,
                100,
                &blob,
                &[0xCC; 16],
                false,
                1000.0,
                prefer,
            )
        };
        assert_eq!(decide(1, true), MultiPathDecision::ReplacePrimary);
        assert_eq!(decide(1, false), MultiPathDecision::Reject);
        // Not shorter: rejected either way.
        assert_eq!(decide(4, true), MultiPathDecision::Reject);
        assert_eq!(decide(5, true), MultiPathDecision::Reject);

        // An older announce is not taken, however short its route.
        let newer = make_blob(200);
        let ps = PathSet::from_single(make_path_entry(4, &[blob, newer], 9999.0), 1);
        assert_eq!(
            decide_announce_multipath(Some(&ps), 1, 100, &blob, &[0xCC; 16], false, 1000.0, true),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn alternative_the_set_would_drop_at_capacity_is_rejected() {
        // relay-b keeps one path per destination. A newer announce looped
        // back over 20 hops through another neighbour was taken as an
        // alternative, dropped by the full set, and still rebroadcast; its
        // blob was not kept, so each further looped copy was taken again.
        let primary_blob = make_blob(100);
        let looped_blob = make_blob(200);
        let decide = |ps: &PathSet, hops| {
            decide_announce_multipath(
                Some(ps),
                hops,
                200,
                &looped_blob,
                &[0xCC; 16],
                false,
                1000.0,
                false,
            )
        };

        let mut stored = make_path_entry(3, &[primary_blob], 9999.0);
        stored.timestamp = 900.0;
        let full = PathSet::from_single(stored.clone(), 1);
        assert_eq!(decide(&full, 20), MultiPathDecision::Reject);
        // Over the same hops the newer path outranks the stored one.
        assert_eq!(decide(&full, 3), MultiPathDecision::AddAlternative);
        assert_eq!(decide(&full, 2), MultiPathDecision::AddAlternative);

        // With room in the set the longer alternative is kept.
        let roomy = PathSet::from_single(stored, 2);
        assert_eq!(decide(&roomy, 20), MultiPathDecision::AddAlternative);
    }

    #[test]
    fn announce_stored_on_another_path_is_rejected_through_a_known_next_hop() {
        // relay-a keeps four paths per destination. A newer announce stored
        // on an alternative came back, looped over more hops, through the
        // primary path's next hop, which had not stored its blob. It was
        // taken as a newer announce for that path and rebroadcast.
        let old_blob = make_blob(100);
        let new_blob = make_blob(200);
        let mut ps = PathSet::from_single(make_path_entry(3, &[old_blob], 9999.0), 4);
        let mut alternative = make_path_entry(5, &[new_blob], 9999.0);
        alternative.next_hop = [0xCC; 16];
        ps.upsert(alternative);

        let decide = |hops, prefer| {
            decide_announce_multipath(
                Some(&ps),
                hops,
                200,
                &new_blob,
                &[0xAA; 16],
                false,
                1000.0,
                prefer,
            )
        };
        assert_eq!(decide(9, false), MultiPathDecision::Reject);
        assert_eq!(decide(9, true), MultiPathDecision::Reject);
        // A shorter route still wins with prefer_shorter_path, as it does
        // through a new next hop.
        assert_eq!(decide(2, true), MultiPathDecision::ReplacePrimary);
        assert_eq!(decide(2, false), MultiPathDecision::Reject);
    }

    #[test]
    fn test_multipath_new_nexthop_older_emission_reject() {
        let blob_existing = make_blob(200);
        let blob_new = make_blob(100); // older emission
        let entry = make_path_entry(3, &[blob_existing], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        // Novel blob but older emission timestamp → Reject
        assert_eq!(
            decide_announce_multipath(
                Some(&ps),
                4,
                100,
                &blob_new,
                &[0xCC; 16],
                false,
                1000.0,
                false
            ),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn test_multipath_hop_limit_reject() {
        let blob = make_blob(100);
        assert_eq!(
            decide_announce_multipath(None, 129, 100, &blob, &[0xBB; 16], false, 1000.0, false),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn same_emission_prefers_strictly_higher_gravity() {
        let blob = make_blob(100);
        let entry = make_path_entry(3, &[blob], 9999.0);
        let ps = PathSet::from_single(entry, 3);

        let decide = |current, incoming, hops| {
            decide_announce_multipath_with_gravity(
                Some(&ps),
                hops,
                100,
                &blob,
                &[0xCC; 16],
                false,
                1000.0,
                false,
                Some(current),
                Some(incoming),
                UnresponsivePathRecovery::Native,
            )
        };

        assert_eq!(decide(0, 1, 3), MultiPathDecision::ReplacePrimary);
        assert_eq!(decide(-5, -2, 3), MultiPathDecision::ReplacePrimary);
        assert_eq!(decide(1, 1, 3), MultiPathDecision::Reject);
        assert_eq!(decide(2, 1, 3), MultiPathDecision::Reject);
        assert_eq!(decide(0, 1, 4), MultiPathDecision::Reject);

        assert!(is_higher_gravity_replacement(
            &ps,
            3,
            100,
            1000.0,
            Some(0),
            Some(1),
            UnresponsivePathRecovery::Native
        ));
        assert!(!is_higher_gravity_replacement(
            &ps,
            3,
            100,
            1000.0,
            Some(1),
            Some(1),
            UnresponsivePathRecovery::Native
        ));
        assert_eq!(crate::logging::GRAVITY_UPDATE_LOG_LEVEL, log::Level::Trace);
        assert_eq!(crate::logging::PATHING_LOG_TARGET, "rns::pathing");
    }

    // --- Implausibly-future emission times (deliberate deviation from Python) ---

    /// Roughly "now" at the time of writing, in Unix seconds.
    const NOW: f64 = 1_790_000_000.0;
    /// An emission time decoded from a pre-0.4.0 rns-rs built-in announce
    /// whose ten random-blob bytes were all random (observed live).
    const GARBAGE_TS: u64 = 1_076_900_000_000;

    fn blob_with(tag: u8, timebase: u64) -> [u8; 10] {
        let mut blob = make_blob(timebase);
        blob[0] = tag;
        blob
    }

    #[test]
    fn plausible_emission_time_tolerates_skew_up_to_limit() {
        let now_ts = NOW as u64;
        assert!(is_plausible_emission_time(now_ts, NOW));
        assert!(is_plausible_emission_time(0, NOW));
        assert!(is_plausible_emission_time(
            now_ts + MAX_EMISSION_TIME_SKEW_SECS,
            NOW
        ));
        assert!(!is_plausible_emission_time(
            now_ts + MAX_EMISSION_TIME_SKEW_SECS + 1,
            NOW
        ));
        assert!(!is_plausible_emission_time(GARBAGE_TS, NOW));
        assert_eq!(trusted_emission_time(now_ts, NOW), now_ts);
        assert_eq!(trusted_emission_time(GARBAGE_TS, NOW), 0);
    }

    #[test]
    fn trusted_timebase_ignores_garbage_blobs() {
        let genuine = blob_with(1, NOW as u64 - 10);
        let garbage = blob_with(2, GARBAGE_TS);
        assert_eq!(timebase_from_random_blobs(&[genuine, garbage]), GARBAGE_TS);
        assert_eq!(
            trusted_timebase_from_random_blobs(&[genuine, garbage], NOW),
            NOW as u64 - 10
        );
        assert_eq!(trusted_timebase_from_random_blobs(&[garbage], NOW), 0);
        assert_eq!(trusted_timebase_from_random_blobs(&[], NOW), 0);
    }

    /// Reproduction of the live poisoning: a third party serves a cached
    /// pre-0.4.0 announce with a garbage emission time, installing a 2-hop
    /// path; the destination's genuine direct 1-hop path response (emitted
    /// now) must replace it.
    #[test]
    fn repro_garbage_emission_blocks_direct_path_response() {
        let poisoned_blob = blob_with(0x11, GARBAGE_TS);
        let direct_blob = blob_with(0x22, NOW as u64);
        let third_party = [0xAA; 16];
        let direct = [0xDD; 16];

        for prefer_shorter_path in [false, true] {
            let mut poisoned = make_path_entry(2, &[poisoned_blob], NOW + 7.0 * 86_400.0);
            poisoned.next_hop = third_party;
            let mut ps = PathSet::from_single(poisoned, 3);

            let decision = decide_announce_multipath(
                Some(&ps),
                1,
                timebase_from_random_blob(&direct_blob),
                &direct_blob,
                &direct,
                false,
                NOW,
                prefer_shorter_path,
            );
            assert_ne!(
                decision,
                MultiPathDecision::Reject,
                "prefer_shorter_path={prefer_shorter_path}"
            );

            let mut entry = make_path_entry(1, &[direct_blob], NOW + 7.0 * 86_400.0);
            entry.next_hop = direct;
            match decision {
                MultiPathDecision::ReplacePrimary => ps.upsert_primary(entry),
                MultiPathDecision::AddAlternative => ps.upsert(entry),
                MultiPathDecision::RecoverUnresponsive
                | MultiPathDecision::ReplaceAsUpstream { .. }
                | MultiPathDecision::Reject => unreachable!(),
            }
            let primary = ps.primary().unwrap();
            assert_eq!(primary.next_hop, direct);
            assert_eq!(primary.hops, 1);
        }
    }

    /// Same next hop: a genuine announce must be able to update a path whose
    /// stored blobs carry a garbage emission time.
    #[test]
    fn genuine_announce_replaces_garbage_path_same_next_hop() {
        let poisoned_blob = blob_with(0x11, GARBAGE_TS);
        let genuine_blob = blob_with(0x22, NOW as u64);
        let entry = make_path_entry(2, &[poisoned_blob], NOW + 86_400.0);

        for hops in [1, 2, 3] {
            assert_eq!(
                should_update_path(
                    Some(&entry),
                    hops,
                    NOW as u64,
                    &genuine_blob,
                    false,
                    NOW,
                    false
                ),
                PathDecision::Add,
                "hops={hops}"
            );
        }
    }

    #[test]
    fn garbage_announce_does_not_replace_genuine_path() {
        let genuine_blob = blob_with(0x11, NOW as u64 - 60);
        let garbage_blob = blob_with(0x22, GARBAGE_TS);
        let entry = make_path_entry(2, &[genuine_blob], NOW + 86_400.0);
        let ps = PathSet::from_single(entry.clone(), 3);

        for prefer_shorter_path in [false, true] {
            // Same next hop, equal or more hops: rejected.
            for hops in [2, 3] {
                assert_eq!(
                    should_update_path(
                        Some(&entry),
                        hops,
                        GARBAGE_TS,
                        &garbage_blob,
                        false,
                        NOW,
                        prefer_shorter_path
                    ),
                    PathDecision::Reject
                );
            }
            // New next hop, any hop count: rejected as an alternative.
            for hops in [1, 2, 3] {
                assert_eq!(
                    decide_announce_multipath(
                        Some(&ps),
                        hops,
                        GARBAGE_TS,
                        &garbage_blob,
                        &[0xCC; 16],
                        false,
                        NOW,
                        prefer_shorter_path
                    ),
                    MultiPathDecision::Reject
                );
            }
            // Never a gravity replacement against a genuine timebase.
            assert!(!is_higher_gravity_replacement(
                &ps,
                2,
                GARBAGE_TS,
                NOW,
                Some(0),
                Some(10),
                UnresponsivePathRecovery::Native
            ));
        }

        // Fewer hops via the same next hop: without prefer_shorter_path the
        // garbage timestamp no longer wins (Python would accept it).
        assert_eq!(
            should_update_path(
                Some(&entry),
                1,
                GARBAGE_TS,
                &garbage_blob,
                false,
                NOW,
                false
            ),
            PathDecision::Reject
        );
        // With prefer_shorter_path the hop count alone decides, as for any
        // announce.
        assert_eq!(
            should_update_path(Some(&entry), 1, GARBAGE_TS, &garbage_blob, false, NOW, true),
            PathDecision::Add
        );
    }

    #[test]
    fn garbage_announce_still_accepted_as_first_or_after_expiry() {
        let garbage_blob = blob_with(0x22, GARBAGE_TS);
        assert_eq!(
            should_update_path(None, 3, GARBAGE_TS, &garbage_blob, false, NOW, false),
            PathDecision::Add
        );

        let genuine_blob = blob_with(0x11, NOW as u64 - 60);
        let expired = make_path_entry(2, &[genuine_blob], NOW - 1.0);
        assert_eq!(
            should_update_path(
                Some(&expired),
                3,
                GARBAGE_TS,
                &garbage_blob,
                false,
                NOW,
                false
            ),
            PathDecision::Add
        );
    }

    #[test]
    fn slightly_future_emission_within_tolerance_compares_normally() {
        let skewed_ts = NOW as u64 + 3_600;
        let current_ts = NOW as u64;
        let skewed_blob = blob_with(0x11, skewed_ts);
        let current_blob = blob_with(0x22, current_ts);

        // A slightly-future announce beats a current path...
        let entry = make_path_entry(2, &[current_blob], NOW + 86_400.0);
        assert_eq!(
            should_update_path(Some(&entry), 2, skewed_ts, &skewed_blob, false, NOW, false),
            PathDecision::Add
        );

        // ...and a slightly-future path still blocks an older announce.
        let entry = make_path_entry(2, &[skewed_blob], NOW + 86_400.0);
        assert_eq!(
            should_update_path(
                Some(&entry),
                2,
                current_ts,
                &current_blob,
                false,
                NOW,
                false
            ),
            PathDecision::Reject
        );
        let ps = PathSet::from_single(entry, 3);
        assert_eq!(
            decide_announce_multipath(
                Some(&ps),
                1,
                current_ts,
                &current_blob,
                &[0xCC; 16],
                false,
                NOW,
                false
            ),
            MultiPathDecision::Reject
        );
    }

    #[test]
    fn random_blob_is_read_from_data_just_long_enough() {
        let offset = constants::KEYSIZE / 8 + constants::NAME_HASH_LENGTH / 8;
        let mut data = vec![0u8; offset];
        data.extend_from_slice(&[7; 10]);
        assert_eq!(extract_random_blob(&data), Some([7; 10]));
        assert_eq!(extract_random_blob(&data[..offset + 9]), None);
    }

    /// A destination whose every path is gone takes the announce as its
    /// primary path.
    #[test]
    fn announce_for_an_emptied_path_set_replaces_the_primary() {
        let mut set = PathSet::from_single(
            PathEntry {
                timestamp: 1000.0,
                next_hop: [1; 16],
                hops: 2,
                expires: 9999.0,
                random_blobs: vec![[0x11; 10]],
                receiving_interface: super::super::types::InterfaceId(1),
                packet_hash: [0; 32],
                used: 0.0,
                announce_raw: None,
            },
            2,
        );
        set.retain(|_| false);
        assert_eq!(
            decide_announce_multipath(
                Some(&set),
                3,
                500,
                &[0x22; 10],
                &[2; 16],
                false,
                1000.0,
                false
            ),
            MultiPathDecision::ReplacePrimary
        );
    }
}
