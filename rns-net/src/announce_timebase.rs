//! The announce timebases of a node's local destinations, shared by every
//! place that builds an announce: the node API, the stamper, the driver's
//! path responses and replays, the built-in destinations and interface
//! discovery. See [`rns_core::announce::timebase`] for the throttle
//! `Destination.announce` applies with them (bd1024ff).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rns_core::announce::timebase::TIMEBASE_DEFERRAL_SECS;
pub(crate) use rns_core::announce::timebase::{emission_secs, Admission};

/// How long the retry of a timebase-equivalent announce waits.
pub(crate) fn deferral() -> Duration {
    Duration::from_secs_f64(TIMEBASE_DEFERRAL_SECS)
}

/// [`rns_core::announce::timebase::AnnounceTimebases`] behind a lock.
#[derive(Debug, Default, Clone)]
pub(crate) struct AnnounceTimebases {
    inner: Arc<Mutex<rns_core::announce::timebase::AnnounceTimebases>>,
}

impl AnnounceTimebases {
    /// Record the emission second of an announce built for `dest_hash`.
    pub(crate) fn record(&self, dest_hash: [u8; 16], timebase: u64) {
        crate::sync::lock_or_recover(&self.inner, "announce timebases").record(dest_hash, timebase);
    }

    /// The timebase gate for an emission that is not a path response.
    pub(crate) fn admit(&self, dest_hash: &[u8; 16], now_secs: u64) -> Admission {
        crate::sync::lock_or_recover(&self.inner, "announce timebases").admit(dest_hash, now_secs)
    }

    /// Release the deferral of `dest_hash` once its retry has run.
    pub(crate) fn finish_deferral(&self, dest_hash: &[u8; 16]) {
        crate::sync::lock_or_recover(&self.inner, "announce timebases").finish_deferral(dest_hash);
    }

    /// The recorded timebase of `dest_hash`, 0 when none was built.
    #[cfg(test)]
    pub(crate) fn timebase(&self, dest_hash: &[u8; 16]) -> u64 {
        crate::sync::lock_or_recover(&self.inner, "announce timebases").timebase(dest_hash)
    }
}

/// `int(time.time())`: the current emission second.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Log the drop of a timebase-equivalent emission, as upstream does.
pub(crate) fn log_dropped(dest_hash: &[u8; 16]) {
    log::warn!(
        "Timebase-equivalent announce emission with already deferred announce attempted on {:02x?}, dropping",
        &dest_hash[..4]
    );
}

/// Log the deferral of a timebase-equivalent emission, as upstream does.
pub(crate) fn log_deferred(dest_hash: &[u8; 16]) {
    log::debug!(
        "Timebase-equivalent announce emission attempted on {:02x?}, deferring",
        &dest_hash[..4]
    );
}

/// Run `retry` on its own thread after the deferral, as upstream's daemon
/// deferral job does. When the thread cannot be started the retry is lost,
/// and `on_spawn_failure` runs instead so the deferral is released.
pub(crate) fn spawn_deferral(
    retry: impl FnOnce() + Send + 'static,
    on_spawn_failure: impl FnOnce(),
) {
    let spawned = std::thread::Builder::new()
        .name("announce-deferral".into())
        .spawn(move || {
            std::thread::sleep(deferral());
            retry();
        });
    if let Err(error) = spawned {
        log::error!("Error while processing timebase-deferred announce: {error}");
        on_spawn_failure();
    }
}
