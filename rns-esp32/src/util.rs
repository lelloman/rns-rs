//! Common utility functions.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locking a mutex whatever a thread that panicked holding it left: the
/// data it guards (counters, radio state) stays usable.
pub trait LockExt<T> {
    /// The guard of `self`, recovered from poisoning.
    fn locked(&self) -> MutexGuard<'_, T>;
}

impl<T> LockExt<T> for Mutex<T> {
    fn locked(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Format bytes as a lowercase hex string.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Milliseconds to FreeRTOS ticks at `tick_hz`.
///
/// A non-zero timeout shorter than one tick waits one tick. A zero timeout
/// stays zero so a poll can return immediately.
///
/// The V3 firmware never calls this; the USB Serial/JTAG transport does.
#[cfg_attr(
    not(any(feature = "board-v4-gc1109", feature = "board-v4-kct8103l")),
    allow(
        dead_code,
        reason = "the V4 USB Serial/JTAG transport is what calls this"
    )
)]
pub fn ms_to_ticks(timeout_ms: u32, tick_hz: u32) -> u32 {
    let ticks = timeout_ms.saturating_mul(tick_hz) / 1_000;
    if timeout_ms > 0 && ticks == 0 {
        1
    } else {
        ticks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_timeout_does_not_wait() {
        assert_eq!(ms_to_ticks(0, 100), 0);
    }

    #[test]
    fn short_timeout_waits_one_tick() {
        assert_eq!(ms_to_ticks(1, 100), 1);
        assert_eq!(ms_to_ticks(9, 100), 1);
    }

    #[test]
    fn whole_ticks_follow_the_tick_rate() {
        assert_eq!(ms_to_ticks(10, 100), 1);
        assert_eq!(ms_to_ticks(1_000, 100), 100);
    }

    #[test]
    fn huge_timeout_does_not_overflow() {
        assert_eq!(ms_to_ticks(u32::MAX, 100), u32::MAX / 1_000);
    }
}
