//! Upstream's `panic_on_interface_error`: with it set, an interface error
//! that upstream calls unrecoverable ends the process with status 255
//! (`RNS.panic()`, `os._exit(255)`), so a supervisor can start the node
//! again instead of it running on without the interface.
//!
//! The switch is process-wide, as upstream's `Reticulum` class attribute
//! is. Each interface calls [`unrecoverable`] where upstream checks it:
//!
//! - Serial, KISS, AX.25 KISS, RNode (every transport, also multi) and
//!   Pipe: the port, device or pipe fails while it is read, or a write the
//!   reader makes itself (KISS flow control and beacons) fails. A
//!   subprocess that ends is not an error.
//! - TCP client, Backbone client and outbound I2P peers: a send fails, or
//!   reconnecting gives up after `max_reconnect_tries`. Connections a
//!   server accepted never count.
//! - Local interfaces, on either side of a shared instance: a send fails
//!   or a read fails with an error. A connection closed in order does not
//!   count.
//!
//! None of these counts once the interface is being stopped. An interface
//! that cannot be created stops the node from starting whatever the switch
//! says ([`InterfaceStartFailed`]), as upstream panics then too.

use std::sync::atomic::{AtomicBool, Ordering};

static PANIC_ON_INTERFACE_ERROR: AtomicBool = AtomicBool::new(false);

/// Turn upstream's `panic_on_interface_error` on or off for this process.
pub fn set_panic_on_interface_error(enabled: bool) {
    PANIC_ON_INTERFACE_ERROR.store(enabled, Ordering::Relaxed);
}

/// Whether `panic_on_interface_error` is on for this process.
pub fn panic_on_interface_error() -> bool {
    PANIC_ON_INTERFACE_ERROR.load(Ordering::Relaxed)
}

/// The interface `name` hit an error upstream calls unrecoverable: with
/// `panic_on_interface_error` set, log it and end the process with status
/// 255, as upstream does. Otherwise return, and the caller goes on as it
/// would (reconnecting, or taking the interface down).
pub(crate) fn unrecoverable(name: &str) {
    if !panic_on_interface_error() {
        return;
    }
    log::error!(
        "The interface {name} experienced an unrecoverable error and panic_on_interface_error is set, exiting now"
    );
    exit(name);
}

/// The error a node fails to start with when an interface cannot be
/// created, where upstream ends the process with status 255. A daemon can
/// find it with [`InterfaceStartFailed::is`] and exit with that status.
#[derive(Debug)]
pub struct InterfaceStartFailed {
    /// The interface's configured name.
    pub name: String,
    /// Why it could not be created.
    pub source: std::io::Error,
}

impl InterfaceStartFailed {
    /// The process status upstream ends with, `RNS.panic()`'s.
    pub const EXIT_STATUS: u8 = 255;

    pub(crate) fn error(name: &str, source: std::io::Error) -> std::io::Error {
        let kind = source.kind();
        std::io::Error::new(
            kind,
            InterfaceStartFailed {
                name: name.to_owned(),
                source,
            },
        )
    }

    /// Whether `error` is an interface that could not be created.
    pub fn is(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.is::<InterfaceStartFailed>())
    }
}

impl std::fmt::Display for InterfaceStartFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "interface \"{}\" could not be created: {}",
            self.name, self.source
        )
    }
}

impl std::error::Error for InterfaceStartFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(not(test))]
fn exit(_name: &str) {
    log::logger().flush();
    std::process::exit(255);
}

#[cfg(test)]
static EXITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// In tests the process does not end: the exit is recorded for the name.
#[cfg(test)]
fn exit(name: &str) {
    EXITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(name.to_owned());
}

/// How often an interface named `name` would have ended the process. Tests
/// that turn the switch on leave it on, so each uses names of its own.
#[cfg(test)]
pub(crate) fn exits_for(name: &str) -> usize {
    EXITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|exit| *exit == name)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unrecoverable_error_exits_with_the_switch_on() {
        let name = "unrecoverable-test";
        set_panic_on_interface_error(true);
        unrecoverable(name);
        assert_eq!(exits_for(name), 1);
    }
}
