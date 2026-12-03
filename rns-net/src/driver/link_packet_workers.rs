//! Per-link packet delivery threads, as Python's `Link` runs its packet
//! callback since 1.6.2 (`b2c2f590`).
//!
//! An application that hands the driver a [`LinkPacketHandler`] for a link
//! gets that link's data packets on a thread of the link's own, started
//! with its first packet. The driver queues each packet and moves on, so a
//! slow handler holds up neither the driver nor other links. A link queues
//! at most [`LINK_PACKET_MAX_PENDING`] packets; past that the oldest is
//! dropped and counted in the link's `inbound_dropped`. The thread takes
//! the whole queue at a time and delivers it in arrival order. When the
//! link closes, the thread delivers what is still queued and ends.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::common::callbacks::LinkPacketHandler;

/// The most packets a link queues for its handler, as Python's
/// `Link.PACKET_MAX_PENDING`.
pub(crate) const LINK_PACKET_MAX_PENDING: usize = 2048;

#[derive(Default)]
struct Pending {
    packets: VecDeque<(u8, Vec<u8>)>,
    closed: bool,
    dropped: u64,
}

struct Shared {
    pending: Mutex<Pending>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// How a link's data packets reach the application.
enum Delivery {
    /// The application gave no handler: `Callbacks::on_link_data`, on the
    /// driver thread.
    Callbacks,
    /// The handler's own thread, through the queue.
    Worker(Arc<Shared>),
}

/// What the driver does with one data packet.
pub(crate) enum Route {
    /// Call `Callbacks::on_link_data` with it.
    Callbacks(u8, Vec<u8>),
    /// It was queued for the link's thread.
    Queued,
}

/// The driver's per-link packet delivery.
#[derive(Default)]
pub(crate) struct LinkPacketWorkers {
    links: HashMap<[u8; 16], Delivery>,
}

impl LinkPacketWorkers {
    /// Route a data packet received on `link_id`. The first packet of a
    /// link asks `handler_for` for the link's handler; with one, it starts
    /// the link's thread.
    pub(crate) fn route(
        &mut self,
        link_id: [u8; 16],
        context: u8,
        data: Vec<u8>,
        handler_for: impl FnOnce() -> Option<Box<dyn LinkPacketHandler>>,
    ) -> Route {
        let delivery = self
            .links
            .entry(link_id)
            .or_insert_with(|| match handler_for() {
                Some(handler) => Delivery::Worker(spawn(link_id, handler)),
                None => Delivery::Callbacks,
            });
        match delivery {
            Delivery::Callbacks => Route::Callbacks(context, data),
            Delivery::Worker(shared) => {
                let mut pending = shared.lock();
                if pending.closed {
                    // The link's thread could not start.
                    pending.dropped += 1;
                    return Route::Queued;
                }
                if pending.packets.len() >= LINK_PACKET_MAX_PENDING {
                    pending.packets.pop_front();
                    pending.dropped += 1;
                    log::debug!(
                        "Link packet handler not consuming packets fast enough, dropped inbound packet on link {:02x?}",
                        &link_id[..4]
                    );
                }
                pending.packets.push_back((context, data));
                drop(pending);
                shared.wake.notify_one();
                Route::Queued
            }
        }
    }

    /// Packets dropped on `link_id` because its handler fell behind.
    pub(crate) fn inbound_dropped(&self, link_id: &[u8; 16]) -> u64 {
        match self.links.get(link_id) {
            Some(Delivery::Worker(shared)) => shared.lock().dropped,
            _ => 0,
        }
    }

    /// The link closed: its thread delivers what is queued and ends.
    pub(crate) fn link_closed(&mut self, link_id: &[u8; 16]) {
        if let Some(Delivery::Worker(shared)) = self.links.remove(link_id) {
            close(&shared);
        }
    }
}

impl Drop for LinkPacketWorkers {
    fn drop(&mut self) {
        for (_, delivery) in self.links.drain() {
            if let Delivery::Worker(shared) = delivery {
                close(&shared);
            }
        }
    }
}

fn close(shared: &Shared) {
    shared.lock().closed = true;
    shared.wake.notify_one();
}

fn spawn(link_id: [u8; 16], mut handler: Box<dyn LinkPacketHandler>) -> Arc<Shared> {
    let shared = Arc::new(Shared {
        pending: Mutex::new(Pending::default()),
        wake: Condvar::new(),
    });
    let worker = Arc::clone(&shared);
    let name = format!(
        "rns-link-{:02x}{:02x}{:02x}{:02x}",
        link_id[0], link_id[1], link_id[2], link_id[3]
    );
    let spawned = thread::Builder::new().name(name).spawn(move || loop {
        let (batch, closed) = {
            let mut pending = worker.lock();
            while pending.packets.is_empty() && !pending.closed {
                pending = worker
                    .wake
                    .wait(pending)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            (std::mem::take(&mut pending.packets), pending.closed)
        };
        for (context, data) in batch {
            let delivered = catch_unwind(AssertUnwindSafe(|| handler.on_packet(context, data)));
            if delivered.is_err() {
                log::error!(
                    "Link packet handler panicked on link {:02x?}",
                    &link_id[..4]
                );
            }
        }
        if closed {
            break;
        }
    });
    if let Err(e) = spawned {
        // Without a thread nothing drains the queue: mark it closed, and
        // the link's packets are only counted as dropped.
        log::error!(
            "Could not start the packet thread of link {:02x?}: {}",
            &link_id[..4],
            e
        );
        shared.lock().closed = true;
    }
    shared
}
