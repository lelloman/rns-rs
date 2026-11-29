//! Socket writer driven by the driver thread.
//!
//! Replaces the async writer thread for stream sockets. Frames are encoded
//! straight into one byte buffer; the driver writes it to the socket with
//! nonblocking sends once per pass, before it waits for more input
//! ([`Writer::flush_pending`]), or as soon as a batch's worth is buffered,
//! so a burst leaves in few large writes. An interface configured with
//! `flush_after_us` also writes once its oldest buffered byte has waited that
//! long, so a peer is not kept idle while the driver works through a long
//! pass. Bytes the socket cannot take yet stay buffered; the writer then
//! registers writable interest on the driver's poller and finishes when the
//! driver reports the socket writable.

#![allow(
    unsafe_code,
    reason = "descriptors registered with the poller and OS calls through libc"
)]

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rns_core::transport::types::InterfaceId;

use super::transmit_buffer::{EgressController, EGRESS_DEAD_TIME, EGRESS_HIGH_WATERMARK};
use super::{AsyncWriterMetrics, EgressControl, Writer, ASYNC_WRITER_BACKPRESSURE_WAIT};
use crate::event::EventSender;
use crate::link_send::{Completion, LinkSendError};

/// Buffered bytes at which a writer writes at once instead of waiting for
/// the driver's end-of-pass flush.
const EAGER_WRITE_BYTES: usize = crate::hdlc::WRITE_BATCH_BYTES;

/// Bytes buffered per writer before new frames must wait for the socket.
/// A frame is always admitted into an empty buffer, whatever its size.
pub(crate) const LOOP_WRITER_BUFFER_LIMIT: usize = 1024 * 1024;

/// [`LOOP_WRITER_BUFFER_LIMIT`] for a device such as a serial port, which
/// may drain at a few hundred bytes a second: about what the threaded
/// writer's queue of [`super::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY`] frames
/// holds, so frames do not wait minutes behind a backlog.
const DEVICE_BUFFER_LIMIT: usize = 128 * 1024;

/// Poller key for a writer's writable interest. Keys of even value are left
/// for read interest on the same interface.
pub(crate) fn write_key(id: InterfaceId) -> usize {
    ((id.0 as usize) << 1) | 1
}

/// Poller key for read interest on an interface's socket (or, for a
/// listening interface, its listener).
pub(crate) fn read_key(id: InterfaceId) -> usize {
    (id.0 as usize) << 1
}

/// The interface a poller key belongs to, and whether it is a write key.
pub(crate) fn key_target(key: usize) -> (InterfaceId, bool) {
    (InterfaceId((key >> 1) as u64), key & 1 == 1)
}

/// Egress rules a writer asks the driver to apply instead of its default
/// backpressure (see [`Writer::loop_egress`]). Frames are admitted up to a
/// byte budget and dropped, not waited for, beyond it or while the peer is
/// judged stalled, so one slow peer never holds up the driver. Only the
/// built-in interfaces make one.
pub struct LoopEgress {
    control: EgressControl,
    stall: Option<StallWatch>,
}

/// Disconnects a peer that stops reading.
struct StallWatch {
    controller: EgressController,
    started: Instant,
    /// When buffered bytes last stopped draining.
    stall_started: Option<Instant>,
    /// How long bytes may stay unwritten; `None` means [`EGRESS_DEAD_TIME`].
    timeout: Box<dyn Fn() -> Option<Duration> + Send>,
    /// Set when the peer is dropped for a write stall.
    flag: Arc<AtomicBool>,
}

impl LoopEgress {
    /// Admit frames within `control`'s budget, recording what is dropped.
    #[cfg(feature = "iface-backbone")]
    pub(crate) fn budget(control: EgressControl) -> Self {
        Self {
            control,
            stall: None,
        }
    }

    /// Also judge the peer stalled when it drains too slowly, and drop the
    /// connection, setting `flag`, when the peer makes no progress for
    /// `timeout` ([`EGRESS_DEAD_TIME`], upstream's 12 s, when it is `None`).
    #[cfg(feature = "iface-backbone")]
    pub(crate) fn with_stall_watch(
        mut self,
        timeout: impl Fn() -> Option<Duration> + Send + 'static,
        flag: Arc<AtomicBool>,
    ) -> Self {
        self.stall = Some(StallWatch {
            controller: EgressController::default(),
            started: Instant::now(),
            stall_started: None,
            timeout: Box::new(timeout),
            flag,
        });
        self
    }
}

pub(crate) struct LoopWriter {
    /// Owns the socket (and anything else the concrete writer holds).
    inner: Box<dyn Writer>,
    fd: RawFd,
    /// Whether `fd` is a socket; otherwise a non-blocking device.
    socket: bool,
    out: Vec<u8>,
    /// Bytes of `out` already written to the socket.
    head: usize,
    /// Total bytes ever appended and written; offsets below are in this space.
    appended: u64,
    sent: u64,
    /// End offset of each frame still (partly) buffered.
    frame_ends: VecDeque<u64>,
    /// Confirmed sends, completed once their last byte is written.
    completions: VecDeque<(u64, Completion)>,
    metrics: AsyncWriterMetrics,
    poller: Arc<crate::poll::Poller>,
    key: usize,
    registered: bool,
    want_writable: bool,
    /// Set after a backpressure wait times out; cleared on the next
    /// admission. Mirrors the async writer's stalled-peer behaviour.
    skip_wait: bool,
    failed: bool,
    /// The interface-down report did not fit in the driver's control queue
    /// and is retried on later flushes until it is accepted.
    down_report_pending: bool,
    interface_id: InterfaceId,
    interface_name: String,
    event_tx: EventSender,
    egress: Option<LoopEgress>,
    /// Write buffered bytes once the oldest has waited this long, instead
    /// of only at the end of the driver's pass.
    flush_after: Option<Duration>,
    /// When the buffer last went from empty to holding bytes; kept only
    /// with `flush_after`.
    pending_since: Option<Instant>,
}

pub(crate) fn wrap(
    mut inner: Box<dyn Writer>,
    fd: RawFd,
    interface_id: InterfaceId,
    interface_name: &str,
    event_tx: EventSender,
) -> (Box<dyn Writer>, AsyncWriterMetrics) {
    let egress = inner.loop_egress();
    let flush_after = inner.loop_flush_after();
    let metrics = AsyncWriterMetrics {
        queued_frames: Arc::default(),
        worker_alive: Arc::new(AtomicBool::new(true)),
        egress_control: egress.as_ref().map(|egress| egress.control.clone()),
        space: Arc::default(),
        space_waiters: Arc::default(),
    };
    // A writer for a device rather than a socket (a serial port) writes
    // with `write`, on a descriptor made non-blocking here.
    let socket = super::stream_read::is_socket(fd);
    if !socket {
        if let Err(error) = super::stream_read::set_nonblocking(fd) {
            log::warn!(
                "[{}:{}] cannot make the device non-blocking: {}",
                interface_name,
                interface_id.0,
                error
            );
        }
    }
    let poller = Arc::clone(event_tx.poller());
    let key = write_key(interface_id);
    // SAFETY: `fd` is owned by `inner`, which outlives the registration:
    // `Drop` deletes it before the fields (and the socket) are dropped.
    let registered = match unsafe { poller.add(fd, crate::poll::Event::none(key)) } {
        Ok(()) => true,
        Err(error) => {
            log::warn!(
                "[{}:{}] cannot register writer with the driver poller: {}",
                interface_name,
                interface_id.0,
                error
            );
            false
        }
    };
    let writer = LoopWriter {
        inner,
        fd,
        socket,
        out: Vec::new(),
        head: 0,
        appended: 0,
        sent: 0,
        frame_ends: VecDeque::new(),
        completions: VecDeque::new(),
        metrics: metrics.clone(),
        poller,
        key,
        registered,
        want_writable: false,
        skip_wait: false,
        failed: false,
        down_report_pending: false,
        interface_id,
        interface_name: interface_name.to_string(),
        event_tx,
        egress,
        flush_after,
        pending_since: None,
    };
    (Box::new(writer), metrics)
}

impl LoopWriter {
    fn buffered(&self) -> usize {
        (self.appended - self.sent) as usize
    }

    fn offline() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "interface writer is offline")
    }

    /// Whether a frame of `bytes` encoded bytes fits now.
    fn fits(&self, bytes: usize) -> bool {
        let limit = if self.egress.is_some() {
            EGRESS_HIGH_WATERMARK
        } else if self.socket {
            LOOP_WRITER_BUFFER_LIMIT
        } else {
            DEVICE_BUFFER_LIMIT
        };
        self.buffered() == 0 || self.buffered() + bytes <= limit
    }

    /// Whether `data` fits now as a frame. Escaping at most doubles a
    /// payload, so its exact encoded size, which takes a scan of the
    /// payload, is computed (once, into `exact`) only when that bound does
    /// not fit.
    fn frame_fits(&self, data: &[u8], exact: &mut Option<usize>) -> bool {
        self.fits(data.len().saturating_mul(2).saturating_add(2))
            || self.fits(*exact.get_or_insert_with(|| crate::hdlc::framed_len(data)))
    }

    fn append(&mut self, data: &[u8]) {
        if self.head == self.out.len() {
            self.out.clear();
            self.head = 0;
        }
        if self.buffered() == 0 {
            if self.flush_after.is_some() {
                self.pending_since = Some(Instant::now());
            }
            self.resume_stall_watch();
        }
        let before = self.out.len();
        crate::hdlc::append_frame(data, &mut self.out);
        self.appended += (self.out.len() - before) as u64;
        self.frame_ends.push_back(self.appended);
        self.metrics.queued_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Admit an unconfirmed frame. Like the async writer, a full buffer
    /// makes the caller wait up to [`ASYNC_WRITER_BACKPRESSURE_WAIT`] for
    /// the socket to drain, and a peer that stayed full for a whole wait is
    /// refused at once until a frame fits again.
    fn admit_unconfirmed(&mut self, data: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(Self::offline());
        }
        let mut exact = None;
        if !self.frame_fits(data, &mut exact) {
            self.drain();
            if self.failed {
                return Err(Self::offline());
            }
        }
        if let Some(egress) = &self.egress {
            if egress.control.stalled() || !self.frame_fits(data, &mut exact) {
                let bytes = *exact.get_or_insert_with(|| crate::hdlc::framed_len(data));
                egress.control.record_drop(bytes);
                log::debug!(
                    "[{}:{}] egress control dropped outbound frame of {} bytes",
                    self.interface_name,
                    self.interface_id.0,
                    bytes
                );
            } else {
                self.append(data);
            }
            return Ok(());
        }
        if !self.frame_fits(data, &mut exact)
            && (self.skip_wait
                || !self
                    .wait_for_space(*exact.get_or_insert_with(|| crate::hdlc::framed_len(data))))
        {
            self.skip_wait = true;
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "interface writer buffer is full",
            ));
        }
        self.skip_wait = false;
        self.append(data);
        Ok(())
    }

    fn wait_for_space(&mut self, bytes: usize) -> bool {
        let deadline = Instant::now() + ASYNC_WRITER_BACKPRESSURE_WAIT;
        while !self.fits(bytes) {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let timeout = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
            // SAFETY: one valid pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&mut pfd, 1, timeout) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    self.fail(error);
                    return false;
                }
            }
            self.drain();
            if self.failed {
                return false;
            }
        }
        true
    }

    /// Write as much as the socket takes without blocking, complete what was
    /// written, and keep writable interest exactly while bytes remain.
    fn drain(&mut self) {
        let sent_before = self.sent;
        while !self.failed && self.head < self.out.len() {
            let pending = self.out.get(self.head..).unwrap_or_default();
            // SAFETY: `pending` is a valid initialized slice; MSG_DONTWAIT
            // makes this call nonblocking without changing the socket's mode,
            // which a reader on a duplicate of the descriptor may rely on. A
            // device was made non-blocking in `wrap`.
            let written = unsafe {
                if self.socket {
                    libc::send(
                        self.fd,
                        pending.as_ptr().cast(),
                        pending.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    )
                } else {
                    libc::write(self.fd, pending.as_ptr().cast(), pending.len())
                }
            };
            if written < 0 {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => break,
                    _ => {
                        self.fail(error);
                        return;
                    }
                }
            }
            if written == 0 {
                break;
            }
            self.head += written as usize;
            self.sent += written as u64;
        }
        self.complete_written();
        if self.head == self.out.len() {
            self.out.clear();
            self.head = 0;
            if self.out.capacity() > 2 * LOOP_WRITER_BUFFER_LIMIT {
                self.out.shrink_to(LOOP_WRITER_BUFFER_LIMIT);
            }
        } else if self.head >= self.out.len() / 2 {
            self.out.drain(..self.head);
            self.head = 0;
        }
        self.set_writable_interest(self.buffered() > 0);
        if self.egress.is_some() {
            self.watch_stall(self.sent > sent_before);
        }
    }

    /// The writer was idle, and so not evaluated (see `flush_pending`), and
    /// bytes are buffered again: start the stall watch from now, as the idle
    /// evaluations would have kept it.
    fn resume_stall_watch(&mut self) {
        let sent = self.sent as usize;
        let Some(egress) = &mut self.egress else {
            return;
        };
        let Some(watch) = &mut egress.stall else {
            return;
        };
        watch.stall_started = None;
        watch
            .controller
            .resume_after_idle(watch.started.elapsed(), sent);
        egress.control.set_stalled(false);
    }

    /// Re-judge a stall-watched peer after a write attempt, and drop it once
    /// it stayed unwritable too long.
    fn watch_stall(&mut self, progressed: bool) {
        let buffered = self.buffered();
        let sent = self.sent as usize;
        let Some(egress) = &mut self.egress else {
            return;
        };
        let Some(watch) = &mut egress.stall else {
            return;
        };
        if self.failed {
            return;
        }
        if progressed || buffered == 0 {
            watch.stall_started = None;
        }
        let timeout = (watch.timeout)().unwrap_or(EGRESS_DEAD_TIME);
        let dead = watch.controller.evaluate_with(
            watch.started.elapsed(),
            buffered,
            buffered,
            sent,
            timeout,
        );
        egress.control.set_stalled(watch.controller.stalled());
        let exceeded = if dead {
            Some(timeout)
        } else if buffered == 0 {
            None
        } else {
            let now = Instant::now();
            let started = *watch.stall_started.get_or_insert(now);
            (now.duration_since(started) >= timeout).then_some(timeout)
        };
        let Some(timeout) = exceeded else {
            return;
        };
        log::warn!(
            "[{}] backbone client {} disconnected due to write stall timeout ({:?})",
            self.interface_name,
            self.interface_id.0,
            timeout
        );
        watch.flag.store(true, Ordering::Relaxed);
        self.fail(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("backbone writer stalled for {:?}", timeout),
        ));
    }

    fn complete_written(&mut self) {
        let mut done = 0;
        while self.frame_ends.front().is_some_and(|end| *end <= self.sent) {
            self.frame_ends.pop_front();
            done += 1;
        }
        if done > 0 {
            self.metrics
                .queued_frames
                .fetch_sub(done, Ordering::Relaxed);
        }
        while self
            .completions
            .front()
            .is_some_and(|(end, _)| *end <= self.sent)
        {
            if let Some((_, completion)) = self.completions.pop_front() {
                completion.finish(Ok(()));
            }
        }
    }

    /// Interest is one-shot: a delivered writable event disarms it, so
    /// wanting it re-arms on every call, and only disarming is skipped when
    /// already disarmed.
    fn set_writable_interest(&mut self, want: bool) {
        if !self.registered || (!want && !self.want_writable) {
            return;
        }
        let interest = if want {
            crate::poll::Event::writable(self.key)
        } else {
            crate::poll::Event::none(self.key)
        };
        // SAFETY: the descriptor stays open while registered (see `wrap`).
        let source = unsafe { BorrowedFd::borrow_raw(self.fd) };
        match self.poller.modify(source, interest) {
            Ok(()) => self.want_writable = want,
            Err(error) => log::warn!(
                "[{}:{}] cannot update writer poll interest: {}",
                self.interface_name,
                self.interface_id.0,
                error
            ),
        }
    }

    /// The socket failed: report the interface down once, as the async
    /// writer does, and fail every pending confirmed send.
    fn fail(&mut self, error: io::Error) {
        if self.failed {
            return;
        }
        self.failed = true;
        self.metrics.worker_alive.store(false, Ordering::Relaxed);
        log::warn!(
            "[{}:{}] interface writer stopping after send failure: {}",
            self.interface_name,
            self.interface_id.0,
            error
        );
        for (_, completion) in self.completions.drain(..) {
            completion.finish(Err(LinkSendError::WriteFailed(error.to_string())));
        }
        self.metrics.queued_frames.store(0, Ordering::Relaxed);
        self.frame_ends.clear();
        self.out.clear();
        self.head = 0;
        self.sent = self.appended;
        self.set_writable_interest(false);
        if let Some(name) = self.inner.unrecoverable_send_failure() {
            super::unrecoverable(name);
        }
        self.inner.shutdown();
        self.report_down(true);
    }

    /// Queue the interface-down report. The driver is the queue's consumer,
    /// so it must never block on it: a report that does not fit stays owed
    /// and [`Writer::flush_pending`] retries it on later passes.
    fn report_down(&mut self, first: bool) {
        let event = crate::event::Event::InterfaceDown(self.interface_id);
        match self.event_tx.try_send(event) {
            Ok(()) => self.down_report_pending = false,
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.down_report_pending = true;
                if first {
                    log::warn!(
                        "[{}:{}] could not queue interface down yet, the driver queue is full; \
                         retrying on later passes",
                        self.interface_name,
                        self.interface_id.0
                    );
                } else {
                    log::debug!(
                        "[{}:{}] interface down still waiting for room in the driver queue",
                        self.interface_name,
                        self.interface_id.0
                    );
                }
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                self.down_report_pending = false;
                log::warn!(
                    "[{}:{}] could not queue interface down: the driver queue is gone",
                    self.interface_name,
                    self.interface_id.0
                );
            }
        }
    }
}

impl LoopWriter {
    /// Write now when a batch's worth is buffered, or when buffered bytes
    /// have waited past `flush_after` and the socket is not known full.
    fn drain_if_due(&mut self) {
        if self.buffered() >= EAGER_WRITE_BYTES {
            self.drain();
            return;
        }
        if let (Some(after), Some(since)) = (self.flush_after, self.pending_since) {
            if !self.want_writable && self.buffered() > 0 && since.elapsed() >= after {
                self.drain();
            }
        }
    }
}

impl Writer for LoopWriter {
    fn send_frame(&mut self, data: &[u8]) -> io::Result<()> {
        self.admit_unconfirmed(data)?;
        self.drain_if_due();
        Ok(())
    }

    fn send_frame_deferred(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(data)
    }

    fn tick(&mut self) {
        if !self.failed
            && self
                .egress
                .as_ref()
                .is_some_and(|egress| egress.stall.is_some())
        {
            self.drain();
        }
    }

    fn flush_pending(&mut self) {
        if self.failed {
            if self.down_report_pending {
                self.report_down(false);
            }
            return;
        }
        // The driver flushes every writer after each pass. An idle one has
        // nothing to write and nothing for its stall watch to judge, and a
        // busy transport node with dozens of peers spent most of its driver
        // time reading the clock for them; `append` restarts the watch.
        if self.buffered() == 0 && !self.want_writable {
            return;
        }
        self.drain();
    }

    fn send_frames(&mut self, frames: &[crate::interface::FrameBytes]) -> io::Result<()> {
        for frame in frames {
            self.admit_unconfirmed(frame)?;
        }
        self.drain_if_due();
        Ok(())
    }

    fn enqueue_confirmed(
        &mut self,
        data: &[u8],
        completion: &mut Option<Completion>,
    ) -> io::Result<()> {
        if self.failed {
            return Err(Self::offline());
        }
        let mut exact = None;
        if !self.frame_fits(data, &mut exact) {
            self.drain();
            if self.failed {
                return Err(Self::offline());
            }
            if !self.frame_fits(data, &mut exact) {
                // Confirmed senders retry through the completion machinery.
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "interface writer buffer is full",
                ));
            }
        }
        self.append(data);
        if let Some(completion) = completion.take() {
            self.completions.push_back((self.appended, completion));
        }
        self.drain_if_due();
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain();
        if self.failed {
            Err(Self::offline())
        } else if self.buffered() > 0 {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "interface writer still has buffered bytes",
            ))
        } else {
            Ok(())
        }
    }

    fn shutdown(&mut self) {
        self.inner.shutdown();
    }
}

impl Drop for LoopWriter {
    fn drop(&mut self) {
        if self.registered {
            // SAFETY: `inner` still owns the open descriptor here.
            let source = unsafe { BorrowedFd::borrow_raw(self.fd) };
            let _ = self.poller.delete(source);
        }
        for (_, completion) in self.completions.drain(..) {
            completion.finish(Err(LinkSendError::WriteFailed(
                "interface writer dropped".into(),
            )));
        }
        self.metrics.worker_alive.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link_send::SendPool;
    use futures::FutureExt;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    struct Socket(TcpStream);

    impl Writer for Socket {
        fn send_frame(&mut self, _data: &[u8]) -> io::Result<()> {
            unreachable!("the loop writer writes the descriptor itself")
        }

        fn shutdown(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    struct Fixture {
        writer: Box<dyn Writer>,
        metrics: AsyncWriterMetrics,
        peer: TcpStream,
        rx: crate::event::EventReceiver,
        poller: Arc<crate::poll::Poller>,
    }

    fn fixture(send_buffer: Option<usize>) -> Fixture {
        fixture_on(send_buffer, crate::event::channel())
    }

    fn fixture_on(
        send_buffer: Option<usize>,
        (tx, rx): (crate::event::EventSender, crate::event::EventReceiver),
    ) -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        // A small send buffer makes the writer keep bytes itself; a tiny
        // receive window would only slow TCP down to delayed-ACK pace.
        if let Some(size) = send_buffer {
            socket2::SockRef::from(&stream)
                .set_send_buffer_size(size)
                .unwrap();
            socket2::SockRef::from(&peer)
                .set_recv_buffer_size(64 * 1024)
                .unwrap();
        }
        let fd = stream.as_raw_fd();
        let poller = Arc::clone(tx.poller());
        let (writer, metrics) = wrap(Box::new(Socket(stream)), fd, InterfaceId(7), "test", tx);
        Fixture {
            writer,
            metrics,
            peer,
            rx,
            poller,
        }
    }

    fn read_exact(peer: &mut TcpStream, len: usize) -> Vec<u8> {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = vec![0; len];
        peer.read_exact(&mut out).unwrap();
        out
    }

    fn nothing_readable(peer: &mut TcpStream) -> bool {
        peer.set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        let mut byte = [0u8; 1];
        matches!(peer.read(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    }

    /// Owns the socket so it stays open; the loop writer writes its
    /// descriptor directly.
    struct TimedSocket {
        _stream: TcpStream,
        after: Duration,
    }

    impl Writer for TimedSocket {
        fn send_frame(&mut self, _data: &[u8]) -> io::Result<()> {
            unreachable!("the loop writer writes the descriptor itself")
        }

        fn loop_flush_after(&self) -> Option<Duration> {
            Some(self.after)
        }
    }

    #[test]
    fn frames_that_waited_past_flush_after_leave_with_the_next_send() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let fd = stream.as_raw_fd();
        let (tx, _rx) = crate::event::channel();
        let after = Duration::from_millis(50);
        let (mut writer, _) = wrap(
            Box::new(TimedSocket {
                _stream: stream,
                after,
            }),
            fd,
            InterfaceId(7),
            "t",
            tx,
        );

        writer.send_frame(&[1]).unwrap();
        writer.send_frame(&[2]).unwrap();
        assert!(
            nothing_readable(&mut peer),
            "young frames wait for the pass"
        );
        std::thread::sleep(after);
        writer.send_frame(&[3]).unwrap();
        let mut expected = crate::hdlc::frame(&[1]);
        expected.extend(crate::hdlc::frame(&[2]));
        expected.extend(crate::hdlc::frame(&[3]));
        assert_eq!(read_exact(&mut peer, expected.len()), expected);

        // The buffer emptied, so the next frame's wait starts afresh.
        writer.send_frame(&[4]).unwrap();
        assert!(nothing_readable(&mut peer));
        writer.flush_pending();
        let expected = crate::hdlc::frame(&[4]);
        assert_eq!(read_exact(&mut peer, expected.len()), expected);
    }

    #[test]
    fn keys_round_trip_and_separate_directions() {
        let id = InterfaceId(41);
        assert_eq!(key_target(write_key(id)), (id, true));
        assert_eq!(key_target(read_key(id)), (id, false));
        assert_eq!(read_key(id) + 1, write_key(id));
    }

    #[test]
    fn sends_are_buffered_until_the_driver_flushes() {
        let mut f = fixture(None);
        f.writer.send_frame(&[1, 0x7E, 2]).unwrap();
        f.writer
            .send_frames(&[
                crate::interface::FrameBytes::Owned(vec![3]),
                crate::interface::FrameBytes::Owned(vec![0x7D]),
            ])
            .unwrap();
        assert!(nothing_readable(&mut f.peer));
        assert_eq!(f.metrics.queued_frames(), 3);
        f.writer.flush_pending();
        let mut expected = crate::hdlc::frame(&[1, 0x7E, 2]);
        expected.extend(crate::hdlc::frame(&[3]));
        expected.extend(crate::hdlc::frame(&[0x7D]));
        assert_eq!(read_exact(&mut f.peer, expected.len()), expected);
        assert_eq!(f.metrics.queued_frames(), 0);
    }

    #[test]
    fn a_pass_of_deferred_sends_leaves_together() {
        let mut f = fixture(None);
        for byte in 0..50u8 {
            f.writer.send_frame_deferred(&[byte; 40]).unwrap();
        }
        // wake() only matters to worker threads; the loop writer waits for
        // the driver's flush.
        f.writer.wake();
        assert!(nothing_readable(&mut f.peer));
        assert_eq!(f.metrics.queued_frames(), 50);
        f.writer.flush_pending();
        let expected: Vec<u8> = (0..50u8)
            .flat_map(|b| crate::hdlc::frame(&[b; 40]))
            .collect();
        assert_eq!(read_exact(&mut f.peer, expected.len()), expected);
        assert_eq!(f.metrics.queued_frames(), 0);
    }

    #[test]
    fn a_full_batch_is_written_without_waiting_for_the_flush() {
        let mut f = fixture(None);
        let frame = vec![0x33u8; 1000];
        let per_frame = crate::hdlc::frame(&frame).len();
        let frames = EAGER_WRITE_BYTES / per_frame + 1;
        for _ in 0..frames {
            f.writer.send_frame(&frame).unwrap();
        }
        let got = read_exact(&mut f.peer, frames * per_frame);
        assert_eq!(got.len(), frames * per_frame);
    }

    #[test]
    fn leftover_bytes_arm_writable_interest_and_finish_later() {
        let mut f = fixture(Some(4096));
        let payload = vec![0x55u8; 200_000];
        let pool = SendPool::new(1);
        let (completion, mut receipt) = Completion::new(pool.try_acquire().unwrap());
        let mut completion = Some(completion);
        f.writer
            .enqueue_confirmed(&payload, &mut completion)
            .unwrap();
        f.writer.flush_pending();
        assert!(completion.is_none());
        assert_eq!(f.metrics.queued_frames(), 1);
        assert!(
            (&mut receipt).now_or_never().is_none(),
            "completed before its bytes were written"
        );

        let expected = crate::hdlc::frame(&payload);
        let mut received = Vec::new();
        let mut events = crate::poll::Events::new();
        f.peer
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while received.len() < expected.len() {
            assert!(
                Instant::now() < deadline,
                "leftover bytes were never written"
            );
            let mut buf = [0u8; 65536];
            match f.peer.read(&mut buf) {
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
            events.clear();
            f.poller
                .wait(&mut events, Some(Duration::from_millis(20)))
                .unwrap();
            for event in events.iter() {
                assert_eq!(key_target(event.key), (InterfaceId(7), true));
                f.writer.flush_pending();
            }
        }
        assert_eq!(received, expected);
        receipt.wait().unwrap();
        assert_eq!(f.metrics.queued_frames(), 0);
    }

    #[test]
    fn a_full_buffer_waits_briefly_then_refuses_until_space_returns() {
        let mut f = fixture(Some(4096));
        let frame = vec![0x11u8; 64 * 1024];
        let mut admitted = 0;
        let started = Instant::now();
        let refused = loop {
            match f.writer.send_frame_deferred(&frame) {
                Ok(()) => admitted += 1,
                Err(error) => break error,
            }
            assert!(admitted < 1000, "buffer never filled");
        };
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        assert!(started.elapsed() >= ASYNC_WRITER_BACKPRESSURE_WAIT);
        // Stalled: the next refusal is immediate.
        let again = Instant::now();
        assert!(f.writer.send_frame_deferred(&frame).is_err());
        assert!(again.elapsed() < ASYNC_WRITER_BACKPRESSURE_WAIT);
        // Once the peer reads everything, frames are admitted again.
        let expected_len = admitted * crate::hdlc::frame(&frame).len();
        let reader = std::thread::spawn(move || read_exact(&mut f.peer, expected_len).len());
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut events = crate::poll::Events::new();
        while f.metrics.queued_frames() > 0 {
            assert!(Instant::now() < deadline, "buffer never drained");
            events.clear();
            f.poller
                .wait(&mut events, Some(Duration::from_millis(50)))
                .unwrap();
            f.writer.flush_pending();
        }
        assert_eq!(reader.join().unwrap(), expected_len);
        f.writer.send_frame(&frame).unwrap();
    }

    #[test]
    fn a_dead_peer_fails_pending_sends_and_reports_the_interface_down() {
        let mut f = fixture(Some(4096));
        let pool = SendPool::new(1);
        let (completion, receipt) = Completion::new(pool.try_acquire().unwrap());
        f.writer
            .enqueue_confirmed(&vec![0x22u8; 300_000], &mut Some(completion))
            .unwrap();
        drop(f.peer);
        let deadline = Instant::now() + Duration::from_secs(5);
        while f.metrics.worker_alive() {
            assert!(Instant::now() < deadline, "send failure never observed");
            f.writer.flush_pending();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(receipt.wait(), Err(LinkSendError::WriteFailed(_))));
        assert_eq!(
            f.writer.send_frame(&[1]).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut seen_down = false;
        while let Ok(Some(event)) = f.rx.try_recv_classified() {
            seen_down |= matches!(
                event.event,
                crate::event::Event::InterfaceDown(InterfaceId(7))
            );
        }
        assert!(seen_down);
    }

    /// A socket whose failed send upstream counts as unrecoverable.
    struct MarkedSocket(TcpStream, &'static str);

    impl Writer for MarkedSocket {
        fn send_frame(&mut self, _data: &[u8]) -> io::Result<()> {
            unreachable!("the loop writer writes the descriptor itself")
        }

        fn shutdown(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }

        fn unrecoverable_send_failure(&self) -> Option<&str> {
            Some(self.1)
        }
    }

    #[test]
    fn a_failed_send_on_a_named_socket_ends_the_process_with_the_switch_on() {
        crate::interface::set_panic_on_interface_error(true);
        let name = "loop-marked-writer";
        let (tx, _rx) = crate::event::channel();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        socket2::SockRef::from(&stream)
            .set_send_buffer_size(4096)
            .unwrap();
        let fd = stream.as_raw_fd();
        let (mut writer, metrics) = wrap(
            Box::new(MarkedSocket(stream, name)),
            fd,
            InterfaceId(8),
            "test",
            tx,
        );
        let pool = SendPool::new(1);
        let (completion, _receipt) = Completion::new(pool.try_acquire().unwrap());
        writer
            .enqueue_confirmed(&vec![0x22u8; 300_000], &mut Some(completion))
            .unwrap();
        drop(peer);
        let deadline = Instant::now() + Duration::from_secs(5);
        while metrics.worker_alive() {
            assert!(Instant::now() < deadline, "send failure never observed");
            writer.flush_pending();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(crate::interface::exits_for(name), 1);
    }

    /// Drops the peer and flushes until the writer sees the send failure.
    fn fail_writer(f: Fixture) -> (Box<dyn Writer>, crate::event::EventReceiver) {
        let Fixture {
            mut writer,
            metrics,
            peer,
            rx,
            ..
        } = f;
        let pool = SendPool::new(1);
        let (completion, _receipt) = Completion::new(pool.try_acquire().unwrap());
        writer
            .enqueue_confirmed(&vec![0x22u8; 300_000], &mut Some(completion))
            .unwrap();
        drop(peer);
        let deadline = Instant::now() + Duration::from_secs(5);
        while metrics.worker_alive() {
            assert!(Instant::now() < deadline, "send failure never observed");
            writer.flush_pending();
            std::thread::sleep(Duration::from_millis(5));
        }
        (writer, rx)
    }

    /// Takes every queued event and counts the interface-down reports.
    fn take_down_reports(rx: &crate::event::EventReceiver) -> usize {
        let mut downs = 0;
        while let Ok(Some(event)) = rx.try_recv_classified() {
            if matches!(
                event.event,
                crate::event::Event::InterfaceDown(InterfaceId(7))
            ) {
                downs += 1;
            }
        }
        downs
    }

    #[test]
    fn a_down_report_that_did_not_fit_is_retried_on_a_later_flush() {
        let (tx, rx) = crate::event::channel_with_capacity(1);
        let mut queued = 0;
        while tx.try_send(crate::event::Event::Tick).is_ok() {
            queued += 1;
            assert!(queued < 1000, "control queue never filled");
        }
        let (mut writer, rx) = fail_writer(fixture_on(Some(4096), (tx, rx)));
        // Still owed while the queue stays full; draining it finds only ticks.
        writer.flush_pending();
        assert_eq!(take_down_reports(&rx), 0);
        // The queue has room now, so the next flush delivers the report.
        writer.flush_pending();
        assert_eq!(take_down_reports(&rx), 1);
        // Once delivered it is not queued again.
        writer.flush_pending();
        assert_eq!(take_down_reports(&rx), 0);
    }

    #[test]
    fn a_down_report_is_queued_once_when_it_fits() {
        let (mut writer, rx) = fail_writer(fixture(Some(4096)));
        for _ in 0..5 {
            writer.flush_pending();
        }
        assert_eq!(take_down_reports(&rx), 1);
        writer.flush_pending();
        assert_eq!(take_down_reports(&rx), 0);
    }

    /// A socket writer that asks for egress rules.
    #[cfg(feature = "iface-backbone")]
    struct Budgeted(TcpStream, Option<LoopEgress>);

    #[cfg(feature = "iface-backbone")]
    impl Writer for Budgeted {
        fn send_frame(&mut self, _data: &[u8]) -> io::Result<()> {
            unreachable!("the loop writer writes the descriptor itself")
        }

        fn loop_egress(&mut self) -> Option<LoopEgress> {
            self.1.take()
        }

        fn shutdown(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    /// A writer whose peer never reads, with a small send buffer.
    #[cfg(feature = "iface-backbone")]
    fn budgeted(egress: LoopEgress) -> Fixture {
        let (tx, rx) = crate::event::channel();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        socket2::SockRef::from(&stream)
            .set_send_buffer_size(4096)
            .unwrap();
        socket2::SockRef::from(&peer)
            .set_recv_buffer_size(4096)
            .unwrap();
        let fd = stream.as_raw_fd();
        let poller = Arc::clone(tx.poller());
        let (writer, metrics) = wrap(
            Box::new(Budgeted(stream, Some(egress))),
            fd,
            InterfaceId(7),
            "test",
            tx,
        );
        Fixture {
            writer,
            metrics,
            peer,
            rx,
            poller,
        }
    }

    #[test]
    #[cfg(feature = "iface-backbone")]
    fn an_egress_budget_drops_frames_instead_of_waiting() {
        let control = EgressControl::new(EGRESS_HIGH_WATERMARK);
        let mut f = budgeted(LoopEgress::budget(control.clone()));
        let frame = vec![0x55; 64 * 1024];
        let sends = 2 * EGRESS_HIGH_WATERMARK / frame.len();
        let started = Instant::now();
        for _ in 0..sends {
            f.writer.send_frame(&frame).unwrap();
            f.writer.flush_pending();
        }
        // No send waited for the socket, and frames past the budget were
        // dropped and counted rather than refused. Waiting would cost at
        // least one backpressure wait per send; allow a quarter of that so a
        // loaded machine copying 8 MiB of frames cannot trip the bound.
        let waiting_floor = ASYNC_WRITER_BACKPRESSURE_WAIT * sends as u32;
        assert!(
            started.elapsed() < waiting_floor / 4,
            "sends took {:?}; waiting on the socket would take at least {:?}",
            started.elapsed(),
            waiting_floor,
        );
        let dropped = control.dropped_frames.load(Ordering::Relaxed);
        assert!(dropped > 0, "expected drops past the byte budget");
        assert!(f.metrics.egress_control.is_some());
        assert!(f.metrics.queued_frames() * frame.len() <= EGRESS_HIGH_WATERMARK + frame.len());
        drop(f.peer);
    }

    #[test]
    #[cfg(feature = "iface-backbone")]
    fn a_stall_watched_peer_that_stops_reading_is_dropped_on_a_tick() {
        let control = EgressControl::new(EGRESS_HIGH_WATERMARK);
        let flag = Arc::new(AtomicBool::new(false));
        let mut f = budgeted(
            LoopEgress::budget(control)
                .with_stall_watch(|| Some(Duration::from_millis(500)), Arc::clone(&flag)),
        );
        let frame = vec![0x55; 64 * 1024];
        for _ in 0..8 {
            f.writer.send_frame(&frame).unwrap();
        }
        f.writer.flush_pending();
        assert!(!flag.load(Ordering::Relaxed));
        assert_eq!(take_down_reports(&f.rx), 0);

        // Nothing new is sent: only the driver's tick sees the stall.
        // Well past the 500 ms stall window, which is long enough that writing
        // the frames above cannot trip it on a busy machine.
        std::thread::sleep(Duration::from_millis(600));
        f.writer.tick();
        assert!(flag.load(Ordering::Relaxed));
        assert_eq!(take_down_reports(&f.rx), 1);
        assert!(f.writer.send_frame(&frame).is_err());

        // The socket was shut down, so the peer sees the end of the stream.
        f.peer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut sink = Vec::new();
        f.peer.read_to_end(&mut sink).unwrap();
    }

    /// Keeps the device open for the loop writer, which writes it itself.
    struct Device {
        _file: std::fs::File,
    }

    impl Writer for Device {
        fn send_frame(&mut self, _data: &[u8]) -> io::Result<()> {
            unreachable!("the loop writer writes the descriptor itself")
        }
    }

    #[test]
    fn a_device_is_written_without_blocking_and_buffers_less() {
        use std::os::fd::FromRawFd;
        let (master_fd, slave_fd) = crate::serial::open_pty_pair().unwrap();
        // SAFETY: both descriptors were just opened and are owned here.
        let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
        let slave = unsafe { std::fs::File::from_raw_fd(slave_fd) };
        let (tx, _rx) = crate::event::channel();
        let (mut writer, _) = wrap(
            Box::new(Device { _file: slave }),
            slave_fd,
            InterfaceId(5),
            "pty",
            tx,
        );

        // Nobody reads the far end: the pty fills, then the buffer, and
        // frames are refused well below a socket writer's limit.
        let frame = vec![0x42u8; 500];
        let mut accepted = 0;
        for _ in 0..1000 {
            match writer.send_frame(&frame) {
                Ok(()) => accepted += 1,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        writer.flush_pending();
        let accepted_bytes = accepted * crate::hdlc::framed_len(&frame);
        assert!(accepted > 0);
        assert!(
            accepted_bytes < DEVICE_BUFFER_LIMIT + 64 * 1024,
            "{accepted_bytes} bytes accepted"
        );

        // What was written arrives framed.
        let mut buf = vec![0u8; 4096];
        let n = master.read(&mut buf).unwrap();
        assert_eq!(
            &buf[..crate::hdlc::framed_len(&frame).min(n)],
            &crate::hdlc::frame(&frame)[..crate::hdlc::framed_len(&frame).min(n)]
        );
    }
}
