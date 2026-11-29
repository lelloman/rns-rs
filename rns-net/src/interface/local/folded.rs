//! The shared-instance server on the driver loop.
//!
//! With interface I/O folded (see [`crate::engine::FOLD_IO`]) the listening
//! socket and each client connection are loop sources, read on the driver
//! thread, and each client's writer is written by the driver directly (see
//! `loop_writer`), as the TCP server's clients are. No thread is started.
//!
//! A shared-instance client is folded the same way: its connection is a loop
//! source and its writer is written by the driver; only after the connection
//! is lost does a thread run, to reconnect, and it exits once the new
//! connection is served.
//!
//! Where clients may sleep (Android), a client's writer has to drop frames
//! while the client is paused, which a driver-written socket cannot do, so
//! there the writer keeps its worker thread; reading is folded either way.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rns_core::transport::types::InterfaceId;

use super::{
    android_client_sleep_hold, frame_decoder, log_shared_connection_lost, reconnect_local_client,
    ClientSleepHold, LocalClientConfig, LocalClientStream, LocalWriter,
};
use crate::event::{Event, EventSender, LoopContext, LoopSource, SourceStatus};
use crate::hdlc;
use crate::interface::stream_read::{
    accept_error_step, read_stream_frames, AcceptStep, StreamRead,
};
use crate::interface::transmit_buffer::TransmitBuffer;
use crate::interface::{ListenerControl, Writer};

/// Connections accepted per readiness before other sources get a turn.
const ACCEPT_BURST: usize = 64;

pub(super) enum Listener {
    Tcp(TcpListener),
    #[cfg(target_os = "linux")]
    Unix(std::os::unix::net::UnixListener),
}

impl Listener {
    fn accept(&self) -> io::Result<Stream> {
        match self {
            Listener::Tcp(listener) => {
                let (stream, _) = listener.accept()?;
                if let Err(e) = stream.set_nodelay(true) {
                    log::warn!("Local server set_nodelay failed: {}", e);
                }
                Ok(Stream::Tcp(stream))
            }
            #[cfg(target_os = "linux")]
            Listener::Unix(listener) => listener.accept().map(|(stream, _)| Stream::Unix(stream)),
        }
    }
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Listener::Tcp(listener) => listener.as_fd(),
            #[cfg(target_os = "linux")]
            Listener::Unix(listener) => listener.as_fd(),
        }
    }
}

enum Stream {
    Tcp(TcpStream),
    #[cfg(target_os = "linux")]
    Unix(std::os::unix::net::UnixStream),
}

impl Stream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Stream::Tcp(stream) => stream.try_clone().map(Stream::Tcp),
            #[cfg(target_os = "linux")]
            Stream::Unix(stream) => stream.try_clone().map(Stream::Unix),
        }
    }

    /// The writer for a client that may sleep: framed and written on a
    /// worker thread, which drops frames while the client is paused.
    fn sleeping_writer(self, sleep_hold: ClientSleepHold, name: String) -> Box<dyn Writer> {
        match self {
            Stream::Tcp(stream) => Box::new(LocalWriter {
                name,
                stream,
                sleep_hold: Some(sleep_hold),
                transmit_buffer: TransmitBuffer::new(),
            }),
            #[cfg(target_os = "linux")]
            Stream::Unix(stream) => Box::new(LocalWriter {
                name,
                stream,
                sleep_hold: Some(sleep_hold),
                transmit_buffer: TransmitBuffer::new(),
            }),
        }
    }
}

impl AsFd for Stream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Stream::Tcp(stream) => stream.as_fd(),
            #[cfg(target_os = "linux")]
            Stream::Unix(stream) => stream.as_fd(),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(stream) => stream.write(buf),
            #[cfg(target_os = "linux")]
            Stream::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(stream) => stream.read(buf),
            #[cfg(target_os = "linux")]
            Stream::Unix(stream) => stream.read(buf),
        }
    }
}

/// HDLC writer for a client connection the driver writes directly.
struct ClientWriter {
    /// The interface's name, for `panic_on_interface_error`.
    name: String,
    stream: Stream,
    /// Reused encoding buffer for coalesced writes.
    scratch: Vec<u8>,
}

impl Writer for ClientWriter {
    fn send_frame(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(&hdlc::frame(data))
    }

    fn send_frames(&mut self, frames: &[crate::interface::FrameBytes]) -> io::Result<()> {
        hdlc::write_frames(&mut self.stream, frames, &mut self.scratch)
    }

    fn loop_socket(&self) -> Option<RawFd> {
        Some(self.stream.as_fd().as_raw_fd())
    }

    /// Upstream tears a Local interface down on a failed send, on either
    /// side of the shared instance.
    fn unrecoverable_send_failure(&self) -> Option<&str> {
        Some(&self.name)
    }
}

/// Serve `listener` on the driver loop under `key` from now on.
pub(super) fn serve(
    listener: Listener,
    key: usize,
    name: String,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
    control: ListenerControl,
    dynamic_template: Option<crate::interface::DynamicInterfaceTemplate>,
) -> io::Result<()> {
    let ifac_size = super::template_ifac_size(dynamic_template.as_ref());
    tx.register_source(
        key,
        Box::new(ListenerSource {
            listener,
            name,
            tx: tx.clone(),
            next_id,
            control,
            dynamic_template,
            ifac_size,
        }),
    )
}

/// The listening socket: accepts clients, registers them with the driver
/// and adds a source per client.
struct ListenerSource {
    listener: Listener,
    name: String,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
    control: ListenerControl,
    dynamic_template: Option<crate::interface::DynamicInterfaceTemplate>,
    ifac_size: usize,
}

impl LoopSource for ListenerSource {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.listener.as_fd()
    }

    fn stopped(&self) -> bool {
        self.control.should_stop()
    }

    fn on_removed(&mut self) {
        log::debug!("[{}] Local listener stopping", self.name);
    }

    fn on_ready(&mut self, cx: &mut LoopContext<'_>) -> SourceStatus {
        if self.control.should_stop() {
            return SourceStatus::Remove;
        }
        for _ in 0..ACCEPT_BURST {
            let stream = match self.listener.accept() {
                Ok(stream) => stream,
                Err(e) => match accept_error_step(&e) {
                    AcceptStep::Drained => break,
                    AcceptStep::Next => {
                        log::debug!("[{}] Local server accept failed: {}", self.name, e);
                        continue;
                    }
                    AcceptStep::Pause => {
                        log::warn!(
                            "[{}] Local server accept failed: {}; accepting resumes on the next tick",
                            self.name,
                            e
                        );
                        return SourceStatus::Pause;
                    }
                },
            };
            match self.admit(stream) {
                Admitted::Client(id, source) => {
                    cx.add_source(crate::interface::loop_writer::read_key(id), source)
                }
                Admitted::Rejected => {}
                Admitted::DriverGone => return SourceStatus::Remove,
            }
        }
        SourceStatus::Rearm
    }
}

enum Admitted {
    Client(InterfaceId, Box<dyn LoopSource>),
    Rejected,
    DriverGone,
}

impl ListenerSource {
    fn admit(&self, stream: Stream) -> Admitted {
        let writer_stream = match stream.try_clone() {
            Ok(stream) => stream,
            Err(e) => {
                log::warn!("Local server clone failed: {}", e);
                return Admitted::Rejected;
            }
        };
        let client_id = InterfaceId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let sleep_hold = android_client_sleep_hold();
        let writer: Box<dyn Writer> = match &sleep_hold {
            Some(hold) => {
                writer_stream.sleeping_writer(hold.clone(), super::local_client_name(client_id))
            }
            None => Box::new(ClientWriter {
                name: super::local_client_name(client_id),
                stream: writer_stream,
                scratch: Vec::new(),
            }),
        };
        // Register the client with the driver before any of its frames: the
        // queue never delivers a frame ahead of an older control event.
        let names = match &stream {
            Stream::Tcp(stream) => super::ClientNames::tcp(stream),
            #[cfg(target_os = "linux")]
            Stream::Unix(_) => {
                super::ClientNames::Unix(super::unix_client_display_name(&self.name))
            }
        };
        let events =
            super::client_up_events(client_id, writer, self.dynamic_template.as_ref(), names);
        if self.tx.push_from_loop(events).is_err() {
            return Admitted::DriverGone;
        }
        Admitted::Client(
            client_id,
            Box::new(ClientSource {
                stream,
                id: client_id,
                tx: self.tx.clone(),
                decoder: frame_decoder(self.ifac_size),
                sleep_hold,
            }),
        )
    }
}

/// One connected client. Unlike the listener it is not stopped by the
/// server's control: as with the reader threads, a client is served until
/// it disconnects, also while the node drains.
struct ClientSource {
    stream: Stream,
    id: InterfaceId,
    tx: EventSender,
    decoder: hdlc::Decoder,
    sleep_hold: Option<ClientSleepHold>,
}

impl LoopSource for ClientSource {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }

    fn on_abandoned(&mut self) {
        // The driver was told about this client; it will never be read.
        let _ = self.tx.push_from_loop([Event::InterfaceDown(self.id)]);
    }

    fn on_ready(&mut self, cx: &mut LoopContext<'_>) -> SourceStatus {
        let sleep_hold = &self.sleep_hold;
        match read_stream_frames(
            self.stream.as_fd().as_raw_fd(),
            &mut self.decoder,
            cx,
            &self.tx,
            self.id,
            "LocalInterface",
            |_, _| {
                if let Some(hold) = sleep_hold {
                    hold.refresh();
                }
            },
        ) {
            StreamRead::Rearm => SourceStatus::Rearm,
            StreamRead::Suspend => SourceStatus::Suspend,
            StreamRead::Closed => {
                log::info!("Local client {} disconnected", self.id.0);
                let _ = self.tx.push_from_loop([Event::InterfaceDown(self.id)]);
                SourceStatus::Remove
            }
            StreamRead::Failed(e) => {
                log::warn!("Local client {} read error: {}", self.id.0, e);
                // Upstream tears a client down on a read error.
                crate::interface::unrecoverable(&super::local_client_name(self.id));
                let _ = self.tx.push_from_loop([Event::InterfaceDown(self.id)]);
                SourceStatus::Remove
            }
            StreamRead::DriverGone => SourceStatus::Remove,
        }
    }
}

// ==================== CLIENT ====================

fn client_stream(stream: &LocalClientStream) -> io::Result<Stream> {
    #[cfg(target_os = "linux")]
    {
        match stream {
            LocalClientStream::Unix(stream) => stream.try_clone().map(Stream::Unix),
            LocalClientStream::Tcp(stream) => stream.try_clone().map(Stream::Tcp),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        stream.try_clone().map(Stream::Tcp)
    }
}

/// The writer of a shared-instance client's connection, written by the
/// driver.
pub(super) fn client_writer(stream: &LocalClientStream, name: &str) -> io::Result<Box<dyn Writer>> {
    Ok(Box::new(ClientWriter {
        name: name.to_owned(),
        stream: client_stream(stream)?,
        scratch: Vec::new(),
    }))
}

/// Read a shared-instance client's connection on the driver loop from now
/// on, reconnecting when it is lost.
pub(super) fn serve_client(
    stream: LocalClientStream,
    config: LocalClientConfig,
    tx: EventSender,
) -> io::Result<()> {
    Arc::new(ClientLink { config, tx }).serve(stream)
}

/// What a client connection needs across reconnects.
struct ClientLink {
    config: LocalClientConfig,
    tx: EventSender,
}

impl ClientLink {
    fn serve(self: &Arc<Self>, stream: LocalClientStream) -> io::Result<()> {
        let stream = client_stream(&stream)?;
        self.tx.register_source(
            crate::interface::loop_writer::read_key(self.config.interface_id),
            Box::new(SharedConnection {
                stream,
                decoder: frame_decoder(0),
                link: Arc::clone(self),
            }),
        )
    }

    /// Report the connection down and reconnect on a thread of its own,
    /// which exits once the new connection is served on the driver.
    fn connection_lost(self: &Arc<Self>) {
        let id = self.config.interface_id;
        let _ = self.tx.push_from_loop([Event::InterfaceDown(id)]);
        let link = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name(format!("local-reconn-{}", id.0))
            .spawn(move || loop {
                let stream = reconnect_local_client(&link.config, &link.tx);
                match link.serve(stream) {
                    Ok(()) => return,
                    Err(e) => {
                        log::warn!(
                            "[{}] cannot read the new shared connection: {}",
                            link.config.name,
                            e
                        );
                        let _ = link.tx.send(Event::InterfaceDown(id));
                    }
                }
            });
        if let Err(e) = spawned {
            log::error!(
                "[{}] cannot start reconnecting to the shared instance: {}",
                self.config.name,
                e
            );
        }
    }
}

/// A shared-instance client's connection, read on the driver thread.
struct SharedConnection {
    stream: Stream,
    decoder: hdlc::Decoder,
    link: Arc<ClientLink>,
}

impl LoopSource for SharedConnection {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }

    fn on_ready(&mut self, cx: &mut LoopContext<'_>) -> SourceStatus {
        let link = &self.link;
        let name = &link.config.name;
        match read_stream_frames(
            self.stream.as_fd().as_raw_fd(),
            &mut self.decoder,
            cx,
            &link.tx,
            link.config.interface_id,
            name,
            |_, _| {},
        ) {
            StreamRead::Rearm => SourceStatus::Rearm,
            StreamRead::Suspend => SourceStatus::Suspend,
            StreamRead::Closed => {
                log_shared_connection_lost(&link.config, None);
                link.connection_lost();
                SourceStatus::Remove
            }
            StreamRead::Failed(e) => {
                log_shared_connection_lost(&link.config, Some(&e));
                link.connection_lost();
                SourceStatus::Remove
            }
            StreamRead::DriverGone => SourceStatus::Remove,
        }
    }
}
