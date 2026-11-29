//! Local shared instance interface.
//!
//! Provides communication between the shared RNS instance and local client
//! programs. Uses Unix abstract sockets on Linux, TCP on other platforms.
//! HDLC framing over the connection (same as TCP interfaces).
//!
//! Two modes:
//! - `LocalServer`: The shared instance binds and accepts client connections.
//! - `LocalClient`: Connects to an existing shared instance.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rns_core::constants;
use rns_core::transport::types::{InterfaceId, InterfaceInfo};

use crate::event::{Event, EventSender};
use crate::hdlc;
use crate::interface::transmit_buffer::TransmitBuffer;
use crate::interface::{ListenerControl, Writer};
use crate::sync::lock_or_recover;

mod folded;

/// Hardware MTU used by both sides of the local shared-instance interface.
pub(crate) const HW_MTU: u32 = 262_144;
pub(crate) const BITRATE: u64 = 1_000_000_000;

/// HDLC decoder for frames received on a local shared-instance connection.
///
/// Accepts frames up to [`HW_MTU`] plus `ifac_size` bytes, matching Python
/// `LocalInterface`'s `ReceiveBuffer(mtu=HW_MTU)`. Local connections normally
/// carry no IFAC, so callers pass 0 unless a template configures one.
pub(crate) fn frame_decoder(ifac_size: usize) -> hdlc::Decoder {
    hdlc::Decoder::reticulum(HW_MTU as usize, ifac_size)
}

/// IFAC bytes a spawned local client connection may carry on the wire.
fn template_ifac_size(template: Option<&super::DynamicInterfaceTemplate>) -> usize {
    template
        .and_then(|template| template.ifac.as_ref())
        .map_or(0, |ifac| ifac.size)
}

#[cfg(target_os = "android")]
const CLIENT_SLEEP_PAUSE_TIMEOUT: Duration = Duration::from_secs(12);
#[cfg(target_os = "android")]
const PHY_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Configuration for a Local server (shared instance).
#[derive(Debug, Clone)]
pub struct LocalServerConfig {
    /// Shared instance name; names the abstract Unix socket.
    pub instance_name: String,
    /// Localhost TCP port served when the Unix socket is not used.
    pub port: u16,
    /// Interface ID of the server interface.
    pub interface_id: InterfaceId,
    /// Serve on the abstract Unix socket `\0rns/<instance_name>` on Linux;
    /// `false` for upstream's `shared_instance_type = tcp`.
    pub use_af_unix: bool,
}

impl Default for LocalServerConfig {
    fn default() -> Self {
        LocalServerConfig {
            instance_name: "default".into(),
            port: 37428,
            interface_id: InterfaceId(0),
            use_af_unix: true,
        }
    }
}

/// Configuration for a Local client (connecting to shared instance).
#[derive(Debug, Clone)]
pub struct LocalClientConfig {
    /// Interface name.
    pub name: String,
    /// Shared instance name; names the abstract Unix socket.
    pub instance_name: String,
    /// Localhost TCP port of the shared instance.
    pub port: u16,
    /// Interface ID of the client interface.
    pub interface_id: InterfaceId,
    /// Delay between reconnection attempts after the connection drops.
    pub reconnect_wait: Duration,
    /// Try the abstract Unix socket first on Linux; `false` for upstream's
    /// `shared_instance_type = tcp`.
    pub use_af_unix: bool,
}

impl Default for LocalClientConfig {
    fn default() -> Self {
        LocalClientConfig {
            name: "Local shared instance".into(),
            instance_name: "default".into(),
            port: 37428,
            interface_id: InterfaceId(0),
            reconnect_wait: Duration::from_secs(8),
            use_af_unix: true,
        }
    }
}

/// HDLC writer over a TCP or Unix stream.
struct LocalWriter<S = TcpStream> {
    /// The interface's name, for `panic_on_interface_error`.
    name: String,
    stream: S,
    sleep_hold: Option<ClientSleepHold>,
    transmit_buffer: TransmitBuffer,
}

impl<S: Write + Send> Writer for LocalWriter<S> {
    fn send_frame_confirmed(&mut self, data: &[u8]) -> io::Result<()> {
        if self
            .sleep_hold
            .as_ref()
            .is_some_and(ClientSleepHold::should_drop_outbound)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local client has paused transmission",
            ));
        }
        append_and_drain(
            &mut self.transmit_buffer,
            &mut self.stream,
            &[crate::interface::FrameBytes::Owned(data.to_vec())],
        )
    }
    fn send_frame(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frames(&[crate::interface::FrameBytes::Owned(data.to_vec())])
    }

    fn send_frames(&mut self, frames: &[crate::interface::FrameBytes]) -> io::Result<()> {
        if self
            .sleep_hold
            .as_ref()
            .is_some_and(ClientSleepHold::should_drop_outbound)
        {
            log::debug!("TX paused for LocalInterface client, dropping outbound packet");
            return Ok(());
        }
        append_and_drain(&mut self.transmit_buffer, &mut self.stream, frames)
    }

    /// Upstream tears a Local interface down on a failed send, on either
    /// side of the shared instance.
    fn unrecoverable_send_failure(&self) -> Option<&str> {
        Some(&self.name)
    }
}

fn append_and_drain(
    buffer: &mut TransmitBuffer,
    writer: &mut impl Write,
    frames: &[crate::interface::FrameBytes],
) -> io::Result<()> {
    for frame in frames {
        let _ = buffer.append(hdlc::frame(frame));
    }
    buffer.flush();
    while buffer.sendable_bytes() > 0 {
        if buffer.drain_to(writer)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "local writer made no progress",
            ));
        }
    }
    Ok(())
}

#[derive(Clone)]
struct ClientSleepHold {
    timeout: Duration,
    deadline: Arc<Mutex<Instant>>,
}

impl ClientSleepHold {
    #[cfg(any(target_os = "android", test))]
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            deadline: Arc::new(Mutex::new(Instant::now() + timeout)),
        }
    }

    fn refresh(&self) {
        *lock_or_recover(&self.deadline, "local client deadline") = Instant::now() + self.timeout;
    }

    fn should_drop_outbound(&self) -> bool {
        Instant::now() > *lock_or_recover(&self.deadline, "local client deadline")
    }
}

fn android_client_sleep_hold() -> Option<ClientSleepHold> {
    #[cfg(target_os = "android")]
    {
        Some(ClientSleepHold::new(CLIENT_SLEEP_PAUSE_TIMEOUT))
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

#[cfg(any(target_os = "android", test))]
fn spawn_physical_keepalive_loop(
    mut writer: Box<dyn Writer>,
    interface_id: InterfaceId,
    interface_name: String,
    interval: Duration,
) {
    // A physical keepalive is always an empty logical frame. Keeping that
    // payload literal at the writer boundary prevents any prior application
    // data from being captured or retransmitted by the non-polling path.
    thread::Builder::new()
        .name(format!("local-phy-keepalive-{}", interface_id.0))
        .spawn(move || loop {
            thread::sleep(interval);
            if let Err(err) = writer.send_frame(&[]) {
                log::debug!(
                    "[{}:{}] LocalInterface physical keepalive stopped: {}",
                    interface_name,
                    interface_id.0,
                    err
                );
                return;
            }
        })
        .ok();
}

fn maybe_spawn_local_client_phy_keepalive(
    stream: &LocalClientStream,
    interface_id: InterfaceId,
    interface_name: &str,
) -> io::Result<()> {
    #[cfg(target_os = "android")]
    {
        let writer = local_client_stream_writer(stream, interface_name)?;
        spawn_physical_keepalive_loop(
            writer,
            interface_id,
            interface_name.to_string(),
            PHY_KEEPALIVE_INTERVAL,
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = (stream, interface_id, interface_name);
    }

    Ok(())
}

#[cfg(target_os = "linux")]
mod unix_socket {
    use std::io;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    fn abstract_addr(instance_name: &str) -> io::Result<SocketAddr> {
        SocketAddr::from_abstract_name(format!("rns/{}", instance_name))
    }

    /// Try to bind a Unix abstract socket with the given instance name.
    ///
    /// Upstream's shared instance listens through
    /// `BackboneInterface.add_listener` where it has epoll, with a backlog
    /// of 16 since 52898683 (1 before). std's `bind_addr` listens with -1
    /// on Linux, which the kernel caps at `net.core.somaxconn` (4096 by
    /// default since Linux 5.4, 128 before; Rust 1.96.0,
    /// library/std/src/os/unix/net/listener.rs), and the TCP fallback
    /// with 128.
    pub(super) fn try_bind_unix(instance_name: &str) -> io::Result<UnixListener> {
        let addr = abstract_addr(instance_name)?;
        UnixListener::bind_addr(&addr)
    }

    /// Try to connect to a Unix abstract socket.
    pub(super) fn try_connect_unix(instance_name: &str) -> io::Result<UnixStream> {
        let addr = abstract_addr(instance_name)?;
        UnixStream::connect_addr(&addr)
    }
}

// ==================== LOCAL SERVER ====================

/// Whether a shared instance already serves this endpoint.
///
/// As upstream (`Reticulum.__start_local_interface`), "running" means the
/// endpoint cannot be bound: the abstract Unix socket on Linux unless
/// `use_af_unix` is off, the localhost TCP port otherwise. The probe binds
/// and immediately releases, so it never shows up as a client connection.
pub(crate) fn shared_instance_running(instance_name: &str, port: u16, use_af_unix: bool) -> bool {
    #[cfg(target_os = "linux")]
    if use_af_unix {
        return matches!(
            unix_socket::try_bind_unix(instance_name),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse
        );
    }
    let _ = (instance_name, use_af_unix);
    matches!(
        TcpListener::bind(("127.0.0.1", port)),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse
    )
}

/// Start a local server (shared instance).
/// Tries Unix abstract socket first on Linux, falls back to TCP.
/// Spawns an acceptor thread. Each client gets a dynamically allocated InterfaceId.
#[cfg(test)]
pub(crate) fn start_server(
    config: LocalServerConfig,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
) -> io::Result<ListenerControl> {
    start_server_with_template(config, tx, next_id, None).map(|(control, _)| control)
}

/// [`start_server`], also returning where the server listens.
pub(crate) fn start_shared_instance_server(
    config: LocalServerConfig,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
) -> io::Result<(ListenerControl, super::display::LocalEndpoint)> {
    start_server_with_template(config, tx, next_id, None)
}

fn start_server_with_template(
    config: LocalServerConfig,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
    dynamic_template: Option<super::DynamicInterfaceTemplate>,
) -> io::Result<(ListenerControl, super::display::LocalEndpoint)> {
    let control = ListenerControl::new();
    // With interface I/O folded, the listener and its clients are served on
    // the driver loop, keyed by the server's interface id.
    let fold = crate::engine::FOLD_IO;
    let key = crate::interface::loop_writer::read_key(config.interface_id);
    // Try Unix socket first on Linux
    #[cfg(target_os = "linux")]
    if config.use_af_unix {
        match unix_socket::try_bind_unix(&config.instance_name) {
            Ok(listener) => {
                listener.set_nonblocking(true)?;
                log::debug!(
                    "Local server using Unix socket: rns/{}",
                    config.instance_name
                );
                let name = format!("rns/{}", config.instance_name);
                let endpoint = super::display::LocalEndpoint::Unix(config.instance_name.clone());
                if fold {
                    folded::serve(
                        folded::Listener::Unix(listener),
                        key,
                        name,
                        tx,
                        next_id,
                        control.clone(),
                        dynamic_template,
                    )?;
                    return Ok((control, endpoint));
                }
                let listener_control = control.clone();
                thread::Builder::new()
                    .name("local-server".into())
                    .spawn(move || {
                        unix_server_loop(
                            listener,
                            name,
                            tx,
                            next_id,
                            listener_control,
                            dynamic_template,
                        );
                    })?;
                return Ok((control, endpoint));
            }
            // Another shared instance owns the name. Upstream never falls
            // back to TCP here: serving a second instance would also start
            // a second set of interfaces on the same devices.
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => return Err(e),
            Err(e) => {
                log::info!("Unix socket bind failed ({}), falling back to TCP", e);
            }
        }
    }

    // Fallback: TCP on localhost
    let addr = format!("127.0.0.1:{}", config.port);
    let listener = TcpListener::bind(&addr)?;
    listener.set_nonblocking(true)?;

    log::info!("Local server listening on TCP {}", addr);

    let endpoint = super::display::LocalEndpoint::Tcp(config.port);
    if fold {
        folded::serve(
            folded::Listener::Tcp(listener),
            key,
            addr,
            tx,
            next_id,
            control.clone(),
            dynamic_template,
        )?;
        return Ok((control, endpoint));
    }
    let listener_control = control.clone();
    thread::Builder::new()
        .name("local-server".into())
        .spawn(move || {
            tcp_server_loop(listener, tx, next_id, listener_control, dynamic_template);
        })?;

    Ok((control, endpoint))
}

/// TCP server accept loop for local interface.
fn tcp_server_loop(
    listener: TcpListener,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
    control: ListenerControl,
    dynamic_template: Option<super::DynamicInterfaceTemplate>,
) {
    let mut listener = match crate::listen::Listener::new(listener) {
        Ok((listener, wake)) => {
            control.set_wake(wake);
            listener
        }
        Err(e) => {
            log::error!("Local TCP listener could not wait for connections: {}", e);
            return;
        }
    };
    loop {
        if control.should_stop() {
            log::debug!("Local TCP listener stopping");
            return;
        }

        let stream_result = listener.get().accept().map(|(stream, _)| stream);
        let stream = match stream_result {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Err(e) = listener.wait() {
                    log::warn!("Local server wait failed: {}", e);
                    thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
            Err(e) => {
                log::warn!("Local server accept failed: {}", e);
                continue;
            }
        };

        if let Err(e) = stream.set_nodelay(true) {
            log::warn!("Local server set_nodelay failed: {}", e);
        }

        let client_id = InterfaceId(next_id.fetch_add(1, Ordering::Relaxed));
        spawn_local_client_handler(stream, client_id, tx.clone(), dynamic_template.as_ref());
    }
}

/// Unix socket server accept loop for local interface.
#[cfg(target_os = "linux")]
fn unix_server_loop(
    listener: std::os::unix::net::UnixListener,
    name: String,
    tx: EventSender,
    next_id: Arc<AtomicU64>,
    control: ListenerControl,
    dynamic_template: Option<super::DynamicInterfaceTemplate>,
) {
    let mut listener = match crate::listen::Listener::new(listener) {
        Ok((listener, wake)) => {
            control.set_wake(wake);
            listener
        }
        Err(e) => {
            log::error!(
                "[{}] Local Unix listener could not wait for connections: {}",
                name,
                e
            );
            return;
        }
    };
    loop {
        if control.should_stop() {
            log::debug!("[{}] Local Unix listener stopping", name);
            return;
        }

        let stream_result = listener.get().accept().map(|(stream, _)| stream);
        let stream = match stream_result {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Err(e) = listener.wait() {
                    log::warn!("[{}] Local server wait failed: {}", name, e);
                    thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
            Err(e) => {
                log::warn!("[{}] Local server accept failed: {}", name, e);
                continue;
            }
        };

        let client_id = InterfaceId(next_id.fetch_add(1, Ordering::Relaxed));

        // Convert UnixStream to a pair of read/write handles
        let writer_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                log::warn!("Local server clone failed: {}", e);
                continue;
            }
        };

        let sleep_hold = android_client_sleep_hold();
        let writer: Box<dyn Writer> = Box::new(LocalWriter {
            name: local_client_name(client_id),
            stream: writer_stream,
            sleep_hold: sleep_hold.clone(),
            transmit_buffer: TransmitBuffer::new(),
        });

        let events = client_up_events(
            client_id,
            writer,
            dynamic_template.as_ref(),
            ClientNames::Unix(unix_client_display_name(&name)),
        );
        if events.into_iter().any(|event| tx.send(event).is_err()) {
            return;
        }

        let client_tx = tx.clone();
        let ifac_size = template_ifac_size(dynamic_template.as_ref());
        thread::Builder::new()
            .name(format!("local-unix-reader-{}", client_id.0))
            .spawn(move || {
                unix_reader_loop(stream, client_id, client_tx, sleep_hold, ifac_size);
            })
            .ok();
    }
}

#[cfg(target_os = "linux")]
fn unix_reader_loop(
    mut stream: std::os::unix::net::UnixStream,
    id: InterfaceId,
    tx: EventSender,
    sleep_hold: Option<ClientSleepHold>,
    ifac_size: usize,
) {
    use std::io::Read;
    let mut decoder = frame_decoder(ifac_size);
    let mut buf = [0u8; 4096];

    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                let _ = tx.send(Event::InterfaceDown(id));
                return;
            }
            Ok(n) => {
                if let Some(ref sleep_hold) = sleep_hold {
                    sleep_hold.refresh();
                }
                for frame in decoder.feed(buf.get(..n).unwrap_or_default()) {
                    if tx
                        .send(Event::Frame {
                            interface_id: id,
                            data: frame.into(),
                            rssi: None,
                            snr: None,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Err(_) => {
                // Upstream tears a client down on a read error.
                crate::interface::unrecoverable(&local_client_name(id));
                let _ = tx.send(Event::InterfaceDown(id));
                return;
            }
        }
    }
}

/// Upstream's display name for a client of the local server on the
/// abstract Unix socket `name` (`rns/{instance}`).
#[cfg(target_os = "linux")]
fn unix_client_display_name(name: &str) -> String {
    let instance = name.strip_prefix("rns/").unwrap_or(name);
    super::display::local_client(&super::display::LocalEndpoint::Unix(instance.to_string()))
}

/// Upstream's names for a client the local server accepted.
pub(crate) enum ClientNames {
    /// On the abstract Unix socket: its display name. Upstream names the
    /// client itself `{clients}@\0rns/{instance}` after the number of
    /// clients the server has, which the driver counts.
    #[cfg(target_os = "linux")]
    Unix(String),
    /// On TCP: upstream names the client after its port, `{port}`, shown
    /// as `LocalInterface[{port}]`. Unknown when the peer address is.
    Tcp(Option<u16>),
}

impl ClientNames {
    pub(crate) fn tcp(stream: &TcpStream) -> Self {
        ClientNames::Tcp(stream.peer_addr().ok().map(|peer| peer.port()))
    }
}

/// The events that bring up a client the local server accepted, named as
/// upstream names it.
pub(crate) fn client_up_events(
    client_id: InterfaceId,
    writer: Box<dyn Writer>,
    template: Option<&super::DynamicInterfaceTemplate>,
    names: ClientNames,
) -> Vec<Event> {
    let info = make_local_interface_info(client_id);
    let (display_name, short_name) = match names {
        #[cfg(target_os = "linux")]
        ClientNames::Unix(display_name) if template.is_some() => (Some(display_name), None),
        #[cfg(target_os = "linux")]
        ClientNames::Unix(_) => (None, None),
        ClientNames::Tcp(Some(port)) => (
            Some(super::display::local_client(
                &super::display::LocalEndpoint::Tcp(port),
            )),
            Some(port.to_string()),
        ),
        ClientNames::Tcp(None) => (None, None),
    };
    match template {
        Some(template) => {
            let mut registration = template.registration(info);
            registration.display_name = display_name;
            registration.short_name = short_name;
            vec![Event::DynamicInterfaceUp {
                id: client_id,
                writer,
                registration: Box::new(registration),
            }]
        }
        None => {
            let mut events = Vec::with_capacity(2);
            // A Unix socket client's display name follows from the shared
            // instance's endpoint, its name from its number.
            if display_name.is_some() || short_name.is_some() {
                events.push(Event::InterfaceNames {
                    id: client_id,
                    display_name,
                    short_name,
                });
            }
            events.push(Event::InterfaceUp(
                client_id,
                Some(writer),
                Some(Box::new(info)),
            ));
            events
        }
    }
}

/// Spawn handler threads for a connected TCP local client.
fn spawn_local_client_handler(
    stream: TcpStream,
    client_id: InterfaceId,
    tx: EventSender,
    dynamic_template: Option<&super::DynamicInterfaceTemplate>,
) {
    let writer_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            log::warn!("Local server clone failed: {}", e);
            return;
        }
    };

    let sleep_hold = android_client_sleep_hold();
    let writer: Box<dyn Writer> = Box::new(LocalWriter {
        name: local_client_name(client_id),
        stream: writer_stream,
        sleep_hold: sleep_hold.clone(),
        transmit_buffer: TransmitBuffer::new(),
    });

    let events = client_up_events(
        client_id,
        writer,
        dynamic_template,
        ClientNames::tcp(&stream),
    );
    if events.into_iter().any(|event| tx.send(event).is_err()) {
        return;
    }

    let ifac_size = template_ifac_size(dynamic_template);
    thread::Builder::new()
        .name(format!("local-reader-{}", client_id.0))
        .spawn(move || {
            tcp_reader_loop(stream, client_id, tx, sleep_hold, ifac_size);
        })
        .ok();
}

fn tcp_reader_loop(
    mut stream: TcpStream,
    id: InterfaceId,
    tx: EventSender,
    sleep_hold: Option<ClientSleepHold>,
    ifac_size: usize,
) {
    let mut decoder = frame_decoder(ifac_size);
    let mut buf = [0u8; 4096];

    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                log::info!("Local client {} disconnected", id.0);
                let _ = tx.send(Event::InterfaceDown(id));
                return;
            }
            Ok(n) => {
                if let Some(ref sleep_hold) = sleep_hold {
                    sleep_hold.refresh();
                }
                for frame in decoder.feed(buf.get(..n).unwrap_or_default()) {
                    if tx
                        .send(Event::Frame {
                            interface_id: id,
                            data: frame.into(),
                            rssi: None,
                            snr: None,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Err(e) => {
                log::warn!("Local client {} read error: {}", id.0, e);
                // Upstream tears a client down on a read error.
                crate::interface::unrecoverable(&local_client_name(id));
                let _ = tx.send(Event::InterfaceDown(id));
                return;
            }
        }
    }
}

fn make_local_interface_info(id: InterfaceId) -> InterfaceInfo {
    InterfaceInfo {
        stamp_costs: Default::default(),
        id,
        name: String::from("LocalInterface"),
        mode: constants::MODE_FULL,
        gravity: 0,
        recursive_prs: false,
        announces_from_internal: true,
        announces_to_internal: None,
        out_capable: true,
        in_capable: true,
        bitrate: Some(BITRATE),
        airtime_profile: None,
        announce_rate_target: None,
        announce_rate_grace: 0,
        announce_rate_penalty: 0.0,
        announce_cap: constants::ANNOUNCE_CAP,
        is_local_client: true,
        wants_tunnel: false,
        shared_medium: false,
        hop_limiter: None,
        tunnel_id: None,
        mtu: HW_MTU,
        mtu_upgradable: true,
        ia_freq: 0.0,
        ia_samples: 0,
        ip_freq: 0.0,
        op_freq: 0.0,
        op_samples: 0,
        started: 0.0,
        ingress_control: rns_core::transport::types::IngressControlConfig::disabled(),
    }
}

// ==================== LOCAL CLIENT ====================

#[cfg(target_os = "linux")]
enum LocalClientStream {
    Unix(std::os::unix::net::UnixStream),
    Tcp(TcpStream),
}

#[cfg(target_os = "linux")]
impl LocalClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            LocalClientStream::Unix(stream) => stream.read(buf),
            LocalClientStream::Tcp(stream) => stream.read(buf),
        }
    }

    fn writer(&self, name: &str) -> io::Result<Box<dyn Writer>> {
        match self {
            LocalClientStream::Unix(stream) => Ok(Box::new(LocalWriter {
                name: name.to_owned(),
                stream: stream.try_clone()?,
                sleep_hold: None,
                transmit_buffer: TransmitBuffer::new(),
            })),
            LocalClientStream::Tcp(stream) => Ok(Box::new(LocalWriter {
                name: name.to_owned(),
                stream: stream.try_clone()?,
                sleep_hold: None,
                transmit_buffer: TransmitBuffer::new(),
            })),
        }
    }
}

#[cfg(not(target_os = "linux"))]
type LocalClientStream = TcpStream;

#[cfg(not(target_os = "linux"))]
fn local_client_stream_writer(
    stream: &LocalClientStream,
    name: &str,
) -> io::Result<Box<dyn Writer>> {
    if crate::engine::FOLD_IO {
        return folded::client_writer(stream, name);
    }
    Ok(Box::new(LocalWriter {
        name: name.to_owned(),
        stream: stream.try_clone()?,
        sleep_hold: None,
        transmit_buffer: TransmitBuffer::new(),
    }))
}

#[cfg(target_os = "linux")]
fn local_client_stream_writer(
    stream: &LocalClientStream,
    name: &str,
) -> io::Result<Box<dyn Writer>> {
    if crate::engine::FOLD_IO {
        return folded::client_writer(stream, name);
    }
    stream.writer(name)
}

/// The name a client the local server accepted goes by for
/// `panic_on_interface_error`.
pub(super) fn local_client_name(id: InterfaceId) -> String {
    format!("LocalInterface[{}]", id.0)
}

/// `str()` of upstream's `LocalClientInterface` on `stream`:
/// `LocalInterface[rns/{instance}]` or `LocalInterface[{port}]`.
fn local_client_display(config: &LocalClientConfig, stream: &LocalClientStream) -> String {
    #[cfg(target_os = "linux")]
    let endpoint = match stream {
        LocalClientStream::Unix(_) => {
            crate::interface::display::LocalEndpoint::Unix(config.instance_name.clone())
        }
        LocalClientStream::Tcp(_) => crate::interface::display::LocalEndpoint::Tcp(config.port),
    };
    #[cfg(not(target_os = "linux"))]
    let endpoint = {
        let _ = stream;
        crate::interface::display::LocalEndpoint::Tcp(config.port)
    };
    crate::interface::display::local_client(&endpoint)
}

fn try_connect_tcp(config: &LocalClientConfig) -> io::Result<TcpStream> {
    let addr = format!("127.0.0.1:{}", config.port);
    let stream = TcpStream::connect(&addr)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn try_connect_local_client(config: &LocalClientConfig) -> io::Result<LocalClientStream> {
    if !config.use_af_unix {
        return try_connect_tcp(config).map(LocalClientStream::Tcp);
    }
    // As upstream (`LocalClientInterface.connect`), a client of an instance
    // on an abstract Unix socket never tries the TCP port: something else
    // listening on it is not that instance.
    unix_socket::try_connect_unix(&config.instance_name).map(LocalClientStream::Unix)
}

#[cfg(not(target_os = "linux"))]
fn try_connect_local_client(config: &LocalClientConfig) -> io::Result<LocalClientStream> {
    try_connect_tcp(config)
}

fn reconnect_local_client(config: &LocalClientConfig, tx: &EventSender) -> LocalClientStream {
    loop {
        thread::sleep(config.reconnect_wait);
        match try_connect_local_client(config) {
            Ok(stream) => match local_client_stream_writer(&stream, &config.name) {
                Ok(writer) => {
                    let _ = maybe_spawn_local_client_phy_keepalive(
                        &stream,
                        config.interface_id,
                        &config.name,
                    );
                    let _ = tx.send(Event::InterfaceUp(config.interface_id, Some(writer), None));
                    log::info!(
                        target: crate::logging::INFO_TARGET,
                        "Reconnected socket for {}.",
                        local_client_display(config, &stream)
                    );
                    return stream;
                }
                Err(e) => {
                    log::warn!("[{}] failed to clone reconnect writer: {}", config.name, e);
                }
            },
            Err(e) => {
                log::warn!("[{}] reconnect failed: {}", config.name, e);
            }
        }
    }
}

/// Say a shared-instance client lost its connection: `error` is the read
/// error, `None` when the instance closed it.
/// A read error is an unrecoverable error for `panic_on_interface_error`,
/// as upstream tears the connection down on one.
fn log_shared_connection_lost(config: &LocalClientConfig, error: Option<&io::Error>) {
    match error {
        Some(e) => {
            log::warn!("[{}] shared read error: {}", config.name, e);
            crate::interface::unrecoverable(&config.name);
        }
        None => log::warn!("[{}] shared connection closed", config.name),
    }
}

fn local_client_reader_loop(
    mut stream: LocalClientStream,
    config: LocalClientConfig,
    tx: EventSender,
) {
    let id = config.interface_id;
    let mut decoder = frame_decoder(0);
    let mut buf = [0u8; 4096];

    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                log_shared_connection_lost(&config, None);
                let _ = tx.send(Event::InterfaceDown(id));
                stream = reconnect_local_client(&config, &tx);
                decoder = frame_decoder(0);
            }
            Ok(n) => {
                for frame in decoder.feed(buf.get(..n).unwrap_or_default()) {
                    if tx
                        .send(Event::Frame {
                            interface_id: id,
                            data: frame.into(),
                            rssi: None,
                            snr: None,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Err(e) => {
                log_shared_connection_lost(&config, Some(&e));
                let _ = tx.send(Event::InterfaceDown(id));
                stream = reconnect_local_client(&config, &tx);
                decoder = frame_decoder(0);
            }
        }
    }
}

/// Start a local client (connect to shared instance): on the abstract Unix
/// socket on Linux unless `use_af_unix` is off, the localhost TCP port
/// otherwise.
/// Returns the writer for the driver.
pub fn start_client(config: LocalClientConfig, tx: EventSender) -> io::Result<Box<dyn Writer>> {
    let id = config.interface_id;
    let stream = try_connect_local_client(&config)?;
    let writer = local_client_stream_writer(&stream, &config.name)?;
    maybe_spawn_local_client_phy_keepalive(&stream, id, &config.name)?;
    log::debug!(
        "Connected to locally available Reticulum instance via: {}",
        local_client_display(&config, &stream)
    );

    let _ = tx.send(Event::InterfaceUp(id, None, None));

    if crate::engine::FOLD_IO {
        folded::serve_client(stream, config, tx)?;
        return Ok(writer);
    }
    thread::Builder::new()
        .name(format!("local-client-reader-{}", id.0))
        .spawn(move || {
            local_client_reader_loop(stream, config, tx);
        })?;

    Ok(writer)
}

// --- Factory implementations ---

use super::{
    InterfaceConfigData, InterfaceConfigError, InterfaceFactory, StartContext, StartResult,
};
use std::collections::HashMap;

/// Factory for `LocalServerInterface`.
pub struct LocalServerFactory;

impl InterfaceFactory for LocalServerFactory {
    fn type_name(&self) -> &str {
        "LocalServerInterface"
    }

    fn parse_config(
        &self,
        _name: &str,
        id: InterfaceId,
        params: &HashMap<String, String>,
    ) -> Result<Box<dyn InterfaceConfigData>, InterfaceConfigError> {
        let instance_name = params
            .get("instance_name")
            .cloned()
            .unwrap_or_else(|| "default".into());
        let port = params
            .get("port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(37428);

        Ok(Box::new(LocalServerConfig {
            instance_name,
            port,
            interface_id: id,
            use_af_unix: true,
        }))
    }

    fn start(
        &self,
        config: Box<dyn InterfaceConfigData>,
        ctx: StartContext,
    ) -> std::io::Result<StartResult> {
        let server_config = config.into_own::<LocalServerConfig>()?;

        let parent_id = server_config.interface_id;
        let (control, _) = start_server_with_template(
            server_config,
            ctx.tx,
            ctx.next_dynamic_id,
            Some(super::DynamicInterfaceTemplate {
                parent_id,
                interface_type: "LocalClientInterface".into(),
                ifac: ctx.ifac,
                mode: ctx.mode,
                gravity: ctx.gravity,
                // Upstream does not pass `hop_limiter` to these peers.
                hop_limiter: None,
                recursive_prs: ctx.recursive_prs,
                announces_from_internal: ctx.announces_from_internal,
                announces_to_internal: ctx.announces_to_internal,
                stamp_costs: ctx.stamp_costs,
                announce_limits: ctx.announce_limits,
            }),
        )?;
        Ok(StartResult::Listener {
            control: Some(control),
        })
    }
}

/// Factory for `LocalClientInterface`.
pub struct LocalClientFactory;

impl InterfaceFactory for LocalClientFactory {
    fn type_name(&self) -> &str {
        "LocalClientInterface"
    }

    fn parse_config(
        &self,
        _name: &str,
        id: InterfaceId,
        params: &HashMap<String, String>,
    ) -> Result<Box<dyn InterfaceConfigData>, InterfaceConfigError> {
        let instance_name = params
            .get("instance_name")
            .cloned()
            .unwrap_or_else(|| "default".into());
        let port = params
            .get("port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(37428);

        Ok(Box::new(LocalClientConfig {
            instance_name,
            port,
            interface_id: id,
            ..LocalClientConfig::default()
        }))
    }

    fn start(
        &self,
        config: Box<dyn InterfaceConfigData>,
        ctx: StartContext,
    ) -> std::io::Result<StartResult> {
        let client_config = config.into_own::<LocalClientConfig>()?;

        let id = client_config.interface_id;
        let name = client_config.name.clone();
        let info = InterfaceInfo {
            stamp_costs: Default::default(),
            id,
            name,
            mode: ctx.mode,
            gravity: ctx.gravity,
            recursive_prs: ctx.recursive_prs,
            announces_from_internal: ctx.announces_from_internal,
            announces_to_internal: ctx.announces_to_internal,
            out_capable: true,
            in_capable: true,
            bitrate: Some(BITRATE),
            airtime_profile: None,
            announce_rate_target: None,
            announce_rate_grace: 0,
            announce_rate_penalty: 0.0,
            announce_cap: rns_core::constants::ANNOUNCE_CAP,
            is_local_client: false,
            wants_tunnel: false,
            shared_medium: false,
            hop_limiter: None,
            tunnel_id: None,
            mtu: HW_MTU,
            mtu_upgradable: true,
            ingress_control: rns_core::transport::types::IngressControlConfig::disabled(),
            ia_freq: 0.0,
            ia_samples: 0,
            ip_freq: 0.0,
            op_freq: 0.0,
            op_samples: 0,
            started: crate::time::now(),
        };

        // Build the complete interface metadata before connecting: a local peer
        // can deliver an event as soon as the socket opens. The driver installs
        // this StartResult before it consumes queued interface events.
        let writer = start_client(client_config, ctx.tx)?;

        Ok(StartResult::Simple {
            control: None,
            id,
            info,
            writer,
            interface_type_name: "LocalInterface".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::sync::mpsc::RecvTimeoutError;

    #[cfg(target_os = "linux")]
    type TestClient = std::os::unix::net::UnixStream;

    #[cfg(not(target_os = "linux"))]
    type TestClient = TcpStream;

    fn connect_test_client(instance_name: &str, port: u16) -> TestClient {
        #[cfg(target_os = "linux")]
        {
            let _ = port;
            unix_socket::try_connect_unix(instance_name).unwrap()
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = instance_name;
            TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap()
        }
    }

    fn find_free_port() -> u16 {
        crate::test_support::port()
    }

    #[test]
    fn local_interface_metadata_uses_explicit_hardware_mtu() {
        let info = make_local_interface_info(InterfaceId(42));
        assert_eq!(info.bitrate, Some(1_000_000_000));
        assert_eq!(info.mtu, 262_144);
    }

    #[test]
    fn server_bind_tcp() {
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-bind");
        let (tx, _rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7000));

        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(70),
            use_af_unix: true,
        };

        // We force TCP by using a unique instance name that won't conflict
        // with any existing Unix socket
        start_server(config, tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));

        connect_test_client(&instance_name, port);
    }

    fn thread_named(prefix: &str) -> bool {
        std::fs::read_dir("/proc/self/task").unwrap().any(|task| {
            let comm = task.unwrap().path().join("comm");
            std::fs::read_to_string(comm).is_ok_and(|comm| comm.trim().starts_with(prefix))
        })
    }

    #[test]
    fn folded_server_serves_clients_on_the_driver_loop() {
        if !crate::engine::FOLD_IO {
            return;
        }
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-folded");
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7900));
        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(79),
            use_af_unix: true,
        };
        let control = start_server(config, tx.clone(), next_id).unwrap();
        let mut client = connect_test_client(&instance_name, port);

        // Registered, then written by the driver with no worker thread.
        let writer = match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::InterfaceUp(id, Some(writer), Some(_)) => {
                assert_eq!(id, InterfaceId(7900));
                writer
            }
            other => panic!("expected InterfaceUp, got {:?}", other),
        };
        assert!(writer.loop_socket().is_some());
        let (mut writer, _) =
            crate::interface::wrap_async_writer(writer, InterfaceId(7900), "local", tx, 16);
        assert!(!thread_named("local-unix-read"));
        assert!(!thread_named("local-reader-79"));
        assert!(!thread_named("iface-writer-79"));

        // A stopped listener leaves connected clients served.
        control.request_stop();
        let payload: Vec<u8> = (0..32).collect();
        client.write_all(&hdlc::frame(&payload)).unwrap();
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Frame {
                interface_id, data, ..
            } => {
                assert_eq!(interface_id, InterfaceId(7900));
                assert_eq!(&*data, &payload[..]);
            }
            other => panic!("expected Frame, got {:?}", other),
        }

        let outbound: Vec<u8> = (100..140).collect();
        writer.send_frame(&outbound).unwrap();
        writer.flush_pending();
        let mut decoder = frame_decoder(0);
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).unwrap();
        assert_eq!(decoder.feed(&buf[..n]), vec![outbound]);

        drop(client);
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::InterfaceDown(id) => assert_eq!(id, InterfaceId(7900)),
            other => panic!("expected InterfaceDown, got {:?}", other),
        }
    }

    #[test]
    fn server_accept_client() {
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-accept");
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7100));

        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(71),
            use_af_unix: true,
        };

        start_server(config, tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));

        connect_test_client(&instance_name, port);

        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::InterfaceUp(id, writer, info) => {
                assert_eq!(id, InterfaceId(7100));
                assert!(writer.is_some());
                assert!(info.is_some());
            }
            other => panic!("expected InterfaceUp, got {:?}", other),
        }
    }

    #[test]
    fn tcp_server_names_clients_after_their_port() {
        let port = find_free_port();
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7120));
        let config = LocalServerConfig {
            instance_name: crate::test_support::instance_name("test-tcp-names"),
            port,
            interface_id: InterfaceId(72),
            use_af_unix: false,
        };
        start_server(config, tx, next_id).unwrap();

        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let client_port = client.local_addr().unwrap().port();
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::InterfaceNames {
                id,
                display_name,
                short_name,
            } => {
                assert_eq!(id, InterfaceId(7120));
                assert_eq!(display_name, Some(format!("LocalInterface[{client_port}]")));
                assert_eq!(short_name, Some(client_port.to_string()));
            }
            other => panic!("expected InterfaceNames, got {:?}", other),
        }
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::InterfaceUp(id, Some(_), Some(_)) => assert_eq!(id, InterfaceId(7120)),
            other => panic!("expected InterfaceUp, got {:?}", other),
        }
    }

    #[test]
    fn server_stop_prevents_new_accepts() {
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-stop");
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7150));

        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(71),
            use_af_unix: true,
        };

        let control = start_server(config, tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));
        control.request_stop();
        thread::sleep(Duration::from_millis(120));

        #[cfg(target_os = "linux")]
        let connect_result = unix_socket::try_connect_unix(&instance_name);

        #[cfg(not(target_os = "linux"))]
        let connect_result = TcpStream::connect(format!("127.0.0.1:{}", port));

        if let Ok(stream) = connect_result {
            drop(stream);
        }

        match rx.recv_timeout(Duration::from_millis(200)) {
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {}
            other => panic!("expected no InterfaceUp after server stop, got {:?}", other),
        }
    }

    #[test]
    fn client_send_receive() {
        let port = find_free_port();
        let (server_tx, server_rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7200));

        let server_config = LocalServerConfig {
            instance_name: crate::test_support::instance_name("test-sr"),
            port,
            interface_id: InterfaceId(72),
            use_af_unix: true,
        };

        start_server(server_config, server_tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));

        // Connect client
        let (client_tx, client_rx) = crate::event::channel();
        let client_config = LocalClientConfig {
            name: "test-client".into(),
            instance_name: crate::test_support::instance_name("test-sr"),
            port,
            interface_id: InterfaceId(73),
            reconnect_wait: Duration::from_secs(1),
            use_af_unix: true,
        };

        let mut client_writer = start_client(client_config, client_tx).unwrap();

        // Get server-side InterfaceUp
        let event = server_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut server_writer = match event {
            Event::InterfaceUp(_, Some(w), Some(info)) => {
                assert!(info.is_local_client);
                w
            }
            other => panic!("expected InterfaceUp with writer, got {:?}", other),
        };

        // Get client-side InterfaceUp
        let event = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::InterfaceUp(id, _, _) => assert_eq!(id, InterfaceId(73)),
            other => panic!("expected InterfaceUp, got {:?}", other),
        }

        // Client sends to server
        let payload: Vec<u8> = (0..32).collect();
        client_writer.send_frame(&payload).unwrap();

        let event = server_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::Frame { data, .. } => assert_eq!(data, payload.into()),
            other => panic!("expected Frame, got {:?}", other),
        }

        // Server sends to client
        let payload2: Vec<u8> = (100..132).collect();
        server_writer.send_frame(&payload2).unwrap();

        let event = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::Frame { data, .. } => assert_eq!(data, payload2.into()),
            other => panic!("expected Frame, got {:?}", other),
        }
    }

    #[test]
    fn local_shared_instance_writer_is_exempt_from_egress_control() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let writer = LocalWriter {
            name: "test".into(),
            stream: server_stream,
            sleep_hold: None,
            transmit_buffer: TransmitBuffer::new(),
        };

        assert!(writer.egress_control().is_none());
        drop(client);
    }

    #[test]
    fn sleep_hold_drops_outbound_after_timeout_and_refresh_restores() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let sleep_hold = ClientSleepHold::new(Duration::from_millis(30));
        let mut writer = LocalWriter {
            name: "test".into(),
            stream: server_stream,
            sleep_hold: Some(sleep_hold.clone()),
            transmit_buffer: TransmitBuffer::new(),
        };

        writer.send_frame(b"live").unwrap();
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).unwrap();
        assert!(n > 0);

        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            writer
                .send_frame_confirmed(b"confirmed")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        writer.send_frame(b"drop").unwrap();
        let err = client.read(&mut buf).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "paused writer should not emit bytes, got {err:?}"
        );

        sleep_hold.refresh();
        writer.send_frame(b"again").unwrap();
        let n = client.read(&mut buf).unwrap();
        assert!(n > 0);
    }

    #[test]
    fn tcp_reader_refreshes_sleep_hold_on_inbound_data() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let writer_stream = server_stream.try_clone().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let sleep_hold = ClientSleepHold::new(Duration::from_millis(30));
        let reader_sleep_hold = sleep_hold.clone();
        let (tx, rx) = crate::event::channel();
        thread::spawn(move || {
            tcp_reader_loop(
                server_stream,
                InterfaceId(98),
                tx,
                Some(reader_sleep_hold),
                0,
            );
        });

        let mut writer = LocalWriter {
            name: "test".into(),
            stream: writer_stream,
            sleep_hold: Some(sleep_hold),
            transmit_buffer: TransmitBuffer::new(),
        };

        thread::sleep(Duration::from_millis(50));
        writer.send_frame(b"drop").unwrap();
        let mut buf = [0u8; 32];
        let err = client.read(&mut buf).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "paused writer should not emit bytes, got {err:?}"
        );

        let inbound = vec![0x42; constants::HEADER_MINSIZE + 1];
        client.write_all(&hdlc::frame(&inbound)).unwrap();
        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::Frame {
                interface_id,
                data,
                rssi: _,
                snr: _,
            } => {
                assert_eq!(interface_id, InterfaceId(98));
                assert_eq!(data, inbound.into());
            }
            other => panic!("expected Frame, got {:?}", other),
        }

        writer.send_frame(b"again").unwrap();
        let n = client.read(&mut buf).unwrap();
        assert!(n > 0);
    }

    #[test]
    fn physical_keepalive_loop_sends_empty_hdlc_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let writer: Box<dyn Writer> = Box::new(LocalWriter {
            name: "test".into(),
            stream: server_stream,
            sleep_hold: None,
            transmit_buffer: TransmitBuffer::new(),
        });
        spawn_physical_keepalive_loop(
            writer,
            InterfaceId(99),
            "test-local".into(),
            Duration::from_millis(10),
        );

        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [0x7E, 0x7E]);
    }

    #[test]
    fn multiple_local_clients() {
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-multi");
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7300));

        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(74),
            use_af_unix: true,
        };

        start_server(config, tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));

        let _client1 = connect_test_client(&instance_name, port);
        let _client2 = connect_test_client(&instance_name, port);

        let mut ids = Vec::new();
        for _ in 0..2 {
            let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            match event {
                Event::InterfaceUp(id, _, _) => ids.push(id),
                other => panic!("expected InterfaceUp, got {:?}", other),
            }
        }

        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn client_disconnect_detected() {
        let port = find_free_port();
        let instance_name = crate::test_support::instance_name("test-dc");
        let (tx, rx) = crate::event::channel();
        let next_id = Arc::new(AtomicU64::new(7400));

        let config = LocalServerConfig {
            instance_name: instance_name.clone(),
            port,
            interface_id: InterfaceId(75),
            use_af_unix: true,
        };

        start_server(config, tx, next_id).unwrap();
        thread::sleep(Duration::from_millis(50));

        #[cfg(target_os = "linux")]
        let client = unix_socket::try_connect_unix(&instance_name).unwrap();

        #[cfg(not(target_os = "linux"))]
        let client = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();

        // Drain InterfaceUp
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        // Disconnect
        drop(client);

        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(event, Event::InterfaceDown(_)),
            "expected InterfaceDown, got {:?}",
            event
        );
    }

    /// Connect a shared-instance client named `name` over TCP, end the
    /// instance's side (reset it with `reset`, else close it in order), and
    /// wait until the client reports the connection down.
    fn lose_shared_connection(name: &str, id: u64, reset: bool) {
        let port = find_free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (client_tx, client_rx) = crate::event::channel();
        let client_config = LocalClientConfig {
            name: name.into(),
            instance_name: format!("{name}-{port}"),
            port,
            interface_id: InterfaceId(id),
            reconnect_wait: Duration::from_secs(60),
            use_af_unix: false,
        };
        let writer = start_client(client_config, client_tx).unwrap();
        assert_eq!(writer.unrecoverable_send_failure(), Some(name));
        let (stream, _) = listener.accept().unwrap();
        let _ = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if reset {
            socket2::SockRef::from(&stream)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        }
        drop(stream);
        loop {
            if let Event::InterfaceDown(InterfaceId(down)) =
                client_rx.recv_timeout(Duration::from_secs(5)).unwrap()
            {
                if down == id {
                    return;
                }
            }
        }
    }

    #[test]
    fn a_shared_connection_read_error_ends_the_process_with_the_switch_on() {
        // Upstream tears a Local interface down on a read error, but
        // reconnects when the instance closes the connection.
        crate::interface::set_panic_on_interface_error(true);
        lose_shared_connection("local-closed", 77, false);
        assert_eq!(crate::interface::exits_for("local-closed"), 0);
        lose_shared_connection("local-reset", 78, true);
        assert_eq!(crate::interface::exits_for("local-reset"), 1);
    }

    #[test]
    fn client_reconnects_after_tcp_restart() {
        let port = find_free_port();
        let addr = format!("127.0.0.1:{}", port);
        let instance_name = format!("test-reconnect-{}", port);

        let listener1 = TcpListener::bind(&addr).unwrap();
        let (accepted1_tx, accepted1_rx) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener1.accept().unwrap();
            accepted1_tx.send(stream).unwrap();
        });

        let (client_tx, client_rx) = crate::event::channel();
        let client_config = LocalClientConfig {
            name: "test-client".into(),
            instance_name,
            port,
            interface_id: InterfaceId(76),
            reconnect_wait: Duration::from_millis(50),
            use_af_unix: false,
        };

        let _writer = start_client(client_config, client_tx).unwrap();
        let event = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            event,
            Event::InterfaceUp(InterfaceId(76), None, None)
        ));

        let stream1 = accepted1_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(stream1);

        let event = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(event, Event::InterfaceDown(InterfaceId(76))));

        let listener2 = TcpListener::bind(&addr).unwrap();
        let (accepted2_tx, accepted2_rx) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener2.accept().unwrap();
            accepted2_tx.send(stream).unwrap();
        });

        let mut reconnected_writer = None;
        for _ in 0..10 {
            let event = client_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            match event {
                Event::InterfaceUp(InterfaceId(76), writer, None) if writer.is_some() => {
                    reconnected_writer = writer;
                    break;
                }
                _ => {}
            }
        }

        let mut reconnected_writer = reconnected_writer.expect("missing reconnect writer");
        let mut stream2 = accepted2_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        reconnected_writer.send_frame(b"client->server").unwrap();
        stream2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 64];
        let n = stream2.read(&mut buf).unwrap();
        assert!(n > 0, "expected bytes from refreshed writer");
    }

    /// Whatever listens on the shared instance port is not the instance when
    /// it serves on its abstract socket: a client finds none there.
    #[cfg(target_os = "linux")]
    #[test]
    fn unix_client_ignores_a_listener_on_the_tcp_port() {
        let port = find_free_port();
        let _listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (tx, _rx) = crate::event::channel();
        let config = LocalClientConfig {
            name: "test-client".into(),
            instance_name: crate::test_support::instance_name("test-no-tcp"),
            port,
            interface_id: InterfaceId(77),
            reconnect_wait: Duration::from_millis(50),
            use_af_unix: true,
        };
        let error = start_client(config, tx).err().expect("connected over TCP");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_abstract_socket_helpers_work() {
        let instance_name = format!(
            "test-abstract-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        let listener = unix_socket::try_bind_unix(&instance_name).unwrap();
        let accept_thread = thread::spawn(move || listener.accept().unwrap().0);

        let mut client = unix_socket::try_connect_unix(&instance_name).unwrap();
        let mut server = accept_thread.join().unwrap();

        client.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn tcp_reader_delivers_frame_above_64k_sent_in_small_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();

        let (tx, rx) = crate::event::channel();
        thread::spawn(move || {
            tcp_reader_loop(server_stream, InterfaceId(97), tx, None, 0);
        });

        let payload: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        let framed = hdlc::frame(&payload);
        for chunk in framed.chunks(4096) {
            client.write_all(chunk).unwrap();
        }
        client.flush().unwrap();

        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Frame {
                interface_id, data, ..
            } => {
                assert_eq!(interface_id, InterfaceId(97));
                assert_eq!(data, payload.into());
            }
            other => panic!("expected Frame, got {:?}", other),
        }
    }

    #[test]
    fn frame_decoder_accepts_hw_mtu_frame_in_chunks() {
        let mut decoder = frame_decoder(0);
        let payload: Vec<u8> = (0..HW_MTU as usize).map(|i| (i % 253) as u8).collect();
        let framed = hdlc::frame(&payload);
        let mut frames = Vec::new();
        let mut invalid = Vec::new();
        for chunk in framed.chunks(4096) {
            let decoded = decoder.feed_with_diagnostics(chunk);
            frames.extend(decoded.frames);
            invalid.extend(decoded.invalid_frame_lengths);
        }
        assert_eq!(frames, vec![payload]);
        assert!(invalid.is_empty());
    }

    #[test]
    fn frame_decoder_drops_frame_above_hw_mtu_as_invalid() {
        let mut decoder = frame_decoder(0);
        let oversized = vec![0x42; HW_MTU as usize + 1];
        let valid = vec![0x24; constants::HEADER_MINSIZE + 1];
        let mut stream = hdlc::frame(&oversized);
        stream.extend_from_slice(&hdlc::frame(&valid));
        let mut frames = Vec::new();
        let mut invalid = Vec::new();
        for chunk in stream.chunks(4096) {
            let decoded = decoder.feed_with_diagnostics(chunk);
            frames.extend(decoded.frames);
            invalid.extend(decoded.invalid_frame_lengths);
        }
        assert_eq!(frames, vec![valid]);
        assert_eq!(invalid, vec![HW_MTU as usize + 1]);
    }

    #[test]
    fn frame_decoder_allows_template_ifac_bytes() {
        let ifac_size = 16;
        let mut decoder = frame_decoder(ifac_size);
        let payload = vec![0x11; HW_MTU as usize + ifac_size];
        let decoded = decoder.feed_with_diagnostics(&hdlc::frame(&payload));
        assert_eq!(decoded.frames, vec![payload]);
        assert!(decoded.invalid_frame_lengths.is_empty());
    }
}
