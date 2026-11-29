//! TCP client interface with HDLC framing.
//!
//! Matches Python `TCPClientInterface` from `TCPInterface.py`.

use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, AsRawFd};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rns_core::transport::types::InterfaceId;

use crate::event::{Event, EventSender, LoopContext, LoopSource, SourceStatus};
use crate::hdlc;
use crate::interface::stream_read::{read_stream_frames, StreamRead};
use crate::interface::{lock_or_recover, wait_while_active, ListenerControl, Writer};

/// Configuration for a TCP client interface.
///
/// Start from [`TcpClientConfig::new`] or `default()`: the config also
/// carries crate-private state it shares with the running interface.
#[derive(Debug, Clone)]
pub struct TcpClientConfig {
    /// Interface name from the config section.
    pub name: String,
    /// Host to connect to (`target_host`, default `127.0.0.1`).
    pub target_host: String,
    /// TCP port to connect to (`target_port`, default 4242).
    pub target_port: u16,
    /// Interface ID assigned by the node.
    pub interface_id: InterfaceId,
    /// Delay before each reconnection attempt (default 5 s).
    pub reconnect_wait: Duration,
    /// Reconnection attempts before the interface is reported down; `None` retries forever.
    pub max_reconnect_tries: Option<u32>,
    /// Timeout for each connection attempt (default 5 s).
    pub connect_timeout: Duration,
    /// Linux network interface to bind the socket to (e.g. "usb0").
    pub device: Option<String>,
    /// Interface bitrate; it also selects the hardware MTU tier, as upstream.
    pub bitrate: Option<u64>,
    /// Hardware MTU, overriding the bitrate tier.
    pub fixed_mtu: Option<u32>,
    /// Write buffered frames once the oldest has waited this long instead of
    /// at the end of the driver's pass (`flush_after_us`; see
    /// [`super::DEFAULT_FLUSH_AFTER`]).
    pub flush_after: Option<Duration>,
    /// Settings shared with the running interface, adjustable at runtime;
    /// loaded from the public fields when the interface starts.
    pub(crate) runtime: Arc<Mutex<TcpClientRuntime>>,
}

/// TCP client settings that can be changed while it runs.
#[derive(Debug, Clone)]
pub(crate) struct TcpClientRuntime {
    /// Delay before each reconnection attempt.
    pub reconnect_wait: Duration,
    /// Reconnection attempts before the interface is reported down; `None` retries forever.
    pub max_reconnect_tries: Option<u32>,
    /// Timeout for each connection attempt.
    pub connect_timeout: Duration,
}

impl TcpClientRuntime {
    /// Runtime settings taken from `config`.
    pub(crate) fn from_config(config: &TcpClientConfig) -> Self {
        Self {
            reconnect_wait: config.reconnect_wait,
            max_reconnect_tries: config.max_reconnect_tries,
            connect_timeout: config.connect_timeout,
        }
    }
}

/// Driver-side handle to a running TCP client's runtime settings.
#[derive(Debug, Clone)]
pub(crate) struct TcpClientRuntimeConfigHandle {
    /// Name of the TCP client interface.
    pub interface_name: String,
    /// Live settings shared with the interface.
    pub runtime: Arc<Mutex<TcpClientRuntime>>,
    /// Settings at startup, reported as the defaults.
    pub startup: TcpClientRuntime,
}

impl Default for TcpClientConfig {
    fn default() -> Self {
        let mut config = TcpClientConfig {
            name: String::new(),
            target_host: "127.0.0.1".into(),
            target_port: 4242,
            interface_id: InterfaceId(0),
            reconnect_wait: Duration::from_secs(5),
            max_reconnect_tries: None,
            connect_timeout: Duration::from_secs(5),
            device: None,
            bitrate: None,
            fixed_mtu: None,
            flush_after: super::DEFAULT_FLUSH_AFTER,
            runtime: Arc::new(Mutex::new(TcpClientRuntime {
                reconnect_wait: Duration::from_secs(5),
                max_reconnect_tries: None,
                connect_timeout: Duration::from_secs(5),
            })),
        };
        let startup = TcpClientRuntime::from_config(&config);
        config.runtime = Arc::new(Mutex::new(startup));
        config
    }
}

impl TcpClientConfig {
    /// Load the reconnect settings of the public fields into the runtime
    /// state shared with the driver, so the interface starts with them
    /// however the config was built.
    pub(crate) fn sync_runtime(&self) {
        *lock_or_recover(&self.runtime, "tcp client runtime") = TcpClientRuntime::from_config(self);
    }

    /// A client named `name` with id `interface_id` that connects to
    /// `target_host`:`target_port`, with the defaults otherwise. Change the
    /// other public fields on the result.
    pub fn new(
        name: impl Into<String>,
        interface_id: InterfaceId,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        Self {
            name: name.into(),
            interface_id,
            target_host: target_host.into(),
            target_port,
            ..Self::default()
        }
    }
}

/// Writer that sends HDLC-framed data over a TCP stream.
struct TcpWriter {
    /// The interface's name, for `panic_on_interface_error`.
    name: String,
    stream: TcpStream,
    /// Reused encoding buffer for coalesced writes.
    scratch: Vec<u8>,
    flush_after: Option<Duration>,
}

impl Writer for TcpWriter {
    fn send_frame(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(&hdlc::frame(data))
    }

    fn send_frames(&mut self, frames: &[crate::interface::FrameBytes]) -> io::Result<()> {
        hdlc::write_frames(&mut self.stream, frames, &mut self.scratch)
    }

    fn loop_socket(&self) -> Option<std::os::fd::RawFd> {
        Some(self.stream.as_raw_fd())
    }

    fn loop_flush_after(&self) -> Option<Duration> {
        self.flush_after
    }

    fn shutdown(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    /// Upstream tears a TCP client down on a failed send.
    fn unrecoverable_send_failure(&self) -> Option<&str> {
        Some(&self.name)
    }
}

/// Set TCP_NODELAY, keepalive and (on Linux) keepalive tuning and user
/// timeout options. Shared by outbound client sockets and sockets accepted
/// by the TCP server.
pub(crate) fn set_socket_options(stream: &TcpStream) -> io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    // Linux-specific keepalive tuning and user timeout
    #[cfg(target_os = "linux")]
    {
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(5))
                .with_interval(Duration::from_secs(2))
                .with_retries(12),
        )?;
        socket.set_tcp_user_timeout(Some(Duration::from_millis(24_000)))?;
    }
    Ok(())
}

/// Try to connect to the target host:port with timeout.
fn try_connect(config: &TcpClientConfig, underlay_mark: Option<u32>) -> io::Result<TcpStream> {
    let runtime = lock_or_recover(&config.runtime, "tcp client runtime").clone();
    let addr_str = format!("{}:{}", config.target_host, config.target_port);
    let addr = addr_str
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses resolved"))?;

    #[cfg(target_os = "linux")]
    let stream = if config.device.is_some() || underlay_mark.is_some() {
        super::connect_tcp_with_options(
            &addr,
            config.device.as_deref(),
            underlay_mark,
            runtime.connect_timeout,
        )?
    } else {
        TcpStream::connect_timeout(&addr, runtime.connect_timeout)?
    };
    #[cfg(not(target_os = "linux"))]
    let stream = TcpStream::connect_timeout(&addr, runtime.connect_timeout)?;
    set_socket_options(&stream)?;
    Ok(stream)
}

/// Connect and start the reader thread. Returns the writer for the driver.
#[cfg(test)]
pub(crate) fn start(config: TcpClientConfig, tx: EventSender) -> io::Result<Box<dyn Writer>> {
    start_with_ifac(config, tx, 0, None)
}

#[cfg(test)]
fn start_with_ifac(
    config: TcpClientConfig,
    tx: EventSender,
    ifac_size: usize,
    underlay_mark: Option<u32>,
) -> io::Result<Box<dyn Writer>> {
    start_with_ifac_control(config, tx, ifac_size, underlay_mark).map(|(writer, _)| writer)
}

fn start_with_ifac_control(
    config: TcpClientConfig,
    tx: EventSender,
    ifac_size: usize,
    underlay_mark: Option<u32>,
) -> io::Result<(Box<dyn Writer>, ListenerControl)> {
    config.sync_runtime();
    let control = ListenerControl::new();
    let stream = match try_connect(&config, underlay_mark) {
        Ok(stream) => stream,
        Err(error) => {
            // Like upstream, an unreachable target leaves the interface
            // registered but offline and keeps retrying in the background;
            // the reconnect brings the writer in with its InterfaceUp.
            log::error!(
                "Initial connection for {} could not be established: {}",
                config.name,
                error
            );
            let wait = lock_or_recover(&config.runtime, "tcp client runtime").reconnect_wait;
            log::error!(
                "Leaving unconnected and retrying connection in {} seconds.",
                wait.as_secs_f64()
            );
            let link = Arc::new(ClientLink {
                config,
                tx,
                ifac_size,
                underlay_mark,
                control: control.clone(),
            });
            thread::Builder::new()
                .name(format!("tcp-reconn-{}", link.config.interface_id.0))
                .spawn(move || link.reconnect_loop())?;
            return Ok((Box::new(super::UnavailableWriter), control));
        }
    };
    let writer_stream = stream.try_clone()?;

    let id = config.interface_id;
    let flush_after = config.flush_after;
    // Initial connect: writer is None because it's returned directly to the caller
    let _ = tx.send(Event::InterfaceUp(id, None, None));

    let link = Arc::new(ClientLink {
        config,
        tx,
        ifac_size,
        underlay_mark,
        control: control.clone(),
    });
    if let Err(error) = link.serve(stream) {
        let _ = link.tx.send(Event::InterfaceDown(id));
        return Err(error);
    }

    Ok((
        Box::new(TcpWriter {
            name: link.config.name.clone(),
            stream: writer_stream,
            scratch: Vec::new(),
            flush_after,
        }),
        control,
    ))
}

/// What a client connection needs across reconnects.
struct ClientLink {
    config: TcpClientConfig,
    tx: EventSender,
    ifac_size: usize,
    underlay_mark: Option<u32>,
    control: ListenerControl,
}

impl ClientLink {
    /// Read `stream` on the driver thread from now on.
    fn serve(self: &Arc<Self>, stream: TcpStream) -> io::Result<()> {
        let source = ReaderSource {
            stream,
            decoder: hdlc::Decoder::reticulum(
                super::tcp_frame_limit(super::tcp_hardware_mtu(
                    self.config.bitrate,
                    self.config.fixed_mtu,
                )),
                self.ifac_size,
            ),
            link: Arc::clone(self),
        };
        self.tx.register_source(
            crate::interface::loop_writer::read_key(self.config.interface_id),
            Box::new(source),
        )
    }

    /// Report the connection down and reconnect on a thread of its own,
    /// which exits once the new connection is served on the driver (or
    /// reconnecting gives up or is stopped).
    fn connection_lost(self: &Arc<Self>) {
        let id = self.config.interface_id;
        let _ = self.tx.push_from_loop([Event::InterfaceDown(id)]);
        let link = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name(format!("tcp-reconn-{}", id.0))
            .spawn(move || link.reconnect_loop());
        if let Err(error) = spawned {
            log::error!(
                "[{}] cannot start reconnecting, giving up: {}",
                self.config.name,
                error
            );
        }
    }

    fn reconnect_loop(self: Arc<Self>) {
        loop {
            let Some(stream) = reconnect(&self.config, &self.tx, self.underlay_mark, &self.control)
            else {
                if !self.control.should_stop() {
                    log::error!("[{}] reconnection failed, giving up", self.config.name);
                    // Upstream: max_reconnect_tries reached tears it down.
                    crate::interface::unrecoverable(&self.config.name);
                }
                return;
            };
            match self.serve(stream) {
                Ok(()) => return,
                Err(error) => {
                    log::warn!(
                        "[{}] cannot read the new connection: {}",
                        self.config.name,
                        error
                    );
                    let _ = self.tx.send(Event::InterfaceDown(self.config.interface_id));
                }
            }
        }
    }
}

/// The connected socket, read on the driver thread.
struct ReaderSource {
    stream: TcpStream,
    decoder: hdlc::Decoder,
    link: Arc<ClientLink>,
}

impl LoopSource for ReaderSource {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }

    fn stopped(&self) -> bool {
        self.link.control.should_stop()
    }

    fn on_ready(&mut self, cx: &mut LoopContext<'_>) -> SourceStatus {
        let link = &self.link;
        if link.control.should_stop() {
            return SourceStatus::Remove;
        }
        let name = &link.config.name;
        match read_stream_frames(
            self.stream.as_raw_fd(),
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
                log::warn!("[{}] connection closed", name);
                link.connection_lost();
                SourceStatus::Remove
            }
            StreamRead::Failed(error) => {
                log::warn!("[{}] read error: {}", name, error);
                link.connection_lost();
                SourceStatus::Remove
            }
            StreamRead::DriverGone => SourceStatus::Remove,
        }
    }
}

/// Attempt to reconnect with retry logic. Returns the new reader stream on success.
/// Sends the new writer to the driver via InterfaceUp event.
fn reconnect(
    config: &TcpClientConfig,
    tx: &EventSender,
    underlay_mark: Option<u32>,
    control: &ListenerControl,
) -> Option<TcpStream> {
    let mut attempts = 0u32;
    loop {
        let runtime = lock_or_recover(&config.runtime, "tcp client runtime").clone();
        if !wait_while_active(control, runtime.reconnect_wait) {
            return None;
        }
        attempts += 1;

        if let Some(max) = runtime.max_reconnect_tries {
            if attempts > max {
                let _ = tx.send(Event::InterfaceDown(config.interface_id));
                return None;
            }
        }

        log::info!("[{}] reconnect attempt {} ...", config.name, attempts);

        match try_connect(config, underlay_mark) {
            Ok(new_stream) => {
                if control.should_stop() {
                    return None;
                }
                // Clone the stream: one for the reader, one for the writer
                let writer_stream = match new_stream.try_clone() {
                    Ok(s) => s,
                    Err(e) => {
                        log::warn!("[{}] failed to clone stream: {}", config.name, e);
                        continue;
                    }
                };
                log::info!("[{}] reconnected", config.name);
                // Send new writer to the driver so it can replace the stale one
                let new_writer: Box<dyn Writer> = Box::new(TcpWriter {
                    name: config.name.clone(),
                    stream: writer_stream,
                    scratch: Vec::new(),
                    flush_after: config.flush_after,
                });
                let _ = tx.send(Event::InterfaceUp(
                    config.interface_id,
                    Some(new_writer),
                    None,
                ));
                return Some(new_stream);
            }
            Err(e) => {
                log::warn!("[{}] reconnect failed: {}", config.name, e);
            }
        }
    }
}

// --- Factory implementation ---

use super::{
    InterfaceConfigData, InterfaceConfigError, InterfaceFactory, StartContext, StartResult,
};
use rns_core::transport::types::InterfaceInfo;
use std::collections::HashMap;

/// Factory for `TCPClientInterface`.
pub struct TcpClientFactory;

impl InterfaceFactory for TcpClientFactory {
    fn type_name(&self) -> &str {
        "TCPClientInterface"
    }

    fn parse_config(
        &self,
        name: &str,
        id: InterfaceId,
        params: &HashMap<String, String>,
    ) -> Result<Box<dyn InterfaceConfigData>, InterfaceConfigError> {
        let target_host = params
            .get("target_host")
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".into());
        let target_port = params
            .get("target_port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4242);
        let (bitrate, fixed_mtu) = super::parse_tcp_rate_params(params)?;
        let flush_after = super::parse_flush_after(params)?;
        let defaults = TcpClientConfig::default();
        // As upstream, retry forever unless max_reconnect_tries is set.
        let max_reconnect_tries = match params.get("max_reconnect_tries") {
            Some(value) => Some(parse_int_param::<u32>(
                "max_reconnect_tries",
                value,
                0,
                "a non-negative integer",
            )?),
            None => defaults.max_reconnect_tries,
        };
        // As upstream, connect_timeout must be an integer but every attempt
        // uses the 5 s INITIAL_CONNECT_TIMEOUT: upstream stores the value and
        // never applies it.
        if let Some(value) = params.get("connect_timeout") {
            parse_int_param::<i64>("connect_timeout", value, i64::MIN, "an integer")?;
        }

        let config = TcpClientConfig {
            name: name.to_string(),
            target_host,
            target_port,
            interface_id: id,
            max_reconnect_tries,
            device: params.get("device").cloned(),
            bitrate,
            fixed_mtu,
            flush_after,
            ..defaults
        };
        config.sync_runtime();
        Ok(Box::new(config))
    }

    fn start(
        &self,
        config: Box<dyn InterfaceConfigData>,
        ctx: StartContext,
    ) -> io::Result<StartResult> {
        let tcp_config = config.into_own::<TcpClientConfig>()?;

        let id = tcp_config.interface_id;
        let name = tcp_config.name.clone();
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
            bitrate: Some(super::tcp_bitrate(tcp_config.bitrate)),
            airtime_profile: None,
            announce_rate_target: None,
            announce_rate_grace: 0,
            announce_rate_penalty: 0.0,
            announce_cap: rns_core::constants::ANNOUNCE_CAP,
            is_local_client: false,
            // A dialing client synthesizes a tunnel on each connect, so the
            // server can keep its paths across reconnects. Each connect
            // sends `InterfaceUp`, whose handler sends the synthesis as the
            // first frame (upstream ad6c709e writes it while connecting).
            // rns-rs has no KISS-framed TCP client, which upstream exempts.
            wants_tunnel: true,
            shared_medium: false,
            hop_limiter: None,
            tunnel_id: None,
            mtu: super::tcp_hardware_mtu(tcp_config.bitrate, tcp_config.fixed_mtu),
            mtu_upgradable: true,
            ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
            ia_freq: 0.0,
            ia_samples: 0,
            ip_freq: 0.0,
            op_freq: 0.0,
            op_samples: 0,
            started: crate::time::now(),
        };

        let ifac_size = ctx.ifac.as_ref().map(|ifac| ifac.size).unwrap_or(0);
        let (writer, control) =
            start_with_ifac_control(tcp_config, ctx.tx, ifac_size, ctx.underlay_mark)?;

        Ok(StartResult::Simple {
            control: Some(control),
            id,
            info,
            writer,
            interface_type_name: "TCPClientInterface".to_string(),
        })
    }
}

/// Parse the integer config value `value` of `key`, which must be at least
/// `min`. Upstream fails to create an interface whose integer option does
/// not parse.
fn parse_int_param<T: std::str::FromStr + PartialOrd>(
    key: &'static str,
    value: &str,
    min: T,
    expected: &str,
) -> Result<T, InterfaceConfigError> {
    value
        .trim()
        .parse::<T>()
        .ok()
        .filter(|parsed| *parsed >= min)
        .ok_or_else(|| {
            InterfaceConfigError::invalid_value(
                key,
                format!("invalid TCP client {key} '{value}' (expected {expected})"),
            )
        })
}

pub(crate) fn tcp_client_runtime_handle_from_config(
    config: &TcpClientConfig,
) -> TcpClientRuntimeConfigHandle {
    TcpClientRuntimeConfigHandle {
        interface_name: config.name.clone(),
        runtime: Arc::clone(&config.runtime),
        startup: TcpClientRuntime::from_config(config),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn detach_stops_idle_tcp_reader_without_reconnect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (tx, rx) = crate::event::channel();
        let control = ListenerControl::new();
        let link = Arc::new(ClientLink {
            config: TcpClientConfig {
                name: "detach-test".into(),
                interface_id: InterfaceId(75),
                ..Default::default()
            },
            tx,
            ifac_size: 0,
            underlay_mark: None,
            control: control.clone(),
        });
        link.serve(server).unwrap();
        control.request_stop();
        rx.sweep_stopped_sources();

        // The reader closed its socket and did not report or reconnect.
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(std::io::Read::read(&mut client, &mut buf).unwrap(), 0);
        assert!(rx.try_recv().is_err());
        drop(link);
    }

    #[test]
    fn a_reconnected_client_is_read_on_the_receiving_thread() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();
        let config = TcpClientConfig {
            interface_id: InterfaceId(76),
            ..make_config(port)
        };
        let _writer = start(config, tx).unwrap();
        let (first, _) = listener.accept().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Event::InterfaceUp(InterfaceId(76), None, _)
        ));
        drop(first);
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::InterfaceDown(InterfaceId(76))
        ));
        let (mut second, _) = listener.accept().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::InterfaceUp(InterfaceId(76), Some(_), _)
        ));
        let payload: Vec<u8> = (0..32).collect();
        second.write_all(&hdlc::frame(&payload)).unwrap();
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Frame { data, .. } => assert_eq!(data, payload.into()),
            other => panic!("expected Frame, got {:?}", other),
        }
        // The reconnect thread exits once the new socket is served here.
        let reconnecting = || {
            std::fs::read_dir("/proc/self/task")
                .unwrap()
                .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
                .any(|name| name.trim_end() == "tcp-reconn-76")
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while reconnecting() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!reconnecting());
    }

    #[test]
    fn an_unreachable_target_at_startup_is_retried_in_the_background() {
        let port = find_free_port();
        let (tx, rx) = crate::event::channel();
        let config = TcpClientConfig {
            interface_id: InterfaceId(77),
            max_reconnect_tries: None,
            runtime: Arc::new(Mutex::new(TcpClientRuntime {
                max_reconnect_tries: None,
                ..TcpClientRuntime::from_config(&make_config(port))
            })),
            ..make_config(port)
        };
        let mut writer = start(config, tx).unwrap();
        assert_eq!(
            writer.send_frame(b"x").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());

        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (_server, _) = listener.accept().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::InterfaceUp(InterfaceId(77), Some(_), None)
        ));
    }

    #[test]
    fn reconnect_settings_set_on_a_new_config_reach_the_interface() {
        // Set on the public fields after construction, as a library user
        // does, the reconnect settings are the ones the interface runs with.
        let port = find_free_port();
        let (tx, rx) = crate::event::channel();
        let mut config = TcpClientConfig::new("lib-tcp", InterfaceId(78), "127.0.0.1", port);
        config.reconnect_wait = Duration::from_millis(50);
        config.max_reconnect_tries = Some(1);
        config.connect_timeout = Duration::from_millis(700);
        let runtime = Arc::clone(&config.runtime);
        let _writer = start(config, tx).unwrap();
        {
            let runtime = runtime.lock().unwrap();
            assert_eq!(runtime.reconnect_wait, Duration::from_millis(50));
            assert_eq!(runtime.max_reconnect_tries, Some(1));
            assert_eq!(runtime.connect_timeout, Duration::from_millis(700));
        }
        // Nothing listens: one retry after 50 ms, then it gives up, long
        // before the default 5 s wait would have passed.
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::InterfaceDown(InterfaceId(78))
        ));
    }

    #[test]
    fn parse_config_reads_the_reconnect_settings() {
        let parse = |pairs: &[(&str, &str)]| {
            let params: HashMap<String, String> = pairs
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            TcpClientFactory
                .parse_config("uplink", InterfaceId(5), &params)
                .map(|config| *config.into_any().downcast::<TcpClientConfig>().unwrap())
                .map_err(|error| error.to_string())
        };

        let config = parse(&[]).unwrap();
        assert_eq!(config.max_reconnect_tries, None);
        assert_eq!(config.connect_timeout, Duration::from_secs(5));

        let config = parse(&[("max_reconnect_tries", "3"), ("connect_timeout", " 12 ")]).unwrap();
        assert_eq!(config.max_reconnect_tries, Some(3));
        // As upstream, a valid connect_timeout is not applied.
        assert_eq!(config.connect_timeout, Duration::from_secs(5));
        // The runtime state and the runtime-config defaults follow them.
        let handle = tcp_client_runtime_handle_from_config(&config);
        for runtime in [handle.runtime.lock().unwrap().clone(), handle.startup] {
            assert_eq!(runtime.max_reconnect_tries, Some(3));
            assert_eq!(runtime.connect_timeout, Duration::from_secs(5));
            assert_eq!(runtime.reconnect_wait, Duration::from_secs(5));
        }
        assert_eq!(
            parse(&[("max_reconnect_tries", "0")])
                .unwrap()
                .max_reconnect_tries,
            Some(0)
        );

        for value in ["fish", "-1", "2.5", ""] {
            assert_eq!(
                parse(&[("max_reconnect_tries", value)]).unwrap_err(),
                format!(
                    "invalid TCP client max_reconnect_tries '{value}' (expected a non-negative integer)"
                )
            );
        }
        for value in ["-1", "0"] {
            assert!(parse(&[("connect_timeout", value)]).is_ok(), "{value}");
        }
        for value in ["fish", "2.5"] {
            assert_eq!(
                parse(&[("connect_timeout", value)]).unwrap_err(),
                format!("invalid TCP client connect_timeout '{value}' (expected an integer)")
            );
        }
    }

    use std::net::TcpListener;
    use std::time::Duration;

    fn find_free_port() -> u16 {
        crate::test_support::port()
    }

    fn make_config(port: u16) -> TcpClientConfig {
        TcpClientConfig {
            name: format!("test-tcp-{}", port),
            target_host: "127.0.0.1".into(),
            target_port: port,
            interface_id: InterfaceId(1),
            reconnect_wait: Duration::from_millis(100),
            max_reconnect_tries: Some(2),
            connect_timeout: Duration::from_secs(2),
            runtime: Arc::new(Mutex::new(TcpClientRuntime {
                reconnect_wait: Duration::from_millis(100),
                max_reconnect_tries: Some(2),
                connect_timeout: Duration::from_secs(2),
            })),
            flush_after: None,
            device: None,
            bitrate: None,
            fixed_mtu: None,
        }
    }

    #[test]
    fn connect_to_listener() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();

        let config = make_config(port);
        let _writer = start(config, tx).unwrap();

        // Accept the connection
        let _server_stream = listener.accept().unwrap();

        // Should receive InterfaceUp event
        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(event, Event::InterfaceUp(InterfaceId(1), _, _)));
    }

    #[test]
    fn receive_frame() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();

        let config = make_config(port);
        let _writer = start(config, tx).unwrap();

        let (mut server_stream, _) = listener.accept().unwrap();

        // Drain the InterfaceUp event
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        // Send an HDLC frame from server (>= 19 bytes payload)
        let payload: Vec<u8> = (0..32).collect();
        let framed = hdlc::frame(&payload);
        server_stream.write_all(&framed).unwrap();

        // Should receive Frame event
        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::Frame {
                interface_id,
                data,
                rssi: _,
                snr: _,
            } => {
                assert_eq!(interface_id, InterfaceId(1));
                assert_eq!(data, payload.into());
            }
            other => panic!("expected Frame, got {:?}", other),
        }
    }

    #[test]
    fn reader_enforces_upstream_frame_bounds_and_ifac_allowance() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();
        let ifac_size = 8;

        let config = make_config(port);
        let _writer = start_with_ifac(config, tx, ifac_size, None).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Event::InterfaceUp(_, _, _)
        ));

        // The exact Reticulum header minimum is invalid; the next valid frame
        // must still be recovered from the same stream.
        server_stream
            .write_all(&hdlc::frame(&[0x11; rns_core::constants::HEADER_MINSIZE]))
            .unwrap();
        let minimum_valid = vec![0x22; rns_core::constants::HEADER_MINSIZE + 1];
        server_stream
            .write_all(&hdlc::frame(&minimum_valid))
            .unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::Frame { data, .. } if data == minimum_valid.into()
        ));

        // IFAC bytes are part of the on-wire frame allowance.
        let maximum_valid = vec![0x33; crate::interface::tcp_params::TCP_BASE_HW_MTU + ifac_size];
        server_stream
            .write_all(&hdlc::frame(&maximum_valid))
            .unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Event::Frame { data, .. } if data == maximum_valid.into()
        ));

        // An oversized frame is discarded and cannot poison the next frame.
        server_stream
            .write_all(&hdlc::frame(&vec![
                0x44;
                crate::interface::tcp_params::TCP_BASE_HW_MTU + ifac_size
                    + 1
            ]))
            .unwrap();
        let recovery = vec![0x55; rns_core::constants::HEADER_MINSIZE + 1];
        server_stream.write_all(&hdlc::frame(&recovery)).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Event::Frame { data, .. } if data == recovery.into()
        ));
    }

    #[test]
    fn reader_takes_frames_up_to_a_larger_hardware_mtu() {
        // A 512 KiB fixed_mtu negotiates 512 KiB links, so frames above
        // upstream's 262,144-byte base must be read, as upstream does.
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();
        let mut config = make_config(port);
        config.fixed_mtu = Some(524_288);
        let _writer = start(config, tx).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Event::InterfaceUp(_, _, _)
        ));

        let large = vec![0x66; 524_288];
        server_stream.write_all(&hdlc::frame(&large)).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Event::Frame { data, .. } if data == large.into()
        ));
    }

    #[test]
    fn send_frame() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, _rx) = crate::event::channel();

        let config = make_config(port);
        let mut writer = start(config, tx).unwrap();

        let (mut server_stream, _) = listener.accept().unwrap();
        server_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Send a frame via writer
        let payload: Vec<u8> = (0..24).collect();
        writer.send_frame(&payload).unwrap();

        // Read from server side
        let mut buf = [0u8; 256];
        let n = server_stream.read(&mut buf).unwrap();
        let expected = hdlc::frame(&payload);
        assert_eq!(&buf[..n], &expected[..]);
    }

    #[test]
    fn multiple_frames() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();

        let config = make_config(port);
        let _writer = start(config, tx).unwrap();

        let (mut server_stream, _) = listener.accept().unwrap();

        // Drain InterfaceUp
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        // Send multiple frames
        let payloads: Vec<Vec<u8>> = (0..3)
            .map(|i| (0..24).map(|j| j + i * 50).collect())
            .collect();
        for p in &payloads {
            server_stream.write_all(&hdlc::frame(p)).unwrap();
        }

        // Should receive all frames
        for expected in &payloads {
            let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            match event {
                Event::Frame { data, .. } => assert_eq!(&*data, &expected[..]),
                other => panic!("expected Frame, got {:?}", other),
            }
        }
    }

    #[test]
    fn split_across_reads() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, rx) = crate::event::channel();

        let config = make_config(port);
        let _writer = start(config, tx).unwrap();

        let (mut server_stream, _) = listener.accept().unwrap();

        // Drain InterfaceUp
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        // Send frame in two parts
        let payload: Vec<u8> = (0..32).collect();
        let framed = hdlc::frame(&payload);
        let mid = framed.len() / 2;

        server_stream.write_all(&framed[..mid]).unwrap();
        server_stream.flush().unwrap();
        thread::sleep(Duration::from_millis(50));
        server_stream.write_all(&framed[mid..]).unwrap();
        server_stream.flush().unwrap();

        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match event {
            Event::Frame { data, .. } => assert_eq!(data, payload.into()),
            other => panic!("expected Frame, got {:?}", other),
        }
    }

    #[test]
    fn reconnect_on_close() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        listener.set_nonblocking(false).unwrap();
        let (tx, rx) = crate::event::channel();

        let config = make_config(port);
        let _writer = start(config, tx).unwrap();

        // Accept first connection and immediately close it
        let (server_stream, _) = listener.accept().unwrap();

        // Drain InterfaceUp
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        drop(server_stream);

        // Should get InterfaceDown
        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(event, Event::InterfaceDown(InterfaceId(1))));

        // Accept the reconnection
        let _server_stream2 = listener.accept().unwrap();

        // Should get InterfaceUp again
        let event = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(event, Event::InterfaceUp(InterfaceId(1), _, _)));
    }

    #[test]
    fn socket_options() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();

        let stream = try_connect(&make_config(port), None).unwrap();
        let _server = listener.accept().unwrap();

        // Verify TCP_NODELAY is set
        let fd = stream.as_raw_fd();
        let mut val: libc::c_int = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &mut val as *mut _ as *mut libc::c_void,
                &mut len,
            );
        }
        assert_eq!(val, 1, "TCP_NODELAY should be 1");
    }

    #[test]
    fn connect_timeout() {
        // Use a non-routable address to trigger timeout
        let config = TcpClientConfig {
            name: "timeout-test".into(),
            target_host: "192.0.2.1".into(), // TEST-NET, non-routable
            target_port: 12345,
            interface_id: InterfaceId(99),
            reconnect_wait: Duration::from_millis(100),
            max_reconnect_tries: Some(0),
            connect_timeout: Duration::from_millis(500),
            device: None,
            bitrate: None,
            fixed_mtu: None,
            flush_after: None,
            runtime: Arc::new(Mutex::new(TcpClientRuntime {
                reconnect_wait: Duration::from_millis(100),
                max_reconnect_tries: Some(0),
                connect_timeout: Duration::from_millis(500),
            })),
        };

        let start_time = std::time::Instant::now();
        let result = try_connect(&config, None);
        let elapsed = start_time.elapsed();

        assert!(result.is_err());
        // Should timeout roughly around 500ms, definitely under 5s
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    fn a_client_that_gives_up_reconnecting_ends_the_process_with_the_switch_on() {
        // Upstream tears a client down once max_reconnect_tries is reached.
        crate::interface::set_panic_on_interface_error(true);
        let port = find_free_port();
        let mut config = make_config(port);
        config.name = format!("tcp-gives-up-{port}");
        {
            let mut runtime = config.runtime.lock().unwrap();
            runtime.reconnect_wait = Duration::from_millis(10);
            runtime.max_reconnect_tries = Some(1);
        }
        let name = config.name.clone();
        let (tx, rx) = crate::event::channel();
        // Nothing listens: the client starts unconnected and retries.
        let _writer = start(config, tx).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while crate::interface::exits_for(&name) == 0 {
            assert!(std::time::Instant::now() < deadline, "never gave up");
            // Receiving runs the client on the test's event loop.
            let _ = rx.recv_timeout(Duration::from_millis(10));
        }
        assert_eq!(crate::interface::exits_for(&name), 1);
    }

    #[test]
    fn a_stopped_client_does_not_end_the_process() {
        crate::interface::set_panic_on_interface_error(true);
        let port = find_free_port();
        let mut config = make_config(port);
        config.name = format!("tcp-stopped-{port}");
        {
            let mut runtime = config.runtime.lock().unwrap();
            runtime.reconnect_wait = Duration::from_millis(50);
            runtime.max_reconnect_tries = Some(1);
        }
        let name = config.name.clone();
        let (tx, _rx) = crate::event::channel();
        let (_writer, control) = start_with_ifac_control(config, tx, 0, None).unwrap();
        control.request_stop();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(crate::interface::exits_for(&name), 0);
    }

    #[test]
    fn a_client_writer_names_itself_for_panic_on_interface_error() {
        let port = find_free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, _rx) = crate::event::channel();
        let config = make_config(port);
        let name = config.name.clone();
        let writer = start(config, tx).unwrap();
        let _server = listener.accept().unwrap();
        assert_eq!(writer.unrecoverable_send_failure(), Some(name.as_str()));
    }

    #[test]
    fn tcp_client_wants_a_tunnel() {
        // Upstream's TCPClientInterface synthesizes a tunnel on each connect.
        let port = find_free_port();
        let _listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
        let (tx, _rx) = crate::event::channel();
        let mut params = HashMap::new();
        params.insert("target_host".to_string(), "127.0.0.1".to_string());
        params.insert("target_port".to_string(), port.to_string());
        let config = TcpClientFactory
            .parse_config("dialer", InterfaceId(77), &params)
            .unwrap();
        let result = TcpClientFactory
            .start(config, crate::interface::test_start_context(tx))
            .unwrap();
        let StartResult::Simple { info, control, .. } = result else {
            panic!("expected a simple interface");
        };
        assert!(info.wants_tunnel);
        if let Some(control) = control {
            control.request_stop();
        }
    }
}
