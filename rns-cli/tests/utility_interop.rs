use std::fs::{self, OpenOptions};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rns_net::pickle::PickleValue;
use rns_net::rpc::derive_auth_key;
use rns_net::rpc::{RpcAddr, RpcClient};

/// Every instance here, Python or Rust, stamps the announces and path
/// requests it emits (upstream 51fa8413, 1.6.1); the config file cannot turn
/// that off, so the targets are kept low enough to grind at once. The costs
/// match: a stamp below the receiver's cost is invalid and stays in the
/// announce's app data, where discovery would read it as its own. Earlier
/// releases read the section and stamp nothing by default.
const CHEAP_STAMPS: &str = "[stamps]\n  destination_value = 8\n  destination_cost = 8\n  \
                            pr_value = 8\n  pr_cost = 8\n\n";

/// [`CHEAP_STAMPS`] for an instance whose announces must reach a
/// stamp-enforcing peer: 1.6.0 stamps them only when configured to, 1.6.1
/// and rns-rs by default.
const CHEAP_STAMPS_EMITTED: &str = "[stamps]\n  stamp_destinations = Yes\n  \
                                    destination_value = 8\n  destination_cost = 8\n  \
                                    pr_value = 8\n  pr_cost = 8\n\n";

const START_TIMEOUT: Duration = Duration::from_secs(10);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(45);
const FILE_SETTLE_TIMEOUT: Duration = Duration::from_secs(10);
static HARNESS_START_LOCK: Mutex<()> = Mutex::new(());

/// Ports handed to test daemons: below Linux's ephemeral range (32768 and
/// up by default), so that no outgoing connection, from this test or any
/// other running at the same time, takes one as its source port between the
/// reservation's release and the daemon binding it. A port bound with
/// `127.0.0.1:0` came from that range, and was lost that way now and then
/// ("Address already in use", or a daemon that never came up).
const TEST_PORTS: std::ops::Range<u32> = 20_000..32_000;

struct TcpPortReservation {
    listener: TcpListener,
}

impl TcpPortReservation {
    /// The next port of [`TEST_PORTS`] that nothing holds, held until
    /// dropped. Each process starts at an offset of its own and goes through
    /// the range in turn, so tests here never get the same port twice.
    fn new() -> Self {
        static NEXT: OnceLock<AtomicU32> = OnceLock::new();
        let span = TEST_PORTS.end - TEST_PORTS.start;
        let next =
            NEXT.get_or_init(|| AtomicU32::new(std::process::id().wrapping_mul(7919) % span));
        for _ in 0..span {
            let port = TEST_PORTS.start + next.fetch_add(1, Ordering::Relaxed) % span;
            let port = u16::try_from(port).expect("test ports fit in u16");
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                return Self { listener };
            }
        }
        panic!("no free TCP test port in {TEST_PORTS:?}");
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }
}

struct ProcessGuard {
    child: Child,
    log: PathBuf,
}

impl ProcessGuard {
    fn assert_running(&mut self, name: &str) {
        if let Some(status) = self.child.try_wait().expect("poll child") {
            panic!(
                "{name} exited early with {status}:\n{}",
                fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Harness {
    root: tempfile::TempDir,
    client_config: PathBuf,
    listener_config: PathBuf,
    client_home: PathBuf,
    listener_home: PathBuf,
    client_control_port: u16,
    listener_control_port: u16,
    client_instance: String,
    listener_instance: String,
    /// Whether listeners wait until the client daemon learns their path. A
    /// filtering client daemon only learns it once a client asks for it.
    wait_for_client_paths: bool,
    _client_daemon: ProcessGuard,
    _listener_daemon: ProcessGuard,
}

impl Harness {
    fn start(label: &str) -> Self {
        Self::start_with_client_sections(label, "")
    }

    /// Start with extra config sections, such as `[filter]`, for the
    /// client-side shared instance.
    fn start_with_client_sections(label: &str, client_sections: &str) -> Self {
        // rnsd is a separate process, so the test cannot hand a bound listener
        // directly to it. Retain every reservation until its owning daemon is
        // ready to start, and serialize the short release/spawn handoff across
        // parallel harnesses in this test binary.
        let _startup_guard = HARNESS_START_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = tempfile::tempdir().expect("temporary integration directory");
        let client_config = root.path().join("client-reticulum");
        let listener_config = root.path().join("listener-reticulum");
        let client_home = root.path().join("client-home");
        let listener_home = root.path().join("listener-home");
        for directory in [
            &client_config,
            &listener_config,
            &client_home,
            &listener_home,
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        let client_shared_reservation = TcpPortReservation::new();
        let listener_shared_reservation = TcpPortReservation::new();
        let client_control_reservation = TcpPortReservation::new();
        let listener_control_reservation = TcpPortReservation::new();
        let transport_reservation = TcpPortReservation::new();
        let client_shared_port = client_shared_reservation.port();
        let listener_shared_port = listener_shared_reservation.port();
        let client_control_port = client_control_reservation.port();
        let listener_control_port = listener_control_reservation.port();
        let transport_port = transport_reservation.port();
        let client_instance = format!("utility-{label}-client-{}", std::process::id());
        let listener_instance = format!("utility-{label}-listener-{}", std::process::id());
        fs::write(
            listener_config.join("config"),
            format!(
                "{CHEAP_STAMPS}[reticulum]\n\
                 enable_transport = Yes\n\
                 share_instance = Yes\n\
                 instance_name = {listener_instance}\n\
                 shared_instance_port = {listener_shared_port}\n\
                 instance_control_port = {listener_control_port}\n\
                 discover_interfaces = No\n\
                 panic_on_interface_error = Yes\n\n\
                 [interfaces]\n\
                   [[utility server]]\n\
                     type = TCPServerInterface\n\
                     enabled = Yes\n\
                     listen_ip = 127.0.0.1\n\
                     listen_port = {transport_port}\n"
            ),
        )
        .unwrap();
        fs::write(
            client_config.join("config"),
            format!(
                "{CHEAP_STAMPS}[reticulum]\n\
                 enable_transport = Yes\n\
                 share_instance = Yes\n\
                 instance_name = {client_instance}\n\
                 shared_instance_port = {client_shared_port}\n\
                 instance_control_port = {client_control_port}\n\
                 discover_interfaces = No\n\
                 panic_on_interface_error = Yes\n\n\
                 {client_sections}\n\
                 [interfaces]\n\
                   [[utility client]]\n\
                     type = TCPClientInterface\n\
                     enabled = Yes\n\
                     target_host = 127.0.0.1\n\
                     target_port = {transport_port}\n"
            ),
        )
        .unwrap();

        let listener_log = root.path().join("listener-rnsd.log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_rnsd"));
        command.args(["--config", &listener_config.to_string_lossy()]);
        command.env("HOME", &listener_home);
        drop(listener_shared_reservation);
        drop(listener_control_reservation);
        drop(transport_reservation);
        let mut listener_daemon = spawn_logged(command, &listener_log);
        wait_for_rpc(
            &listener_instance,
            listener_control_port,
            &mut listener_daemon,
            "listener RPC",
        );
        wait_for_port(transport_port, &mut listener_daemon, "transport listener");

        let client_log = root.path().join("client-rnsd.log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_rnsd"));
        command.args(["--config", &client_config.to_string_lossy()]);
        command.env("HOME", &client_home);
        drop(client_shared_reservation);
        drop(client_control_reservation);
        let mut client_daemon = spawn_logged(command, &client_log);
        wait_for_rpc(
            &client_instance,
            client_control_port,
            &mut client_daemon,
            "client RPC",
        );
        thread::sleep(Duration::from_millis(250));

        Self {
            root,
            client_config,
            listener_config,
            client_home,
            listener_home,
            client_control_port,
            listener_control_port,
            client_instance,
            listener_instance,
            wait_for_client_paths: client_sections.is_empty(),
            _client_daemon: client_daemon,
            _listener_daemon: listener_daemon,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn rust_command(&self, binary: &str, side: Side) -> Command {
        let executable = match binary {
            "rncp" => env!("CARGO_BIN_EXE_rncp"),
            "rnsh" => env!("CARGO_BIN_EXE_rnsh"),
            "rnx" => env!("CARGO_BIN_EXE_rnx"),
            "rnpath" => env!("CARGO_BIN_EXE_rnpath"),
            _ => panic!("unknown Rust utility {binary}"),
        };
        let mut command = Command::new(executable);
        command.env("HOME", self.home(side));
        command
    }

    fn python_command(&self, utility: &str) -> Command {
        let mut command = Command::new("python3");
        command.args(["-m", &format!("RNS.Utilities.{utility}")]);
        command.env("PYTHONUNBUFFERED", "1");
        command
    }

    fn common_args(&self, identity: &Path, side: Side) -> [String; 4] {
        [
            "--config".into(),
            self.config(side).to_string_lossy().into_owned(),
            "-i".into(),
            identity.to_string_lossy().into_owned(),
        ]
    }

    fn destination(
        &self,
        implementation: Implementation,
        utility: &str,
        identity: &Path,
    ) -> String {
        let mut command = match implementation {
            Implementation::Rust => self.rust_command(utility, Side::Listener),
            Implementation::Python => self.python_command(utility),
        };
        command.args(self.common_args(identity, Side::Listener));
        command.arg("--print-identity");
        let output = run(command);
        assert_success(&output, "print listener identity");
        parse_destination(&output)
    }

    fn listener(
        &self,
        implementation: Implementation,
        utility: &str,
        identity: &Path,
        destination: &str,
        extra: &[String],
    ) -> ProcessGuard {
        let mut command = match implementation {
            Implementation::Rust => self.rust_command(utility, Side::Listener),
            Implementation::Python => self.python_command(utility),
        };
        // The default log level does not show the informational readiness
        // line the harness waits for (upstream's, and so this
        // implementation's).
        command.arg("--verbose");
        command.args(self.common_args(identity, Side::Listener));
        command.arg("--listen");
        command.args(extra);
        let log = self.path(&format!("{utility}-{implementation:?}-listener.log"));
        let mut listener = spawn_logged(command, &log);
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            listener.assert_running(&format!("{implementation:?} {utility} listener"));
            let text = fs::read_to_string(&log).unwrap_or_default();
            let lower = text.to_ascii_lowercase();
            let upstream_rncp_ready = utility == "rncp"
                // rncp logs its readiness line at LOG_INFO, which the default
                // level does not show (both implementations, as upstream).
                // This warning is emitted after the destination is created
                // and immediately before its fetch handler is registered.
                && lower.contains("allowing unauthenticated fetch requests");
            if lower.contains("listening") || upstream_rncp_ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "listener did not become ready:\n{text}"
            );
            thread::sleep(Duration::from_millis(25));
        }
        // Upstream prints its readiness line immediately before issuing a
        // one-shot announce. Confirm that the client daemon has learned the
        // path, explicitly requesting it when the announce was missed under
        // CI load, before starting a short-lived utility client.
        if self.wait_for_client_paths {
            self.wait_for_client_path(destination, &listener);
        }
        listener
    }

    /// The client daemon's RPC address and key.
    fn client_rpc(&self) -> (RpcAddr, [u8; 32]) {
        self.daemon_rpc(
            &self.client_config,
            &self.client_instance,
            self.client_control_port,
        )
    }

    /// The listener daemon's RPC address and key.
    fn listener_rpc(&self) -> (RpcAddr, [u8; 32]) {
        self.daemon_rpc(
            &self.listener_config,
            &self.listener_instance,
            self.listener_control_port,
        )
    }

    /// The RPC address and key of the daemon run from `config`.
    fn daemon_rpc(&self, config: &Path, instance: &str, control_port: u16) -> (RpcAddr, [u8; 32]) {
        let identity_path = config.join("storage").join("identities").join("identity");
        let identity = rns_net::storage::load_identity(&identity_path)
            .unwrap_or_else(|error| panic!("load daemon identity: {error}"));
        let auth_key = derive_auth_key(
            &identity
                .get_private_key()
                .expect("daemon identity has a private key"),
        );
        let address = RpcAddr::local(instance.to_string(), control_port);
        (address, auth_key)
    }

    /// Wait until the listener daemon has a path to `destination`, without
    /// asking for it: a shared client announces a destination it registers
    /// to its instance a quarter of a second later, as upstream does.
    fn wait_for_listener_path(&self, destination: &str, listener: &ProcessGuard) {
        let destination = parse_destination_hash(destination);
        let (address, auth_key) = self.listener_rpc();
        let deadline = Instant::now() + START_TIMEOUT;
        while !query_has_path(&address, &auth_key, &destination).unwrap_or(false) {
            assert!(
                Instant::now() < deadline,
                "listener daemon did not learn its client's destination:\nlistener:\n{}\nlistener daemon:\n{}",
                fs::read_to_string(&listener.log).unwrap_or_default(),
                fs::read_to_string(&self._listener_daemon.log).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn wait_for_client_path(&self, destination: &str, listener: &ProcessGuard) {
        let destination = parse_destination_hash(destination);
        let (address, auth_key) = self.client_rpc();
        let deadline = Instant::now() + START_TIMEOUT;
        let mut requested = false;
        loop {
            if query_has_path(&address, &auth_key, &destination).unwrap_or(false) {
                return;
            }
            if !requested {
                request_path(&address, &auth_key, &destination)
                    .unwrap_or_else(|error| panic!("request listener path: {error}"));
                requested = true;
            }
            assert!(
                Instant::now() < deadline,
                "client daemon did not learn listener path:\nlistener:\n{}\nclient daemon:\n{}\nlistener daemon:\n{}",
                fs::read_to_string(&listener.log).unwrap_or_default(),
                fs::read_to_string(&self._client_daemon.log).unwrap_or_default(),
                fs::read_to_string(&self._listener_daemon.log).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn config(&self, side: Side) -> &Path {
        match side {
            Side::Client => &self.client_config,
            Side::Listener => &self.listener_config,
        }
    }

    fn home(&self, side: Side) -> &Path {
        match side {
            Side::Client => &self.client_home,
            Side::Listener => &self.listener_home,
        }
    }

    fn rnsh_command(&self, side: Side, app_config: &Path, identity: &Path) -> Command {
        let mut command = self.rust_command("rnsh", side);
        command
            .arg("--config")
            .arg(app_config)
            .arg("--rnsconfig")
            .arg(self.config(side))
            .arg("--identity")
            .arg(identity);
        command
    }
}

#[derive(Debug, Clone, Copy)]
enum Implementation {
    Rust,
    Python,
}

#[derive(Debug, Clone, Copy)]
enum Side {
    Client,
    Listener,
}

/// Wait for a daemon's RPC server, reached as its clients reach it: the
/// abstract socket of `instance` on Linux, else TCP `port`.
///
/// A Python shared instance opens its shared instance socket before it
/// loads or creates `storage/transport_identity`, and its RPC key is derived
/// from that identity. A Python utility started in between runs the same
/// load-or-create on the same file, so both processes can each create an
/// identity, with the daemon keeping its own in memory while the file holds
/// the other's: every later client then derives a key the daemon rejects
/// ("digest received was wrong"). The RPC server only listens once the
/// daemon's identity is on disk, so wait for it before starting clients.
/// Reads a file an rncp listener received. The sender exits once the
/// resource is proved, and the listener proves before it saves the file,
/// so the file can appear a moment after the sender returns.
fn read_received(path: &Path, expected: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let data = fs::read(path).unwrap_or_default();
        if data == expected || Instant::now() >= deadline {
            return data;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_rpc(instance: &str, port: u16, process: &mut ProcessGuard, description: &str) {
    let address = RpcAddr::local(instance, port);
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if address.accepts_connections().is_ok() {
            return;
        }
        process.assert_running("rnsd");
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description} of {instance}:\n{}",
            fs::read_to_string(&process.log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_port(port: u16, process: &mut ProcessGuard, description: &str) {
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        process.assert_running("rnsd");
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description} on {port}:\n{}",
            fs::read_to_string(&process.log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn parse_destination_hash(destination: &str) -> [u8; 16] {
    assert_eq!(destination.len(), 32, "invalid destination hash");
    let mut hash = [0u8; 16];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&destination[index * 2..index * 2 + 2], 16)
            .expect("destination hash is hexadecimal");
    }
    hash
}

fn query_has_path(
    address: &RpcAddr,
    auth_key: &[u8; 32],
    destination: &[u8; 16],
) -> Result<bool, String> {
    let mut client =
        RpcClient::connect(address, auth_key).map_err(|error| format!("RPC connect: {error}"))?;
    let response = client
        .call(&PickleValue::Dict(vec![
            (
                PickleValue::String("get".into()),
                PickleValue::String("next_hop".into()),
            ),
            (
                PickleValue::String("destination_hash".into()),
                PickleValue::Bytes(destination.to_vec()),
            ),
        ]))
        .map_err(|error| format!("RPC call: {error}"))?;
    Ok(response.as_bytes().is_some_and(|bytes| bytes.len() == 16))
}

fn request_path(
    address: &RpcAddr,
    auth_key: &[u8; 32],
    destination: &[u8; 16],
) -> Result<(), String> {
    let mut client =
        RpcClient::connect(address, auth_key).map_err(|error| format!("RPC connect: {error}"))?;
    client
        .call(&PickleValue::Dict(vec![(
            PickleValue::String("request_path".into()),
            PickleValue::Bytes(destination.to_vec()),
        )]))
        .map_err(|error| format!("RPC call: {error}"))?;
    Ok(())
}

fn spawn_logged(mut command: Command, log: &Path) -> ProcessGuard {
    let stdout = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(log)
        .unwrap();
    let stderr = stdout.try_clone().unwrap();
    command.stdout(Stdio::from(stdout));
    command.stderr(Stdio::from(stderr));
    let child = command
        .spawn()
        .unwrap_or_else(|error| panic!("failed to spawn {:?}: {error}", command.get_program()));
    ProcessGuard {
        child,
        log: log.to_path_buf(),
    }
}

fn run(mut command: Command) -> Output {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("failed to spawn {program}: {error}"));
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        if child.try_wait().expect("poll command").is_some() {
            return child.wait_with_output().expect("collect command output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("collect timed-out output");
            panic!(
                "{program} timed out ({} stdout bytes):\nstdout prefix:\n{}\nstderr:\n{}",
                output.stdout.len(),
                String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(4096)]),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn assert_success(output: &Output, operation: &str) {
    assert!(
        output.status.success(),
        "{operation} failed with {}:\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_success_with_process(
    output: &Output,
    operation: &str,
    process: &ProcessGuard,
    harness: &Harness,
) {
    assert!(
        output.status.success(),
        "{operation} failed with {}:\nstdout:\n{}\nstderr:\n{}\nlistener:\n{}\nclient daemon:\n{}\nlistener daemon:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&process.log).unwrap_or_default(),
        fs::read_to_string(&harness._client_daemon.log).unwrap_or_default(),
        fs::read_to_string(&harness._listener_daemon.log).unwrap_or_default()
    );
}

fn parse_destination(output: &Output) -> String {
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for line in text.lines().filter(|line| line.contains("Listening on")) {
        if let (Some(start), Some(end)) = (line.rfind('<'), line.rfind('>')) {
            let hash = &line[start + 1..end];
            if hash.len() == 32 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return hash.to_string();
            }
        }
        if let Some(hash) = line.split_whitespace().last() {
            let hash = hash.trim_matches(['<', '>']);
            if hash.len() == 32 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return hash.to_string();
            }
        }
    }
    panic!("could not parse destination from:\n{text}");
}

fn patterned_file(path: &Path, size: usize) -> Vec<u8> {
    let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    fs::write(path, &data).unwrap();
    data
}

fn assert_file_contents(path: &Path, expected: &[u8]) {
    // A sender can observe Resource completion immediately before the receiver's
    // event loop persists the completed temporary file. Allow that asynchronous
    // handoff to settle instead of racing the listener under CI load.
    let deadline = Instant::now() + FILE_SETTLE_TIMEOUT;
    loop {
        match fs::read(path) {
            Ok(actual) if actual == expected => return,
            result if Instant::now() >= deadline => match result {
                Ok(actual) => {
                    let first_difference = actual
                        .iter()
                        .zip(expected)
                        .position(|(actual, expected)| actual != expected);
                    panic!(
                        "file contents differ after waiting {FILE_SETTLE_TIMEOUT:?}: actual length {}, expected length {}, first differing byte {:?}",
                        actual.len(),
                        expected.len(),
                        first_difference
                    );
                }
                Err(error) => panic!(
                    "{} did not become readable within {FILE_SETTLE_TIMEOUT:?}: {error}",
                    path.display()
                ),
            },
            _ => thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn rncp_send(
    harness: &Harness,
    implementation: Implementation,
    identity: &Path,
    source: &Path,
    destination: &str,
) -> Output {
    let mut command = match implementation {
        Implementation::Rust => harness.rust_command("rncp", Side::Client),
        Implementation::Python => harness.python_command("rncp"),
    };
    command.args(harness.common_args(identity, Side::Client));
    command.args(["-w", "30", "-S"]);
    command.arg(source);
    command.arg(destination);
    run(command)
}

fn rncp_fetch(
    harness: &Harness,
    implementation: Implementation,
    identity: &Path,
    requested: &str,
    destination: &str,
    save: &Path,
) -> Output {
    let mut command = match implementation {
        Implementation::Rust => harness.rust_command("rncp", Side::Client),
        Implementation::Python => harness.python_command("rncp"),
    };
    command.args(harness.common_args(identity, Side::Client));
    command.args(["-f", "-S", "-w", "30", "-s"]);
    command.arg(save);
    command.arg(requested);
    command.arg(destination);
    run(command)
}

fn rnx_execute(
    harness: &Harness,
    implementation: Implementation,
    identity: &Path,
    destination: &str,
    marker: &str,
) -> Output {
    rnx_execute_command(
        harness,
        implementation,
        identity,
        destination,
        &format!("/bin/printf {marker}"),
    )
}

fn rnx_execute_command(
    harness: &Harness,
    implementation: Implementation,
    identity: &Path,
    destination: &str,
    remote_command: &str,
) -> Output {
    let mut command = match implementation {
        Implementation::Rust => harness.rust_command("rnx", Side::Client),
        Implementation::Python => harness.python_command("rnx"),
    };
    command.args(harness.common_args(identity, Side::Client));
    command.args(["-w", "30"]);
    command.arg(destination);
    command.arg(remote_command);
    run(command)
}

fn assert_large_rnx_response(output: &Output, operation: &str) {
    assert_success(output, operation);
    assert!(
        output.stdout.len() > 3_000 && String::from_utf8_lossy(&output.stdout).contains("1000"),
        "{operation} did not return the expected Resource-sized output"
    );
}

#[test]
fn rust_rncp_send_and_fetch_end_to_end() {
    let harness = Harness::start("rust-rncp");
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("client.identity");
    let receive = harness.path("receive");
    let fetch_jail = harness.path("jail");
    let fetched = harness.path("fetched");
    fs::create_dir_all(&receive).unwrap();
    fs::create_dir_all(&fetch_jail).unwrap();
    fs::create_dir_all(&fetched).unwrap();
    let source = harness.path("streaming.bin");
    let source_data = patterned_file(&source, 2 * 1024 * 1024 + 73_001);
    let fetch_source = fetch_jail.join("fetch.bin");
    let fetch_data = patterned_file(&fetch_source, 131_071);
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let listener_args = vec![
        "--no-auth".into(),
        "--allow-fetch".into(),
        "--jail".into(),
        fetch_jail.to_string_lossy().into_owned(),
        "--save".into(),
        receive.to_string_lossy().into_owned(),
        "-b".into(),
        "1".into(),
    ];
    let _listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &listener_args,
    );

    let sent = rncp_send(
        &harness,
        Implementation::Rust,
        &client_identity,
        &source,
        &destination,
    );
    assert_success(&sent, "Rust rncp send");
    assert_file_contents(&receive.join("streaming.bin"), &source_data);

    let mut fetch = harness.rust_command("rncp", Side::Client);
    fetch.args(harness.common_args(&client_identity, Side::Client));
    fetch.args(["--fetch", "--silent", "--timeout", "30", "--save"]);
    fetch.arg(&fetched);
    fetch.arg("fetch.bin");
    fetch.arg(&destination);
    let fetched_output = run(fetch);
    assert_success(&fetched_output, "Rust rncp fetch");
    assert_file_contents(&fetched.join("fetch.bin"), &fetch_data);
}

#[test]
fn rust_rnx_executes_end_to_end() {
    let harness = Harness::start("rust-rnx");
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("client.identity");
    let destination = harness.destination(Implementation::Rust, "rnx", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rnx",
        &listener_identity,
        &destination,
        &["--noauth".into()],
    );
    let output = rnx_execute(
        &harness,
        Implementation::Rust,
        &client_identity,
        &destination,
        "rust-rnx-ok",
    );
    assert_success(&output, "Rust rnx execution");
    assert!(String::from_utf8_lossy(&output.stdout).contains("rust-rnx-ok"));
    let large = rnx_execute_command(
        &harness,
        Implementation::Rust,
        &client_identity,
        &destination,
        "/usr/bin/seq 1 1000",
    );
    assert_large_rnx_response(&large, "Rust rnx Resource response");
}

#[test]
fn rust_rnsh_delivers_burst_output_and_reuses_listener() {
    const OUTPUT_SIZE: usize = 16 * 1024;

    let harness = Harness::start("rust-rnsh-backpressure");
    let listener_identity = harness.path("rnsh-listener.identity");
    let client_identity = harness.path("rnsh-client.identity");
    let listener_app_config = harness.path("rnsh-listener");
    let client_app_config = harness.path("rnsh-client");
    // As upstream's, rnsh logs creating its config directory to stdout,
    // which the sessions below carry.
    fs::create_dir_all(&listener_app_config).unwrap();
    fs::create_dir_all(&client_app_config).unwrap();

    let mut identity_command =
        harness.rnsh_command(Side::Listener, &listener_app_config, &listener_identity);
    identity_command.args(["--listen", "--print-identity"]);
    let identity_output = run(identity_command);
    // As upstream's, rnsh exits 1 after printing its identity.
    assert_eq!(
        identity_output.status.code(),
        Some(1),
        "print rnsh listener identity: {identity_output:?}"
    );
    let destination = parse_destination(&identity_output);

    let mut listener_command =
        harness.rnsh_command(Side::Listener, &listener_app_config, &listener_identity);
    listener_command.args([
        // Debug, where the channel backpressure is logged.
        "-vv",
        "--listen",
        "--no-auth",
        "--announce",
        "0",
        "--",
        "/bin/sh",
    ]);
    let listener_log = harness.path("rnsh-listener.log");
    let mut listener = spawn_logged(listener_command, &listener_log);
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        listener.assert_running("rnsh listener");
        if fs::read_to_string(&listener_log)
            .unwrap_or_default()
            .contains("rnsh listening for commands on")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rnsh listener did not become ready:\n{}",
            fs::read_to_string(&listener_log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(25));
    }
    harness.wait_for_client_path(&destination, &listener);

    let mut burst = harness.rnsh_command(Side::Client, &client_app_config, &client_identity);
    burst.args([
        &destination,
        "--",
        "/bin/sh",
        "-c",
        &format!("head -c {OUTPUT_SIZE} /dev/zero"),
    ]);
    let burst_output = run(burst);
    assert_success_with_process(&burst_output, "rnsh burst output", &listener, &harness);
    assert_eq!(burst_output.stdout.len(), OUTPUT_SIZE);
    assert!(burst_output.stdout.iter().all(|byte| *byte == 0));
    assert!(
        fs::read_to_string(listener_app_config.join("logfile"))
            .unwrap_or_default()
            .contains("Channel send failed: NotReady"),
        "burst did not exercise channel backpressure"
    );
    // Upstream's ListenerSession logs each session it starts.
    assert!(
        fs::read_to_string(listener_app_config.join("logfile"))
            .unwrap_or_default()
            .contains("] [Info]     Session started for Outlet on <"),
        "no session line"
    );
    listener.assert_running("rnsh listener after burst output");

    let mut followup = harness.rnsh_command(Side::Client, &client_app_config, &client_identity);
    followup.args([&destination, "--", "/bin/printf", "rnsh-still-available"]);
    let followup_output = run(followup);
    assert_success_with_process(
        &followup_output,
        "rnsh follow-up session",
        &listener,
        &harness,
    );
    assert_eq!(followup_output.stdout, b"rnsh-still-available");
}

/// An rnsh listener started without `--announce` never announces, but its
/// destination is still reachable through its shared instance from a client
/// of another instance: the listener announces it to its instance as a path
/// response when it registers it.
#[test]
fn rust_rnsh_listener_without_announce_is_reachable() {
    let harness = Harness::start("rust-rnsh-unannounced");
    let listener_identity = harness.path("rnsh-listener.identity");
    let client_identity = harness.path("rnsh-client.identity");
    let listener_app_config = harness.path("rnsh-listener");
    let client_app_config = harness.path("rnsh-client");
    fs::create_dir_all(&listener_app_config).unwrap();
    fs::create_dir_all(&client_app_config).unwrap();

    let mut identity_command =
        harness.rnsh_command(Side::Listener, &listener_app_config, &listener_identity);
    identity_command.args(["--listen", "--print-identity"]);
    let identity_output = run(identity_command);
    // As upstream's, rnsh exits 1 after printing its identity.
    assert_eq!(
        identity_output.status.code(),
        Some(1),
        "print rnsh listener identity: {identity_output:?}"
    );
    let destination = parse_destination(&identity_output);

    let mut listener_command =
        harness.rnsh_command(Side::Listener, &listener_app_config, &listener_identity);
    listener_command.args(["-vv", "--listen", "--no-auth", "--", "/bin/sh"]);
    let listener_log = harness.path("rnsh-listener.log");
    let mut listener = spawn_logged(listener_command, &listener_log);
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        listener.assert_running("rnsh listener");
        if fs::read_to_string(&listener_log)
            .unwrap_or_default()
            .contains("rnsh listening for commands on")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rnsh listener did not become ready:\n{}",
            fs::read_to_string(&listener_log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(25));
    }

    // The listener's instance learns the destination from the path response
    // the listener sends it a quarter of a second after registering it, as
    // upstream's does. A path request reaching the instance before that is
    // passed to its local clients, and their answer is relayed only to a
    // request made once the path was known, also as upstream's: wait for it.
    harness.wait_for_listener_path(&destination, &listener);

    // The client rnsh requests the path itself, through its own instance.
    let mut session = harness.rnsh_command(Side::Client, &client_app_config, &client_identity);
    session.args([&destination, "--", "/bin/printf", "rnsh-unannounced"]);
    let output = run(session);
    assert_success_with_process(&output, "rnsh session", &listener, &harness);
    assert_eq!(output.stdout, b"rnsh-unannounced");
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rncp_client_sends_to_rust_listener() {
    let harness = Harness::start("python-to-rust-rncp");
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("python-client.identity");
    let receive = harness.path("receive");
    let jail = harness.path("jail");
    let fetched = harness.path("fetched");
    fs::create_dir_all(&receive).unwrap();
    fs::create_dir_all(&jail).unwrap();
    fs::create_dir_all(&fetched).unwrap();
    let source = harness.path("python-send.bin");
    let expected = patterned_file(&source, 196_613);
    let fetch_source = jail.join("rust-fetch.bin");
    let fetch_expected = patterned_file(&fetch_source, 98_309);
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "--allow-fetch".into(),
            "--jail".into(),
            jail.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );
    let output = rncp_send(
        &harness,
        Implementation::Python,
        &client_identity,
        &source,
        &destination,
    );
    assert_success(&output, "Python rncp to Rust listener");
    assert_eq!(
        read_received(&receive.join("python-send.bin"), &expected),
        expected
    );
    let output = rncp_fetch(
        &harness,
        Implementation::Python,
        &client_identity,
        "rust-fetch.bin",
        &destination,
        &fetched,
    );
    assert_success(&output, "Python rncp fetch from Rust listener");
    assert_eq!(
        fs::read(fetched.join("rust-fetch.bin")).unwrap(),
        fetch_expected
    );
}

/// A file of `size` bytes that does not compress, so a transfer carries
/// every byte.
fn incompressible_file(path: &Path, size: usize) -> Vec<u8> {
    let mut state = 0x2545_f491u32;
    let data: Vec<u8> = (0..size)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    fs::write(path, &data).unwrap();
    data
}

/// A Resource of several segments, each with several hashmap updates,
/// crosses between Rust and Python in both directions.
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn large_rncp_transfers_cross_between_rust_and_python() {
    for (sender, listener_side, name) in [
        (
            Implementation::Rust,
            Implementation::Python,
            "rust-to-python-large",
        ),
        (
            Implementation::Python,
            Implementation::Rust,
            "python-to-rust-large",
        ),
    ] {
        let harness = Harness::start(name);
        let listener_identity = harness.path("listener.identity");
        let client_identity = harness.path("client.identity");
        let receive = harness.path("receive");
        fs::create_dir_all(&receive).unwrap();
        let source = harness.path("large.bin");
        // Three segments of upstream's largest efficient size.
        let expected = incompressible_file(&source, 2 * 1024 * 1024 + 300_007);
        let destination = harness.destination(listener_side, "rncp", &listener_identity);
        let listener = harness.listener(
            listener_side,
            "rncp",
            &listener_identity,
            &destination,
            &[
                "--no-auth".into(),
                "--save".into(),
                receive.to_string_lossy().into_owned(),
                "-b".into(),
                "1".into(),
            ],
        );
        let output = rncp_send(&harness, sender, &client_identity, &source, &destination);
        assert_success_with_process(&output, name, &listener, &harness);
        assert_eq!(
            read_received(&receive.join("large.bin"), &expected),
            expected
        );
    }
}

/// Upstream 825c2e19: a shared instance with `[filter] required_only`
/// drops announces of destination types no local application asked for.
const REQUIRED_ONLY_FILTER: &str = "[filter]\nrequired_only = Yes\n";

#[test]
fn rust_rncp_client_registers_with_a_filtering_shared_instance() {
    let harness = Harness::start_with_client_sections("rust-rncp-filtered", REQUIRED_ONLY_FILTER);
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("client.identity");
    let receive = harness.path("receive");
    fs::create_dir_all(&receive).unwrap();
    let source = harness.path("filtered.bin");
    let expected = patterned_file(&source, 65_537);
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );
    let output = rncp_send(
        &harness,
        Implementation::Rust,
        &client_identity,
        &source,
        &destination,
    );
    assert_success(&output, "Rust rncp through a filtering shared instance");
    assert_eq!(
        read_received(&receive.join("filtered.bin"), &expected),
        expected
    );
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rncp_client_registers_with_a_filtering_rust_instance() {
    let mut probe = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    probe.env("PYTHONUNBUFFERED", "1");
    probe.args([
        "-c",
        "import RNS; print(hasattr(RNS.Reticulum, 'wants_destination_type'))",
    ]);
    let probe = probe.output().unwrap();
    assert_success(&probe, "probe Reticulum.wants_destination_type");
    if String::from_utf8_lossy(&probe.stdout).trim() != "True" {
        eprintln!("Python Reticulum predates destination type filtering; skipping");
        return;
    }

    let harness = Harness::start_with_client_sections("python-rncp-filtered", REQUIRED_ONLY_FILTER);
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("python-client.identity");
    let receive = harness.path("receive");
    fs::create_dir_all(&receive).unwrap();
    let source = harness.path("python-filtered.bin");
    let expected = patterned_file(&source, 65_537);
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );
    let output = rncp_send(
        &harness,
        Implementation::Python,
        &client_identity,
        &source,
        &destination,
    );
    assert_success(&output, "Python rncp through a filtering Rust instance");
    assert_eq!(
        read_received(&receive.join("python-filtered.bin"), &expected),
        expected
    );
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_rncp_client_sends_to_python_listener() {
    let harness = Harness::start("rust-to-python-rncp");
    let listener_identity = harness.path("python-listener.identity");
    let client_identity = harness.path("rust-client.identity");
    let receive = harness.path("receive");
    let jail = harness.path("jail");
    let fetched = harness.path("fetched");
    fs::create_dir_all(&receive).unwrap();
    fs::create_dir_all(&jail).unwrap();
    fs::create_dir_all(&fetched).unwrap();
    let source = harness.path("rust-send.bin");
    let expected = patterned_file(&source, 196_621);
    let fetch_source = jail.join("python-fetch.bin");
    let fetch_expected = patterned_file(&fetch_source, 98_317);
    let destination = harness.destination(Implementation::Python, "rncp", &listener_identity);
    let listener = harness.listener(
        Implementation::Python,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "--allow-fetch".into(),
            "--jail".into(),
            jail.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );
    let output = rncp_send(
        &harness,
        Implementation::Rust,
        &client_identity,
        &source,
        &destination,
    );
    assert_success_with_process(&output, "Rust rncp to Python listener", &listener, &harness);
    assert_eq!(
        read_received(&receive.join("rust-send.bin"), &expected),
        expected
    );
    let output = rncp_fetch(
        &harness,
        Implementation::Rust,
        &client_identity,
        "python-fetch.bin",
        &destination,
        &fetched,
    );
    assert_success_with_process(
        &output,
        "Rust rncp fetch from Python listener",
        &listener,
        &harness,
    );
    assert_eq!(
        fs::read(fetched.join("python-fetch.bin")).unwrap(),
        fetch_expected
    );
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnx_client_executes_on_rust_listener() {
    let harness = Harness::start("python-to-rust-rnx");
    let listener_identity = harness.path("listener.identity");
    let client_identity = harness.path("python-client.identity");
    let destination = harness.destination(Implementation::Rust, "rnx", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rnx",
        &listener_identity,
        &destination,
        &["--noauth".into()],
    );
    let output = rnx_execute(
        &harness,
        Implementation::Python,
        &client_identity,
        &destination,
        "python-rnx-ok",
    );
    assert_success(&output, "Python rnx to Rust listener");
    assert!(String::from_utf8_lossy(&output.stdout).contains("python-rnx-ok"));

    // Each Python utility invocation is a new shared client. A rapid second
    // request for the same destination can fall inside the path-request
    // suppression interval after missing the listener's one-shot announce.
    // Use an independently announced destination to exercise the large
    // Resource response without depending on path cache timing.
    let large_listener_identity = harness.path("large-listener.identity");
    let large_destination =
        harness.destination(Implementation::Rust, "rnx", &large_listener_identity);
    let _large_listener = harness.listener(
        Implementation::Rust,
        "rnx",
        &large_listener_identity,
        &large_destination,
        &["--noauth".into()],
    );
    let large = rnx_execute_command(
        &harness,
        Implementation::Python,
        &client_identity,
        &large_destination,
        "/usr/bin/seq 1 1000",
    );
    assert_large_rnx_response(&large, "Python rnx Resource response from Rust");
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_rnx_client_executes_on_python_listener() {
    let harness = Harness::start("rust-to-python-rnx");
    let listener_identity = harness.path("python-listener.identity");
    let client_identity = harness.path("rust-client.identity");
    let destination = harness.destination(Implementation::Python, "rnx", &listener_identity);
    let _listener = harness.listener(
        Implementation::Python,
        "rnx",
        &listener_identity,
        &destination,
        &["--noauth".into()],
    );
    let output = rnx_execute(
        &harness,
        Implementation::Rust,
        &client_identity,
        &destination,
        "rust-python-rnx-ok",
    );
    assert_success(&output, "Rust rnx to Python listener");
    assert!(String::from_utf8_lossy(&output.stdout).contains("rust-python-rnx-ok"));
    let large = rnx_execute_command(
        &harness,
        Implementation::Rust,
        &client_identity,
        &destination,
        "/usr/bin/seq 1 1000",
    );
    assert_large_rnx_response(&large, "Rust rnx Resource response from Python");
}

/// Builds, with a standalone upstream instance, what an upstream shared
/// client emits when it creates and announces a destination: the announce
/// and, within the same second, the path response of the destination's
/// registration. Both go to the shared instance `argv[2]` in one write.
#[cfg(target_os = "linux")]
const ANNOUNCE_THEN_PATH_RESPONSE: &str = r#"
import os, socket, sys, time
import RNS

# RNS.Interfaces.util.HDLC is only in 1.6.0 and later.
def frame(data):
    data = data.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e")
    return b"\x7e" + data + b"\x7e"

config, instance = sys.argv[1], sys.argv[2]
os.makedirs(config, exist_ok=True)
with open(os.path.join(config, "config"), "w") as f:
    f.write("[stamps]\n  destination_value = 8\n  destination_cost = 8\n"
            "  pr_value = 8\n  pr_cost = 8\n\n"
            "[reticulum]\n  enable_transport = No\n  share_instance = No\n\n"
            "[logging]\n  loglevel = 2\n\n[interfaces]\n")
RNS.Reticulum(config)
destination = RNS.Destination(RNS.Identity(), RNS.Destination.IN,
                              RNS.Destination.SINGLE, "order", "check")
# 1.6.0 moved building the packet to _announce; announce queues a stamp.
build = getattr(destination, "_announce", destination.announce)
while True:
    second = int(time.time())
    announce = build(send=False)
    response = build(path_response=True, send=False)
    if int(time.time()) == second:
        break
announce.pack()
response.pack()
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.connect("\0rns/" + instance)
connection.sendall(frame(announce.raw) + frame(response.raw))
print(destination.hash.hex(), flush=True)
time.sleep(2)
connection.close()
"#;

/// An announce from a shared client is rebroadcast even when the path
/// response the client's registration sends right after it, in the same
/// second, arrives before the announce is verified: the instance processes
/// them in the order they arrived, so the other node learns the path.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_instance_rebroadcasts_client_announce_followed_by_path_response() {
    let harness = Harness::start("announce-order");
    let mut command = Command::new("python3");
    command.env("PYTHONUNBUFFERED", "1");
    command.args(["-c", ANNOUNCE_THEN_PATH_RESPONSE]);
    command.arg(harness.path("emitter"));
    command.arg(&harness.listener_instance);
    let output = run(command);
    assert_success(&output, "emit announce and path response");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let destination = parse_destination_hash(stdout.lines().last().unwrap_or_default().trim());

    let (address, auth_key) = harness.client_rpc();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !query_has_path(&address, &auth_key, &destination).unwrap_or(false) {
        assert!(
            Instant::now() < deadline,
            "the client announce was not rebroadcast:\nlistener daemon:\n{}",
            fs::read_to_string(&harness._listener_daemon.log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rns_is_available_for_utility_interop() {
    let mut command = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    command.env("PYTHONUNBUFFERED", "1");
    command.args(["-c", "import RNS, RNS.Utilities.rncp, RNS.Utilities.rnx"]);
    assert_success(&run(command), "import Python RNS utilities");
}

/// `rnsh -p` run in `root`, with its output's timestamps and `root` masked.
fn rnsh_print_identity(implementation: Implementation, root: &Path) -> (Option<i32>, String) {
    let mut command = match implementation {
        Implementation::Rust => Command::new(env!("CARGO_BIN_EXE_rnsh")),
        Implementation::Python => {
            let mut command = Command::new("python3");
            command.args(["-m", "RNS.Utilities.rnsh.rnsh"]);
            command.env("PYTHONUNBUFFERED", "1");
            command
        }
    };
    command.arg("--config").arg(root.join("rnsh"));
    command.arg("--rnsconfig").arg(root.join("rns"));
    command.args(["-p", "-l"]);
    let output = run(command);
    assert!(output.stderr.is_empty(), "{implementation:?}: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| match line.split_once("] [") {
            Some((stamp, rest)) if stamp.starts_with("[20") => format!("[<time>] [{rest}"),
            _ => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
        .replace(&root.to_string_lossy().into_owned(), "<root>");
    (output.status.code(), stdout)
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rnsh_print_identity_starts_reticulum_as_upstream_does() {
    let rust = tempfile::tempdir().unwrap();
    let python = tempfile::tempdir().unwrap();

    // Fresh directories: both start Reticulum, which writes the default
    // config, before creating the identity.
    let (rust_code, rust_out) = rnsh_print_identity(Implementation::Rust, rust.path());
    let (python_code, python_out) = rnsh_print_identity(Implementation::Python, python.path());
    assert_eq!(rust_code, python_code);
    let mask_hashes = |out: &str| {
        out.lines()
            .map(|line| match line.split_once(" : <") {
                Some((label, _)) => format!("{label} : <hash>"),
                None => line.to_string(),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(mask_hashes(&rust_out), mask_hashes(&python_out));
    // The default config written is the 1.6 one; older releases wrote other
    // text.
    let mut version = Command::new("python3");
    version.args(["-c", "import RNS; print(RNS.__version__)"]);
    let version = run(version);
    let version: Vec<u32> = String::from_utf8_lossy(&version.stdout)
        .trim()
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    if version.as_slice() >= [1, 6].as_slice() {
        assert_eq!(
            fs::read(rust.path().join("rns/config")).unwrap(),
            fs::read(python.path().join("rns/config")).unwrap()
        );
    }

    // Existing directories and the same identity: identical output.
    fs::copy(
        python.path().join("rnsh/identity.default"),
        rust.path().join("rnsh/identity.default"),
    )
    .unwrap();
    let rust_again = rnsh_print_identity(Implementation::Rust, rust.path());
    let python_again = rnsh_print_identity(Implementation::Python, python.path());
    assert_eq!(rust_again, python_again);
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnpath_lists_rust_path_table() {
    // Since rgit 21170877 Python's rnpath reads `value` and `lr_cost` from
    // every path table entry, so a daemon without them breaks `rnpath -t`.
    let harness = Harness::start("python-rnpath");
    let listener_identity = harness.path("listener.identity");
    let receive = harness.path("receive");
    fs::create_dir_all(&receive).unwrap();
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let _listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );

    // With -u, every line ends with its usage (upstream db67adea printed
    // the suffix it computed); rns-rs sends `used` on every entry, so none
    // reads "no usage info". Releases without -u skip this.
    if python_rnpath_source_contains("\"--usage\"") {
        let mut command = harness.python_command("rnpath");
        command.args([
            "--config",
            harness.client_config.to_str().unwrap(),
            "-t",
            "-u",
        ]);
        let output = run(command);
        assert_success(&output, "Python rnpath -t -u against the Rust daemon");
        let usage = String::from_utf8_lossy(&output.stdout);
        let line = usage
            .lines()
            .find(|line| line.contains(&destination))
            .unwrap_or_else(|| panic!("rnpath -u did not list {destination}:\n{usage}"));
        if python_rnpath_source_contains("{u_str}") {
            assert!(
                line.ends_with(", never used")
                    || (line.contains(", last used ") && line.ends_with(" ago")),
                "unexpected rnpath -u line: {line}"
            );
        }
        assert!(!usage.contains("no usage info"), "{usage}");
    }

    let mut command = harness.python_command("rnpath");
    command.args(["--config", harness.client_config.to_str().unwrap(), "-t"]);
    let output = run(command);
    assert_success(&output, "Python rnpath -t against the Rust daemon");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.contains(&destination))
        .unwrap_or_else(|| panic!("rnpath did not list {destination}:\n{stdout}"));

    let mut probe = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    probe.env("PYTHONUNBUFFERED", "1");
    probe.args(["-c", "import RNS; print(hasattr(RNS, 'prettycost'))"]);
    let probe = run(probe);
    assert_success(&probe, "probe RNS.prettycost");
    if String::from_utf8_lossy(&probe.stdout).trim() == "True" {
        // The listener's destination is a known destination of the client
        // daemon, so its stamp value is reported. The listener, a client of
        // the Rust instance, stamps its announce (upstream 51fa8413), and a
        // stamped announce carries the destination's link request cost, the
        // default 12.5 here. `prettycost` prints a missing value as `?`, and
        // as `n` since rgit `d5891fde`.
        let missing = ["?", "n"];
        assert!(
            line.contains("(dv:")
                && !missing.iter().any(|m| line.contains(&format!("(dv:{m}/")))
                && line.ends_with("/lc:12.500)"),
            "unexpected rnpath line: {line}"
        );
    }

    // Upstream 41260ea1: rnpath reads every entry's `state`, without a
    // fallback, and marks the path after its hop count; Rust's rnpath
    // prints the same line for the same entry.
    if python_rnpath_source_contains("state_str") {
        assert!(
            [" (R) on ", " (u) on ", " (?) on "]
                .iter()
                .any(|marker| line.contains(&format!("h{marker}"))),
            "unexpected rnpath line: {line}"
        );
        let mut command = harness.rust_command("rnpath", Side::Client);
        command.args(["--config", harness.client_config.to_str().unwrap(), "-t"]);
        let output = run(command);
        assert_success(&output, "Rust rnpath -t against the Rust daemon");
        let rust = String::from_utf8_lossy(&output.stdout);
        let rust_line = rust
            .lines()
            .find(|rust_line| rust_line.contains(&destination))
            .unwrap_or_else(|| panic!("Rust rnpath did not list {destination}:\n{rust}"));
        assert_eq!(rust_line, line);
    }
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnpath_manages_rust_blackhole() {
    // Python's rnpath -B/-b/-U use the blackhole_identity,
    // blackholed_identities and unblackhole_identity RPC calls (upstream
    // since 1.1.0). The Rust rnpath lists the same entry.
    let harness = Harness::start("python-rnpath-blackhole");
    let identity = "0123456789abcdef0123456789abcdef";
    let config = harness.client_config.to_str().unwrap().to_string();
    let python = |args: &[&str]| {
        let mut command = harness.python_command("rnpath");
        command.args(["--config", &config]).args(args);
        let output = run(command);
        assert_success(&output, &format!("Python rnpath {args:?}"));
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    let added = python(&["-B", identity, "--duration", "1", "--reason", "spam"]);
    assert!(
        added.contains(&format!("Blackholed identity {identity}")),
        "{added}"
    );
    // An application on the shared instance asks with `is_blackholed`.
    let mut is_blackholed = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    is_blackholed.env("PYTHONUNBUFFERED", "1");
    is_blackholed.args([
        "-c",
        "import RNS, sys; r = RNS.Reticulum(sys.argv[1]); \
         print(r.is_blackholed(bytes.fromhex(sys.argv[2])), \
         r.is_blackholed(bytes(16)))",
        &config,
        identity,
    ]);
    let is_blackholed = run(is_blackholed);
    assert_success(&is_blackholed, "Python Reticulum.is_blackholed");
    // Reticulum logs to stdout as well, so look for the printed line.
    let stdout = String::from_utf8_lossy(&is_blackholed.stdout);
    assert!(
        stdout.lines().any(|line| line.trim() == "True False"),
        "{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&is_blackholed.stderr)
    );

    let again = python(&["-B", identity]);
    assert!(
        again.contains(&format!("Identity {identity} already blackholed")),
        "{again}"
    );

    let listed = python(&["-b"]);
    let line = listed
        .lines()
        .find(|line| line.contains(identity))
        .unwrap_or_else(|| panic!("Python rnpath -b did not list {identity}:\n{listed}"));
    // No " by <source>" check: on an instance with transport off, upstream
    // too records its ephemeral transport identity as the source of local
    // entries (Transport.py:442), which a client process never matches.
    assert!(
        line.contains("blackholed for") && line.contains("(spam)"),
        "{line}"
    );

    let mut rust = harness.rust_command("rnpath", Side::Client);
    rust.args(["--config", &config, "-b"]);
    let rust_listed = run(rust);
    assert_success(&rust_listed, "Rust rnpath -b");
    let rust_listed = String::from_utf8_lossy(&rust_listed.stdout);
    assert!(
        rust_listed
            .lines()
            .any(|line| line.contains(identity) && line.contains("(spam)")),
        "{rust_listed}"
    );

    let lifted = python(&["-U", identity]);
    assert!(
        lifted.contains(&format!("Lifted blackhole for identity {identity}")),
        "{lifted}"
    );
    let not_listed = python(&["-U", identity]);
    assert!(
        not_listed.contains(&format!("Identity {identity} not blackholed")),
        "{not_listed}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_rnstatus_reaches_python_instance_on_unix_sockets() {
    // On Linux a Python shared instance serves RPC only on the abstract
    // socket \0rns/<instance>/rpc, with no TCP control port. The Rust
    // utilities reach it there.
    let root = tempfile::tempdir().unwrap();
    let instance = format!("rs-unix-rpc-{}", std::process::id());
    let (shared_port, control_port) = {
        let shared = TcpPortReservation::new();
        let control = TcpPortReservation::new();
        (shared.port(), control.port())
    };
    fs::write(
        root.path().join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
             instance_name = {instance}\n  shared_instance_port = {shared_port}\n  \
             instance_control_port = {control_port}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[Default Interface]]\n    type = AutoInterface\n    \
             enabled = No\n"
        ),
    )
    .unwrap();
    let config = root.path().to_str().unwrap().to_string();
    let mut rnsd = Command::new("python3");
    rnsd.args(["-m", "RNS.Utilities.rnsd", "--config", &config])
        .env("PYTHONUNBUFFERED", "1");
    let mut daemon = spawn_logged(rnsd, &root.path().join("python-rnsd.log"));

    let deadline = Instant::now() + START_TIMEOUT;
    let stdout = loop {
        daemon.assert_running("Python rnsd");
        let mut rnstatus = Command::new(env!("CARGO_BIN_EXE_rnstatus"));
        rnstatus.args(["--config", &config]);
        let output = run(rnstatus);
        if output.status.success() {
            break String::from_utf8_lossy(&output.stdout).into_owned();
        }
        if Instant::now() >= deadline {
            panic!(
                "Rust rnstatus never reached the Python instance:\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(250));
    };
    assert!(
        TcpStream::connect(("127.0.0.1", control_port)).is_err(),
        "the Python instance unexpectedly serves RPC on TCP"
    );
    assert!(
        stdout.contains(&format!("Shared Instance[rns/{instance}]")),
        "{stdout}"
    );
}

/// Wait until a Linux abstract socket named `name` is listening.
#[cfg(target_os = "linux")]
fn wait_for_abstract_socket(name: &str, process: &mut ProcessGuard, description: &str) {
    let needle = format!("@{name}");
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        process.assert_running(description);
        let listening = fs::read_to_string("/proc/net/unix")
            .unwrap_or_default()
            .lines()
            .any(|line| line.split_whitespace().last() == Some(needle.as_str()));
        if listening {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{description} did not open {needle}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq)]
enum Daemon {
    Python,
    Rust,
}

#[cfg(target_os = "linux")]
/// Fetch a blackhole list from a publisher run by one implementation into
/// a node with `blackhole_sources` run by the other, over TCP. The fetcher
/// starts 20 seconds after startup, as upstream's does.
fn blackhole_source_fetch(publisher: Daemon, fetcher: Daemon) {
    let root = tempfile::tempdir().unwrap();
    let publisher_dir = root.path().join("publisher");
    let fetcher_dir = root.path().join("fetcher");
    fs::create_dir_all(publisher_dir.join("storage/identities")).unwrap();
    fs::create_dir_all(&fetcher_dir).unwrap();
    let blackholed = "0123456789abcdef0123456789abcdef";

    // The publisher's identity, where each implementation reads it, and a
    // blackhole list of one entry in upstream's format.
    let identity_file = match publisher {
        Daemon::Python => "storage/transport_identity",
        Daemon::Rust => "storage/identities/identity",
    };
    let mut prepare = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    prepare.env("PYTHONUNBUFFERED", "1");
    prepare.args([
        "-c",
        "import RNS, os, sys; from RNS.vendor import umsgpack; \
         i = RNS.Identity(); i.to_file(os.path.join(sys.argv[1], sys.argv[2])); \
         os.makedirs(os.path.join(sys.argv[1], 'storage', 'blackhole'), exist_ok=True); \
         open(os.path.join(sys.argv[1], 'storage', 'blackhole', 'local'), 'wb').write(\
         umsgpack.packb({bytes.fromhex(sys.argv[3]): \
         {'source': i.hash, 'until': None, 'reason': 'interop'}})); \
         print(i.hash.hex())",
        publisher_dir.to_str().unwrap(),
        identity_file,
        blackholed,
    ]);
    let prepared = run(prepare);
    assert_success(&prepared, "prepare blackhole publisher");
    let source = String::from_utf8_lossy(&prepared.stdout)
        .lines()
        .last()
        .unwrap_or_default()
        .trim()
        .to_string();
    assert_eq!(source.len(), 32, "publisher identity hash: {source:?}");

    let ports: Vec<TcpPortReservation> = (0..5).map(|_| TcpPortReservation::new()).collect();
    let port = |i: usize| ports[i].port();
    let (transport_port, pub_shared, pub_control, fetch_shared, fetch_control) =
        (port(0), port(1), port(2), port(3), port(4));
    let pid = std::process::id();
    let label = if publisher == Daemon::Python {
        "py-rs"
    } else {
        "rs-py"
    };
    fs::write(
        publisher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = bh-publisher-{label}-{pid}\n  shared_instance_port = {pub_shared}\n  \
             instance_control_port = {pub_control}\n  publish_blackhole = Yes\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[publisher server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        fetcher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
             instance_name = bh-fetcher-{label}-{pid}\n  shared_instance_port = {fetch_shared}\n  \
             instance_control_port = {fetch_control}\n  blackhole_sources = {source}\n  \
             blackhole_update_interval = 2\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[fetcher client]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {transport_port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    let daemon = |implementation: Daemon, dir: &Path, log: &str| {
        let config = dir.to_str().unwrap().to_string();
        let command = match implementation {
            Daemon::Python => {
                let mut command = Command::new("python3");
                command
                    .args(["-m", "RNS.Utilities.rnsd", "--config", &config])
                    .env("PYTHONUNBUFFERED", "1");
                command
            }
            Daemon::Rust => {
                let mut command = Command::new(env!("CARGO_BIN_EXE_rnsd"));
                command.args(["--config", &config]);
                command
            }
        };
        spawn_logged(command, &root.path().join(log))
    };
    let mut publisher_daemon = daemon(publisher, &publisher_dir, "publisher.log");
    wait_for_port(
        transport_port,
        &mut publisher_daemon,
        "publisher TCP server",
    );
    let mut fetcher_daemon = daemon(fetcher, &fetcher_dir, "fetcher.log");
    // A Python utility started before the daemon is up would become the
    // shared instance itself and leave the daemon a client of it.
    wait_for_abstract_socket(
        &format!("rns/bh-fetcher-{label}-{pid}"),
        &mut fetcher_daemon,
        "fetcher shared instance",
    );
    // Nor before the daemon has stored its transport identity, from which
    // the RPC key is derived; see `wait_for_rpc`.
    wait_for_rpc(
        &format!("bh-fetcher-{label}-{pid}"),
        fetch_control,
        &mut fetcher_daemon,
        "fetcher RPC",
    );

    // Each implementation's rnpath lists the fetcher's blackhole entries.
    // Upstream's updater first tries 20 s after start and counts the try as
    // done once it opens the link, even if the link then fails: the next try
    // waits a whole update interval. The fetcher retries every 2 minutes,
    // the least upstream allows, so one failed try on a busy runner is not
    // the end of the test.
    let fetcher_config = fetcher_dir.to_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(200);
    loop {
        publisher_daemon.assert_running("publisher");
        fetcher_daemon.assert_running("fetcher");
        let mut rnpath = match fetcher {
            Daemon::Python => {
                let mut command = Command::new("python3");
                // Reticulum swaps stdout for /dev/null when it exits, which can drop
                // buffered output; print it as it is written.
                command.env("PYTHONUNBUFFERED", "1");
                command.args(["-m", "RNS.Utilities.rnpath"]);
                command
            }
            Daemon::Rust => Command::new(env!("CARGO_BIN_EXE_rnpath")),
        };
        rnpath.args(["--config", &fetcher_config, "-b"]);
        let listed = run(rnpath);
        let stdout = String::from_utf8_lossy(&listed.stdout);
        if let Some(line) = stdout.lines().find(|line| line.contains(blackholed)) {
            assert!(line.contains("(interop)"), "{line}");
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "the fetcher never listed the blackholed identity:\n{stdout}\n\
                 publisher log:\n{}\nfetcher log:\n{}",
                fs::read_to_string(root.path().join("publisher.log")).unwrap_or_default(),
                fs::read_to_string(root.path().join("fetcher.log")).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_secs(1));
    }
    compare_rnpath_blackhole_views(&fetcher_config, &source, blackholed);

    // The source's list is saved where the next start loads it from.
    let saved = fetcher_dir.join("storage/blackhole").join(&source);
    let deadline = Instant::now() + FILE_SETTLE_TIMEOUT;
    while !saved.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    assert!(saved.exists(), "{} was not written", saved.display());
}

/// Python's and Rust's `rnpath -b [filter]` and `-p <publisher> [filter]`
/// print the same, through the shared instance at `config`. Progress
/// lines depend on what the instance already knows, so for `-p` only what
/// follows the last line reset is compared.
#[cfg(target_os = "linux")]
fn compare_rnpath_blackhole_views(config: &str, publisher: &str, blackholed: &str) {
    let rnpath = |python: bool, args: &[&str]| {
        let mut command = if python {
            let mut command = Command::new("python3");
            command.env("PYTHONUNBUFFERED", "1");
            command.args(["-m", "RNS.Utilities.rnpath"]);
            command
        } else {
            Command::new(env!("CARGO_BIN_EXE_rnpath"))
        };
        command.args(["--config", config]).args(args);
        let output = run(command);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let shown = stdout.rsplit('\r').next().unwrap_or_default().to_string();
        (output.status.code(), shown)
    };
    let cases: &[&[&str]] = &[
        &["-b"],
        &["-b", "interop"],
        &["-b", "no such entry"],
        &["-p", publisher],
        // upstream's filter text puts the reason after two spaces.
        &["-p", publisher, "indefinitely  (interop)"],
        &["-p", publisher, "no such entry"],
        &["-p", "0123"],
    ];
    // Before 1.6.0 an instance keeps no known_destinations.db, so a client
    // following 1.6.1 (as Rust's rnpath does) falls back to the
    // `known_destinations` RPC, which those releases don't answer, and logs
    // upstream's error for it. Their own rnpath never asks.
    let old_instance = python_rns_version().as_slice() < [1, 6].as_slice();
    for args in cases {
        let mut rust = rnpath(false, args);
        const RPC_ERROR: &str = "Shared instance RPC failed while getting known destinations";
        if old_instance && rust.1.contains(RPC_ERROR) {
            rust.1 = rust
                .1
                .split_inclusive('\n')
                .filter(|line| !line.contains(RPC_ERROR))
                .collect();
        }
        // Python's rnpath, a client of the running instance, now and then
        // exits 0 where it calls exit(20) (seen on CI with 1.6.0, while
        // shutting down its shared instance connection): ask it again
        // before calling the two different.
        let mut python = rnpath(true, args);
        for _ in 0..2 {
            if python == rust {
                break;
            }
            python = rnpath(true, args);
        }
        // The cause is upstream's: while `exit(20)` unwinds, closing the
        // connection to the shared instance runs `LocalInterface`'s
        // teardown, which calls `RNS.exit()` and so `os._exit(0)`. When
        // every attempt loses that race, Rust's 20 stands on its own.
        if python != rust && python.0 == Some(0) && python.1 == rust.1 {
            assert_eq!(rust.0, Some(20), "rnpath {args:?}");
            python.0 = rust.0;
        }
        assert_eq!(rust, python, "rnpath {args:?}");
        if !args.contains(&"no such entry") && args.len() > 1 && args[1] != "0123" {
            assert!(python.1.contains(blackholed), "rnpath {args:?}: {python:?}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_instance_fetches_python_blackhole_source() {
    blackhole_source_fetch(Daemon::Python, Daemon::Rust);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_instance_fetches_rust_blackhole_source() {
    blackhole_source_fetch(Daemon::Rust, Daemon::Python);
}

/// Python's `rnpath -R <hash> -t` and `-r`, with and without `-j`, against
/// a transport instance run by `managed` with remote management, through a
/// Python shared instance. Returns the JSON tables as printed.
#[cfg(target_os = "linux")]
fn remote_path_tables(managed: Daemon) -> (String, String) {
    let root = tempfile::tempdir().unwrap();
    let managed_dir = root.path().join("managed");
    let client_dir = root.path().join("client");
    fs::create_dir_all(managed_dir.join("storage/identities")).unwrap();
    fs::create_dir_all(&client_dir).unwrap();
    let management_identity = root.path().join("management");

    // The managed instance's transport identity, where either
    // implementation reads it, and the management identity.
    let mut prepare = Command::new("python3");
    prepare.env("PYTHONUNBUFFERED", "1");
    prepare.args([
        "-c",
        "import RNS, os, sys; i = RNS.Identity(); \
         i.to_file(os.path.join(sys.argv[1], 'storage', 'transport_identity')); \
         i.to_file(os.path.join(sys.argv[1], 'storage', 'identities', 'identity')); \
         m = RNS.Identity(); m.to_file(sys.argv[2]); print(i.hash.hex(), m.hash.hex())",
        managed_dir.to_str().unwrap(),
        management_identity.to_str().unwrap(),
    ]);
    let prepared = run(prepare);
    assert_success(&prepared, "prepare managed instance");
    let stdout = String::from_utf8_lossy(&prepared.stdout);
    let (transport, management) = stdout
        .lines()
        .last()
        .and_then(|line| line.split_once(' '))
        .map(|(t, m)| (t.trim().to_string(), m.trim().to_string()))
        .expect("identity hashes");

    let ports: Vec<TcpPortReservation> = (0..5).map(|_| TcpPortReservation::new()).collect();
    let port = |i: usize| ports[i].port();
    let (transport_port, m_shared, m_control, c_shared, c_control) =
        (port(0), port(1), port(2), port(3), port(4));
    let pid = std::process::id();
    let label = if managed == Daemon::Python {
        "py"
    } else {
        "rs"
    };
    fs::write(
        managed_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = rpath-managed-{label}-{pid}\n  shared_instance_port = {m_shared}\n  \
             instance_control_port = {m_control}\n  enable_remote_management = Yes\n  \
             remote_management_allowed = {management}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[managed server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        client_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = rpath-client-{label}-{pid}\n  shared_instance_port = {c_shared}\n  \
             instance_control_port = {c_control}\n  publish_blackhole = Yes\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[client]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {transport_port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    let mut managed_daemon = spawn_daemon(managed, &managed_dir, &root.path().join("managed.log"));
    wait_for_port(transport_port, &mut managed_daemon, "managed TCP server");
    let mut client_daemon =
        spawn_daemon(Daemon::Python, &client_dir, &root.path().join("client.log"));
    wait_for_abstract_socket(
        &format!("rns/rpath-client-{label}-{pid}"),
        &mut client_daemon,
        "client shared instance",
    );
    wait_for_abstract_socket(
        &format!("rns/rpath-client-{label}-{pid}/rpc"),
        &mut client_daemon,
        "client RPC",
    );

    // The status and what rnpath printed after its last line reset.
    let rnpath = |args: &[&str]| {
        let mut command = Command::new("python3");
        command.env("PYTHONUNBUFFERED", "1");
        command.args(["-m", "RNS.Utilities.rnpath", "--config"]);
        command.arg(&client_dir);
        command.args(["-R", &transport, "-i"]);
        command.arg(&management_identity);
        command.args(["-W", "30"]).args(args);
        let output = run(command);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let shown = stdout.rsplit('\r').next().unwrap_or_default().to_string();
        (output.status.code(), shown)
    };
    // Since upstream 9568b704 a path table line shows its next hop only
    // with `-V`.
    let table_args: &[&str] = if python_rnpath_source_contains("\"--vias\"") {
        &["-t", "-V"]
    } else {
        &["-t"]
    };
    // Once the managed instance has a path to the client's blackhole
    // destination; until then its empty table counts as a failed request,
    // as upstream's rnpath decides.
    let deadline = Instant::now() + Duration::from_secs(60);
    let table = loop {
        managed_daemon.assert_running("managed");
        client_daemon.assert_running("client");
        let (status, table) = rnpath(table_args);
        if status == Some(0) && table.lines().any(|line| line.starts_with('<')) {
            break table;
        }
        assert!(
            Instant::now() < deadline,
            "{label}: no remote path table: {status:?} {table}\nmanaged log:\n{}",
            fs::read_to_string(root.path().join("managed.log")).unwrap_or_default()
        );
        thread::sleep(Duration::from_secs(1));
    };
    assert!(
        table
            .lines()
            .any(|line| line.contains(" via ") && line.contains("(dv:")),
        "{label}: {table}"
    );
    let json = |args: &[&str]| {
        let (status, printed) = rnpath(args);
        assert_eq!(status, Some(0), "{label} {args:?}: {printed}");
        printed
    };
    let rates = json(&["-r"]);
    assert!(!rates.contains("Error"), "{label}: {rates}");
    (json(&["-t", "-j"]), json(&["-r", "-j"]))
}

/// Remote management on an instance run by `managed` without transport:
/// its management destination belongs to its ephemeral transport
/// identity, named in its notice, and a Python rnpath with the management
/// identity reads its path table through it with `-R`.
#[cfg(target_os = "linux")]
fn remote_management_without_transport(managed: Daemon) {
    let root = tempfile::tempdir().unwrap();
    let managed_dir = root.path().join("managed");
    let client_dir = root.path().join("client");
    fs::create_dir_all(&managed_dir).unwrap();
    fs::create_dir_all(&client_dir).unwrap();
    let management_identity = root.path().join("management");
    let mut prepare = Command::new("python3");
    prepare.env("PYTHONUNBUFFERED", "1").args([
        "-c",
        "import RNS, sys; m = RNS.Identity(); m.to_file(sys.argv[1]); print(m.hash.hex())",
        management_identity.to_str().unwrap(),
    ]);
    let prepared = run(prepare);
    assert_success(&prepared, "prepare management identity");
    let management = String::from_utf8_lossy(&prepared.stdout)
        .lines()
        .last()
        .unwrap_or_default()
        .trim()
        .to_string();

    let ports: Vec<TcpPortReservation> = (0..3).map(|_| TcpPortReservation::new()).collect();
    let (transport_port, c_shared, c_control) = (ports[0].port(), ports[1].port(), ports[2].port());
    let pid = std::process::id();
    let label = if managed == Daemon::Python {
        "py"
    } else {
        "rs"
    };
    fs::write(
        managed_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = No\n  \
             enable_remote_management = Yes\n  remote_management_allowed = {management}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[managed server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        client_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = rmgmt-client-{label}-{pid}\n  shared_instance_port = {c_shared}\n  \
             instance_control_port = {c_control}\n  publish_blackhole = Yes\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[client]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {transport_port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    let managed_log = root.path().join("managed.log");
    let mut managed_daemon = spawn_daemon(managed, &managed_dir, &managed_log);
    wait_for_port(transport_port, &mut managed_daemon, "managed TCP server");
    // The ephemeral transport identity, as the notice names it.
    let notice = "Enabled remote management on <rnstransport.remote.management.";
    let deadline = Instant::now() + START_TIMEOUT;
    let transport = loop {
        managed_daemon.assert_running("managed");
        let found = fs::read_to_string(&managed_log)
            .unwrap_or_default()
            .lines()
            .find_map(|line| {
                let rest = &line[line.find(notice)? + notice.len()..];
                Some(rest.split(':').next()?.to_string())
            });
        if let Some(found) = found {
            break found;
        }
        assert!(
            Instant::now() < deadline,
            "{label}: no remote management notice:\n{}",
            fs::read_to_string(&managed_log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(100));
    };
    let stored = identity_file_hash(&managed_dir.join("storage").join("transport_identity"));
    assert_ne!(transport, stored, "{label}: not the ephemeral identity");
    let mut client_daemon =
        spawn_daemon(Daemon::Python, &client_dir, &root.path().join("client.log"));
    wait_for_abstract_socket(
        &format!("rns/rmgmt-client-{label}-{pid}/rpc"),
        &mut client_daemon,
        "client RPC",
    );

    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        managed_daemon.assert_running("managed");
        client_daemon.assert_running("client");
        let mut command = Command::new("python3");
        command.env("PYTHONUNBUFFERED", "1");
        command.args(["-m", "RNS.Utilities.rnpath", "--config"]);
        command.arg(&client_dir);
        command.args(["-R", &transport, "-i"]);
        command.arg(&management_identity);
        command.args(["-W", "15", "-t"]);
        let output = run(command);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let shown = stdout.rsplit('\r').next().unwrap_or_default().to_string();
        if output.status.code() == Some(0) && shown.lines().any(|line| line.starts_with('<')) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{label}: no remote path table: {shown}\nmanaged log:\n{}",
            fs::read_to_string(&managed_log).unwrap_or_default()
        );
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnpath_manages_rust_instance_without_transport() {
    remote_management_without_transport(Daemon::Rust);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnpath_manages_python_instance_without_transport() {
    remote_management_without_transport(Daemon::Python);
}

/// The first entry of a table `rnpath -j` printed: its keys in the order
/// printed, each with the JSON type of its value.
#[cfg(target_os = "linux")]
fn first_entry_shape(printed: &str) -> Vec<(String, &'static str)> {
    let table: serde_json::Value =
        serde_json::from_str(printed.trim()).unwrap_or_else(|e| panic!("{e}: {printed}"));
    let entry = table
        .as_array()
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.as_object())
        .unwrap_or_else(|| panic!("no entry: {printed}"));
    // serde_json's map is sorted; the order comes from the text.
    let text = &printed[..printed.find('}').expect("an object")];
    let keys = text
        .split("\": ")
        .filter_map(|before| before.rsplit('"').next());
    keys.take(entry.len())
        .map(|key| {
            let kind = match &entry[key] {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(n) if n.is_f64() => "float",
                serde_json::Value::Number(_) => "int",
                serde_json::Value::String(_) => "str",
                serde_json::Value::Array(_) => "list",
                serde_json::Value::Object(_) => "dict",
            };
            (key.to_string(), kind)
        })
        .collect()
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnpath_reads_rust_remote_path_table() {
    // Upstream's remote_path_handler answers with get_path_table() and
    // get_rate_table() entries; Python's rnpath reads `value` and `lr_cost`
    // of each. The entries of both implementations have the same keys, in
    // the same order, with values of the same types.
    // The entries gained `value`, `used` and `lr_cost` in 1.6.0, whose
    // rnpath prints them and which added `RNS.prettycost`.
    let mut probe = Command::new("python3");
    probe.args(["-c", "import RNS; print(hasattr(RNS, 'prettycost'))"]);
    let probe = run(probe);
    assert_success(&probe, "probe RNS.prettycost");
    if String::from_utf8_lossy(&probe.stdout).trim() != "True" {
        eprintln!("Python Reticulum predates 1.6.0's path table entries; skipping");
        return;
    }
    let (python_table, python_rates) = remote_path_tables(Daemon::Python);
    let (rust_table, rust_rates) = remote_path_tables(Daemon::Rust);
    let mut rust_shape = first_entry_shape(&rust_table);
    // Upstream c90a5d58 added `interface_hash` after `interface`; the
    // entries of an older Python Reticulum end before it.
    if !python_module_source_contains("RNS.Reticulum", "\"interface_hash\"") {
        rust_shape.retain(|(key, _)| key != "interface_hash");
    }
    // Upstream 41260ea1 added `state` after `interface_hash`.
    if !python_module_source_contains("RNS.Reticulum", "\"state\"") {
        rust_shape.retain(|(key, _)| key != "state");
    }
    assert_eq!(rust_shape, first_entry_shape(&python_table));
    assert_eq!(
        first_entry_shape(&rust_rates),
        first_entry_shape(&python_rates)
    );
}

/// Start an rnsd of `implementation` on the config directory `dir`.
#[cfg(target_os = "linux")]
fn spawn_daemon(implementation: Daemon, dir: &Path, log: &Path) -> ProcessGuard {
    let config = dir.to_str().unwrap().to_string();
    let command = match implementation {
        Daemon::Python => {
            let mut command = Command::new("python3");
            command
                .args(["-m", "RNS.Utilities.rnsd", "--config", &config])
                .env("PYTHONUNBUFFERED", "1");
            command
        }
        Daemon::Rust => {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rnsd"));
            command.args(["--config", &config]);
            command
        }
    };
    spawn_logged(command, log)
}

/// The hex hash of the identity whose private key is in the file at `path`.
#[cfg(target_os = "linux")]
fn identity_file_hash(path: &Path) -> String {
    let mut command = Command::new("python3");
    command.env("PYTHONUNBUFFERED", "1");
    command.args([
        "-c",
        "import RNS, sys; print(RNS.Identity.from_file(sys.argv[1]).hash.hex())",
        path.to_str().unwrap(),
    ]);
    let output = run(command);
    assert_success(&output, "read identity hash");
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().last().unwrap_or_default().trim().to_string()
}

/// An encrypted discovery announce (`discovery_encrypt`) from a publisher
/// run by one implementation is read by a receiver run by the other, both
/// holding the same `network_identity`. The announce comes from the network
/// identity and names the publisher's own transport identity, kept in its
/// storage/transport_identity.
#[cfg(target_os = "linux")]
fn encrypted_discovery(publisher: Daemon, receiver: Daemon) {
    let root = tempfile::tempdir().unwrap();
    let publisher_dir = root.path().join("publisher");
    let receiver_dir = root.path().join("receiver");
    fs::create_dir_all(&publisher_dir).unwrap();
    fs::create_dir_all(&receiver_dir).unwrap();
    let network_identity = root.path().join("network_identity");
    let mut prepare = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    prepare.env("PYTHONUNBUFFERED", "1");
    prepare.args([
        "-c",
        "import RNS, sys; RNS.Identity().to_file(sys.argv[1])",
        network_identity.to_str().unwrap(),
    ]);
    assert_success(&run(prepare), "create network identity");

    let ports: Vec<TcpPortReservation> = (0..6).map(|_| TcpPortReservation::new()).collect();
    let port = |i: usize| ports[i].port();
    let (transport_port, pub_shared, pub_control, recv_shared, recv_control, discovery_port) =
        (port(0), port(1), port(2), port(3), port(4), port(5));
    let pid = std::process::id();
    let label = if publisher == Daemon::Python {
        "py-rs"
    } else {
        "rs-py"
    };
    let identity = network_identity.to_str().unwrap();
    let name = "Encrypted Discovery Test";
    fs::write(
        publisher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = disc-publisher-{label}-{pid}\n  shared_instance_port = {pub_shared}\n  \
             instance_control_port = {pub_control}\n  network_identity = {identity}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[discovery server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {discovery_port}\n    \
             discoverable = Yes\n    discovery_name = {name}\n    \
             reachable_on = example.com\n    discovery_stamp_value = 2\n    \
             discovery_encrypt = Yes\n  \
             [[link to receiver]]\n    type = TCPClientInterface\n    enabled = Yes\n    \
             target_host = 127.0.0.1\n    target_port = {transport_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        receiver_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
             instance_name = disc-receiver-{label}-{pid}\n  shared_instance_port = {recv_shared}\n  \
             instance_control_port = {recv_control}\n  network_identity = {identity}\n  \
             discover_interfaces = Yes\n  required_discovery_value = 2\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[publisher link]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    // The receiver listens and the publisher connects to it as it starts,
    // so the link is up before the publisher's first discovery announce,
    // which comes right after startup and then only every six hours.
    let mut receiver_daemon =
        spawn_daemon(receiver, &receiver_dir, &root.path().join("receiver.log"));
    wait_for_port(transport_port, &mut receiver_daemon, "receiver TCP server");
    wait_for_abstract_socket(
        &format!("rns/disc-receiver-{label}-{pid}"),
        &mut receiver_daemon,
        "receiver shared instance",
    );
    // A Python rnstatus started before the daemon has stored its transport
    // identity could derive another RPC key; see `wait_for_rpc`.
    wait_for_rpc(
        &format!("disc-receiver-{label}-{pid}"),
        recv_control,
        &mut receiver_daemon,
        "receiver RPC",
    );
    let mut publisher_daemon = spawn_daemon(
        publisher,
        &publisher_dir,
        &root.path().join("publisher.log"),
    );

    // Upstream's announcer waits a minute before its first announce.
    let receiver_config = receiver_dir.to_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        publisher_daemon.assert_running("publisher");
        receiver_daemon.assert_running("receiver");
        let mut rnstatus = match receiver {
            Daemon::Python => {
                let mut command = Command::new("python3");
                // Reticulum swaps stdout for /dev/null when it exits, which can drop
                // buffered output; print it as it is written.
                command.env("PYTHONUNBUFFERED", "1");
                command.args(["-m", "RNS.Utilities.rnstatus"]);
                command
            }
            Daemon::Rust => {
                // Releases before upstream sent its implementation in
                // discovery announces are listed only on request.
                let mut command = Command::new(env!("CARGO_BIN_EXE_rnstatus"));
                command.arg("--show-unknown");
                command
            }
        };
        rnstatus.args(["--config", &receiver_config, "-d", "-D"]);
        let listed = run(rnstatus);
        let stdout = String::from_utf8_lossy(&listed.stdout);
        if stdout.contains(name) {
            let network_id = identity_file_hash(&network_identity);
            let transport_id =
                identity_file_hash(&publisher_dir.join("storage").join("transport_identity"));
            assert_ne!(network_id, transport_id);
            assert!(
                stdout.contains(&format!("Network   ID : {network_id}")),
                "{stdout}"
            );
            assert!(
                stdout.contains(&format!("Transport ID : {transport_id}")),
                "{stdout}"
            );
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "the receiver never listed the encrypted discovered interface:\n{stdout}\n\
                 publisher log:\n{}\nreceiver log:\n{}",
                fs::read_to_string(root.path().join("publisher.log")).unwrap_or_default(),
                fs::read_to_string(root.path().join("receiver.log")).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_secs(2));
    }
}

/// Python receiver of the network identity's management destinations: it
/// waits until it knows both, requesting their paths with `request`, and
/// prints what it recalls of each as a JSON line.
#[cfg(target_os = "linux")]
const NETWORK_DESTINATIONS_RECEIVER: &str = r#"
import RNS, sys, time, json, os
reticulum = RNS.Reticulum(sys.argv[1])
RNS.Transport.STAMP_DESTINATIONS = False
RNS.Transport.STAMP_PRS = False
network = RNS.Identity.from_file(sys.argv[2])
request = sys.argv[3] == "request"
if request:
    # Since 1.6.2 (e2b846b6) the publisher drops unstamped path requests;
    # these are stamped to its cheap configured cost.
    RNS.Transport.STAMP_PRS = True
    RNS.Transport.PR_VALUE = 8
pending = {
    "instance": RNS.Destination.hash(network, "rnstransport", "network", "instance", RNS.hexrep(network.hash, delimit=False)),
    "network": RNS.Destination.hash(network, "rnstransport", "network"),
}
deadline = time.time() + 35
last_request = 0
while pending and time.time() < deadline:
    for name, destination_hash in list(pending.items()):
        identity = RNS.Identity.recall(destination_hash)
        if identity != None:
            print(json.dumps({
                "name": name,
                "hash": destination_hash.hex(),
                "identity": identity.hash.hex(),
                # Stamp values and link costs are recalled since 1.6.0.
                "stamps": hasattr(RNS.Identity, "recall_stamp_value"),
                "stamp_value": RNS.Identity.recall_stamp_value(destination_hash)
                    if hasattr(RNS.Identity, "recall_stamp_value") else None,
                "link_cost": RNS.Identity.recall_link_cost(destination_hash)
                    if hasattr(RNS.Identity, "recall_link_cost") else None,
            }), flush=True)
            del pending[name]
    if request and time.time() > last_request + 3:
        last_request = time.time()
        for destination_hash in pending.values(): RNS.Transport.request_path(destination_hash)
    time.sleep(0.25)
print(json.dumps({"missing": list(pending)}), flush=True)
os._exit(0)
"#;

/// The config of a standalone instance that dials 127.0.0.1:`port` and
/// accepts only announces stamped to `CHEAP_STAMPS`' cost.
#[cfg(target_os = "linux")]
fn stamp_enforcing_client_config(port: u16) -> String {
    format!(
        "[stamps]\n  enforce_stamps = Yes\n  destination_cost = 8\n\n\
         [reticulum]\n  enable_transport = No\n  share_instance = No\n\
         [logging]\n  loglevel = 4\n\
         [interfaces]\n  [[network link]]\n    type = TCPClientInterface\n    \
         enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {port}\n"
    )
}

/// A Rust instance with a `network_identity` announces the network
/// identity's `rnstransport.network.instance.<hash>` and
/// `rnstransport.network` destinations, stamped, and answers path requests
/// for them. A stamp-enforcing Python instance recalls the network identity
/// for both, with the stamp's value and the default link cost.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_validates_rust_network_destination_announces() {
    let root = tempfile::tempdir().unwrap();
    let publisher_dir = root.path().join("publisher");
    fs::create_dir_all(&publisher_dir).unwrap();
    let network_identity = root.path().join("network_identity");
    let port = TcpPortReservation::new().port();
    fs::write(
        publisher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = No\n  \
             network_identity = {}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[network server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {port}\n",
            network_identity.display()
        ),
    )
    .unwrap();

    let receiver = |name: &str, mode: &str| -> (Command, PathBuf) {
        let dir = root.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config"), stamp_enforcing_client_config(port)).unwrap();
        let mut command = Command::new("python3");
        command.env("PYTHONUNBUFFERED", "1").args([
            "-c",
            NETWORK_DESTINATIONS_RECEIVER,
            dir.to_str().unwrap(),
            network_identity.to_str().unwrap(),
            mode,
        ]);
        (command, dir)
    };
    let check = |output: &Output, publisher_log: &Path| {
        assert_success(output, "network destinations receiver");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let network_id = identity_file_hash(&network_identity);
        let lines: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let missing = lines.iter().find_map(|line| line.get("missing"));
        assert_eq!(
            missing,
            Some(&serde_json::json!([])),
            "{stdout}\npublisher log:\n{}",
            fs::read_to_string(publisher_log).unwrap_or_default()
        );
        for name in ["instance", "network"] {
            let line = lines
                .iter()
                .find(|line| line["name"] == name)
                .unwrap_or_else(|| panic!("no {name} line in {stdout}"));
            assert_eq!(line["identity"], network_id.as_str(), "{stdout}");
            // Releases before 1.6.0 do not recall stamps or link costs.
            if line["stamps"] == true {
                assert!(line["stamp_value"].as_f64().unwrap() >= 8.0, "{stdout}");
                assert_eq!(line["link_cost"], 12.5, "{stdout}");
            }
        }
    };

    // The receiver dials before the publisher starts, so it hears the
    // first management announces, which follow startup by seconds.
    let (listen, _) = receiver("listener", "listen");
    let listener = spawn_logged(listen, &root.path().join("listener.out"));
    let publisher_log = root.path().join("publisher.log");
    let mut publisher = spawn_daemon(Daemon::Rust, &publisher_dir, &publisher_log);
    wait_for_port(port, &mut publisher, "publisher TCP server");
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let mut listener = listener;
    while listener.child.try_wait().unwrap().is_none() {
        publisher.assert_running("publisher");
        assert!(Instant::now() < deadline, "the listener did not finish");
        thread::sleep(Duration::from_millis(100));
    }
    let stdout = fs::read(root.path().join("listener.out")).unwrap();
    let status = listener.child.wait().unwrap();
    let listened = Output {
        status,
        stdout,
        stderr: Vec::new(),
    };
    check(&listened, &publisher_log);

    // The next announces are hours away: a receiver that starts now learns
    // the destinations from the publisher's answers to its path requests.
    // Since 1.6.2 (e2b846b6) the publisher drops unstamped path requests,
    // and releases before 1.6.0 cannot stamp them.
    let mut probe = Command::new("python3");
    probe.args([
        "-c",
        "import RNS; print(hasattr(RNS.Transport, 'STAMP_PRS'))",
    ]);
    let probe = run(probe);
    assert_success(&probe, "probe RNS.Transport.STAMP_PRS");
    if String::from_utf8_lossy(&probe.stdout).trim() != "True" {
        eprintln!("Python Reticulum predates path request stamps; skipping the requester");
        return;
    }
    let (request, _) = receiver("requester", "request");
    check(&run(request), &publisher_log);
}

/// A Python instance's network identity destinations reach a Rust instance
/// that enforces stamps, and the Rust instance records their stamps.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_accepts_python_network_destination_announces() {
    // The receiver enforces stamps: releases before 1.6.0 cannot stamp, and
    // 1.6.0 stamps when configured to, as 1.6.1 does by default.
    let mut probe = Command::new("python3");
    probe.args([
        "-c",
        "import RNS; print(hasattr(RNS.Transport, 'STAMP_DESTINATIONS'))",
    ]);
    let probe = run(probe);
    assert_success(&probe, "probe RNS.Transport.STAMP_DESTINATIONS");
    if String::from_utf8_lossy(&probe.stdout).trim() != "True" {
        eprintln!("Python Reticulum predates destination stamps; skipping");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let publisher_dir = root.path().join("publisher");
    let receiver_dir = root.path().join("receiver");
    fs::create_dir_all(&publisher_dir).unwrap();
    fs::create_dir_all(&receiver_dir).unwrap();
    let network_identity = root.path().join("network_identity");
    let ports: Vec<TcpPortReservation> = (0..3).map(|_| TcpPortReservation::new()).collect();
    let (port, shared, control) = (ports[0].port(), ports[1].port(), ports[2].port());
    let instance = format!("netdest-receiver-{}", std::process::id());
    fs::write(
        publisher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS_EMITTED}[reticulum]\n  enable_transport = No\n  share_instance = No\n  \
             network_identity = {}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[network server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {port}\n",
            network_identity.display()
        ),
    )
    .unwrap();
    fs::write(
        receiver_dir.join("config"),
        format!(
            "[stamps]\n  enforce_stamps = Yes\n  destination_value = 8\n  destination_cost = 8\n  \
             pr_value = 8\n  pr_cost = 8\n\n\
             [reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
             instance_name = {instance}\n  shared_instance_port = {shared}\n  \
             instance_control_port = {control}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[network link]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    let mut receiver = spawn_daemon(
        Daemon::Rust,
        &receiver_dir,
        &root.path().join("receiver.log"),
    );
    wait_for_abstract_socket(&format!("rns/{instance}"), &mut receiver, "receiver");
    let mut publisher = spawn_daemon(
        Daemon::Python,
        &publisher_dir,
        &root.path().join("publisher.log"),
    );
    wait_for_port(port, &mut publisher, "publisher TCP server");

    let mut probe = Command::new("python3");
    probe.args([
        "-c",
        "import RNS, sys; i = RNS.Identity.from_file(sys.argv[1]); \
         print(RNS.Destination.hash(i, 'rnstransport', 'network', 'instance', \
         RNS.hexrep(i.hash, delimit=False)).hex()); \
         print(RNS.Destination.hash(i, 'rnstransport', 'network').hex())",
        network_identity.to_str().unwrap(),
    ]);
    let hashes = run(probe);
    assert_success(&hashes, "network destination hashes");
    let hashes: Vec<String> = String::from_utf8_lossy(&hashes.stdout)
        .lines()
        .map(|line| line.trim().to_string())
        .collect();
    assert_eq!(hashes.len(), 2);
    // Upstream sends its first management announces 15 seconds after
    // startup. The path table then lists both, with the value of the stamp
    // the enforcing instance validated.
    let receiver_config = receiver_dir.to_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        receiver.assert_running("receiver");
        publisher.assert_running("publisher");
        let mut rnpath = Command::new(env!("CARGO_BIN_EXE_rnpath"));
        rnpath.args(["--config", &receiver_config, "-t"]);
        let table = run(rnpath);
        assert_success(&table, "rnpath -t");
        let table = String::from_utf8_lossy(&table.stdout).into_owned();
        let listed = |hash: &String| {
            table.lines().any(|line| {
                let value = line
                    .split_once("(dv:")
                    .and_then(|(_, rest)| rest.split_once('/'))
                    .and_then(|(value, _)| value.parse::<f64>().ok());
                line.starts_with(&format!("<{hash}>")) && value.is_some_and(|value| value >= 8.0)
            })
        };
        if hashes.iter().all(listed) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no paths to {hashes:?}:\n{table}\npublisher log:\n{}\nreceiver log:\n{}",
            fs::read_to_string(root.path().join("publisher.log")).unwrap_or_default(),
            fs::read_to_string(root.path().join("receiver.log")).unwrap_or_default()
        );
        thread::sleep(Duration::from_secs(1));
    }
}

/// Python peer that links to `rnstransport.network` of the network
/// identity, sends a packet and requests paths the instance's other
/// management destinations serve, and prints how each request ended.
#[cfg(target_os = "linux")]
const NETWORK_DESTINATION_LINKER: &str = r#"
import RNS, sys, time, json, os
reticulum = RNS.Reticulum(sys.argv[1])
RNS.Transport.STAMP_DESTINATIONS = False
RNS.Transport.STAMP_PRS = False
network = RNS.Identity.from_file(sys.argv[2])
destination_hash = RNS.Destination.hash(network, "rnstransport", "network")
result = {"established": False}
deadline = time.time() + 30
while not RNS.Transport.has_path(destination_hash) and time.time() < deadline:
    RNS.Transport.request_path(destination_hash)
    time.sleep(1)
if RNS.Transport.has_path(destination_hash):
    destination = RNS.Destination(RNS.Identity.recall(destination_hash), RNS.Destination.OUT,
                                  RNS.Destination.SINGLE, "rnstransport", "network")
    link = RNS.Link(destination)
    while link.status != RNS.Link.ACTIVE and time.time() < deadline: time.sleep(0.1)
    result["established"] = link.status == RNS.Link.ACTIVE
    if result["established"]:
        RNS.Packet(link, b"ignored").send()
        for path in ["/status", "/path", "/list"]:
            outcome = []
            link.request(path, data=[True], timeout=4,
                         response_callback=lambda receipt: outcome.append("response"),
                         failed_callback=lambda receipt: outcome.append("failed"))
            until = time.time() + 8
            while not outcome and time.time() < until: time.sleep(0.1)
            # Whether the request's failure is reported within the wait
            # varies between releases; only an answer matters.
            result[path] = "response" if "response" in outcome else "unanswered"
        result["active"] = link.status == RNS.Link.ACTIVE
print(json.dumps(result), flush=True)
os._exit(0)
"#;

/// A Python peer links to the `rnstransport.network` destination of an
/// instance run by `publisher`: the link is established and stays up, and
/// requests on it go unanswered, even for paths the instance's remote
/// management and blackhole destinations answer.
#[cfg(target_os = "linux")]
fn network_destination_link(publisher: Daemon) {
    let root = tempfile::tempdir().unwrap();
    let publisher_dir = root.path().join("publisher");
    let peer_dir = root.path().join("peer");
    fs::create_dir_all(&publisher_dir).unwrap();
    fs::create_dir_all(&peer_dir).unwrap();
    let network_identity = root.path().join("network_identity");
    let port = TcpPortReservation::new().port();
    fs::write(
        publisher_dir.join("config"),
        format!(
            "{CHEAP_STAMPS_EMITTED}[reticulum]\n  enable_transport = Yes\n  share_instance = No\n  \
             network_identity = {}\n  enable_remote_management = Yes\n  \
             publish_blackhole = Yes\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[network server]]\n    type = TCPServerInterface\n    \
             enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {port}\n",
            network_identity.display()
        ),
    )
    .unwrap();
    fs::write(peer_dir.join("config"), stamp_enforcing_client_config(port)).unwrap();
    let publisher_log = root.path().join("publisher.log");
    let mut daemon = spawn_daemon(publisher, &publisher_dir, &publisher_log);
    wait_for_port(port, &mut daemon, "publisher TCP server");

    let mut linker = Command::new("python3");
    linker.env("PYTHONUNBUFFERED", "1").args([
        "-c",
        NETWORK_DESTINATION_LINKER,
        peer_dir.to_str().unwrap(),
        network_identity.to_str().unwrap(),
    ]);
    let output = run(linker);
    assert_success(&output, "network destination linker");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let result: serde_json::Value = stdout
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .unwrap_or_else(|| panic!("no result in {stdout}"));
    assert_eq!(
        result,
        serde_json::json!({
            "established": true,
            "/status": "unanswered",
            "/path": "unanswered",
            "/list": "unanswered",
            "active": true,
        }),
        "publisher log:\n{}",
        fs::read_to_string(&publisher_log).unwrap_or_default()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_links_to_rust_network_destination() {
    network_destination_link(Daemon::Rust);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_links_to_python_network_destination() {
    network_destination_link(Daemon::Python);
}

/// A shared instance with `shared_instance_type = tcp` and an `rpc_key`,
/// run by one implementation, answers the other's rnstatus over TCP. The
/// client runs from a copy of the config without the daemon's storage, so
/// only the configured key, not one derived from the daemon's transport
/// identity, authenticates it.
#[cfg(target_os = "linux")]
fn tcp_shared_instance_with_rpc_key(daemon: Daemon) {
    let root = tempfile::tempdir().unwrap();
    let daemon_dir = root.path().join("daemon");
    let client_dir = root.path().join("client");
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::create_dir_all(&client_dir).unwrap();
    let (shared_port, control_port) = {
        let shared = TcpPortReservation::new();
        let control = TcpPortReservation::new();
        (shared.port(), control.port())
    };
    let instance = format!("tcp-rpc-key-{}-{}", daemon as u8, std::process::id());
    let config = format!(
        "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
         instance_name = {instance}\n  shared_instance_type = tcp\n  \
         shared_instance_port = {shared_port}\n  instance_control_port = {control_port}\n  \
         rpc_key = 5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e\n\
         [logging]\n  loglevel = 4\n\
         [interfaces]\n"
    );
    fs::write(daemon_dir.join("config"), &config).unwrap();
    fs::write(client_dir.join("config"), &config).unwrap();

    let mut daemon_process = spawn_daemon(daemon, &daemon_dir, &root.path().join("daemon.log"));
    wait_for_port(control_port, &mut daemon_process, "TCP RPC port");
    // No abstract sockets with shared_instance_type = tcp.
    let unix_sockets = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    assert!(
        !unix_sockets.contains(&format!("@rns/{instance}")),
        "the shared instance opened an abstract socket"
    );

    let client_config = client_dir.to_str().unwrap().to_string();
    let mut rnstatus = match daemon {
        Daemon::Python => Command::new(env!("CARGO_BIN_EXE_rnstatus")),
        Daemon::Rust => {
            let mut command = Command::new("python3");
            // Reticulum swaps stdout for /dev/null when it exits, which can drop
            // buffered output; print it as it is written.
            command.env("PYTHONUNBUFFERED", "1");
            command.args(["-m", "RNS.Utilities.rnstatus"]);
            command
        }
    };
    rnstatus.args(["--config", &client_config]);
    let output = run(rnstatus);
    daemon_process.assert_running("daemon");
    assert_success(
        &output,
        "rnstatus against a TCP shared instance with an RPC key",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("Could not get") && !stdout.contains("No shared"),
        "{stdout}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_rnstatus_reaches_python_tcp_instance_with_rpc_key() {
    tcp_shared_instance_with_rpc_key(Daemon::Python);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnstatus_reaches_rust_tcp_instance_with_rpc_key() {
    tcp_shared_instance_with_rpc_key(Daemon::Rust);
}

/// A Rust node with `autoconnect_discovered_interfaces` auto-connects the
/// Backbone interface a Python node announces, under the default upstream
/// policy. The Python node listens for the Rust node's link, so the link is
/// up before Python's first discovery announce a minute after startup.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_instance_autoconnects_python_discovered_backbone() {
    // Upstream auto-connects `RNS` announcers from 1.5.7 on.
    let mut version = Command::new("python3");
    version.args(["-c", "import RNS; print(RNS.__version__)"]);
    let version = run(version);
    let version: Vec<u32> = String::from_utf8_lossy(&version.stdout)
        .trim()
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    if version.as_slice() < [1, 5, 7].as_slice() {
        eprintln!("Python Reticulum {version:?} predates auto-connect qualification; skipping");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let python_dir = root.path().join("python");
    let rust_dir = root.path().join("rust");
    fs::create_dir_all(&python_dir).unwrap();
    fs::create_dir_all(&rust_dir).unwrap();
    let ports: Vec<TcpPortReservation> = (0..6).map(|_| TcpPortReservation::new()).collect();
    let port = |i: usize| ports[i].port();
    let (link_port, backbone_port, py_shared, py_control, rs_shared, rs_control) =
        (port(0), port(1), port(2), port(3), port(4), port(5));
    let pid = std::process::id();
    let name = "Python Backbone Target";
    fs::write(
        python_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
             instance_name = ac-python-{pid}\n  shared_instance_port = {py_shared}\n  \
             instance_control_port = {py_control}\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[python backbone]]\n    type = BackboneInterface\n    \
             enabled = Yes\n    listen_on = ::\n    port = {backbone_port}\n    \
             discoverable = Yes\n    discovery_name = {name}\n    \
             reachable_on = localhost\n    discovery_stamp_value = 2\n  \
             [[link server]]\n    type = TCPServerInterface\n    enabled = Yes\n    \
             listen_ip = 127.0.0.1\n    listen_port = {link_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        rust_dir.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  enable_transport = No\n  share_instance = Yes\n  \
             instance_name = ac-rust-{pid}\n  shared_instance_port = {rs_shared}\n  \
             instance_control_port = {rs_control}\n  discover_interfaces = Yes\n  \
             required_discovery_value = 2\n  autoconnect_discovered_interfaces = 1\n\
             [logging]\n  loglevel = 4\n\
             [interfaces]\n  [[link to python]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {link_port}\n"
        ),
    )
    .unwrap();
    drop(ports);

    let mut python = spawn_daemon(Daemon::Python, &python_dir, &root.path().join("python.log"));
    wait_for_port(link_port, &mut python, "Python link server");
    let mut rust = spawn_daemon(Daemon::Rust, &rust_dir, &root.path().join("rust.log"));

    // Upstream's announcer waits a minute before its first announce.
    let rust_config = rust_dir.to_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        python.assert_running("Python rnsd");
        rust.assert_running("Rust rnsd");
        let mut rnstatus = Command::new(env!("CARGO_BIN_EXE_rnstatus"));
        rnstatus.args(["--config", &rust_config]);
        let output = run(rnstatus);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // The auto-connected interface is up under its discovered name.
        if stdout
            .split("\n\n")
            .any(|block| block.contains(name) && block.contains("Status    : Up"))
        {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "the Rust node never auto-connected the Python Backbone interface:\n{stdout}\n\
                 python log:\n{}\nrust log:\n{}",
                fs::read_to_string(root.path().join("python.log")).unwrap_or_default(),
                fs::read_to_string(root.path().join("rust.log")).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rust_instance_reads_python_encrypted_discovery() {
    encrypted_discovery(Daemon::Python, Daemon::Rust);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_instance_reads_rust_encrypted_discovery() {
    encrypted_discovery(Daemon::Rust, Daemon::Python);
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_client_retains_destination_data_on_rust_instance() {
    // A client of a shared instance marks known destinations as used,
    // retained or unretained with the destination_data and identity_data
    // RPC calls (upstream since 1.1.7).
    let harness = Harness::start("python-destination-data");
    let config = harness.client_config.to_str().unwrap().to_string();
    let mut command = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    command.env("PYTHONUNBUFFERED", "1");
    command.args([
        "-c",
        r#"
import RNS, sys, time
r = RNS.Reticulum(sys.argv[1])
identity = RNS.Identity()
destination = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "retain")
destination.announce()
deadline = time.time() + 15
while not r._used_destination_data(destination.hash):
    if time.time() > deadline: sys.exit("the shared instance never learned the destination")
    time.sleep(0.2)
print("retain", r._retain_destination_data(destination.hash))
print("used-while-retained", r._used_destination_data(destination.hash))
print("unretain", r._unretain_destination_data(destination.hash))
print("used", r._used_destination_data(destination.hash))
print("retain-unknown", r._retain_destination_data(bytes(16)))
print("retain-identity", r._retain_identity(identity.hash))
print("retain-unknown-identity", r._retain_identity(bytes(16)))
"#,
        &config,
    ]);
    let output = run(command);
    assert_success(&output, "Python destination_data calls");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let results: Vec<&str> = stdout
        .lines()
        .filter(|line| !line.starts_with('['))
        .collect();
    assert_eq!(
        results,
        [
            "retain True",
            "used-while-retained False",
            "unretain True",
            "used True",
            "retain-unknown False",
            "retain-identity True",
            "retain-unknown-identity False",
        ],
        "{stdout}"
    );
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnstatus_manages_rust_interface() {
    let mut version_command = Command::new("python3");
    // Reticulum swaps stdout for /dev/null when it exits, which can drop
    // buffered output; print it as it is written.
    version_command.env("PYTHONUNBUFFERED", "1");
    version_command.args(["-c", "import RNS; print(RNS.__version__)"]);
    let version_output = run(version_command);
    assert_success(&version_output, "read Python Reticulum version");
    let version = String::from_utf8_lossy(&version_output.stdout);
    let parts: Vec<u32> = version
        .trim()
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    if parts.as_slice() < [1, 5, 5].as_slice() {
        return;
    }

    let harness = Harness::start("python-management");
    let config_path = harness.listener_config.join("config");
    let mut config = fs::read_to_string(&config_path).unwrap();
    config.push_str(
        "\n  [[Managed UDP]]\n    type = UDPInterface\n    enabled = no\n    forward_ip = 127.0.0.1\n    forward_port = 9\n",
    );
    fs::write(&config_path, config).unwrap();

    for (action, result) in [
        ("attach", "attached"),
        ("reload", "reloaded"),
        ("detach", "detached"),
    ] {
        let mut command = harness.python_command("rnstatus");
        command.args([
            "--config",
            harness.listener_config.to_str().unwrap(),
            &format!("--{action}"),
            "Managed UDP",
        ]);
        let output = run(command);
        assert_success(&output, &format!("Python rnstatus --{action}"));
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&format!("was {result}")),
            "unexpected rnstatus output: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

/// Whether the Python rnpath's source contains `needle`: `"--usage"` for
/// releases with `-u`, `{u_str}` for those that print its suffix (upstream
/// db67adea; before it the suffix was computed and never printed),
/// `"--vias"` for those that print next hops only with `-V` (upstream
/// 9568b704).
fn python_rnpath_source_contains(needle: &str) -> bool {
    python_utility_source_contains("rnpath", needle)
}

/// Whether the source of the Python utility `RNS.Utilities.<utility>`
/// contains `needle`.
fn python_utility_source_contains(utility: &str, needle: &str) -> bool {
    python_module_source_contains(&format!("RNS.Utilities.{utility}"), needle)
}

/// Whether the source of the Python module `module` contains `needle`.
fn python_module_source_contains(module: &str, needle: &str) -> bool {
    let mut probe = Command::new("python3");
    probe.env("PYTHONUNBUFFERED", "1");
    probe.args([
        "-c",
        &format!("import inspect, {module} as m; print({needle:?} in inspect.getsource(m))"),
    ]);
    let probe = run(probe);
    String::from_utf8_lossy(&probe.stdout).trim() == "True"
}

/// Upstream 134dc677: Python `rnstatus -F` reads the filtered traffic keys
/// of every interface and of the totals without checking for them, so a
/// Rust daemon must always report them.
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_rnstatus_shows_rust_filtered_traffic() {
    if !python_utility_source_contains("rnstatus", "--filter-stats") {
        eprintln!("Python rnstatus predates filtered traffic stats; skipping");
        return;
    }
    let harness = Harness::start("python-filtered");
    let mut command = harness.python_command("rnstatus");
    command.args([
        "--config",
        harness.listener_config.to_str().unwrap(),
        "-F",
        "-t",
        "-s",
        "frx",
    ]);
    let output = run(command);
    assert_success(&output, "Python rnstatus -F -t -s frx");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("    Filtered  : "), "{stdout}");
    assert!(stdout.contains(" Filtered     : "), "{stdout}");
}

/// What an `rnpath <destination>` run finally shows: the text after its
/// last carriage return, past the request spinner.
fn final_rnpath_line(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .trim_end()
        .rsplit('\r')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn rnpath_looks_up_a_destination_as_python_does() {
    let harness = Harness::start("rnpath-lookup");
    let listener_identity = harness.path("listener.identity");
    let receive = harness.path("receive");
    fs::create_dir_all(&receive).unwrap();
    let destination = harness.destination(Implementation::Rust, "rncp", &listener_identity);
    let listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &listener_identity,
        &destination,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
            "-b".into(),
            "1".into(),
        ],
    );
    harness.wait_for_client_path(&destination, &listener);
    let config = harness.client_config.to_str().unwrap().to_string();

    let lookup = |rust: bool, destination: &str, extra: &[&str]| -> Output {
        let mut command = if rust {
            harness.rust_command("rnpath", Side::Client)
        } else {
            harness.python_command("rnpath")
        };
        command
            .args(["--config", &config])
            .args(extra)
            .arg(destination);
        command.output().expect("run rnpath")
    };

    let python = lookup(false, &destination, &["-w", "5"]);
    let rust = lookup(true, &destination, &["-w", "5"]);
    for (name, output) in [("Python", &python), ("Rust", &rust)] {
        assert!(
            output.status.success(),
            "{name} rnpath failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let found = final_rnpath_line(&python);
    assert!(found.starts_with("Path found, destination"), "{found}");
    assert_eq!(final_rnpath_line(&rust), found);

    // Python's rnpath means to exit 1 on these failures, but a shared
    // instance client's exit races its LocalInterface reader, which on
    // seeing the connection close calls RNS.exit() and so os._exit(0);
    // on a slow runner Python exits 0. The output is what is compared.
    let python_failed = |output: &Output| matches!(output.status.code(), Some(0) | Some(1));

    let unknown = "0123456789abcdef0123456789abcdef";
    let python = lookup(false, unknown, &["-w", "1"]);
    let rust = lookup(true, unknown, &["-w", "1"]);
    assert!(python_failed(&python), "{:?}", python.status);
    assert_eq!(rust.status.code(), Some(1));
    assert_eq!(final_rnpath_line(&rust), final_rnpath_line(&python));
    assert_eq!(final_rnpath_line(&rust), "Path not found");

    for bad in ["abcd", "zz23456789abcdef0123456789abcdef"] {
        let python = lookup(false, bad, &[]);
        let rust = lookup(true, bad, &[]);
        assert!(python_failed(&python), "{:?}", python.status);
        assert_eq!(rust.status.code(), Some(1));
        assert_eq!(rust.stdout, python.stdout);
    }
}

/// A shared instance run by `daemon` with a TCP server and a probe responder,
/// in its own config directory.
#[cfg(target_os = "linux")]
struct ProbeInstance {
    _root: tempfile::TempDir,
    config: PathBuf,
    instance: String,
    transport_port: u16,
    probe_hash: String,
    _daemon: ProcessGuard,
}

#[cfg(target_os = "linux")]
impl ProbeInstance {
    fn start(daemon: Daemon, label: &str) -> Self {
        let _startup_guard = HARNESS_START_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("instance");
        fs::create_dir_all(&config).unwrap();
        let shared = TcpPortReservation::new();
        let control = TcpPortReservation::new();
        let transport = TcpPortReservation::new();
        let transport_port = transport.port();
        let control_port = control.port();
        let instance = format!("{label}-{}", std::process::id());
        fs::write(
            config.join("config"),
            format!(
                "{CHEAP_STAMPS}[reticulum]\n  enable_transport = Yes\n  share_instance = Yes\n  \
                 instance_name = {instance}\n  shared_instance_port = {}\n  \
                 instance_control_port = {}\n  respond_to_probes = Yes\n  \
                 discover_interfaces = No\n\n[logging]\n  loglevel = 4\n\n\
                 [interfaces]\n  [[TCP Server]]\n    type = TCPServerInterface\n    \
                 enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n",
                shared.port(),
                control.port()
            ),
        )
        .unwrap();
        drop((shared, control, transport));
        let mut process = spawn_daemon(daemon, &config, &root.path().join("daemon.log"));
        wait_for_abstract_socket(&format!("rns/{instance}"), &mut process, "daemon");
        wait_for_port(transport_port, &mut process, "daemon TCP server");
        wait_for_rpc(&instance, control_port, &mut process, "daemon RPC");
        // Python writes the transport identity just after opening the socket.
        let identity_path = config.join("storage").join("transport_identity");
        let deadline = Instant::now() + START_TIMEOUT;
        let identity = loop {
            match rns_net::storage::load_identity(&identity_path) {
                Ok(identity) => break identity,
                Err(error) => {
                    process.assert_running("daemon");
                    assert!(Instant::now() < deadline, "no transport identity: {error}");
                    thread::sleep(Duration::from_millis(50));
                }
            }
        };
        let probe_hash = rns_core::destination::destination_hash(
            "rnstransport",
            &["probe"],
            Some(identity.hash()),
        )
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
        ProbeInstance {
            _root: root,
            config,
            instance,
            transport_port,
            probe_hash,
            _daemon: process,
        }
    }
}

#[cfg(target_os = "linux")]
fn utility_command(implementation: Daemon, utility: &str) -> Command {
    match implementation {
        Daemon::Python => {
            let mut command = Command::new("python3");
            command
                .args(["-m", &format!("RNS.Utilities.{utility}")])
                .env("PYTHONUNBUFFERED", "1");
            command
        }
        Daemon::Rust => Command::new(match utility {
            "rnstatus" => env!("CARGO_BIN_EXE_rnstatus"),
            "rnpath" => env!("CARGO_BIN_EXE_rnpath"),
            "rnprobe" => env!("CARGO_BIN_EXE_rnprobe"),
            other => panic!("no Rust binary for {other}"),
        }),
    }
}

/// The utilities that talk to a shared instance, run by one implementation
/// against a shared instance run by the other: each succeeds, and none
/// prints a Python traceback or a Rust panic. This is the cross check that
/// caught the interface stats, RPC address and probe gaps.
#[cfg(target_os = "linux")]
fn utilities_run_cleanly_against(daemon: Daemon, utilities: Daemon) {
    let instance = ProbeInstance::start(
        daemon,
        if daemon == Daemon::Rust {
            "sweep-rust"
        } else {
            "sweep-python"
        },
    );
    let config = instance.config.to_str().unwrap();
    let probe = instance.probe_hash.as_str();
    let invocations: [(&str, Vec<&str>); 6] = [
        ("rnstatus", vec![]),
        ("rnstatus", vec!["-a"]),
        ("rnpath", vec!["-t"]),
        ("rnpath", vec!["-r"]),
        ("rnprobe", vec!["-t", "15", "rnstatus.probe", probe]),
        (
            "rnprobe",
            vec!["-t", "15", "-n", "2", "rnstransport.probe", probe],
        ),
    ];
    for (utility, args) in invocations {
        // The first probe uses a wrong name on purpose: it must fail cleanly
        // (no path to the hash its name gives), not crash.
        let expect_success = !args.contains(&"rnstatus.probe");
        let mut command = utility_command(utilities, utility);
        command.args(["--config", config]).args(&args);
        let output = run(command);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let what = format!("{utility} {}", args.join(" "));
        for marker in ["Traceback", "panicked", "KeyError", "Exception"] {
            assert!(
                !stdout.contains(marker) && !stderr.contains(marker),
                "{what} printed {marker}:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
        if expect_success {
            assert_success(&output, &what);
        }
        if utility == "rnprobe" && expect_success {
            assert!(
                stdout.contains("Valid reply") && stdout.contains("packet loss 0.0%"),
                "{what}:\n{stdout}"
            );
        }
        if utility == "rnstatus" {
            assert!(
                stdout.contains(&format!("Shared Instance[rns/{}]", instance.instance)),
                "{what} lists no shared instance:\n{stdout}"
            );
            assert!(
                stdout.contains("TCPServerInterface[TCP Server/127.0.0.1:"),
                "{what} lists no TCP server:\n{stdout}"
            );
        }
    }
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
#[cfg(target_os = "linux")]
fn python_utilities_run_cleanly_against_rust_instance() {
    utilities_run_cleanly_against(Daemon::Rust, Daemon::Python);
}

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
#[cfg(target_os = "linux")]
fn rust_utilities_run_cleanly_against_python_instance() {
    utilities_run_cleanly_against(Daemon::Python, Daemon::Rust);
}

/// A destination that enforces ratchets, run by Python as an instance of its
/// own over TCP to a Rust rnsd: Rust rnprobe, a shared instance client of
/// that rnsd, gets a proof back only if it encrypted to the announced
/// ratchet (the shared client used to have no ratchet store).
#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
#[cfg(target_os = "linux")]
fn rust_shared_client_probes_a_python_destination_enforcing_ratchets() {
    let instance = ProbeInstance::start(Daemon::Rust, "ratchet-rust");
    let root = tempfile::tempdir().unwrap();
    let python_config = root.path().join("python");
    fs::create_dir_all(&python_config).unwrap();
    fs::write(
        python_config.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\n  share_instance = No\n  discover_interfaces = No\n\n\
             [interfaces]\n  [[TCP Client]]\n    type = TCPClientInterface\n    \
             enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {}\n",
            instance.transport_port
        ),
    )
    .unwrap();
    let script = format!(
        r#"
import RNS, sys, time
r = RNS.Reticulum("{config}", loglevel=RNS.LOG_WARNING)
identity = RNS.Identity()
d = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "ratchet")
d.enable_ratchets("{ratchets}")
d.enforce_ratchets()
d.set_proof_strategy(RNS.Destination.PROVE_ALL)
d.set_packet_callback(lambda data, packet: print("DECRYPTED", len(data), flush=True))
print("DESTINATION", RNS.hexrep(d.hash, delimit=False), flush=True)
while True:
    d.announce()
    time.sleep(2)
"#,
        config = python_config.display(),
        ratchets = root.path().join("ratchets").display(),
    );
    let mut command = Command::new("python3");
    command.args(["-c", &script]).env("PYTHONUNBUFFERED", "1");
    let log = root.path().join("python.log");
    let mut python = spawn_logged(command, &log);
    let deadline = Instant::now() + START_TIMEOUT;
    let destination = loop {
        python.assert_running("Python ratchet destination");
        if let Some(line) = fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix("DESTINATION ").map(str::to_string))
        {
            break line;
        }
        assert!(Instant::now() < deadline, "no destination announced");
        thread::sleep(Duration::from_millis(50));
    };

    let mut command = Command::new(env!("CARGO_BIN_EXE_rnprobe"));
    command.args([
        "--config",
        instance.config.to_str().unwrap(),
        "-t",
        "20",
        "interop.ratchet",
        &destination,
    ]);
    let output = run(command);
    assert_success(&output, "Rust rnprobe to a ratchet-enforcing destination");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Valid reply"), "{stdout}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(&log)
        .unwrap_or_default()
        .contains("DECRYPTED")
    {
        assert!(
            Instant::now() < deadline,
            "Python never decrypted the probe:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// A Python shared instance client in its own storage path (split mode):
/// it cannot open the instance's known destinations database, so since
/// upstream 48c77061 it loads the instance's table over RPC, then waits
/// for a destination it has not heard of yet to be announced.
const SPLIT_MODE_KNOWN_DESTINATIONS: &str = r#"
import json, os, sys, time
import RNS
configdir, known_hex, ready_path, later_path = sys.argv[1:5]
reticulum = RNS.Reticulum(configdir=configdir, loglevel=RNS.LOG_DEBUG)
table = RNS.Identity.known_destinations
known = bytes.fromhex(known_hex)
entry = table.get(known) if isinstance(table, dict) else None
print("LOADED " + json.dumps({
    "client": reticulum.is_connected_to_shared_instance,
    "table": type(table).__name__,
    "types": [type(e).__name__ for e in entry] if entry else None,
    "used": entry[4] if entry else None,
    "recalled": RNS.Identity.recall(known) is not None,
}), flush=True)
open(ready_path, "w").close()
deadline = time.time() + 30
while not os.path.exists(later_path) and time.time() < deadline: time.sleep(0.05)
later = bytes.fromhex(open(later_path).read().strip())
while time.time() < deadline and RNS.Identity.recall(later, _no_use=True) is None: time.sleep(0.05)
remembered = RNS.Identity.known_destinations.get(later)
print("LATER " + json.dumps({
    "recalled": RNS.Identity.recall(later) is not None,
    "types": [type(e).__name__ for e in remembered] if remembered else None,
}), flush=True)
"#;

#[test]
#[ignore = "requires Python Reticulum; exercised by the pinned interop CI matrix"]
fn python_split_mode_client_loads_rust_known_destinations_over_rpc() {
    // Upstream loads known destinations over RPC in split mode from 1.6.1 on.
    let version = python_rns_version();
    if version.as_slice() < [1, 6, 1].as_slice() {
        eprintln!("Python Reticulum {version:?} predates split mode RPC loading; skipping");
        return;
    }
    let harness = Harness::start("python-split-known");
    let known_identity = harness.path("known.identity");
    let receive = harness.path("receive");
    fs::create_dir_all(&receive).unwrap();
    let known = harness.destination(Implementation::Rust, "rncp", &known_identity);
    let _known_listener = harness.listener(
        Implementation::Rust,
        "rncp",
        &known_identity,
        &known,
        &[
            "--no-auth".into(),
            "--save".into(),
            receive.to_string_lossy().into_owned(),
        ],
    );

    // The client daemon's instance settings and RPC key, in a config
    // directory of its own: nothing there holds known_destinations.db.
    let split_config = harness.path("split-reticulum");
    fs::create_dir_all(&split_config).unwrap();
    let daemon_config = fs::read_to_string(harness.client_config.join("config")).unwrap();
    let instance_lines: String = daemon_config
        .lines()
        .filter(|line| {
            [
                "instance_name",
                "shared_instance_port",
                "instance_control_port",
            ]
            .iter()
            .any(|key| line.trim_start().starts_with(key))
        })
        .map(|line| format!("{}\n", line.trim()))
        .collect();
    let (_, auth_key) = harness.client_rpc();
    let rpc_key: String = auth_key.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(
        split_config.join("config"),
        format!(
            "{CHEAP_STAMPS}[reticulum]\nshare_instance = Yes\n{instance_lines}rpc_key = {rpc_key}\n\n[interfaces]\n"
        ),
    )
    .unwrap();

    let ready = harness.path("split.ready");
    let later_path = harness.path("split.later");
    let log = harness.path("split-client.log");
    let mut command = Command::new("python3");
    command.env("PYTHONUNBUFFERED", "1");
    command.args(["-c", SPLIT_MODE_KNOWN_DESTINATIONS]);
    command
        .arg(&split_config)
        .arg(&known)
        .arg(&ready)
        .arg(&later_path);
    let mut split = spawn_logged(command, &log);
    let deadline = Instant::now() + START_TIMEOUT;
    while !ready.exists() {
        split.assert_running("Python split mode client");
        assert!(
            Instant::now() < deadline,
            "split mode client did not load:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(25));
    }

    // A destination announced after the client loaded its table.
    let later_identity = harness.path("later.identity");
    let later = harness.destination(Implementation::Rust, "rnx", &later_identity);
    let _later_listener = harness.listener(
        Implementation::Rust,
        "rnx",
        &later_identity,
        &later,
        &["--noauth".into()],
    );
    fs::write(&later_path, &later).unwrap();

    let deadline = Instant::now() + Duration::from_secs(40);
    while split.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "split mode client did not finish:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(50));
    }
    let text = fs::read_to_string(&log).unwrap();
    let line = |prefix: &str| -> serde_json::Value {
        let json = text
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {prefix}line:\n{text}"));
        serde_json::from_str(json).unwrap()
    };
    // Upstream's own log lines for the RPC path.
    assert!(
        text.contains(
            "Potentially running in split mode, attempting to load known destinations over RPC..."
        ),
        "{text}"
    );
    assert!(
        !text.contains("Could not load known destinations from shared instance:")
            && !text.contains("Shared instance RPC failed while getting known destinations"),
        "{text}"
    );
    let loaded = line("LOADED ");
    assert_eq!(loaded["client"], true, "{text}");
    assert_eq!(loaded["table"], "dict", "{text}");
    // [last_heard, packet_hash, public_key, app_data, used, stamp,
    // stamp_value, lr_cost] of a stamped announce. `used` is the time of
    // last use (a float) once the daemon has used the destination, 0
    // before.
    let mut types = loaded["types"].clone();
    let used = types[4].take();
    assert!(used == "float" || used == "int", "{text}");
    assert_eq!(
        types,
        serde_json::json!(["float", "bytes", "bytes", "NoneType", null, "bytes", "float", "float"]),
        "{text}"
    );
    assert_eq!(loaded["recalled"], true, "{text}");
    let later = line("LATER ");
    assert_eq!(later["recalled"], true, "{text}");
    assert_eq!(later["types"].as_array().map(Vec::len), Some(8), "{text}");
}

/// The `RNS.__version__` of the Python Reticulum the interop tests run, as
/// numbers.
fn python_rns_version() -> Vec<u32> {
    let mut version = Command::new("python3");
    version.args(["-c", "import RNS; print(RNS.__version__)"]);
    let version = run(version);
    assert_success(&version, "read Python Reticulum version");
    String::from_utf8_lossy(&version.stdout)
        .trim()
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect()
}
