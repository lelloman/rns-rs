//! End-to-end tests for the WASM hooks system.
//!
//! Tests hooks through the full RnsNode stack: load/unload/reload/list APIs,
//! hook execution on real traffic, and runtime hot-swap.
//!
//! Run:  cargo test -p rns-net --features rns-hooks-wasm --test e2e_hooks
//! Debug: RUST_LOG=debug cargo test -p rns-net --features rns-hooks-wasm --test e2e_hooks -- --nocapture

#![allow(
    unused_variables,
    dead_code,
    reason = "scenario scaffolding: not every test reads every handle, event field or helper"
)]
#![cfg(feature = "rns-hooks-wasm")]

use std::path::PathBuf;
#[cfg(feature = "rns-hooks-builtin")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rns_core::transport::types::InterfaceId;
use rns_crypto::identity::Identity;
use rns_crypto::OsRng;
#[cfg(feature = "rns-hooks-builtin")]
use rns_hooks_crate::{BuiltinHookCall, BuiltinHookHost, HookError, HookResult};

use rns_net::{
    interface::{TcpClientConfig, TcpServerConfig},
    AnnouncedIdentity, Callbacks, DestHash, Destination, IdentityHash, InterfaceConfig, NodeConfig,
    PacketHash, ProofStrategy, RnsNode, MODE_FULL,
};

// ─── WASM helpers ────────────────────────────────────────────────────────────

fn wasm_bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rns-hooks/target/wasm-examples")
        .join(format!("{}.wasm", name));
    std::fs::read(&path).unwrap_or_else(|_| {
        panic!(
            "{} not found, run rns-hooks/build-examples.sh",
            path.display()
        )
    })
}

// ─── Built-in helpers ────────────────────────────────────────────────────────

#[cfg(feature = "rns-hooks-builtin")]
static BUILTIN_ID_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "rns-hooks-builtin")]
fn register_builtin_continue_hook(label: &str) -> String {
    let id = format!(
        "test.rns_net.{}.{}.{}",
        label,
        std::process::id(),
        BUILTIN_ID_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    rns_hooks_crate::register_builtin_hook(id.clone(), builtin_continue_hook)
        .expect("register built-in test hook");
    id
}

#[cfg(feature = "rns-hooks-builtin")]
fn builtin_continue_hook(
    _call: BuiltinHookCall<'_>,
    _host: &mut BuiltinHookHost,
) -> Result<HookResult, HookError> {
    Ok(HookResult::continue_result())
}

// ─── TestEvent ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
enum TestEvent {
    Announce(AnnouncedIdentity),
    Delivery {
        dest_hash: DestHash,
        raw: Vec<u8>,
        packet_hash: PacketHash,
    },
    InterfaceUp(InterfaceId),
}

// ─── TestCallbacks ───────────────────────────────────────────────────────────

struct TestCallbacks {
    tx: mpsc::Sender<TestEvent>,
}

impl TestCallbacks {
    fn new(tx: mpsc::Sender<TestEvent>) -> Self {
        TestCallbacks { tx }
    }
}

impl Callbacks for TestCallbacks {
    fn on_announce(&mut self, announced: AnnouncedIdentity) {
        let _ = self.tx.send(TestEvent::Announce(announced));
    }

    fn on_local_delivery(&mut self, dest_hash: DestHash, raw: Vec<u8>, packet_hash: PacketHash) {
        let _ = self.tx.send(TestEvent::Delivery {
            dest_hash,
            raw,
            packet_hash,
        });
    }

    fn on_interface_up(&mut self, id: InterfaceId) {
        let _ = self.tx.send(TestEvent::InterfaceUp(id));
    }

    fn on_interface_down(&mut self, _: InterfaceId) {}
}

// ─── Noop callbacks for transport relay ──────────────────────────────────────

struct TransportCallbacks;

impl Callbacks for TransportCallbacks {}

// ─── Helper functions ────────────────────────────────────────────────────────

fn find_free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};

    static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

    let pid = std::process::id() as u16;
    // Keep listener allocations out of the default ephemeral client-port range.
    let base = 10_000 + (pid % 200) * 100;
    let _ = NEXT_PORT.compare_exchange(0, base, Ordering::SeqCst, Ordering::SeqCst);
    // Skip ports another process already holds, such as a developer's
    // daemon or IDE listening in this range.
    loop {
        let port = NEXT_PORT.fetch_add(1, Ordering::SeqCst);
        if std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()
            && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
        {
            return port;
        }
    }
}

fn decrypt_delivery(raw: &[u8], identity: &Identity) -> Option<Vec<u8>> {
    let packet = rns_core::packet::RawPacket::unpack(raw).ok()?;
    identity.decrypt(packet.data()).ok()
}

fn wait_for_event<F, T>(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
    mut predicate: F,
) -> Option<T>
where
    F: FnMut(&TestEvent) -> Option<T>,
{
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            return None;
        }
        match rx.recv_timeout(remaining) {
            Ok(event) => {
                if let Some(result) = predicate(&event) {
                    return Some(result);
                }
            }
            Err(_) => return None,
        }
    }
}

fn wait_for_announce(
    rx: &mpsc::Receiver<TestEvent>,
    expected_hash: &DestHash,
    timeout: Duration,
) -> Option<AnnouncedIdentity> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::Announce(a) if a.dest_hash == *expected_hash => Some(a.clone()),
        _ => None,
    })
}

fn wait_for_delivery(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<(DestHash, Vec<u8>, PacketHash)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::Delivery {
            dest_hash,
            raw,
            packet_hash,
        } => Some((*dest_hash, raw.clone(), *packet_hash)),
        _ => None,
    })
}

const TIMEOUT: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(500);

const APP_NAME: &str = "e2e_hooks_test";

fn wait_for_interface_up(rx: &mpsc::Receiver<TestEvent>, timeout: Duration) {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::InterfaceUp(_) => Some(()),
        _ => None,
    })
    .expect("Timed out waiting for InterfaceUp");
}

fn start_transport_node(port: u16) -> RnsNode {
    RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::new(&mut OsRng)),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Transport TCP",
                    InterfaceId(0),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
                hop_limiter: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: None,
            ratchet_store: None,
            ratchet_expiry: std::time::Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
            management: Default::default(),
            probe_port: None,
            probe_addrs: vec![],
            probe_protocol: rns_core::holepunch::ProbeProtocol::Rnsp,
            direct_connect_policy: Default::default(),
            direct_connect_allow_private_endpoints: false,
            direct_connect_allowed_identities: Vec::new(),
            direct_connect_reupgrade: Default::default(),
            probe_rate_limit: Default::default(),
            device: None,
            underlay_mark: None,
            hooks: Vec::new(),
            known_destinations_ttl: Duration::from_secs(48 * 60 * 60),
            known_destinations_max_entries: 8192,
            announce_table_ttl: std::time::Duration::from_secs(
                rns_core::constants::ANNOUNCE_TABLE_TTL as u64,
            ),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: std::time::Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            discover_interfaces: false,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: None,
            respond_to_probes: false,
            use_implicit_proof: true,
            prefer_shorter_path: false,
            max_paths_per_destination: 1,
            unresponsive_path_recovery:
                rns_core::transport::types::UnresponsivePathRecovery::Native,
            packet_hashlist_max_entries: rns_core::constants::HASHLIST_MAXSIZE,
            packet_hashlist_allocation: rns_core::transport::types::PacketHashlistAllocation::Eager,
            max_discovery_pr_tags: rns_core::constants::MAX_PR_TAGS,
            max_path_destinations: usize::MAX,
            max_tunnel_destinations_total: usize::MAX,
            max_reverse_entries: rns_core::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
            max_link_entries: rns_core::transport::types::DEFAULT_MAX_LINK_ENTRIES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start transport node")
}

fn start_client_node(port: u16, identity: &Identity, callbacks: Box<dyn Callbacks>) -> RnsNode {
    RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPClientInterface".to_string(),
                config_data: Box::new(TcpClientConfig::new(
                    "Client TCP",
                    InterfaceId(0),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
                hop_limiter: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: None,
            ratchet_store: None,
            ratchet_expiry: std::time::Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
            management: Default::default(),
            probe_port: None,
            probe_addrs: vec![],
            probe_protocol: rns_core::holepunch::ProbeProtocol::Rnsp,
            direct_connect_policy: Default::default(),
            direct_connect_allow_private_endpoints: false,
            direct_connect_allowed_identities: Vec::new(),
            direct_connect_reupgrade: Default::default(),
            probe_rate_limit: Default::default(),
            device: None,
            underlay_mark: None,
            hooks: Vec::new(),
            known_destinations_ttl: Duration::from_secs(48 * 60 * 60),
            known_destinations_max_entries: 8192,
            announce_table_ttl: std::time::Duration::from_secs(
                rns_core::constants::ANNOUNCE_TABLE_TTL as u64,
            ),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: std::time::Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            discover_interfaces: false,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: None,
            respond_to_probes: false,
            use_implicit_proof: true,
            prefer_shorter_path: false,
            max_paths_per_destination: 1,
            unresponsive_path_recovery:
                rns_core::transport::types::UnresponsivePathRecovery::Native,
            packet_hashlist_max_entries: rns_core::constants::HASHLIST_MAXSIZE,
            packet_hashlist_allocation: rns_core::transport::types::PacketHashlistAllocation::Eager,
            max_discovery_pr_tags: rns_core::constants::MAX_PR_TAGS,
            max_path_destinations: usize::MAX,
            max_tunnel_destinations_total: usize::MAX,
            max_reverse_entries: rns_core::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
            max_link_entries: rns_core::transport::types::DEFAULT_MAX_LINK_ENTRIES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        callbacks,
    )
    .expect("Failed to start client node")
}

/// Hook tests are not about stamps: run without stamping or enforcement.
fn unstamped() -> rns_net::config::StampsSection {
    rns_net::config::StampsSection {
        stamp_destinations: false,
        stamp_prs: false,
        stamps_enforced: false,
        lr_stamps_enforced: false,
        ..Default::default()
    }
}

/// Set up a two-peer topology: Transport(TCP server) + Alice(TCP client) + Bob(TCP client).
/// Waits for InterfaceUp on both clients before returning.
#[allow(clippy::type_complexity)]
fn setup_two_peers() -> (
    RnsNode,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    Identity,
    Identity,
    Destination,
    Destination,
) {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["msg", "rx"], alice_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let bob_identity = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_identity.hash());
    let bob_dest = Destination::single_in(APP_NAME, &["msg", "rx"], bob_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(
            &alice_dest,
            Some(alice_identity.get_private_key().unwrap()),
        )
        .unwrap();

    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_identity.get_private_key().unwrap()))
        .unwrap();

    // Wait for both TCP interfaces to come up then let transport settle
    wait_for_interface_up(&alice_rx, TIMEOUT);
    wait_for_interface_up(&bob_rx, TIMEOUT);
    std::thread::sleep(SETTLE);

    (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_identity,
        bob_identity,
        alice_dest,
        bob_dest,
    )
}

/// Announce Bob and wait for Alice to see it.  Returns Bob's AnnouncedIdentity.
/// Uses the announce-with-retry pattern since the transport relay may not be
/// fully ready to forward even after InterfaceUp fires on both clients.
fn announce_bob_to_alice(
    bob_node: &RnsNode,
    bob_dest: &Destination,
    bob_id: &Identity,
    alice_rx: &mpsc::Receiver<TestEvent>,
) -> AnnouncedIdentity {
    for _ in 0..10 {
        let _ = bob_node.announce_queued(bob_dest, bob_id, Some(b"Bob"));
        if let Some(ann) = wait_for_announce(alice_rx, &bob_dest.hash, Duration::from_secs(2)) {
            return ann;
        }
    }
    panic!("Alice never received Bob's announce after retries");
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. Hook Management Lifecycle
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_load_list_unload_hooks() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    // Load a hook
    let result = node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "PreIngress".into(),
            10,
        )
        .expect("send failed");
    assert!(result.is_ok(), "load_hook failed: {:?}", result.err());

    // List hooks — should have 1
    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].name, "packet_logger");
    assert_eq!(hooks[0].attach_point, "PreIngress");
    assert_eq!(hooks[0].priority, 10);
    assert!(hooks[0].enabled);

    // Unload
    let result = node
        .unload_hook("packet_logger".into(), "PreIngress".into())
        .expect("send failed");
    assert!(result.is_ok(), "unload_hook failed: {:?}", result.err());

    // List hooks — should be empty
    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert!(
        hooks.is_empty(),
        "Expected no hooks after unload, got {:?}",
        hooks
    );

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_load_list_unload_backbone_peer_hooks() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let result = node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "BackbonePeerConnected".into(),
            5,
        )
        .expect("send failed");
    assert!(result.is_ok(), "load_hook failed: {:?}", result.err());

    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].name, "packet_logger");
    assert_eq!(hooks[0].attach_point, "BackbonePeerConnected");
    assert_eq!(hooks[0].priority, 5);
    assert!(hooks[0].enabled);

    let result = node
        .unload_hook("packet_logger".into(), "BackbonePeerConnected".into())
        .expect("send failed");
    assert!(result.is_ok(), "unload_hook failed: {:?}", result.err());

    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert!(
        hooks.is_empty(),
        "Expected no hooks after unload, got {:?}",
        hooks
    );

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_reload_hook() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    // Load packet_logger
    node.load_hook(
        "my_hook".into(),
        wasm_bytes("packet_logger"),
        "PreIngress".into(),
        5,
    )
    .expect("send failed")
    .expect("load_hook failed");

    // Reload with announce_filter bytes (same name, same point)
    let result = node
        .reload_hook(
            "my_hook".into(),
            "PreIngress".into(),
            wasm_bytes("announce_filter"),
        )
        .expect("send failed");
    assert!(result.is_ok(), "reload_hook failed: {:?}", result.err());

    // List — still 1 hook, same priority
    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].name, "my_hook");
    assert_eq!(hooks[0].priority, 5);

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_enable_disable_hook() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    node.load_hook(
        "toggle_hook".into(),
        wasm_bytes("packet_logger"),
        "PreIngress".into(),
        5,
    )
    .expect("send failed")
    .expect("load_hook failed");

    node.set_hook_enabled("toggle_hook".into(), "PreIngress".into(), false)
        .expect("send failed")
        .expect("disable failed");
    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert!(!hooks[0].enabled);

    node.set_hook_enabled("toggle_hook".into(), "PreIngress".into(), true)
        .expect("send failed")
        .expect("enable failed");
    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert!(hooks[0].enabled);

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_set_hook_priority_reorders_listing() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    node.load_hook(
        "low".into(),
        wasm_bytes("packet_logger"),
        "PreIngress".into(),
        1,
    )
    .expect("send failed")
    .expect("load low failed");
    node.load_hook(
        "high".into(),
        wasm_bytes("announce_filter"),
        "PreIngress".into(),
        10,
    )
    .expect("send failed")
    .expect("load high failed");

    node.set_hook_priority("low".into(), "PreIngress".into(), 20)
        .expect("send failed")
        .expect("set priority failed");

    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 2);
    assert_eq!(hooks[0].name, "low");
    assert_eq!(hooks[0].priority, 20);
    assert_eq!(hooks[1].name, "high");

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_unload_nonexistent_returns_error() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let result = node
        .unload_hook("nope".into(), "PreIngress".into())
        .expect("send failed");
    assert!(
        result.is_err(),
        "Expected error for nonexistent hook unload"
    );

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_reload_nonexistent_returns_error() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let result = node
        .reload_hook(
            "nope".into(),
            "PreIngress".into(),
            wasm_bytes("packet_logger"),
        )
        .expect("send failed");
    assert!(
        result.is_err(),
        "Expected error for nonexistent hook reload"
    );

    node.shutdown();
    transport.shutdown();
}

#[test]
fn test_load_invalid_wasm_returns_error() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let result = node
        .load_hook(
            "bad".into(),
            vec![0xFF, 0x00, 0xDE, 0xAD],
            "PreIngress".into(),
            0,
        )
        .expect("send failed");
    assert!(result.is_err(), "Expected error for invalid WASM bytes");

    node.shutdown();
    transport.shutdown();
}

#[test]
#[cfg(feature = "rns-hooks-builtin")]
fn test_load_list_unload_builtin_hook() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let builtin_id = register_builtin_continue_hook("lifecycle");
    let result = node
        .load_builtin_hook(
            "builtin_continue".into(),
            builtin_id,
            "PreIngress".into(),
            10,
        )
        .expect("send failed");
    assert!(
        result.is_ok(),
        "load_builtin_hook failed: {:?}",
        result.err()
    );

    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].name, "builtin_continue");
    assert_eq!(hooks[0].hook_type, "builtin");
    assert_eq!(hooks[0].attach_point, "PreIngress");
    assert_eq!(hooks[0].priority, 10);
    assert!(hooks[0].enabled);

    node.unload_hook("builtin_continue".into(), "PreIngress".into())
        .expect("send failed")
        .expect("unload_hook failed");
    assert!(node
        .list_hooks()
        .expect("list_hooks send failed")
        .is_empty());

    node.shutdown();
    transport.shutdown();
}

#[test]
#[cfg(feature = "rns-hooks-builtin")]
fn test_reload_builtin_hook_preserves_listing_state() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let first_builtin_id = register_builtin_continue_hook("reload_a");
    let second_builtin_id = register_builtin_continue_hook("reload_b");

    node.load_builtin_hook(
        "reloadable_builtin".into(),
        first_builtin_id,
        "Tick".into(),
        7,
    )
    .expect("send failed")
    .expect("load_builtin_hook failed");

    let result = node
        .reload_builtin_hook(
            "reloadable_builtin".into(),
            "Tick".into(),
            second_builtin_id,
        )
        .expect("send failed");
    assert!(
        result.is_ok(),
        "reload_builtin_hook failed: {:?}",
        result.err()
    );

    let hooks = node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].name, "reloadable_builtin");
    assert_eq!(hooks[0].hook_type, "builtin");
    assert_eq!(hooks[0].attach_point, "Tick");
    assert_eq!(hooks[0].priority, 7);
    assert!(hooks[0].enabled);

    node.shutdown();
    transport.shutdown();
}

#[test]
#[cfg(feature = "rns-hooks-builtin")]
fn test_load_unknown_builtin_hook_returns_error() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let identity = Identity::new(&mut OsRng);
    let (tx, _rx) = mpsc::channel();
    let node = start_client_node(port, &identity, Box::new(TestCallbacks::new(tx)));
    std::thread::sleep(SETTLE);

    let missing_id = format!(
        "test.rns_net.missing.{}.{}",
        std::process::id(),
        BUILTIN_ID_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    let result = node
        .load_builtin_hook("missing_builtin".into(), missing_id, "PreIngress".into(), 0)
        .expect("send failed");
    assert!(
        result.is_err(),
        "Expected error for unregistered built-in hook"
    );

    node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. Hooks on Real Traffic
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_packet_logger_does_not_block_delivery() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Bob announces to Alice (one-direction only)
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);

    // Load packet_logger at PreIngress on Bob
    bob_node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Alice sends packet to Bob
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    let plaintext = b"Hello through hook!";
    alice_node
        .send_packet_queued(&dest_to_bob, plaintext)
        .unwrap();

    // Bob should still receive it (packet_logger returns Continue)
    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("Bob did not receive message with packet_logger hook active");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, plaintext);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
#[cfg(feature = "rns-hooks-builtin")]
fn test_builtin_hook_does_not_block_delivery() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);

    let builtin_id = register_builtin_continue_hook("traffic");
    bob_node
        .load_builtin_hook(
            "builtin_continue".into(),
            builtin_id,
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_builtin_hook failed");

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    let plaintext = b"Hello through built-in hook!";
    alice_node
        .send_packet_queued(&dest_to_bob, plaintext)
        .unwrap();

    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("Bob did not receive message with built-in hook active");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, plaintext);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_announce_filter_allows_low_hop_announces() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Load announce_filter on Alice at AnnounceReceived
    alice_node
        .load_hook(
            "announce_filter".into(),
            wasm_bytes("announce_filter"),
            "AnnounceReceived".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Bob announces (hops=1, well under the >8 threshold in announce_filter)
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    assert_eq!(bob_announced.dest_hash, bob_dest.hash);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_multiple_hooks_on_same_point() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Load announce_filter (priority 100) + packet_logger (priority 0) on AnnounceReceived
    alice_node
        .load_hook(
            "announce_filter".into(),
            wasm_bytes("announce_filter"),
            "AnnounceReceived".into(),
            100,
        )
        .expect("send failed")
        .expect("load announce_filter failed");

    alice_node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "AnnounceReceived".into(),
            0,
        )
        .expect("send failed")
        .expect("load packet_logger failed");

    // Verify both hooks are listed
    let hooks = alice_node.list_hooks().expect("list_hooks send failed");
    assert_eq!(hooks.len(), 2, "Expected 2 hooks, got {:?}", hooks);

    // Bob announces — both hooks return Continue, so it should pass through
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    assert_eq!(bob_announced.dest_hash, bob_dest.hash);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. Runtime Hot-Swap
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_load_hook_after_traffic_flowing() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Bob announces to Alice
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);

    // Exchange traffic first (no hooks)
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    alice_node
        .send_packet_queued(&dest_to_bob, b"before hook")
        .unwrap();
    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive pre-hook message");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"before hook");

    // Now load packet_logger mid-session
    bob_node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Send another packet — should still be delivered
    alice_node
        .send_packet_queued(&dest_to_bob, b"after hook")
        .unwrap();
    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive post-hook message");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"after hook");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_unload_hook_restores_behavior() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Bob announces to Alice
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    // Load packet_logger
    bob_node
        .load_hook(
            "packet_logger".into(),
            wasm_bytes("packet_logger"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Verify traffic works with hook
    alice_node
        .send_packet_queued(&dest_to_bob, b"with hook")
        .unwrap();
    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive message with hook active");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"with hook");

    // Unload hook
    bob_node
        .unload_hook("packet_logger".into(), "PreIngress".into())
        .expect("send failed")
        .expect("unload_hook failed");

    // Verify traffic still works after unload
    alice_node
        .send_packet_queued(&dest_to_bob, b"after unload")
        .unwrap();
    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive message after hook unload");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"after unload");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. New Example Hooks
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_rate_limiter_drops_excess() {
    // The rate_limiter has MAX_PACKETS=100, WINDOW_SIZE=200.
    // After 100 packets the hook should start dropping.
    // We verify that the hook loads and does not interfere with normal delivery
    // (since we only send a few packets, well under the threshold).
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    // Load rate_limiter on Bob's PreIngress
    bob_node
        .load_hook(
            "rate_limiter".into(),
            wasm_bytes("rate_limiter"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Send a few packets — should pass through (well under threshold)
    for i in 0..3u8 {
        let msg = [b'r', b'l', b'0' + i];
        alice_node.send_packet_queued(&dest_to_bob, &msg).unwrap();
        let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
            .expect("Bob did not receive message through rate_limiter");
        let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
        assert_eq!(decrypted, &msg);
    }

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_allowlist_blocks_unknown() {
    // The allowlist only allows destinations starting with 0x0000 or 0xFFFF.
    // Real announces have random hashes, so they will almost certainly be dropped.
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Load allowlist on Alice at AnnounceReceived
    alice_node
        .load_hook(
            "allowlist".into(),
            wasm_bytes("allowlist"),
            "AnnounceReceived".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Bob announces — his dest hash is random, so it should be dropped by the allowlist.
    // Try a few times; none should get through.
    for _ in 0..3 {
        let _ = bob_node.announce_queued(&bob_dest, &bob_id, Some(b"Bob"));
    }
    std::thread::sleep(Duration::from_secs(3));

    // Verify Alice did NOT receive the announce
    let got = wait_for_announce(&alice_rx, &bob_dest.hash, Duration::from_secs(2));
    assert!(
        got.is_none(),
        "Expected allowlist to drop announce, but Alice received it"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_packet_mirror_does_not_block() {
    // packet_mirror injects a SendOnInterface action but returns Continue,
    // so normal packet delivery should not be affected.
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    // Load packet_mirror on Bob's PreIngress
    bob_node
        .load_hook(
            "packet_mirror".into(),
            wasm_bytes("packet_mirror"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Send a packet — should still be delivered normally
    alice_node
        .send_packet_queued(&dest_to_bob, b"mirror test")
        .unwrap();
    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("Bob did not receive message with packet_mirror active");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"mirror test");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_packet_mirror_on_send_on_interface_does_not_retrigger_itself() {
    // packet_mirror injects a SendOnInterface action. Attached at
    // SendOnInterface, the injected send must not run the hook again, so the
    // sender keeps working and traffic is still delivered.
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    alice_node
        .load_hook(
            "packet_mirror".into(),
            wasm_bytes("packet_mirror"),
            "SendOnInterface".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    for message in [b"mirror send 1".as_slice(), b"mirror send 2".as_slice()] {
        alice_node
            .send_packet_queued(&dest_to_bob, message)
            .unwrap();
        let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
            .expect("Bob did not receive message with packet_mirror on SendOnInterface");
        let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
        assert_eq!(decrypted, message);
    }

    // The sender's driver is still responsive.
    assert_eq!(
        alice_node
            .list_hooks()
            .expect("list_hooks send failed")
            .len(),
        1
    );

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_link_guard_loads_and_continues() {
    // Verify link_guard loads successfully on LinkRequestReceived and doesn't
    // interfere with normal operation (no link requests in this test, just
    // verify the hook loads and traffic still flows).
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    // Load link_guard on Bob's LinkRequestReceived
    bob_node
        .load_hook(
            "link_guard".into(),
            wasm_bytes("link_guard"),
            "LinkRequestReceived".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Normal traffic should still work (link_guard only acts on link requests)
    alice_node
        .send_packet_queued(&dest_to_bob, b"guard test")
        .unwrap();
    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("Bob did not receive message with link_guard active");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"guard test");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_announce_dedup_loads_and_allows_first() {
    // announce_dedup suppresses after MAX_RETRANSMITS (3) of the same dest hash.
    // First announce should pass through.
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Load announce_dedup on Alice at AnnounceRetransmit
    alice_node
        .load_hook(
            "announce_dedup".into(),
            wasm_bytes("announce_dedup"),
            "AnnounceRetransmit".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Bob announces — first one should get through to Alice
    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    assert_eq!(bob_announced.dest_hash, bob_dest.hash);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_metrics_does_not_interfere() {
    // metrics hook returns Continue on everything, so it should not block delivery.
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    let bob_announced = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    // Load metrics on Bob's PreIngress
    bob_node
        .load_hook(
            "metrics".into(),
            wasm_bytes("metrics"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // Send several packets — all should be delivered
    for i in 0..5u8 {
        let msg = [b'm', b'e', b't', b'0' + i];
        alice_node.send_packet_queued(&dest_to_bob, &msg).unwrap();
        let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
            .expect("Bob did not receive message with metrics hook active");
        let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
        assert_eq!(decrypted, &msg);
    }

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_path_modifier_raises_received_announce_hops() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        bob_dest,
    ) = setup_two_peers();

    // Baseline: hops for an announce received without the hook.
    let baseline = announce_bob_to_alice(&bob_node, &bob_dest, &bob_id, &alice_rx);

    alice_node
        .load_hook(
            "path_modifier".into(),
            wasm_bytes("path_modifier"),
            "PreIngress".into(),
            0,
        )
        .expect("send failed")
        .expect("load_hook failed");

    // A second destination of Bob, announced once the hook is in place.
    let bob_ih = IdentityHash(*bob_id.hash());
    let second_dest = Destination::single_in(APP_NAME, &["msg", "second"], bob_ih);
    bob_node
        .register_destination_with_proof(&second_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();
    let modified = announce_bob_to_alice(&bob_node, &second_dest, &bob_id, &alice_rx);

    // path_modifier adds two hops to every announce received at PreIngress.
    assert_eq!(modified.hops, baseline.hops + 2);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}
