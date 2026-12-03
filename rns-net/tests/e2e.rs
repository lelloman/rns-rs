//! End-to-end tests for rns-net.
//!
//! Exercises the full RnsNode network layer over real TCP/UDP transports:
//! announces, encrypted messaging, links, resources, channels, and edge cases.
//!
//! Run:  cargo test --package rns-net --test e2e
//! Debug: RUST_LOG=debug cargo test --package rns-net --test e2e -- --nocapture

#![allow(
    unused_variables,
    unused_assignments,
    dead_code,
    reason = "scenario scaffolding: not every test reads every handle, event field or helper"
)]

use std::fs;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rns_crypto::identity::Identity;
use rns_crypto::{OsRng, Rng};

use rns_net::event::query;
use rns_net::{
    event::RuntimeConfigValue,
    interface::{TcpClientConfig, TcpServerConfig, UdpConfig},
    AnnouncedIdentity, Callbacks, DestHash, Destination, IdentityHash, InterfaceConfig,
    InterfaceId, NodeConfig, PacketHash, ProofStrategy, RnsNode, MODE_FULL,
};

// ─── TestEvent ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
enum TestEvent {
    Announce(AnnouncedIdentity),
    PathUpdated {
        dest_hash: DestHash,
        hops: u8,
    },
    Delivery {
        dest_hash: DestHash,
        raw: Vec<u8>,
        packet_hash: PacketHash,
    },
    InterfaceUp(InterfaceId),
    InterfaceDown(InterfaceId),
    LinkEstablished {
        link_id: [u8; 16],
        rtt: f64,
        is_initiator: bool,
    },
    LinkClosed {
        link_id: [u8; 16],
        reason: Option<rns_core::link::TeardownReason>,
    },
    RemoteIdentified {
        link_id: [u8; 16],
        identity_hash: rns_core::types::IdentityHash,
        public_key: [u8; 64],
    },
    ResourceReceived {
        link_id: [u8; 16],
        data: Vec<u8>,
        metadata: Option<Vec<u8>>,
    },
    ResourceCompleted {
        link_id: [u8; 16],
    },
    ResourceFailed {
        link_id: [u8; 16],
        error: String,
    },
    ResourceProgress {
        link_id: [u8; 16],
        received: usize,
        total: usize,
    },
    ChannelMessage {
        link_id: [u8; 16],
        msgtype: u16,
        payload: Vec<u8>,
    },
    LinkData {
        link_id: [u8; 16],
        context: u8,
        data: Vec<u8>,
    },
    Response {
        link_id: [u8; 16],
        request_id: [u8; 16],
        data: Vec<u8>,
    },
    Proof {
        dest_hash: DestHash,
        packet_hash: PacketHash,
        rtt: f64,
    },
}

// ─── TestCallbacks ───────────────────────────────────────────────────────────

/// Links whose data packets go to a `LinkPacketHandler`, on the link's own
/// thread, rather than to `on_link_data`. Link ids are random, so tests
/// running at once do not see each other's.
static HANDLER_LINKS: Mutex<Vec<[u8; 16]>> = Mutex::new(Vec::new());

/// Sends a link's packets as `TestEvent::LinkData`, from the link's thread.
struct TestLinkPacketHandler {
    tx: mpsc::Sender<TestEvent>,
    link_id: [u8; 16],
}

impl rns_net::LinkPacketHandler for TestLinkPacketHandler {
    fn on_packet(&mut self, context: u8, data: Vec<u8>) {
        let thread = std::thread::current();
        assert!(thread.name().is_some_and(|n| n.starts_with("rns-link-")));
        let _ = self.tx.send(TestEvent::LinkData {
            link_id: self.link_id,
            context,
            data,
        });
    }
}

struct TestCallbacks {
    tx: mpsc::Sender<TestEvent>,
    proof_requested_flag: Arc<Mutex<bool>>,
    resource_accept_flag: Arc<Mutex<bool>>,
}

impl TestCallbacks {
    fn new(tx: mpsc::Sender<TestEvent>) -> Self {
        TestCallbacks {
            tx,
            proof_requested_flag: Arc::new(Mutex::new(true)),
            resource_accept_flag: Arc::new(Mutex::new(true)),
        }
    }

    fn with_flags(
        tx: mpsc::Sender<TestEvent>,
        proof_flag: Arc<Mutex<bool>>,
        resource_flag: Arc<Mutex<bool>>,
    ) -> Self {
        TestCallbacks {
            tx,
            proof_requested_flag: proof_flag,
            resource_accept_flag: resource_flag,
        }
    }
}

impl Callbacks for TestCallbacks {
    fn on_announce(&mut self, announced: AnnouncedIdentity) {
        let _ = self.tx.send(TestEvent::Announce(announced));
    }

    fn on_path_updated(&mut self, dest_hash: DestHash, hops: u8) {
        let _ = self.tx.send(TestEvent::PathUpdated { dest_hash, hops });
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

    fn on_interface_down(&mut self, id: InterfaceId) {
        let _ = self.tx.send(TestEvent::InterfaceDown(id));
    }

    fn on_link_established(
        &mut self,
        link_id: rns_core::types::LinkId,
        _dest_hash: rns_core::types::DestHash,
        rtt: f64,
        is_initiator: bool,
    ) {
        let _ = self.tx.send(TestEvent::LinkEstablished {
            link_id: link_id.0,
            rtt,
            is_initiator,
        });
    }

    fn on_link_closed(
        &mut self,
        link_id: rns_core::types::LinkId,
        reason: Option<rns_core::link::TeardownReason>,
    ) {
        let _ = self.tx.send(TestEvent::LinkClosed {
            link_id: link_id.0,
            reason,
        });
    }

    fn on_remote_identified(
        &mut self,
        link_id: rns_core::types::LinkId,
        identity_hash: rns_core::types::IdentityHash,
        public_key: [u8; 64],
    ) {
        let _ = self.tx.send(TestEvent::RemoteIdentified {
            link_id: link_id.0,
            identity_hash,
            public_key,
        });
    }

    fn on_resource_received(
        &mut self,
        link_id: rns_core::types::LinkId,
        data: Vec<u8>,
        metadata: Option<Vec<u8>>,
    ) {
        let _ = self.tx.send(TestEvent::ResourceReceived {
            link_id: link_id.0,
            data,
            metadata,
        });
    }

    fn on_resource_completed(&mut self, link_id: rns_core::types::LinkId) {
        let _ = self
            .tx
            .send(TestEvent::ResourceCompleted { link_id: link_id.0 });
    }

    fn on_resource_failed(&mut self, link_id: rns_core::types::LinkId, error: String) {
        let _ = self.tx.send(TestEvent::ResourceFailed {
            link_id: link_id.0,
            error,
        });
    }

    fn on_resource_progress(
        &mut self,
        link_id: rns_core::types::LinkId,
        received: usize,
        total: usize,
    ) {
        let _ = self.tx.send(TestEvent::ResourceProgress {
            link_id: link_id.0,
            received,
            total,
        });
    }

    fn on_resource_accept_query(
        &mut self,
        _link_id: rns_core::types::LinkId,
        _resource_hash: Vec<u8>,
        _transfer_size: u64,
        _has_metadata: bool,
    ) -> bool {
        *self.resource_accept_flag.lock().unwrap()
    }

    fn on_channel_message(
        &mut self,
        link_id: rns_core::types::LinkId,
        msgtype: u16,
        payload: Vec<u8>,
    ) {
        let _ = self.tx.send(TestEvent::ChannelMessage {
            link_id: link_id.0,
            msgtype,
            payload,
        });
    }

    fn link_packet_handler(
        &mut self,
        link_id: rns_core::types::LinkId,
    ) -> Option<Box<dyn rns_net::LinkPacketHandler>> {
        HANDLER_LINKS.lock().unwrap().contains(&link_id.0).then(|| {
            Box::new(TestLinkPacketHandler {
                tx: self.tx.clone(),
                link_id: link_id.0,
            }) as Box<dyn rns_net::LinkPacketHandler>
        })
    }

    fn on_link_data(&mut self, link_id: rns_core::types::LinkId, context: u8, data: Vec<u8>) {
        let _ = self.tx.send(TestEvent::LinkData {
            link_id: link_id.0,
            context,
            data,
        });
    }

    fn on_response(
        &mut self,
        link_id: rns_core::types::LinkId,
        request_id: [u8; 16],
        data: Vec<u8>,
    ) {
        let _ = self.tx.send(TestEvent::Response {
            link_id: link_id.0,
            request_id,
            data,
        });
    }

    fn on_proof(&mut self, dest_hash: DestHash, packet_hash: PacketHash, rtt: f64) {
        let _ = self.tx.send(TestEvent::Proof {
            dest_hash,
            packet_hash,
            rtt,
        });
    }

    fn on_proof_requested(&mut self, _dest_hash: DestHash, _packet_hash: PacketHash) -> bool {
        *self.proof_requested_flag.lock().unwrap()
    }
}

// ─── Noop callbacks for transport relay nodes ────────────────────────────────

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

/// Extract Ed25519 signing keys from an identity for link registration.
/// Private key layout: [X25519_prv(32) | Ed25519_seed(32)]
/// Public key layout:  [X25519_pub(32) | Ed25519_pub(32)]
fn extract_sig_keys(identity: &Identity) -> ([u8; 32], [u8; 32]) {
    let prv = identity.get_private_key().unwrap();
    let pub_key = identity.get_public_key().unwrap();
    let mut sig_prv = [0u8; 32];
    let mut sig_pub = [0u8; 32];
    sig_prv.copy_from_slice(&prv[32..64]);
    sig_pub.copy_from_slice(&pub_key[32..64]);
    (sig_prv, sig_pub)
}

/// Wait for an event matching a predicate, with timeout.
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

/// Announce with retry: send an announce and wait for the remote to receive it.
/// Retries up to 10 times with a 2-second wait per attempt.
fn announce_with_retry(
    node: &RnsNode,
    dest: &Destination,
    identity: &Identity,
    app_data: Option<&[u8]>,
    remote_rx: &mpsc::Receiver<TestEvent>,
) -> Option<AnnouncedIdentity> {
    for _ in 0..10 {
        let _ = futures::executor::block_on(node.announce(dest, identity, app_data));
        if let Some(announced) = wait_for_announce(remote_rx, &dest.hash, Duration::from_secs(2)) {
            return Some(announced);
        }
    }
    None
}

fn wait_for_any_announce(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<AnnouncedIdentity> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::Announce(a) => Some(a.clone()),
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

fn wait_for_proof(rx: &mpsc::Receiver<TestEvent>, timeout: Duration) -> Option<(PacketHash, f64)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::Proof {
            packet_hash, rtt, ..
        } => Some((*packet_hash, *rtt)),
        _ => None,
    })
}

/// Waits up to `timeout` for a link to come up, returning as soon as it does.
///
/// Link tests wait for establishment against a deadline rather than sleeping
/// a fixed time and then asserting the link is active; upstream's
/// `tests/link.py` moved to the same pattern (`await_link`) in 12b2b8c0.
fn wait_for_link_established(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], f64, bool)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::LinkEstablished {
            link_id,
            rtt,
            is_initiator,
        } => Some((*link_id, *rtt, *is_initiator)),
        _ => None,
    })
}

fn wait_for_link_closed(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], Option<rns_core::link::TeardownReason>)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::LinkClosed { link_id, reason } => Some((*link_id, *reason)),
        _ => None,
    })
}

fn wait_for_resource_received(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<ReceivedResource> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::ResourceReceived {
            link_id,
            data,
            metadata,
        } => Some((*link_id, data.clone(), metadata.clone())),
        _ => None,
    })
}

type ReceivedResource = ([u8; 16], Vec<u8>, Option<Vec<u8>>);

fn wait_for_channel_message(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], u16, Vec<u8>)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::ChannelMessage {
            link_id,
            msgtype,
            payload,
        } => Some((*link_id, *msgtype, payload.clone())),
        _ => None,
    })
}

fn wait_for_response(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], [u8; 16], Vec<u8>)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::Response {
            link_id,
            request_id,
            data,
        } => Some((*link_id, *request_id, data.clone())),
        _ => None,
    })
}

fn wait_for_remote_identified(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], rns_core::types::IdentityHash)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::RemoteIdentified {
            link_id,
            identity_hash,
            ..
        } => Some((*link_id, *identity_hash)),
        _ => None,
    })
}

fn wait_for_link_data(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], u8, Vec<u8>)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::LinkData {
            link_id,
            context,
            data,
        } => Some((*link_id, *context, data.clone())),
        _ => None,
    })
}

fn wait_for_resource_failed(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], String)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::ResourceFailed { link_id, error } => Some((*link_id, error.clone())),
        _ => None,
    })
}

fn wait_for_resource_progress(
    rx: &mpsc::Receiver<TestEvent>,
    timeout: Duration,
) -> Option<([u8; 16], usize, usize)> {
    wait_for_event(rx, timeout, |event| match event {
        TestEvent::ResourceProgress {
            link_id,
            received,
            total,
        } => Some((*link_id, *received, *total)),
        _ => None,
    })
}

fn runtime_config_value(node: &RnsNode, key: &str) -> RuntimeConfigValue {
    match node.query(query::GetRuntimeConfig { key: key.into() }) {
        Ok(Some(entry)) => entry.value,
        other => panic!("expected runtime config entry for {}, got {:?}", key, other),
    }
}

#[cfg(feature = "iface-backbone")]
fn wait_for_backbone_pool_member(
    node: &RnsNode,
    expected_source: &str,
    expected_remote: &str,
    timeout: Duration,
) -> Option<rns_net::event::BackbonePeerPoolMemberStatus> {
    wait_for_backbone_pool_member_state(
        node,
        expected_source,
        expected_remote,
        &["active", "connecting"],
        timeout,
    )
}

#[cfg(feature = "iface-backbone")]
fn wait_for_backbone_pool_member_state(
    node: &RnsNode,
    expected_source: &str,
    expected_remote: &str,
    expected_states: &[&str],
    timeout: Duration,
) -> Option<rns_net::event::BackbonePeerPoolMemberStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(stats) = node.query(query::InterfaceStats) {
            if let Some(pool) = stats.backbone_peer_pool {
                if let Some(member) = pool.members.into_iter().find(|member| {
                    member.source == expected_source
                        && member.remote == expected_remote
                        && expected_states.contains(&member.state.as_str())
                }) {
                    return Some(member);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// A discoverable TCP server announces once at startup and then every
/// `announce_interval` (at least five minutes), so a client that connects
/// after that first announce does not hear it. Wait until `client` has an
/// interface named `client_interface` up, then make `transport` announce
/// its TCP server `server` again by turning its discovery off and on.
fn reannounce_discovery_once_connected(
    transport: &RnsNode,
    server: &str,
    client: &RnsNode,
    client_interface: &str,
) {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(stats) = client.query(query::InterfaceStats) {
            if stats
                .interfaces
                .iter()
                .any(|iface| iface.name.contains(client_interface) && iface.status)
            {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "{client_interface} never came up on the client"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let key = format!("tcp_server.{server}.discoverable");
    set_runtime_bool(transport, &key, false);
    set_runtime_bool(transport, &key, true);
}

const TIMEOUT: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(1500);
const KNOWN_DESTINATIONS_TTL: Duration = Duration::from_secs(48 * 60 * 60);

const APP_NAME: &str = "e2e_test";

#[path = "support/issue152.rs"]
mod issue152;

/// Start a transport node (TCP server) on the given port.
/// Stamp settings for nodes of tests that exercise something other than
/// stamping: upstream 51fa8413 stamps emitted announces and path requests by
/// default, and grinding a 25-bit stamp in a debug build takes minutes.
/// Since e2b846b6 stamps are also enforced by default, so these nodes accept
/// the unstamped traffic their peers send.
fn unstamped() -> rns_net::config::StampsSection {
    rns_net::config::StampsSection {
        stamp_destinations: false,
        stamp_prs: false,
        stamps_enforced: false,
        lr_stamps_enforced: false,
        ..Default::default()
    }
}

fn start_transport_node(port: u16) -> RnsNode {
    start_transport_node_with_limits(
        port,
        rns_core::constants::HASHLIST_MAXSIZE,
        Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
        rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
    )
}

fn start_transport_node_with_packet_hashlist(
    port: u16,
    packet_hashlist_max_entries: usize,
) -> RnsNode {
    start_transport_node_with_limits(
        port,
        packet_hashlist_max_entries,
        Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
        rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
    )
}

fn start_transport_node_with_limits(
    port: u16,
    packet_hashlist_max_entries: usize,
    announce_table_ttl: Duration,
    announce_table_max_bytes: usize,
) -> RnsNode {
    let node = RnsNode::start(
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
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            packet_hashlist_max_entries,
            packet_hashlist_allocation: rns_core::transport::types::PacketHashlistAllocation::Eager,
            max_discovery_pr_tags: rns_core::constants::MAX_PR_TAGS,
            max_path_destinations: usize::MAX,
            max_tunnel_destinations_total: usize::MAX,
            max_reverse_entries: rns_core::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
            max_link_entries: rns_core::transport::types::DEFAULT_MAX_LINK_ENTRIES,
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl,
            announce_table_max_bytes,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start transport node");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => {
                drop(stream);
                break;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("Transport listener on {} did not come up: {}", port, err),
        }
    }
    node
}

/// Start a client node (TCP client) connecting to the given port.
fn start_client_node(port: u16, identity: &Identity, callbacks: Box<dyn Callbacks>) -> RnsNode {
    start_client_node_with_packet_hashlist(
        port,
        identity,
        callbacks,
        rns_core::constants::HASHLIST_MAXSIZE,
    )
}

fn start_client_node_with_packet_hashlist(
    port: u16,
    identity: &Identity,
    callbacks: Box<dyn Callbacks>,
    packet_hashlist_max_entries: usize,
) -> RnsNode {
    start_client_node_with_options(
        port,
        identity,
        callbacks,
        packet_hashlist_max_entries,
        None,
        false,
    )
}

/// A TCP client node with an optional cache directory (which also gives it a
/// `storage/` directory for destination stamps) and optional transport.
fn start_client_node_with_options(
    port: u16,
    identity: &Identity,
    callbacks: Box<dyn Callbacks>,
    packet_hashlist_max_entries: usize,
    cache_dir: Option<std::path::PathBuf>,
    transport_enabled: bool,
) -> RnsNode {
    RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled,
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
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir,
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
            packet_hashlist_max_entries,
            packet_hashlist_allocation: rns_core::transport::types::PacketHashlistAllocation::Eager,
            max_discovery_pr_tags: rns_core::constants::MAX_PR_TAGS,
            max_path_destinations: usize::MAX,
            max_tunnel_destinations_total: usize::MAX,
            max_reverse_entries: rns_core::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
            max_link_entries: rns_core::transport::types::DEFAULT_MAX_LINK_ENTRIES,
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        callbacks,
    )
    .expect("Failed to start client node")
}

#[test]
fn config_file_ingress_control_knobs_apply_to_runtime_interface() {
    let dir = tempfile::tempdir().unwrap();
    let port = find_free_port();
    let config = format!(
        r#"[reticulum]
  enable_transport = No
  share_instance = No
  panic_on_interface_error = No

[interfaces]
  [[Config Knobs TCP]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = {}
    ingress_control = No
    ic_max_held_announces = 17
    ic_burst_hold = 1.5
    ic_burst_freq_new = 2.5
    ic_burst_freq = 3.5
    ic_pr_burst_freq_new = 3.25
    ic_pr_burst_freq = 8.25
    egress_control = Yes
    ec_pr_freq = 5.25
    ic_new_time = 4.5
    ic_burst_penalty = 5.5
    ic_held_release_interval = 6.5
"#,
        port
    );
    fs::write(dir.path().join("config"), config).unwrap();

    let node = RnsNode::from_config(Some(dir.path()), Box::new(TransportCallbacks))
        .expect("node should start from config with custom ingress-control knobs");

    let deadline = Instant::now() + Duration::from_secs(2);
    let _client = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("Config listener on {} did not come up: {}", port, err),
        }
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    let prefix = loop {
        match node.query(query::ListRuntimeConfig) {
            Ok(entries) => {
                if let Some(entry) = entries.iter().find(|entry| {
                    entry
                        .key
                        .starts_with("interface.TCPServerInterface/Client-")
                        && entry.key.ends_with(".ingress_control")
                }) {
                    break entry.key.trim_end_matches(".ingress_control").to_string();
                }
            }
            other => panic!("expected runtime config list, got {:?}", other),
        }
        if Instant::now() >= deadline {
            panic!("spawned interface runtime config did not appear");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ingress_control", prefix)),
        RuntimeConfigValue::Bool(false)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_max_held_announces", prefix)),
        RuntimeConfigValue::Int(17)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_burst_hold", prefix)),
        RuntimeConfigValue::Float(1.5)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_burst_freq_new", prefix)),
        RuntimeConfigValue::Float(2.5)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_burst_freq", prefix)),
        RuntimeConfigValue::Float(3.5)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_pr_burst_freq_new", prefix)),
        RuntimeConfigValue::Float(3.25)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_pr_burst_freq", prefix)),
        RuntimeConfigValue::Float(8.25)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.egress_control", prefix)),
        RuntimeConfigValue::Bool(true)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ec_pr_freq", prefix)),
        RuntimeConfigValue::Float(5.25)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_new_time", prefix)),
        RuntimeConfigValue::Float(4.5)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_burst_penalty", prefix)),
        RuntimeConfigValue::Float(5.5)
    );
    assert_eq!(
        runtime_config_value(&node, &format!("{}.ic_held_release_interval", prefix)),
        RuntimeConfigValue::Float(6.5)
    );

    node.shutdown();
}

#[test]
fn config_file_tcp_client_reconnect_settings_apply_to_runtime_interface() {
    let dir = tempfile::tempdir().unwrap();
    // Nothing listens there: the client starts unconnected and retries.
    let port = find_free_port();
    let config = format!(
        r#"[reticulum]
  enable_transport = No
  share_instance = No
  panic_on_interface_error = No

[interfaces]
  [[Uplink]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {}
    max_reconnect_tries = 4
    connect_timeout = 9
"#,
        port
    );
    fs::write(dir.path().join("config"), config).unwrap();

    let node = RnsNode::from_config(Some(dir.path()), Box::new(TransportCallbacks))
        .expect("node should start from config with TCP client reconnect settings");

    // The running interface's settings, and the defaults a reset restores.
    for (key, expected) in [
        (
            "tcp_client.Uplink.max_reconnect_tries",
            RuntimeConfigValue::Int(4),
        ),
        (
            // Read but not applied, as upstream.
            "tcp_client.Uplink.connect_timeout_secs",
            RuntimeConfigValue::Float(5.0),
        ),
        (
            "tcp_client.Uplink.reconnect_wait_secs",
            RuntimeConfigValue::Float(5.0),
        ),
    ] {
        let entry = match node.query(query::GetRuntimeConfig { key: key.into() }) {
            Ok(Some(entry)) => entry,
            other => panic!("expected runtime config entry for {}, got {:?}", key, other),
        };
        assert_eq!(entry.value, expected, "{key}");
        assert_eq!(entry.default, expected, "{key}");
    }

    node.shutdown();
}

#[test]
fn config_file_rejects_an_invalid_tcp_client_max_reconnect_tries() {
    // Upstream fails to create the interface, as its value is no integer.
    // The node skips it, as any interface whose config does not parse.
    let dir = tempfile::tempdir().unwrap();
    let config = r#"[reticulum]
  enable_transport = No
  share_instance = No
  panic_on_interface_error = No

[interfaces]
  [[Uplink]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = 4242
    max_reconnect_tries = many
"#;
    fs::write(dir.path().join("config"), config).unwrap();

    let node = RnsNode::from_config(Some(dir.path()), Box::new(TransportCallbacks))
        .expect("node should start without the invalid interface");
    assert!(matches!(
        node.query(query::GetRuntimeConfig {
            key: "tcp_client.Uplink.max_reconnect_tries".into(),
        }),
        Ok(None)
    ));

    node.shutdown();
}

/// Set up a two-peer topology: Transport(TCP server) + Alice(TCP client) + Bob(TCP client).
/// Returns (transport, alice_node, alice_rx, bob_node, bob_rx, alice_identity, bob_identity, alice_dest, bob_dest).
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
    setup_two_peers_with_packet_hashlist(rns_core::constants::HASHLIST_MAXSIZE)
}

#[allow(clippy::type_complexity)]
fn setup_two_peers_with_packet_hashlist(
    packet_hashlist_max_entries: usize,
) -> (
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
    setup_two_peers_with_packet_hashlist_and_proof(
        packet_hashlist_max_entries,
        ProofStrategy::ProveAll,
    )
}

#[allow(clippy::type_complexity)]
fn setup_two_peers_with_packet_hashlist_and_proof(
    packet_hashlist_max_entries: usize,
    proof_strategy: ProofStrategy,
) -> (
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
    let transport = start_transport_node_with_packet_hashlist(port, packet_hashlist_max_entries);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["msg", "rx"], alice_ih)
        .set_proof_strategy(proof_strategy);

    let bob_identity = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_identity.hash());
    let bob_dest =
        Destination::single_in(APP_NAME, &["msg", "rx"], bob_ih).set_proof_strategy(proof_strategy);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node_with_packet_hashlist(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
        packet_hashlist_max_entries,
    );
    alice_node
        .register_destination_with_proof(
            &alice_dest,
            Some(alice_identity.get_private_key().unwrap()),
        )
        .unwrap();

    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node_with_packet_hashlist(
        port,
        &bob_identity,
        Box::new(TestCallbacks::new(bob_tx)),
        packet_hashlist_max_entries,
    );
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_identity.get_private_key().unwrap()))
        .unwrap();

    // Wait for both TCP interfaces to come up, then let transport settle
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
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

/// Set up two peers with announces already exchanged.
/// Uses announce-with-retry since the transport relay may not be fully ready
/// to forward even after InterfaceUp fires on both clients.
/// Returns everything from setup_two_peers plus the announced identities.
#[allow(clippy::type_complexity)]
fn setup_two_peers_announced() -> (
    RnsNode,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    Identity,
    Identity,
    Destination,
    Destination,
    AnnouncedIdentity,
    AnnouncedIdentity,
) {
    setup_two_peers_announced_with_packet_hashlist(rns_core::constants::HASHLIST_MAXSIZE)
}

#[allow(clippy::type_complexity)]
fn setup_two_peers_announced_with_packet_hashlist(
    packet_hashlist_max_entries: usize,
) -> (
    RnsNode,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    Identity,
    Identity,
    Destination,
    Destination,
    AnnouncedIdentity,
    AnnouncedIdentity,
) {
    let (transport, alice_node, alice_rx, bob_node, bob_rx, alice_id, bob_id, alice_dest, bob_dest) =
        setup_two_peers_with_packet_hashlist(packet_hashlist_max_entries);

    // Announce sequentially: first Bob, then Alice.
    // Simultaneous bidirectional announces can race in the transport's
    // retransmit path, causing one direction to be permanently dropped.
    let bob_announced = announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"Bob"), &alice_rx)
        .expect("Alice never received Bob's announce after retries");
    let alice_announced =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"Alice"), &bob_rx)
            .expect("Bob never received Alice's announce after retries");

    (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        alice_dest,
        bob_dest,
        alice_announced,
        bob_announced,
    )
}

#[allow(clippy::type_complexity)]
fn setup_two_peers_announced_no_proof_with_packet_hashlist(
    packet_hashlist_max_entries: usize,
) -> (
    RnsNode,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    Identity,
    Identity,
    Destination,
    Destination,
    AnnouncedIdentity,
    AnnouncedIdentity,
) {
    let (transport, alice_node, alice_rx, bob_node, bob_rx, alice_id, bob_id, alice_dest, bob_dest) =
        setup_two_peers_with_packet_hashlist_and_proof(
            packet_hashlist_max_entries,
            ProofStrategy::ProveNone,
        );

    let bob_announced = announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"Bob"), &alice_rx)
        .expect("Alice never received Bob's announce after retries");
    let alice_announced =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"Alice"), &bob_rx)
            .expect("Bob never received Alice's announce after retries");

    (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        alice_dest,
        bob_dest,
        alice_announced,
        bob_announced,
    )
}

/// Set up a link between Alice (initiator) and Bob (responder).
/// Returns all setup_two_peers_announced data plus link_id.
#[allow(clippy::type_complexity)]
fn setup_link() -> (
    RnsNode,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    RnsNode,
    mpsc::Receiver<TestEvent>,
    Identity,
    Identity,
    Destination,
    Destination,
    [u8; 16],
) {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        alice_dest,
        bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    // Bob registers as link destination
    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();

    // Give Bob's driver time to process the registration
    std::thread::sleep(Duration::from_millis(500));

    // Alice creates link to Bob
    let bob_pub = bob_id.get_public_key().unwrap();
    let mut bob_sig_pub_for_link = [0u8; 32];
    bob_sig_pub_for_link.copy_from_slice(&bob_pub[32..64]);

    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub_for_link)
        .unwrap();

    // Wait for link established on both sides
    let (alice_lid, _, alice_is_init) =
        wait_for_link_established(&alice_rx, TIMEOUT).expect("Alice: link not established");
    assert_eq!(alice_lid, link_id);
    assert!(alice_is_init);

    let (bob_lid, _, bob_is_init) =
        wait_for_link_established(&bob_rx, TIMEOUT).expect("Bob: link not established");
    assert_eq!(bob_lid, link_id);
    assert!(!bob_is_init);

    // Set resource strategy to AcceptAll on Bob's side by default
    bob_node.set_resource_strategy(link_id, 1).unwrap();

    // Give the link a moment to stabilize
    std::thread::sleep(Duration::from_millis(200));

    (
        transport, alice_node, alice_rx, bob_node, bob_rx, alice_id, bob_id, alice_dest, bob_dest,
        link_id,
    )
}

#[test]
fn link_send_receipt_names_the_packet_its_proof_carries() {
    // A link packet is encrypted by the driver; its receipt reports the
    // hash, for the sender to match the peer's proof to it.
    let (transport, alice_node, alice_rx, bob_node, _bob_rx, _, _, _, _, link_id) = setup_link();

    let mut receipt = alice_node
        .try_send_on_link(link_id, b"prove this packet".to_vec(), 0)
        .unwrap();
    futures::executor::block_on(&mut receipt).unwrap();
    let sent = receipt.packet_hash().expect("hash of the sent packet");

    let proved = wait_for_event(&alice_rx, TIMEOUT, |event| match event {
        TestEvent::Proof {
            dest_hash,
            packet_hash,
            ..
        } => Some((*dest_hash, *packet_hash)),
        _ => None,
    })
    .expect("Bob should prove the link packet");
    assert_eq!(proved, (DestHash(link_id), sent));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

/// An idle link over TCP loopback (minimum keepalive 5 s, stale time 10 s)
/// stays open: the initiator's probes and the responder's conditional
/// answers must keep both sides from timing it out.
#[test]
#[ignore = "keeps a link idle for over a minute"]
fn idle_fast_link_stays_open() {
    let (transport, alice_node, alice_rx, bob_node, bob_rx, _, _, _, _, link_id) = setup_link();

    let idle = Duration::from_secs(75);
    assert_eq!(wait_for_link_closed(&alice_rx, idle), None);
    assert_eq!(
        wait_for_link_closed(&bob_rx, Duration::from_millis(100)),
        None
    );

    futures::executor::block_on(alice_node.send_on_link(link_id, b"from alice".to_vec(), 0))
        .expect("Alice's idle link should still be up");
    let (_, _, data) = wait_for_link_data(&bob_rx, TIMEOUT).expect("Bob should receive data");
    assert_eq!(data, b"from alice");
    futures::executor::block_on(bob_node.send_on_link(link_id, b"from bob".to_vec(), 0))
        .expect("Bob's idle link should still be up");
    let (_, _, data) = wait_for_link_data(&alice_rx, TIMEOUT).expect("Alice should receive data");
    assert_eq!(data, b"from bob");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// Direct link establishment (no transport relay node)
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_direct_link_no_transport() {
    let port = find_free_port();

    let bob_id = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_id.hash());
    let bob_dest = Destination::single_in(APP_NAME, &["link", "direct"], bob_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let alice_id = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_id.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["link", "direct"], alice_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    // Bob runs a TCP server
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &bob_id.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Bob TCP Server",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();

    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    // Alice connects as TCP client
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(port, &alice_id, Box::new(TestCallbacks::new(alice_tx)));
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    // Exchange announces sequentially to avoid transport retransmit race
    announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"Bob"), &alice_rx)
        .expect("Alice did not discover Bob");
    announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"Alice"), &bob_rx)
        .expect("Bob did not discover Alice");

    // Bob registers as link destination
    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));

    // Alice creates link
    let bob_pub = bob_id.get_public_key().unwrap();
    let mut bob_sig_pub_link = [0u8; 32];
    bob_sig_pub_link.copy_from_slice(&bob_pub[32..64]);
    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub_link)
        .unwrap();

    // Wait for link established on both sides
    let alice_est = wait_for_link_established(&alice_rx, TIMEOUT);
    let bob_est = wait_for_link_established(&bob_rx, TIMEOUT);
    assert!(alice_est.is_some(), "Alice: link not established");
    assert!(bob_est.is_some(), "Bob: link not established");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. Announce Tests
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_announce_propagation() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["announce", "test"], alice_ih);

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(b"hello"))
        .unwrap();

    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob did not receive Alice's announce");

    assert_eq!(announced.dest_hash, alice_dest.hash);
    assert_eq!(announced.app_data.as_deref(), Some(b"hello".as_slice()));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_announce_binary_app_data() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["announce", "binary"], alice_ih);

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    // 256 random bytes as app_data
    let mut binary_data = vec![0u8; 256];
    OsRng.fill_bytes(&mut binary_data);

    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(&binary_data))
        .unwrap();

    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob did not receive binary announce");

    assert_eq!(announced.app_data.as_deref(), Some(binary_data.as_slice()));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_announce_relay_respects_zero_ttl() {
    let port = find_free_port();
    let transport = start_transport_node_with_limits(
        port,
        rns_core::constants::HASHLIST_MAXSIZE,
        // A positive TTL can legitimately allow a randomized retransmit
        // before expiry. Zero ensures expiry before any later relay tick;
        // positive-TTL boundaries are covered with a controlled core clock.
        Duration::ZERO,
        rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
    );

    let alice_identity = Identity::new(&mut OsRng);
    let alice_dest = Destination::single_in(
        APP_NAME,
        &["announce", "ttl_drop"],
        IdentityHash(*alice_identity.hash()),
    );

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(b"ttl-expire"))
        .unwrap();

    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, Duration::from_secs(3));
    assert!(
        announced.is_none(),
        "Bob unexpectedly received Alice's announce despite relay TTL expiry"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_announce_relay_respects_max_bytes() {
    let port = find_free_port();
    let transport = start_transport_node_with_limits(
        port,
        rns_core::constants::HASHLIST_MAXSIZE,
        Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
        1,
    );

    let alice_identity = Identity::new(&mut OsRng);
    let alice_dest = Destination::single_in(
        APP_NAME,
        &["announce", "max_bytes_drop"],
        IdentityHash(*alice_identity.hash()),
    );

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    let large_app_data = vec![0xAB; 32];
    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(&large_app_data))
        .unwrap();

    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, Duration::from_secs(3));
    assert!(
        announced.is_none(),
        "Bob unexpectedly received Alice's announce despite relay byte cap"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_multiple_announces_cross_discovery() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let id_a = Identity::new(&mut OsRng);
    let id_b = Identity::new(&mut OsRng);
    let id_c = Identity::new(&mut OsRng);

    let dest_a = Destination::single_in(APP_NAME, &["multi", "a"], IdentityHash(*id_a.hash()));
    let dest_b = Destination::single_in(APP_NAME, &["multi", "b"], IdentityHash(*id_b.hash()));
    let dest_c = Destination::single_in(APP_NAME, &["multi", "c"], IdentityHash(*id_c.hash()));

    let (tx_a, rx_a) = mpsc::channel();
    let (tx_b, rx_b) = mpsc::channel();
    let (tx_c, rx_c) = mpsc::channel();

    let node_a = start_client_node(port, &id_a, Box::new(TestCallbacks::new(tx_a)));
    let node_b = start_client_node(port, &id_b, Box::new(TestCallbacks::new(tx_b)));
    let node_c = start_client_node(port, &id_c, Box::new(TestCallbacks::new(tx_c)));

    node_a
        .register_destination_with_proof(&dest_a, None)
        .unwrap();
    node_b
        .register_destination_with_proof(&dest_b, None)
        .unwrap();
    node_c
        .register_destination_with_proof(&dest_c, None)
        .unwrap();

    std::thread::sleep(SETTLE);

    announce_with_retry(&node_a, &dest_a, &id_a, Some(b"A"), &rx_b).expect("B did not discover A");
    announce_with_retry(&node_a, &dest_a, &id_a, Some(b"A"), &rx_c).expect("C did not discover A");

    announce_with_retry(&node_b, &dest_b, &id_b, Some(b"B"), &rx_a).expect("A did not discover B");
    announce_with_retry(&node_b, &dest_b, &id_b, Some(b"B"), &rx_c).expect("C did not discover B");

    announce_with_retry(&node_c, &dest_c, &id_c, Some(b"C"), &rx_a).expect("A did not discover C");
    announce_with_retry(&node_c, &dest_c, &id_c, Some(b"C"), &rx_b).expect("B did not discover C");

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
    transport.shutdown();
}

#[test]
fn test_re_announce_updated_app_data() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["reannounce", "test"], alice_ih);

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    // First announce with v1
    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(b"v1"))
        .unwrap();

    let first = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob did not receive first announce");
    assert_eq!(first.app_data.as_deref(), Some(b"v1".as_slice()));

    // Drain any queued v1 retransmissions before sending v2.
    // Keep draining until no more events arrive within a short window.
    while bob_rx.recv_timeout(Duration::from_millis(500)).is_ok() {}

    // Re-announce with v2, retry up to 3 times to handle transport contention
    let mut got_v2 = false;
    for _attempt in 0..3 {
        alice_node
            .announce_queued(&alice_dest, &alice_identity, Some(b"v2"))
            .unwrap();

        if wait_for_event(&bob_rx, Duration::from_secs(8), |event| match event {
            TestEvent::Announce(a)
                if a.dest_hash == alice_dest.hash
                    && a.app_data.as_deref() == Some(b"v2".as_slice()) =>
            {
                Some(())
            }
            _ => None,
        })
        .is_some()
        {
            got_v2 = true;
            break;
        }
    }
    assert!(got_v2, "Bob did not receive updated announce with v2");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_recall_identity_after_announce() {
    let (
        transport,
        alice_node,
        _alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        bob_dest,
        _alice_ann,
        _bob_ann,
    ) = setup_two_peers_announced();

    // Alice should be able to recall Bob's announced identity
    let recalled = alice_node
        .recall_identity(&bob_dest.hash)
        .expect("recall_identity failed");
    assert!(recalled.is_some(), "Should recall Bob's identity");
    let recalled = recalled.unwrap();
    assert_eq!(recalled.dest_hash, bob_dest.hash);

    // Unknown destination should return None
    let unknown = DestHash([0xFF; 16]);
    let not_found = alice_node
        .recall_identity(&unknown)
        .expect("recall_identity failed");
    assert!(not_found.is_none(), "Unknown dest should return None");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. SINGLE Encrypted Messaging
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_single_message_delivery() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    let plaintext = b"Hello Bob from Alice!";
    futures::executor::block_on(alice_node.send_packet(&dest_to_bob, plaintext)).unwrap();

    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive message");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, plaintext);

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_single_bidirectional() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        alice_announced,
        bob_announced,
    ) = setup_two_peers_announced();

    // Alice → Bob
    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    alice_node
        .send_packet_queued(&dest_to_bob, b"A->B")
        .unwrap();

    // Bob → Alice
    let dest_to_alice = Destination::single_out(APP_NAME, &["msg", "rx"], &alice_announced);
    bob_node
        .send_packet_queued(&dest_to_alice, b"B->A")
        .unwrap();

    let (_, bob_raw, _) = wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive");
    let bob_plain = decrypt_delivery(&bob_raw, &bob_id).expect("Bob decrypt failed");
    assert_eq!(bob_plain, b"A->B");

    let (_, alice_raw, _) = wait_for_delivery(&alice_rx, TIMEOUT).expect("Alice did not receive");
    let alice_plain = decrypt_delivery(&alice_raw, &alice_id).expect("Alice decrypt failed");
    assert_eq!(alice_plain, b"B->A");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_single_multiple_sequential() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    for i in 0..5 {
        let msg = format!("Message #{}", i);
        alice_node
            .send_packet_queued(&dest_to_bob, msg.as_bytes())
            .unwrap();

        let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT)
            .unwrap_or_else(|| panic!("Bob did not receive message #{}", i));
        let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
        assert_eq!(decrypted, msg.as_bytes());
    }

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_single_empty_payload() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    alice_node.send_packet_queued(&dest_to_bob, b"").unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive empty message");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"");

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. PLAIN Destinations
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_plain_message_delivery() {
    // PLAIN packets are limited to 1 hop, so use direct connection
    let port = find_free_port();

    let plain_dest = Destination::plain(APP_NAME, &["plain", "test"]);

    // Bob runs TCP server
    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &bob_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Bob TCP Server",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();
    bob_node
        .register_destination(plain_dest.hash.0, rns_core::constants::DESTINATION_PLAIN)
        .unwrap();

    // Alice connects as TCP client
    let alice_identity = Identity::new(&mut OsRng);
    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );

    std::thread::sleep(SETTLE);

    alice_node
        .try_send_packet(&plain_dest, b"plain text")
        .unwrap()
        .wait()
        .unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive plain message");
    let packet = rns_core::packet::RawPacket::unpack(&raw).unwrap();
    assert_eq!(packet.data(), b"plain text");

    alice_node.shutdown();
    bob_node.shutdown();
}

#[test]
fn test_single_duplicate_packet_dropped_until_fifo_eviction() {
    let (
        transport,
        alice_node,
        _alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_announced,
        bob_announced,
    ) = setup_two_peers_announced_no_proof_with_packet_hashlist(2);

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    let hash1 = alice_node
        .send_packet_queued(&dest_to_bob, b"packet-one")
        .unwrap();
    let (_, raw1, recv_hash1) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive first single packet");
    assert_eq!(recv_hash1, hash1);

    alice_node
        .send_raw(raw1.clone(), rns_core::constants::DESTINATION_SINGLE, None)
        .unwrap();
    assert!(
        wait_for_delivery(&bob_rx, Duration::from_millis(500)).is_none(),
        "duplicate single packet should be suppressed"
    );

    alice_node
        .send_packet_queued(&dest_to_bob, b"packet-two")
        .unwrap();
    wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive second unique single packet");

    alice_node
        .send_packet_queued(&dest_to_bob, b"packet-three")
        .unwrap();
    wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive third unique single packet");

    alice_node
        .send_raw(raw1, rns_core::constants::DESTINATION_SINGLE, None)
        .unwrap();
    let (_, raw1_again, recv_hash1_again) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("evicted oldest single packet should be deliverable again");
    assert_eq!(recv_hash1_again, hash1);
    let decrypted = decrypt_delivery(&raw1_again, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"packet-one");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_single_duplicate_does_not_refresh_recency() {
    let (
        transport,
        alice_node,
        _alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_announced,
        bob_announced,
    ) = setup_two_peers_announced_no_proof_with_packet_hashlist(2);

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);

    let oldest_hash = alice_node
        .send_packet_queued(&dest_to_bob, b"oldest")
        .unwrap();
    let (_, oldest_raw, recv_oldest_hash) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive oldest packet");
    assert_eq!(recv_oldest_hash, oldest_hash);

    let newer_hash = alice_node
        .send_packet_queued(&dest_to_bob, b"newer")
        .unwrap();
    let (_, newer_raw, recv_newer_hash) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive newer packet");
    assert_eq!(recv_newer_hash, newer_hash);

    alice_node
        .send_raw(
            oldest_raw.clone(),
            rns_core::constants::DESTINATION_SINGLE,
            None,
        )
        .unwrap();
    assert!(
        wait_for_delivery(&bob_rx, Duration::from_millis(500)).is_none(),
        "duplicate oldest packet should be suppressed"
    );

    alice_node
        .send_packet_queued(&dest_to_bob, b"fresh")
        .unwrap();
    wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive fresh packet");

    alice_node
        .send_raw(
            newer_raw.clone(),
            rns_core::constants::DESTINATION_SINGLE,
            None,
        )
        .unwrap();
    assert!(
        wait_for_delivery(&bob_rx, Duration::from_millis(500)).is_none(),
        "newer packet should still be retained after duplicate of oldest"
    );

    alice_node
        .send_raw(oldest_raw, rns_core::constants::DESTINATION_SINGLE, None)
        .unwrap();
    let (_, oldest_raw_again, recv_oldest_hash_again) = wait_for_delivery(&bob_rx, TIMEOUT)
        .expect("oldest packet should be deliverable again after FIFO eviction");
    assert_eq!(recv_oldest_hash_again, oldest_hash);
    let decrypted = decrypt_delivery(&oldest_raw_again, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"oldest");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. GROUP Destinations
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_group_message_delivery() {
    // GROUP packets are limited to 1 hop, so use direct connection
    let port = find_free_port();

    let mut group_dest_sender = Destination::group(APP_NAME, &["group", "test"]);
    group_dest_sender.create_keys();
    let group_key = group_dest_sender.get_private_key().unwrap().to_vec();

    let mut group_dest_receiver = Destination::group(APP_NAME, &["group", "test"]);
    group_dest_receiver.load_private_key(group_key).unwrap();

    // Bob runs TCP server
    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &bob_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Bob TCP Server",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();
    bob_node
        .register_destination(
            group_dest_receiver.hash.0,
            rns_core::constants::DESTINATION_GROUP,
        )
        .unwrap();

    // Alice connects as TCP client
    let alice_identity = Identity::new(&mut OsRng);
    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );

    std::thread::sleep(SETTLE);

    alice_node
        .send_packet_queued(&group_dest_sender, b"group message")
        .unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive group message");
    let packet = rns_core::packet::RawPacket::unpack(&raw).unwrap();
    let decrypted = group_dest_receiver
        .decrypt(packet.data())
        .expect("GROUP decrypt failed");
    assert_eq!(decrypted, b"group message");

    alice_node.shutdown();
    bob_node.shutdown();
}

#[test]
fn test_group_wrong_key_fails() {
    // GROUP packets are limited to 1 hop, so use direct connection
    let port = find_free_port();

    let mut group_dest_sender = Destination::group(APP_NAME, &["group", "wrongkey"]);
    group_dest_sender.create_keys();

    // Receiver has a different key
    let mut group_dest_receiver = Destination::group(APP_NAME, &["group", "wrongkey"]);
    group_dest_receiver.create_keys(); // different random key

    // Bob runs TCP server
    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &bob_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Bob TCP Server",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();
    bob_node
        .register_destination(
            group_dest_receiver.hash.0,
            rns_core::constants::DESTINATION_GROUP,
        )
        .unwrap();

    // Alice connects as TCP client
    let alice_identity = Identity::new(&mut OsRng);
    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );

    std::thread::sleep(SETTLE);

    alice_node
        .send_packet_queued(&group_dest_sender, b"secret")
        .unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive group message");
    let packet = rns_core::packet::RawPacket::unpack(&raw).unwrap();
    let result = group_dest_receiver.decrypt(packet.data());
    assert!(result.is_err(), "Decryption with wrong key should fail");

    alice_node.shutdown();
    bob_node.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 5. Proof Strategies
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_prove_all() {
    let (
        transport,
        alice_node,
        alice_rx,
        _bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    let pkt_hash = alice_node
        .send_packet_queued(&dest_to_bob, b"prove me")
        .unwrap();

    let (proof_hash, rtt) =
        wait_for_proof(&alice_rx, TIMEOUT).expect("Alice did not receive proof");
    assert_eq!(proof_hash, pkt_hash);
    assert!(rtt > 0.0, "RTT should be positive");

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_prove_app_conditional() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["prove", "app"], alice_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let bob_identity = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_identity.hash());
    let bob_dest = Destination::single_in(APP_NAME, &["prove", "app"], bob_ih)
        .set_proof_strategy(ProofStrategy::ProveApp);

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

    let proof_flag = Arc::new(Mutex::new(true));
    let resource_flag = Arc::new(Mutex::new(true));
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_callbacks = TestCallbacks::with_flags(bob_tx, proof_flag.clone(), resource_flag);
    let bob_node = start_client_node(port, &bob_identity, Box::new(bob_callbacks));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_identity.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    let bob_ann =
        announce_with_retry(&bob_node, &bob_dest, &bob_identity, Some(b"B"), &alice_rx).unwrap();
    let _alice_ann = announce_with_retry(
        &alice_node,
        &alice_dest,
        &alice_identity,
        Some(b"A"),
        &bob_rx,
    )
    .unwrap();

    // First send: proof_flag=true → should get proof
    let dest_to_bob = Destination::single_out(APP_NAME, &["prove", "app"], &bob_ann);
    let pkt1 = alice_node
        .send_packet_queued(&dest_to_bob, b"first")
        .unwrap();
    let proof1 = wait_for_proof(&alice_rx, TIMEOUT);
    assert!(proof1.is_some(), "Should receive proof when flag=true");
    assert_eq!(proof1.unwrap().0, pkt1);

    // Set flag to false
    *proof_flag.lock().unwrap() = false;
    std::thread::sleep(Duration::from_millis(200));

    // Second send: proof_flag=false → no proof
    let _pkt2 = alice_node
        .send_packet_queued(&dest_to_bob, b"second")
        .unwrap();
    let proof2 = wait_for_proof(&alice_rx, Duration::from_secs(3));
    assert!(proof2.is_none(), "Should NOT receive proof when flag=false");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_prove_none() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["prove", "none"], alice_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let bob_identity = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_identity.hash());
    let bob_dest = Destination::single_in(APP_NAME, &["prove", "none"], bob_ih)
        .set_proof_strategy(ProofStrategy::ProveNone);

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
        .register_destination_with_proof(&bob_dest, None)
        .unwrap();

    std::thread::sleep(SETTLE);

    let bob_ann =
        announce_with_retry(&bob_node, &bob_dest, &bob_identity, Some(b"B"), &alice_rx).unwrap();
    let _alice_ann = announce_with_retry(
        &alice_node,
        &alice_dest,
        &alice_identity,
        Some(b"A"),
        &bob_rx,
    )
    .unwrap();

    let dest_to_bob = Destination::single_out(APP_NAME, &["prove", "none"], &bob_ann);
    alice_node
        .send_packet_queued(&dest_to_bob, b"no proof expected")
        .unwrap();

    let proof = wait_for_proof(&alice_rx, Duration::from_secs(3));
    assert!(proof.is_none(), "Should NOT receive proof with ProveNone");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 6. Multi-hop & Path Queries
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_multihop_message_delivery() {
    // A ↔ Transport ↔ B (message crosses the transport hop)
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        bob_announced,
    ) = setup_two_peers_announced();

    let dest_to_bob = Destination::single_out(APP_NAME, &["msg", "rx"], &bob_announced);
    alice_node
        .send_packet_queued(&dest_to_bob, b"multi-hop")
        .unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive multi-hop message");
    let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
    assert_eq!(decrypted, b"multi-hop");

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_path_queries() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        bob_dest,
        _alice_ann,
        _bob_ann,
    ) = setup_two_peers_announced();

    // Alice should have a path to Bob
    let has = alice_node.has_path(&bob_dest.hash).unwrap();
    assert!(has, "Alice should have path to Bob");

    let hops = alice_node.hops_to(&bob_dest.hash).unwrap();
    assert!(hops.is_some(), "Should know hop count to Bob");

    // Unknown destination
    let unknown = DestHash([0xAA; 16]);
    let has_unknown = alice_node.has_path(&unknown).unwrap();
    assert!(!has_unknown, "Should not have path to unknown");

    let hops_unknown = alice_node.hops_to(&unknown).unwrap();
    assert!(hops_unknown.is_none(), "Unknown dest hops should be None");

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 7. Link Lifecycle
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_link_establish_and_teardown() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        alice_dest,
        bob_dest,
        link_id,
    ) = setup_link();

    // Teardown from initiator (Alice)
    alice_node.teardown_link(link_id).unwrap();

    let (closed_id, _reason) =
        wait_for_link_closed(&alice_rx, TIMEOUT).expect("Alice did not get link closed");
    assert_eq!(closed_id, link_id);

    let (closed_id_bob, _reason_bob) =
        wait_for_link_closed(&bob_rx, TIMEOUT).expect("Bob did not get link closed");
    assert_eq!(closed_id_bob, link_id);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_link_callbacks_both_sides() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_id = Identity::new(&mut OsRng);
    let bob_id = Identity::new(&mut OsRng);

    let alice_dest =
        Destination::single_in(APP_NAME, &["link", "cb"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    let bob_dest = Destination::single_in(APP_NAME, &["link", "cb"], IdentityHash(*bob_id.hash()))
        .set_proof_strategy(ProofStrategy::ProveAll);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(port, &alice_id, Box::new(TestCallbacks::new(alice_tx)));
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    let _bob_ann =
        announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"B"), &alice_rx).unwrap();
    let _alice_ann =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"A"), &bob_rx).unwrap();

    // Register Bob as link destination
    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();

    let bob_pub = bob_id.get_public_key().unwrap();
    let mut bob_sig_pub_for_link = [0u8; 32];
    bob_sig_pub_for_link.copy_from_slice(&bob_pub[32..64]);
    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub_for_link)
        .unwrap();

    // Alice: initiator
    let (a_lid, _, a_init) =
        wait_for_link_established(&alice_rx, TIMEOUT).expect("Alice link not established");
    assert_eq!(a_lid, link_id);
    assert!(a_init, "Alice should be initiator");

    // Bob: responder
    let (b_lid, _, b_init) =
        wait_for_link_established(&bob_rx, TIMEOUT).expect("Bob link not established");
    assert_eq!(b_lid, link_id, "Both sides should see the same link_id");
    assert!(!b_init, "Bob should NOT be initiator");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_link_teardown_by_responder() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    // Bob (responder) tears down
    bob_node.teardown_link(link_id).unwrap();

    let (closed_bob, _) =
        wait_for_link_closed(&bob_rx, TIMEOUT).expect("Bob did not get link closed");
    assert_eq!(closed_bob, link_id);

    let (closed_alice, _) =
        wait_for_link_closed(&alice_rx, TIMEOUT).expect("Alice did not get link closed");
    assert_eq!(closed_alice, link_id);

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 8. Link Identification
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_identify_on_link() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    alice_node
        .identify_on_link(link_id, alice_id.get_private_key().unwrap())
        .unwrap();

    let (id_link, id_hash) =
        wait_for_remote_identified(&bob_rx, TIMEOUT).expect("Bob did not receive identification");
    assert_eq!(id_link, link_id);
    assert_eq!(id_hash.0, *alice_id.hash());

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 9. Request/Response
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_request_response_roundtrip() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    // Register echo handler on Bob
    bob_node
        .register_request_handler("/echo", None, |_link_id, _path, data, _identity| {
            Some(data.to_vec())
        })
        .unwrap();

    std::thread::sleep(Duration::from_millis(200));

    alice_node.send_request(link_id, "/echo", b"ping").unwrap();

    let (resp_lid, _req_id, resp_data) =
        wait_for_response(&alice_rx, TIMEOUT).expect("Alice did not receive response");
    assert_eq!(resp_lid, link_id);
    // Response data is msgpack-encoded; decode and verify inner bytes
    let resp_value = rns_core::msgpack::unpack_exact(&resp_data).unwrap();
    let resp_bytes = match resp_value {
        rns_core::msgpack::Value::Bin(b) => b,
        _ => panic!("Expected msgpack Bin, got {:?}", resp_value),
    };
    assert_eq!(resp_bytes, b"ping");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_multiple_requests_same_link() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    bob_node
        .register_request_handler("/echo", None, |_link_id, _path, data, _identity| {
            Some(data.to_vec())
        })
        .unwrap();

    std::thread::sleep(Duration::from_millis(200));

    for i in 0..3 {
        let msg = format!("request-{}", i);
        alice_node
            .send_request(link_id, "/echo", msg.as_bytes())
            .unwrap();

        let (_, _, resp_data) = wait_for_response(&alice_rx, TIMEOUT)
            .unwrap_or_else(|| panic!("Did not receive response #{}", i));
        // Response data is msgpack-encoded; decode and verify inner bytes
        let resp_value = rns_core::msgpack::unpack_exact(&resp_data).unwrap();
        let resp_bytes = match resp_value {
            rns_core::msgpack::Value::Bin(b) => b,
            _ => panic!("Expected msgpack Bin, got {:?}", resp_value),
        };
        assert_eq!(resp_bytes, msg.as_bytes());
    }

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_request_response_large_payload_over_resource() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    // Force resource transfer with payload well above link MDU
    let large: Vec<u8> = (0..16_811u32).map(|i| (i & 0xFF) as u8).collect();
    bob_node
        .register_request_handler("/large", None, {
            let large = large.clone();
            move |_link_id, _path, _data, _identity| Some(large.clone())
        })
        .unwrap();

    std::thread::sleep(Duration::from_millis(200));

    alice_node.send_request(link_id, "/large", b"x").unwrap();

    let (resp_lid, _req_id, resp_data) = wait_for_response(&alice_rx, Duration::from_secs(30))
        .expect("Alice did not receive large response over resource transfer");
    assert_eq!(resp_lid, link_id);

    let resp_value = rns_core::msgpack::unpack_exact(&resp_data).unwrap();
    let resp_bytes = match resp_value {
        rns_core::msgpack::Value::Bin(b) => b,
        _ => panic!("Expected msgpack Bin, got {:?}", resp_value),
    };
    assert_eq!(resp_bytes.len(), 16_811);
    for i in 0..16_811u32 {
        assert_eq!(resp_bytes[i as usize], (i & 0xFF) as u8);
    }

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 10. Resource Transfer
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_resource_small_transfer() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    let data = vec![0x42u8; 100];
    let metadata = b"test-metadata".to_vec();

    alice_node
        .send_resource(link_id, data.clone(), Some(metadata.clone()))
        .unwrap();

    let (r_lid, r_data, r_meta) =
        wait_for_resource_received(&bob_rx, TIMEOUT).expect("Bob did not receive resource");
    assert_eq!(r_lid, link_id);
    assert_eq!(r_data, data);
    assert_eq!(r_meta.as_deref(), Some(metadata.as_slice()));

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_resource_multi_part() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    // ~2KB data to encourage multi-part transfer
    let data = vec![0xAB; 2048];

    alice_node
        .send_resource(link_id, data.clone(), None)
        .unwrap();

    // Check for progress callbacks (there should be at least one)
    let mut got_progress = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut received_data = None;

    while Instant::now() < deadline {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        match bob_rx.recv_timeout(remaining) {
            Ok(TestEvent::ResourceProgress { .. }) => {
                got_progress = true;
            }
            Ok(TestEvent::ResourceReceived { data, .. }) => {
                received_data = Some(data);
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    let received = received_data.expect("Bob did not receive resource");
    assert_eq!(received, data);
    // Progress may or may not fire depending on transfer size and SDU size

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_resource_split_transfer_progress_e2e() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    let mut state = 0x1234_5678u32;
    let data: Vec<u8> = (0..rns_core::constants::RESOURCE_MAX_EFFICIENT_SIZE + 1024)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 16) as u8
        })
        .collect();

    alice_node
        .send_resource_with_auto_compress(link_id, data.clone(), None, false)
        .unwrap();

    let mut last_progress = 0usize;
    let mut saw_progress = false;
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut received_data = None;

    while Instant::now() < deadline {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        match bob_rx.recv_timeout(remaining) {
            Ok(TestEvent::ResourceProgress {
                received, total, ..
            }) => {
                assert!(
                    received >= last_progress,
                    "split progress regressed from {last_progress} to {received}"
                );
                assert!(received <= total);
                last_progress = received;
                saw_progress = true;
            }
            Ok(TestEvent::ResourceReceived { data, .. }) => {
                received_data = Some(data);
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    assert!(
        saw_progress,
        "split resource transfer should report progress"
    );
    assert_eq!(received_data.as_deref(), Some(data.as_slice()));

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_resource_accept_none() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_id = Identity::new(&mut OsRng);
    let bob_id = Identity::new(&mut OsRng);

    let alice_dest =
        Destination::single_in(APP_NAME, &["res", "none"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    let bob_dest = Destination::single_in(APP_NAME, &["res", "none"], IdentityHash(*bob_id.hash()))
        .set_proof_strategy(ProofStrategy::ProveAll);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(port, &alice_id, Box::new(TestCallbacks::new(alice_tx)));
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    let _bob_ann =
        announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"B"), &alice_rx).unwrap();
    let _alice_ann =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"A"), &bob_rx).unwrap();

    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();

    let bob_pub = bob_id.get_public_key().unwrap();
    let mut bob_sig_pub_link = [0u8; 32];
    bob_sig_pub_link.copy_from_slice(&bob_pub[32..64]);
    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub_link)
        .unwrap();

    wait_for_link_established(&alice_rx, TIMEOUT).unwrap();
    wait_for_link_established(&bob_rx, TIMEOUT).unwrap();

    // Set strategy to AcceptNone (0)
    bob_node.set_resource_strategy(link_id, 0).unwrap();
    std::thread::sleep(Duration::from_millis(200));

    alice_node
        .send_resource(link_id, vec![0x42; 50], None)
        .unwrap();

    // Should not receive the resource
    let received = wait_for_resource_received(&bob_rx, Duration::from_secs(3));
    assert!(
        received.is_none(),
        "Should NOT receive resource with AcceptNone"
    );

    // Sender may get a failure callback
    let failed = wait_for_resource_failed(&alice_rx, Duration::from_secs(3));
    // AcceptNone may silently drop or signal failure - either is valid

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_resource_accept_app() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_id = Identity::new(&mut OsRng);
    let bob_id = Identity::new(&mut OsRng);

    let alice_dest =
        Destination::single_in(APP_NAME, &["res", "app"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    let bob_dest = Destination::single_in(APP_NAME, &["res", "app"], IdentityHash(*bob_id.hash()))
        .set_proof_strategy(ProofStrategy::ProveAll);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(port, &alice_id, Box::new(TestCallbacks::new(alice_tx)));
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    let resource_flag = Arc::new(Mutex::new(true));
    let proof_flag = Arc::new(Mutex::new(true));
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_callbacks = TestCallbacks::with_flags(bob_tx, proof_flag, resource_flag.clone());
    let bob_node = start_client_node(port, &bob_id, Box::new(bob_callbacks));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    let _bob_ann =
        announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"B"), &alice_rx).unwrap();
    let _alice_ann =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"A"), &bob_rx).unwrap();

    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();

    let bob_pub = bob_id.get_public_key().unwrap();
    let mut bob_sig_pub_link = [0u8; 32];
    bob_sig_pub_link.copy_from_slice(&bob_pub[32..64]);
    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub_link)
        .unwrap();

    wait_for_link_established(&alice_rx, TIMEOUT).unwrap();
    wait_for_link_established(&bob_rx, TIMEOUT).unwrap();

    // Set strategy to AcceptApp (2)
    bob_node.set_resource_strategy(link_id, 2).unwrap();
    std::thread::sleep(Duration::from_millis(200));

    // First: accept=true
    *resource_flag.lock().unwrap() = true;
    alice_node
        .send_resource(link_id, vec![0x42; 50], None)
        .unwrap();

    let received = wait_for_resource_received(&bob_rx, TIMEOUT);
    assert!(
        received.is_some(),
        "Should receive resource when AcceptApp=true"
    );

    // Second: accept=false
    *resource_flag.lock().unwrap() = false;
    std::thread::sleep(Duration::from_millis(200));
    alice_node
        .send_resource(link_id, vec![0x43; 50], None)
        .unwrap();

    let not_received = wait_for_resource_received(&bob_rx, Duration::from_secs(3));
    assert!(
        not_received.is_none(),
        "Should NOT receive resource when AcceptApp=false"
    );

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_state_snapshot_answers_while_driver_is_blocked() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_id = Identity::new(&mut OsRng);
    let bob_id = Identity::new(&mut OsRng);
    let bob_dest =
        Destination::single_in(APP_NAME, &["snap", "wedge"], IdentityHash(*bob_id.hash()));

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_client_node(port, &alice_id, Box::new(TestCallbacks::new(alice_tx)));

    // Bob's resource-accept callback locks this flag on the driver thread,
    // so holding it blocks Bob's driver.
    let resource_flag = Arc::new(Mutex::new(true));
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_callbacks =
        TestCallbacks::with_flags(bob_tx, Arc::new(Mutex::new(true)), resource_flag.clone());
    let bob_node = Arc::new(start_client_node(port, &bob_id, Box::new(bob_callbacks)));
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);
    announce_with_retry(&bob_node, &bob_dest, &bob_id, None, &alice_rx).unwrap();
    let (bob_sig_prv, bob_sig_pub) = extract_sig_keys(&bob_id);
    bob_node
        .register_link_destination(bob_dest.hash.0, bob_sig_prv, bob_sig_pub, 0)
        .unwrap();
    let link_id = alice_node
        .create_link(bob_dest.hash.0, bob_sig_pub)
        .unwrap();
    wait_for_link_established(&alice_rx, TIMEOUT).unwrap();
    wait_for_link_established(&bob_rx, TIMEOUT).unwrap();
    bob_node.set_resource_strategy(link_id, 2).unwrap();

    // The snapshot reflects the established link and its counters.
    let deadline = Instant::now() + TIMEOUT;
    let published = loop {
        if let Some(entry) = bob_node
            .snapshot_link(link_id)
            .filter(|entry| entry.state == "active" && entry.rx_packets > 0)
        {
            break entry;
        }
        assert!(Instant::now() < deadline, "link never published as active");
        std::thread::sleep(Duration::from_millis(50));
    };
    let exact = bob_node.query_link(link_id).unwrap().unwrap();
    assert_eq!(published.dest_hash, exact.dest_hash);
    assert!(!published.is_initiator);
    assert!(published.rx_packets <= exact.rx_packets);
    let interfaces = bob_node.snapshot_interfaces();
    assert!(!interfaces.interfaces.is_empty());
    assert!(interfaces.interfaces.iter().any(|i| i.rx_packets > 0));

    // Wedge Bob's driver in the resource-accept callback.
    let held = resource_flag.lock().unwrap();
    alice_node
        .send_resource(link_id, vec![0x42; 50], None)
        .unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let blocked_query = loop {
        let node = Arc::clone(&bob_node);
        let (answered_tx, answered_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = answered_tx.send(node.query(query::LinkCount).is_ok());
        });
        match answered_rx.recv_timeout(Duration::from_millis(300)) {
            Ok(_) => {
                assert!(Instant::now() < deadline, "Bob's driver never blocked");
            }
            Err(_) => break answered_rx,
        }
    };

    // The query waits on the blocked driver; the snapshot does not.
    let started = Instant::now();
    let snapshot = bob_node.state_snapshot();
    let link = bob_node.snapshot_link(link_id);
    let interfaces = bob_node.snapshot_interfaces();
    assert!(started.elapsed() < Duration::from_millis(250));
    assert!(snapshot.sequence > 0);
    assert_eq!(link.map(|entry| entry.state), Some("active".to_string()));
    assert!(!interfaces.interfaces.is_empty());
    assert!(bob_node
        .snapshot_links()
        .iter()
        .any(|entry| entry.link_id == link_id));
    assert!(blocked_query
        .recv_timeout(Duration::from_millis(200))
        .is_err());

    drop(held);
    assert_eq!(blocked_query.recv_timeout(TIMEOUT), Ok(true));
    wait_for_resource_received(&bob_rx, TIMEOUT).expect("resource after the driver resumed");

    alice_node.teardown_link(link_id).unwrap();
    alice_node.shutdown();
    // The probing threads have answered; wait for them to drop their handles.
    let mut bob_node = bob_node;
    loop {
        match Arc::try_unwrap(bob_node) {
            Ok(node) => break node.shutdown(),
            Err(shared) => {
                bob_node = shared;
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 11. Channel Messages
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_channel_message() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    alice_node
        .send_channel_message(link_id, 0x1234, b"channel payload".to_vec())
        .unwrap();

    let (ch_lid, ch_msgtype, ch_payload) =
        wait_for_channel_message(&bob_rx, TIMEOUT).expect("Bob did not receive channel message");
    assert_eq!(ch_lid, link_id);
    assert_eq!(ch_msgtype, 0x1234);
    assert_eq!(ch_payload, b"channel payload");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_channel_bidirectional() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    // Alice → Bob
    alice_node
        .send_channel_message(link_id, 0x01, b"from alice".to_vec())
        .unwrap();

    let (_, msgtype, payload) = wait_for_channel_message(&bob_rx, TIMEOUT)
        .expect("Bob did not receive channel message from Alice");
    assert_eq!(msgtype, 0x01);
    assert_eq!(payload, b"from alice");

    // Bob → Alice
    bob_node
        .send_channel_message(link_id, 0x02, b"from bob".to_vec())
        .unwrap();

    let (_, msgtype, payload) = wait_for_channel_message(&alice_rx, TIMEOUT)
        .expect("Alice did not receive channel message from Bob");
    assert_eq!(msgtype, 0x02);
    assert_eq!(payload, b"from bob");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 12. Generic Link Data
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_send_on_link() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();

    futures::executor::block_on(alice_node.send_on_link(link_id, b"custom data".to_vec(), 0x42))
        .unwrap();

    let (ld_lid, ld_ctx, ld_data) =
        wait_for_link_data(&bob_rx, TIMEOUT).expect("Bob did not receive link data");
    assert_eq!(ld_lid, link_id);
    assert_eq!(ld_ctx, 0x42);
    assert_eq!(ld_data, b"custom data");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

// Upstream b87d4c54 `test_14_packet_callback`: sequenced packets sent over
// a link reach the other side's packet callback complete and in order, in
// both directions.
#[test]
fn link_packets_reach_the_receiver_complete_and_in_order() {
    link_packets_arrive_complete_and_in_order(false);
}

// The same through `LinkPacketHandler`s, which get the packets on the
// link's own thread, as upstream's callback since b2c2f590.
#[test]
fn link_packets_reach_a_link_packet_handler_complete_and_in_order() {
    link_packets_arrive_complete_and_in_order(true);
}

fn link_packets_arrive_complete_and_in_order(with_handler: bool) {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        link_id,
    ) = setup_link();
    if with_handler {
        HANDLER_LINKS.lock().unwrap().push(link_id);
    }
    const PACKETS: u32 = 64;
    let marker = b"@PACKET_CB_ECHO";
    let packet = |sequence: u32| [&marker[..], &sequence.to_be_bytes()].concat();
    for (sender, receiver) in [(&alice_node, &bob_rx), (&bob_node, &alice_rx)] {
        for sequence in 0..PACKETS {
            futures::executor::block_on(sender.send_on_link(link_id, packet(sequence), 0)).unwrap();
        }
        let received: Vec<Vec<u8>> = (0..PACKETS)
            .map(|_| {
                let (received_link, _, data) = wait_for_link_data(receiver, TIMEOUT)
                    .expect("every sequenced packet should arrive");
                assert_eq!(received_link, link_id);
                data
            })
            .collect();
        assert_eq!(received, (0..PACKETS).map(packet).collect::<Vec<_>>());
    }
    if with_handler {
        for node in [&alice_node, &bob_node] {
            let link = node.query_link(link_id).unwrap().expect("the link is open");
            assert_eq!(link.inbound_dropped, 0);
        }
    }

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 13. Query APIs
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_query_interface_stats() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        _bob_dest,
        _alice_ann,
        _bob_ann,
    ) = setup_two_peers_announced();

    let stats = alice_node.query(query::InterfaceStats).unwrap();
    assert!(
        !stats.interfaces.is_empty(),
        "Should have at least one interface"
    );

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_query_path_table() {
    let (
        transport,
        alice_node,
        _alice_rx,
        _bob_node,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        bob_dest,
        _alice_ann,
        _bob_ann,
    ) = setup_two_peers_announced();

    let entries = alice_node
        .query(query::PathTable { max_hops: None })
        .unwrap();
    let found = entries.iter().any(|e| e.hash == bob_dest.hash.0);
    assert!(found, "Bob's dest should appear in path table");

    alice_node.shutdown();
    _bob_node.shutdown();
    transport.shutdown();
}

#[test]
fn test_query_local_destinations_and_links() {
    let (
        transport,
        alice_node,
        alice_rx,
        bob_node,
        bob_rx,
        alice_id,
        bob_id,
        alice_dest,
        bob_dest,
        link_id,
    ) = setup_link();

    // Query local destinations on Alice
    let dests = alice_node.query(query::LocalDestinations).unwrap();
    let found = dests.iter().any(|d| d.hash == alice_dest.hash.0);
    assert!(found, "Alice's dest should be in local destinations");

    // Query links on Alice
    let links = alice_node.query(query::Links).unwrap();
    assert!(!links.is_empty(), "Should have at least one link");

    alice_node.teardown_link(link_id).unwrap();
    std::thread::sleep(Duration::from_millis(500));

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 14. UDP Transport
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_udp_announce_and_message() {
    let port_a = find_free_port();
    let port_b = find_free_port();

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["udp", "test"], alice_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    let bob_identity = Identity::new(&mut OsRng);
    let bob_ih = IdentityHash(*bob_identity.hash());
    let bob_dest = Destination::single_in(APP_NAME, &["udp", "test"], bob_ih)
        .set_proof_strategy(ProofStrategy::ProveAll);

    // Alice: listens on port_a, forwards to port_b
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &alice_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "UDPInterface".to_string(),
                config_data: Box::new({
                    let mut config = UdpConfig::default();
                    config.name = "Alice UDP".into();
                    config.listen_ip = Some("127.0.0.1".into());
                    config.listen_port = Some(port_a);
                    config.forward_ip = Some("127.0.0.1".into());
                    config.forward_port = Some(port_b);
                    config.interface_id = InterfaceId(1);
                    config
                }),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(alice_tx)),
    )
    .unwrap();

    // Bob: listens on port_b, forwards to port_a
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &bob_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "UDPInterface".to_string(),
                config_data: Box::new({
                    let mut config = UdpConfig::default();
                    config.name = "Bob UDP".into();
                    config.listen_ip = Some("127.0.0.1".into());
                    config.listen_port = Some(port_b);
                    config.forward_ip = Some("127.0.0.1".into());
                    config.forward_port = Some(port_a);
                    config.interface_id = InterfaceId(1);
                    config
                }),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();

    alice_node
        .register_destination_with_proof(
            &alice_dest,
            Some(alice_identity.get_private_key().unwrap()),
        )
        .unwrap();
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_identity.get_private_key().unwrap()))
        .unwrap();

    std::thread::sleep(SETTLE);

    // Announce
    alice_node
        .announce_queued(&alice_dest, &alice_identity, Some(b"Alice-UDP"))
        .unwrap();
    bob_node
        .announce_queued(&bob_dest, &bob_identity, Some(b"Bob-UDP"))
        .unwrap();

    let bob_announced = wait_for_announce(&alice_rx, &bob_dest.hash, TIMEOUT)
        .expect("Alice did not receive Bob's UDP announce");
    let _alice_announced = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob did not receive Alice's UDP announce");

    // Send message
    let dest_to_bob = Destination::single_out(APP_NAME, &["udp", "test"], &bob_announced);
    alice_node
        .send_packet_queued(&dest_to_bob, b"UDP hello")
        .unwrap();

    let (_, raw, _) = wait_for_delivery(&bob_rx, TIMEOUT).expect("Bob did not receive UDP message");
    let decrypted = decrypt_delivery(&raw, &bob_identity).expect("UDP decrypt failed");
    assert_eq!(decrypted, b"UDP hello");

    alice_node.shutdown();
    bob_node.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// 15. Edge Cases
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_rapid_announces() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_ih = IdentityHash(*alice_identity.hash());
    let alice_dest = Destination::single_in(APP_NAME, &["rapid", "ann"], alice_ih);

    let (alice_tx, _alice_rx) = mpsc::channel();
    let alice_node = start_client_node(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    alice_node
        .register_destination_with_proof(&alice_dest, None)
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    std::thread::sleep(SETTLE);

    // Fire 10 rapid announces. Since upstream bd1024ff the first goes out,
    // the second is deferred by 2.5 s and the rest are dropped, without an
    // error to the caller.
    for i in 0..10 {
        let data = format!("rapid-{}", i);
        alice_node
            .announce_queued(&alice_dest, &alice_identity, Some(data.as_bytes()))
            .unwrap();
    }

    // At least 1 should be received
    let received = wait_for_any_announce(&bob_rx, TIMEOUT);
    assert!(
        received.is_some(),
        "Should receive at least one rapid announce"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    transport.shutdown();
}

// ─── Discovery E2E ──────────────────────────────────────────────────────────

/// Test that a node with a discoverable backbone interface announces it,
/// and a connected client with discover_interfaces=true stores it.
#[test]
fn discovery_announce_received_by_client() {
    let _ = env_logger::builder().is_test(true).try_init();
    let port = find_free_port();
    let transport_identity = Identity::new(&mut OsRng);

    // Transport node: TCP server with a discoverable interface config
    let transport = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &transport_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Discoverable TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: Some(rns_net::discovery::DiscoveryConfig {
                    publish_ifac: false,
                    encrypt: false,
                    radio: Default::default(),
                    stamp_costs: Default::default(),
                    discovery_name: "TestBackbone".into(),
                    announce_interval: 300, // minimum
                    stamp_value: rns_core::stamp::StampCost::from_whole(8), // low for fast test
                    reachable_on: Some("10.0.0.1".into()),
                    interface_type: "BackboneInterface".into(),
                    listen_port: Some(port),
                    location_cmd: None,
                    latitude: Some(40.85),
                    longitude: Some(14.27),
                    height: Some(100.0),
                    operator_lxmf_address: None,
                }),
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
            discover_interfaces: true,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start transport node");

    // Client node: connects to backbone, discover_interfaces enabled
    let client_identity = Identity::new(&mut OsRng);
    let (client_tx, client_rx) = mpsc::channel();

    // Use a temp dir for cache so discovered interfaces get stored
    let tmp_dir = std::env::temp_dir().join(format!("rns-e2e-discovery-{}", std::process::id()));
    let cache_dir = tmp_dir.join("cache");
    let _ = std::fs::create_dir_all(&cache_dir);

    let client = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &client_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPClientInterface".to_string(),
                config_data: Box::new(TcpClientConfig::new(
                    "Client TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: Some(cache_dir.clone()),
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
            discover_interfaces: true,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(client_tx)),
    )
    .expect("Failed to start client node");

    // Wait for the client to connect
    wait_for_event(&client_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Client InterfaceUp timed out");

    // The transport announces its discoverable interface on its first tick
    // and then only every announce_interval, so a client that connects
    // after that first announce never hears it. Make it announce again now
    // that the client is connected. Stamp generation at cost=8 is
    // near-instant, so the announce reaches the client within seconds.
    reannounce_discovery_once_connected(&transport, "Discoverable TCP", &client, "Client TCP");
    let mut found = false;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(interfaces) = client.query(query::DiscoveredInterfaces {
            only_available: false,
            only_transport: false,
        }) {
            if !interfaces.is_empty() {
                let iface = &interfaces[0];
                assert_eq!(iface.name, "TestBackbone");
                assert_eq!(iface.interface_type, "BackboneInterface");
                assert_eq!(iface.reachable_on.as_deref(), Some("10.0.0.1"));
                assert_eq!(iface.port, Some(port));
                assert!(
                    iface
                        .stamp_value
                        .meets(rns_core::stamp::StampCost::from_whole(8)),
                    "stamp should meet minimum cost"
                );
                found = true;
                break;
            }
        }
    }

    assert!(
        found,
        "Client should have discovered the transport's backbone interface"
    );

    // Clean up
    client.shutdown();
    transport.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Test that a live discovery announce adds a discovered peer-pool candidate
/// and auto-connects it using the existing backbone_peer_pool_max_connected target.
#[cfg(feature = "iface-backbone")]
#[test]
fn backbone_peer_pool_connects_live_discovered_peer() {
    let _ = env_logger::builder().is_test(true).try_init();
    let port = find_free_port();
    let transport_identity = Identity::new(&mut OsRng);

    let transport = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &transport_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Discoverable TCP Pool Target",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: Some(rns_net::discovery::DiscoveryConfig {
                    publish_ifac: false,
                    encrypt: false,
                    radio: Default::default(),
                    stamp_costs: Default::default(),
                    discovery_name: "PoolTargetLive".into(),
                    announce_interval: 300,
                    stamp_value: rns_core::stamp::StampCost::from_whole(8),
                    reachable_on: Some("127.0.0.1".into()),
                    interface_type: "TCPServerInterface".into(),
                    listen_port: Some(port),
                    location_cmd: None,
                    latitude: None,
                    longitude: None,
                    height: None,
                    operator_lxmf_address: None,
                }),
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: None,
            ratchet_store: None,
            ratchet_expiry: Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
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
            discover_interfaces: false,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start discoverable transport node");

    let (client_tx, client_rx) = mpsc::channel();
    let tmp_dir = tempfile::tempdir().unwrap();
    let cache_dir = tmp_dir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let client = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::new(&mut OsRng)),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPClientInterface".to_string(),
                config_data: Box::new(TcpClientConfig::new(
                    "Discovery Listener TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: Some(cache_dir),
            ratchet_store: None,
            ratchet_expiry: Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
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
            discover_interfaces: true,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            backbone_peer_pool: Some(rns_net::BackbonePeerPoolSettings {
                max_connected: 1,
                failure_threshold: 3,
                failure_window: Duration::from_secs(60),
                cooldown: Duration::from_secs(60),
            }),
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(client_tx)),
    )
    .expect("Failed to start discovery client node");

    wait_for_event(&client_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Client discovery listener InterfaceUp timed out");
    reannounce_discovery_once_connected(
        &transport,
        "Discoverable TCP Pool Target",
        &client,
        "Discovery Listener TCP",
    );

    let remote = format!("127.0.0.1:{port}");
    let member =
        wait_for_backbone_pool_member(&client, "discovered", &remote, Duration::from_secs(30))
            .expect("live discovered peer should enter the Backbone peer pool");
    assert!(member.interface_id.unwrap_or_default() >= 10000);
    assert_eq!(member.priority, 40);
    assert_eq!(member.failure_count, 0);

    client.shutdown();
    transport.shutdown();
}

/// Test that persisted discovery cache entries seed the peer pool on startup
/// without requiring a configured Backbone pool candidate.
#[cfg(feature = "iface-backbone")]
#[test]
fn backbone_peer_pool_seeds_from_cached_discovered_peer() {
    let _ = env_logger::builder().is_test(true).try_init();
    let port = find_free_port();
    let transport = start_transport_node(port);

    let tmp_dir = tempfile::tempdir().unwrap();
    let cache_dir = tmp_dir.path().join("cache");
    let storage_dir = tmp_dir.path().join("storage/discovery/interfaces");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&storage_dir).unwrap();

    let transport_id = [0x42; 16];
    let discovery_hash = rns_core::discovery::compute_discovery_hash(&transport_id, "CachedTarget");
    let now = rns_net::time::now();
    let cached = rns_net::discovery::DiscoveredInterface {
        dst_cost: None,
        pr_cost: None,
        interface_type: "TCPServerInterface".into(),
        impl_name: Some("RNS".into()),
        impl_version: Some("1.6.1".into()),
        transport: true,
        name: "CachedTarget".into(),
        discovered: now,
        last_heard: now,
        heard_count: 1,
        status: rns_net::discovery::DiscoveredStatus::Available,
        stamp: vec![0; rns_core::discovery::STAMP_SIZE],
        stamp_value: rns_core::stamp::StampValue::from_whole(8),
        transport_id,
        network_id: [0x24; 16],
        hops: 1,
        latitude: None,
        longitude: None,
        height: None,
        operator_lxmf_address: None,
        reachable_on: Some("127.0.0.1".into()),
        port: Some(port),
        frequency: None,
        bandwidth: None,
        spreading_factor: None,
        coding_rate: None,
        modulation: None,
        channel: None,
        ifac_netname: None,
        ifac_netkey: None,
        config_entry: None,
        discovery_hash,
    };
    rns_net::discovery::DiscoveredInterfaceStorage::new(storage_dir)
        .store(&cached)
        .unwrap();

    let client = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::new(&mut OsRng)),
            network_identity: None,
            interfaces: Vec::new(),
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: Some(cache_dir),
            ratchet_store: None,
            ratchet_expiry: Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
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
            discover_interfaces: true,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            backbone_peer_pool: Some(rns_net::BackbonePeerPoolSettings {
                max_connected: 1,
                failure_threshold: 3,
                failure_window: Duration::from_secs(60),
                cooldown: Duration::from_secs(60),
            }),
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start cached-discovery pool client");

    let remote = format!("127.0.0.1:{port}");
    let member = wait_for_backbone_pool_member(&client, "discovered", &remote, TIMEOUT)
        .expect("cached discovered peer should seed and connect the Backbone peer pool");
    assert!(
        member.name.starts_with("CachedTarget"),
        "unexpected cached member name: {}",
        member.name
    );
    assert_eq!(member.priority, 40);

    client.shutdown();
    transport.shutdown();
}

/// Test that cached discovered peers participate in initial priority selection
/// before the pool fills configured slots.
#[cfg(feature = "iface-backbone")]
#[test]
fn backbone_peer_pool_cached_discovered_priority_beats_low_configured_peer() {
    let _ = env_logger::builder().is_test(true).try_init();
    let configured_port = find_free_port();
    let discovered_port = find_free_port();
    let configured_transport = start_transport_node(configured_port);
    let discovered_transport = start_transport_node(discovered_port);

    let tmp_dir = tempfile::tempdir().unwrap();
    let storage_dir = tmp_dir.path().join("storage/discovery/interfaces");
    std::fs::create_dir_all(&storage_dir).unwrap();

    let transport_id = [0x51; 16];
    let discovery_hash =
        rns_core::discovery::compute_discovery_hash(&transport_id, "CachedPriorityTarget");
    let now = rns_net::time::now();
    let cached = rns_net::discovery::DiscoveredInterface {
        dst_cost: None,
        pr_cost: None,
        interface_type: "TCPServerInterface".into(),
        impl_name: Some("RNS".into()),
        impl_version: Some("1.6.1".into()),
        transport: true,
        name: "CachedPriorityTarget".into(),
        discovered: now,
        last_heard: now,
        heard_count: 1,
        status: rns_net::discovery::DiscoveredStatus::Available,
        stamp: vec![0; rns_core::discovery::STAMP_SIZE],
        stamp_value: rns_core::stamp::StampValue::from_whole(8),
        transport_id,
        network_id: [0x25; 16],
        hops: 1,
        latitude: None,
        longitude: None,
        height: None,
        operator_lxmf_address: None,
        reachable_on: Some("127.0.0.1".into()),
        port: Some(discovered_port),
        frequency: None,
        bandwidth: None,
        spreading_factor: None,
        coding_rate: None,
        modulation: None,
        channel: None,
        ifac_netname: None,
        ifac_netkey: None,
        config_entry: None,
        discovery_hash,
    };
    rns_net::discovery::DiscoveredInterfaceStorage::new(storage_dir)
        .store(&cached)
        .unwrap();

    fs::write(
        tmp_dir.path().join("config"),
        format!(
            r#"
[reticulum]
share_instance = No
enable_transport = False
discover_interfaces = Yes
required_discovery_value = 8
autoconnect_policy = pool
backbone_peer_pool_max_connected = 1

[interfaces]
  [[Low Configured Backbone]]
    type = BackboneInterface
    enabled = yes
    remote = 127.0.0.1
    target_port = {configured_port}
    priority = 20
"#
        ),
    )
    .unwrap();

    let client = RnsNode::from_config(Some(tmp_dir.path()), Box::new(TransportCallbacks))
        .expect("Failed to start priority pool client from config");
    unenforce(&client);

    let discovered_remote = format!("127.0.0.1:{discovered_port}");
    let member = wait_for_backbone_pool_member(&client, "discovered", &discovered_remote, TIMEOUT)
        .expect("higher-priority cached discovered peer should fill the only pool slot");
    assert_eq!(member.priority, 40);

    let configured_remote = format!("127.0.0.1:{configured_port}");
    let configured = wait_for_backbone_pool_member_state(
        &client,
        "configured",
        &configured_remote,
        &["standby"],
        TIMEOUT,
    )
    .expect("lower-priority configured peer should remain standby");
    assert_eq!(configured.priority, 20);

    client.shutdown();
    configured_transport.shutdown();
    discovered_transport.shutdown();
}

/// Test that a later discovered peer with higher priority does not displace an
/// already active lower-priority configured peer while the target is full.
#[cfg(feature = "iface-backbone")]
#[test]
fn backbone_peer_pool_live_discovered_priority_does_not_preempt_active_configured_peer() {
    let _ = env_logger::builder().is_test(true).try_init();
    let configured_port = find_free_port();
    let discovered_port = find_free_port();
    let configured_transport = start_transport_node(configured_port);
    let transport_identity = Identity::new(&mut OsRng);

    let discovered_transport = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &transport_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Discoverable Priority Target",
                    InterfaceId(1),
                    "127.0.0.1",
                    discovered_port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: Some(rns_net::discovery::DiscoveryConfig {
                    publish_ifac: false,
                    encrypt: false,
                    radio: Default::default(),
                    stamp_costs: Default::default(),
                    discovery_name: "PriorityNoPreempt".into(),
                    announce_interval: 300,
                    stamp_value: rns_core::stamp::StampCost::from_whole(8),
                    reachable_on: Some("127.0.0.1".into()),
                    interface_type: "TCPServerInterface".into(),
                    listen_port: Some(discovered_port),
                    location_cmd: None,
                    latitude: None,
                    longitude: None,
                    height: None,
                    operator_lxmf_address: None,
                }),
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: None,
            ratchet_store: None,
            ratchet_expiry: Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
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
            discover_interfaces: false,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start discoverable priority transport");

    let tmp_dir = tempfile::tempdir().unwrap();
    fs::write(
        tmp_dir.path().join("config"),
        format!(
            r#"
[reticulum]
share_instance = No
enable_transport = False
discover_interfaces = Yes
required_discovery_value = 8
autoconnect_policy = pool
backbone_peer_pool_max_connected = 1

[interfaces]
  [[Low Configured Backbone]]
    type = BackboneInterface
    enabled = yes
    remote = 127.0.0.1
    target_port = {configured_port}
    priority = 20

  [[Discovery Listener]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {discovered_port}
"#
        ),
    )
    .unwrap();

    let client = RnsNode::from_config(Some(tmp_dir.path()), Box::new(TransportCallbacks))
        .expect("Failed to start no-preempt pool client from config");
    unenforce(&client);

    let configured_remote = format!("127.0.0.1:{configured_port}");
    let configured =
        wait_for_backbone_pool_member(&client, "configured", &configured_remote, TIMEOUT)
            .expect("configured peer should fill the only pool slot before live discovery");
    assert_eq!(configured.priority, 20);
    reannounce_discovery_once_connected(
        &discovered_transport,
        "Discoverable Priority Target",
        &client,
        "Discovery Listener",
    );

    let discovered_remote = format!("127.0.0.1:{discovered_port}");
    let discovered = wait_for_backbone_pool_member_state(
        &client,
        "discovered",
        &discovered_remote,
        &["standby"],
        Duration::from_secs(30),
    )
    .expect("higher-priority live discovered peer should be added as standby");
    assert_eq!(discovered.priority, 40);

    let configured_after =
        wait_for_backbone_pool_member(&client, "configured", &configured_remote, TIMEOUT)
            .expect("configured peer should remain active after discovered candidate arrives");
    assert_eq!(configured_after.priority, 20);

    client.shutdown();
    configured_transport.shutdown();
    discovered_transport.shutdown();
}

/// Test that a discovery announce propagates through a relay transport node.
///
/// Topology: Discoverable (TCP server:A) ← Relay (TCP client→A + TCP server:B) ← Client (TCP client→B)
///
/// The relay is a plain transport node (no discovery config). It should forward the
/// discovery announce from Discoverable to Client.
#[test]
fn discovery_announce_through_relay() {
    let _ = env_logger::builder().is_test(true).try_init();
    let port_a = find_free_port();
    let port_b = find_free_port();
    let transport_identity = Identity::new(&mut OsRng);

    // Discoverable node: TCP server with discovery config
    let discoverable = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::from_private_key(
                &transport_identity.get_private_key().unwrap(),
            )),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPServerInterface".to_string(),
                config_data: Box::new(TcpServerConfig::new(
                    "Discoverable TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port_a,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: Some(rns_net::discovery::DiscoveryConfig {
                    publish_ifac: false,
                    encrypt: false,
                    radio: Default::default(),
                    stamp_costs: Default::default(),
                    discovery_name: "RelayedBackbone".into(),
                    announce_interval: 300,
                    stamp_value: rns_core::stamp::StampCost::from_whole(8),
                    reachable_on: Some("10.0.0.1".into()),
                    interface_type: "BackboneInterface".into(),
                    listen_port: Some(port_a),
                    location_cmd: None,
                    latitude: None,
                    longitude: None,
                    height: None,
                    operator_lxmf_address: None,
                }),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start discoverable node");

    // Wait for discoverable to be listening
    std::thread::sleep(Duration::from_millis(500));

    // Relay node: transport, connects to discoverable, serves on port_b
    let relay = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: true,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::new(&mut OsRng)),
            network_identity: None,
            interfaces: vec![
                InterfaceConfig {
                    stamp_costs: Default::default(),
                    announce_limits: Default::default(),
                    name: String::new(),
                    type_name: "TCPClientInterface".to_string(),
                    config_data: Box::new(TcpClientConfig::new(
                        "Relay Upstream",
                        InterfaceId(1),
                        "127.0.0.1",
                        port_a,
                    )),
                    mode: MODE_FULL,
                    gravity: 0,
                    hop_limiter: None,
                    recursive_prs: false,
                    announces_from_internal: true,
                    announces_to_internal: None,
                    ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                    ifac: None,
                    discovery: None,
                },
                InterfaceConfig {
                    stamp_costs: Default::default(),
                    announce_limits: Default::default(),
                    name: String::new(),
                    type_name: "TCPServerInterface".to_string(),
                    config_data: Box::new(TcpServerConfig::new(
                        "Relay Downstream",
                        InterfaceId(2),
                        "127.0.0.1",
                        port_b,
                    )),
                    mode: MODE_FULL,
                    gravity: 0,
                    hop_limiter: None,
                    recursive_prs: false,
                    announces_from_internal: true,
                    announces_to_internal: None,
                    ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                    ifac: None,
                    discovery: None,
                },
            ],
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start relay node");

    // Wait for relay to connect upstream
    std::thread::sleep(Duration::from_millis(500));

    // Client node: connects to relay, discover_interfaces enabled
    let (client_tx, _client_rx) = mpsc::channel();
    let tmp_dir = std::env::temp_dir().join(format!("rns-e2e-relay-{}", std::process::id()));
    let cache_dir = tmp_dir.join("cache");
    let _ = std::fs::create_dir_all(&cache_dir);

    let client = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled: false,
            static_transport_identity: false,
            local_hops_delta: false,
            identity: Some(Identity::new(&mut OsRng)),
            network_identity: None,
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: String::new(),
                type_name: "TCPClientInterface".to_string(),
                config_data: Box::new(TcpClientConfig::new(
                    "Client TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port_b,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: false,
            instance_name: "default".into(),
            shared_instance_port: 37428,
            rpc_port: 0,
            cache_dir: Some(cache_dir.clone()),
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
            discover_interfaces: true,
            discovery: Default::default(),
            shared_instance: Default::default(),
            autoconnect_interface_mode: None,
            autoconnect_interface_gravity: 0,
            autoconnect_announces_to_internal: false,
            autoconnect_unverified_implementations: false,
            discovery_required_value: Some(rns_core::stamp::StampCost::from_whole(8)),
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TestCallbacks::new(client_tx)),
    )
    .expect("Failed to start client node");

    // Wait for the discovery announce to propagate through the relay
    let mut found = false;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(interfaces) = client.query(query::DiscoveredInterfaces {
            only_available: false,
            only_transport: false,
        }) {
            if !interfaces.is_empty() {
                let iface = &interfaces[0];
                assert_eq!(iface.name, "RelayedBackbone");
                assert_eq!(iface.interface_type, "BackboneInterface");
                assert_eq!(iface.reachable_on.as_deref(), Some("10.0.0.1"));
                assert!(iface.hops >= 1, "should have at least 1 hop through relay");
                found = true;
                break;
            }
        }
    }

    assert!(
        found,
        "Client should have discovered the interface through the relay"
    );

    // Clean up
    client.shutdown();
    relay.shutdown();
    discoverable.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// Issue #4: Shared instance client 1-hop transport injection
// ═══════════════════════════════════════════════════════════════════════════════
//
// When a shared instance client sends a SINGLE DATA packet to a destination
// that is 1 hop away (reachable through the daemon's external interface),
// the daemon silently drops the packet because it arrives as HEADER_1 with
// no transport_id.  The daemon's handle_inbound has no forwarding logic for
// this case.
//
// These E2E tests set up a real shared instance daemon with a shared client
// and a remote TCP peer, demonstrating the failure.

/// Start a daemon with share_instance=true, a TCP server for remote peers,
/// and a local server for shared instance clients.
fn start_shared_daemon(tcp_port: u16, shared_port: u16, instance_name: &str) -> RnsNode {
    start_shared_daemon_with_transport(tcp_port, shared_port, instance_name, true)
}

fn start_shared_daemon_with_transport(
    tcp_port: u16,
    shared_port: u16,
    instance_name: &str,
    transport_enabled: bool,
) -> RnsNode {
    let node = RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: unstamped(),
            transport_enabled,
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
                    "Daemon TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    tcp_port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: true,
            instance_name: instance_name.into(),
            shared_instance_port: shared_port,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start shared daemon");

    // Wait for TCP server to be ready
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match std::net::TcpStream::connect(("127.0.0.1", tcp_port)) {
            Ok(stream) => {
                drop(stream);
                break;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!(
                "Daemon TCP listener on {} did not come up: {}",
                tcp_port, err
            ),
        }
    }

    // Wait a bit for the local server to start too
    std::thread::sleep(Duration::from_millis(100));

    node
}

/// Start a shared instance client connecting to the daemon.
fn start_shared_client(
    shared_port: u16,
    instance_name: &str,
    callbacks: Box<dyn Callbacks>,
) -> RnsNode {
    use rns_net::SharedClientConfig;

    let node = RnsNode::connect_shared(
        SharedClientConfig {
            instance_name: instance_name.into(),
            port: shared_port,
            rpc_port: 0,
            use_af_unix: true,
            force_bitrate: None,
        },
        callbacks,
    )
    .expect("Failed to connect shared client");
    // The client accepts the unstamped announces and requests the test
    // nodes send, which its daemon passes on as they are.
    unenforce(&node);
    node
}

/// As `unstamped()` for a node that did not start from a `NodeConfig`:
/// stamps are enforced by default since upstream e2b846b6, and as upstream
/// `[stamps] enforce_stamps = no` cannot turn that off, so the runtime keys
/// do.
/// The announce stamp cost of the managed remote and its client.
const MANAGED_STAMP_COST: u32 = 8;

fn unenforce(node: &RnsNode) {
    set_runtime_bool(node, "global.stamps_enforced", false);
    set_runtime_bool(node, "global.lr_stamps_enforced", false);
}

/// A transport node offering remote management to `allowed_identity`. Its
/// management announces carry a cheap stamp (`MANAGED_STAMP_COST`) that the
/// management client, which enforces stamps by default since upstream
/// e2b846b6, is configured to require: grinding the default 25 in a debug
/// build takes minutes. `cache_dir` keeps its stamps.
fn start_managed_transport_client(
    port: u16,
    identity: &Identity,
    allowed_identity: [u8; 16],
    cache_dir: &std::path::Path,
) -> RnsNode {
    let mut management = rns_net::management::ManagementConfig {
        enable_remote_management: true,
        remote_management_allowed: vec![allowed_identity],
        publish_blackhole: true,
        ..Default::default()
    };
    management.remote_management_allowed = vec![allowed_identity];

    RnsNode::start(
        NodeConfig {
            panic_on_interface_error: false,
            link_proof_verify_threads: Default::default(),
            stamps: rns_net::config::StampsSection {
                stamp_destinations: true,
                destination_value: rns_core::stamp::StampCost::from_whole(MANAGED_STAMP_COST),
                ..unstamped()
            },
            transport_enabled: true,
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
                    "Managed Remote TCP",
                    InterfaceId(1),
                    "127.0.0.1",
                    port,
                )),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::enabled(),
                ifac: None,
                discovery: None,
            }],
            share_instance: false,
            instance_name: "remote-managed".into(),
            shared_instance_port: 0,
            rpc_port: 0,
            cache_dir: Some(cache_dir.to_path_buf()),
            ratchet_store: None,
            ratchet_expiry: std::time::Duration::from_secs(rns_core::constants::RATCHET_EXPIRY),
            management,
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
            known_destinations_ttl: KNOWN_DESTINATIONS_TTL,
            known_destinations_max_entries: 8192,
            announce_table_ttl: Duration::from_secs(rns_core::constants::ANNOUNCE_TABLE_TTL as u64),
            announce_table_max_bytes: rns_core::constants::ANNOUNCE_TABLE_MAX_BYTES,
            driver_event_queue_capacity: rns_net::event::DEFAULT_EVENT_QUEUE_CAPACITY,
            interface_writer_queue_capacity:
                rns_net::interface::DEFAULT_ASYNC_WRITER_QUEUE_CAPACITY,
            announce_rate_defaults: rns_net::AnnounceRateDefaults::default(),
            ingress_control_defaults: rns_core::transport::types::IngressControlConfig::enabled(),
            #[cfg(feature = "iface-backbone")]
            backbone_peer_pool: None,
            announce_sig_cache_enabled: true,
            announce_sig_cache_max_entries: rns_core::constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
            announce_sig_cache_ttl: Duration::from_secs(
                rns_core::constants::ANNOUNCE_SIG_CACHE_TTL as u64,
            ),
            registry: None,
            #[cfg(feature = "hooks")]
            provider_bridge: None,
        },
        Box::new(TransportCallbacks),
    )
    .expect("Failed to start managed remote transport")
}

#[test]
fn test_remote_management_status_query_over_shared_instance() {
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("rm-status-{}-{}", std::process::id(), tcp_port);
    let local_config = std::env::temp_dir().join(format!(
        "rns-remote-management-local-{}-{}",
        std::process::id(),
        tcp_port
    ));
    let identity_dir = local_config.join("identities");
    fs::create_dir_all(&identity_dir).unwrap();

    let management_identity = Identity::new(&mut OsRng);
    let management_identity_path = identity_dir.join("management_identity");
    rns_net::storage::save_identity(&management_identity, &management_identity_path).unwrap();
    fs::write(
        local_config.join("config"),
        format!(
            "[reticulum]\nshare_instance = true\ninstance_name = {}\nshared_instance_port = {}\ninstance_control_port = 0\n\n[stamps]\ndestination_cost = {MANAGED_STAMP_COST}\n",
            instance_name, shared_port
        ),
    )
    .unwrap();

    let _local = start_shared_daemon(tcp_port, shared_port, &instance_name);
    let remote_identity = Identity::new(&mut OsRng);
    let remote_cache = tempfile::tempdir().unwrap();
    let _remote = start_managed_transport_client(
        tcp_port,
        &remote_identity,
        *management_identity.hash(),
        remote_cache.path(),
    );

    let mut client = rns_net::remote_management::RemoteManagementClient::connect(
        Some(local_config.as_path()),
        Some(management_identity_path.as_path()),
        Duration::from_secs(5),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match client.status(*remote_identity.hash(), true) {
            Ok(status) => break status,
            Err(err) if Instant::now() < deadline => {
                eprintln!("remote status retry after: {}", err);
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(err) => panic!("remote status query failed: {}", err),
        }
    };

    assert!(status.link_count.is_some());
    let interfaces = status
        .stats
        .get("interfaces")
        .and_then(|value| value.as_list())
        .expect("remote status should include interfaces");
    assert!(!interfaces.is_empty());
    assert_eq!(
        status
            .stats
            .get("transport_enabled")
            .and_then(|value| value.as_bool()),
        Some(true),
    );
}

/// Wait until `node` has a path to `dest_hash`, requesting it once.
fn request_and_wait_for_path(node: &RnsNode, dest_hash: [u8; 16], timeout: Duration) -> bool {
    let dest_hash = rns_core::types::DestHash(dest_hash);
    node.request_path(&dest_hash).unwrap();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if node.has_path(&dest_hash).unwrap() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A destination a shared instance client registers with its identity and
/// never announces is reachable from beyond the instance: the client
/// announces it to the instance as a path response once registered, so the
/// instance answers a remote path request for it.
fn unannounced_shared_client_destination_answers_remote_path_request(transport_enabled: bool) {
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("unannounced-pr-{}", tcp_port);
    let daemon = start_shared_daemon_with_transport(
        tcp_port,
        shared_port,
        &instance_name,
        transport_enabled,
    );

    let listener_id = Identity::new(&mut OsRng);
    let (listener_tx, listener_rx) = mpsc::channel();
    let listener = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(listener_tx)),
    );
    // Registered as soon as the client is connected, possibly before its
    // interface to the instance is online.
    let listener_dest = Destination::single_in(
        APP_NAME,
        &["unannounced", "pr"],
        IdentityHash(*listener_id.hash()),
    )
    .set_proof_strategy(ProofStrategy::ProveAll);
    listener
        .register_destination_with_proof(
            &listener_dest,
            Some(listener_id.get_private_key().unwrap()),
        )
        .unwrap();

    let remote_id = Identity::new(&mut OsRng);
    let (remote_tx, remote_rx) = mpsc::channel();
    let remote = start_client_node(
        tcp_port,
        &remote_id,
        Box::new(TestCallbacks::new(remote_tx)),
    );
    wait_for_event(&listener_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("listener InterfaceUp timed out");
    wait_for_event(&remote_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("remote InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    assert!(
        request_and_wait_for_path(&remote, listener_dest.hash.0, Duration::from_secs(5)),
        "remote node found no path to the unannounced shared client destination"
    );

    listener.shutdown();
    remote.shutdown();
    daemon.shutdown();
}

#[test]
fn unannounced_shared_client_destination_answers_remote_path_request_with_transport() {
    unannounced_shared_client_destination_answers_remote_path_request(true);
}

#[test]
fn unannounced_shared_client_destination_answers_remote_path_request_without_transport() {
    unannounced_shared_client_destination_answers_remote_path_request(false);
}

/// The neighbouring case: a remote node answers a shared client's path
/// request for its unannounced destination, and the instance relays the
/// path response to the client.
fn remote_path_response_reaches_shared_client(transport_enabled: bool) {
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("remote-pr-{}", tcp_port);
    let daemon = start_shared_daemon_with_transport(
        tcp_port,
        shared_port,
        &instance_name,
        transport_enabled,
    );

    let remote_id = Identity::new(&mut OsRng);
    let (remote_tx, remote_rx) = mpsc::channel();
    let remote = start_client_node(
        tcp_port,
        &remote_id,
        Box::new(TestCallbacks::new(remote_tx)),
    );
    let remote_dest = Destination::single_in(
        APP_NAME,
        &["unannounced", "remote"],
        IdentityHash(*remote_id.hash()),
    )
    .set_proof_strategy(ProofStrategy::ProveAll);
    remote
        .register_destination_with_proof(&remote_dest, Some(remote_id.get_private_key().unwrap()))
        .unwrap();

    let (client_tx, client_rx) = mpsc::channel();
    let client = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(client_tx)),
    );
    wait_for_event(&remote_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("remote InterfaceUp timed out");
    wait_for_event(&client_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("client InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    assert!(
        request_and_wait_for_path(&client, remote_dest.hash.0, Duration::from_secs(5)),
        "shared client found no path to the unannounced remote destination"
    );

    client.shutdown();
    remote.shutdown();
    daemon.shutdown();
}

#[test]
fn remote_path_response_reaches_shared_client_with_transport() {
    remote_path_response_reaches_shared_client(true);
}

#[test]
fn remote_path_response_reaches_shared_client_without_transport() {
    remote_path_response_reaches_shared_client(false);
}

#[test]
fn test_issue4_shared_client_announce_reaches_remote() {
    // Verify that announces from a shared client propagate to remote TCP peers.
    // This is a prerequisite for message delivery and confirms the announce
    // path works even if data delivery is broken.
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("issue4-ann-{}", tcp_port);

    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    // Start a remote TCP peer (Bob)
    let bob_id = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(tcp_port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    let bob_dest =
        Destination::single_in(APP_NAME, &["issue4", "ann"], IdentityHash(*bob_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    // Start a shared client (Alice)
    let alice_id = Identity::new(&mut OsRng);
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    let alice_dest =
        Destination::single_in(APP_NAME, &["issue4", "ann"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    // Wait for interfaces to settle
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    // Alice (shared client) announces
    alice_node
        .announce_queued(&alice_dest, &alice_id, Some(b"issue4"))
        .unwrap();

    // Bob should receive Alice's announce
    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT);
    assert!(
        announced.is_some(),
        "Bob should receive Alice's announce from shared client"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    daemon.shutdown();
}

/// A shared client that registers a destination and announces it at once
/// has its announce rebroadcast: the path response its registration sends
/// the instance follows the announce, as upstream's does a quarter of a
/// second later, instead of going first in the same second and having the
/// instance reject the announce as not newer.
#[test]
fn shared_client_announce_right_after_registration_reaches_remote() {
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("register-ann-{}", tcp_port);
    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    let bob_id = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(tcp_port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    let alice_id = Identity::new(&mut OsRng);
    let alice_dest = Destination::single_in(
        APP_NAME,
        &["register", "announce"],
        IdentityHash(*alice_id.hash()),
    )
    .set_proof_strategy(ProofStrategy::ProveAll);
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();
    alice_node
        .announce_queued(&alice_dest, &alice_id, None)
        .unwrap();

    assert!(
        wait_for_announce(&bob_rx, &alice_dest.hash, Duration::from_secs(5)).is_some(),
        "Bob should receive the announce Alice made right after registering"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    daemon.shutdown();
}

#[test]
fn test_issue4_shared_client_message_to_remote_peer() {
    // This test demonstrates the core bug: a shared instance client sends
    // a SINGLE encrypted message to a remote TCP peer that is 1-hop away.
    // The daemon should forward the message, but currently drops it.
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("issue4-msg-{}", tcp_port);

    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    // Start Bob (remote TCP peer)
    let bob_id = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(tcp_port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    let bob_dest =
        Destination::single_in(APP_NAME, &["issue4", "msg"], IdentityHash(*bob_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    bob_node
        .register_destination_with_proof(&bob_dest, Some(bob_id.get_private_key().unwrap()))
        .unwrap();

    // Start Alice (shared client)
    let alice_id = Identity::new(&mut OsRng);
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    let alice_dest =
        Destination::single_in(APP_NAME, &["issue4", "msg"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    // Wait for interfaces
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    // Bob announces so Alice can discover him
    let bob_announced = announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"bob"), &alice_rx);
    assert!(
        bob_announced.is_some(),
        "Alice should receive Bob's announce"
    );
    let bob_announced = bob_announced.unwrap();

    // Alice sends an encrypted message to Bob
    let dest_to_bob = Destination::single_out(APP_NAME, &["issue4", "msg"], &bob_announced);
    let plaintext = b"Hello from shared client!";
    alice_node
        .send_packet_queued(&dest_to_bob, plaintext)
        .unwrap();

    // Bob should receive the message — but currently doesn't (issue #4)
    let delivery = wait_for_delivery(&bob_rx, Duration::from_secs(5));

    assert!(
        delivery.is_some(),
        "ISSUE #4: Bob did not receive message from shared client — \
         the daemon dropped the 1-hop HEADER_1 packet from the local client interface"
    );

    if let Some((_, raw, _)) = delivery {
        let decrypted = decrypt_delivery(&raw, &bob_id).expect("Decryption failed");
        assert_eq!(decrypted, plaintext);
    }

    alice_node.shutdown();
    bob_node.shutdown();
    daemon.shutdown();
}

#[test]
fn shared_client_encrypts_to_announced_ratchet() {
    // A shared instance client must encrypt to the ratchet a destination
    // announced, as a standalone node does: a receiver that enforces
    // ratchets drops anything encrypted to its identity key alone.
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("shared-ratchet-{}", tcp_port);
    let ratchet_dir = tempfile::tempdir().unwrap();

    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    // Bob: remote TCP peer whose destination announces and enforces ratchets.
    let bob_id = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(tcp_port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));
    let bob_dest = Destination::single_in(
        APP_NAME,
        &["ratchet", "shared"],
        IdentityHash(*bob_id.hash()),
    );
    let bob_ratchets = rns_net::LocalRatchets::persistent(
        &bob_dest,
        Identity::from_private_key(&bob_id.get_private_key().unwrap()),
        ratchet_dir.path().join("bob"),
    )
    .unwrap();
    bob_ratchets.enforce();
    bob_node
        .attach_local_ratchets(bob_ratchets.clone())
        .unwrap();
    bob_node
        .register_destination(bob_dest.hash.0, bob_dest.dest_type.to_wire_constant())
        .unwrap();

    // Alice: shared instance client of the daemon.
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    let bob_announced = announce_with_retry(&bob_node, &bob_dest, &bob_id, Some(b"bob"), &alice_rx)
        .expect("Alice should receive Bob's announce");
    let dest_to_bob = Destination::single_out(APP_NAME, &["ratchet", "shared"], &bob_announced);
    let plaintext = b"ratcheted from a shared client";
    alice_node
        .send_packet_queued(&dest_to_bob, plaintext)
        .unwrap();

    let (_, raw, _) =
        wait_for_delivery(&bob_rx, Duration::from_secs(5)).expect("Bob received nothing");
    let packet = rns_core::packet::RawPacket::unpack(&raw).unwrap();
    assert!(
        bob_id.decrypt(packet.data()).is_err(),
        "the shared client encrypted to Bob's identity key, not his ratchet"
    );
    assert_eq!(
        bob_ratchets.decrypt(packet.data()).unwrap().plaintext,
        plaintext
    );

    alice_node.shutdown();
    bob_node.shutdown();
    daemon.shutdown();
}

#[test]
fn test_issue4_remote_peer_message_to_shared_client() {
    // Reverse direction: remote TCP peer sends a message to the shared client.
    // The daemon has the shared client's destination registered and should
    // deliver it locally.  This direction may or may not work depending on
    // whether the daemon registers the shared client's destinations.
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("issue4-rev-{}", tcp_port);

    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    // Start Bob (remote TCP peer)
    let bob_id = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob_node = start_client_node(tcp_port, &bob_id, Box::new(TestCallbacks::new(bob_tx)));

    // Start Alice (shared client)
    let alice_id = Identity::new(&mut OsRng);
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice_node = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    let alice_dest =
        Destination::single_in(APP_NAME, &["issue4", "rev"], IdentityHash(*alice_id.hash()))
            .set_proof_strategy(ProofStrategy::ProveAll);
    alice_node
        .register_destination_with_proof(&alice_dest, Some(alice_id.get_private_key().unwrap()))
        .unwrap();

    // Wait for interfaces
    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    // Alice announces so Bob can discover her
    let alice_announced =
        announce_with_retry(&alice_node, &alice_dest, &alice_id, Some(b"alice"), &bob_rx);
    assert!(
        alice_announced.is_some(),
        "Bob should receive Alice's announce from shared client"
    );
    let alice_announced = alice_announced.unwrap();

    // Bob sends an encrypted message to Alice
    let dest_to_alice = Destination::single_out(APP_NAME, &["issue4", "rev"], &alice_announced);
    let plaintext = b"Hello shared client from remote!";
    bob_node
        .send_packet_queued(&dest_to_alice, plaintext)
        .unwrap();

    // Alice should receive the message
    let delivery = wait_for_delivery(&alice_rx, Duration::from_secs(5));

    assert!(
        delivery.is_some(),
        "ISSUE #4 (reverse): Alice (shared client) did not receive message from Bob — \
         the daemon may not forward external packets to local clients for 1-hop destinations"
    );

    if let Some((_, raw, _)) = delivery {
        let decrypted = decrypt_delivery(&raw, &alice_id).expect("Decryption failed");
        assert_eq!(decrypted, plaintext);
    }

    alice_node.shutdown();
    bob_node.shutdown();
    daemon.shutdown();
}

#[test]
fn issue106_shared_clients_keep_link_alive_and_preserve_burst_data() {
    let transport_port = find_free_port();
    let shared_port_a = find_free_port();
    let shared_port_b = find_free_port();
    let instance_a = format!("issue106-a-{}", transport_port);
    let instance_b = format!("issue106-b-{}", transport_port);
    let config_a = tempfile::tempdir().unwrap();
    let config_b = tempfile::tempdir().unwrap();

    fs::write(
        config_a.path().join("config"),
        format!(
            "[reticulum]\nenable_transport = Yes\nshare_instance = Yes\ninstance_name = {instance_a}\nshared_instance_port = {shared_port_a}\ninstance_control_port = 0\npanic_on_interface_error = No\ndiscover_interfaces = No\n\n[interfaces]\n  [[issue106 server]]\n    type = TCPServerInterface\n    enabled = Yes\n    listen_ip = 127.0.0.1\n    listen_port = {transport_port}\n"
        ),
    )
    .unwrap();
    fs::write(
        config_b.path().join("config"),
        format!(
            "[reticulum]\nenable_transport = Yes\nshare_instance = Yes\ninstance_name = {instance_b}\nshared_instance_port = {shared_port_b}\ninstance_control_port = 0\npanic_on_interface_error = No\ndiscover_interfaces = No\n\n[interfaces]\n  [[issue106 client]]\n    type = TCPClientInterface\n    enabled = Yes\n    target_host = 127.0.0.1\n    target_port = {transport_port}\n"
        ),
    )
    .unwrap();

    let daemon_a = RnsNode::from_config(Some(config_a.path()), Box::new(TransportCallbacks))
        .expect("issue106 daemon A should start");
    unenforce(&daemon_a);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match std::net::TcpStream::connect(("127.0.0.1", transport_port)) {
            Ok(stream) => {
                drop(stream);
                break;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(error) => panic!("issue106 transport listener did not start: {error}"),
        }
    }
    let daemon_b = RnsNode::from_config(Some(config_b.path()), Box::new(TransportCallbacks))
        .expect("issue106 daemon B should start");
    unenforce(&daemon_b);
    std::thread::sleep(SETTLE);

    let (alice_tx, alice_rx) = mpsc::channel();
    let alice = start_shared_client(
        shared_port_a,
        &instance_a,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob = start_shared_client(
        shared_port_b,
        &instance_b,
        Box::new(TestCallbacks::new(bob_tx)),
    );
    wait_for_event(&alice_rx, TIMEOUT, |event| {
        matches!(event, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice shared client did not connect");
    wait_for_event(&bob_rx, TIMEOUT, |event| {
        matches!(event, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob shared client did not connect");

    let bob_identity = Identity::new(&mut OsRng);
    let bob_destination = Destination::single_in(
        APP_NAME,
        &["issue106", "burst"],
        IdentityHash(*bob_identity.hash()),
    );
    let bob_private = bob_identity.get_private_key().unwrap();
    let bob_public = bob_identity.get_public_key().unwrap();
    let mut bob_sig_private = [0u8; 32];
    let mut bob_sig_public = [0u8; 32];
    bob_sig_private.copy_from_slice(&bob_private[32..64]);
    bob_sig_public.copy_from_slice(&bob_public[32..64]);
    bob.register_destination(
        bob_destination.hash.0,
        bob_destination.dest_type.to_wire_constant(),
    )
    .unwrap();
    bob.register_link_destination(bob_destination.hash.0, bob_sig_private, bob_sig_public, 0)
        .unwrap();

    let announced = announce_with_retry(
        &bob,
        &bob_destination,
        &bob_identity,
        Some(b"issue106"),
        &alice_rx,
    )
    .expect("Alice should receive Bob's shared-client announce across both daemons");
    let link_id = alice
        .create_link(bob_destination.hash.0, bob_sig_public)
        .unwrap();
    let (alice_link, _, alice_initiator) = wait_for_link_established(&alice_rx, TIMEOUT)
        .expect("Alice should establish the shared-client link");
    let (bob_link, _, bob_initiator) = wait_for_link_established(&bob_rx, TIMEOUT)
        .expect("Bob should accept the shared-client link");
    assert_eq!(alice_link, link_id);
    assert_eq!(bob_link, link_id);
    assert!(alice_initiator);
    assert!(!bob_initiator);
    assert_eq!(announced.dest_hash, bob_destination.hash);

    // rns-proxy reads 4096-byte TCP blocks, adds a seven-byte mux header and
    // immediately splits the resulting 4103-byte frames into LINK_MDU chunks.
    // Queue enough consecutive frames to exercise the same sustained burst.
    let expected: Vec<u8> = (0..(4103 * 64)).map(|index| (index % 251) as u8).collect();
    for (index, chunk) in expected.chunks(rns_core::constants::LINK_MDU).enumerate() {
        // Both confirmed-send APIs must work on the initial shared-client
        // connection, not only after reconnect installs a new async writer.
        if index % 2 == 0 {
            futures::executor::block_on(alice.send_on_link(link_id, chunk.to_vec(), 0)).unwrap();
        } else {
            alice
                .try_send_on_link(link_id, chunk.to_vec(), 0)
                .unwrap()
                .wait()
                .unwrap();
        }
    }
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let (received_link, context, data) = wait_for_link_data(&bob_rx, TIMEOUT)
            .expect("Bob should receive every ordered Link packet in the burst");
        assert_eq!(received_link, link_id);
        assert_eq!(context, 0);
        received.extend_from_slice(&data);
    }
    assert_eq!(received, expected);

    // Released rns-net 0.5.10 and 0.6.0 made both endpoints originate the
    // same empty keepalive packet. The identical packet hashes were then
    // suppressed by the transports and this link timed out after roughly
    // twelve seconds. Stay idle beyond that boundary, then prove the current
    // directional 0xff/0xfe keepalive exchange kept both endpoints alive.
    std::thread::sleep(Duration::from_secs(15));
    let after_keepalive = b"issue106 link survived idle keepalive".to_vec();
    futures::executor::block_on(bob.send_on_link(link_id, after_keepalive.clone(), 0))
        .expect("Bob should still have an active link after the keepalive window");
    let (received_link, context, received_data) = wait_for_link_data(&alice_rx, TIMEOUT)
        .expect("Alice should receive Link data after the keepalive window");
    assert_eq!(received_link, link_id);
    assert_eq!(context, 0);
    assert_eq!(received_data, after_keepalive);

    alice.shutdown();
    bob.shutdown();
    daemon_b.shutdown();
    daemon_a.shutdown();
}

// A real process exit closes server reader sockets as well as its driver.
// In-process RnsNode::shutdown only promises to join the driver thread.
struct RatchetTestDaemon(std::process::Child);
impl RatchetTestDaemon {
    fn start(tcp_port: u16, shared_port: u16, instance: &str) -> Self {
        use std::io::BufRead;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local_ratchet_daemon_process", "--nocapture"])
            .env(
                "RNS_RATCHET_TEST_DAEMON",
                format!("{tcp_port},{shared_port},{instance}"),
            )
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let daemon = Self(child);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if line == "RATCHET_DAEMON_READY" {
                    let _ = tx.send(());
                }
            }
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("ratchet test daemon startup");
        daemon
    }
    fn shutdown(self) {
        drop(self);
    }
}
impl Drop for RatchetTestDaemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn local_ratchet_daemon_process() {
    let Ok(settings) = std::env::var("RNS_RATCHET_TEST_DAEMON") else {
        return;
    };
    let parts: Vec<_> = settings.split(',').collect();
    let _daemon = start_shared_daemon(
        parts[0].parse().unwrap(),
        parts[1].parse().unwrap(),
        parts[2],
    );
    println!("RATCHET_DAEMON_READY");
    loop {
        std::thread::park();
    }
}

#[test]
fn local_ratchets_survive_shared_daemon_restart() {
    let directory = tempfile::tempdir().unwrap();
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("ratchet-restart-{tcp_port}");
    let mut daemon = RatchetTestDaemon::start(tcp_port, shared_port, &instance_name);
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(alice_tx)),
    );
    let identity = Identity::new(&mut OsRng);
    let destination = Destination::single_in(
        APP_NAME,
        &["ratchet", "restart"],
        IdentityHash(*identity.hash()),
    );
    let owner = rns_net::LocalRatchets::persistent(
        &destination,
        Identity::from_private_key(&identity.get_private_key().unwrap()),
        directory.path().join("private"),
    )
    .unwrap();
    owner.set_interval(1).unwrap();
    // Retire the old key on reconnect, so using a stale remote cache cannot
    // accidentally make post-restart delivery pass.
    owner.set_retained(1).unwrap();
    owner.enforce();
    alice.attach_local_ratchets(owner.clone()).unwrap();
    alice
        .register_destination(destination.hash.0, destination.dest_type.to_wire_constant())
        .unwrap();
    let remote_ratchets = Arc::new(rns_net::storage::FsRatchetStore::new(
        directory.path().join("remote"),
    ));
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob = RnsNode::start(
        NodeConfig {
            interfaces: vec![InterfaceConfig {
                stamp_costs: Default::default(),
                announce_limits: Default::default(),
                name: "ratchet-remote".into(),
                type_name: "TCPClientInterface".into(),
                config_data: Box::new({
                    let mut config =
                        TcpClientConfig::new("", InterfaceId(0), "127.0.0.1", tcp_port);
                    config.reconnect_wait = Duration::from_millis(100);
                    config.max_reconnect_tries = None;
                    config
                }),
                mode: MODE_FULL,
                gravity: 0,
                hop_limiter: None,
                recursive_prs: false,
                announces_from_internal: true,
                announces_to_internal: None,
                ingress_control: rns_core::transport::types::IngressControlConfig::disabled(),
                ifac: None,
                discovery: None,
            }],
            ratchet_store: Some(remote_ratchets.clone()),
            stamps: unstamped(),
            ..Default::default()
        },
        Box::new(TestCallbacks::new(bob_tx)),
    )
    .unwrap();
    for rx in [&alice_rx, &bob_rx] {
        wait_for_event(rx, TIMEOUT, |event| {
            matches!(event, TestEvent::InterfaceUp(_)).then_some(())
        })
        .unwrap();
    }
    let announced = announce_with_retry(
        &alice,
        &destination,
        &identity,
        Some(b"ratchet-reconnect"),
        &bob_rx,
    )
    .unwrap();
    let first = owner.current_public().unwrap();
    for phase in 0..2 {
        let out = Destination::single_out(APP_NAME, &["ratchet", "restart"], &announced);
        let payload = format!("ratcheted shared-client phase {phase}");
        futures::executor::block_on(bob.send_packet(&out, payload.as_bytes())).unwrap();
        let (_, raw, _) = wait_for_delivery(&alice_rx, TIMEOUT).unwrap();
        let packet = rns_core::packet::RawPacket::unpack(&raw).unwrap();
        assert!(identity.decrypt(packet.data()).is_err());
        assert_eq!(
            owner.decrypt(packet.data()).unwrap().plaintext,
            payload.as_bytes()
        );
        if phase == 0 {
            daemon.shutdown();
            wait_for_event(&alice_rx, TIMEOUT, |event| {
                matches!(event, TestEvent::InterfaceDown(_)).then_some(())
            })
            .unwrap();
            wait_for_event(&bob_rx, TIMEOUT, |event| {
                matches!(event, TestEvent::InterfaceDown(_)).then_some(())
            })
            .unwrap();
            daemon = RatchetTestDaemon::start(tcp_port, shared_port, &instance_name);
            // The application does not reannounce: shared-client replay must
            // include a newly committed ratchet after the minimum interval.
            wait_for_event(&bob_rx, Duration::from_secs(20), |event| {
                matches!(event, TestEvent::InterfaceUp(_)).then_some(())
            })
            .unwrap();
            wait_for_event(&alice_rx, Duration::from_secs(20), |event| {
                matches!(event, TestEvent::InterfaceUp(_)).then_some(())
            })
            .unwrap();
            // Reconnect replay is a PATH_RESPONSE that restores the daemon's
            // cache; it is intentionally not flooded to every remote peer.
            let mut refreshed = None;
            for _ in 0..5 {
                bob.request_path(&destination.hash).unwrap();
                refreshed = wait_for_announce(&bob_rx, &destination.hash, Duration::from_secs(2));
                if refreshed.is_some() {
                    break;
                }
            }
            assert!(
                refreshed.is_some(),
                "daemon must answer from ratcheted replay"
            );
            // Bob's path request also reaches Alice (the daemon forwards
            // PLAIN broadcasts to local clients), and Alice answers it for
            // her local destination as Python does. That announce may rotate
            // the ratchet again and, with one retained key, retire the one
            // the daemon's cached replay carried. Wait until Bob holds
            // Alice's current ratchet before sending.
            let deadline = Instant::now() + TIMEOUT;
            loop {
                use rns_net::storage::RatchetStore;
                let held = remote_ratchets
                    .current(
                        &destination.hash.0,
                        rns_net::time::now(),
                        rns_core::constants::RATCHET_EXPIRY as f64,
                    )
                    .unwrap()
                    .map(|entry| entry.ratchet);
                if held.is_some() && held == owner.current_public() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "Bob never learned Alice's current ratchet"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_ne!(owner.current_public().unwrap(), first);
        }
    }
    alice.shutdown();
    bob.shutdown();
    daemon.shutdown();
}

#[test]
fn test_buffered_resource_preparation_burst_preserves_payloads_and_proofs() {
    let (transport, alice, alice_rx, bob, bob_rx, _, _, _, _, link_id) = setup_link();
    let payloads: Vec<Vec<u8>> = (0u64..12)
        .map(|id| {
            (0u64..1024)
                .flat_map(|counter| {
                    let mut input = [0; 16];
                    input[..8].copy_from_slice(&id.to_le_bytes());
                    input[8..].copy_from_slice(&counter.to_le_bytes());
                    rns_crypto::sha256::sha256(&input)
                })
                .collect()
        })
        .collect();
    for (id, data) in payloads.iter().enumerate() {
        alice
            .send_resource(
                link_id,
                data.clone(),
                Some((id as u64).to_le_bytes().to_vec()),
            )
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = std::collections::HashSet::new();
    while seen.len() < payloads.len() {
        let event = bob_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("burst receive timed out");
        match event {
            TestEvent::ResourceReceived { data, metadata, .. } => {
                let id = u64::from_le_bytes(metadata.unwrap().try_into().unwrap()) as usize;
                assert_eq!(data, payloads[id]);
                assert!(seen.insert(id), "duplicate Resource delivery");
            }
            TestEvent::ResourceFailed { error, .. } => panic!("Resource failed: {error}"),
            _ => {}
        }
    }
    let mut proofs = 0;
    while proofs < payloads.len() {
        match alice_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("burst proofs timed out")
        {
            TestEvent::ResourceCompleted { .. } => proofs += 1,
            TestEvent::ResourceFailed { error, .. } => panic!("Resource failed: {error}"),
            _ => {}
        }
    }
    alice.shutdown();
    bob.shutdown();
    transport.shutdown();
}

#[test]
fn test_buffered_compressed_resource_burst_preserves_payloads_and_proofs() {
    let (transport, alice, alice_rx, bob, bob_rx, _, _, _, _, link_id) = setup_link();
    let payloads: Vec<Vec<u8>> = (0u64..12)
        .map(|id| {
            (0u64..128)
                .flat_map(|counter| {
                    let mut input = [0; 16];
                    input[..8].copy_from_slice(&id.to_le_bytes());
                    input[8..].copy_from_slice(&counter.to_le_bytes());
                    rns_crypto::sha256::sha256(&input)
                })
                .cycle()
                .take(32768)
                .collect()
        })
        .collect();
    for (id, data) in payloads.iter().enumerate() {
        alice
            .send_resource(
                link_id,
                data.clone(),
                Some((id as u64).to_le_bytes().to_vec()),
            )
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = std::collections::HashSet::new();
    while seen.len() < payloads.len() {
        let event = bob_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("burst receive timed out");
        match event {
            TestEvent::ResourceReceived { data, metadata, .. } => {
                let id = u64::from_le_bytes(metadata.unwrap().try_into().unwrap()) as usize;
                assert_eq!(data, payloads[id]);
                assert!(seen.insert(id), "duplicate Resource delivery");
            }
            TestEvent::ResourceFailed { error, .. } => panic!("Resource failed: {error}"),
            _ => {}
        }
    }
    let mut proofs = 0;
    while proofs < payloads.len() {
        match alice_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("burst proofs timed out")
        {
            TestEvent::ResourceCompleted { .. } => proofs += 1,
            TestEvent::ResourceFailed { error, .. } => panic!("Resource failed: {error}"),
            _ => {}
        }
    }
    alice.shutdown();
    bob.shutdown();
    transport.shutdown();
}

/// Transport.py:3450-3457: a node answers a path request for a destination it
/// hosts itself with a PATH_RESPONSE announce on the requesting interface.
#[test]
fn test_path_request_answered_for_destination_hosted_on_transport_node() {
    let port = find_free_port();
    let transport = start_transport_node(port);

    // Host an in-process destination on the transport node and announce it
    // before any peer is connected, so the only way a peer can learn the
    // path is by asking for it.
    let host_identity = Identity::new(&mut OsRng);
    let host_dest = Destination::single_in(
        APP_NAME,
        &["path", "response"],
        IdentityHash(*host_identity.hash()),
    );
    transport
        .register_destination_with_proof(&host_dest, None)
        .unwrap();
    transport
        .announce_queued(&host_dest, &host_identity, Some(b"hosted"))
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);
    assert_eq!(bob.hops_to(&host_dest.hash).unwrap(), None);

    let mut hops = None;
    for _ in 0..5 {
        bob.request_path(&host_dest.hash).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            hops = bob.hops_to(&host_dest.hash).unwrap();
            if hops.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if hops.is_some() {
            break;
        }
    }
    assert_eq!(
        hops,
        Some(1),
        "Bob must learn a 1-hop path from the response"
    );
    let announced = wait_for_announce(&bob_rx, &host_dest.hash, TIMEOUT)
        .expect("Bob did not see the path-response announce");
    assert_eq!(announced.app_data.as_deref(), Some(b"hosted".as_slice()));

    bob.shutdown();
    transport.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════════════
// Stamps: the asynchronous stamper queue end to end
// ═══════════════════════════════════════════════════════════════════════════════
//
// Upstream 1.6.0 stamps announces (`STAMP_DESTINATIONS`) and path requests
// (`STAMP_PRS`) on a background stamper thread, by default since 51fa8413.
// Here they are also switched on explicitly through the `global.stamp_*`
// runtime config keys so the full path is exercised: the API returns at once, the
// worker grinds at the protocol cost, the peer validates and records the
// stamp, and a shared instance stamps requests on behalf of unstamped local
// clients.

/// Grinding a 23-bit destination stamp in a debug build can take a while on
/// a small CI runner.
const STAMP_TIMEOUT: Duration = Duration::from_secs(120);

fn set_runtime_bool(node: &RnsNode, key: &str, value: bool) {
    match node.query(query::SetRuntimeConfig {
        key: key.into(),
        value: RuntimeConfigValue::Bool(value),
    }) {
        Ok(Ok(_)) => {}
        other => panic!("setting {key} to {value} failed: {other:?}"),
    }
    assert_eq!(
        runtime_config_value(node, key),
        RuntimeConfigValue::Bool(value)
    );
}

/// `(path requests received, of which stamped)` summed over the node's
/// interfaces.
fn path_request_counts(node: &RnsNode) -> (u64, u64) {
    match node.query(query::InterfaceStats) {
        Ok(stats) => stats
            .interfaces
            .iter()
            .fold((0, 0), |(received, stamped), iface| {
                (
                    received + iface.traffic.prxc,
                    stamped + iface.stamped_path_requests,
                )
            }),
        other => panic!("unexpected interface stats response: {other:?}"),
    }
}

/// Stamped path requests accepted on any of the node's interfaces.
fn stamped_path_requests(node: &RnsNode) -> u64 {
    path_request_counts(node).1
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// An announce carries its emission time in whole seconds, and a transport
/// that already holds a path to the destination only re-adds, and so only
/// re-forwards, an announce emitted strictly later than the recorded one
/// (Transport.py: `announce_emitted > path_timebase`). A test that announces
/// the same destination again waits for the clock to move on, or the second
/// announce is a same-second duplicate that never reaches the peers.
fn wait_for_next_announce_second() {
    let secs = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let start = secs();
    while secs() == start {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn test_stamped_announce_is_ground_by_the_stamper_and_recorded_by_peers() {
    let state_dir = tempfile::tempdir().unwrap();
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_dest = Destination::single_in(
        APP_NAME,
        &["stamp", "announce"],
        IdentityHash(*alice_identity.hash()),
    );
    let (alice_tx, alice_rx) = mpsc::channel();
    let alice = start_client_node_with_options(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
        rns_core::constants::HASHLIST_MAXSIZE,
        Some(state_dir.path().join("cache")),
        false,
    );
    alice
        .register_destination_with_proof(
            &alice_dest,
            Some(alice_identity.get_private_key().unwrap()),
        )
        .unwrap();

    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));

    wait_for_event(&alice_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Alice InterfaceUp timed out");
    wait_for_event(&bob_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("Bob InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    // The upstream default is off and reads back as such.
    assert_eq!(
        runtime_config_value(&alice, "global.stamp_destinations"),
        RuntimeConfigValue::Bool(false)
    );
    set_runtime_bool(&alice, "global.stamp_destinations", true);

    // Destination.announce with STAMP_DESTINATIONS and no persisted stamp:
    // the call returns at once and the worker grinds, persists and emits.
    let started = Instant::now();
    alice
        .announce_queued(&alice_dest, &alice_identity, Some(b"stamped"))
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the announce API must not grind the stamp on the caller's thread"
    );

    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, STAMP_TIMEOUT)
        .expect("Bob never received Alice's stamped announce");
    // A valid stamp extension is stripped from the app data on receipt and
    // recorded separately, as upstream Identity.validate_announce does.
    assert_eq!(announced.app_data.as_deref(), Some(b"stamped".as_slice()));
    for (name, node) in [("Bob", &bob), ("the transport", &transport)] {
        let recorded = node
            .recall_destination_stamp(&alice_dest.hash)
            .unwrap()
            .unwrap_or_else(|| panic!("{name} did not record Alice's announce"));
        assert!(
            recorded
                .stamp_value
                .meets(rns_core::constants::DESTINATION_STAMP_COST),
            "{name} recorded stamp value {} below the destination cost",
            recorded.stamp_value
        );
        assert_eq!(
            recorded.lr_cost,
            Some(rns_core::constants::LINK_REQUEST_STAMP_COST),
            "{name} must record the announced link request cost"
        );
    }

    // The stamp was persisted where a restarted node reloads it.
    let hex_hash: String = alice_dest
        .hash
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stamp_file = state_dir
        .path()
        .join("storage")
        .join("stamps")
        .join(format!("{hex_hash}.dstamp"));
    assert!(stamp_file.exists(), "missing {}", stamp_file.display());

    // Later announces reuse the persisted stamp synchronously, including the
    // confirmed-transmission API.
    wait_for_next_announce_second();
    let before = Instant::now();
    futures::executor::block_on(alice.announce(&alice_dest, &alice_identity, Some(b"again")))
        .expect("synchronous stamped announce");
    assert!(before.elapsed() < Duration::from_secs(5));
    let again = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob never received the second announce");
    assert_eq!(again.app_data.as_deref(), Some(b"again".as_slice()));
    assert_eq!(alice.stamper().unwrap().queued(), 0);

    // Switching the flag off restores unstamped announces.
    set_runtime_bool(&alice, "global.stamp_destinations", false);
    wait_for_next_announce_second();
    alice
        .announce_queued(&alice_dest, &alice_identity, Some(b"plain"))
        .unwrap();
    let plain = wait_for_announce(&bob_rx, &alice_dest.hash, TIMEOUT)
        .expect("Bob never received the unstamped announce");
    assert_eq!(plain.app_data.as_deref(), Some(b"plain".as_slice()));
    let recorded = bob
        .recall_destination_stamp(&alice_dest.hash)
        .unwrap()
        .unwrap();
    assert_eq!(
        recorded.stamp_value,
        rns_core::stamp::StampValue::ZERO,
        "an unstamped announce records no stamp"
    );
    assert_eq!(recorded.lr_cost, None);

    alice.shutdown();
    bob.shutdown();
    transport.shutdown();
}

/// `Destination.set_link_cost` end to end: the cost rides the stamped
/// announce, the initiator grinds its link request to it, and a responder
/// with `LR_STAMPS_ENFORCED` drops requests below its configured cost.
#[test]
fn test_stamped_link_cost_is_announced_ground_and_enforced() {
    // Fractional since upstream 796ef2d4, and on the 1/256 grid.
    const LINK_COST: f64 = 8.5;
    let state_dir = tempfile::tempdir().unwrap();
    let port = find_free_port();
    let transport = start_transport_node(port);

    let alice_identity = Identity::new(&mut OsRng);
    let alice_dest = Destination::single_in(
        APP_NAME,
        &["stamp", "linkcost"],
        IdentityHash(*alice_identity.hash()),
    );
    let (alice_tx, alice_rx) = mpsc::channel();
    // Stamped announces need a stamp store, so Alice gets a storage dir.
    let alice = start_client_node_with_options(
        port,
        &alice_identity,
        Box::new(TestCallbacks::new(alice_tx)),
        rns_core::constants::HASHLIST_MAXSIZE,
        Some(state_dir.path().join("cache")),
        false,
    );
    let bob_identity = Identity::new(&mut OsRng);
    let (bob_tx, bob_rx) = mpsc::channel();
    let bob = start_client_node(port, &bob_identity, Box::new(TestCallbacks::new(bob_tx)));
    for (name, rx) in [("Alice", &alice_rx), ("Bob", &bob_rx)] {
        wait_for_event(rx, TIMEOUT, |e| {
            matches!(e, TestEvent::InterfaceUp(_)).then_some(())
        })
        .unwrap_or_else(|| panic!("{name} InterfaceUp timed out"));
    }
    std::thread::sleep(SETTLE);

    alice
        .register_destination_with_proof(
            &alice_dest,
            Some(alice_identity.get_private_key().unwrap()),
        )
        .unwrap();
    let (alice_sig_prv, alice_sig_pub) = extract_sig_keys(&alice_identity);
    alice
        .register_link_destination(alice_dest.hash.0, alice_sig_prv, alice_sig_pub, 0)
        .unwrap();

    // Destination.set_link_cost clamps to LINK_COST_CAP; get_link_cost falls
    // back to LR_COST until a cost is set.
    assert_eq!(
        alice.link_cost(&alice_dest.hash.0),
        rns_core::constants::LINK_REQUEST_STAMP_COST.as_f64()
    );
    assert_eq!(
        alice.set_link_cost(alice_dest.hash.0, 1000.0),
        f64::from(rns_core::constants::LINK_COST_CAP)
    );
    assert_eq!(alice.set_link_cost(alice_dest.hash.0, LINK_COST), LINK_COST);
    assert_eq!(alice.link_cost(&alice_dest.hash.0), LINK_COST);

    set_runtime_bool(&alice, "global.stamp_destinations", true);
    alice
        .announce_queued(&alice_dest, &alice_identity, Some(b"linkcost"))
        .unwrap();
    let announced = wait_for_announce(&bob_rx, &alice_dest.hash, STAMP_TIMEOUT)
        .expect("Bob never received Alice's stamped announce");
    assert_eq!(announced.app_data.as_deref(), Some(b"linkcost".as_slice()));
    let recorded = bob
        .recall_destination_stamp(&alice_dest.hash)
        .unwrap()
        .expect("Bob did not record Alice's announce");
    assert_eq!(
        recorded.lr_cost,
        Some(rns_core::stamp::StampCost::from_f64(LINK_COST)),
        "the announce must carry the per-destination link cost"
    );

    // Enforcement is off by default, as upstream.
    assert_eq!(
        runtime_config_value(&alice, "global.lr_stamps_enforced"),
        RuntimeConfigValue::Bool(false)
    );
    set_runtime_bool(&alice, "global.lr_stamps_enforced", true);
    assert!(alice.link_request_stamps_enforced());

    // Link request stamping is on by default (Transport.STAMP_LRS, a8cc6cb2):
    // Bob grinds to the announced cost, which meets Alice's requirement.
    let link_id = bob.create_link(alice_dest.hash.0, alice_sig_pub).unwrap();
    let (bob_link, _, bob_is_initiator) =
        wait_for_link_established(&bob_rx, TIMEOUT).expect("stamped link not established");
    assert_eq!(bob_link, link_id);
    assert!(bob_is_initiator);
    let (alice_link, _, _) =
        wait_for_link_established(&alice_rx, TIMEOUT).expect("Alice did not accept the link");
    assert_eq!(alice_link, link_id);

    // Alice raises her cost to the cap without re-announcing: Bob still
    // grinds to 8.5, and Alice drops the request without a proof.
    alice.set_link_cost(alice_dest.hash.0, 1000.0);
    let rejected = bob.create_link(alice_dest.hash.0, alice_sig_pub).unwrap();
    let (closed, _) = wait_for_link_closed(&bob_rx, Duration::from_secs(60))
        .expect("the unproven link request never timed out");
    assert_eq!(closed, rejected);
    assert!(
        !alice_rx.try_iter().any(|event| matches!(
            event,
            TestEvent::LinkEstablished { link_id, .. } if link_id == rejected
        )),
        "Alice must not accept a request below her link cost"
    );

    // With enforcement off again the same cost no longer gates links.
    set_runtime_bool(&alice, "global.lr_stamps_enforced", false);
    let accepted = bob.create_link(alice_dest.hash.0, alice_sig_pub).unwrap();
    let (bob_link, _, _) = wait_for_link_established(&bob_rx, TIMEOUT)
        .expect("link not established with enforcement off");
    assert_eq!(bob_link, accepted);

    alice.shutdown();
    bob.shutdown();
    transport.shutdown();
}

#[test]
fn test_stamped_path_request_is_counted_by_the_transport_and_answered() {
    let (
        transport,
        alice,
        alice_rx,
        bob,
        _bob_rx,
        _alice_id,
        _bob_id,
        _alice_dest,
        bob_dest,
        _alice_ann,
        _bob_ann,
    ) = setup_two_peers_announced();

    // Control: with the upstream default an own path request is unstamped.
    // The transport answers it from its path table with Bob's cached
    // announce, which Alice already holds, so the counters are the
    // observable here.
    assert_eq!(
        runtime_config_value(&alice, "global.stamp_path_requests"),
        RuntimeConfigValue::Bool(false)
    );
    assert_eq!(path_request_counts(&transport), (0, 0));
    alice.request_path(&bob_dest.hash).unwrap();
    assert!(
        wait_until(TIMEOUT, || path_request_counts(&transport).0 >= 1),
        "transport never received the unstamped path request"
    );
    assert_eq!(path_request_counts(&transport), (1, 0));

    // With STAMP_PRS the request waits for the stamper worker, then goes out
    // with a stamp the transport validates and counts. Upstream cancels the
    // emission when grinding exceeds PR_STAMP_TIMEOUT (15 s); that path has
    // its own unit test, and a loaded CI host must not trip it here.
    alice
        .stamper()
        .expect("node runs a stamper")
        .set_path_request_timeout(STAMP_TIMEOUT);
    set_runtime_bool(&alice, "global.stamp_path_requests", true);
    let started = Instant::now();
    alice.request_path(&bob_dest.hash).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "request_path must not grind the stamp on the caller's thread"
    );
    assert!(
        wait_until(STAMP_TIMEOUT, || path_request_counts(&transport).1 >= 1),
        "transport never counted a stamped path request"
    );
    assert_eq!(path_request_counts(&transport), (2, 1));
    assert!(alice.has_path(&bob_dest.hash).unwrap());
    let _ = &alice_rx;

    alice.shutdown();
    bob.shutdown();
    transport.shutdown();
}

#[test]
fn test_shared_instance_stamps_path_requests_forwarded_for_local_clients() {
    let tcp_port = find_free_port();
    let shared_port = find_free_port();
    let instance_name = format!("stamp-shared-{tcp_port}");
    let daemon = start_shared_daemon(tcp_port, shared_port, &instance_name);

    // A transport peer upstream of the daemon receives what it forwards.
    let uplink_identity = Identity::new(&mut OsRng);
    let (uplink_tx, uplink_rx) = mpsc::channel();
    let uplink = start_client_node_with_options(
        tcp_port,
        &uplink_identity,
        Box::new(TestCallbacks::new(uplink_tx)),
        rns_core::constants::HASHLIST_MAXSIZE,
        None,
        true,
    );

    // A local client of the daemon that does not stamp its own requests.
    let (client_tx, client_rx) = mpsc::channel();
    let client = start_shared_client(
        shared_port,
        &instance_name,
        Box::new(TestCallbacks::new(client_tx)),
    );
    set_runtime_bool(&client, "global.stamp_path_requests", false);
    wait_for_event(&uplink_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("uplink InterfaceUp timed out");
    wait_for_event(&client_rx, TIMEOUT, |e| {
        matches!(e, TestEvent::InterfaceUp(_)).then_some(())
    })
    .expect("client InterfaceUp timed out");
    std::thread::sleep(SETTLE);

    // Control: by default the client's unstamped request is forwarded as-is.
    client.request_path(&DestHash([0x5A; 16])).unwrap();
    assert!(
        wait_until(TIMEOUT, || path_request_counts(&uplink).0 >= 1),
        "the uplink never received the forwarded unstamped path request"
    );
    assert_eq!(path_request_counts(&uplink), (1, 0));

    // Transport.request_path on a stamping shared instance finds no stamp for
    // the client's tag, queues a stamper job per egress interface and sends
    // the stamped request once it is ready.
    set_runtime_bool(&daemon, "global.stamp_path_requests", true);
    client.request_path(&DestHash([0x5B; 16])).unwrap();
    assert!(
        wait_until(STAMP_TIMEOUT, || stamped_path_requests(&uplink) >= 1),
        "the uplink never received a stamped path request from the shared instance"
    );
    assert_eq!(path_request_counts(&uplink), (2, 1));

    client.shutdown();
    uplink.shutdown();
    daemon.shutdown();
}

/// Whether `node` has an interface named `name`, and whether it is up.
fn interface_status(node: &RnsNode, name: &str) -> Option<bool> {
    match node.query(query::InterfaceStats) {
        Ok(stats) => stats
            .interfaces
            .iter()
            .find(|iface| iface.name == name)
            .map(|iface| iface.status),
        _ => None,
    }
}

fn wait_for_interface_status(
    node: &RnsNode,
    name: &str,
    expected: Option<bool>,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if interface_status(node, name) == expected {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// `autoconnect_policy = upstream` (the default) with
/// `autoconnect_discovered_interfaces`: a discovered Backbone interface is
/// auto-connected, the `bootstrap_only` interface that found it is torn
/// down once it is online, and when the discovered node goes away the
/// auto-connected interface is detached after 12 s down and the bootstrap
/// interface comes back.
#[test]
fn upstream_autoconnect_connects_detaches_and_restores_bootstrap() {
    let _ = env_logger::builder().is_test(true).try_init();
    let backbone_port = find_free_port();
    let hub_port = find_free_port();
    let start = |config: String, what: &str| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config"), config).unwrap();
        let node = RnsNode::from_config(Some(dir.path()), Box::new(TransportCallbacks))
            .unwrap_or_else(|e| panic!("{what} should start: {e}"));
        unenforce(&node);
        (node, dir)
    };

    // A transport hub the client bootstraps through, which stays up.
    let (hub, _hub_dir) = start(
        format!(
            r#"
[reticulum]
enable_transport = Yes
share_instance = No

[interfaces]
  [[Hub Server]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = {hub_port}
"#
        ),
        "hub",
    );
    // The node whose Backbone interface is discovered. Its discovery
    // announce waits for the discovery destination's stamp: grinding the
    // default 25 in a debug build on a loaded runner can outlast the
    // auto-connect wait below, so it grinds a cheap one, and the client
    // takes that as a valid stamp and strips it from the app data.
    let (target, _target_dir) = start(
        format!(
            r#"
[reticulum]
enable_transport = Yes
share_instance = No

[stamps]
destination_value = {MANAGED_STAMP_COST}

[interfaces]
  [[Upstream AC Target]]
    type = BackboneInterface
    enabled = yes
    listen_ip = ::
    listen_port = {backbone_port}
    discoverable = yes
    discovery_name = Upstream AC Target
    reachable_on = localhost
    discovery_stamp_value = 8

  [[Hub Link]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {hub_port}
"#
        ),
        "discoverable node",
    );
    let (client, _client_dir) = start(
        format!(
            r#"
[reticulum]
enable_transport = No
share_instance = No
discover_interfaces = Yes
required_discovery_value = 8
autoconnect_discovered_interfaces = 1

[stamps]
destination_cost = {MANAGED_STAMP_COST}

[interfaces]
  [[Bootstrap Link]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {hub_port}
    bootstrap_only = yes
"#
        ),
        "auto-connecting client",
    );

    // The target announces once at startup; announce again once the hub
    // links it to the client.
    assert!(wait_for_interface_status(
        &target,
        "Hub Link",
        Some(true),
        TIMEOUT
    ));
    assert!(
        wait_for_interface_status(&client, "Bootstrap Link", Some(true), TIMEOUT),
        "the bootstrap link should come up"
    );
    let key = "backbone.Upstream AC Target.discoverable";
    set_runtime_bool(&target, key, false);
    set_runtime_bool(&target, key, true);

    assert!(
        wait_for_interface_status(
            &client,
            "Upstream AC Target",
            Some(true),
            Duration::from_secs(30)
        ),
        "the discovered Backbone interface should be auto-connected"
    );
    // The monitor (every 5 s) tears the bootstrap interface down once the
    // one auto-connect slot is online.
    assert!(
        wait_for_interface_status(&client, "Bootstrap Link", None, Duration::from_secs(15)),
        "the bootstrap interface should be torn down"
    );

    // The discovered node goes away: with no auto-connected interface
    // online the bootstrap interface comes back, and the auto-connected one
    // is detached after 12 s down.
    target.shutdown();
    assert!(
        wait_for_interface_status(
            &client,
            "Bootstrap Link",
            Some(true),
            Duration::from_secs(15)
        ),
        "the bootstrap interface should be attached again"
    );
    assert!(
        wait_for_interface_status(&client, "Upstream AC Target", None, Duration::from_secs(30)),
        "the auto-connected interface should be detached"
    );
    client.shutdown();
    hub.shutdown();
}
