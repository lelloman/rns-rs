//! Interface discovery protocol: announce fields, discovered interface
//! records, announce parsing and stamp validation, and the config entries
//! generated for discovered interfaces.
//!
//! Performs no I/O: functions that depend on the time take `now`, the
//! caller's wall clock in seconds. Persisting discovered interfaces and
//! sending announces are the caller's job.
//!
//! Python reference: RNS/Discovery.py

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::constants;
use crate::encoding::hex;
use crate::msgpack::{self, Value};
use crate::stamp::{stamp_valid, stamp_value, stamp_workblock, StampCost, StampValue};
use rns_crypto::sha256::sha256;

// ============================================================================
// Constants (matching Python Discovery.py)
// ============================================================================

/// Discovery field key: the advertised interface name. The keys below
/// index the msgpack map of a discovery announce, as upstream's.
pub const NAME: u8 = 0xFF;
/// Discovery field key: the announcing node's transport identity hash.
pub const TRANSPORT_ID: u8 = 0xFE;
/// Discovery field key: the announcing implementation's name.
pub const TRANSPORT_IMPL: u8 = 0xFD;
/// Discovery field key: the announcing implementation's version.
pub const TRANSPORT_VERS: u8 = 0xFC;
/// Announce stamp cost required on the announced interface (9b464382).
pub const DST_COST: u8 = 0xFB;
/// Path request stamp cost required on the announced interface (9b464382).
pub const PR_COST: u8 = 0xFA;
/// Discovery field key: the interface type, such as `BackboneInterface`.
pub const INTERFACE_TYPE: u8 = 0x00;
/// Discovery field key: whether the announcing node has transport enabled.
pub const TRANSPORT: u8 = 0x01;
/// Discovery field key: the IP address or hostname the interface is
/// reachable on.
pub const REACHABLE_ON: u8 = 0x02;
/// Discovery field key: latitude, decimal degrees.
pub const LATITUDE: u8 = 0x03;
/// Discovery field key: longitude, decimal degrees.
pub const LONGITUDE: u8 = 0x04;
/// Discovery field key: height, meters.
pub const HEIGHT: u8 = 0x05;
/// Discovery field key: the port to connect to.
pub const PORT: u8 = 0x06;
/// Discovery field key: the IFAC network name.
pub const IFAC_NETNAME: u8 = 0x07;
/// Discovery field key: the IFAC passphrase.
pub const IFAC_NETKEY: u8 = 0x08;
/// Discovery field key: radio frequency, Hz.
pub const FREQUENCY: u8 = 0x09;
/// Discovery field key: radio bandwidth, Hz.
pub const BANDWIDTH: u8 = 0x0A;
/// Discovery field key: LoRa spreading factor.
pub const SPREADINGFACTOR: u8 = 0x0B;
/// Discovery field key: LoRa coding rate.
pub const CODINGRATE: u8 = 0x0C;
/// Discovery field key: modulation name.
pub const MODULATION: u8 = 0x0D;
/// Discovery field key: radio channel.
pub const CHANNEL: u8 = 0x0E;
/// Discovery field key: the operator's 16-byte LXMF address.
pub const OP_ADDR: u8 = 0xF0;

/// Flag of an announce whose payload is encrypted to the network identity.
pub const FLAG_ENCRYPTED: u8 = 0b0000_0010;

/// App name for discovery destination
pub const APP_NAME: &str = "rnstransport";

/// Default stamp value for interface discovery
pub const DEFAULT_STAMP_VALUE: StampCost = StampCost::from_whole(16);

/// Workblock expand rounds for interface discovery
/// (`InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS`). 0 since upstream
/// 077f2eb1: discovery stamps are made against the non-expanded workblock,
/// the infohash itself, the same format as network stamps.
pub const WORKBLOCK_EXPAND_ROUNDS: u32 = 0;

/// Workblock expand rounds of discovery stamps from stacks before 1.6.2
/// (`InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS_LEGACY`, upstream bc848250).
/// Receivers still accept them; upstream drops this in 1.6.3.
pub const WORKBLOCK_EXPAND_ROUNDS_LEGACY: u32 = 20;

/// Stamp size in bytes
pub const STAMP_SIZE: usize = 32;

/// Maximum number of known-invalid discovery payloads retained by default.
pub const DISCOVERY_STAMP_CACHE_MAX_ENTRIES: usize = 2048;

/// Interface types accepted from discovery announces.
pub const DISCOVERABLE_TYPES: [&str; 6] = [
    "BackboneInterface",
    "TCPServerInterface",
    "I2PInterface",
    "RNodeInterface",
    "WeaveInterface",
    "KISSInterface",
];

// Status thresholds (in seconds)
/// 24 hours - status becomes "unknown"
pub const THRESHOLD_UNKNOWN: f64 = 24.0 * 60.0 * 60.0;
/// 3 days - status becomes "stale"
pub const THRESHOLD_STALE: f64 = 3.0 * 24.0 * 60.0 * 60.0;
/// 7 days - interface is removed
pub const THRESHOLD_REMOVE: f64 = 7.0 * 24.0 * 60.0 * 60.0;

// Status codes for sorting
const STATUS_STALE: i32 = 0;
const STATUS_UNKNOWN: i32 = 100;
const STATUS_AVAILABLE: i32 = 1000;

// ============================================================================
// Data Structures
// ============================================================================

/// Status of a discovered interface
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveredStatus {
    /// Heard within [`THRESHOLD_UNKNOWN`].
    Available,
    /// Last heard more than [`THRESHOLD_UNKNOWN`] ago.
    Unknown,
    /// Last heard more than [`THRESHOLD_STALE`] ago.
    Stale,
}

impl DiscoveredStatus {
    /// Get numeric code for sorting (higher = better)
    pub fn code(&self) -> i32 {
        match self {
            DiscoveredStatus::Available => STATUS_AVAILABLE,
            DiscoveredStatus::Unknown => STATUS_UNKNOWN,
            DiscoveredStatus::Stale => STATUS_STALE,
        }
    }

    /// Convert to string
    pub fn as_str(&self) -> &'static str {
        match self {
            DiscoveredStatus::Available => "available",
            DiscoveredStatus::Unknown => "unknown",
            DiscoveredStatus::Stale => "stale",
        }
    }
}

/// Information about a discovered interface
#[derive(Debug, Clone)]
pub struct DiscoveredInterface {
    /// Interface type (e.g., "BackboneInterface", "TCPServerInterface", "RNodeInterface")
    pub interface_type: String,
    /// Implementation name advertised by the announcing stack.
    pub impl_name: Option<String>,
    /// Implementation version advertised by the announcing stack.
    pub impl_version: Option<String>,
    /// Whether the announcing node has transport enabled
    pub transport: bool,
    /// Human-readable name of the interface
    pub name: String,
    /// Timestamp when first discovered
    pub discovered: f64,
    /// Timestamp of last announcement
    pub last_heard: f64,
    /// Number of times heard
    pub heard_count: u32,
    /// Current status based on last_heard
    pub status: DiscoveredStatus,
    /// Raw stamp bytes
    pub stamp: Vec<u8>,
    /// Calculated fractional stamp value
    pub stamp_value: StampValue,
    /// Transport identity hash (truncated)
    pub transport_id: [u8; 16],
    /// Network identity hash (announcer)
    pub network_id: [u8; 16],
    /// Number of hops to reach this interface
    pub hops: u8,

    // Optional location info
    /// Latitude, decimal degrees.
    pub latitude: Option<f64>,
    /// Longitude, decimal degrees.
    pub longitude: Option<f64>,
    /// Height, meters.
    pub height: Option<f64>,
    /// Optional 16-byte LXMF destination hash advertised by the operator.
    pub operator_lxmf_address: Option<[u8; 16]>,

    // Connection info
    /// IP address or hostname the interface is reachable on.
    pub reachable_on: Option<String>,
    /// Port to connect to.
    pub port: Option<u16>,

    // RNode/RF specific
    /// Radio frequency, Hz.
    pub frequency: Option<u32>,
    /// Radio bandwidth, Hz.
    pub bandwidth: Option<u32>,
    /// LoRa spreading factor.
    pub spreading_factor: Option<u8>,
    /// LoRa coding rate.
    pub coding_rate: Option<u8>,
    /// Modulation name.
    pub modulation: Option<String>,
    /// Radio channel.
    pub channel: Option<u8>,

    // IFAC info
    /// IFAC network name, when published.
    pub ifac_netname: Option<String>,
    /// IFAC passphrase, when published.
    pub ifac_netkey: Option<String>,

    // Auto-generated config entry
    /// A config file section that connects to this interface, generated
    /// from the announce.
    pub config_entry: Option<String>,

    /// Hash for storage key (SHA256 of transport_id + name)
    pub discovery_hash: [u8; 32],

    /// Announce stamp cost the interface requires, when announced
    /// (upstream 9b464382 `dst_cost`, quantized).
    pub dst_cost: Option<StampCost>,
    /// Path request stamp cost the interface requires, when announced
    /// (upstream 9b464382 `pr_cost`, quantized).
    pub pr_cost: Option<StampCost>,
}

/// Upstream prints the rejected value with `RNS.prettycost` since rgit
/// `22bf35d5`.
fn insufficient_stamp_diagnostic(value: StampValue) -> String {
    format!(
        "Ignored discovered interface with insufficient stamp value {}",
        rns_crypto::stamp_value::pretty_cost(value.as_f64())
    )
}

/// Bounded FIFO cache for discovery payloads with invalid proof-of-work stamps.
///
/// The key is the full SHA-256 hash of the discovery payload after its flags
/// byte, matching upstream Reticulum. It therefore includes the stamp itself,
/// while harmless changes to the flags byte do not bypass the cache.
#[derive(Debug, Clone)]
pub struct DiscoveryStampCache {
    capacity: usize,
    valid_order: VecDeque<[u8; 32]>,
    valid_entries: BTreeMap<[u8; 32], ValidStampEntry>,
    invalid_order: VecDeque<[u8; 32]>,
    invalid_entries: BTreeSet<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct ValidStampEntry {
    stamp: Vec<u8>,
    packed: Vec<u8>,
    value: StampValue,
}

impl Default for DiscoveryStampCache {
    fn default() -> Self {
        Self::with_capacity(DISCOVERY_STAMP_CACHE_MAX_ENTRIES)
    }
}

impl DiscoveryStampCache {
    /// A cache holding up to `capacity` valid and `capacity` invalid
    /// payloads; 0 caches nothing.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            valid_order: VecDeque::with_capacity(capacity),
            valid_entries: BTreeMap::new(),
            invalid_order: VecDeque::with_capacity(capacity),
            invalid_entries: BTreeSet::new(),
        }
    }

    fn payload_hash(app_data: &[u8]) -> Option<[u8; 32]> {
        app_data
            .get(1..)
            .filter(|payload| !payload.is_empty())
            .map(sha256)
    }

    fn contains_invalid_hash(&self, payload_hash: &[u8; 32]) -> bool {
        self.invalid_entries.contains(payload_hash)
    }

    fn valid_entry(&self, payload_hash: &[u8; 32]) -> Option<&ValidStampEntry> {
        self.valid_entries.get(payload_hash)
    }

    fn insert_valid_hash(&mut self, payload_hash: [u8; 32], entry: ValidStampEntry) {
        if self.capacity == 0 || self.valid_entries.contains_key(&payload_hash) {
            return;
        }
        if self.valid_order.len() == self.capacity {
            if let Some(evicted) = self.valid_order.pop_front() {
                self.valid_entries.remove(&evicted);
            }
        }
        self.valid_order.push_back(payload_hash);
        self.valid_entries.insert(payload_hash, entry);
    }

    fn insert_invalid_hash(&mut self, payload_hash: [u8; 32]) {
        if self.capacity == 0 || self.invalid_entries.contains(&payload_hash) {
            return;
        }
        if self.invalid_order.len() == self.capacity {
            if let Some(evicted) = self.invalid_order.pop_front() {
                self.invalid_entries.remove(&evicted);
            }
        }
        self.invalid_order.push_back(payload_hash);
        self.invalid_entries.insert(payload_hash);
    }

    /// Number of invalid payloads held.
    pub fn invalid_len(&self) -> usize {
        self.invalid_order.len()
    }

    /// Number of valid payloads held.
    pub fn valid_len(&self) -> usize {
        self.valid_order.len()
    }

    /// Whether `app_data`'s payload is cached as having an invalid stamp.
    pub fn contains_invalid_app_data(&self, app_data: &[u8]) -> bool {
        Self::payload_hash(app_data)
            .is_some_and(|payload_hash| self.contains_invalid_hash(&payload_hash))
    }

    /// Whether `app_data`'s payload is cached as having a valid stamp.
    pub fn contains_valid_app_data(&self, app_data: &[u8]) -> bool {
        Self::payload_hash(app_data)
            .is_some_and(|payload_hash| self.valid_entries.contains_key(&payload_hash))
    }
}

impl DiscoveredInterface {
    /// The status at `now` (seconds, the caller's wall clock), from how long
    /// ago the interface was last heard.
    pub fn compute_status(&self, now: f64) -> DiscoveredStatus {
        let delta = now - self.last_heard;
        if delta > THRESHOLD_STALE {
            DiscoveredStatus::Stale
        } else if delta > THRESHOLD_UNKNOWN {
            DiscoveredStatus::Unknown
        } else {
            DiscoveredStatus::Available
        }
    }
}

// ============================================================================
// Parsing and Validation
// ============================================================================

/// Parse an interface discovery announcement from app_data.
///
/// Returns None if:
/// - Data is too short
/// - Stamp is invalid
/// - Required fields are missing
///
/// The record is stamped as discovered and last heard at `now`.
pub fn parse_interface_announce(
    app_data: &[u8],
    announced_identity_hash: &[u8; 16],
    hops: u8,
    required_stamp_value: StampCost,
    now: f64,
) -> Option<DiscoveredInterface> {
    let mut cache = DiscoveryStampCache::with_capacity(0);
    parse_interface_announce_with_cache(
        app_data,
        announced_identity_hash,
        hops,
        required_stamp_value,
        &mut cache,
        now,
    )
}

/// Parse an interface discovery announcement while retaining invalid stamp
/// results across calls.
pub fn parse_interface_announce_with_cache(
    app_data: &[u8],
    announced_identity_hash: &[u8; 16],
    hops: u8,
    required_stamp_value: StampCost,
    cache: &mut DiscoveryStampCache,
    now: f64,
) -> Option<DiscoveredInterface> {
    parse_interface_announce_with_identity(
        app_data,
        announced_identity_hash,
        hops,
        required_stamp_value,
        cache,
        None,
        now,
    )
}

/// Parse an interface discovery announcement, decrypting an encrypted one
/// with `network_identity`, as upstream's `InterfaceAnnounceHandler` does
/// with `Transport.network_identity`. An encrypted announce is ignored
/// without one, or when it does not decrypt.
pub fn parse_interface_announce_with_identity(
    app_data: &[u8],
    announced_identity_hash: &[u8; 16],
    hops: u8,
    required_stamp_value: StampCost,
    cache: &mut DiscoveryStampCache,
    network_identity: Option<&rns_crypto::identity::Identity>,
    now: f64,
) -> Option<DiscoveredInterface> {
    // Need at least: 1 byte flags + some data + STAMP_SIZE
    if app_data.len() <= STAMP_SIZE + 1 {
        return None;
    }

    if hops > constants::PATHFINDER_M - 1 {
        log::trace!(
            target: crate::logging::PATHING_LOG_TARGET,
            "Ignored discovered interface with invalid hop count"
        );
        return None;
    }

    // Extract flags and payload
    let (&flags, payload) = app_data.split_first()?;
    let payload_hash = sha256(payload);

    if cache.contains_invalid_hash(&payload_hash) {
        log::trace!(
            target: crate::logging::PATHING_LOG_TARGET,
            "Ignored previously discovered interface with insufficient stamp value"
        );
        return None;
    }

    let encrypted = (flags & FLAG_ENCRYPTED) != 0;

    let (stamp, packed, stamp_value) = if let Some(entry) =
        cache.valid_entry(&payload_hash).cloned()
    {
        log::trace!(
            target: crate::logging::PATHING_LOG_TARGET,
            "Discovery announce cache hit"
        );
        if !entry.value.meets(required_stamp_value) {
            log::debug!("{}", insufficient_stamp_diagnostic(entry.value));
            return None;
        }
        (entry.stamp, entry.packed, entry.value)
    } else {
        let decrypted;
        let payload = if encrypted {
            let identity = network_identity?;
            decrypted = identity.decrypt(payload).ok()?;
            if decrypted.len() <= STAMP_SIZE {
                return None;
            }
            &decrypted[..]
        } else {
            payload
        };
        // The driver owns this cache and processes events sequentially, so the
        // upstream validation lock is implicit in Rust's ownership model.
        let (packed, stamp) = payload.split_at_checked(payload.len().checked_sub(STAMP_SIZE)?)?;
        let (packed, stamp) = (packed.to_vec(), stamp.to_vec());
        let infohash = sha256(&packed);
        // Upstream aaf08e61, transitional: a stamp is valid against the
        // unexpanded workblock (the infohash itself) or, failing that,
        // the legacy 20-round one (bc848250), and its value comes from
        // whichever it is valid against.
        let unexpanded = stamp_workblock(&infohash, WORKBLOCK_EXPAND_ROUNDS);
        let (workblock, value) = if stamp_valid(&stamp, required_stamp_value, &unexpanded) {
            let value = stamp_value(&unexpanded, &stamp);
            (unexpanded, value)
        } else {
            let expanded = stamp_workblock(&infohash, WORKBLOCK_EXPAND_ROUNDS_LEGACY);
            let value = stamp_value(&expanded, &stamp);
            (expanded, value)
        };

        if !stamp_valid(&stamp, required_stamp_value, &workblock) {
            log::debug!("{}", insufficient_stamp_diagnostic(value));
            cache.insert_invalid_hash(payload_hash);
            return None;
        }
        cache.insert_valid_hash(
            payload_hash,
            ValidStampEntry {
                stamp: stamp.clone(),
                packed: packed.clone(),
                value,
            },
        );
        (stamp, packed, value)
    };

    // Unpack the interface info
    let (value, _) = msgpack::unpack(&packed).ok()?;
    let map = value.as_map()?;

    // Helper to get a value from the map by integer key
    let get_u8_val = |key: u8| -> Option<Value> {
        for (k, v) in map {
            if k.as_uint()? as u8 == key {
                return Some(v.clone());
            }
        }
        None
    };

    // Extract required fields
    let interface_type = match get_u8_val(INTERFACE_TYPE)? {
        Value::Str(value) => value,
        _ => return None,
    };
    if !is_discoverable_type(&interface_type) {
        log::debug!(
            "Ignoring discovered interface with unsupported type '{}'",
            interface_type
        );
        return None;
    }

    let transport = match get_u8_val(TRANSPORT)? {
        Value::Bool(value) => value,
        _ => return None,
    };
    let impl_name = get_u8_val(TRANSPORT_IMPL).and_then(|value| value.as_str().map(str::to_owned));
    let impl_version =
        get_u8_val(TRANSPORT_VERS).and_then(|value| value.as_str().map(str::to_owned));
    // `quantize_cost(unpacked[DST_COST])` when present (9b464382). Upstream
    // fails to decode an announce whose cost is not a finite number.
    let announced_cost = |key: u8| -> Result<Option<StampCost>, ()> {
        match get_u8_val(key) {
            None => Ok(None),
            Some(value) => value
                .as_number()
                .filter(|cost| cost.is_finite())
                .map(|cost| Some(StampCost::from_f64(cost)))
                .ok_or(()),
        }
    };
    let Ok(dst_cost) = announced_cost(DST_COST) else {
        log::debug!("Ignoring discovered interface with an invalid destination cost");
        return None;
    };
    let Ok(pr_cost) = announced_cost(PR_COST) else {
        log::debug!("Ignoring discovered interface with an invalid path request cost");
        return None;
    };
    let raw_name = match get_u8_val(NAME) {
        Some(Value::Str(value)) => value,
        Some(_) | None => String::new(),
    };
    let name = sanitize_discovered_name(&raw_name)
        .unwrap_or_else(|| format!("Discovered {}", interface_type));

    let transport_id_val = get_u8_val(TRANSPORT_ID)?;
    let transport_id_bytes = transport_id_val.as_bin()?;
    if transport_id_bytes.len() != 16 {
        log::debug!("Ignoring discovered interface with invalid transport_id length");
        return None;
    }
    let mut transport_id = [0u8; 16];
    transport_id.copy_from_slice(transport_id_bytes);

    // Extract optional fields
    let latitude = optional_f64_field(get_u8_val(LATITUDE))?;
    let longitude = optional_f64_field(get_u8_val(LONGITUDE))?;
    let height = optional_f64_field(get_u8_val(HEIGHT))?;
    let reachable_on = match get_u8_val(REACHABLE_ON) {
        None | Some(Value::Nil) => None,
        Some(Value::Str(value)) => Some(value),
        Some(_) => return None,
    };
    if let Some(ref reachable_on) = reachable_on {
        if !(is_ip_address(reachable_on) || is_hostname(reachable_on)) {
            log::debug!(
                "Ignoring discovered interface with invalid reachable_on '{}'",
                reachable_on
            );
            return None;
        }
    }

    let port = get_u8_val(PORT).and_then(|v| v.as_uint().map(|n| n as u16));
    let frequency = get_u8_val(FREQUENCY).and_then(|v| v.as_uint().map(|n| n as u32));
    let bandwidth = get_u8_val(BANDWIDTH).and_then(|v| v.as_uint().map(|n| n as u32));
    let spreading_factor = get_u8_val(SPREADINGFACTOR).and_then(|v| v.as_uint().map(|n| n as u8));
    let coding_rate = get_u8_val(CODINGRATE).and_then(|v| v.as_uint().map(|n| n as u8));
    let modulation = get_u8_val(MODULATION).and_then(|v| v.as_str().map(|s| s.to_string()));
    let channel = get_u8_val(CHANNEL).and_then(|v| v.as_uint().map(|n| n as u8));
    let ifac_netname = get_u8_val(IFAC_NETNAME).and_then(sanitize_ifac_announce_string);
    let ifac_netkey = get_u8_val(IFAC_NETKEY).and_then(sanitize_ifac_announce_string);
    let operator_lxmf_address = match get_u8_val(OP_ADDR) {
        None | Some(Value::Nil) => None,
        Some(Value::Bin(value)) if value.len() == 16 => {
            let mut address = [0u8; 16];
            address.copy_from_slice(&value);
            Some(address)
        }
        Some(Value::Bin(_)) => None,
        Some(_) => return None,
    };

    // Compute discovery hash
    let discovery_hash = compute_discovery_hash(&transport_id, &name);

    // Generate config entry
    let config_entry = generate_config_entry(ConfigEntryParams {
        interface_type: &interface_type,
        name: &name,
        transport_id: &transport_id,
        reachable_on: reachable_on.as_deref(),
        port,
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        modulation: modulation.as_deref(),
        ifac_netname: ifac_netname.as_deref(),
        ifac_netkey: ifac_netkey.as_deref(),
    });

    Some(DiscoveredInterface {
        interface_type,
        impl_name,
        impl_version,
        transport,
        name,
        discovered: now,
        last_heard: now,
        heard_count: 0,
        status: DiscoveredStatus::Available,
        stamp,
        stamp_value,
        transport_id,
        network_id: *announced_identity_hash,
        hops,
        latitude,
        longitude,
        height,
        operator_lxmf_address,
        reachable_on,
        port,
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        modulation,
        channel,
        ifac_netname,
        ifac_netkey,
        config_entry,
        discovery_hash,
        dst_cost,
        pr_cost,
    })
}

/// Compute the discovery hash for storage
pub fn compute_discovery_hash(transport_id: &[u8; 16], name: &str) -> [u8; 32] {
    // Upstream: full_hash((hexrep(transport_id) + name).encode("utf-8")).
    sha256(format!("{}{name}", hex(transport_id)).as_bytes())
}

/// Mark a discovered transport interface config entry for gateway mode.
pub fn apply_transport_autoconnect_mode(
    iface: &mut DiscoveredInterface,
    local_transport_enabled: bool,
    configured_mode: Option<u8>,
) {
    let mode = configured_mode.or_else(|| {
        (local_transport_enabled && iface.transport).then_some(crate::constants::MODE_GATEWAY)
    });
    let Some(mode) = mode else {
        return;
    };
    let Some(config_entry) = iface.config_entry.as_mut() else {
        return;
    };
    if config_entry
        .lines()
        .any(|line| line.trim_start().starts_with("interface_mode"))
    {
        return;
    }
    if let Some(pos) = config_entry.find("  enabled = yes\n") {
        let insert_at = pos + "  enabled = yes\n".len();
        config_entry.insert_str(
            insert_at,
            &format!("  interface_mode = {}\n", interface_mode_name(mode)),
        );
    } else {
        config_entry.push_str(&format!(
            "\n  interface_mode = {}",
            interface_mode_name(mode)
        ));
    }
}

fn interface_mode_name(mode: u8) -> &'static str {
    match mode {
        crate::constants::MODE_ACCESS_POINT => "access_point",
        crate::constants::MODE_POINT_TO_POINT => "pointtopoint",
        crate::constants::MODE_ROAMING => "roaming",
        crate::constants::MODE_BOUNDARY => "boundary",
        crate::constants::MODE_GATEWAY => "gateway",
        crate::constants::MODE_INTERNAL => "internal",
        _ => "full",
    }
}

/// Generate a config entry for auto-connecting to a discovered interface
struct ConfigEntryParams<'a> {
    interface_type: &'a str,
    name: &'a str,
    transport_id: &'a [u8; 16],
    reachable_on: Option<&'a str>,
    port: Option<u16>,
    frequency: Option<u32>,
    bandwidth: Option<u32>,
    spreading_factor: Option<u8>,
    coding_rate: Option<u8>,
    modulation: Option<&'a str>,
    ifac_netname: Option<&'a str>,
    ifac_netkey: Option<&'a str>,
}

fn generate_config_entry(params: ConfigEntryParams<'_>) -> Option<String> {
    let ConfigEntryParams {
        interface_type,
        name,
        transport_id,
        reachable_on,
        port,
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        modulation,
        ifac_netname,
        ifac_netkey,
    } = params;
    if reachable_on.is_some_and(|address| {
        is_ygg_ipv6(address) || is_onion_address(address) || is_invalid_ip_address(address)
    }) {
        return None;
    }

    let transport_id_hex = hex(transport_id);
    let netname_str = ifac_netname
        .map(|n| format!("\n  network_name = {}", n))
        .unwrap_or_default();
    let netkey_str = ifac_netkey
        .map(|k| format!("\n  passphrase = {}", k))
        .unwrap_or_default();
    let identity_str = format!("\n  transport_identity = {}", transport_id_hex);

    match interface_type {
        "BackboneInterface" | "TCPServerInterface" => {
            let reachable = reachable_on.unwrap_or("unknown");
            let port_val = port.unwrap_or(4242);
            Some(format!(
                "[[{}]]\n  type = BackboneInterface\n  enabled = yes\n  remote = {}\n  target_port = {}{}{}{}",
                name, reachable, port_val, identity_str, netname_str, netkey_str
            ))
        }
        "I2PInterface" => {
            let reachable = reachable_on.unwrap_or("unknown");
            Some(format!(
                "[[{}]]\n  type = I2PInterface\n  enabled = yes\n  peers = {}.b32.i2p{}{}{}",
                name, reachable, identity_str, netname_str, netkey_str
            ))
        }
        "RNodeInterface" => {
            let freq_str = frequency
                .map(|f| format!("\n  frequency = {}", f))
                .unwrap_or_default();
            let bw_str = bandwidth
                .map(|b| format!("\n  bandwidth = {}", b))
                .unwrap_or_default();
            let sf_str = spreading_factor
                .map(|s| format!("\n  spreadingfactor = {}", s))
                .unwrap_or_default();
            let cr_str = coding_rate
                .map(|c| format!("\n  codingrate = {}", c))
                .unwrap_or_default();
            Some(format!(
                "[[{}]]\n  type = RNodeInterface\n  enabled = yes\n  port = {}{}{}{}{}{}{}{}",
                name, "", freq_str, bw_str, sf_str, cr_str, identity_str, netname_str, netkey_str
            ))
        }
        "KISSInterface" => {
            let freq_str = frequency
                .map(|f| format!("\n  # Frequency: {}", f))
                .unwrap_or_default();
            let bw_str = bandwidth
                .map(|b| format!("\n  # Bandwidth: {}", b))
                .unwrap_or_default();
            let mod_str = modulation
                .map(|m| format!("\n  # Modulation: {}", m))
                .unwrap_or_default();
            Some(format!(
                "[[{}]]\n  type = KISSInterface\n  enabled = yes\n  port = {}{}{}{}{}{}{}",
                name, "", freq_str, bw_str, mod_str, identity_str, netname_str, netkey_str
            ))
        }
        "WeaveInterface" => Some(format!(
            "[[{}]]\n  type = WeaveInterface\n  enabled = yes\n  port = {}{}{}{}",
            name, "", identity_str, netname_str, netkey_str
        )),
        _ => None,
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn optional_f64_field(value: Option<Value>) -> Option<Option<f64>> {
    match value {
        None | Some(Value::Nil) => Some(None),
        Some(Value::Float(value)) if value.is_finite() => Some(Some(value)),
        Some(_) => None,
    }
}

/// Sanitize an IFAC value received in an interface discovery announce.
///
/// Upstream only accepts non-empty string values and ignores nonsensical
/// persisted `"None"` values produced by buggy publishers. Non-string msgpack
/// values are dropped rather than stringified.
fn sanitize_ifac_announce_string(value: Value) -> Option<String> {
    match value {
        Value::Str(text) if !text.is_empty() && text != "None" => Some(text),
        _ => None,
    }
}

/// Sanitize an IFAC string loaded from persisted discovery state, dropping the
/// historical `"None"` sentinel and empty values.
pub fn sanitize_persisted_ifac(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty() && text != "None")
}

/// Parse a dotted version into its leading numeric components.
///
/// Mirrors upstream `version_tuple`: non-numeric leading text stops the scan,
/// and a value with no leading number is invalid. Missing trailing components
/// compare as smaller, because the returned slice is compared lexicographically.
pub fn parse_version_tuple(version: &str) -> Option<Vec<u32>> {
    let mut components = Vec::new();
    for component in version.trim().split('.') {
        let digits: String = component
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        if digits.is_empty() {
            break;
        }
        components.push(digits.parse::<u32>().ok()?);
    }
    if components.is_empty() {
        None
    } else {
        Some(components)
    }
}

/// Sanitize a discovered interface name like upstream Reticulum.
pub fn sanitize_discovered_name(name: &str) -> Option<String> {
    let ascii: String = name.chars().filter(|ch| ch.is_ascii()).collect();
    let mut sanitized = ascii.trim().to_string();
    while sanitized.contains("  ") {
        sanitized = sanitized.replace("  ", " ");
    }

    let start = sanitized
        .char_indices()
        .find(|(_, ch)| ch.is_ascii_alphanumeric())
        .map(|(idx, _)| idx)?;
    let end = sanitized
        .char_indices()
        .rev()
        .find(|(_, ch)| ch.is_ascii_alphanumeric() || *ch == ')')
        .map(|(idx, ch)| idx + ch.len_utf8())?;

    if start >= end {
        return None;
    }

    let sanitized = sanitized[start..end].to_string();
    (!sanitized.is_empty()).then_some(sanitized)
}

/// Check if a string is a valid IP address
pub fn is_ip_address(s: &str) -> bool {
    s.parse::<core::net::IpAddr>().is_ok()
}

/// Check if an address belongs to Yggdrasil's `200::/7` IPv6 range.
pub fn is_ygg_ipv6(s: &str) -> bool {
    match s.parse::<core::net::IpAddr>() {
        Ok(core::net::IpAddr::V6(addr)) => {
            let segments = addr.segments();
            (segments[0] & 0xfe00) == 0x0200
        }
        _ => false,
    }
}

/// Check whether an address is a Tor onion service hostname.
pub fn is_onion_address(s: &str) -> bool {
    s.to_ascii_lowercase().ends_with(".onion")
}

/// Check addresses that must never be used for discovery autoconnection.
pub fn is_invalid_ip_address(s: &str) -> bool {
    matches!(s, "127.0.0.1" | "0.0.0.0")
}

/// Check if a string is a valid hostname
pub fn is_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.len() > 253 {
        return false;
    }
    let components: Vec<&str> = s.split('.').collect();
    if components.is_empty() {
        return false;
    }
    // Last component should not be all numeric
    if components
        .last()
        .map(|c| c.chars().all(|ch| ch.is_ascii_digit()))
        .unwrap_or(false)
    {
        return false;
    }
    components.iter().all(|c| {
        !c.is_empty()
            && c.len() <= 63
            && !c.starts_with('-')
            && !c.ends_with('-')
            && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

/// Check whether an interface type can be accepted from discovery.
pub fn is_discoverable_type(interface_type: &str) -> bool {
    DISCOVERABLE_TYPES.contains(&interface_type)
}

/// Filter and sort discovered interfaces, judging their status at `now`.
pub fn filter_and_sort_interfaces(
    interfaces: &mut Vec<DiscoveredInterface>,
    only_available: bool,
    only_transport: bool,
    now: f64,
) {
    // Update status and filter
    interfaces.retain_mut(|iface| {
        if !is_discoverable_type(&iface.interface_type) {
            return false;
        }
        if let Some(ref reachable_on) = iface.reachable_on {
            if !(is_ip_address(reachable_on) || is_hostname(reachable_on)) {
                return false;
            }
        }

        let delta = now - iface.last_heard;

        // Check for removal threshold
        if delta > THRESHOLD_REMOVE {
            return false;
        }

        // Update status
        let status = iface.compute_status(now);
        iface.status = status;

        // Apply filters
        if only_available && status != DiscoveredStatus::Available {
            return false;
        }
        if only_transport && !iface.transport {
            return false;
        }

        true
    });

    // Sort by (status_code desc, value desc, last_heard desc)
    interfaces.sort_by(|a, b| {
        let status_cmp = b
            .compute_status(now)
            .code()
            .cmp(&a.compute_status(now).code());
        if status_cmp != core::cmp::Ordering::Equal {
            return status_cmp;
        }
        let value_cmp = b.stamp_value.cmp(&a.stamp_value);
        if value_cmp != core::cmp::Ordering::Equal {
            return value_cmp;
        }
        b.last_heard
            .partial_cmp(&a.last_heard)
            .unwrap_or(core::cmp::Ordering::Equal)
    });
}

/// Compute the name hash for the discovery destination: `rnstransport.discovery.interface`.
///
/// Discovery is a SINGLE destination — its dest hash varies with the sender's identity.
/// We match incoming announces by comparing their name_hash to this constant.
pub fn discovery_name_hash() -> [u8; 10] {
    crate::destination::name_hash(APP_NAME, &["discovery", "interface"])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed wall-clock time for parsed announces.
    const NOW: f64 = 1_700_000_000.0;

    fn pack_discovery_entries(entries: Vec<(Value, Value)>) -> Vec<u8> {
        let packed = msgpack::pack(&Value::Map(entries));
        let mut app_data = Vec::with_capacity(1 + packed.len() + STAMP_SIZE);
        app_data.push(0x00);
        app_data.extend_from_slice(&packed);
        app_data.extend_from_slice(&[0u8; STAMP_SIZE]);
        app_data
    }

    fn discovery_entries(interface_type: &str, reachable_on: Option<&str>) -> Vec<(Value, Value)> {
        let mut entries = vec![
            (
                Value::UInt(INTERFACE_TYPE as u64),
                Value::Str(interface_type.to_string()),
            ),
            (Value::UInt(TRANSPORT as u64), Value::Bool(true)),
            (
                Value::UInt(NAME as u64),
                Value::Str(format!("test-{interface_type}")),
            ),
            (Value::UInt(TRANSPORT_ID as u64), Value::Bin(vec![0x42; 16])),
        ];

        if let Some(reachable_on) = reachable_on {
            entries.push((
                Value::UInt(REACHABLE_ON as u64),
                Value::Str(reachable_on.to_string()),
            ));
        }

        entries
    }

    fn build_discovery_app_data(interface_type: &str, reachable_on: Option<&str>) -> Vec<u8> {
        pack_discovery_entries(discovery_entries(interface_type, reachable_on))
    }

    /// A stamp for `packed` worth at least `cost` against `workblock`.
    fn grind_stamp(workblock: &[u8], cost: StampCost) -> [u8; STAMP_SIZE] {
        let mut stamp = [0u8; STAMP_SIZE];
        for counter in 0u64.. {
            stamp[..8].copy_from_slice(&counter.to_be_bytes());
            if stamp_valid(&stamp, cost, workblock) {
                return stamp;
            }
        }
        unreachable!()
    }

    #[test]
    fn discovery_stamps_against_either_workblock_are_accepted() {
        // Upstream bc848250 checks a stamp against the unexpanded workblock
        // (the infohash), which announcers use since 077f2eb1, and falls
        // back to the 20-round workblock of earlier announcers.
        let packed = msgpack::pack(&Value::Map(discovery_entries(
            "BackboneInterface",
            Some("example.com"),
        )));
        let infohash = sha256(&packed);
        let cost = StampCost::from_whole(8);
        let app_data = |stamp: &[u8]| {
            let mut app_data = vec![0x00];
            app_data.extend_from_slice(&packed);
            app_data.extend_from_slice(stamp);
            app_data
        };
        let parse = |app_data: &[u8]| {
            parse_interface_announce_with_cache(
                app_data,
                &[0x11; 16],
                1,
                cost,
                &mut DiscoveryStampCache::with_capacity(8),
                NOW,
            )
        };

        let unexpanded = grind_stamp(&infohash, cost);
        let discovered = parse(&app_data(&unexpanded)).expect("unexpanded stamp accepted");
        assert_eq!(
            discovered.stamp_value,
            stamp_value(&infohash, &unexpanded),
            "the value comes from the workblock the stamp is valid against"
        );

        assert_eq!(WORKBLOCK_EXPAND_ROUNDS, 0);
        let expanded_block = stamp_workblock(&infohash, WORKBLOCK_EXPAND_ROUNDS_LEGACY);
        // A 20-round stamp that is not also valid against the infohash.
        let mut expanded = [0u8; STAMP_SIZE];
        for counter in 0u64.. {
            expanded[..8].copy_from_slice(&counter.to_be_bytes());
            if stamp_valid(&expanded, cost, &expanded_block)
                && !stamp_valid(&expanded, cost, &infohash)
            {
                break;
            }
        }
        let discovered = parse(&app_data(&expanded)).expect("legacy stamp accepted");
        assert_eq!(
            discovered.stamp_value,
            stamp_value(&expanded_block, &expanded)
        );

        // A stamp valid against neither is still rejected.
        let mut invalid = [0xffu8; STAMP_SIZE];
        while stamp_valid(&invalid, cost, &infohash) || stamp_valid(&invalid, cost, &expanded_block)
        {
            invalid[0] = invalid[0].wrapping_sub(1);
        }
        assert!(parse(&app_data(&invalid)).is_none());
    }

    #[test]
    fn discovery_rejects_hop_count_at_pathfinder_limit() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        assert!(parse_interface_announce(
            &app_data,
            &[0x11; 16],
            constants::PATHFINDER_M - 1,
            crate::stamp::StampCost::ZERO,
            NOW
        )
        .is_some());
        assert!(parse_interface_announce(
            &app_data,
            &[0x11; 16],
            constants::PATHFINDER_M,
            crate::stamp::StampCost::ZERO,
            NOW
        )
        .is_none());
    }

    #[test]
    fn insufficient_stamp_diagnostic_includes_calculated_value() {
        assert_eq!(
            insufficient_stamp_diagnostic(StampValue::from_fp(7 * 256 + 64)),
            "Ignored discovered interface with insufficient stamp value 7.250"
        );
    }

    #[test]
    fn default_discovery_stamp_value_matches_upstream_1_4_0() {
        assert_eq!(DEFAULT_STAMP_VALUE, StampCost::from_whole(16));
    }

    #[test]
    fn invalid_stamp_cache_short_circuits_repeat_validation() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut cache = DiscoveryStampCache::with_capacity(8);

        assert!(parse_interface_announce_with_cache(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::from_whole(100),
            &mut cache,
            NOW,
        )
        .is_none());
        assert_eq!(cache.invalid_len(), 1);

        // A zero requirement would accept this stamp if validation ran again.
        // The cached invalid payload must be rejected before that work occurs.
        assert!(parse_interface_announce_with_cache(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            &mut cache,
            NOW,
        )
        .is_none());
        assert!(parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW
        )
        .is_some());
        assert_eq!(
            cache.invalid_len(),
            1,
            "cache hits must not duplicate entries"
        );
    }

    #[test]
    fn invalid_stamp_cache_is_bounded_fifo() {
        let first = build_discovery_app_data("BackboneInterface", Some("first.example"));
        let second = build_discovery_app_data("BackboneInterface", Some("second.example"));
        let third = build_discovery_app_data("BackboneInterface", Some("third.example"));
        let mut cache = DiscoveryStampCache::with_capacity(2);

        for app_data in [&first, &second, &third] {
            assert!(parse_interface_announce_with_cache(
                app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::from_whole(100),
                &mut cache,
                NOW,
            )
            .is_none());
        }

        assert_eq!(cache.invalid_len(), 2);
        assert!(!cache.contains_invalid_app_data(&first));
        assert!(cache.contains_invalid_app_data(&second));
        assert!(cache.contains_invalid_app_data(&third));
    }

    #[test]
    fn valid_stamp_cache_short_circuits_repeat_work_and_preserves_dynamic_metadata() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut cache = DiscoveryStampCache::with_capacity(8);
        let first = parse_interface_announce_with_cache(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            &mut cache,
            NOW,
        )
        .unwrap();
        assert_eq!(cache.valid_len(), 1);

        let second = parse_interface_announce_with_cache(
            &app_data,
            &[0x22; 16],
            7,
            crate::stamp::StampCost::ZERO,
            &mut cache,
            NOW,
        )
        .unwrap();
        assert_eq!(cache.valid_len(), 1);
        assert_eq!(second.stamp, first.stamp);
        assert_eq!(second.stamp_value, first.stamp_value);
        assert_eq!(second.network_id, [0x22; 16]);
        assert_eq!(second.hops, 7);
    }

    #[test]
    fn valid_stamp_cache_is_bounded_fifo_and_keys_payload_like_invalid_cache() {
        let first = build_discovery_app_data("BackboneInterface", Some("first.example"));
        let second = build_discovery_app_data("BackboneInterface", Some("second.example"));
        let third = build_discovery_app_data("BackboneInterface", Some("third.example"));
        let mut cache = DiscoveryStampCache::with_capacity(2);

        for app_data in [&first, &second, &third] {
            assert!(parse_interface_announce_with_cache(
                app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::ZERO,
                &mut cache,
                NOW,
            )
            .is_some());
        }
        assert_eq!(cache.valid_len(), 2);
        assert!(!cache.contains_valid_app_data(&first));
        assert!(cache.contains_valid_app_data(&second));
        assert!(cache.contains_valid_app_data(&third));

        let mut different_flags = second.clone();
        different_flags[0] ^= 0x01;
        assert!(cache.contains_valid_app_data(&different_flags));
        let mut different_stamp = second.clone();
        *different_stamp.last_mut().unwrap() ^= 0x01;
        assert!(!cache.contains_valid_app_data(&different_stamp));
    }

    #[test]
    fn cached_stamp_value_is_rechecked_if_requirement_increases() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut cache = DiscoveryStampCache::with_capacity(8);
        assert!(parse_interface_announce_with_cache(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            &mut cache,
            NOW,
        )
        .is_some());
        assert!(parse_interface_announce_with_cache(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::from_whole(100),
            &mut cache,
            NOW,
        )
        .is_none());
        assert_eq!(cache.valid_len(), 1);
        assert_eq!(cache.invalid_len(), 0);
    }

    #[test]
    fn invalid_stamp_cache_keys_payload_including_stamp_but_excluding_flags() {
        let original = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut cache = DiscoveryStampCache::with_capacity(8);
        assert!(parse_interface_announce_with_cache(
            &original,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::from_whole(100),
            &mut cache,
            NOW,
        )
        .is_none());

        let mut different_flags = original.clone();
        different_flags[0] ^= 0x01;
        assert!(cache.contains_invalid_app_data(&different_flags));

        let mut different_stamp = original.clone();
        *different_stamp.last_mut().unwrap() ^= 0x01;
        assert!(!cache.contains_invalid_app_data(&different_stamp));
    }

    #[test]
    fn malformed_discovery_payload_is_not_added_to_invalid_stamp_cache() {
        let mut cache = DiscoveryStampCache::with_capacity(8);
        assert!(parse_interface_announce_with_cache(
            &[0x00, 0x01, 0x02],
            &[0x11; 16],
            1,
            crate::stamp::StampCost::from_whole(100),
            &mut cache,
            NOW,
        )
        .is_none());
        assert_eq!(cache.invalid_len(), 0);
    }

    #[test]
    fn parse_rejects_unsupported_discovered_interface_type() {
        let app_data = build_discovery_app_data("BogusInterface", None);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        );

        assert!(
            parsed.is_none(),
            "unsupported discovered interface types must be ignored"
        );
    }

    #[test]
    fn parse_rejects_invalid_reachable_on_address() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("-not a host-"));

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        );

        assert!(
            parsed.is_none(),
            "discovered interfaces with invalid reachable_on values must be ignored"
        );
    }

    #[test]
    fn parse_sanitizes_discovered_interface_name() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.retain(|(key, _)| key.as_uint() != Some(NAME as u64));
        entries.push((
            Value::UInt(NAME as u64),
            Value::Str("\t**Alpha     Beta!!!\n".to_string()),
        ));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.name, "Alpha Beta");
        assert!(parsed.config_entry.unwrap().starts_with("[[Alpha Beta]]"));
    }

    #[test]
    fn parse_retains_optional_stack_implementation_and_version() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((
            Value::UInt(TRANSPORT_IMPL as u64),
            Value::Str("Reticulum".into()),
        ));
        entries.push((
            Value::UInt(TRANSPORT_VERS as u64),
            Value::Str("1.5.5".into()),
        ));
        let parsed = parse_interface_announce(
            &pack_discovery_entries(entries),
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();
        assert_eq!(parsed.impl_name.as_deref(), Some("Reticulum"));
        assert_eq!(parsed.impl_version.as_deref(), Some("1.5.5"));

        let legacy = parse_interface_announce(
            &build_discovery_app_data("BackboneInterface", Some("example.com")),
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();
        assert_eq!(legacy.impl_name, None);
        assert_eq!(legacy.impl_version, None);
    }

    #[test]
    fn parse_reads_announced_stamp_costs() {
        // 9b464382: `quantize_cost(unpacked[DST_COST])` when present.
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(DST_COST as u64), Value::Float(23.5)));
        entries.push((Value::UInt(PR_COST as u64), Value::UInt(15)));
        let parsed = parse_interface_announce(
            &pack_discovery_entries(entries),
            &[0x11; 16],
            1,
            StampCost::ZERO,
            NOW,
        )
        .unwrap();
        assert_eq!(parsed.dst_cost, Some(StampCost::from_f64(23.5)));
        assert_eq!(parsed.pr_cost, Some(StampCost::from_whole(15)));

        let legacy = parse_interface_announce(
            &build_discovery_app_data("BackboneInterface", Some("example.com")),
            &[0x11; 16],
            1,
            StampCost::ZERO,
            NOW,
        )
        .unwrap();
        assert_eq!((legacy.dst_cost, legacy.pr_cost), (None, None));

        // Upstream's quantize_cost raises on a non-number, failing the decode.
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(PR_COST as u64), Value::Str("cheap".into())));
        assert!(parse_interface_announce(
            &pack_discovery_entries(entries),
            &[0x11; 16],
            1,
            StampCost::ZERO,
            NOW,
        )
        .is_none());
    }

    #[test]
    fn parse_falls_back_when_discovered_interface_name_sanitizes_empty() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.retain(|(key, _)| key.as_uint() != Some(NAME as u64));
        entries.push((Value::UInt(NAME as u64), Value::Str("!!!".to_string())));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.name, "Discovered BackboneInterface");
    }

    #[test]
    fn parse_falls_back_when_discovered_interface_name_is_nil() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.retain(|(key, _)| key.as_uint() != Some(NAME as u64));
        entries.push((Value::UInt(NAME as u64), Value::Nil));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.name, "Discovered BackboneInterface");
    }

    #[test]
    fn parse_rejects_invalid_discovered_interface_field_types() {
        for (field, replacement) in [
            (TRANSPORT, Value::Str("yes".to_string())),
            (LATITUDE, Value::Str("45.0".to_string())),
            (LONGITUDE, Value::Str("9.0".to_string())),
            (HEIGHT, Value::Str("100".to_string())),
            (INTERFACE_TYPE, Value::UInt(123)),
            (REACHABLE_ON, Value::UInt(123)),
        ] {
            let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
            entries.retain(|(key, _)| key.as_uint() != Some(field as u64));
            entries.push((Value::UInt(field as u64), replacement));
            let app_data = pack_discovery_entries(entries);

            let parsed = parse_interface_announce(
                &app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::ZERO,
                NOW,
            );

            assert!(parsed.is_none(), "field {field} should reject invalid type");
        }
    }

    #[test]
    fn parse_rejects_invalid_transport_id_length() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.retain(|(key, _)| key.as_uint() != Some(TRANSPORT_ID as u64));
        entries.push((Value::UInt(TRANSPORT_ID as u64), Value::Bin(vec![0x42; 15])));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        );

        assert!(parsed.is_none());
    }

    #[test]
    fn parse_accepts_valid_string_ifac_fields() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(IFAC_NETNAME as u64), Value::Str("mynet".into())));
        entries.push((Value::UInt(IFAC_NETKEY as u64), Value::Str("secret".into())));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.ifac_netname.as_deref(), Some("mynet"));
        assert_eq!(parsed.ifac_netkey.as_deref(), Some("secret"));
    }

    #[test]
    fn parse_drops_nonsensical_ifac_fields() {
        for value in [
            Value::UInt(123),
            Value::Bool(true),
            Value::Nil,
            Value::Str("None".into()),
            Value::Str(String::new()),
        ] {
            let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
            entries.push((Value::UInt(IFAC_NETNAME as u64), value.clone()));
            entries.push((Value::UInt(IFAC_NETKEY as u64), value));
            let app_data = pack_discovery_entries(entries);

            let parsed = parse_interface_announce(
                &app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::ZERO,
                NOW,
            )
            .unwrap();

            assert_eq!(parsed.ifac_netname, None);
            assert_eq!(parsed.ifac_netkey, None);
        }
    }

    #[test]
    fn sanitize_persisted_ifac_drops_none_and_empty() {
        assert_eq!(
            sanitize_persisted_ifac(Some("net".into())),
            Some("net".into())
        );
        assert_eq!(sanitize_persisted_ifac(Some("None".into())), None);
        assert_eq!(sanitize_persisted_ifac(Some(String::new())), None);
        assert_eq!(sanitize_persisted_ifac(None), None);
    }

    #[test]
    fn parse_accepts_exact_operator_lxmf_address() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(OP_ADDR as u64), Value::Bin(vec![0x5a; 16])));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.operator_lxmf_address, Some([0x5a; 16]));
    }

    #[test]
    fn parse_rejects_non_binary_operator_lxmf_address() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(OP_ADDR as u64), Value::Str("5a".repeat(16))));
        let app_data = pack_discovery_entries(entries);

        assert!(parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW
        )
        .is_none());
    }

    #[test]
    fn parse_ignores_operator_lxmf_address_with_wrong_length() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.push((Value::UInt(OP_ADDR as u64), Value::Bin(vec![0x5a; 15])));
        let app_data = pack_discovery_entries(entries);

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.operator_lxmf_address, None);
    }

    #[test]
    fn unsafe_discovery_endpoints_are_retained_without_autoconnect_config() {
        for address in ["example.onion", "127.0.0.1", "0.0.0.0"] {
            let app_data = build_discovery_app_data("BackboneInterface", Some(address));
            let parsed = parse_interface_announce(
                &app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::ZERO,
                NOW,
            )
            .unwrap();

            assert_eq!(parsed.reachable_on.as_deref(), Some(address));
            assert_eq!(parsed.config_entry, None, "{address} must not autoconnect");
        }
    }

    #[test]
    fn transport_autoconnect_mode_marks_transport_discovery_config_as_gateway() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        apply_transport_autoconnect_mode(&mut parsed, true, None);

        let config_entry = parsed.config_entry.unwrap();
        assert!(config_entry.contains("  enabled = yes\n  interface_mode = gateway\n"));
    }

    #[test]
    fn configured_autoconnect_mode_overrides_transport_fallback() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        apply_transport_autoconnect_mode(&mut parsed, true, Some(crate::constants::MODE_BOUNDARY));

        let config_entry = parsed.config_entry.unwrap();
        assert!(config_entry.contains("  enabled = yes\n  interface_mode = boundary\n"));
    }

    #[test]
    fn transport_autoconnect_mode_does_not_modify_non_transport_contexts() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();
        let original = parsed.config_entry.clone();

        apply_transport_autoconnect_mode(&mut parsed, false, None);

        assert_eq!(parsed.config_entry, original);
    }

    #[test]
    fn transport_autoconnect_mode_does_not_modify_non_transport_announces() {
        let mut entries = discovery_entries("BackboneInterface", Some("example.com"));
        entries.retain(|(key, _)| key.as_uint() != Some(TRANSPORT as u64));
        entries.push((Value::UInt(TRANSPORT as u64), Value::Bool(false)));
        let app_data = pack_discovery_entries(entries);
        let mut parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();
        let original = parsed.config_entry.clone();

        apply_transport_autoconnect_mode(&mut parsed, true, None);

        assert_eq!(parsed.config_entry, original);
    }

    #[test]
    fn transport_autoconnect_mode_preserves_existing_interface_mode() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("example.com"));
        let mut parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();
        let config_entry = parsed.config_entry.as_mut().unwrap();
        config_entry.push_str("\n  interface_mode = access_point");
        let original = parsed.config_entry.clone();

        apply_transport_autoconnect_mode(&mut parsed, true, None);

        assert_eq!(parsed.config_entry, original);
    }

    #[test]
    fn parse_yggdrasil_reachable_on_keeps_record_without_config_entry() {
        let app_data = build_discovery_app_data("BackboneInterface", Some("200:1234::1"));

        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.reachable_on.as_deref(), Some("200:1234::1"));
        assert!(parsed.config_entry.is_none());
    }

    #[test]
    fn parse_accepts_supported_discovered_interface_types() {
        for interface_type in [
            "BackboneInterface",
            "TCPServerInterface",
            "I2PInterface",
            "RNodeInterface",
            "WeaveInterface",
            "KISSInterface",
        ] {
            let app_data = build_discovery_app_data(interface_type, Some("example.com"));

            let parsed = parse_interface_announce(
                &app_data,
                &[0x11; 16],
                1,
                crate::stamp::StampCost::ZERO,
                NOW,
            );

            assert!(
                parsed.is_some(),
                "{interface_type} should be accepted as a discoverable interface type"
            );
        }
    }

    #[test]
    fn i2p_discovery_config_entry_uses_b32_hostname() {
        let app_data = build_discovery_app_data("I2PInterface", Some("example"));
        let parsed = parse_interface_announce(
            &app_data,
            &[0x11; 16],
            1,
            crate::stamp::StampCost::ZERO,
            NOW,
        )
        .unwrap();

        assert_eq!(parsed.reachable_on.as_deref(), Some("example"));
        assert!(parsed
            .config_entry
            .as_deref()
            .unwrap()
            .contains("peers = example.b32.i2p\n"));
    }

    #[test]
    fn test_hex() {
        assert_eq!(hex(&[0x00, 0xff, 0x12]), "00ff12");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn test_compute_discovery_hash() {
        let transport_id = [0x42u8; 16];
        let name = "TestInterface";
        let hash = compute_discovery_hash(&transport_id, name);

        // Should be deterministic
        let hash2 = compute_discovery_hash(&transport_id, name);
        assert_eq!(hash, hash2);

        // Different name should give different hash
        let hash3 = compute_discovery_hash(&transport_id, "OtherInterface");
        assert_ne!(hash, hash3);
    }

    #[test]
    fn test_is_ip_address() {
        assert!(is_ip_address("192.168.1.1"));
        assert!(is_ip_address("::1"));
        assert!(is_ip_address("2001:db8::1"));
        assert!(!is_ip_address("not-an-ip"));
        assert!(!is_ip_address("hostname.example.com"));
    }

    #[test]
    fn test_is_hostname() {
        assert!(is_hostname("example.com"));
        assert!(is_hostname("sub.example.com"));
        assert!(is_hostname("my-node"));
        assert!(is_hostname("my-node.example.com"));
        assert!(!is_hostname(""));
        assert!(!is_hostname("-invalid"));
        assert!(!is_hostname("invalid-"));
        assert!(!is_hostname("a".repeat(300).as_str()));
    }

    #[test]
    fn test_discovered_status() {
        let now = NOW;

        let mut iface = DiscoveredInterface {
            dst_cost: None,
            pr_cost: None,
            interface_type: "TestInterface".into(),
            impl_name: None,
            impl_version: None,
            transport: true,
            name: "Test".into(),
            discovered: now,
            last_heard: now,
            heard_count: 0,
            status: DiscoveredStatus::Available,
            stamp: vec![],
            stamp_value: crate::stamp::StampValue::from_whole(14),
            transport_id: [0u8; 16],
            network_id: [0u8; 16],
            hops: 0,
            latitude: None,
            longitude: None,
            height: None,
            operator_lxmf_address: None,
            reachable_on: None,
            port: None,
            frequency: None,
            bandwidth: None,
            spreading_factor: None,
            coding_rate: None,
            modulation: None,
            channel: None,
            ifac_netname: None,
            ifac_netkey: None,
            config_entry: None,
            discovery_hash: [0u8; 32],
        };

        // Fresh interface should be available
        assert_eq!(iface.compute_status(now), DiscoveredStatus::Available);

        // 25 hours old should be unknown
        iface.last_heard = now - THRESHOLD_UNKNOWN - 3600.0;
        assert_eq!(iface.compute_status(now), DiscoveredStatus::Unknown);

        // 4 days old should be stale
        iface.last_heard = now - THRESHOLD_STALE - 3600.0;
        assert_eq!(iface.compute_status(now), DiscoveredStatus::Stale);
    }
}
