use super::*;
use crate::packet::PacketFlags;

pub(super) fn make_config(transport_enabled: bool) -> TransportConfig {
    TransportConfig {
        transport_enabled,
        identity_hash: if transport_enabled {
            Some([0x42; 16])
        } else {
            None
        },
        local_hops_delta: 0,
        prefer_shorter_path: false,
        max_paths_per_destination: 1,
        unresponsive_path_recovery: crate::transport::types::UnresponsivePathRecovery::Native,
        packet_hashlist_max_entries: constants::HASHLIST_MAXSIZE,
        packet_hashlist_allocation: crate::transport::types::PacketHashlistAllocation::Eager,
        max_discovery_pr_tags: constants::MAX_PR_TAGS,
        max_path_destinations: usize::MAX,
        max_tunnel_destinations_total: usize::MAX,
        max_reverse_entries: crate::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
        max_link_entries: crate::transport::types::DEFAULT_MAX_LINK_ENTRIES,
        destination_timeout_secs: constants::DESTINATION_TIMEOUT,
        announce_table_ttl_secs: constants::ANNOUNCE_TABLE_TTL,
        announce_table_max_bytes: constants::ANNOUNCE_TABLE_MAX_BYTES,
        announce_sig_cache_enabled: true,
        announce_sig_cache_max_entries: constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
        announce_sig_cache_ttl_secs: constants::ANNOUNCE_SIG_CACHE_TTL,
        announce_queue_max_entries: 256,
        announce_queue_max_interfaces: 1024,
    }
}

/// An engine that accepts unstamped announces, path requests and link
/// requests. Stamps are enforced by default since upstream e2b846b6; most
/// engine tests feed unstamped traffic and are about something else, while
/// enforcement has tests of its own on [`TransportEngine::new`].
pub(super) fn unenforced_engine(config: TransportConfig) -> TransportEngine {
    let mut engine = TransportEngine::new(config);
    engine.set_stamp_requirements(StampRequirements {
        enforced: false,
        ..StampRequirements::default()
    });
    engine
}

pub(super) fn make_interface(id: u64, mode: u8) -> InterfaceInfo {
    InterfaceInfo {
        stamp_costs: Default::default(),
        id: InterfaceId(id),
        name: String::from("test"),
        mode,
        gravity: 0,
        recursive_prs: false,
        announces_from_internal: true,
        announces_to_internal: None,
        out_capable: true,
        in_capable: true,
        bitrate: None,
        airtime_profile: None,
        announce_rate_target: None,
        announce_rate_grace: 0,
        announce_rate_penalty: 0.0,
        announce_cap: constants::ANNOUNCE_CAP,
        is_local_client: false,
        wants_tunnel: false,
        shared_medium: false,
        hop_limiter: None,
        tunnel_id: None,
        mtu: constants::MTU as u32,
        mtu_upgradable: false,
        ingress_control: crate::transport::types::IngressControlConfig::disabled(),
        ia_freq: 0.0,
        ia_samples: 0,
        ip_freq: 0.0,
        op_freq: 0.0,
        op_samples: 0,
        started: 0.0,
    }
}

fn make_announce_entry(dest_hash: [u8; 16], timestamp: f64, fill_len: usize) -> AnnounceEntry {
    AnnounceEntry {
        timestamp,
        retransmit_timeout: timestamp,
        retries: 0,
        received_from: [0xAA; 16],
        hops: 2,
        packet_raw: vec![0x01; fill_len],
        packet_data: vec![0x02; fill_len],
        destination_hash: dest_hash,
        context_flag: 0,
        local_rebroadcasts: 0,
        block_rebroadcasts: false,
        attached_interface: None,
        packet_hash: [0; 32],
        blocked_interfaces: Default::default(),
    }
}

pub(super) fn make_path_entry(
    timestamp: f64,
    hops: u8,
    receiving_interface: InterfaceId,
    next_hop: [u8; 16],
) -> PathEntry {
    PathEntry {
        timestamp,
        next_hop,
        hops,
        expires: timestamp + 10_000.0,
        random_blobs: Vec::new(),
        receiving_interface,
        packet_hash: [0; 32],
        used: 0.0,
        announce_raw: None,
    }
}

fn make_unique_tag(dest_hash: [u8; 16], tag: &[u8]) -> [u8; 32] {
    let mut unique_tag = [0u8; 32];
    let tag_len = tag.len().min(16);
    unique_tag[..16].copy_from_slice(&dest_hash);
    unique_tag[16..16 + tag_len].copy_from_slice(&tag[..tag_len]);
    unique_tag
}

pub(super) fn make_random_blob(timebase: u64) -> [u8; 10] {
    let mut blob = [0u8; 10];
    let bytes = timebase.to_be_bytes();
    blob[5..10].copy_from_slice(&bytes[3..8]);
    blob
}

#[test]
fn test_empty_engine() {
    let engine = unenforced_engine(make_config(false));
    assert!(!engine.has_path(&[0; 16]));
    assert!(engine.hops_to(&[0; 16]).is_none());
    assert!(engine.next_hop(&[0; 16]).is_none());
}

#[test]
fn test_register_deregister_interface() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    assert!(engine.interfaces.contains_key(&InterfaceId(1)));

    engine.deregister_interface(InterfaceId(1));
    assert!(!engine.interfaces.contains_key(&InterfaceId(1)));
}

#[test]
fn test_deregister_interface_removes_announce_queue_state() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0x01; 100].into(),
        [0xAA; 16],
        2,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0x02; 100].into(),
        [0xBB; 16],
        3,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    assert_eq!(engine.announce_queue_count(), 1);

    engine.deregister_interface(InterfaceId(1));
    assert_eq!(engine.announce_queue_count(), 0);
}

/// "When the interface they arrived on disappears, the held announces are
/// simply dropped and forgotten" (the upstream manual's ingress and burst
/// control section, 9d67be9a): a client that floods new destinations and
/// disconnects gets none of them into the path table.
#[test]
fn test_deregister_interface_drops_its_held_announces() {
    use crate::transport::ingress_control::HeldAnnounce;
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let held = |iface: u64| HeldAnnounce {
        raw: vec![0; 10],
        hops: 1,
        receiving_interface: InterfaceId(iface),
        rx: RxMetadata::default(),
        timestamp: 0.0,
    };
    let config = crate::transport::types::IngressControlConfig::enabled();
    engine
        .ingress_control
        .hold_announce(InterfaceId(1), &config, [0x01; 16], held(1));
    engine
        .ingress_control
        .hold_announce(InterfaceId(2), &config, [0x02; 16], held(2));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);

    engine.deregister_interface(InterfaceId(1));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert_eq!(engine.held_announce_count(&InterfaceId(2)), 1);
}

#[test]
fn test_deregister_interface_removes_transport_state() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let destination_hash = [0x11; 16];
    engine.inject_path(
        destination_hash,
        PathEntry {
            timestamp: 1000.0,
            next_hop: [0x22; 16],
            hops: 2,
            expires: 2000.0,
            random_blobs: Vec::new(),
            receiving_interface: InterfaceId(1),
            packet_hash: [0x33; 32],
            announce_raw: None,
            used: 0.0,
        },
    );
    engine.routes.reverse.insert(
        [0x44; 16],
        tables::ReverseEntry {
            receiving_interface: InterfaceId(2),
            outbound_interface: InterfaceId(1),
            timestamp: 1000.0,
        },
    );
    engine.register_link(
        [0x55; 16],
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0x66; 16],
            next_hop_interface: InterfaceId(1),
            remaining_hops: 1,
            received_interface: InterfaceId(2),
            taken_hops: 1,
            destination_hash,
            validated: true,
            proof_timeout: 1100.0,
            traffic: 0,
        },
    );
    engine.register_link(
        [0x77; 16],
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0x88; 16],
            next_hop_interface: InterfaceId(1),
            remaining_hops: 1,
            received_interface: InterfaceId(2),
            taken_hops: 1,
            destination_hash,
            validated: false,
            proof_timeout: 1100.0,
            traffic: 0,
        },
    );

    assert_eq!(engine.path_table_count(), 1);
    assert_eq!(engine.reverse_table_count(), 1);
    assert_eq!(engine.link_table_count(), 2);
    assert_eq!(engine.active_link_count(), 1);

    engine.deregister_interface(InterfaceId(1));

    assert_eq!(engine.path_table_count(), 0);
    assert_eq!(engine.reverse_table_count(), 0);
    assert_eq!(engine.link_table_count(), 0);
    assert_eq!(engine.active_link_count(), 0);
}

#[test]
fn test_deregister_interface_preserves_other_announce_queues() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0x01; 100].into(),
        [0xAA; 16],
        2,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0x02; 100].into(),
        [0xAB; 16],
        3,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(2),
        vec![0x03; 100].into(),
        [0xBA; 16],
        2,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(2),
        vec![0x04; 100].into(),
        [0xBB; 16],
        3,
        0.0,
        0.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );

    engine.deregister_interface(InterfaceId(1));
    assert_eq!(engine.announce_queue_count(), 1);
    assert_eq!(engine.nonempty_announce_queue_count(), 1);
}

#[test]
fn test_register_deregister_destination() {
    let mut engine = unenforced_engine(make_config(false));
    let dest = [0x11; 16];
    engine.register_destination(dest, constants::DESTINATION_SINGLE);
    assert!(engine.local_destinations.contains_key(&dest));

    engine.deregister_destination(&dest);
    assert!(!engine.local_destinations.contains_key(&dest));
}

#[test]
fn test_path_state() {
    let mut engine = unenforced_engine(make_config(false));
    let dest = [0x22; 16];

    assert!(!engine.path_is_unresponsive(&dest));
    // Upstream 41260ea1 `get_path_state`: unknown when not marked.
    assert_eq!(engine.path_state(&dest), constants::STATE_UNKNOWN);

    engine.mark_path_unresponsive(&dest, None);
    assert!(engine.path_is_unresponsive(&dest));
    assert_eq!(engine.path_state(&dest), constants::STATE_UNRESPONSIVE);

    engine.mark_path_responsive(&dest, 1000.0);
    assert!(!engine.path_is_unresponsive(&dest));
    assert_eq!(engine.path_state(&dest), constants::STATE_RESPONSIVE);
}

#[test]
fn test_announce_clears_stale_path_state_for_unknown_destination() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x61; 32]));
    let dest_hash = destination_hash("pathfix", &["announce"], Some(identity.hash()));
    let name_h = name_hash("pathfix", &["announce"]);
    let random_hash = [0x24u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    engine.mark_path_unresponsive(&dest_hash, None);
    assert!(engine.path_is_unresponsive(&dest_hash));
    assert!(!engine.has_path(&dest_hash));

    let mut rng = rns_crypto::FixedRng::new(&[0x62; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    assert!(engine.has_path(&dest_hash));
    assert!(
        !engine.path_is_unresponsive(&dest_hash),
        "stale path state should be cleared for newly installed paths"
    );
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::PathUpdated {
            destination_hash,
            interface,
            ..
        } if *destination_hash == dest_hash && *interface == InterfaceId(1)
    )));
}

#[test]
fn test_duplicate_announce_from_second_interface_uses_existing_path() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x63; 32]));
    let dest_hash = destination_hash("dedup", &["announce"], Some(identity.hash()));
    let name_h = name_hash("dedup", &["announce"]);
    let random_hash = [0x25u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x64; 32]);
    let first_actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );
    assert!(first_actions.iter().any(|action| matches!(
        action,
        TransportAction::PathUpdated {
            destination_hash,
            interface,
            ..
        } if *destination_hash == dest_hash && *interface == InterfaceId(1)
    )));

    let second_actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(2),
            now: 1000.1,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );

    assert!(!second_actions.iter().any(|action| matches!(
        action,
        TransportAction::PathUpdated {
            destination_hash,
            interface,
            ..
        } if *destination_hash == dest_hash && *interface == InterfaceId(2)
    )));
    let path = engine
        .paths
        .table
        .get(&dest_hash)
        .and_then(|set| set.primary())
        .expect("first announce should install a path");
    assert_eq!(path.receiving_interface, InterfaceId(1));

    let mut higher_gravity = make_interface(2, constants::MODE_FULL);
    higher_gravity.gravity = 1;
    engine.register_interface(higher_gravity);
    let third_actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(2),
            now: 1000.2,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );

    assert!(third_actions.iter().any(|action| matches!(
        action,
        TransportAction::PathUpdated {
            destination_hash,
            interface,
            ..
        } if *destination_hash == dest_hash && *interface == InterfaceId(2)
    )));
    let path = engine
        .paths
        .table
        .get(&dest_hash)
        .and_then(|set| set.primary())
        .expect("higher-gravity reception should become primary");
    assert_eq!(path.receiving_interface, InterfaceId(2));
}

/// An announce relayed by `transport_id`, as a neighbour transport node
/// rebroadcasts it: HEADER_2, one hop on the wire.
fn relayed_dedup_announce(transport_id: [u8; 16], timebase: u64) -> ([u8; 16], Vec<u8>) {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x71; 32]));
    let dest_hash = destination_hash("dedup", &["rebroadcast"], Some(identity.hash()));
    let name_h = name_hash("dedup", &["rebroadcast"]);
    let (announce_data, _) = AnnounceData::pack(
        &identity,
        &dest_hash,
        &name_h,
        &make_random_blob(timebase),
        None,
        None,
    )
    .unwrap();
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        1,
        &dest_hash,
        Some(&transport_id),
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();
    (dest_hash, packet.raw.to_vec())
}

/// Receive `raw` on `iface` at `now`.
fn receive_on(engine: &mut TransportEngine, raw: &[u8], iface: u64, now: f64) {
    let mut rng = rns_crypto::FixedRng::new(&[0x72; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw,
            iface: InterfaceId(iface),
            now,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );
}

/// The interfaces the next announce retransmission goes out on.
fn retransmitted_on(engine: &mut TransportEngine, now: f64) -> Vec<u64> {
    let mut rng = rns_crypto::FixedRng::new(&[0x73; 32]);
    let mut sent: Vec<u64> = engine
        .tick(now, &mut rng)
        .iter()
        .filter_map(|action| match action {
            TransportAction::SendOnInterface { interface, .. } => Some(interface.0),
            _ => None,
        })
        .collect();
    sent.sort_unstable();
    sent
}

fn dedup_engine(shared_medium_iface: Option<u64>) -> TransportEngine {
    let mut engine = unenforced_engine(make_config(true));
    for id in 1..=3 {
        let mut info = make_interface(id, constants::MODE_FULL);
        info.shared_medium = shared_medium_iface == Some(id);
        engine.register_interface(info);
    }
    engine
}

// Upstream da368e05: a copy of an announce already waiting for rebroadcast,
// heard on another interface, means the neighbour there has it; the
// rebroadcast skips that interface.
#[test]
fn an_announce_heard_again_while_waiting_is_not_rebroadcast_to_that_interface() {
    let mut engine = dedup_engine(None);
    let (dest_hash, first) = relayed_dedup_announce([0xA1; 16], 1000);
    let (_, second) = relayed_dedup_announce([0xB2; 16], 1000);

    receive_on(&mut engine, &first, 1, 1000.0);
    receive_on(&mut engine, &second, 2, 1000.1);

    let path = engine.paths.table[&dest_hash].primary().unwrap();
    assert_eq!(path.receiving_interface, InterfaceId(1));
    assert_eq!(retransmitted_on(&mut engine, 1010.0), vec![1, 3]);
}

#[test]
fn an_announce_heard_again_on_a_shared_medium_is_still_rebroadcast_there() {
    let mut engine = dedup_engine(Some(2));
    let (_, first) = relayed_dedup_announce([0xA1; 16], 1000);
    let (_, second) = relayed_dedup_announce([0xB2; 16], 1000);

    receive_on(&mut engine, &first, 1, 1000.0);
    receive_on(&mut engine, &second, 2, 1000.1);

    assert_eq!(retransmitted_on(&mut engine, 1010.0), vec![1, 2, 3]);
}

#[test]
fn a_newer_announce_replacing_the_waiting_one_starts_without_blocked_interfaces() {
    let mut engine = dedup_engine(None);
    let (_, first) = relayed_dedup_announce([0xA1; 16], 1000);
    let (_, second) = relayed_dedup_announce([0xB2; 16], 1000);
    let (_, newer) = relayed_dedup_announce([0xA1; 16], 1001);

    receive_on(&mut engine, &first, 1, 1000.0);
    receive_on(&mut engine, &second, 2, 1000.1);
    receive_on(&mut engine, &newer, 1, 1000.2);

    assert_eq!(retransmitted_on(&mut engine, 1010.0), vec![1, 2, 3]);
}

#[test]
fn test_boundary_exempts_unresponsive() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_BOUNDARY));
    let dest = [0xB1; 16];

    // Marking via a boundary interface should be skipped
    engine.mark_path_unresponsive(&dest, Some(InterfaceId(1)));
    assert!(!engine.path_is_unresponsive(&dest));
}

#[test]
fn test_non_boundary_marks_unresponsive() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let dest = [0xB2; 16];

    // Marking via a non-boundary interface should work
    engine.mark_path_unresponsive(&dest, Some(InterfaceId(1)));
    assert!(engine.path_is_unresponsive(&dest));
}

#[test]
fn test_expire_path() {
    let mut engine = unenforced_engine(make_config(false));
    let dest = [0x33; 16];

    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 1000.0,
                next_hop: [0; 16],
                hops: 2,
                expires: 9999.0,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(1),
                packet_hash: [0; 32],
                announce_raw: None,
                used: 0.0,
            },
            1,
        ),
    );

    assert!(engine.has_path(&dest));
    engine.expire_path(&dest);
    // Path still exists but expires = 0
    assert!(engine.has_path(&dest));
    assert_eq!(engine.paths.table[&dest].primary().unwrap().expires, 0.0);
}

#[test]
fn test_link_table_operations() {
    let mut engine = unenforced_engine(make_config(false));
    let link_id = [0x44; 16];

    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 100.0,
            next_hop_transport_id: [0; 16],
            next_hop_interface: InterfaceId(1),
            remaining_hops: 3,
            received_interface: InterfaceId(2),
            taken_hops: 2,
            destination_hash: [0xAA; 16],
            validated: false,
            proof_timeout: 200.0,
            traffic: 0,
        },
    );

    assert!(engine.routes.links.contains_key(&link_id));
    assert!(!engine.routes.links[&link_id].validated);

    engine.validate_link(&link_id);
    assert!(engine.routes.links[&link_id].validated);

    engine.remove_link(&link_id);
    assert!(!engine.routes.links.contains_key(&link_id));
}

#[test]
fn test_lrproof_routes_from_originating_side_via_link_table() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let link_id = [0x44; 16];
    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 100.0,
            next_hop_transport_id: [0xAA; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 3,
            received_interface: InterfaceId(1),
            taken_hops: 1,
            destination_hash: [0xBB; 16],
            validated: false,
            proof_timeout: 200.0,
            traffic: 0,
        },
    );

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_PROOF,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &link_id,
        None,
        constants::CONTEXT_LRPROOF,
        &[0xCC; 64],
    )
    .unwrap();
    let mut rng = rns_crypto::FixedRng::new(&[0x33; 32]);

    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 101.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    assert!(matches!(
        engine
            .link_table_ref()
            .get(&link_id)
            .map(|entry| entry.validated),
        Some(true)
    ));
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::LinkEstablished {
            link_id: established,
            interface: InterfaceId(2),
        } if *established == link_id
    )));
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::SendOnInterface {
            interface: InterfaceId(2),
            ..
        }
    )));
}

fn lrproof_rebalance_fixture() -> (TransportEngine, [u8; 16], [u8; 16], [u8; 32], Vec<u8>) {
    use rns_crypto::ed25519::Ed25519PrivateKey;

    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let link_id = [0x44; 16];
    let destination_hash = [0xBB; 16];
    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 100.0,
            next_hop_transport_id: [0xAA; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 3,
            received_interface: InterfaceId(1),
            taken_hops: 1,
            destination_hash,
            validated: false,
            proof_timeout: 200.0,
            traffic: 0,
        },
    );
    engine.inject_path(
        destination_hash,
        PathEntry {
            timestamp: 99.0,
            next_hop: [0xAA; 16],
            hops: 3,
            expires: 999.0,
            random_blobs: Vec::new(),
            receiving_interface: InterfaceId(2),
            packet_hash: [0xCC; 32],
            announce_raw: None,
            used: 0.0,
        },
    );

    let mut key_rng = rns_crypto::FixedRng::new(&[0x51; 128]);
    let signing_key = Ed25519PrivateKey::generate(&mut key_rng);
    let signing_public = signing_key.public_key().public_bytes();
    let proof = crate::link::handshake::build_lrproof(
        &link_id,
        &[0x22; 32],
        &signing_public,
        &signing_key,
        None,
        crate::link::LinkMode::Aes256Cbc,
    );
    (engine, link_id, destination_hash, signing_public, proof)
}

#[test]
fn valid_lrproof_rebalances_relay_link_and_destination_path() {
    let (mut engine, link_id, destination_hash, signing_public, proof) =
        lrproof_rebalance_fixture();

    assert!(engine.rebalance_link_path_from_lrproof(
        &link_id,
        5,
        InterfaceId(2),
        &proof,
        &signing_public,
    ));

    assert_eq!(engine.routes.links[&link_id].remaining_hops, 5);
    assert_eq!(engine.hops_to(&destination_hash), Some(5));

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        4,
        &link_id,
        None,
        constants::CONTEXT_LRPROOF,
        &proof,
    )
    .unwrap();
    let mut inbound_rng = rns_crypto::FixedRng::new(&[0x61; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(2),
            now: 101.0,
            rx: RxMetadata::default(),
        },
        &mut inbound_rng,
    );
    assert!(engine.routes.links[&link_id].validated);
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::SendOnInterface {
            interface: InterfaceId(1),
            ..
        }
    )));
}

fn lrproof_packet(link_id: &[u8; 16], hops: u8, proof: &[u8]) -> RawPacket {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        hops,
        link_id,
        None,
        constants::CONTEXT_LRPROOF,
        proof,
    )
    .unwrap()
}

fn handle_lrproof(
    engine: &mut TransportEngine,
    packet: &RawPacket,
    now: f64,
) -> Vec<TransportAction> {
    let mut rng = rns_crypto::FixedRng::new(&[0x61; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(2),
            now,
            rx: RxMetadata::default(),
        },
        &mut rng,
    )
}

#[test]
fn a_transported_lrproof_is_picked_only_when_the_engine_would_transport_it() {
    let (engine, link_id, destination_hash, _, proof) = lrproof_rebalance_fixture();
    // Two hops on the wire are three on arrival: the link's remaining hops.
    let matched = DecodedPacket::unpack(&lrproof_packet(&link_id, 2, &proof).raw).unwrap();
    let candidate = engine
        .decoded_transported_lrproof(&matched, InterfaceId(2))
        .expect("a proof from the next hop with the expected hops");
    assert_eq!(
        (candidate.0, candidate.1, candidate.2),
        (link_id, destination_hash, 3)
    );
    assert_eq!(candidate.3, proof);
    assert!(engine
        .decoded_transported_lrproof(&matched, InterfaceId(1))
        .is_none());
    let mismatched = DecodedPacket::unpack(&lrproof_packet(&link_id, 4, &proof).raw).unwrap();
    assert!(engine
        .decoded_transported_lrproof(&mismatched, InterfaceId(2))
        .is_none());
}

#[test]
fn a_valid_transported_lrproof_refreshes_the_destination_path() {
    let (mut engine, link_id, destination_hash, signing_public, proof) =
        lrproof_rebalance_fixture();
    engine.mark_path_unresponsive(&destination_hash, None);
    assert!(TransportEngine::lrproof_is_valid(
        &link_id,
        &proof,
        &signing_public
    ));
    engine.set_lrproof_verdict(link_id, true);

    let actions = handle_lrproof(&mut engine, &lrproof_packet(&link_id, 2, &proof), 500.0);
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::SendOnInterface {
            interface: InterfaceId(1),
            ..
        }
    )));
    assert!(engine.routes.links[&link_id].validated);
    // Transport.mark_path_responsive: as fresh as a new announce.
    let path = engine.paths.table[&destination_hash].primary().unwrap();
    assert_eq!(path.timestamp, 500.0);
    assert_eq!(path.expires, 500.0 + constants::PATHFINDER_E);
    assert_eq!(path.used, 500.0);
    assert!(!engine.path_is_unresponsive(&destination_hash));
}

#[test]
fn an_invalid_transported_lrproof_is_dropped_as_a_protocol_violation() {
    use rns_crypto::ed25519::Ed25519PrivateKey;
    let (mut engine, link_id, destination_hash, _, proof) = lrproof_rebalance_fixture();
    let mut other_rng = rns_crypto::FixedRng::new(&[0x52; 128]);
    let other_public = Ed25519PrivateKey::generate(&mut other_rng)
        .public_key()
        .public_bytes();
    assert!(!TransportEngine::lrproof_is_valid(
        &link_id,
        &proof,
        &other_public
    ));
    engine.set_lrproof_verdict(link_id, false);

    let actions = handle_lrproof(&mut engine, &lrproof_packet(&link_id, 2, &proof), 500.0);
    assert!(!actions
        .iter()
        .any(|action| matches!(action, TransportAction::SendOnInterface { .. })));
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::ProtocolViolation {
            interface: InterfaceId(2)
        }
    )));
    assert!(!engine.routes.links[&link_id].validated);
    assert_eq!(
        engine.paths.table[&destination_hash]
            .primary()
            .unwrap()
            .timestamp,
        99.0
    );

    // Without a verdict the proof is routed as before, and nothing is
    // refreshed: the engine alone cannot recall the identity.
    let actions = handle_lrproof(&mut engine, &lrproof_packet(&link_id, 2, &proof), 501.0);
    assert!(actions
        .iter()
        .any(|action| matches!(action, TransportAction::SendOnInterface { .. })));
    assert_eq!(
        engine.paths.table[&destination_hash]
            .primary()
            .unwrap()
            .timestamp,
        99.0
    );
}

#[test]
fn valid_lrproof_rebalances_link_when_destination_path_is_absent() {
    let (mut engine, link_id, destination_hash, signing_public, proof) =
        lrproof_rebalance_fixture();
    assert!(engine.paths.table.remove(&destination_hash).is_some());

    assert!(engine.rebalance_link_path_from_lrproof(
        &link_id,
        5,
        InterfaceId(2),
        &proof,
        &signing_public,
    ));

    assert_eq!(engine.routes.links[&link_id].remaining_hops, 5);
    assert_eq!(engine.hops_to(&destination_hash), None);
}

#[test]
fn relay_rebalance_rejects_invalid_signature_wrong_interface_and_validated_link() {
    let (mut engine, link_id, destination_hash, signing_public, mut proof) =
        lrproof_rebalance_fixture();
    proof[0] ^= 0x01;
    assert!(!engine.rebalance_link_path_from_lrproof(
        &link_id,
        5,
        InterfaceId(2),
        &proof,
        &signing_public,
    ));
    assert_eq!(engine.routes.links[&link_id].remaining_hops, 3);
    assert_eq!(engine.hops_to(&destination_hash), Some(3));

    let (_, _, _, _, valid_proof) = lrproof_rebalance_fixture();
    assert!(!engine.rebalance_link_path_from_lrproof(
        &link_id,
        5,
        InterfaceId(1),
        &valid_proof,
        &signing_public,
    ));
    engine.validate_link(&link_id);
    assert!(!engine.rebalance_link_path_from_lrproof(
        &link_id,
        5,
        InterfaceId(2),
        &valid_proof,
        &signing_public,
    ));
}

#[test]
fn relay_rebalance_candidate_rejects_proof_addressed_to_another_transport() {
    let (engine, link_id, _, _, proof) = lrproof_rebalance_fixture();
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        4,
        &link_id,
        Some(&[0x43; 16]),
        constants::CONTEXT_LRPROOF,
        &proof,
    )
    .unwrap();

    assert!(engine
        .inbound_lrproof_rebalance_candidate(&packet.raw, InterfaceId(2))
        .is_none());
}

#[test]
fn lrproof_hop_mismatch_diagnostic_contains_complete_route_context() {
    let entry = LinkEntry {
        timestamp: 100.0,
        next_hop_transport_id: [0; 16],
        next_hop_interface: InterfaceId(17),
        remaining_hops: 3,
        received_interface: InterfaceId(29),
        taken_hops: 5,
        destination_hash: [0xAA; 16],
        validated: false,
        proof_timeout: 200.0,
        traffic: 0,
    };

    assert_eq!(
        lrproof_hop_mismatch_diagnostic(9, &entry),
        "Received link request proof with hop mismatch (9/3:17->29), not transporting it"
    );
}

#[test]
fn lrproof_hop_mismatch_diagnostic_does_not_confuse_hops_with_interface_ids() {
    let entry = LinkEntry {
        timestamp: 100.0,
        next_hop_transport_id: [0; 16],
        next_hop_interface: InterfaceId(u64::MAX - 1),
        remaining_hops: u8::MAX,
        received_interface: InterfaceId(u64::MAX),
        taken_hops: 0,
        destination_hash: [0xAA; 16],
        validated: false,
        proof_timeout: 200.0,
        traffic: 0,
    };

    assert_eq!(
        lrproof_hop_mismatch_diagnostic(0, &entry),
        alloc::format!(
            "Received link request proof with hop mismatch (0/255:{}->{}), not transporting it",
            u64::MAX - 1,
            u64::MAX
        )
    );
}

#[test]
fn test_packet_filter_drops_plain_announce() {
    let engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet =
        RawPacket::pack(flags, 0, &[0; 16], None, constants::CONTEXT_NONE, b"test").unwrap();
    assert!(!engine.packet_filter(&packet));
}

#[test]
fn test_packet_filter_allows_keepalive() {
    let engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &[0; 16],
        None,
        constants::CONTEXT_KEEPALIVE,
        b"test",
    )
    .unwrap();
    assert!(engine.packet_filter(&packet));
}

#[test]
fn test_packet_filter_drops_high_hop_plain() {
    let engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let mut packet =
        RawPacket::pack(flags, 0, &[0; 16], None, constants::CONTEXT_NONE, b"test").unwrap();
    packet.hops = 2;
    assert!(!engine.packet_filter(&packet));
}

#[test]
fn test_packet_filter_allows_duplicate_single_announce() {
    let mut engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &[0; 16],
        None,
        constants::CONTEXT_NONE,
        &[0xAA; 64],
    )
    .unwrap();

    // Add to hashlist
    engine.packet_hashlist.add(packet.packet_hash);

    // Should still pass filter (duplicate announce for SINGLE allowed)
    assert!(engine.packet_filter(&packet));
}

#[test]
fn test_packet_filter_fifo_eviction_allows_oldest_hash_again() {
    let mut engine = unenforced_engine(make_config(false));
    engine.packet_hashlist = PacketHashlist::new(2);

    let make_packet = |seed: u8| {
        let flags = PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_DATA,
        };
        RawPacket::pack(
            flags,
            0,
            &[seed; 16],
            None,
            constants::CONTEXT_NONE,
            &[seed; 4],
        )
        .unwrap()
    };

    let packet1 = make_packet(1);
    let packet2 = make_packet(2);
    let packet3 = make_packet(3);

    engine.packet_hashlist.add(packet1.packet_hash);
    engine.packet_hashlist.add(packet2.packet_hash);
    assert!(!engine.packet_filter(&packet1));

    engine.packet_hashlist.add(packet3.packet_hash);

    assert!(engine.packet_filter(&packet1));
    assert!(!engine.packet_filter(&packet2));
    assert!(!engine.packet_filter(&packet3));
}

#[test]
fn test_packet_filter_duplicate_does_not_refresh_recency() {
    let mut engine = unenforced_engine(make_config(false));
    engine.packet_hashlist = PacketHashlist::new(2);

    let make_packet = |seed: u8| {
        let flags = PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_DATA,
        };
        RawPacket::pack(
            flags,
            0,
            &[seed; 16],
            None,
            constants::CONTEXT_NONE,
            &[seed; 4],
        )
        .unwrap()
    };

    let packet1 = make_packet(1);
    let packet2 = make_packet(2);
    let packet3 = make_packet(3);

    engine.packet_hashlist.add(packet1.packet_hash);
    engine.packet_hashlist.add(packet2.packet_hash);
    engine.packet_hashlist.add(packet2.packet_hash);
    engine.packet_hashlist.add(packet3.packet_hash);

    assert!(engine.packet_filter(&packet1));
    assert!(!engine.packet_filter(&packet2));
    assert!(!engine.packet_filter(&packet3));
}

#[test]
fn test_tick_retransmits_announce() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let dest = [0x55; 16];
    engine.register_destination(dest, constants::DESTINATION_SINGLE);
    engine.insert_announce_entry(
        dest,
        AnnounceEntry {
            timestamp: 190.0,
            retransmit_timeout: 100.0, // ready to retransmit
            retries: 0,
            received_from: [0xAA; 16],
            hops: 2,
            packet_raw: vec![0x01, 0x02],
            packet_data: vec![0xCC; 10],
            destination_hash: dest,
            context_flag: 0,
            local_rebroadcasts: 0,
            block_rebroadcasts: false,
            attached_interface: None,
            packet_hash: [0; 32],
            blocked_interfaces: Default::default(),
        },
        190.0,
    );

    let mut rng = rns_crypto::FixedRng::new(&[0x42; 32]);
    let actions = engine.tick(200.0, &mut rng);

    // Should have a send action for the retransmit (gated through announce queue,
    // expanded from BroadcastOnAllInterfaces to per-interface SendOnInterface)
    assert!(!actions.is_empty());
    assert!(matches!(
        &actions[0],
        TransportAction::SendOnInterface { .. }
    ));

    // Retries should have increased
    assert_eq!(engine.announces.table[&dest].retries, 1);
}

#[test]
fn test_gate_retransmit_actions_expands_broadcast_to_matching_interfaces() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.register_interface(make_interface(3, constants::MODE_ACCESS_POINT));

    let dest = [0x56; 16];
    engine.register_destination(dest, constants::DESTINATION_SINGLE);
    let raw = make_announce_raw(&dest, &[0xAB; 32]);
    let actions = engine.gate_retransmit_actions(
        vec![TransportAction::BroadcastOnAllInterfaces {
            raw: raw.clone().into(),
            exclude: None,
        }],
        &BTreeMap::new(),
        1000.0,
    );

    assert_eq!(actions.len(), 2);
    for action in &actions {
        match action {
            TransportAction::SendOnInterface {
                interface,
                raw: sent,
            } => {
                assert!(*interface == InterfaceId(1) || *interface == InterfaceId(2));
                assert_eq!(&**sent, raw.as_slice());
            }
            other => panic!("expected SendOnInterface, got {:?}", other),
        }
    }
}

#[test]
fn test_tick_short_announce_ttl_allows_only_unexpired_retransmits() {
    for (now, should_relay) in [(100.025, true), (100.075, false)] {
        let mut config = make_config(true);
        config.announce_table_ttl_secs = 0.05;
        let mut engine = unenforced_engine(config);
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        let dest = [0x63; 16];
        engine.register_destination(dest, constants::DESTINATION_SINGLE);
        let mut entry = make_announce_entry(dest, 100.0, 8);
        entry.retransmit_timeout = 100.01;
        assert!(engine.insert_announce_entry(dest, entry, 100.0));

        let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
        let actions = engine.tick(now, &mut rng);
        let relayed = actions
            .iter()
            .any(|action| matches!(action, TransportAction::SendOnInterface { .. }));
        assert_eq!(relayed, should_relay, "tick at {now}");
        assert_eq!(engine.announce_table().contains_key(&dest), should_relay);
    }
}

#[test]
fn test_tick_culls_expired_announce_entries() {
    let mut config = make_config(true);
    config.announce_table_ttl_secs = 10.0;
    let mut engine = unenforced_engine(config);

    let dest1 = [0x61; 16];
    let dest2 = [0x62; 16];
    assert!(engine.insert_announce_entry(dest1, make_announce_entry(dest1, 100.0, 8), 100.0));
    assert!(engine.insert_held_announce(dest2, make_announce_entry(dest2, 100.0, 8), 100.0));

    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
    let _ = engine.tick(111.0, &mut rng);

    assert!(!engine.announce_table().contains_key(&dest1));
    assert!(!engine.held_announces().contains_key(&dest2));
}

#[test]
fn test_announce_retention_cap_evicts_oldest_and_prefers_held_on_tie() {
    let sample_entry = make_announce_entry([0x70; 16], 100.0, 32);
    let mut config = make_config(true);
    config.announce_table_max_bytes = TransportEngine::announce_entry_size_bytes(&sample_entry) * 2
        + TransportEngine::announce_entry_size_bytes(&sample_entry) / 2;
    let max_bytes = config.announce_table_max_bytes;
    let mut engine = unenforced_engine(config);

    let held_dest = [0x71; 16];
    let active_dest = [0x72; 16];
    let newest_dest = [0x73; 16];

    assert!(engine.insert_held_announce(
        held_dest,
        make_announce_entry(held_dest, 100.0, 32),
        100.0,
    ));
    assert!(engine.insert_announce_entry(
        active_dest,
        make_announce_entry(active_dest, 100.0, 32),
        100.0,
    ));
    assert!(engine.insert_announce_entry(
        newest_dest,
        make_announce_entry(newest_dest, 101.0, 32),
        101.0,
    ));

    assert!(!engine.held_announces().contains_key(&held_dest));
    assert!(engine.announce_table().contains_key(&active_dest));
    assert!(engine.announce_table().contains_key(&newest_dest));
    assert!(engine.announce_retained_bytes() <= max_bytes);
}

#[test]
fn test_oversized_announce_entry_is_not_retained() {
    let mut config = make_config(true);
    config.announce_table_max_bytes = 200;
    let mut engine = unenforced_engine(config);
    let dest = [0x81; 16];

    assert!(!engine.insert_announce_entry(dest, make_announce_entry(dest, 100.0, 256), 100.0));
    assert!(!engine.announce_table().contains_key(&dest));
    assert_eq!(engine.announce_retained_bytes(), 0);
}

#[test]
fn test_void_queues_clears_shutdown_transients() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let active_dest = [0x91; 16];
    let held_dest = [0x92; 16];
    assert!(engine.insert_announce_entry(
        active_dest,
        make_announce_entry(active_dest, 100.0, 16),
        100.0,
    ));
    assert!(engine.insert_held_announce(
        held_dest,
        make_announce_entry(held_dest, 100.0, 16),
        100.0,
    ));
    engine.routes.reverse.insert(
        [0x93; 16],
        tables::ReverseEntry {
            receiving_interface: InterfaceId(1),
            outbound_interface: InterfaceId(2),
            timestamp: 100.0,
        },
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0xAA; 32].into(),
        [0x94; 16],
        2,
        100.0,
        100.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(1),
        vec![0xBB; 32].into(),
        [0x95; 16],
        3,
        100.0,
        100.0,
        Some(1000),
        None,
        constants::ANNOUNCE_CAP,
    );

    assert_eq!(engine.announce_table_count(), 1);
    assert_eq!(engine.held_announces_count(), 1);
    assert_eq!(engine.reverse_table_count(), 1);
    assert_eq!(engine.queued_announce_count(), 1);

    engine.void_queues();

    assert_eq!(engine.announce_table_count(), 0);
    assert_eq!(engine.held_announces_count(), 0);
    assert_eq!(engine.reverse_table_count(), 0);
    assert_eq!(engine.queued_announce_count(), 0);
    assert_eq!(engine.nonempty_announce_queue_count(), 0);
    assert_eq!(engine.announce_retained_bytes(), 0);
}

#[test]
fn test_blackhole_identity() {
    let mut engine = unenforced_engine(make_config(false));
    let hash = [0xAA; 16];
    let now = 1000.0;

    assert!(!engine.is_blackholed(&hash, now));

    engine.blackhole_identity(hash, now, None, Some(String::from("test")));
    assert!(engine.is_blackholed(&hash, now));
    assert!(engine.is_blackholed(&hash, now + 999999.0)); // never expires

    assert!(engine.unblackhole_identity(&hash));
    assert!(!engine.is_blackholed(&hash, now));
    assert!(!engine.unblackhole_identity(&hash)); // already removed
}

#[test]
fn test_blackhole_with_duration() {
    let mut engine = unenforced_engine(make_config(false));
    let hash = [0xBB; 16];
    let now = 1000.0;

    engine.blackhole_identity(hash, now, Some(1.0), None); // 1 hour
    assert!(engine.is_blackholed(&hash, now));
    assert!(engine.is_blackholed(&hash, now + 3599.0)); // just before expiry
    assert!(!engine.is_blackholed(&hash, now + 3601.0)); // after expiry
}

#[test]
fn test_cull_blackholed() {
    let mut engine = unenforced_engine(make_config(false));
    let hash1 = [0xCC; 16];
    let hash2 = [0xDD; 16];
    let now = 1000.0;

    engine.blackhole_identity(hash1, now, Some(1.0), None); // 1 hour
    engine.blackhole_identity(hash2, now, None, None); // never expires

    engine.cull_blackholed(now + 4000.0); // past hash1 expiry

    assert!(!engine.blackholed_identities.contains_key(&hash1));
    assert!(engine.blackholed_identities.contains_key(&hash2));
}

#[test]
fn test_blackhole_blocks_announce() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x55; 32]));
    let dest_hash = destination_hash("test", &["app"], Some(identity.hash()));
    let name_h = name_hash("test", &["app"]);
    let random_hash = [0x42u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    // Blackhole the identity
    let now = 1000.0;
    engine.blackhole_identity(*identity.hash(), now, None, None);

    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should produce no AnnounceReceived or PathUpdated actions
    assert!(actions
        .iter()
        .all(|a| !matches!(a, TransportAction::AnnounceReceived(_))));
    assert!(actions
        .iter()
        .all(|a| !matches!(a, TransportAction::PathUpdated { .. })));
}

#[test]
fn test_async_announce_retransmit_cleanup_happens_before_queueing() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};
    use crate::transport::announce_verify_queue::AnnounceVerifyQueue;

    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x31; 32]));
    let dest_hash = destination_hash("async", &["announce"], Some(identity.hash()));
    let name_h = name_hash("async", &["announce"]);
    let random_hash = [0x44u8; 10];
    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        3,
        &dest_hash,
        Some(&[0xBB; 16]),
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    engine.announces.table.insert(
        dest_hash,
        AnnounceEntry {
            timestamp: 1000.0,
            retransmit_timeout: 2000.0,
            retries: constants::PATHFINDER_R,
            received_from: [0xBB; 16],
            hops: 2,
            packet_raw: packet.raw.clone(),
            packet_data: packet.data().to_vec(),
            destination_hash: dest_hash,
            context_flag: constants::FLAG_UNSET,
            local_rebroadcasts: 0,
            block_rebroadcasts: false,
            attached_interface: None,
            packet_hash: [0; 32],
            blocked_interfaces: Default::default(),
        },
    );

    let mut queue = AnnounceVerifyQueue::new(8);
    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
    let actions = engine.handle_inbound_with_announce_queue(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
        Some(&mut queue),
    );

    assert!(actions.is_empty());
    assert_eq!(queue.len(), 1);
    assert!(
        !engine.announces.table.contains_key(&dest_hash),
        "retransmit completion should clear announce_table before queueing"
    );
}

#[test]
fn test_async_announce_completion_inserts_sig_cache_and_prevents_requeue() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};
    use crate::transport::announce_verify_queue::AnnounceVerifyQueue;

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x52; 32]));
    let dest_hash = destination_hash("async", &["cache"], Some(identity.hash()));
    let name_h = name_hash("async", &["cache"]);
    let random_hash = [0x55u8; 10];
    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut queue = AnnounceVerifyQueue::new(8);
    let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
    let actions = engine.handle_inbound_with_announce_queue(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
        Some(&mut queue),
    );
    assert!(actions.is_empty());
    assert_eq!(queue.len(), 1);

    let mut batch = queue.take_pending(1000.0);
    assert_eq!(batch.len(), 1);
    let (key, pending) = batch.pop().unwrap();

    let announce = AnnounceData::unpack(pending.packet.data(), false).unwrap();
    let validated = announce.validate(&pending.packet.destination_hash).unwrap();
    let sig_cache_key = announce.signature_cache_key(&pending.packet.destination_hash);

    let pending = queue.complete_success(&key).unwrap();
    let actions =
        engine.complete_verified_announce(pending, validated, sig_cache_key, 1000.0, &mut rng);
    assert!(actions
        .iter()
        .any(|action| matches!(action, TransportAction::AnnounceReceived(_))));
    assert!(engine.announce_sig_cache_contains(&sig_cache_key));

    let actions = engine.handle_inbound_with_announce_queue(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1001.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
        Some(&mut queue),
    );
    assert!(actions.is_empty());
    assert_eq!(queue.len(), 0);
}

/// A shared client emits the announce of a destination it registers and,
/// within the same second, the path response its registration sends the
/// instance. Processed in that order, as upstream processes them, the
/// announce is rebroadcast and the path response is not newer. The path
/// response, which needs no queued verification, must not overtake the
/// announce still being verified.
#[test]
fn local_client_path_response_waits_behind_its_queued_announce() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};
    use crate::transport::announce_verify_queue::AnnounceVerifyQueue;

    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_local_client_interface(2));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x61; 32]));
    let dest_hash = destination_hash("order", &["check"], Some(identity.hash()));
    let name_h = name_hash("order", &["check"]);
    // Different random bytes, the same emission second.
    let emitted = [0x00, 0x00, 0x00, 0x03, 0xE8];
    let packet = |random: u8, context: u8| {
        let mut random_hash = [random; 10];
        random_hash[5..].copy_from_slice(&emitted);
        let (data, _) =
            AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();
        RawPacket::pack(
            PacketFlags {
                header_type: constants::HEADER_1,
                context_flag: constants::FLAG_UNSET,
                transport_type: constants::TRANSPORT_BROADCAST,
                destination_type: constants::DESTINATION_SINGLE,
                packet_type: constants::PACKET_TYPE_ANNOUNCE,
            },
            0,
            &dest_hash,
            None,
            context,
            &data,
        )
        .unwrap()
    };
    // The announce's random bytes sort after the path response's, so the
    // queue's key order alone would not keep their order either.
    let announce = packet(0xA0, constants::CONTEXT_NONE);
    let path_response = packet(0x10, constants::CONTEXT_PATH_RESPONSE);

    let mut queue = AnnounceVerifyQueue::new(8);
    let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
    for (raw, now) in [(&announce.raw, 1000.0), (&path_response.raw, 1000.1)] {
        let actions = engine.handle_inbound_with_announce_queue(
            InboundFrame::new(raw, InterfaceId(2), now),
            &mut rng,
            Some(&mut queue),
        );
        assert!(actions.is_empty(), "{actions:?}");
    }
    assert!(!engine.paths.table.contains_key(&dest_hash));
    assert_eq!(queue.len(), 2);

    let batch = queue.take_pending(1000.2);
    let contexts: Vec<_> = batch
        .iter()
        .map(|(_, pending)| pending.packet.context)
        .collect();
    assert_eq!(
        contexts,
        [constants::CONTEXT_NONE, constants::CONTEXT_PATH_RESPONSE]
    );
    for (key, pending) in batch {
        let announce = AnnounceData::unpack(pending.packet.data(), false).unwrap();
        let validated = announce.validate(&pending.packet.destination_hash).unwrap();
        let sig_cache_key = announce.signature_cache_key(&pending.packet.destination_hash);
        let pending = queue.complete_success(&key).unwrap();
        engine.complete_verified_announce(pending, validated, sig_cache_key, 1000.2, &mut rng);
    }

    let path = engine
        .paths
        .table
        .get(&dest_hash)
        .unwrap()
        .primary()
        .unwrap();
    assert_eq!(path.random_blobs.last().unwrap()[0], 0xA0);
    let entry = engine
        .announces
        .table
        .get(&dest_hash)
        .expect("the announce is rebroadcast");
    assert!(!entry.block_rebroadcasts);
    assert_eq!(entry.attached_interface, None);
}

fn signed_announce_packet(
    identity_seed: u8,
    app_data: Option<&[u8]>,
) -> (RawPacket, crate::announce::AnnounceData) {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let identity = rns_crypto::identity::Identity::from_private_key(&[identity_seed; 64]);
    let dest_hash = destination_hash("sigcache", &["test"], Some(identity.hash()));
    let name_h = name_hash("sigcache", &["test"]);
    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &[0x5c; 10], None, app_data).unwrap();
    let packet = announce_packet_from_data(&dest_hash, &announce_data);
    let announce = AnnounceData::unpack(&announce_data, false).unwrap();
    (packet, announce)
}

fn announce_packet_from_data(dest_hash: &[u8; 16], announce_data: &[u8]) -> RawPacket {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        0,
        dest_hash,
        None,
        constants::CONTEXT_NONE,
        announce_data,
    )
    .unwrap()
}

/// Re-serialise announce fields without signing (no ratchet).
fn raw_announce_data(announce: &crate::announce::AnnounceData) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&announce.public_key);
    data.extend_from_slice(&announce.name_hash);
    data.extend_from_slice(&announce.random_hash);
    data.extend_from_slice(&announce.signature);
    if let Some(ref ad) = announce.app_data {
        data.extend_from_slice(ad);
    }
    data
}

fn feed_announce(
    engine: &mut TransportEngine,
    packet: &RawPacket,
    now: f64,
) -> Vec<TransportAction> {
    let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    )
}

/// Identity hash, public key, name hash, random hash and app data of an
/// `AnnounceReceived` action.
type AnnounceReceivedFields = ([u8; 16], [u8; 64], [u8; 10], [u8; 10], Option<Vec<u8>>);

fn announce_received(actions: &[TransportAction]) -> Option<AnnounceReceivedFields> {
    actions.iter().find_map(|action| match action {
        TransportAction::AnnounceReceived(announce) => Some((
            announce.identity_hash,
            announce.public_key,
            announce.name_hash,
            announce.random_hash,
            announce.app_data.clone(),
        )),
        _ => None,
    })
}

#[test]
fn announce_signature_cache_key_covers_signed_fields() {
    let (_, announce) = signed_announce_packet(0x61, Some(b"app"));
    let dest = [0x11; 16];
    let first = TransportEngine::announce_sig_cache_key(&dest, &announce);
    let other_destination = TransportEngine::announce_sig_cache_key(&[0x12; 16], &announce);

    let mut other_signature = announce.clone();
    other_signature.signature[0] ^= 0x01;
    let mut other_key = announce.clone();
    other_key.public_key[0] ^= 0x01;
    let mut other_app_data = announce.clone();
    other_app_data.app_data = Some(b"apq".to_vec());

    assert_ne!(first, other_destination);
    assert_ne!(
        first,
        TransportEngine::announce_sig_cache_key(&dest, &other_signature)
    );
    assert_ne!(
        first,
        TransportEngine::announce_sig_cache_key(&dest, &other_key)
    );
    assert_ne!(
        first,
        TransportEngine::announce_sig_cache_key(&dest, &other_app_data)
    );
}

#[test]
fn announce_signature_cache_hit_yields_same_validated_announce() {
    let (packet, announce) = signed_announce_packet(0x62, Some(b"payload"));
    let dest = packet.destination_hash;

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let actions = feed_announce(&mut engine, &packet, 1000.0);
    let verified = announce_received(&actions).expect("valid announce is accepted");
    let key = TransportEngine::announce_sig_cache_key(&dest, &announce);
    assert!(engine.announce_sig_cache_contains(&key));
    assert_eq!(engine.announce_sig_cache_len(), 1);

    // A second engine whose cache already holds the key for this exact
    // announce takes the cache path. Flip a signature byte and seed the cache
    // with that announce's key: it is accepted only because the cache path
    // skips signature verification, which shows the path was taken.
    let mut cached = announce.clone();
    cached.signature[0] ^= 0x01;
    assert!(cached.validate(&dest).is_err());
    let cached_packet = announce_packet_from_data(&dest, &raw_announce_data(&cached));

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.announces.sig_cache.insert(
        TransportEngine::announce_sig_cache_key(&dest, &cached),
        1000.0,
    );
    let actions = feed_announce(&mut engine, &cached_packet, 1000.0);
    let from_cache = announce_received(&actions).expect("cache hit is accepted");
    assert_eq!(from_cache, verified);
    assert_eq!(engine.announce_sig_cache_len(), 1);
}

#[test]
fn announce_signature_cache_hit_still_checks_destination_binding() {
    let (packet, announce) = signed_announce_packet(0x63, None);
    let dest = packet.destination_hash;

    // Same signed fields under a different destination hash: seed the cache
    // with the key for that combination so the cache path is taken.
    let mut other_dest = dest;
    other_dest[0] ^= 0x01;
    let other_packet = announce_packet_from_data(&other_dest, &raw_announce_data(&announce));

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.announces.sig_cache.insert(
        TransportEngine::announce_sig_cache_key(&other_dest, &announce),
        1000.0,
    );
    let actions = feed_announce(&mut engine, &other_packet, 1000.0);
    assert!(announce_received(&actions).is_none());
    assert!(actions
        .iter()
        .any(|a| matches!(a, TransportAction::ProtocolViolation { .. })));
}

#[test]
fn announce_with_cached_signature_but_different_fields_is_verified_again() {
    let (packet, announce) = signed_announce_packet(0x64, Some(b"original"));
    let dest = packet.destination_hash;

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let actions = feed_announce(&mut engine, &packet, 1000.0);
    assert!(announce_received(&actions).is_some());
    assert_eq!(engine.announce_sig_cache_len(), 1);
    // The variants reuse the announce's random blob, so with its path known
    // the prefilter (upstream 096e6726) would drop them before validation.
    // Without the path they reach the signature cache.
    engine.paths.table.remove(&dest);

    // Same destination hash and signature, different public key.
    let other_identity = rns_crypto::identity::Identity::from_private_key(&[0x65; 64]);
    let mut other_key = announce.clone();
    other_key.public_key = other_identity.get_public_key().unwrap();

    // Same destination hash and signature, different app data.
    let mut other_app_data = announce.clone();
    other_app_data.app_data = Some(b"changed".to_vec());

    for (i, variant) in [other_key, other_app_data].iter().enumerate() {
        let key = TransportEngine::announce_sig_cache_key(&dest, variant);
        assert!(!engine.announce_sig_cache_contains(&key));
        assert!(matches!(
            variant.validate(&dest),
            Err(crate::announce::AnnounceError::InvalidSignature)
        ));

        let variant_packet = announce_packet_from_data(&dest, &raw_announce_data(variant));
        let actions = feed_announce(&mut engine, &variant_packet, 1001.0 + i as f64);
        assert!(announce_received(&actions).is_none());
        assert!(actions
            .iter()
            .any(|a| matches!(a, TransportAction::ProtocolViolation { .. })));
        assert!(!engine.announce_sig_cache_contains(&key));
        assert_eq!(engine.announce_sig_cache_len(), 1);
    }
}

#[test]
fn announce_signature_cache_stays_bounded() {
    let mut config = make_config(false);
    config.announce_sig_cache_max_entries = 2;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let mut keys = Vec::new();
    for (i, seed) in [0x71u8, 0x72, 0x73].iter().enumerate() {
        let (packet, announce) = signed_announce_packet(*seed, None);
        let actions = feed_announce(&mut engine, &packet, 1000.0 + i as f64);
        assert!(announce_received(&actions).is_some());
        keys.push(TransportEngine::announce_sig_cache_key(
            &packet.destination_hash,
            &announce,
        ));
        assert!(engine.announce_sig_cache_len() <= 2);
    }
    assert_eq!(engine.announce_sig_cache_len(), 2);
    assert!(!engine.announce_sig_cache_contains(&keys[0]));
    assert!(engine.announce_sig_cache_contains(&keys[1]));
    assert!(engine.announce_sig_cache_contains(&keys[2]));
}

#[test]
fn test_tick_culls_expired_path() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let dest = [0x66; 16];
    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 100.0,
                next_hop: [0; 16],
                hops: 2,
                expires: 200.0,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(1),
                packet_hash: [0; 32],
                announce_raw: None,
                used: 0.0,
            },
            1,
        ),
    );

    assert!(engine.has_path(&dest));

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    // Advance past cull interval and path expiry
    engine.tick(300.0, &mut rng);

    assert!(!engine.has_path(&dest));
}

// =========================================================================
// Phase 7b: Local client transport tests
// =========================================================================

pub(super) fn make_local_client_interface(id: u64) -> InterfaceInfo {
    InterfaceInfo {
        stamp_costs: Default::default(),
        id: InterfaceId(id),
        name: String::from("local_client"),
        mode: constants::MODE_FULL,
        gravity: 0,
        recursive_prs: false,
        announces_from_internal: true,
        announces_to_internal: None,
        out_capable: true,
        in_capable: true,
        bitrate: None,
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
        mtu: constants::MTU as u32,
        mtu_upgradable: false,
        ingress_control: crate::transport::types::IngressControlConfig::disabled(),
        ia_freq: 0.0,
        ia_samples: 0,
        ip_freq: 0.0,
        op_freq: 0.0,
        op_samples: 0,
        started: 0.0,
    }
}

#[test]
fn test_has_local_clients() {
    let mut engine = unenforced_engine(make_config(false));
    assert!(!engine.has_local_clients());

    engine.register_interface(make_interface(1, constants::MODE_FULL));
    assert!(!engine.has_local_clients());

    engine.register_interface(make_local_client_interface(2));
    assert!(engine.has_local_clients());

    engine.deregister_interface(InterfaceId(2));
    assert!(!engine.has_local_clients());
}

#[test]
fn test_local_client_hop_decrement() {
    // Packets from local clients should have their hops decremented
    // to cancel the standard +1 (net zero change)
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    // Register destination so we get a DeliverLocal action
    let dest = [0xAA; 16];
    engine.register_destination(dest, constants::DESTINATION_PLAIN);

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    // Pack with hops=0
    let packet = RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"hello").unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should have local delivery; hops should still be 0 (not 1)
    // because the local client decrement cancels the increment
    let deliver = actions
        .iter()
        .find(|a| matches!(a, TransportAction::DeliverLocal { .. }));
    assert!(deliver.is_some(), "Should deliver locally");
}

#[test]
fn lrrtt_local_delivery_preserves_post_ingress_hops() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let link_id = [0x4c; 16];
    engine.register_destination(link_id, constants::DESTINATION_LINK);
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        &link_id,
        None,
        constants::CONTEXT_LRRTT,
        b"authenticated ciphertext",
    )
    .unwrap();
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1.0,
            rx: RxMetadata::default(),
        },
        &mut rns_crypto::FixedRng::new(&[0; 32]),
    );
    let raw = actions
        .iter()
        .find_map(|action| match action {
            TransportAction::DeliverLocal { raw, .. } => Some(raw),
            _ => None,
        })
        .expect("LRRTT should be delivered locally");
    assert_eq!(RawPacket::unpack(raw).unwrap().hops, 1);
}

#[test]
fn test_prepare_inbound_packet_keeps_wire_bytes() {
    let engine = unenforced_engine(make_config(false));
    let dest = [0xAB; 16];
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"hello").unwrap();

    let ctx = engine
        .prepare_inbound_packet(InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(9),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        })
        .expect("packet should parse and pass filter");

    assert_eq!(*ctx.packet.raw, *packet.raw);
    assert_eq!(ctx.packet.hops, 1);
    assert_eq!(ctx.iface, InterfaceId(9));

    let announce_flags = PacketFlags {
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
        ..flags
    };
    let announce = RawPacket::pack(
        announce_flags,
        0,
        &dest,
        None,
        constants::CONTEXT_NONE,
        &[0u8; 91],
    )
    .unwrap();
    let announce_ctx = engine
        .prepare_inbound_packet(InboundFrame {
            raw: &announce.raw,
            iface: InterfaceId(9),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        })
        .expect("announce should parse and pass filter");
    // Announces are processed from these bytes as received.
    assert_eq!(*announce_ctx.packet.raw, *announce.raw);
    assert_eq!(announce_ctx.packet.hops, 1);
}

#[test]
fn test_deliver_local_preserves_original_raw_and_metadata() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let dest = [0xAC; 16];
    engine.register_destination(dest, constants::DESTINATION_SINGLE);

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet =
        RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"deliver").unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    let deliver = actions
        .iter()
        .find_map(|action| match action {
            TransportAction::DeliverLocal {
                destination_hash,
                raw,
                packet_hash,
                receiving_interface,
            } => Some((destination_hash, raw, packet_hash, receiving_interface)),
            _ => None,
        })
        .expect("should produce DeliverLocal");

    assert_eq!(*deliver.0, dest);
    assert_eq!(&**deliver.1, packet.raw.as_slice());
    assert_eq!(*deliver.2, packet.packet_hash);
    assert_eq!(*deliver.3, InterfaceId(1));
}

#[test]
fn local_lrproof_delivery_carries_post_ingress_hops() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let link_id = [0x4C; 16];
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        4,
        &link_id,
        None,
        constants::CONTEXT_LRPROOF,
        &[0xAA; 96],
    )
    .unwrap();
    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);

    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );
    let delivered_raw = actions
        .iter()
        .find_map(|action| match action {
            TransportAction::DeliverLocal { raw, .. } => Some(&**raw),
            _ => None,
        })
        .expect("LRPROOF should be delivered to the pending link manager");
    assert_eq!(RawPacket::unpack(delivered_raw).unwrap().hops, 5);
}

#[test]
fn test_plain_broadcast_from_local_client() {
    // PLAIN broadcast from local client should forward to external interfaces
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xBB; 16];
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"test").unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should have ForwardPlainBroadcast to external (to_local=false)
    let forward = actions.iter().find(|a| {
        matches!(
            a,
            TransportAction::ForwardPlainBroadcast {
                to_local: false,
                ..
            }
        )
    });
    assert!(forward.is_some(), "Should forward to external interfaces");
}

#[test]
fn test_plain_broadcast_from_external() {
    // PLAIN broadcast from external should forward to local clients
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xCC; 16];
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"test").unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(2),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should have ForwardPlainBroadcast to local clients (to_local=true)
    let forward = actions.iter().find(|a| {
        matches!(
            a,
            TransportAction::ForwardPlainBroadcast { to_local: true, .. }
        )
    });
    assert!(forward.is_some(), "Should forward to local clients");
}

#[test]
fn test_no_plain_broadcast_bridging_without_local_clients() {
    // Without local clients, no bridging should happen
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDD; 16];
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(flags, 0, &dest, None, constants::CONTEXT_NONE, b"test").unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // No ForwardPlainBroadcast should be emitted
    let has_forward = actions
        .iter()
        .any(|a| matches!(a, TransportAction::ForwardPlainBroadcast { .. }));
    assert!(!has_forward, "No bridging without local clients");
}

#[test]
fn test_announce_forwarded_to_local_clients() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_local_client_interface(2));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x77; 32]));
    let dest_hash = destination_hash("test", &["fwd"], Some(identity.hash()));
    let name_h = name_hash("test", &["fwd"]);
    let random_hash = [0x42u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should have ForwardToLocalClients since we have local clients
    let forward = actions
        .iter()
        .find(|a| matches!(a, TransportAction::ForwardToLocalClients { .. }));
    assert!(
        forward.is_some(),
        "Should forward announce to local clients"
    );

    // The exclude should be the receiving interface
    match forward.unwrap() {
        TransportAction::ForwardToLocalClients { exclude, raw } => {
            assert_eq!(*exclude, Some(InterfaceId(1)));
            let flags = PacketFlags::unpack(raw[0]);
            assert_eq!(flags.header_type, constants::HEADER_2);
            assert_eq!(flags.transport_type, constants::TRANSPORT_TRANSPORT);
            assert_eq!(&raw[2..18], &[0x42; 16]);
        }
        _ => unreachable!(),
    }
}

#[test]
fn test_no_announce_forward_without_local_clients() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x88; 32]));
    let dest_hash = destination_hash("test", &["nofwd"], Some(identity.hash()));
    let name_h = name_hash("test", &["nofwd"]);
    let random_hash = [0x42u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x22; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // No ForwardToLocalClients should be emitted
    let has_forward = actions
        .iter()
        .any(|a| matches!(a, TransportAction::ForwardToLocalClients { .. }));
    assert!(!has_forward, "No forward without local clients");
}

#[test]
fn test_local_client_exclude_from_forward() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_local_client_interface(2));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash = destination_hash("test", &["excl"], Some(identity.hash()));
    let name_h = name_hash("test", &["excl"]);
    let random_hash = [0x42u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x33; 32]);
    // Feed announce from local client 1
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Should forward to local clients, excluding interface 1 (the sender)
    let forward = actions
        .iter()
        .find(|a| matches!(a, TransportAction::ForwardToLocalClients { .. }));
    assert!(forward.is_some());
    match forward.unwrap() {
        TransportAction::ForwardToLocalClients { exclude, .. } => {
            assert_eq!(*exclude, Some(InterfaceId(1)));
        }
        _ => unreachable!(),
    }
}

// =========================================================================
// Phase 7d: Tunnel tests
// =========================================================================

pub(super) fn make_tunnel_interface(id: u64) -> InterfaceInfo {
    InterfaceInfo {
        stamp_costs: Default::default(),
        id: InterfaceId(id),
        name: String::from("tunnel_iface"),
        mode: constants::MODE_FULL,
        gravity: 0,
        recursive_prs: false,
        announces_from_internal: true,
        announces_to_internal: None,
        out_capable: true,
        in_capable: true,
        bitrate: None,
        airtime_profile: None,
        announce_rate_target: None,
        announce_rate_grace: 0,
        announce_rate_penalty: 0.0,
        announce_cap: constants::ANNOUNCE_CAP,
        is_local_client: false,
        wants_tunnel: true,
        shared_medium: false,
        hop_limiter: None,
        tunnel_id: None,
        mtu: constants::MTU as u32,
        mtu_upgradable: false,
        ingress_control: crate::transport::types::IngressControlConfig::disabled(),
        ia_freq: 0.0,
        ia_samples: 0,
        ip_freq: 0.0,
        op_freq: 0.0,
        op_samples: 0,
        started: 0.0,
    }
}

#[test]
fn test_handle_tunnel_new() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xAA; 32];
    let actions = engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);

    // Should emit TunnelEstablished
    assert!(actions
        .iter()
        .any(|a| matches!(a, TransportAction::TunnelEstablished { .. })));

    // Interface should now have tunnel_id set
    let info = engine.interface_info(&InterfaceId(1)).unwrap();
    assert_eq!(info.tunnel_id, Some(tunnel_id));

    // Tunnel table should have the entry
    assert_eq!(engine.tunnel_table().len(), 1);
}

/// As upstream, an announce that updates a path keeps when the
/// destination's path was last used, in the path table and in the tunnel.
#[test]
fn updated_path_keeps_its_use_time_in_the_table_and_the_tunnel() {
    let mut engine = unenforced_engine(make_config(false));
    let mut iface = make_tunnel_interface(1);
    let tunnel_id = [0xBB; 32];
    iface.tunnel_id = Some(tunnel_id);
    engine.register_interface(iface);
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);
    let mut rng = rns_crypto::FixedRng::new(&[0xDD; 32]);

    let (dest, first) =
        signed_announce_with(0x51, "used", blob_emitted_at(900), constants::CONTEXT_NONE);
    engine.handle_inbound(InboundFrame::new(&first, InterfaceId(1), 1000.0), &mut rng);
    assert_eq!(engine.paths.table[&dest].primary().unwrap().used, 0.0);
    engine
        .paths
        .table
        .get_mut(&dest)
        .unwrap()
        .primary_mut()
        .unwrap()
        .used = 1100.0;

    let (_, newer) =
        signed_announce_with(0x51, "used", blob_emitted_at(1150), constants::CONTEXT_NONE);
    engine.handle_inbound(InboundFrame::new(&newer, InterfaceId(1), 1200.0), &mut rng);
    let path = engine.paths.table[&dest].primary().unwrap();
    assert_eq!((path.timestamp, path.used), (1200.0, 1100.0));
    let tunnel = engine.tunnel_table().get(&tunnel_id).unwrap();
    assert_eq!(tunnel.paths[&dest].used, 1100.0);
}

#[test]
fn test_announce_stores_tunnel_path() {
    use crate::announce::AnnounceData;
    use crate::destination::{destination_hash, name_hash};

    let mut engine = unenforced_engine(make_config(false));
    let mut iface = make_tunnel_interface(1);
    let tunnel_id = [0xBB; 32];
    iface.tunnel_id = Some(tunnel_id);
    engine.register_interface(iface);

    // Create tunnel entry
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);

    // Create and send an announce
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xCC; 32]));
    let dest_hash = destination_hash("test", &["tunnel"], Some(identity.hash()));
    let name_h = name_hash("test", &["tunnel"]);
    let random_hash = [0x42u8; 10];

    let (announce_data, _) =
        AnnounceData::pack(&identity, &dest_hash, &name_h, &random_hash, None, None).unwrap();

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0xDD; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    // Path should be in path table
    assert!(engine.has_path(&dest_hash));

    // Path should also be in tunnel table
    let tunnel = engine.tunnel_table().get(&tunnel_id).unwrap();
    assert_eq!(tunnel.paths.len(), 1);
    assert!(tunnel.paths.contains_key(&dest_hash));
}

#[test]
fn test_tunnel_reattach_restores_paths() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xCC; 32];
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);

    // Manually add a path to the tunnel
    let dest = [0xDD; 16];
    engine.tunnels.table.store_tunnel_path(
        &tunnel_id,
        dest,
        tunnel::TunnelPath {
            timestamp: 1000.0,
            received_from: [0xEE; 16],
            hops: 3,
            expires: 1000.0 + constants::DESTINATION_TIMEOUT,
            random_blobs: Vec::new(),
            packet_hash: [0xFF; 32],
            used: 0.0,
        },
        1000.0,
        constants::DESTINATION_TIMEOUT,
        usize::MAX,
    );

    // Void the tunnel interface (disconnect)
    engine.void_tunnel_interface(&tunnel_id);

    // Remove path from path table to simulate it expiring
    engine.paths.table.remove(&dest);
    assert!(!engine.has_path(&dest));

    // Reattach tunnel on new interface
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let actions = engine.handle_tunnel(tunnel_id, InterfaceId(2), 2000.0);

    // Should restore the path
    assert!(engine.has_path(&dest));
    let path = engine.paths.table.get(&dest).unwrap().primary().unwrap();
    assert_eq!(path.hops, 3);
    assert_eq!(path.receiving_interface, InterfaceId(2));

    // Should emit TunnelEstablished
    assert!(actions
        .iter()
        .any(|a| matches!(a, TransportAction::TunnelEstablished { .. })));
}

#[test]
fn test_active_packet_hashes_include_detached_tunnel_paths() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xCA; 32];
    let destination_hash = [0xDB; 16];
    let packet_hash = [0xEC; 32];
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);
    engine.tunnels.table.store_tunnel_path(
        &tunnel_id,
        destination_hash,
        tunnel::TunnelPath {
            timestamp: 1000.0,
            received_from: [0xFE; 16],
            hops: 2,
            expires: 1000.0 + constants::DESTINATION_TIMEOUT,
            random_blobs: Vec::new(),
            packet_hash,
            used: 0.0,
        },
        1000.0,
        constants::DESTINATION_TIMEOUT,
        usize::MAX,
    );
    engine.void_tunnel_interface(&tunnel_id);
    engine.paths.table.remove(&destination_hash);

    let active_hashes = engine.active_packet_hashes();
    assert_eq!(active_hashes, vec![packet_hash]);
}

#[test]
fn test_tunnel_reattach_does_not_overwrite_newer_path() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xCD; 32];
    let dest = [0xDE; 16];
    let older_blob = make_random_blob(100);
    let newer_blob = make_random_blob(200);

    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);
    engine.tunnels.table.store_tunnel_path(
        &tunnel_id,
        dest,
        tunnel::TunnelPath {
            timestamp: 1000.0,
            received_from: [0xEE; 16],
            hops: 2,
            expires: 1000.0 + constants::DESTINATION_TIMEOUT,
            random_blobs: vec![older_blob],
            packet_hash: [0x11; 32],
            used: 0.0,
        },
        1000.0,
        constants::DESTINATION_TIMEOUT,
        usize::MAX,
    );
    engine.void_tunnel_interface(&tunnel_id);

    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 1500.0,
                next_hop: [0xAB; 16],
                hops: 3,
                expires: 1500.0 + constants::DESTINATION_TIMEOUT,
                random_blobs: vec![newer_blob],
                receiving_interface: InterfaceId(3),
                packet_hash: [0x22; 32],
                announce_raw: None,
                used: 0.0,
            },
            1,
        ),
    );

    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.handle_tunnel(tunnel_id, InterfaceId(2), 2000.0);

    let path = engine.paths.table.get(&dest).unwrap().primary().unwrap();
    assert_eq!(path.next_hop, [0xAB; 16]);
    assert_eq!(path.hops, 3);
    assert_eq!(path.receiving_interface, InterfaceId(3));
    assert_eq!(path.random_blobs, vec![newer_blob]);
}

#[test]
fn test_void_tunnel_interface() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xDD; 32];
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);

    // Verify tunnel has interface
    assert_eq!(
        engine.tunnel_table().get(&tunnel_id).unwrap().interface,
        Some(InterfaceId(1))
    );

    engine.void_tunnel_interface(&tunnel_id);

    // Interface voided, but tunnel still exists
    assert_eq!(engine.tunnel_table().len(), 1);
    assert_eq!(
        engine.tunnel_table().get(&tunnel_id).unwrap().interface,
        None
    );
}

#[test]
fn test_tick_culls_tunnels() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let tunnel_id = [0xEE; 32];
    engine.handle_tunnel(tunnel_id, InterfaceId(1), 1000.0);
    assert_eq!(engine.tunnel_table().len(), 1);

    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);

    // Tick past DESTINATION_TIMEOUT + TABLES_CULL_INTERVAL
    engine.tick(
        1000.0 + constants::DESTINATION_TIMEOUT + constants::TABLES_CULL_INTERVAL + 1.0,
        &mut rng,
    );

    assert_eq!(engine.tunnel_table().len(), 0);
}

#[test]
fn test_synthesize_tunnel() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xFF; 32]));
    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);

    let actions = engine.synthesize_tunnel(&identity, InterfaceId(1), &[], false, &mut rng);

    // Should produce a TunnelSynthesize action
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::TunnelSynthesize {
            interface,
            data,
            dest_hash,
        } => {
            assert_eq!(*interface, InterfaceId(1));
            assert_eq!(data.len(), tunnel::TUNNEL_SYNTH_LENGTH);
            // dest_hash should be the tunnel.synthesize plain destination
            let expected_dest = crate::destination::destination_hash(
                "rnstransport",
                &["tunnel", "synthesize"],
                None,
            );
            assert_eq!(*dest_hash, expected_dest);
        }
        _ => panic!("Expected TunnelSynthesize"),
    }
}

fn synthesized_interface_hash(actions: &[TransportAction]) -> [u8; 32] {
    let data = actions
        .iter()
        .find_map(|action| match action {
            TransportAction::TunnelSynthesize { data, .. } => Some(data),
            _ => None,
        })
        .expect("tunnel synthesis action");
    let mut interface_hash = [0u8; 32];
    interface_hash.copy_from_slice(&data[64..96]);
    interface_hash
}

#[test]
fn tunnel_synthesis_uses_hash_cached_at_interface_registration() {
    let mut engine = unenforced_engine(make_config(true));
    let mut interface = make_tunnel_interface(1);
    interface.name = String::from("registered-name");
    engine.register_interface(interface);

    // Interface display names are immutable in normal operation. Mutating
    // the stored metadata here distinguishes a registration-time cache
    // from a hash recalculated by every synthesis.
    engine.interfaces.get_mut(&InterfaceId(1)).unwrap().name = String::from("later-name");

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xFF; 32]));
    let actions = engine.synthesize_tunnel(
        &identity,
        InterfaceId(1),
        &[],
        false,
        &mut rns_crypto::FixedRng::new(&[0x11; 32]),
    );

    assert_eq!(
        synthesized_interface_hash(&actions),
        hash::full_hash(b"registered-name")
    );
}

#[test]
fn replacing_interface_id_refreshes_cached_tunnel_hash() {
    let mut engine = unenforced_engine(make_config(true));
    let mut first = make_tunnel_interface(1);
    first.name = String::from("first-name");
    engine.register_interface(first);
    let mut replacement = make_tunnel_interface(1);
    replacement.name = String::from("replacement-name");
    engine.register_interface(replacement);

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xFF; 32]));
    let actions = engine.synthesize_tunnel(
        &identity,
        InterfaceId(1),
        &[],
        false,
        &mut rns_crypto::FixedRng::new(&[0x11; 32]),
    );

    assert_eq!(
        synthesized_interface_hash(&actions),
        hash::full_hash(b"replacement-name")
    );
    assert_ne!(
        synthesized_interface_hash(&actions),
        hash::full_hash(b"first-name")
    );
}

#[test]
fn test_synthesize_tunnel_missing_interface_is_dropped() {
    let mut engine = unenforced_engine(make_config(true));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xFF; 32]));
    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);

    let actions = engine.synthesize_tunnel(&identity, InterfaceId(99), &[], false, &mut rng);

    assert!(actions.is_empty());
}

#[test]
fn test_synthesize_tunnel_public_only_identity_is_dropped() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_tunnel_interface(1));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0xFF; 32]));
    let public_key = identity.get_public_key().unwrap();
    let public_only_identity =
        rns_crypto::identity::Identity::from_public_key(&public_key).unwrap();
    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);

    let actions =
        engine.synthesize_tunnel(&public_only_identity, InterfaceId(1), &[], false, &mut rng);

    assert!(actions.is_empty());
}

// =========================================================================
// DISCOVER_PATHS_FOR tests
// =========================================================================

fn make_path_request_data(dest_hash: &[u8; 16], tag: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(dest_hash);
    data.extend_from_slice(tag);
    data
}

fn make_transport_path_request_data(
    dest_hash: &[u8; 16],
    requestor_transport_id: &[u8; 16],
    tag: &[u8],
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(dest_hash);
    data.extend_from_slice(requestor_transport_id);
    data.extend_from_slice(tag);
    data
}

fn assert_recursive_path_request_packet(raw: &[u8], dest: &[u8; 16], tag: &[u8]) {
    let packet = RawPacket::unpack(raw).expect("recursive path request packet");
    let path_request_dest =
        crate::destination::destination_hash("rnstransport", &["path", "request"], None);

    assert_eq!(packet.flags.header_type, constants::HEADER_1);
    assert_eq!(packet.flags.transport_type, constants::TRANSPORT_BROADCAST);
    assert_eq!(packet.flags.destination_type, constants::DESTINATION_PLAIN);
    assert_eq!(packet.flags.packet_type, constants::PACKET_TYPE_DATA);
    assert_eq!(packet.hops, 0);
    assert_eq!(packet.context, constants::CONTEXT_NONE);
    assert_eq!(packet.destination_hash, path_request_dest);

    let mut expected_data = Vec::new();
    expected_data.extend_from_slice(dest);
    expected_data.extend_from_slice(&[0x42; 16]);
    expected_data.extend_from_slice(tag);
    assert_eq!(packet.data(), expected_data);
}

#[test]
fn test_path_request_forwarded_on_ap() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD1; 16];
    let tag = [0x01; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    // Should forward the path request on interface 2 (the other OUT interface)
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, .. } => {
            assert_eq!(*interface, InterfaceId(2));
        }
        _ => panic!("Expected SendOnInterface for forwarded path request"),
    }
    // Should have stored a discovery path request
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

fn make_stamped_path_request_data(
    dest_hash: &[u8; 16],
    requestor_transport_id: &[u8; 16],
    tag: &[u8],
    ext_payload: &[u8],
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(dest_hash);
    data.extend_from_slice(requestor_transport_id);
    data.extend_from_slice(tag);
    data.extend_from_slice(ext_payload);
    data
}

#[test]
fn stamped_path_request_is_forwarded_without_treating_extension_as_tag() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDA; 16];
    let tag = [0x0A; 16];
    let mut ext = [0u8; constants::PR_EXT_PAYLOAD_LENGTH];
    ext[0] = constants::EXT_PAYLOAD_MARKER;
    ext[1] = 0;
    ext[2..].copy_from_slice(&[0xAA; constants::STAMP_LENGTH]);
    let data = make_stamped_path_request_data(&dest, &[0x99; 16], &tag, &ext);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);
    assert_eq!(actions.len(), 1);
    let TransportAction::SendOnInterface { raw, .. } = &actions[0] else {
        panic!("Expected SendOnInterface for stamped path request");
    };
    let packet = RawPacket::unpack(raw).expect("forwarded stamped path request");
    let mut expected = Vec::new();
    expected.extend_from_slice(&dest);
    expected.extend_from_slice(&[0x42; 16]);
    expected.extend_from_slice(&tag);
    expected.extend_from_slice(&ext);
    assert_eq!(packet.data(), expected);
}

#[test]
fn a_shared_instance_client_puts_its_transport_id_in_its_path_requests() {
    // A client keeps `identity_hash` unset; its requests still carry a
    // transport id, so a stamped one has the stamped length and an
    // enforcing instance reads its stamp.
    let mut config = make_config(false);
    config.identity_hash = None;
    let mut engine = unenforced_engine(config);
    let dest = [0xDB; 16];
    let tag = [0x0B; 16];
    let mut ext = [0u8; constants::PR_EXT_PAYLOAD_LENGTH];
    ext[0] = constants::EXT_PAYLOAD_MARKER;
    engine.set_client_transport_id(Some([0x77; 16]));
    let raw = engine.build_path_request(&dest, &tag, Some(&ext)).unwrap();
    let packet = RawPacket::unpack(&raw).unwrap();
    assert_eq!(
        packet.data(),
        make_stamped_path_request_data(&dest, &[0x77; 16], &tag, &ext)
    );
    assert_eq!(packet.data().len(), constants::PATH_REQUEST_STAMPED_LENGTH);
}

#[test]
fn unstamped_relay_payload_has_marker_and_sentinel_flags() {
    let ext = crate::transport::path_requests::unstamped_relay_payload();
    assert_eq!(ext[0], constants::EXT_PAYLOAD_MARKER);
    assert_eq!(ext[1], 0xFF);
    assert!(ext[2..].iter().all(|byte| *byte == 0));
}

#[test]
fn path_requests_of_invalid_length_are_dropped() {
    // Upstream cda4d72b: only the legacy (32), unstamped (48) and stamped
    // (64) lengths are processed. A request with an oversized or truncated
    // tag was processed before, with the tag cut to 16 bytes.
    let dest = [0xDB; 16];
    let tag = [0x0B; 16];
    let request = make_transport_path_request_data(&dest, &[0x99; 16], &tag);
    for len in [17, 31, 33, 47, 49, 63] {
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
        engine.register_interface(make_interface(2, constants::MODE_FULL));
        let mut data = request.clone();
        data.resize(len, 0xFF);

        let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);
        assert!(
            actions.is_empty(),
            "a {len} byte path request was processed"
        );
    }

    for len in [
        constants::PATH_REQUEST_LEGACY_LENGTH,
        constants::PATH_REQUEST_LENGTH,
    ] {
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
        engine.register_interface(make_interface(2, constants::MODE_FULL));
        let data = if len == constants::PATH_REQUEST_LEGACY_LENGTH {
            [&dest[..], &tag[..]].concat()
        } else {
            request.clone()
        };

        let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);
        assert_eq!(
            actions.len(),
            1,
            "a {len} byte path request was not forwarded"
        );
    }
}

#[test]
fn path_request_longer_than_stamped_length_is_dropped() {
    // Transport.inbound: "Excessive path request size".
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDB; 16];
    let tag = [0x0B; 16];
    let mut data = make_transport_path_request_data(&dest, &[0x99; 16], &tag);
    data.extend_from_slice(&[0xFF; constants::PR_EXT_PAYLOAD_LENGTH + 1]);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);
    assert!(actions.is_empty());
}

#[test]
fn test_recursive_path_request_rebuilds_transport_payload() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD8; 16];
    let original_requestor_transport_id = [0x99; 16];
    let tag = [0x08; 16];
    let data = make_transport_path_request_data(&dest, &original_requestor_transport_id, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, InterfaceId(2));
            assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
        }
        _ => panic!("expected SendOnInterface for recursive path request"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_path_request_forwarded_on_internal() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    engine.register_interface(make_interface(1, constants::MODE_INTERNAL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDB; 16];
    let tag = [0x0B; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, InterfaceId(2));
            assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
        }
        _ => panic!("expected SendOnInterface for recursive path request"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn boundary_path_request_searches_only_boundary_and_gateway_interfaces() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    engine.register_interface(make_interface(1, constants::MODE_BOUNDARY));
    engine.register_interface(make_interface(2, constants::MODE_BOUNDARY));
    engine.register_interface(make_interface(3, constants::MODE_GATEWAY));
    engine.register_interface(make_interface(4, constants::MODE_FULL));
    engine.register_interface(make_interface(5, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(6, constants::MODE_INTERNAL));

    let dest = [0xBC; 16];
    let tag = [0x21; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    let interfaces: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            TransportAction::SendOnInterface { interface, raw } => {
                assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
                Some(*interface)
            }
            _ => None,
        })
        .collect();
    assert_eq!(interfaces, vec![InterfaceId(2), InterfaceId(3)]);
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn recursive_prs_on_boundary_keeps_unfiltered_egress_behavior() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    let mut ingress = make_interface(1, constants::MODE_BOUNDARY);
    ingress.recursive_prs = true;
    engine.register_interface(ingress);
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xBD; 16];
    let tag = [0x22; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, InterfaceId(2));
            assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
        }
        _ => panic!("expected SendOnInterface for recursive path request"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_path_request_not_forwarded_on_full() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD2; 16];
    let tag = [0x02; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    // MODE_FULL is not in DISCOVER_PATHS_FOR, so no forwarding
    assert!(actions.is_empty());
    assert!(!engine.path_requests.discovery.contains_key(&dest));
}

fn expect_local_path_response(
    actions: &[TransportAction],
    dest: &[u8; 16],
    tag: &[u8],
    iface: InterfaceId,
) {
    assert_eq!(actions.len(), 1, "unexpected actions: {actions:?}");
    match &actions[0] {
        TransportAction::AnnounceLocalPathResponse {
            destination_hash,
            tag: action_tag,
            interface,
        } => {
            assert_eq!(destination_hash, dest);
            assert_eq!(action_tag.as_slice(), tag);
            assert_eq!(*interface, iface);
        }
        other => panic!("expected AnnounceLocalPathResponse, got {other:?}"),
    }
}

#[test]
fn path_request_for_local_destination_requests_path_response() {
    for transport_enabled in [true, false] {
        let mut engine = unenforced_engine(make_config(transport_enabled));
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        engine.register_interface(make_interface(2, constants::MODE_ACCESS_POINT));
        let dest = [0xE1; 16];
        engine.register_destination(dest, constants::DESTINATION_SINGLE);

        // A plain request (dest + tag) on interface 2.
        let tag = [0x5A; 16];
        let data = make_path_request_data(&dest, &tag);
        let actions = engine.handle_path_request(&data, InterfaceId(2), 1000.0);
        expect_local_path_response(&actions, &dest, &tag, InterfaceId(2));

        // A transport request (dest + requestor id + tag) on interface 1.
        let transport_tag = [0x33; 16];
        let data = make_transport_path_request_data(&dest, &[0x77; 16], &transport_tag);
        let actions = engine.handle_path_request(&data, InterfaceId(1), 1001.0);
        expect_local_path_response(&actions, &dest, &transport_tag, InterfaceId(1));

        // A short tag gives an invalid length, dropped since upstream
        // cda4d72b rather than answered with the tag unpadded.
        let short_tag = [0x34; 4];
        let short = make_transport_path_request_data(&dest, &[0x77; 16], &short_tag);
        let actions = engine.handle_path_request(&short, InterfaceId(1), 1001.5);
        assert!(
            actions.is_empty(),
            "short-tag request answered: {actions:?}"
        );

        // A repeated tag is dropped by the discovery tag dedup before it
        // reaches the local answer, as in Python.
        let actions = engine.handle_path_request(&data, InterfaceId(1), 1002.0);
        assert!(actions.is_empty(), "duplicate tag answered: {actions:?}");
        assert!(!engine.path_requests.discovery.contains_key(&dest));
    }
}

#[test]
fn path_request_for_non_local_destination_does_not_request_path_response() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_ACCESS_POINT));
    engine.register_destination([0xE1; 16], constants::DESTINATION_SINGLE);

    for (dest, iface) in [([0xE2; 16], 1), ([0xE3; 16], 2)] {
        let data = make_path_request_data(&dest, &[0x5B; 16]);
        let actions = engine.handle_path_request(&data, InterfaceId(iface), 1000.0);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, TransportAction::AnnounceLocalPathResponse { .. })),
            "non-local destination answered: {actions:?}"
        );
    }
}

#[test]
fn attached_announce_bypasses_interface_mode_filters() {
    // Transport.py:1445-1459: mode filters only apply to unattached announces.
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let dest = [0xE4; 16];
    engine.register_destination(dest, constants::DESTINATION_SINGLE);
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_ANNOUNCE,
        },
        0,
        &dest,
        None,
        constants::CONTEXT_PATH_RESPONSE,
        &[0xAB; 148],
    )
    .unwrap();

    let sent_on = |actions: Vec<TransportAction>| -> Vec<InterfaceId> {
        actions
            .into_iter()
            .filter_map(|a| match a {
                TransportAction::SendOnInterface { interface, .. } => Some(interface),
                _ => None,
            })
            .collect()
    };
    let attached = engine.handle_outbound(
        &packet,
        constants::DESTINATION_SINGLE,
        Some(InterfaceId(1)),
        1000.0,
    );
    assert_eq!(sent_on(attached), vec![InterfaceId(1)]);
    let unattached = engine.handle_outbound(&packet, constants::DESTINATION_SINGLE, None, 1000.0);
    assert_eq!(sent_on(unattached), vec![InterfaceId(2)]);
}

#[test]
fn test_path_request_forwarded_on_full_with_recursive_prs() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    let mut ingress = make_interface(1, constants::MODE_FULL);
    ingress.recursive_prs = true;
    engine.register_interface(ingress);
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD9; 16];
    let tag = [0x09; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, InterfaceId(2));
            assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
        }
        _ => panic!("expected SendOnInterface for recursive path request"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_recursive_prs_still_obeys_ingress_control() {
    let mut engine = unenforced_engine(make_config(true));
    let mut ingress = make_interface(1, constants::MODE_FULL);
    ingress.recursive_prs = true;
    let ingress_config = crate::transport::types::IngressControlConfig::enabled();
    ingress.ip_freq = ingress_config.pr_burst_freq_new + 1.0;
    ingress.ingress_control = ingress_config;
    ingress.started = 1000.0;
    engine.register_interface(ingress);
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDA; 16];
    let tag = [0x0A; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1001.0);

    assert!(actions.is_empty());
    assert!(!engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_queued_ingress_limited_path_request_cannot_escape_after_burst_clears() {
    let mut engine = unenforced_engine(make_config(true));
    let mut ingress = make_interface(1, constants::MODE_FULL);
    ingress.recursive_prs = true;
    ingress.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    ingress.ip_freq = 0.0;
    ingress.started = 0.0;
    engine.register_interface(ingress);
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xDB; 16];
    let tag = [0x0B; 16];
    let data = make_path_request_data(&dest, &tag);
    let actions =
        engine.handle_path_request_with_ingress_limit(&data, InterfaceId(1), 1000.0, true);

    assert!(actions.is_empty());
    assert!(!engine.path_requests.discovery.contains_key(&dest));
    assert!(!engine.pr_burst_active(&InterfaceId(1)));
}

#[test]
fn test_duplicate_discovery_path_request_is_suppressed() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD7; 16];
    engine.paths.table.insert(
        dest,
        PathSet::from_single(make_path_entry(100.0, 1, InterfaceId(1), dest), 1),
    );
    let tag = [0x07; 16];
    let data = make_path_request_data(&dest, &tag);

    let first = engine.handle_path_request(&data, InterfaceId(1), 1000.0);
    let second = engine.handle_path_request(&data, InterfaceId(1), 1001.0);

    assert_eq!(first.len(), 1);
    assert!(
        second.is_empty(),
        "duplicate discovery request should be dropped"
    );
    assert_eq!(engine.discovery_pr_tags_count(), 1);
}

#[test]
fn discovery_path_request_timeout_covers_slowest_interface_round_trip() {
    let mut engine = unenforced_engine(make_config(true));
    let mut ingress = make_interface(1, constants::MODE_ACCESS_POINT);
    ingress.bitrate = Some(4_000);
    let mut slow_egress = make_interface(2, constants::MODE_FULL);
    slow_egress.bitrate = Some(400);
    engine.register_interface(ingress);
    engine.register_interface(slow_egress);

    assert_eq!(engine.lowest_interface_bitrate(), Some(400));
    assert_eq!(engine.medium_path_timeout(), 26.0);

    assert_eq!(
        super::path_requests::discovery_path_request_timeout(&engine.interfaces),
        26.0
    );

    let destination = [0xd0; 16];
    let data = make_path_request_data(&destination, &[0x10; 16]);
    assert_eq!(
        engine
            .handle_path_request(&data, InterfaceId(1), 1000.0)
            .len(),
        1
    );
    assert_eq!(
        engine.path_requests.discovery_deadlines.get(&destination),
        Some(&1026.0)
    );

    let mut rng = rns_crypto::FixedRng::new(&[0x20; 32]);
    engine.tick(1016.0, &mut rng);
    assert!(engine.path_requests.discovery.contains_key(&destination));
    engine.tick(1027.0, &mut rng);
    assert!(!engine.path_requests.discovery.contains_key(&destination));
    assert!(!engine
        .path_requests
        .discovery_deadlines
        .contains_key(&destination));
}

#[test]
fn discovery_path_request_timeout_defaults_and_clamps_safely() {
    let mut interfaces = BTreeMap::new();
    assert_eq!(
        super::path_requests::lowest_interface_bitrate(&interfaces),
        None
    );
    assert_eq!(
        super::path_requests::discovery_path_request_timeout(&interfaces),
        constants::PATH_REQUEST_TIMEOUT
    );

    let mut fast = make_interface(1, constants::MODE_FULL);
    fast.bitrate = Some(1_000);
    interfaces.insert(fast.id, fast);
    assert_eq!(
        super::path_requests::discovery_path_request_timeout(&interfaces),
        constants::PATH_REQUEST_TIMEOUT
    );

    let mut zero = make_interface(2, constants::MODE_FULL);
    zero.bitrate = Some(0);
    interfaces.insert(zero.id, zero);
    assert_eq!(
        super::path_requests::lowest_interface_bitrate(&interfaces),
        Some(1_000)
    );
    assert_eq!(
        super::path_requests::discovery_path_request_timeout(&interfaces),
        constants::PATH_REQUEST_TIMEOUT
    );

    let mut below_minimum = make_interface(3, constants::MODE_FULL);
    below_minimum.bitrate = Some(1);
    interfaces.insert(below_minimum.id, below_minimum);
    assert_eq!(
        super::path_requests::discovery_path_request_timeout(&interfaces),
        1606.0
    );
}

#[test]
fn discovery_path_request_without_bitrate_uses_fixed_deadline() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let destination = [0xd1; 16];
    let data = make_path_request_data(&destination, &[0x11; 16]);
    assert_eq!(
        engine
            .handle_path_request(&data, InterfaceId(1), 2000.0)
            .len(),
        1
    );
    assert_eq!(
        engine.path_requests.discovery_deadlines.get(&destination),
        Some(&2015.0)
    );
}

#[test]
fn path_request_gate_registers_early_without_refresh_and_expires_at_45_seconds() {
    let mut engine = unenforced_engine(make_config(true));
    let destination = [0xd2; 16];

    let first = make_path_request_data(&destination, &[0x12; 16]);
    engine
        .accept_path_request(&first, InterfaceId(1), 1000.0)
        .expect("first unique request");
    assert_eq!(engine.path_requests.gates.get(&destination), Some(&1000.0));

    let second = make_path_request_data(&destination, &[0x13; 16]);
    engine
        .accept_path_request(&second, InterfaceId(2), 1020.0)
        .expect("different tag for the same destination");
    assert_eq!(
        engine.path_requests.gates.get(&destination),
        Some(&1000.0),
        "inbound duplicates must not extend the gate"
    );

    let mut rng = rns_crypto::FixedRng::new(&[0x21; 32]);
    engine.tick(1044.0, &mut rng);
    assert!(engine.path_requests.gates.contains_key(&destination));
    engine.tick(1050.0, &mut rng);
    assert!(!engine.path_requests.gates.contains_key(&destination));

    engine.record_outbound_path_request(destination, 2000.0);
    engine.record_outbound_path_request(destination, 2020.0);
    assert_eq!(engine.path_requests.gates.get(&destination), Some(&2020.0));
}

#[test]
fn same_destination_path_requests_share_one_search_and_batch_requesters() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    let mut second_requester = make_interface(2, constants::MODE_ACCESS_POINT);
    second_requester.out_capable = false;
    engine.register_interface(second_requester);
    engine.register_interface(make_interface(3, constants::MODE_FULL));
    let mut limited_requester = make_interface(4, constants::MODE_ACCESS_POINT);
    limited_requester.out_capable = false;
    engine.register_interface(limited_requester);

    let destination = [0xd3; 16];
    let first = make_path_request_data(&destination, &[0x21; 16]);
    let first_actions = engine.handle_path_request(&first, InterfaceId(1), 1000.0);
    assert_eq!(first_actions.len(), 1);
    assert!(matches!(
        &first_actions[0],
        TransportAction::SendOnInterface {
            interface: InterfaceId(3),
            ..
        }
    ));

    let second = make_path_request_data(&destination, &[0x22; 16]);
    assert!(engine
        .handle_path_request(&second, InterfaceId(2), 1000.1)
        .is_empty());

    let limited = make_path_request_data(&destination, &[0x23; 16]);
    let limited = engine
        .accept_path_request(&limited, InterfaceId(4), 1000.2)
        .expect("the limited request still has a unique tag");
    assert!(engine
        .handle_accepted_path_request_with_ingress_limit(limited, true)
        .is_empty());

    let request = engine
        .path_requests
        .discovery
        .get(&destination)
        .expect("the shared search remains pending");
    assert!(request.engaged);
    assert_eq!(
        request.requesting_interfaces,
        vec![InterfaceId(1), InterfaceId(2)]
    );
}

#[test]
fn test_path_request_ingress_burst_suppresses_recursive_discovery() {
    let mut engine = unenforced_engine(make_config(true));
    let mut ingress = make_interface(1, constants::MODE_ACCESS_POINT);
    ingress.ingress_control.enabled = true;
    ingress.ip_freq = constants::IC_PR_BURST_FREQ + 1.0;
    engine.register_interface(ingress);
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xE1; 16];
    let tag = [0x11; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert!(actions.is_empty());
    assert!(!engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_path_request_egress_limit_skips_only_limited_interface() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));

    let mut limited = make_interface(2, constants::MODE_FULL);
    limited.ingress_control.egress_enabled = true;
    limited.op_freq = constants::EC_PR_FREQ + 1.0;
    limited.op_samples = constants::EC_BURST_MIN_SAMPLES;
    engine.register_interface(limited);

    let mut allowed = make_interface(3, constants::MODE_FULL);
    allowed.ingress_control.egress_enabled = true;
    allowed.op_freq = 3.0;
    allowed.op_samples = constants::EC_BURST_MIN_SAMPLES;
    engine.register_interface(allowed);

    let dest = [0xE2; 16];
    let tag = [0x12; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, .. } => {
            assert_eq!(*interface, InterfaceId(3))
        }
        _ => panic!("expected SendOnInterface for the unlimited egress interface"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_recursive_path_request_skips_interface_with_queued_announces() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    let mut blocked = make_interface(2, constants::MODE_FULL);
    blocked.bitrate = Some(1_000);
    engine.register_interface(blocked);
    engine.register_interface(make_interface(3, constants::MODE_FULL));

    let _ = engine.announces.queues.gate_announce(
        InterfaceId(2),
        vec![0xAA; 100].into(),
        [0xA0; 16],
        1,
        900.0,
        900.0,
        Some(1_000),
        None,
        constants::ANNOUNCE_CAP,
    );
    let _ = engine.announces.queues.gate_announce(
        InterfaceId(2),
        vec![0xBB; 100].into(),
        [0xB0; 16],
        1,
        901.0,
        901.0,
        Some(1_000),
        None,
        constants::ANNOUNCE_CAP,
    );

    let dest = [0xE3; 16];
    let tag = [0x13; 16];
    let data = make_path_request_data(&dest, &tag);
    let actions = engine.handle_path_request(&data, InterfaceId(1), 902.0);

    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, .. } => {
            assert_eq!(*interface, InterfaceId(3));
        }
        _ => panic!("expected SendOnInterface for the unqueued egress interface"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_recursive_path_request_skips_interface_with_active_announce_cap() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    let mut blocked = make_interface(2, constants::MODE_FULL);
    blocked.bitrate = Some(1_000);
    engine.register_interface(blocked);

    let _ = engine.announces.queues.gate_announce(
        InterfaceId(2),
        vec![0xAA; 100].into(),
        [0xA0; 16],
        1,
        900.0,
        900.0,
        Some(1_000),
        None,
        constants::ANNOUNCE_CAP,
    );

    let dest = [0xE4; 16];
    let tag = [0x14; 16];
    let data = make_path_request_data(&dest, &tag);
    let actions = engine.handle_path_request(&data, InterfaceId(1), 901.0);

    assert!(actions.is_empty());
    assert!(!engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_recursive_path_request_reserves_announce_cap_on_sent_interface() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    let mut egress = make_interface(2, constants::MODE_FULL);
    egress.bitrate = Some(1_000);
    engine.register_interface(egress);

    let dest = [0xE5; 16];
    let tag = [0x15; 16];
    let data = make_path_request_data(&dest, &tag);
    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert_eq!(actions.len(), 1);
    let queue = engine
        .announces
        .queues
        .queue_for(&InterfaceId(2))
        .expect("sent recursive PR should create announce-cap state");
    assert!(
        queue.announce_allowed_at > 1000.0,
        "recursive PR should reserve announce-cap airtime"
    );
    assert!(queue.entries.is_empty());
}

#[test]
fn test_discovery_pr_tags_fifo_eviction() {
    let mut config = make_config(true);
    config.max_discovery_pr_tags = 2;
    let mut engine = unenforced_engine(config);

    let dest1 = [0xA1; 16];
    let dest2 = [0xA2; 16];
    let dest3 = [0xA3; 16];
    let tag1 = [0x01; 16];
    let tag2 = [0x02; 16];
    let tag3 = [0x03; 16];

    engine.handle_path_request(
        &make_path_request_data(&dest1, &tag1),
        InterfaceId(1),
        1000.0,
    );
    engine.handle_path_request(
        &make_path_request_data(&dest2, &tag2),
        InterfaceId(1),
        1001.0,
    );
    assert_eq!(engine.discovery_pr_tags_count(), 2);

    let unique1 = make_unique_tag(dest1, &tag1);
    let unique2 = make_unique_tag(dest2, &tag2);
    let unique3 = make_unique_tag(dest3, &tag3);
    assert!(engine.has_discovery_pr_tag(&unique1));
    assert!(engine.has_discovery_pr_tag(&unique2));

    engine.handle_path_request(
        &make_path_request_data(&dest1, &tag1),
        InterfaceId(1),
        1001.5,
    );
    assert_eq!(engine.discovery_pr_tags_count(), 2);

    engine.handle_path_request(
        &make_path_request_data(&dest3, &tag3),
        InterfaceId(1),
        1002.0,
    );
    assert_eq!(engine.discovery_pr_tags_count(), 2);
    assert!(!engine.has_discovery_pr_tag(&unique1));
    assert!(engine.has_discovery_pr_tag(&unique2));
    assert!(engine.has_discovery_pr_tag(&unique3));

    engine.handle_path_request(
        &make_path_request_data(&dest1, &tag1),
        InterfaceId(1),
        1003.0,
    );
    assert_eq!(engine.discovery_pr_tags_count(), 2);
    assert!(engine.has_discovery_pr_tag(&unique1));
    assert!(!engine.has_discovery_pr_tag(&unique2));
    assert!(engine.has_discovery_pr_tag(&unique3));
}

#[test]
fn test_path_destination_cap_evicts_oldest_and_clears_state() {
    let mut config = make_config(false);
    config.max_path_destinations = 2;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let dest1 = [0xB1; 16];
    let dest2 = [0xB2; 16];
    let dest3 = [0xB3; 16];

    engine.upsert_path_destination(
        dest1,
        make_path_entry(1000.0, 1, InterfaceId(1), [0x11; 16]),
        1000.0,
    );
    engine.upsert_path_destination(
        dest2,
        make_path_entry(1001.0, 1, InterfaceId(1), [0x22; 16]),
        1001.0,
    );
    engine
        .paths
        .states
        .insert(dest1, constants::STATE_UNRESPONSIVE);

    engine.upsert_path_destination(
        dest3,
        make_path_entry(1002.0, 1, InterfaceId(1), [0x33; 16]),
        1002.0,
    );

    assert_eq!(engine.path_table_count(), 2);
    assert!(!engine.has_path(&dest1));
    assert!(engine.has_path(&dest2));
    assert!(engine.has_path(&dest3));
    assert!(!engine.paths.states.contains_key(&dest1));
    assert_eq!(engine.path_destination_cap_evict_count(), 1);
}

#[test]
fn test_existing_path_destination_update_does_not_trigger_cap_eviction() {
    let mut config = make_config(false);
    config.max_path_destinations = 2;
    config.max_paths_per_destination = 2;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    let dest1 = [0xC1; 16];
    let dest2 = [0xC2; 16];

    engine.upsert_path_destination(
        dest1,
        make_path_entry(1000.0, 2, InterfaceId(1), [0x11; 16]),
        1000.0,
    );
    engine.upsert_path_destination(
        dest2,
        make_path_entry(1001.0, 2, InterfaceId(1), [0x22; 16]),
        1001.0,
    );

    engine.upsert_path_destination(
        dest2,
        make_path_entry(1002.0, 1, InterfaceId(1), [0x23; 16]),
        1002.0,
    );

    assert_eq!(engine.path_table_count(), 2);
    assert!(engine.has_path(&dest1));
    assert!(engine.has_path(&dest2));
}

fn numbered_dest(i: u32) -> [u8; 16] {
    let mut dest = [0u8; 16];
    dest.copy_from_slice(&crate::hash::full_hash(&i.to_be_bytes())[..16]);
    dest
}

#[test]
fn new_path_destinations_below_cap_are_kept_until_periodic_cull() {
    let mut config = make_config(true);
    config.max_path_destinations = crate::transport::types::DEFAULT_MAX_PATH_DESTINATIONS;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    // More never-used paths than the unused pool target, but below the cap:
    // inserting them must not cull anything.
    let count = (constants::PATH_POOL_UNUSED_MAX + 500) as u32;
    for i in 0..count {
        let now = 1000.0 + f64::from(i) * 0.001;
        engine.upsert_path_destination(
            numbered_dest(i),
            make_path_entry(now, 2, InterfaceId(1), [0x11; 16]),
            now,
        );
    }
    assert_eq!(engine.path_table_count(), count as usize);
    assert_eq!(engine.path_destination_cap_evict_count(), 0);

    // The periodic cull trims the never-used pool to its target once its
    // pool check is due.
    let mut rng = rns_crypto::FixedRng::new(&[0x42; 32]);
    let start = 1010.0;
    let _ = engine.tick(start, &mut rng);
    assert_eq!(engine.path_table_count(), count as usize);
    let _ = engine.tick(
        start + constants::PATH_POOL_SIZE_CHECK_INTERVAL + 1.0,
        &mut rng,
    );
    assert_eq!(engine.path_table_count(), constants::PATH_POOL_UNUSED_MAX);
}

/// Reaching the destination cap evicts a batch of destinations, never-used
/// and oldest first, but does not trim the never-used pool down to its
/// target, which would drop most of a table of fresh paths at once.
#[test]
fn path_destination_cap_does_not_trim_never_used_pool() {
    let cap = 4096usize;
    let mut config = make_config(true);
    config.max_path_destinations = cap;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    assert!(cap > constants::PATH_POOL_UNUSED_MAX);

    let used_dest = numbered_dest(0);
    let mut used = make_path_entry(1000.0, 2, InterfaceId(1), [0x11; 16]);
    used.used = 1000.0;
    engine.upsert_path_destination(used_dest, used, 1000.0);
    let count = cap as u32 + 1000;
    for i in 1..count {
        let now = 1000.0 + f64::from(i) * 0.001;
        engine.upsert_path_destination(
            numbered_dest(i),
            make_path_entry(now, 2, InterfaceId(1), [0x11; 16]),
            now,
        );
    }
    assert!(engine.path_table_count() <= cap);
    assert!(engine.path_table_count() >= cap - cap / 32);
    // The oldest destination was in use, so never-used ones went first.
    assert!(engine.has_path(&used_dest));
    assert!(!engine.has_path(&numbered_dest(1)));
    assert!(engine.has_path(&numbered_dest(count - 1)));
}

fn insert_unused_paths(engine: &mut TransportEngine, from: u32, count: u32, now: f64) {
    for i in from..from + count {
        engine.upsert_path_destination(
            numbered_dest(i),
            make_path_entry(now, 2, InterfaceId(1), [0x11; 16]),
            now,
        );
    }
}

#[test]
fn periodic_cull_trims_never_used_pool_only_when_check_is_due() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let mut rng = rns_crypto::FixedRng::new(&[0x42; 32]);
    let pool_max = constants::PATH_POOL_UNUSED_MAX;
    let interval = constants::PATH_POOL_SIZE_CHECK_INTERVAL;

    // The first tick starts the clock: the first pool check is due a whole
    // interval later.
    let start = 100.0;
    let _ = engine.tick(start, &mut rng);
    insert_unused_paths(&mut engine, 0, pool_max as u32 + 10, start);
    let expired = [0xEE; 16];
    let mut expiring = make_path_entry(start, 2, InterfaceId(1), [0x11; 16]);
    expiring.expires = start + 1.0;
    engine.upsert_path_destination(expired, expiring, start);

    // A 5 s cull before the check is due removes expired paths but leaves
    // the never-used pool over its target.
    let _ = engine.tick(start + constants::TABLES_CULL_INTERVAL + 1.0, &mut rng);
    assert!(!engine.has_path(&expired));
    assert_eq!(engine.path_table_count(), pool_max + 10);
    let _ = engine.tick(start + interval, &mut rng);
    assert_eq!(engine.path_table_count(), pool_max + 10);

    // Once due, the pool is trimmed to its target.
    let checked = start + interval + constants::TABLES_CULL_INTERVAL + 1.0;
    let _ = engine.tick(checked, &mut rng);
    assert_eq!(engine.path_table_count(), pool_max);

    // The next check is due a whole interval after that one.
    insert_unused_paths(&mut engine, 100_000, 10, checked);
    let _ = engine.tick(checked + constants::TABLES_CULL_INTERVAL + 1.0, &mut rng);
    assert_eq!(engine.path_table_count(), pool_max + 10);
    let _ = engine.tick(checked + interval + 1.0, &mut rng);
    assert_eq!(engine.path_table_count(), pool_max);
}

#[test]
fn path_destination_cap_holds_under_flood_of_used_paths() {
    let cap = 256usize;
    let mut config = make_config(true);
    config.max_path_destinations = cap;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    // Used paths survive the cull, so every insert at the cap must evict.
    let count = 2000u32;
    let mut at_cap_inserts = 0usize;
    for i in 0..count {
        let now = 1000.0 + f64::from(i);
        let mut entry = make_path_entry(now, 2, InterfaceId(1), [0x11; 16]);
        entry.used = now;
        if engine.path_table_count() == cap {
            at_cap_inserts += 1;
        }
        engine.upsert_path_destination(numbered_dest(i), entry, now);
        assert!(engine.path_table_count() <= cap);
        assert!(engine.has_path(&numbered_dest(i)));
    }
    // The oldest destinations were evicted, the newest kept.
    assert!(!engine.has_path(&numbered_dest(0)));
    assert!(engine.has_path(&numbered_dest(count - 2)));
    assert_eq!(
        engine.path_destination_cap_evict_count(),
        count as usize - engine.path_table_count()
    );
    // Eviction makes room in batches, so most inserts past the cap find
    // room without another whole-table cull and scan.
    assert!(at_cap_inserts * 4 <= count as usize - cap);
}

#[test]
fn outbound_rejects_packets_at_pathfinder_hop_limit() {
    let mut engine = unenforced_engine(make_config(true));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let allowed = RawPacket::pack(
        flags,
        constants::PATHFINDER_M - 1,
        &[0xC3; 16],
        None,
        constants::CONTEXT_NONE,
        b"allowed",
    )
    .unwrap();
    let excessive = RawPacket::pack(
        flags,
        constants::PATHFINDER_M,
        &[0xC4; 16],
        None,
        constants::CONTEXT_NONE,
        b"excessive",
    )
    .unwrap();

    assert!(!engine
        .handle_outbound(&allowed, constants::DESTINATION_PLAIN, None, 1000.0)
        .is_empty());
    assert_eq!(engine.packet_hashlist_len(), 1);

    assert!(engine
        .handle_outbound(&excessive, constants::DESTINATION_PLAIN, None, 1001.0)
        .is_empty());
    assert_eq!(engine.packet_hashlist_len(), 1);
}

#[test]
fn test_redirect_path_replaces_stale_transport_next_hop() {
    let mut engine = unenforced_engine(make_config(true));
    let original_interface = InterfaceId(1);
    let direct_interface = InterfaceId(2);
    engine.register_interface(make_interface(original_interface.0, constants::MODE_FULL));
    engine.register_interface(make_interface(direct_interface.0, constants::MODE_FULL));

    let link_id = [0xD1; 16];
    let facilitator = [0xFA; 16];
    engine.inject_path(
        link_id,
        make_path_entry(1000.0, 2, original_interface, facilitator),
    );

    engine.redirect_path(&link_id, direct_interface, 1001.0);

    let path = engine.paths.table[&link_id].primary().unwrap();
    assert_eq!(path.receiving_interface, direct_interface);
    assert_eq!(path.next_hop, link_id);
    assert_eq!(path.hops, 1);
    assert_eq!(path.timestamp, 1001.0);
    assert_eq!(path.expires, 4601.0);

    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &link_id,
        None,
        constants::CONTEXT_CHANNEL,
        b"direct payload",
    )
    .unwrap();

    let actions = engine.handle_outbound(
        &packet,
        constants::DESTINATION_LINK,
        Some(direct_interface),
        1002.0,
    );
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, direct_interface);
            assert_eq!(&**raw, packet.raw.as_slice());
            assert_eq!(raw[0] >> 6, constants::HEADER_1);
        }
        other => panic!("expected direct interface send, got {other:?}"),
    }
}

#[test]
fn test_redirect_path_creates_direct_next_hop() {
    let mut engine = unenforced_engine(make_config(true));
    let link_id = [0xD2; 16];
    let direct_interface = InterfaceId(7);

    engine.redirect_path(&link_id, direct_interface, 2000.0);

    let path = engine.paths.table[&link_id].primary().unwrap();
    assert_eq!(path.receiving_interface, direct_interface);
    assert_eq!(path.next_hop, link_id);
    assert_eq!(path.hops, 1);
}

#[test]
fn test_roaming_loop_prevention() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ROAMING));

    let dest = [0xD3; 16];
    // Path is known and routes through the same interface (1)
    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 900.0,
                next_hop: [0xAA; 16],
                hops: 2,
                expires: 9999.0,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(1),
                packet_hash: [0; 32],
                announce_raw: None,
                used: 0.0,
            },
            1,
        ),
    );

    let tag = [0x03; 16];
    let data = make_path_request_data(&dest, &tag);

    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    // ROAMING interface, path next-hop on same interface → loop prevention, no action
    assert!(actions.is_empty());
    assert!(!engine.announces.table.contains_key(&dest));
}

/// Build a minimal HEADER_1 announce raw packet for testing.
fn make_announce_raw(dest_hash: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    // HEADER_1: [flags:1][hops:1][dest:16][context:1][data:*]
    // flags: HEADER_1(0) << 6 | context_flag(0) << 5 | TRANSPORT_BROADCAST(0) << 4 | SINGLE(0) << 2 | ANNOUNCE(1)
    let flags: u8 = 0x01; // HEADER_1, no context, broadcast, single, announce
    let mut raw = Vec::new();
    raw.push(flags);
    raw.push(0x02); // hops
    raw.extend_from_slice(dest_hash);
    raw.push(constants::CONTEXT_NONE);
    raw.extend_from_slice(payload);
    raw
}

#[test]
fn learned_path_is_answered_while_request_gate_timestamp_remains() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD5; 16];
    let payload = vec![0xAB; 32]; // simulated announce data (pubkey, sig, etc.)
    let announce_raw = make_announce_raw(&dest, &payload);

    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 900.0,
                next_hop: [0xBB; 16],
                hops: 2,
                expires: 9999.0,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(2),
                packet_hash: [0; 32],
                announce_raw: Some(announce_raw.clone()),
                used: 0.0,
            },
            1,
        ),
    );
    engine.record_outbound_path_request(dest, 999.0);
    let gate_before = engine.path_requests.gates[&dest];

    let tag = [0x05; 16];
    let data = make_path_request_data(&dest, &tag);
    let _actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    // The announce table should now have an entry with populated packet_raw/packet_data
    let entry = engine
        .announces
        .table
        .get(&dest)
        .expect("announce entry must exist");
    assert_eq!(entry.packet_raw, announce_raw);
    assert_eq!(entry.packet_data, payload);
    assert!(entry.block_rebroadcasts);
    assert!(engine.path_requests.gates.contains_key(&dest));
    assert_eq!(engine.path_requests.gates[&dest], gate_before);
    assert!(!engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_path_request_discovers_when_known_path_has_no_announce_raw() {
    let mut engine = unenforced_engine(make_config(true));
    engine.set_stamp_prs(false);
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest = [0xD6; 16];

    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            PathEntry {
                timestamp: 900.0,
                next_hop: [0xCC; 16],
                hops: 1,
                expires: 9999.0,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(2),
                packet_hash: [0; 32],
                announce_raw: None, // no raw data available
                used: 0.0,
            },
            1,
        ),
    );

    let tag = [0x06; 16];
    let data = make_path_request_data(&dest, &tag);
    let actions = engine.handle_path_request(&data, InterfaceId(1), 1000.0);

    assert!(!engine.announces.table.contains_key(&dest));
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TransportAction::SendOnInterface { interface, raw } => {
            assert_eq!(*interface, InterfaceId(2));
            assert_recursive_path_request_packet(raw.as_ref(), &dest, &tag);
        }
        _ => panic!("expected SendOnInterface for recursive path request"),
    }
    assert!(engine.path_requests.discovery.contains_key(&dest));
}

#[test]
fn test_discovery_request_consumed_on_announce() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));

    let dest = [0xD4; 16];

    // Simulate a waiting discovery request
    engine.path_requests.discovery.insert(
        dest,
        DiscoveryPathRequest {
            timestamp: 900.0,
            requesting_interfaces: vec![InterfaceId(1)],
            engaged: true,
        },
    );

    // Consume it
    let iface = engine.discovery_path_requests_waiting(&dest);
    assert_eq!(iface, Some(vec![InterfaceId(1)]));

    // Should be gone now
    assert!(!engine.path_requests.discovery.contains_key(&dest));
    assert_eq!(engine.discovery_path_requests_waiting(&dest), None);
}

#[test]
fn test_pending_path_request_announce_bypasses_ingress_control() {
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = 10_000.0;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    engine.register_interface(make_interface(2, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(3, constants::MODE_ACCESS_POINT));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash =
        crate::destination::destination_hash("ingress", &["path-request"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("ingress", &["path-request"]);
    let announce_raw = build_announce_for_issue4(&dest_hash, &name_hash);

    engine.path_requests.discovery.insert(
        dest_hash,
        DiscoveryPathRequest {
            timestamp: 999.0,
            requesting_interfaces: vec![InterfaceId(2), InterfaceId(3)],
            engaged: true,
        },
    );

    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &announce_raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert!(engine.has_path(&dest_hash));
    assert!(!engine.path_requests.discovery.contains_key(&dest_hash));
    assert!(actions.iter().any(|a| {
        matches!(
            a,
            TransportAction::AnnounceReceived(announce)
                if announce.destination_hash == dest_hash
                    && announce.receiving_interface == InterfaceId(1)
        )
    }));
    assert!(actions.iter().any(|action| {
        let TransportAction::SendOnInterface { interface, raw } = action else {
            return false;
        };
        *interface == InterfaceId(3)
            && RawPacket::unpack(raw)
                .is_ok_and(|packet| packet.context == constants::CONTEXT_PATH_RESPONSE)
    }));

    let entry = engine
        .announces
        .table
        .get(&dest_hash)
        .expect("path response announce should be queued");
    assert!(entry.block_rebroadcasts);
    assert_eq!(entry.attached_interface, Some(InterfaceId(2)));
}

// =========================================================================
// Issue #4: Shared instance client 1-hop transport injection
// =========================================================================

/// Helper: build a valid announce packet for use in issue #4 tests.
fn build_announce_for_issue4(dest_hash: &[u8; 16], name_hash: &[u8; 10]) -> Vec<u8> {
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let random_hash = [0x42u8; 10];
    let (announce_data, _) = crate::announce::AnnounceData::pack(
        &identity,
        dest_hash,
        name_hash,
        &random_hash,
        None,
        None,
    )
    .unwrap();
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    RawPacket::pack(
        flags,
        0,
        dest_hash,
        None,
        constants::CONTEXT_NONE,
        &announce_data,
    )
    .unwrap()
    .raw
}

#[test]
fn test_ingress_held_announce_preserves_rx_metadata_on_release() {
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.ia_samples = constants::IC_DEQUE_MIN_SAMPLE + 1;
    inbound.started = 0.0;
    engine.register_interface(inbound);

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash = crate::destination::destination_hash("ingress", &["rx"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("ingress", &["rx"]);
    let announce_raw = build_announce_for_issue4(&dest_hash, &name_hash);
    let rx = RxMetadata {
        rssi: Some(-91),
        snr: Some(5.5),
    };

    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let held_actions = engine.handle_inbound(
        InboundFrame::new(&announce_raw, InterfaceId(1), 10000.0).with_rx(rx),
        &mut rng,
    );

    assert!(held_actions.is_empty());
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert!(!engine.has_path(&dest_hash));

    engine
        .interfaces
        .get_mut(&InterfaceId(1))
        .expect("interface must exist")
        .ia_freq = 0.0;

    // As upstream, the first release ends the burst and is held again, with
    // its metadata; the next one is accepted.
    let first_release = 10000.0 + constants::IC_BURST_PENALTY + 1.0;
    engine.tick(first_release, &mut rng);
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    let released_actions = engine.tick(
        first_release + constants::IC_HELD_RELEASE_INTERVAL + 1.0,
        &mut rng,
    );

    let released_rx = released_actions.iter().find_map(|action| match action {
        TransportAction::AnnounceReceived(announce) if announce.destination_hash == dest_hash => {
            Some(announce.rx)
        }
        _ => None,
    });

    assert_eq!(released_rx, Some(rx));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert!(engine.has_path(&dest_hash));
}

#[test]
fn test_issue4_local_client_single_data_to_1hop_rewrites_on_outbound() {
    // Shared clients learn remote paths via their local shared-instance
    // interface and must inject transport headers on outbound when the
    // destination is exactly 1 hop away behind the daemon.

    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash =
        crate::destination::destination_hash("issue4", &["test"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("issue4", &["test"]);
    let announce_raw = build_announce_for_issue4(&dest_hash, &name_hash);

    // Model the announce as already forwarded by the shared daemon to
    // the local client. The raw hop count is 1 so that after the local
    // client hop compensation the learned path remains 1 hop away.
    let mut announce_packet = RawPacket::unpack(&announce_raw).unwrap();
    announce_packet.raw[1] = 1;
    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &announce_packet.raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );
    assert!(engine.has_path(&dest_hash));
    assert_eq!(engine.hops_to(&dest_hash), Some(1));

    // Build DATA from the shared client to the 1-hop destination.
    let data_flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let data_packet = RawPacket::pack(
        data_flags,
        0,
        &dest_hash,
        None,
        constants::CONTEXT_NONE,
        b"hello",
    )
    .unwrap();

    let actions = engine.handle_outbound(&data_packet, constants::DESTINATION_SINGLE, None, 1001.0);

    let send = actions.iter().find_map(|a| match a {
        TransportAction::SendOnInterface { interface, raw } => Some((interface, raw)),
        _ => None,
    });
    let (interface, raw) = send.expect("shared client should emit a transport-injected packet");
    assert_eq!(*interface, InterfaceId(1));
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_2);
    assert_eq!(flags.transport_type, constants::TRANSPORT_TRANSPORT);
}

#[test]
fn test_local_client_forward_to_external_applies_local_hops_delta() {
    let daemon_id = [0x42; 16];
    let mut config = make_config(true);
    config.local_hops_delta = 5;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest_hash = [0xB7; 16];
    engine.upsert_path_destination(
        dest_hash,
        make_path_entry(1000.0, 1, InterfaceId(2), dest_hash),
        1000.0,
    );

    let flags = PacketFlags {
        header_type: constants::HEADER_2,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_TRANSPORT,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let packet = RawPacket::pack(
        flags,
        0,
        &dest_hash,
        Some(&daemon_id),
        constants::CONTEXT_NONE,
        b"from local client",
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x44; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let raw = actions.iter().find_map(|action| match action {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("local-client DATA should be forwarded externally");
    assert_eq!(raw[1], 5);
    let forwarded_flags = PacketFlags::unpack(raw[0]);
    assert_eq!(forwarded_flags.header_type, constants::HEADER_1);
    assert_eq!(&raw[2..18], &dest_hash);
}

#[test]
fn forwarding_a_packet_marks_its_path_used() {
    let transport_id = [0x42; 16];
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let dest_hash = [0xB9; 16];
    engine.upsert_path_destination(
        dest_hash,
        make_path_entry(1000.0, 2, InterfaceId(2), [0x29; 16]),
        1000.0,
    );
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        &dest_hash,
        Some(&transport_id),
        constants::CONTEXT_NONE,
        b"relayed",
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x44; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1500.0),
        &mut rng,
    );
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::SendOnInterface { interface, .. } if *interface == InterfaceId(2)
    )));
    let path = engine.paths.table[&dest_hash].primary().unwrap();
    // Used, so the unused path pool culling keeps it; the announce time
    // stays what it was.
    assert_eq!(path.used, 1500.0);
    assert_eq!(path.timestamp, 1000.0);
}

#[test]
fn relayed_link_traffic_marks_the_destination_path_used() {
    let link_id = [0x4D; 16];
    let mut engine = relay_with_validated_link(link_id);
    engine.upsert_path_destination(
        [0xBB; 16],
        make_path_entry(1000.0, 1, InterfaceId(2), [0xBB; 16]),
        1000.0,
    );
    let packet = link_data_packet(&link_id, constants::CONTEXT_NONE, b"link payload");
    let decoded = DecodedPacket::unpack(&packet.raw).unwrap();
    let actions = handle_decoded_at(&mut engine, decoded, 1500.0);
    assert!(actions
        .iter()
        .any(|action| matches!(action, TransportAction::SendOnInterface { .. })));
    assert_eq!(
        engine.paths.table[&[0xBB; 16]].primary().unwrap().used,
        1500.0
    );
}

#[test]
fn transported_link_proof_timeout_uses_outbound_interface_bitrate() {
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.bitrate = Some(4_000);
    let mut outbound = make_interface(2, constants::MODE_FULL);
    outbound.bitrate = Some(400);
    engine.register_interface(inbound);
    engine.register_interface(outbound);

    let destination_hash = [0xb8; 16];
    engine.inject_path(
        destination_hash,
        PathEntry {
            timestamp: 900.0,
            next_hop: [0x29; 16],
            hops: 2,
            expires: 2000.0,
            random_blobs: Vec::new(),
            receiving_interface: InterfaceId(2),
            packet_hash: [0x39; 32],
            announce_raw: None,
            used: 0.0,
        },
    );
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_LINKREQUEST,
        },
        0,
        &destination_hash,
        Some(&[0x42; 16]),
        constants::CONTEXT_NONE,
        &[0x49; 64],
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x59; 32]);
    engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1000.0),
        &mut rng,
    );

    let entry = engine
        .routes
        .links
        .values()
        .next()
        .expect("transported link request should create tracking state");
    assert_eq!(entry.next_hop_interface, InterfaceId(2));
    assert_eq!(entry.received_interface, InterfaceId(1));
    assert_eq!(entry.proof_timeout, 1022.0);
}

#[test]
fn extra_link_proof_timeout_requires_positive_interface_bitrate() {
    let mut interface = make_interface(1, constants::MODE_FULL);
    assert_eq!(super::inbound_engine::extra_link_proof_timeout(None), 0.0);
    assert_eq!(
        super::inbound_engine::extra_link_proof_timeout(Some(&interface)),
        0.0
    );

    interface.bitrate = Some(0);
    assert_eq!(
        super::inbound_engine::extra_link_proof_timeout(Some(&interface)),
        0.0
    );

    interface.bitrate = Some(400);
    assert_eq!(
        super::inbound_engine::extra_link_proof_timeout(Some(&interface)),
        10.0
    );
}

#[test]
fn test_local_client_link_routing_to_external_applies_local_hops_delta() {
    let mut config = make_config(true);
    config.local_hops_delta = 5;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let link_id = [0x4C; 16];
    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0xAA; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 3,
            received_interface: InterfaceId(1),
            taken_hops: 0,
            destination_hash: [0xBB; 16],
            validated: true,
            proof_timeout: 1100.0,
            traffic: 0,
        },
    );

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        &link_id,
        None,
        constants::CONTEXT_CHANNEL,
        b"link data",
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x45; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let raw = actions.iter().find_map(|action| match action {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("local-client link packet should be forwarded externally");
    assert_eq!(raw[1], 5);
}

#[test]
fn test_instance_local_link_routing_preserves_hops() {
    let mut config = make_config(true);
    config.local_hops_delta = 5;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_local_client_interface(2));

    let link_id = [0x4D; 16];
    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0xAA; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 0,
            received_interface: InterfaceId(1),
            taken_hops: 0,
            destination_hash: [0xBB; 16],
            validated: true,
            proof_timeout: 1100.0,
            traffic: 0,
        },
    );

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        &link_id,
        None,
        constants::CONTEXT_CHANNEL,
        b"local link data",
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x46; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let raw = actions.iter().find_map(|action| match action {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("instance-local link packet should be forwarded");
    assert_eq!(raw[1], 0);
}

#[test]
fn test_local_client_proof_to_external_applies_local_hops_delta() {
    let mut config = make_config(true);
    config.local_hops_delta = 5;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let proof_dest = [0xA5; 16];
    engine.routes.reverse.insert(
        proof_dest,
        tables::ReverseEntry {
            receiving_interface: InterfaceId(2),
            outbound_interface: InterfaceId(1),
            timestamp: 1000.0,
        },
    );

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        0,
        &proof_dest,
        None,
        constants::CONTEXT_NONE,
        &[0xCC; 32],
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x47; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let raw = actions.iter().find_map(|action| match action {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("local-client proof should be forwarded externally");
    assert_eq!(raw[1], 5);
}

#[test]
fn test_proof_for_local_client_preserves_hops() {
    let mut config = make_config(true);
    config.local_hops_delta = 5;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_local_client_interface(2));

    let proof_dest = [0xA6; 16];
    engine.routes.reverse.insert(
        proof_dest,
        tables::ReverseEntry {
            receiving_interface: InterfaceId(2),
            outbound_interface: InterfaceId(1),
            timestamp: 1000.0,
        },
    );

    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_PROOF,
        },
        0,
        &proof_dest,
        None,
        constants::CONTEXT_NONE,
        &[0xCD; 32],
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x48; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let raw = actions.iter().find_map(|action| match action {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("proof for local client should be forwarded");
    assert_eq!(raw[1], 0);
}

#[test]
fn test_issue4_external_data_to_shared_client_strips_transport_header() {
    let daemon_id = [0x42; 16];
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_local_client_interface(2));

    let dest_hash = [0x99; 16];
    engine.upsert_path_destination(
        dest_hash,
        make_path_entry(1000.0, 1, InterfaceId(2), daemon_id),
        1000.0,
    );

    let h2_flags = PacketFlags {
        header_type: constants::HEADER_2,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_TRANSPORT,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let mut h2_raw = Vec::new();
    h2_raw.push(h2_flags.pack());
    h2_raw.push(0);
    h2_raw.extend_from_slice(&daemon_id);
    h2_raw.extend_from_slice(&dest_hash);
    h2_raw.push(constants::CONTEXT_NONE);
    h2_raw.extend_from_slice(b"hello shared client");

    let mut rng = rns_crypto::FixedRng::new(&[0x22; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &h2_raw,
            iface: InterfaceId(1),
            now: 1001.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );

    let raw = actions.iter().find_map(|a| match a {
        TransportAction::SendOnInterface { interface, raw } if *interface == InterfaceId(2) => {
            Some(raw)
        }
        _ => None,
    });
    let raw = raw.expect("daemon should forward external DATA to shared client");
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_1);
    assert_eq!(flags.transport_type, constants::TRANSPORT_BROADCAST);
    assert_eq!(&raw[2..18], &dest_hash);
    assert_eq!(&raw[19..], b"hello shared client");
}

#[test]
fn test_issue4_external_data_to_1hop_via_transport_works() {
    // Control test: when a DATA packet arrives from an external interface
    // with HEADER_2 and the daemon's transport_id, the daemon correctly
    // forwards it via step 5.  This proves the multi-hop path works;
    // it's only the 1-hop shared-client case that's broken.

    let daemon_id = [0x42; 16];
    let mut engine = unenforced_engine(TransportConfig {
        transport_enabled: true,
        identity_hash: Some(daemon_id),
        local_hops_delta: 0,
        prefer_shorter_path: false,
        max_paths_per_destination: 1,
        unresponsive_path_recovery: crate::transport::types::UnresponsivePathRecovery::Native,
        packet_hashlist_max_entries: constants::HASHLIST_MAXSIZE,
        packet_hashlist_allocation: crate::transport::types::PacketHashlistAllocation::Eager,
        max_discovery_pr_tags: constants::MAX_PR_TAGS,
        max_path_destinations: usize::MAX,
        max_tunnel_destinations_total: usize::MAX,
        max_reverse_entries: crate::transport::types::DEFAULT_MAX_REVERSE_ENTRIES,
        max_link_entries: crate::transport::types::DEFAULT_MAX_LINK_ENTRIES,
        destination_timeout_secs: constants::DESTINATION_TIMEOUT,
        announce_table_ttl_secs: constants::ANNOUNCE_TABLE_TTL,
        announce_table_max_bytes: constants::ANNOUNCE_TABLE_MAX_BYTES,
        announce_sig_cache_enabled: true,
        announce_sig_cache_max_entries: constants::ANNOUNCE_SIG_CACHE_MAXSIZE,
        announce_sig_cache_ttl_secs: constants::ANNOUNCE_SIG_CACHE_TTL,
        announce_queue_max_entries: 256,
        announce_queue_max_interfaces: 1024,
    });
    engine.register_interface(make_interface(1, constants::MODE_FULL)); // inbound
    engine.register_interface(make_interface(2, constants::MODE_FULL)); // outbound to Bob

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash =
        crate::destination::destination_hash("issue4", &["ctrl"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("issue4", &["ctrl"]);
    let announce_raw = build_announce_for_issue4(&dest_hash, &name_hash);

    // Feed announce from interface 2 (Bob's side), hops=0 → stored as hops=1
    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &announce_raw,
            iface: InterfaceId(2),
            now: 1000.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    );
    assert_eq!(engine.hops_to(&dest_hash), Some(1));

    // Now send a HEADER_2 transport packet addressed to the daemon
    // (simulating what Alice would send in a multi-hop scenario)
    let h2_flags = PacketFlags {
        header_type: constants::HEADER_2,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_TRANSPORT,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    // Build HEADER_2 manually: [flags, hops, transport_id(16), dest_hash(16), context, data...]
    let mut h2_raw = Vec::new();
    h2_raw.push(h2_flags.pack());
    h2_raw.push(0); // hops
    h2_raw.extend_from_slice(&daemon_id); // transport_id = daemon
    h2_raw.extend_from_slice(&dest_hash);
    h2_raw.push(constants::CONTEXT_NONE);
    h2_raw.extend_from_slice(b"hello via transport");

    let mut rng2 = rns_crypto::FixedRng::new(&[0x22; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &h2_raw,
            iface: InterfaceId(1),
            now: 1001.0,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng2,
    );

    // This SHOULD forward via step 5 (transport forwarding)
    let has_send = actions.iter().any(|a| {
        matches!(
            a,
            TransportAction::SendOnInterface { interface, .. } if *interface == InterfaceId(2)
        )
    });
    assert!(
        has_send,
        "HEADER_2 transport packet should be forwarded (control test)"
    );
}

#[test]
fn decoded_admission_rechecks_dedup_state_before_ingestion() {
    let mut engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let raw = RawPacket::pack(
        flags,
        0,
        &[7; 16],
        None,
        constants::CONTEXT_NONE,
        b"payload",
    )
    .unwrap();
    let decoded = DecodedPacket::unpack(&raw.raw).unwrap();
    assert!(engine.accepts_decoded_packet(&decoded, InterfaceId(1)));
    engine.packet_hashlist.add(raw.packet_hash);
    assert!(!engine.accepts_decoded_packet(&decoded, InterfaceId(1)));
    let mut rng = rns_crypto::FixedRng::new(&[0; 64]);
    assert!(engine
        .handle_decoded_inbound_with_announce_queue(
            DecodedInboundFrame {
                decoded,
                iface: InterfaceId(1),
                now: 1.0,
                rx: RxMetadata::default()
            },
            &mut rng,
            None,
        )
        .is_empty());
}

#[test]
fn decoded_admission_rechecks_interface_hops_and_preserves_metadata() {
    let mut engine = unenforced_engine(make_config(false));
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_PLAIN,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let raw = RawPacket::pack(
        flags,
        1,
        &[7; 16],
        None,
        constants::CONTEXT_NONE,
        b"payload",
    )
    .unwrap();
    let decoded = DecodedPacket::unpack(&raw.raw).unwrap();
    assert!(!engine.accepts_decoded_packet(&decoded, InterfaceId(1)));
    let mut iface = make_interface(1, constants::MODE_FULL);
    iface.is_local_client = true;
    engine.interfaces.insert(iface.id, iface);
    assert!(engine.accepts_decoded_packet(&decoded, InterfaceId(1)));
    assert!(engine.accepts_decoded_packet(&decoded, InterfaceId(1)));
    assert_eq!(decoded.packet().hops, 1);
    let rx = RxMetadata {
        rssi: Some(-70),
        snr: Some(3.5),
    };
    let ctx = engine
        .prepare_decoded_packet(DecodedInboundFrame {
            decoded,
            iface: InterfaceId(1),
            now: 42.0,
            rx,
        })
        .unwrap();
    assert_eq!(ctx.packet.hops, 1);
    assert_eq!(*ctx.packet.raw, *raw.raw);
    assert_eq!(ctx.packet.packet_hash, raw.packet_hash);
    assert_eq!(ctx.packet.rssi, rx.rssi);
    assert_eq!(ctx.packet.snr, rx.snr);
    assert_eq!(ctx.now, 42.0);
}

// Requests and announcements can arrive just before each one-second driver tick.
// Replacing a due entry must not postpone it beyond every subsequent tick.
#[test]
fn repeated_path_requests_do_not_postpone_pending_response() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let dest = [0xD6; 16];
    let mut path = make_path_entry(100.0, 1, InterfaceId(2), dest);
    path.announce_raw = Some(make_announce_raw(&dest, &[0xAB; 32]));
    engine
        .paths
        .table
        .insert(dest, PathSet::from_single(path, 1));
    engine.handle_path_request(
        &make_path_request_data(&dest, &[1; 16]),
        InterfaceId(1),
        100.8,
    );
    let mut rng = rns_crypto::FixedRng::new(&[0x42; 32]);
    assert!(engine.tick(101.0, &mut rng).is_empty());
    engine.handle_path_request(
        &make_path_request_data(&dest, &[2; 16]),
        InterfaceId(1),
        101.8,
    );
    let actions = engine.tick(102.01, &mut rng);
    assert!(
        actions.iter().any(|a| matches!(a,
            TransportAction::SendOnInterface { interface: InterfaceId(1), raw }
            if RawPacket::unpack(raw).unwrap().context == constants::CONTEXT_PATH_RESPONSE
        )),
        "a repeated request must not defer the already pending response"
    );
}

#[test]
fn refreshed_announce_does_not_postpone_pending_send() {
    for path_response in [false, true] {
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        let dest = [0xD7; 16];
        engine.paths.table.insert(
            dest,
            PathSet::from_single(make_path_entry(100.0, 1, InterfaceId(1), dest), 1),
        );
        let mut first = make_announce_entry(dest, 100.8, 32);
        first.retransmit_timeout = 101.2;
        if path_response {
            first.block_rebroadcasts = true;
            first.attached_interface = Some(InterfaceId(1));
            first.retries = constants::PATHFINDER_R;
        }
        engine.insert_announce_entry(dest, first, 100.8);
        let mut rng = rns_crypto::FixedRng::new(&[0x42; 32]);
        assert!(engine.tick(101.0, &mut rng).is_empty());
        let mut fresh = make_announce_entry(dest, 101.8, 32);
        fresh.retransmit_timeout = 102.2;
        fresh.packet_data = vec![0xCD; 32];
        engine.insert_announce_entry(dest, fresh, 101.8);
        let actions = engine.tick(102.01, &mut rng);
        assert!(
            actions.iter().any(|a| matches!(a,
                TransportAction::SendOnInterface { raw, .. }
                if RawPacket::unpack(raw).unwrap().data() == vec![0xCD; 32]
            )),
            "replacement must send fresh data without postponing pending work"
        );
    }
}

#[test]
fn announce_replacement_does_not_revive_expired_or_completed_deadlines() {
    for expired in [false, true] {
        let mut config = make_config(true);
        config.announce_table_ttl_secs = 10.0;
        let mut engine = unenforced_engine(config);
        let dest = [0xD8; 16];
        let mut old = make_announce_entry(dest, 100.0, 32);
        old.retransmit_timeout = 100.2;
        if !expired {
            old.retries = constants::PATHFINDER_R + 1;
        }
        engine.insert_announce_entry(dest, old, 100.0);
        let now = if expired { 111.0 } else { 101.0 };
        let mut fresh = make_announce_entry(dest, now, 32);
        fresh.retransmit_timeout = now + 0.4;
        engine.insert_announce_entry(dest, fresh, now);
        assert_eq!(engine.announces.table[&dest].retransmit_timeout, now + 0.4);
    }
}

fn relay_with_validated_link(link_id: [u8; 16]) -> TransportEngine {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.register_link(
        link_id,
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0xAA; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 1,
            received_interface: InterfaceId(1),
            taken_hops: 1,
            destination_hash: [0xBB; 16],
            validated: true,
            proof_timeout: 1100.0,
            traffic: 0,
        },
    );
    engine
}

fn link_data_packet(link_id: &[u8; 16], context: u8, payload: &[u8]) -> RawPacket {
    link_packet(link_id, constants::PACKET_TYPE_DATA, context, payload)
}

fn link_packet(link_id: &[u8; 16], packet_type: u8, context: u8, payload: &[u8]) -> RawPacket {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type,
        },
        // One hop after ingress, matching the link's taken hops.
        0,
        link_id,
        None,
        context,
        payload,
    )
    .unwrap()
}

fn handle_decoded_at(
    engine: &mut TransportEngine,
    decoded: DecodedPacket,
    now: f64,
) -> Vec<TransportAction> {
    let mut rng = rns_crypto::FixedRng::new(&[0x47; 32]);
    engine.handle_decoded_inbound_with_announce_queue(
        DecodedInboundFrame {
            decoded,
            iface: InterfaceId(1),
            now,
            rx: RxMetadata::default(),
        },
        &mut rng,
        None,
    )
}

#[test]
fn relayed_link_traffic_forwards_identically_without_its_hash() {
    let link_id = [0x4E; 16];
    let deferred_contexts = [
        constants::CONTEXT_RESOURCE,
        constants::CONTEXT_RESOURCE_REQ,
        constants::CONTEXT_CHANNEL,
        constants::CONTEXT_KEEPALIVE,
        constants::CONTEXT_CACHE_REQUEST,
    ];
    for context in deferred_contexts
        .into_iter()
        .chain([constants::CONTEXT_NONE, constants::CONTEXT_REQUEST])
    {
        let packet = link_data_packet(&link_id, context, b"relayed link payload");
        let mut deferring = relay_with_validated_link(link_id);
        let mut hashing = relay_with_validated_link(link_id);

        let decoded = deferring
            .decode_inbound(packet.raw.as_slice().into())
            .unwrap();
        let deferred = deferred_contexts.contains(&context);
        assert_eq!(
            decoded.packet_hash().is_none(),
            deferred,
            "context {context}"
        );
        if !deferred {
            assert_eq!(decoded.packet_hash(), Some(&packet.packet_hash));
        }

        // Twice: a repeat must be treated the same way by both engines.
        for now in [1001.0, 1002.0] {
            let decoded = deferring
                .decode_inbound(packet.raw.as_slice().into())
                .unwrap();
            let unhashed = handle_decoded_at(&mut deferring, decoded, now);
            let decoded = DecodedPacket::unpack(&packet.raw).unwrap();
            let hashed = handle_decoded_at(&mut hashing, decoded, now);
            assert_eq!(
                format!("{unhashed:?}"),
                format!("{hashed:?}"),
                "context {context}"
            );
        }
        // Contexts that bypass deduplication forward the repeat as well;
        // the others drop it as a duplicate.
        let forwarded = hashing
            .routes
            .links
            .get(&link_id)
            .map(|entry| entry.timestamp);
        let last_forward = if deferred { 1002.0 } else { 1001.0 };
        assert_eq!(forwarded, Some(last_forward), "context {context}");
        assert_eq!(
            deferring
                .routes
                .links
                .get(&link_id)
                .map(|entry| entry.timestamp),
            forwarded
        );
        // Only hashed packets are recorded for deduplication.
        let expected = if deferred { 0 } else { 1 };
        assert_eq!(
            deferring.packet_hashlist_len(),
            expected,
            "context {context}"
        );
        assert_eq!(hashing.packet_hashlist_len(), 1, "context {context}");
    }
}

#[test]
fn deferred_hash_is_computed_when_routing_changes_before_handling() {
    let link_id = [0x4F; 16];
    let packet = link_data_packet(&link_id, constants::CONTEXT_CHANNEL, b"channel payload");

    // The link becomes this node's own: the packet must be delivered with
    // its real hash.
    let mut engine = relay_with_validated_link(link_id);
    let decoded = engine.decode_inbound(packet.raw.as_slice().into()).unwrap();
    assert!(decoded.packet_hash().is_none());
    engine.register_destination(link_id, constants::DESTINATION_LINK);
    let actions = handle_decoded_at(&mut engine, decoded, 1001.0);
    let delivered = actions.iter().find_map(|action| match action {
        TransportAction::DeliverLocal { packet_hash, .. } => Some(*packet_hash),
        _ => None,
    });
    assert_eq!(delivered, Some(packet.packet_hash));

    // The relayed link goes away: nothing is forwarded, and the packet is
    // handled exactly as a hashed one.
    let mut deferring = relay_with_validated_link(link_id);
    let mut hashing = relay_with_validated_link(link_id);
    let decoded = deferring
        .decode_inbound(packet.raw.as_slice().into())
        .unwrap();
    assert!(decoded.packet_hash().is_none());
    deferring.routes.links.remove(&link_id);
    hashing.routes.links.remove(&link_id);
    let unhashed = handle_decoded_at(&mut deferring, decoded, 1001.0);
    let hashed = handle_decoded_at(
        &mut hashing,
        DecodedPacket::unpack(&packet.raw).unwrap(),
        1001.0,
    );
    assert_eq!(format!("{unhashed:?}"), format!("{hashed:?}"));
    assert!(!unhashed
        .iter()
        .any(|action| matches!(action, TransportAction::SendOnInterface { .. })));
    assert_eq!(
        deferring.packet_hashlist_len(),
        hashing.packet_hashlist_len()
    );
}

#[test]
fn own_link_resource_transfers_alone_skip_hashing() {
    let link_id = [0x50; 16];
    let own_link = || {
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        engine.register_destination(link_id, constants::DESTINATION_LINK);
        engine
    };
    let transfers = [
        (constants::PACKET_TYPE_DATA, constants::CONTEXT_RESOURCE),
        (constants::PACKET_TYPE_DATA, constants::CONTEXT_RESOURCE_REQ),
        (
            constants::PACKET_TYPE_PROOF,
            constants::CONTEXT_RESOURCE_PRF,
        ),
    ];
    for (packet_type, context) in transfers {
        let part = link_packet(&link_id, packet_type, context, b"resource transfer");

        // Delivered with a zeroed hash, and not recorded for deduplication.
        let mut engine = own_link();
        let decoded = engine.decode_inbound(part.raw.as_slice().into()).unwrap();
        assert!(decoded.packet_hash().is_none(), "context {context}");
        for now in [1001.0, 1002.0] {
            let decoded = engine.decode_inbound(part.raw.as_slice().into()).unwrap();
            let delivered: Vec<_> = handle_decoded_at(&mut engine, decoded, now)
                .into_iter()
                .filter_map(|action| match action {
                    TransportAction::DeliverLocal {
                        raw, packet_hash, ..
                    } => Some((raw.to_vec(), packet_hash)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                delivered,
                vec![(part.raw.clone(), [0; 32])],
                "context {context}"
            );
        }
        assert_eq!(engine.packet_hashlist_len(), 0, "context {context}");

        // Also when this node relays the same link id.
        let mut engine = relay_with_validated_link(link_id);
        engine.register_destination(link_id, constants::DESTINATION_LINK);
        assert!(engine
            .decode_inbound(part.raw.as_slice().into())
            .unwrap()
            .packet_hash()
            .is_none());

        // A path-table route would key a reverse entry on the hash.
        let mut engine = own_link();
        engine.paths.table.insert(
            link_id,
            PathSet::from_single(make_path_entry(1000.0, 1, InterfaceId(1), [0xAA; 16]), 1),
        );
        let decoded = engine.decode_inbound(part.raw.as_slice().into()).unwrap();
        assert_eq!(decoded.packet_hash(), Some(&part.packet_hash));

        // A transfer for no local destination is hashed.
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        let decoded = engine.decode_inbound(part.raw.as_slice().into()).unwrap();
        assert_eq!(decoded.packet_hash(), Some(&part.packet_hash));
    }

    // Other contexts on the same link are hashed, link proofs included.
    for packet in [
        link_data_packet(&link_id, constants::CONTEXT_CHANNEL, b"channel"),
        link_data_packet(&link_id, constants::CONTEXT_RESOURCE_HMU, b"hashmap"),
        link_packet(
            &link_id,
            constants::PACKET_TYPE_PROOF,
            constants::CONTEXT_NONE,
            &[0x33; 96],
        ),
    ] {
        let decoded = own_link()
            .decode_inbound(packet.raw.as_slice().into())
            .unwrap();
        assert_eq!(decoded.packet_hash(), Some(&packet.packet_hash));
    }
}

#[test]
fn seeding_table_hashing_keeps_reverse_entries() {
    let mut engine = unenforced_engine(make_config(true));
    for i in 0..100u8 {
        engine.routes.reverse.insert(
            [i; 16],
            tables::ReverseEntry {
                receiving_interface: InterfaceId(1),
                outbound_interface: InterfaceId(2),
                timestamp: f64::from(i),
            },
        );
    }
    let before = engine.routes.reverse.hasher().clone();
    let mut rng = rns_crypto::FixedRng::new(&[0x5A; 8]);
    engine.seed_table_hashing(&mut rng);

    assert_eq!(engine.reverse_table_count(), 100);
    for i in 0..100u8 {
        let entry = engine
            .routes
            .reverse
            .remove(&[i; 16])
            .expect("entry survives reseeding");
        assert_eq!(entry.timestamp, f64::from(i));
    }
    let probe = [0x42u8; 16];
    use core::hash::BuildHasher;
    assert_ne!(
        before.hash_one(probe),
        engine.routes.reverse.hasher().hash_one(probe),
        "the seed changes the hash function"
    );

    // The deduplication table is keyed too, and keeps its key when resized.
    let seed = engine.packet_hashlist.hashing_seed();
    assert!(seed.is_some());
    engine.set_packet_hashlist_max_entries(1000);
    assert_eq!(engine.packet_hashlist.hashing_seed(), seed);
}

// =========================================================================
// Issue #183: shared instance forwards HEADER_1 packets to local clients
// =========================================================================

/// Shared daemon with two local clients (A on iface 1, B on iface 2) and one
/// external interface (iface 3). Client A has announced a destination, which
/// the daemon records at 0 hops behind iface 1.
fn make_issue183_daemon(transport_enabled: bool) -> (TransportEngine, [u8; 16]) {
    let mut config = make_config(transport_enabled);
    config.identity_hash = Some([0x42; 16]);
    let mut engine = unenforced_engine(config);
    // Unstamped; the stamping tests switch STAMP_PRS on (upstream 51fa8413
    // made it the default).
    engine.set_stamp_prs(false);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_local_client_interface(2));
    engine.register_interface(make_interface(3, constants::MODE_FULL));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash =
        crate::destination::destination_hash("issue4", &["test"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("issue4", &["test"]);
    let announce_raw = build_announce_for_issue4(&dest_hash, &name_hash);
    let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
    engine.handle_inbound(
        InboundFrame::new(&announce_raw, InterfaceId(1), 1000.0),
        &mut rng,
    );
    assert_eq!(engine.hops_to(&dest_hash), Some(0));
    (engine, dest_hash)
}

fn build_issue183_h1(
    dest_hash: &[u8; 16],
    destination_type: u8,
    packet_type: u8,
    context: u8,
    payload: &[u8],
) -> RawPacket {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type,
            packet_type,
        },
        0,
        dest_hash,
        None,
        context,
        payload,
    )
    .unwrap()
}

fn issue183_sends_on(actions: &[TransportAction], iface: InterfaceId) -> Vec<&[u8]> {
    actions
        .iter()
        .filter_map(|action| match action {
            TransportAction::SendOnInterface { interface, raw } if *interface == iface => {
                Some(&raw[..])
            }
            _ => None,
        })
        .collect()
}

fn assert_issue183_forwarded_h1(raw: &[u8], dest_hash: &[u8; 16], hops: u8, payload: &[u8]) {
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_1);
    assert_eq!(flags.transport_type, constants::TRANSPORT_BROADCAST);
    assert_eq!(raw[1], hops);
    assert_eq!(&raw[2..18], dest_hash);
    assert_eq!(raw[18], constants::CONTEXT_NONE);
    assert_eq!(&raw[19..], payload);
}

#[test]
fn test_issue183_sibling_h1_linkrequest_forwarded_to_local_client() {
    for transport_enabled in [false, true] {
        let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
        let payload = [0x5A; constants::LINK_ECPUBSIZE];
        let packet = build_issue183_h1(
            &dest_hash,
            constants::DESTINATION_SINGLE,
            constants::PACKET_TYPE_LINKREQUEST,
            constants::CONTEXT_NONE,
            &payload,
        );

        let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
        let actions = engine.handle_inbound(
            InboundFrame::new(&packet.raw, InterfaceId(2), 1001.0),
            &mut rng,
        );

        let sends = issue183_sends_on(&actions, InterfaceId(1));
        assert_eq!(
            sends.len(),
            1,
            "sibling LINKREQUEST must reach client A (transport_enabled={transport_enabled})"
        );
        assert_issue183_forwarded_h1(sends[0], &dest_hash, 0, &payload);
        assert!(issue183_sends_on(&actions, InterfaceId(2)).is_empty());

        let link_id = actions
            .iter()
            .find_map(|action| match action {
                TransportAction::LinkRequestReceived {
                    link_id,
                    destination_hash,
                    receiving_interface,
                } => {
                    assert_eq!(*destination_hash, dest_hash);
                    assert_eq!(*receiving_interface, InterfaceId(2));
                    Some(*link_id)
                }
                _ => None,
            })
            .expect("forwarded LINKREQUEST should report LinkRequestReceived");
        let entry = engine
            .routes
            .links
            .get(&link_id)
            .expect("forwarded LINKREQUEST should create a link table entry");
        assert_eq!(entry.next_hop_interface, InterfaceId(1));
        assert_eq!(entry.received_interface, InterfaceId(2));
        assert_eq!(entry.remaining_hops, 0);
        assert_eq!(entry.destination_hash, dest_hash);
    }
}

#[test]
fn test_issue183_sibling_h1_data_forwarded_to_local_client() {
    for transport_enabled in [false, true] {
        let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
        let packet = build_issue183_h1(
            &dest_hash,
            constants::DESTINATION_SINGLE,
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_NONE,
            b"hello sibling",
        );

        let mut rng = rns_crypto::FixedRng::new(&[0x12; 32]);
        let actions = engine.handle_inbound(
            InboundFrame::new(&packet.raw, InterfaceId(2), 1001.0),
            &mut rng,
        );

        let sends = issue183_sends_on(&actions, InterfaceId(1));
        assert_eq!(
            sends.len(),
            1,
            "sibling DATA must reach client A (transport_enabled={transport_enabled})"
        );
        assert_issue183_forwarded_h1(sends[0], &dest_hash, 0, b"hello sibling");
        assert!(issue183_sends_on(&actions, InterfaceId(2)).is_empty());
        assert_eq!(engine.reverse_table_count(), 1);
    }
}

#[test]
fn test_issue183_external_h1_packets_forwarded_to_local_client() {
    for transport_enabled in [false, true] {
        for (packet_type, payload) in [
            (
                constants::PACKET_TYPE_DATA,
                &b"hello from adjacent peer"[..],
            ),
            (
                constants::PACKET_TYPE_LINKREQUEST,
                &[0x5B; constants::LINK_ECPUBSIZE][..],
            ),
        ] {
            let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
            let packet = build_issue183_h1(
                &dest_hash,
                constants::DESTINATION_SINGLE,
                packet_type,
                constants::CONTEXT_NONE,
                payload,
            );

            let mut rng = rns_crypto::FixedRng::new(&[0x13; 32]);
            let actions = engine.handle_inbound(
                InboundFrame::new(&packet.raw, InterfaceId(3), 1001.0),
                &mut rng,
            );

            let sends = issue183_sends_on(&actions, InterfaceId(1));
            assert_eq!(
                sends.len(),
                1,
                "external HEADER_1 packet type {packet_type} must reach client A \
                 (transport_enabled={transport_enabled})"
            );
            // The adjacent peer is one hop away from client A, as in Python,
            // which forwards with the post-ingress hop count.
            assert_issue183_forwarded_h1(sends[0], &dest_hash, 1, payload);
            assert!(issue183_sends_on(&actions, InterfaceId(3)).is_empty());
        }
    }
}

#[test]
fn test_issue183_sibling_link_handshake_routes_lrproof_back() {
    for transport_enabled in [false, true] {
        let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
        let request = build_issue183_h1(
            &dest_hash,
            constants::DESTINATION_SINGLE,
            constants::PACKET_TYPE_LINKREQUEST,
            constants::CONTEXT_NONE,
            &[0x5C; constants::LINK_ECPUBSIZE],
        );
        let mut rng = rns_crypto::FixedRng::new(&[0x14; 32]);
        let actions = engine.handle_inbound(
            InboundFrame::new(&request.raw, InterfaceId(2), 1001.0),
            &mut rng,
        );
        let link_id = actions
            .iter()
            .find_map(|action| match action {
                TransportAction::LinkRequestReceived { link_id, .. } => Some(*link_id),
                _ => None,
            })
            .expect("forwarded LINKREQUEST should report LinkRequestReceived");
        // Client A derives the same link id from the HEADER_1 request it got.
        let mut forwarded = issue183_sends_on(&actions, InterfaceId(1));
        let forwarded = RawPacket::unpack(forwarded.pop().expect("LINKREQUEST forwarded")).unwrap();
        assert_eq!(
            crate::link::handshake::compute_link_id(
                &forwarded.get_hashable_part(),
                forwarded.data().len() - constants::LINK_ECPUBSIZE
            ),
            link_id
        );

        let proof = build_issue183_h1(
            &link_id,
            constants::DESTINATION_LINK,
            constants::PACKET_TYPE_PROOF,
            constants::CONTEXT_LRPROOF,
            &[0x6D; 96],
        );
        let actions = engine.handle_inbound(
            InboundFrame::new(&proof.raw, InterfaceId(1), 1002.0),
            &mut rng,
        );

        let sends = issue183_sends_on(&actions, InterfaceId(2));
        assert_eq!(
            sends.len(),
            1,
            "LRPROOF must be routed back to client B (transport_enabled={transport_enabled})"
        );
        assert_eq!(sends[0][1], 0);
        assert_eq!(&sends[0][2..18], &link_id);
        assert_eq!(&sends[0][19..], &[0x6D; 96][..]);
        assert!(engine.routes.links.get(&link_id).unwrap().validated);
    }
}

#[test]
fn test_issue183_sibling_data_proof_routes_back() {
    for transport_enabled in [false, true] {
        let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
        let data = build_issue183_h1(
            &dest_hash,
            constants::DESTINATION_SINGLE,
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_NONE,
            b"prove me",
        );
        let mut rng = rns_crypto::FixedRng::new(&[0x16; 32]);
        engine.handle_inbound(
            InboundFrame::new(&data.raw, InterfaceId(2), 1001.0),
            &mut rng,
        );

        let proof_dest = data.get_truncated_hash();
        let proof = build_issue183_h1(
            &proof_dest,
            constants::DESTINATION_SINGLE,
            constants::PACKET_TYPE_PROOF,
            constants::CONTEXT_NONE,
            &[0x7E; 96],
        );
        let actions = engine.handle_inbound(
            InboundFrame::new(&proof.raw, InterfaceId(1), 1002.0),
            &mut rng,
        );

        let sends = issue183_sends_on(&actions, InterfaceId(2));
        assert_eq!(
            sends.len(),
            1,
            "DATA proof must be routed back to client B (transport_enabled={transport_enabled})"
        );
        assert_issue183_forwarded_h1(sends[0], &proof_dest, 0, &[0x7E; 96]);
        assert_eq!(engine.reverse_table_count(), 0);
    }
}

#[test]
fn test_issue183_h1_data_not_forwarded_without_local_client_path() {
    for transport_enabled in [false, true] {
        let (mut engine, _) = make_issue183_daemon(transport_enabled);

        // A 0-hop path on a non-local-client interface is not "behind" a
        // local client and must not be treated as transport-addressed.
        let external_dest = [0xE1; 16];
        engine.upsert_path_destination(
            external_dest,
            make_path_entry(1000.0, 0, InterfaceId(3), external_dest),
            1000.0,
        );
        // A destination behind a local client but more than 0 hops away
        // still needs an explicit transport id.
        let far_dest = [0xE2; 16];
        engine.upsert_path_destination(
            far_dest,
            make_path_entry(1000.0, 1, InterfaceId(1), [0xAB; 16]),
            1000.0,
        );
        let unknown_dest = [0xE3; 16];

        for (dest, iface) in [
            (external_dest, InterfaceId(2)),
            (far_dest, InterfaceId(3)),
            (unknown_dest, InterfaceId(2)),
            (unknown_dest, InterfaceId(3)),
        ] {
            let packet = build_issue183_h1(
                &dest,
                constants::DESTINATION_SINGLE,
                constants::PACKET_TYPE_DATA,
                constants::CONTEXT_NONE,
                b"not for a local client",
            );
            let mut rng = rns_crypto::FixedRng::new(&[0x15; 32]);
            let actions =
                engine.handle_inbound(InboundFrame::new(&packet.raw, iface, 1001.0), &mut rng);
            assert!(
                !actions
                    .iter()
                    .any(|action| matches!(action, TransportAction::SendOnInterface { .. })),
                "HEADER_1 DATA to {:02x?} from {:?} must not be forwarded \
                 (transport_enabled={transport_enabled})",
                &dest[..2],
                iface
            );
        }
        assert_eq!(engine.reverse_table_count(), 0);
    }
}

// =========================================================================
// Shared instance without transport: local client announces and path
// requests (Transport.py:2351-2395, 3420-3600)
// =========================================================================

/// Random hash for client A's re-emitted announce: emission time 1004 s
/// (bytes 5..10), matching the test clock. The initial announce's `[0x42; 10]`
/// decodes to an implausibly-future emission time that path selection
/// ignores, so the re-emission must carry a plausible one to be newer.
const ISSUE183_REEMITTED_RANDOM_HASH: [u8; 10] =
    [0x43, 0x43, 0x43, 0x43, 0x43, 0, 0, 0, 0x03, 0xEC];

/// Client A's announce from `make_issue183_daemon`, re-emitted later (newer
/// random hash) with the given context, e.g. as a path response.
fn build_issue183_client_announce(context: u8, random_hash: [u8; 10]) -> Vec<u8> {
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x99; 32]));
    let dest_hash =
        crate::destination::destination_hash("issue4", &["test"], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("issue4", &["test"]);
    let (announce_data, _) = crate::announce::AnnounceData::pack(
        &identity,
        &dest_hash,
        &name_hash,
        &random_hash,
        None,
        None,
    )
    .unwrap();
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    RawPacket::pack(flags, 0, &dest_hash, None, context, &announce_data)
        .unwrap()
        .raw
}

/// Announces for `dest_hash` sent on `iface` among `actions`.
fn issue183_announces_on<'a>(
    actions: &'a [TransportAction],
    iface: InterfaceId,
    dest_hash: &[u8; 16],
) -> Vec<&'a [u8]> {
    issue183_sends_on(actions, iface)
        .into_iter()
        .filter(|raw| {
            let packet = RawPacket::unpack(raw).expect("sent packet must parse");
            packet.flags.packet_type == constants::PACKET_TYPE_ANNOUNCE
                && packet.destination_hash == *dest_hash
        })
        .collect()
}

/// Path request packets for `dest_hash` sent on `iface` among `actions`,
/// returned as their data (destination, optional transport id, tag).
fn issue183_path_requests_on(
    actions: &[TransportAction],
    iface: InterfaceId,
    dest_hash: &[u8; 16],
) -> Vec<Vec<u8>> {
    let path_request_dest =
        crate::destination::destination_hash("rnstransport", &["path", "request"], None);
    issue183_sends_on(actions, iface)
        .into_iter()
        .filter_map(|raw| {
            let packet = RawPacket::unpack(raw).expect("sent packet must parse");
            (packet.destination_hash == path_request_dest && packet.data().starts_with(dest_hash))
                .then(|| packet.data().to_vec())
        })
        .collect()
}

fn assert_issue183_rebroadcast_announce(raw: &[u8], dest_hash: &[u8; 16], context: u8) {
    let packet = RawPacket::unpack(raw).expect("rebroadcast announce must parse");
    assert_eq!(packet.flags.header_type, constants::HEADER_2);
    assert_eq!(packet.flags.transport_type, constants::TRANSPORT_TRANSPORT);
    assert_eq!(packet.transport_id, Some([0x42; 16]));
    assert_eq!(packet.destination_hash, *dest_hash);
    // Client A is 0 hops behind the daemon; the receiver adds its own hop.
    assert_eq!(packet.hops, 0);
    assert_eq!(packet.context, context);
}

#[test]
fn test_shared_instance_rebroadcasts_local_client_announce_once() {
    for transport_enabled in [false, true] {
        let (mut engine, dest_hash) = make_issue183_daemon(transport_enabled);
        assert!(
            engine.announces.table.contains_key(&dest_hash),
            "local client announce must be queued for rebroadcast \
             (transport_enabled={transport_enabled})"
        );

        // A local client announce is rebroadcast immediately, exactly once.
        let mut rng = rns_crypto::FixedRng::new(&[0x21; 32]);
        let first = engine.tick(1000.5, &mut rng);
        let sends = issue183_announces_on(&first, InterfaceId(3), &dest_hash);
        assert_eq!(
            sends.len(),
            1,
            "announce must reach the external interface on the first job run \
             (transport_enabled={transport_enabled})"
        );
        assert_issue183_rebroadcast_announce(sends[0], &dest_hash, constants::CONTEXT_NONE);
        if !transport_enabled {
            // Local clients already got it through the local client relay.
            assert!(issue183_announces_on(&first, InterfaceId(1), &dest_hash).is_empty());
            assert!(issue183_announces_on(&first, InterfaceId(2), &dest_hash).is_empty());
        }

        for now in [1002.0, 1008.0, 1015.0, 1030.0] {
            let later = engine.tick(now, &mut rng);
            for iface in [1, 2, 3] {
                assert!(
                    issue183_announces_on(&later, InterfaceId(iface), &dest_hash).is_empty(),
                    "announce must be rebroadcast only once (iface {iface}, t={now}, \
                     transport_enabled={transport_enabled})"
                );
            }
        }
    }
}

#[test]
fn test_shared_instance_without_transport_relays_path_request_to_local_client() {
    let (mut engine, dest_hash) = make_issue183_daemon(false);
    let mut rng = rns_crypto::FixedRng::new(&[0x22; 32]);
    // Flush the rebroadcast of the initial announce.
    engine.tick(1000.5, &mut rng);

    // An adjacent peer asks for client A's destination.
    let tag = [0x77; 16];
    let actions = engine.handle_path_request(
        &make_path_request_data(&dest_hash, &tag),
        InterfaceId(3),
        1003.0,
    );
    for iface in [1, 2] {
        let requests = issue183_path_requests_on(&actions, InterfaceId(iface), &dest_hash);
        assert_eq!(
            requests.len(),
            1,
            "path request must be forwarded to local client {iface}"
        );
        // Since 1.6.0 the relay carries the transport id even without
        // transport, and keeps the original tag (the stamp covers it).
        assert_eq!(requests[0].len(), 48);
        assert_eq!(&requests[0][16..32], &[0x42; 16]);
        assert_eq!(&requests[0][32..], &tag[..]);
    }
    assert!(issue183_path_requests_on(&actions, InterfaceId(3), &dest_hash).is_empty());

    // Client A answers with a path response. As upstream (since 70eb417d),
    // the instance retransmits it once, as a path response, to the
    // requesting interface only.
    let response = build_issue183_client_announce(
        constants::CONTEXT_PATH_RESPONSE,
        ISSUE183_REEMITTED_RANDOM_HASH,
    );
    engine.handle_inbound(
        InboundFrame::new(&response, InterfaceId(1), 1004.0),
        &mut rng,
    );
    let relayed = engine.tick(1004.5, &mut rng);
    let sends = issue183_announces_on(&relayed, InterfaceId(3), &dest_hash);
    assert_eq!(sends.len(), 1, "path response must reach the requester");
    assert_issue183_rebroadcast_announce(sends[0], &dest_hash, constants::CONTEXT_PATH_RESPONSE);
    assert!(issue183_announces_on(&relayed, InterfaceId(1), &dest_hash).is_empty());
    assert!(issue183_announces_on(&relayed, InterfaceId(2), &dest_hash).is_empty());

    for now in [1006.0, 1012.0, 1020.0] {
        let later = engine.tick(now, &mut rng);
        for iface in [1, 2, 3] {
            assert!(issue183_announces_on(&later, InterfaceId(iface), &dest_hash).is_empty());
        }
    }
}

#[test]
fn test_shared_instance_without_transport_ignores_unsolicited_local_path_response() {
    let (mut engine, dest_hash) = make_issue183_daemon(false);
    let mut rng = rns_crypto::FixedRng::new(&[0x23; 32]);
    engine.tick(1000.5, &mut rng);

    let response = build_issue183_client_announce(
        constants::CONTEXT_PATH_RESPONSE,
        ISSUE183_REEMITTED_RANDOM_HASH,
    );
    engine.handle_inbound(
        InboundFrame::new(&response, InterfaceId(1), 1004.0),
        &mut rng,
    );
    for now in [1004.5, 1010.0] {
        let actions = engine.tick(now, &mut rng);
        assert!(issue183_announces_on(&actions, InterfaceId(3), &dest_hash).is_empty());
    }
}

#[test]
fn test_shared_instance_forwards_local_client_path_request() {
    for transport_enabled in [false, true] {
        let (mut engine, _) = make_issue183_daemon(transport_enabled);
        let unknown_dest = [0xE5; 16];
        let tag = [0x31; 16];
        let actions = engine.handle_path_request(
            &make_path_request_data(&unknown_dest, &tag),
            InterfaceId(2),
            1003.0,
        );

        let requests = issue183_path_requests_on(&actions, InterfaceId(3), &unknown_dest);
        assert_eq!(
            requests.len(),
            1,
            "local client path request must be forwarded to the network \
             (transport_enabled={transport_enabled})"
        );
        // As Transport.request_path since 1.6.0: the transport id is always
        // included, and the forwarded request keeps the client's tag.
        assert_eq!(requests[0].len(), 48);
        assert_eq!(&requests[0][16..32], &[0x42; 16]);
        assert_eq!(&requests[0][32..], &tag[..]);
        assert!(issue183_path_requests_on(&actions, InterfaceId(2), &unknown_dest).is_empty());
    }
}

#[test]
fn local_client_path_requests_are_not_bridged_as_plain_broadcasts() {
    // Transport.py:2227 excludes control destinations from the plain
    // broadcast bridge: the path request handler re-emits the request
    // itself, so bridging the raw frame too would send it twice.
    for transport_enabled in [false, true] {
        let (mut engine, _) = make_issue183_daemon(transport_enabled);
        let request = make_path_request_data(&[0xE8; 16], &[0x33; 16]);
        let actions = engine.handle_path_request(&request, InterfaceId(2), 1003.0);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, TransportAction::ForwardPlainBroadcast { .. })),
            "path requests must not be bridged raw (transport_enabled={transport_enabled})"
        );
        // The handler's own re-emission is the only copy on the external interface.
        assert_eq!(
            issue183_path_requests_on(&actions, InterfaceId(3), &[0xE8; 16]).len(),
            1
        );

        // Full inbound processing agrees: the raw frame is delivered to the
        // engine's own handler and not bridged. The driver registers the
        // path request destination as a local PLAIN destination at startup.
        let (mut engine, _) = make_issue183_daemon(transport_enabled);
        let path_request_dest =
            crate::destination::destination_hash("rnstransport", &["path", "request"], None);
        engine.register_destination(path_request_dest, constants::DESTINATION_PLAIN);
        let raw = build_issue183_h1(
            &path_request_dest,
            constants::DESTINATION_PLAIN,
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_NONE,
            &make_path_request_data(&[0xE9; 16], &[0x34; 16]),
        );
        let mut rng = rns_crypto::FixedRng::new(&[0; 32]);
        let actions = engine.handle_inbound(
            InboundFrame::new(&raw.raw, InterfaceId(2), 1004.0),
            &mut rng,
        );
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, TransportAction::ForwardPlainBroadcast { .. })),
            "inbound control traffic from a local client must not be bridged"
        );
        assert!(
            actions.iter().any(|action| matches!(
                action,
                TransportAction::DeliverLocal { destination_hash, .. } if *destination_hash == path_request_dest
            )),
            "the path request is still delivered to the engine's handler"
        );

        // Other plain broadcasts from local clients are still bridged.
        let other_dest = crate::destination::destination_hash("e2e", &["plain", "chat"], None);
        engine.register_destination(other_dest, constants::DESTINATION_PLAIN);
        let raw = build_issue183_h1(
            &other_dest,
            constants::DESTINATION_PLAIN,
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_NONE,
            b"hello",
        );
        let actions = engine.handle_inbound(
            InboundFrame::new(&raw.raw, InterfaceId(2), 1005.0),
            &mut rng,
        );
        assert!(actions.iter().any(|action| matches!(
            action,
            TransportAction::ForwardPlainBroadcast {
                to_local: false,
                ..
            }
        )));
    }
}

#[test]
fn stamping_shared_instance_queues_stamps_for_unstamped_local_client_path_requests() {
    for transport_enabled in [false, true] {
        let unknown_dest = [0xE6; 16];
        let tag = [0x32; 16];
        let request = make_path_request_data(&unknown_dest, &tag);

        // Without STAMP_PRS the request is forwarded as-is.
        let (mut plain, _) = make_issue183_daemon(transport_enabled);
        assert!(!plain.stamp_prs());
        let forwarded_on: BTreeSet<u64> = plain
            .handle_path_request(&request, InterfaceId(2), 1003.0)
            .iter()
            .filter_map(|action| match action {
                TransportAction::SendOnInterface { interface, .. } => Some(interface.0),
                _ => None,
            })
            .collect();
        assert!(forwarded_on.contains(&3));

        // With STAMP_PRS, Transport.request_path finds no stamp for the
        // client's tag and queues one stamper job per egress interface
        // instead of sending anything.
        let (mut engine, _) = make_issue183_daemon(transport_enabled);
        engine.set_stamp_prs(true);
        let actions = engine.handle_path_request(&request, InterfaceId(2), 1003.0);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, TransportAction::SendOnInterface { .. })),
            "nothing goes out before the stamp exists (transport_enabled={transport_enabled})"
        );
        let stamp_jobs: BTreeSet<u64> = actions
            .iter()
            .map(|action| match action {
                TransportAction::StampPathRequest {
                    destination_hash,
                    tag: job_tag,
                    interface,
                } => {
                    assert_eq!(*destination_hash, unknown_dest);
                    assert_eq!(job_tag, &tag);
                    interface.0
                }
                other => panic!("unexpected action {other:?}"),
            })
            .collect();
        assert_eq!(
            stamp_jobs, forwarded_on,
            "one stamp job per interface the unstamped node would have forwarded on"
        );
        assert!(
            !stamp_jobs.contains(&2),
            "never back to the requesting client"
        );

        // A stamped client request keeps its own stamp and is forwarded at once.
        let mut ext = [0u8; constants::PR_EXT_PAYLOAD_LENGTH];
        ext[0] = constants::EXT_PAYLOAD_MARKER;
        ext[2..].copy_from_slice(&[0xAB; constants::STAMP_LENGTH]);
        let stamped = make_stamped_path_request_data(&[0xE7; 16], &[0x77; 16], &tag, &ext);
        let actions = engine.handle_path_request(&stamped, InterfaceId(2), 1004.0);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, TransportAction::StampPathRequest { .. })),
            "a stamped request is not re-stamped"
        );
        let forwarded = issue183_path_requests_on(&actions, InterfaceId(3), &[0xE7; 16]);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].len(), constants::PATH_REQUEST_STAMPED_LENGTH);
        assert_eq!(&forwarded[0][48..], &ext[..]);

        // The frame the stamper job eventually sends is the same wire format.
        let built = engine
            .build_path_request(&unknown_dest, &tag, Some(&ext))
            .expect("path request builds");
        let packet = RawPacket::unpack(&built).unwrap();
        let mut expected = unknown_dest.to_vec();
        expected.extend_from_slice(&[0x42; 16]);
        expected.extend_from_slice(&tag);
        expected.extend_from_slice(&ext);
        assert_eq!(packet.data(), &expected[..]);
        assert_eq!(
            engine
                .build_path_request(&unknown_dest, &tag[..4], None)
                .map(|raw| RawPacket::unpack(&raw).unwrap().data().len()),
            Some(36),
            "short tags are kept verbatim"
        );
    }
}

#[test]
fn test_shared_instance_without_transport_or_local_clients_ignores_path_request() {
    let mut config = make_config(false);
    config.identity_hash = Some([0x42; 16]);
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(3, constants::MODE_FULL));
    engine.register_interface(make_interface(4, constants::MODE_FULL));

    let actions = engine.handle_path_request(
        &make_path_request_data(&[0xE6; 16], &[0x32; 16]),
        InterfaceId(3),
        1003.0,
    );
    assert!(actions.is_empty());
    assert!(engine.announces.table.is_empty());
}

#[test]
fn test_shared_instance_with_transport_answers_path_request_for_local_client_immediately() {
    let (mut engine, dest_hash) = make_issue183_daemon(true);
    let mut rng = rns_crypto::FixedRng::new(&[0x24; 32]);
    engine.tick(1000.5, &mut rng);

    let actions = engine.handle_path_request(
        &make_path_request_data(&dest_hash, &[0x78; 16]),
        InterfaceId(3),
        1003.0,
    );
    assert!(
        actions.is_empty(),
        "known path is answered from the path table"
    );
    let entry = engine
        .announces
        .table
        .get(&dest_hash)
        .expect("path response must be queued");
    assert_eq!(entry.attached_interface, Some(InterfaceId(3)));
    assert!(entry.block_rebroadcasts);
    // Transport.py: the next hop is a local client, so answer immediately.
    assert_eq!(entry.retransmit_timeout, 1003.0);

    let answered = engine.tick(1003.1, &mut rng);
    let sends = issue183_announces_on(&answered, InterfaceId(3), &dest_hash);
    assert_eq!(sends.len(), 1);
    assert_issue183_rebroadcast_announce(sends[0], &dest_hash, constants::CONTEXT_PATH_RESPONSE);
}

#[test]
fn test_shared_client_does_not_relay_for_its_shared_instance() {
    // A shared client flags its interface to the daemon as a local client
    // but has no transport identity; it must not act as a shared instance.
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));

    let response = build_issue183_client_announce(constants::CONTEXT_NONE, [0x42; 10]);
    let mut rng = rns_crypto::FixedRng::new(&[0x25; 32]);
    engine.handle_inbound(
        InboundFrame::new(&response, InterfaceId(1), 1000.0),
        &mut rng,
    );
    let dest_hash = RawPacket::unpack(&response).unwrap().destination_hash;
    assert!(engine.has_path(&dest_hash));
    assert!(engine.announces.table.is_empty());

    for dest in [dest_hash, [0xE7; 16]] {
        let actions = engine.handle_path_request(
            &make_path_request_data(&dest, &[0x33; 16]),
            InterfaceId(1),
            1001.0,
        );
        assert!(actions.is_empty());
    }
    assert!(engine.announces.table.is_empty());
    assert!(engine.path_requests.pending_local.is_empty());
}

/// PR #190 setup: a transport daemon (identity X = 0x42) whose path to `D`
/// is one hop away via a neighbouring transport node `T` (`T != D`) on a
/// normal interface 2. This is how a destination hosted as a local client of
/// a neighbouring rnsd looks: the rnsd announces it at 0 hops, so we record
/// it at 1 hop with next_hop = the rnsd. Interface 1 is a local client.
fn make_pr190_one_hop_via_transport_engine() -> (TransportEngine, [u8; 16], [u8; 16]) {
    let mut config = make_config(true);
    config.identity_hash = Some([0x42; 16]);
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_local_client_interface(1));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let dest_hash = [0x99; 16];
    let next_hop = [0x77; 16];
    engine.inject_path(
        dest_hash,
        make_path_entry(1000.0, 1, InterfaceId(2), next_hop),
    );
    (engine, dest_hash, next_hop)
}

/// PR #190 inbound regression: a HEADER_2 LINKREQUEST addressed to us for a
/// destination one hop away via another transport node must be forwarded as
/// HEADER_1, as Transport.py:2032-2037 does. If it kept HEADER_2 addressed to
/// `T`, a Python rnsd hosting `D` as a local client (default
/// `local_hops_delta` off) would hand it to the client unchanged, and the
/// client would drop the LINKREQUEST because its transport_id is not its own
/// (Transport.py:2541).
#[test]
fn test_pr190_one_hop_via_transport_inbound_linkrequest_strips_to_h1() {
    let (mut engine, dest_hash, next_hop) = make_pr190_one_hop_via_transport_engine();
    let daemon_id = [0x42; 16];
    let payload = [0x5A; constants::LINK_ECPUBSIZE];
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_LINKREQUEST,
        },
        0,
        &dest_hash,
        Some(&daemon_id),
        constants::CONTEXT_NONE,
        &payload,
    )
    .unwrap();

    let mut rng = rns_crypto::FixedRng::new(&[0x11; 32]);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), 1001.0),
        &mut rng,
    );

    let sends = issue183_sends_on(&actions, InterfaceId(2));
    assert_eq!(sends.len(), 1, "LINKREQUEST must be forwarded on iface 2");
    let raw = sends[0];
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_1);
    assert_eq!(flags.transport_type, constants::TRANSPORT_BROADCAST);
    assert_eq!(flags.packet_type, constants::PACKET_TYPE_LINKREQUEST);
    assert_eq!(&raw[2..18], &dest_hash);
    assert_ne!(&raw[2..18], &next_hop, "must not be addressed to T");
    assert_eq!(raw[18], constants::CONTEXT_NONE);
    assert_eq!(&raw[19..], &payload);
}

/// PR #190 outbound regression: our own HEADER_1 packet for a destination
/// one hop away via another transport node is sent as-is, as Transport.py
/// does when not connected to a shared instance. Injecting a HEADER_2
/// addressed to `T` would reach a Python rnsd's local client with the rnsd's
/// transport_id still set, and the client would drop a LINKREQUEST.
#[test]
fn test_pr190_one_hop_via_transport_outbound_sends_h1_as_is() {
    let (mut engine, dest_hash, next_hop) = make_pr190_one_hop_via_transport_engine();
    let packet = build_issue183_h1(
        &dest_hash,
        constants::DESTINATION_SINGLE,
        constants::PACKET_TYPE_LINKREQUEST,
        constants::CONTEXT_NONE,
        &[0x5A; constants::LINK_ECPUBSIZE],
    );

    let actions = engine.handle_outbound(&packet, constants::DESTINATION_SINGLE, None, 1001.0);

    let sends = issue183_sends_on(&actions, InterfaceId(2));
    assert_eq!(sends.len(), 1);
    let raw = sends[0];
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_1);
    assert_eq!(flags.transport_type, constants::TRANSPORT_BROADCAST);
    assert_ne!(&raw[2..18], &next_hop, "must not be addressed to T");
    assert_eq!(raw, packet.raw.as_slice());
    assert!(issue183_sends_on(&actions, InterfaceId(1)).is_empty());
}

#[test]
fn path_pool_counts_report_never_used_destinations() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let mut used = make_path_entry(1000.0, 1, InterfaceId(1), [0x11; 16]);
    used.used = 2000.0;
    engine.inject_path([0xAA; 16], used);
    engine.inject_path(
        [0xBB; 16],
        make_path_entry(1000.0, 1, InterfaceId(1), [0x22; 16]),
    );
    assert_eq!(engine.path_pool_counts(), (2, 1));
}

// Upstream 3f55e9eb `Transport.link_distribution()`: per destination,
// validated and pending links, their forwarded bytes summed, and the
// interfaces their requests came in on, each once.
#[test]
fn link_distribution_counts_per_destination() {
    let mut engine = unenforced_engine(make_config(true));
    let dest = [0xAA; 16];
    let other = [0xBB; 16];
    for (link_id, destination_hash, validated, received, traffic) in [
        ([0x01; 16], dest, true, 3, 100),
        ([0x02; 16], dest, false, 1, 0),
        ([0x03; 16], other, false, 2, 7),
        ([0x04; 16], dest, true, 3, 25),
    ] {
        engine.routes.links.insert(
            link_id,
            LinkEntry {
                timestamp: 1000.0,
                next_hop_transport_id: [0; 16],
                next_hop_interface: InterfaceId(1),
                remaining_hops: 1,
                received_interface: InterfaceId(received),
                taken_hops: 0,
                destination_hash,
                validated,
                proof_timeout: 0.0,
                traffic,
            },
        );
    }
    assert_eq!(
        engine.link_distribution(),
        vec![
            LinkDistribution {
                destination_hash: dest,
                active: 2,
                pending: 1,
                traffic: 125,
                from_interfaces: vec![InterfaceId(3), InterfaceId(1)],
            },
            LinkDistribution {
                destination_hash: other,
                active: 0,
                pending: 1,
                traffic: 7,
                from_interfaces: vec![InterfaceId(2)],
            },
        ]
    );
    assert!(unenforced_engine(make_config(true))
        .link_distribution()
        .is_empty());
}

// Upstream iterates its `link_table` dict, so `link_distribution` (1f7cd145)
// gives destinations, and the interfaces of each, in the order the links
// were inserted, not by link id. A link id assigned again keeps its place,
// as a dict key does; one removed and inserted again goes to the end.
#[test]
fn link_distribution_follows_link_table_insertion_order() {
    let mut engine = unenforced_engine(make_config(true));
    let first = [0xAA; 16];
    let second = [0x11; 16];
    let link = |destination_hash, received| LinkEntry {
        timestamp: 1000.0,
        next_hop_transport_id: [0; 16],
        next_hop_interface: InterfaceId(9),
        remaining_hops: 1,
        received_interface: InterfaceId(received),
        taken_hops: 0,
        destination_hash,
        validated: false,
        proof_timeout: 2000.0,
        traffic: 0,
    };
    // Link ids in the opposite order to their insertion.
    engine.register_link([0x09; 16], link(first, 3));
    engine.register_link([0x07; 16], link(second, 1));
    engine.register_link([0x05; 16], link(first, 1));
    engine.register_link([0x03; 16], link(first, 3));
    engine.register_link([0x01; 16], link(first, 2));
    let order = |engine: &TransportEngine| -> Vec<([u8; 16], Vec<InterfaceId>)> {
        engine
            .link_distribution()
            .into_iter()
            .map(|d| (d.destination_hash, d.from_interfaces))
            .collect()
    };
    let ids = |ids: &[u64]| ids.iter().copied().map(InterfaceId).collect::<Vec<_>>();
    assert_eq!(
        order(&engine),
        vec![(first, ids(&[3, 1, 2])), (second, ids(&[1]))]
    );

    // Assigned again: the link keeps its place.
    engine.register_link([0x09; 16], link(first, 4));
    assert_eq!(
        order(&engine),
        vec![(first, ids(&[4, 1, 3, 2])), (second, ids(&[1]))]
    );

    // Removed and inserted again: it goes to the end, so the second
    // destination's link now comes first.
    engine.remove_link(&[0x09; 16]);
    engine.register_link([0x09; 16], link(first, 4));
    assert_eq!(
        order(&engine),
        vec![(second, ids(&[1])), (first, ids(&[1, 3, 2, 4]))]
    );
    engine.remove_link(&[0x05; 16]);
    engine.remove_link(&[0x03; 16]);
    engine.remove_link(&[0x01; 16]);
    engine.remove_link(&[0x09; 16]);
    engine.register_link([0x02; 16], link(first, 5));
    assert_eq!(
        order(&engine),
        vec![(second, ids(&[1])), (first, ids(&[5]))]
    );

    // Entries dropped with their interface leave the order too.
    assert_eq!(engine.drop_links_for_interface(InterfaceId(1)), 1);
    engine.register_link([0x07; 16], link(second, 6));
    assert_eq!(
        order(&engine),
        vec![(first, ids(&[5])), (second, ids(&[6]))]
    );
}

#[test]
fn outbound_marks_path_used_timestamp() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let dest_hash = [0x99; 16];
    engine.inject_path(
        dest_hash,
        make_path_entry(1000.0, 1, InterfaceId(1), dest_hash),
    );
    let packet = build_issue183_h1(
        &dest_hash,
        constants::DESTINATION_SINGLE,
        constants::PACKET_TYPE_DATA,
        constants::CONTEXT_NONE,
        &[0x5A; 4],
    );

    engine.handle_outbound(&packet, constants::DESTINATION_SINGLE, None, 1234.0);

    let used = engine
        .path_table()
        .get(&dest_hash)
        .and_then(|paths| paths.primary())
        .map(|path| path.used)
        .unwrap();
    assert_eq!(used, 1234.0);
}

/// PR #190 sibling: when the one-hop path interface is a local client (we
/// are a shared-instance client, Transport.py:1416
/// `is_connected_to_shared_instance`), the transport header is still
/// injected so the daemon forwards the packet.
#[test]
fn test_pr190_one_hop_via_shared_instance_still_injects_h2() {
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_local_client_interface(1));
    let dest_hash = [0x99; 16];
    let daemon_id = [0x77; 16];
    engine.inject_path(
        dest_hash,
        make_path_entry(1000.0, 1, InterfaceId(1), daemon_id),
    );
    let packet = build_issue183_h1(
        &dest_hash,
        constants::DESTINATION_SINGLE,
        constants::PACKET_TYPE_LINKREQUEST,
        constants::CONTEXT_NONE,
        &[0x5A; constants::LINK_ECPUBSIZE],
    );

    let actions = engine.handle_outbound(&packet, constants::DESTINATION_SINGLE, None, 1001.0);

    let sends = issue183_sends_on(&actions, InterfaceId(1));
    assert_eq!(sends.len(), 1);
    let raw = sends[0];
    let flags = PacketFlags::unpack(raw[0]);
    assert_eq!(flags.header_type, constants::HEADER_2);
    assert_eq!(flags.transport_type, constants::TRANSPORT_TRANSPORT);
    assert_eq!(&raw[2..18], &daemon_id);
    assert_eq!(&raw[18..], &packet.raw[2..]);
}

// --- Configurable stamp requirements (upstream d7749b0b `[stamps]`) ---

fn stamp_ext_payload(stamp_byte: u8) -> Vec<u8> {
    let mut ext = vec![constants::EXT_PAYLOAD_MARKER, 0x00];
    ext.extend_from_slice(&[stamp_byte; constants::STAMP_LENGTH]);
    ext.extend_from_slice(&[0, 11]);
    ext
}

#[test]
fn stamp_requirements_default_to_the_protocol_constants() {
    let engine = TransportEngine::new(make_config(true));
    assert_eq!(
        engine.stamp_requirements(),
        StampRequirements {
            enforced: constants::STAMPS_ENFORCED,
            destination_cost: constants::DESTINATION_STAMP_COST,
            path_request_cost: constants::PATH_REQUEST_STAMP_COST,
        }
    );
}

#[test]
fn a_default_engine_drops_unstamped_announces_and_path_requests() {
    // Upstream e2b846b6 turns STAMPS_ENFORCED on: with no configuration,
    // Transport.inbound drops an announce without a stamp and
    // path_request_handler ignores a path request without one.
    const { assert!(constants::STAMPS_ENFORCED) };
    let mut engine = TransportEngine::new(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let (unstamped, _) = signed_announce_packet(0x3a, None);
    feed_announce(&mut engine, &unstamped, 1000.0);
    assert!(!engine.has_path(&unstamped.destination_hash));

    let request = make_transport_path_request_data(&[0xE5; 16], &[0x99; 16], &[0x05; 16]);
    assert!(engine
        .handle_path_request(&request, InterfaceId(1), 1000.0)
        .is_empty());
}

#[test]
fn enforced_announce_stamps_use_the_configured_destination_cost() {
    // Transport.inbound with STAMPS_ENFORCED drops announces whose stamp does
    // not reach DESTINATION_COST (Identity.py:766, Transport.py:2105); both
    // are set from `[stamps] enforce_stamps` / `destination_cost`.
    let mut engine = unenforced_engine(make_config(false));
    engine.register_interface(make_interface(1, constants::MODE_FULL));

    // Not enforced: an unstamped announce installs a path.
    let (unstamped, _) = signed_announce_packet(0x31, None);
    feed_announce(&mut engine, &unstamped, 1000.0);
    assert!(engine.has_path(&unstamped.destination_hash));

    let mut requirements = StampRequirements {
        enforced: true,
        destination_cost: crate::stamp::StampCost::ZERO,
        path_request_cost: constants::PATH_REQUEST_STAMP_COST,
    };
    engine.set_stamp_requirements(requirements);

    let (unstamped, _) = signed_announce_packet(0x32, None);
    feed_announce(&mut engine, &unstamped, 1000.0);
    assert!(
        !engine.has_path(&unstamped.destination_hash),
        "enforced stamps drop unstamped announces"
    );

    // Any stamp meets a configured cost of zero.
    let ext = stamp_ext_payload(0xA5);
    let (stamped, _) = signed_announce_packet(0x33, Some(&ext));
    feed_announce(&mut engine, &stamped, 1000.0);
    assert!(engine.has_path(&stamped.destination_hash));

    // The same stamp falls short of a cost at the protocol cap.
    requirements.destination_cost =
        crate::stamp::StampCost::from_whole(u32::from(constants::STAMP_COST_CAP));
    engine.set_stamp_requirements(requirements);
    let (stamped, _) = signed_announce_packet(0x34, Some(&ext));
    feed_announce(&mut engine, &stamped, 1000.0);
    assert!(!engine.has_path(&stamped.destination_hash));
}

#[test]
fn enforced_announce_stamps_use_the_receiving_interface_cost() {
    // Identity.validate_announce since 9b464382: the receiving interface's
    // `destination_cost` overrides Transport.DESTINATION_COST.
    let ext = stamp_ext_payload(0xA5);
    let cap = crate::stamp::StampCost::from_whole(u32::from(constants::STAMP_COST_CAP));
    for (node_cost, interface_cost, accepted) in [
        (cap, Some(crate::stamp::StampCost::ZERO), true),
        (crate::stamp::StampCost::ZERO, Some(cap), false),
        (crate::stamp::StampCost::ZERO, None, true),
    ] {
        let mut engine = unenforced_engine(make_config(false));
        let mut interface = make_interface(1, constants::MODE_FULL);
        interface.stamp_costs.destination_cost = interface_cost;
        engine.register_interface(interface);
        engine.set_stamp_requirements(StampRequirements {
            enforced: true,
            destination_cost: node_cost,
            path_request_cost: constants::PATH_REQUEST_STAMP_COST,
        });
        let (stamped, _) = signed_announce_packet(0x35, Some(&ext));
        feed_announce(&mut engine, &stamped, 1000.0);
        assert_eq!(
            engine.has_path(&stamped.destination_hash),
            accepted,
            "node cost {node_cost}, interface cost {interface_cost:?}"
        );
    }
}

#[test]
fn enforced_announce_stamps_are_rechecked_on_a_signature_cache_hit() {
    // Upstream ade030ad: a cached valid announce is re-checked against the
    // receiving interface's destination cost. Here the stamp is applied to
    // every copy, including one whose signature check came from the cache.
    let ext = stamp_ext_payload(0xA5);
    let cap = crate::stamp::StampCost::from_whole(u32::from(constants::STAMP_COST_CAP));
    for (second_cost, accepted) in [(crate::stamp::StampCost::ZERO, true), (cap, false)] {
        let mut engine = unenforced_engine(make_config(false));
        let mut first = make_interface(1, constants::MODE_FULL);
        first.stamp_costs.destination_cost = Some(crate::stamp::StampCost::ZERO);
        engine.register_interface(first);
        let mut second = make_interface(2, constants::MODE_FULL);
        second.stamp_costs.destination_cost = Some(second_cost);
        engine.register_interface(second);
        engine.set_stamp_requirements(StampRequirements {
            enforced: true,
            destination_cost: crate::stamp::StampCost::ZERO,
            path_request_cost: constants::PATH_REQUEST_STAMP_COST,
        });

        let (stamped, announce) = signed_announce_packet(0x36, Some(&ext));
        feed_announce(&mut engine, &stamped, 1000.0);
        assert!(engine.has_path(&stamped.destination_hash));
        let key = TransportEngine::announce_sig_cache_key(&stamped.destination_hash, &announce);
        assert!(engine.announce_sig_cache_contains(&key));

        engine.drop_path(&stamped.destination_hash);
        let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
        let actions = engine.handle_inbound(
            InboundFrame {
                raw: &stamped.raw,
                iface: InterfaceId(2),
                now: 1001.0,
                rx: RxMetadata {
                    rssi: None,
                    snr: None,
                },
            },
            &mut rng,
        );
        assert_eq!(
            actions
                .iter()
                .any(|action| matches!(action, TransportAction::AnnounceReceived(_))),
            accepted,
            "second interface cost {second_cost}"
        );
        assert_eq!(engine.has_path(&stamped.destination_hash), accepted);
    }
}

// --- Destination type filtering (upstream 825c2e19 `[filter]`) ---

fn feed_announce_on(
    engine: &mut TransportEngine,
    packet: &RawPacket,
    iface: InterfaceId,
    now: f64,
) -> Vec<TransportAction> {
    let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
    engine.handle_inbound(
        InboundFrame {
            raw: &packet.raw,
            iface,
            now,
            rx: RxMetadata {
                rssi: None,
                snr: None,
            },
        },
        &mut rng,
    )
}

#[test]
fn blocked_destination_types_are_dropped_at_ingress() {
    let sigcache = crate::transport::destination_filter::destination_type("sigcache.test");
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_local_client_interface(2));
    engine.destination_filter_mut().block(sigcache);

    let (packet, _) = signed_announce_packet(0x41, None);
    let actions = feed_announce(&mut engine, &packet, 1000.0);
    assert!(actions.is_empty(), "{actions:?}");
    assert!(!engine.has_path(&packet.destination_hash));

    // Blocking also covers a local client's own destinations.
    let (packet, _) = signed_announce_packet(0x42, None);
    let actions = feed_announce_on(&mut engine, &packet, InterfaceId(2), 1000.0);
    assert!(actions.is_empty(), "{actions:?}");
    assert!(!engine.has_path(&packet.destination_hash));
}

#[test]
fn required_only_admits_allowed_wanted_and_own_local_destination_types() {
    use crate::transport::destination_filter::destination_type;
    let sigcache = destination_type("sigcache.test");
    let setup = || {
        let mut engine = unenforced_engine(make_config(true));
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        engine.register_interface(make_local_client_interface(2));
        engine.destination_filter_mut().set_required_only(true);
        engine
    };

    // Neither allowed nor wanted: dropped from the network.
    let mut engine = setup();
    let (packet, _) = signed_announce_packet(0x43, None);
    assert!(feed_announce(&mut engine, &packet, 1000.0).is_empty());
    assert!(!engine.has_path(&packet.destination_hash));

    // A local client's own destination, sent with zero hops, gets through.
    let (packet, _) = signed_announce_packet(0x44, None);
    feed_announce_on(&mut engine, &packet, InterfaceId(2), 1000.0);
    assert!(engine.has_path(&packet.destination_hash));

    // An announce a local client relays from further away does not.
    let (mut packet, _) = signed_announce_packet(0x45, None);
    packet.raw[1] = 1;
    feed_announce_on(&mut engine, &packet, InterfaceId(2), 1000.0);
    assert!(!engine.has_path(&packet.destination_hash));

    // Allowed by config.
    let mut engine = setup();
    engine.destination_filter_mut().allow(sigcache);
    let (packet, _) = signed_announce_packet(0x46, None);
    feed_announce(&mut engine, &packet, 1000.0);
    assert!(engine.has_path(&packet.destination_hash));

    // Wanted by a local application, until it withdraws.
    let mut engine = setup();
    assert!(engine.destination_filter_mut().want(sigcache, b"client"));
    let (packet, _) = signed_announce_packet(0x47, None);
    feed_announce(&mut engine, &packet, 1000.0);
    assert!(engine.has_path(&packet.destination_hash));
    engine.destination_filter_mut().unwant_all(b"client");
    let (packet, _) = signed_announce_packet(0x48, None);
    feed_announce(&mut engine, &packet, 1000.0);
    assert!(!engine.has_path(&packet.destination_hash));
}

#[test]
fn enforced_path_request_stamps_use_the_receiving_interface_cost() {
    // Transport.inbound since 9b464382 validates path request stamps against
    // `packet.receiving_interface.pr_cost`.
    let mut ext = [0u8; constants::PR_EXT_PAYLOAD_LENGTH];
    ext[0] = constants::EXT_PAYLOAD_MARKER;
    ext[2..].copy_from_slice(&[0xAA; constants::STAMP_LENGTH]);
    let cap = crate::stamp::StampCost::from_whole(u32::from(constants::STAMP_COST_CAP));
    for (tag, node_cost, interface_cost, accepted) in [
        (0x05, cap, Some(crate::stamp::StampCost::ZERO), true),
        (0x06, crate::stamp::StampCost::ZERO, Some(cap), false),
        (0x07, crate::stamp::StampCost::ZERO, None, true),
    ] {
        let mut engine = unenforced_engine(make_config(true));
        let mut interface = make_interface(1, constants::MODE_ACCESS_POINT);
        interface.stamp_costs.pr_cost = interface_cost;
        engine.register_interface(interface);
        engine.register_interface(make_interface(2, constants::MODE_FULL));
        engine.set_stamp_requirements(StampRequirements {
            enforced: true,
            destination_cost: constants::DESTINATION_STAMP_COST,
            path_request_cost: node_cost,
        });
        let stamped = make_stamped_path_request_data(&[0xE5; 16], &[0x99; 16], &[tag; 16], &ext);
        assert_eq!(
            !engine
                .handle_path_request(&stamped, InterfaceId(1), 1000.0)
                .is_empty(),
            accepted,
            "node cost {node_cost}, interface cost {interface_cost:?}"
        );
    }
}

#[test]
fn enforced_path_request_stamps_use_the_configured_cost() {
    // Transport.path_request_handler with STAMPS_ENFORCED ignores requests
    // whose stamp does not reach PR_COST (Transport.py:3847, 3964).
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_ACCESS_POINT));
    engine.register_interface(make_interface(2, constants::MODE_FULL));

    let mut ext = [0u8; constants::PR_EXT_PAYLOAD_LENGTH];
    ext[0] = constants::EXT_PAYLOAD_MARKER;
    ext[2..].copy_from_slice(&[0xAA; constants::STAMP_LENGTH]);

    let unstamped = make_transport_path_request_data(&[0xE1; 16], &[0x99; 16], &[0x01; 16]);
    assert_eq!(
        engine
            .handle_path_request(&unstamped, InterfaceId(1), 1000.0)
            .len(),
        1,
        "accepted when not enforced"
    );

    let mut requirements = StampRequirements {
        enforced: true,
        destination_cost: constants::DESTINATION_STAMP_COST,
        path_request_cost: crate::stamp::StampCost::ZERO,
    };
    engine.set_stamp_requirements(requirements);
    let unstamped = make_transport_path_request_data(&[0xE2; 16], &[0x99; 16], &[0x02; 16]);
    assert!(engine
        .handle_path_request(&unstamped, InterfaceId(1), 1000.0)
        .is_empty());
    let stamped = make_stamped_path_request_data(&[0xE3; 16], &[0x99; 16], &[0x03; 16], &ext);
    assert_eq!(
        engine
            .handle_path_request(&stamped, InterfaceId(1), 1000.0)
            .len(),
        1,
        "any stamp meets a configured cost of zero"
    );

    requirements.path_request_cost =
        crate::stamp::StampCost::from_whole(u32::from(constants::STAMP_COST_CAP));
    engine.set_stamp_requirements(requirements);
    let stamped = make_stamped_path_request_data(&[0xE4; 16], &[0x99; 16], &[0x04; 16], &ext);
    assert!(engine
        .handle_path_request(&stamped, InterfaceId(1), 1000.0)
        .is_empty());
}

// =========================================================================
// Path rediscovery after unproven forwarded links (Transport.py 1041-1115)
// =========================================================================

fn rediscovery_engine(transport_enabled: bool) -> TransportEngine {
    let mut engine = unenforced_engine(make_config(transport_enabled));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.register_interface(make_interface(3, constants::MODE_FULL));
    engine
}

fn insert_path(engine: &mut TransportEngine, dest: [u8; 16], hops: u8, iface: u64) {
    engine.paths.table.insert(
        dest,
        PathSet::from_single(
            make_path_entry(1000.0, hops, InterfaceId(iface), [0x77; 16]),
            1,
        ),
    );
}

fn insert_unproven_link(engine: &mut TransportEngine, link: u8, dest: [u8; 16], taken_hops: u8) {
    engine.routes.links.insert(
        [link; 16],
        LinkEntry {
            timestamp: 1000.0,
            next_hop_transport_id: [0x77; 16],
            next_hop_interface: InterfaceId(2),
            remaining_hops: 2,
            received_interface: InterfaceId(1),
            taken_hops,
            destination_hash: dest,
            validated: false,
            proof_timeout: 1010.0,
            traffic: 0,
        },
    );
}

fn rediscoveries(actions: &[TransportAction]) -> Vec<([u8; 16], Option<InterfaceId>)> {
    actions
        .iter()
        .filter_map(|action| match action {
            TransportAction::RediscoverPath {
                destination_hash,
                skip_interface,
            } => Some((*destination_hash, *skip_interface)),
            _ => None,
        })
        .collect()
}

/// Ticks from `start`, a quarter second apart, until `end`, collecting the
/// rediscovery requests sent and when.
fn tick_rediscoveries(
    engine: &mut TransportEngine,
    start: f64,
    end: f64,
) -> Vec<(f64, [u8; 16], Option<InterfaceId>)> {
    let mut rng = rns_crypto::FixedRng::new(&[0x5A; 32]);
    let mut sent = Vec::new();
    let mut now = start;
    while now <= end {
        for (dest, skip) in rediscoveries(&engine.tick(now, &mut rng)) {
            sent.push((now, dest, skip));
        }
        now += 0.25;
    }
    sent
}

#[test]
fn unproven_link_to_a_vanished_path_rediscovers_it_everywhere() {
    let mut engine = rediscovery_engine(true);
    let dest = [0xD1; 16];
    insert_unproven_link(&mut engine, 0x01, dest, 3);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    // Queued at the cull, sent one throttle interval later, on every interface.
    assert_eq!(sent, vec![(1020.5, dest, None)]);
    assert!(engine.routes.links.is_empty());
}

#[test]
fn unproven_link_to_a_one_hop_destination_skips_its_interface_and_marks_the_path() {
    let mut engine = rediscovery_engine(true);
    let dest = [0xD2; 16];
    insert_path(&mut engine, dest, 1, 2);
    insert_unproven_link(&mut engine, 0x02, dest, 3);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    assert_eq!(sent, vec![(1020.5, dest, Some(InterfaceId(1)))]);
    assert!(engine.path_is_unresponsive(&dest));
    // A transport node keeps the path.
    assert!(engine.has_path(&dest));
}

#[test]
fn unproven_link_from_a_local_initiator_skips_its_interface() {
    let mut engine = rediscovery_engine(true);
    let dest = [0xD3; 16];
    insert_path(&mut engine, dest, 4, 2);
    insert_unproven_link(&mut engine, 0x03, dest, 1);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    assert_eq!(sent, vec![(1020.5, dest, Some(InterfaceId(1)))]);
    assert!(engine.path_is_unresponsive(&dest));
}

#[test]
fn unproven_link_from_a_local_client_rediscovers_everywhere() {
    let mut engine = rediscovery_engine(true);
    let dest = [0xD4; 16];
    insert_path(&mut engine, dest, 4, 2);
    insert_unproven_link(&mut engine, 0x04, dest, 0);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    assert_eq!(sent, vec![(1020.5, dest, None)]);
    assert!(!engine.path_is_unresponsive(&dest));
}

#[test]
fn unproven_link_on_a_distant_path_is_left_alone() {
    let mut engine = rediscovery_engine(true);
    let dest = [0xD5; 16];
    insert_path(&mut engine, dest, 4, 2);
    insert_unproven_link(&mut engine, 0x05, dest, 3);

    assert!(tick_rediscoveries(&mut engine, 1020.0, 1022.0).is_empty());
    assert!(engine.routes.links.is_empty());
    assert!(!engine.path_is_unresponsive(&dest));
}

#[test]
fn recent_path_request_throttles_rediscovery_of_a_known_path() {
    let mut engine = rediscovery_engine(true);
    let known = [0xD6; 16];
    let vanished = [0xD7; 16];
    insert_path(&mut engine, known, 1, 2);
    insert_unproven_link(&mut engine, 0x06, known, 3);
    insert_unproven_link(&mut engine, 0x07, vanished, 3);
    engine.record_outbound_path_request(known, 1005.0);
    engine.record_outbound_path_request(vanished, 1005.0);

    // Less than PATH_REQUEST_MI after the last request: only the vanished
    // path, which is rediscovered regardless, goes out.
    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    assert_eq!(sent, vec![(1020.5, vanished, None)]);
    assert!(!engine.path_is_unresponsive(&known));
}

#[test]
fn rediscovery_on_a_boundary_interface_does_not_mark_the_path() {
    let mut engine = rediscovery_engine(true);
    engine.register_interface(make_interface(1, constants::MODE_BOUNDARY));
    let dest = [0xD8; 16];
    insert_path(&mut engine, dest, 1, 2);
    insert_unproven_link(&mut engine, 0x08, dest, 3);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1022.0);
    assert_eq!(sent, vec![(1020.5, dest, Some(InterfaceId(1)))]);
    assert!(!engine.path_is_unresponsive(&dest));
}

#[test]
fn non_transport_rediscovery_expires_the_path() {
    let mut engine = rediscovery_engine(false);
    let dest = [0xD9; 16];
    insert_path(&mut engine, dest, 1, 2);
    insert_unproven_link(&mut engine, 0x09, dest, 3);

    let sent = tick_rediscoveries(&mut engine, 1020.0, 1020.0);
    assert!(sent.is_empty());
    // Not marked unresponsive, but expired.
    assert!(!engine.path_is_unresponsive(&dest));
    let expires = engine.paths.table[&dest]
        .primary()
        .map(|entry| entry.expires);
    assert_eq!(expires, Some(0.0));
}

#[test]
fn rediscovery_queue_is_throttled_deduplicated_and_bounded() {
    let mut engine = rediscovery_engine(true);
    let now = 1000.0;
    engine.queue_path_rediscovery([0xE1; 16], None, now);
    engine.queue_path_rediscovery([0xE2; 16], Some(InterfaceId(2)), now);
    // Already queued.
    engine.queue_path_rediscovery([0xE1; 16], Some(InterfaceId(3)), now);
    for i in 0..constants::MAX_QUEUED_DISCOVERY_PRS {
        engine.queue_path_rediscovery([i as u8; 16], None, now);
    }
    assert_eq!(
        engine.path_requests.pending_discovery.len(),
        constants::MAX_QUEUED_DISCOVERY_PRS
    );

    let sent = tick_rediscoveries(&mut engine, now, now + 1.25);
    assert_eq!(
        sent,
        vec![
            (1000.5, [0xE1; 16], None),
            (1001.0, [0xE2; 16], Some(InterfaceId(2))),
        ]
    );
}

// =========================================================================
// Upstream 819076c3: filtered announces and the held-announces limit
// =========================================================================

fn signed_announce(seed: u8, aspect: &str) -> ([u8; 16], Vec<u8>) {
    signed_announce_with(seed, aspect, [seed; 10], constants::CONTEXT_NONE)
}

/// A signed announce with the given random blob (whose last five bytes are
/// the emission time) and packet context.
fn signed_announce_with(
    seed: u8,
    aspect: &str,
    random_hash: [u8; 10],
    context: u8,
) -> ([u8; 16], Vec<u8>) {
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[seed; 32]));
    let dest_hash =
        crate::destination::destination_hash("filtered", &[aspect], Some(identity.hash()));
    let name_hash = crate::destination::name_hash("filtered", &[aspect]);
    let (announce_data, _) = crate::announce::AnnounceData::pack(
        &identity,
        &dest_hash,
        &name_hash,
        &random_hash,
        None,
        None,
    )
    .unwrap();
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_SINGLE,
        packet_type: constants::PACKET_TYPE_ANNOUNCE,
    };
    let raw = RawPacket::pack(flags, 0, &dest_hash, None, context, &announce_data)
        .unwrap()
        .raw;
    (dest_hash, raw)
}

/// A random blob emitted at `emitted` (seconds).
fn blob_emitted_at(emitted: u64) -> [u8; 10] {
    let mut blob = [0x5a; 10];
    blob[5..10].copy_from_slice(&emitted.to_be_bytes()[3..8]);
    blob
}

/// (filtered, filtered announce) for the inbound packet handled last.
fn filtered_flags(engine: &mut TransportEngine) -> (bool, bool) {
    (
        engine.take_inbound_filtered(),
        engine.take_inbound_filtered_announce(),
    )
}

#[test]
fn held_announces_limit_applies_only_while_ingress_limiting() {
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ingress_control.max_held_announces = 1;
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let (a, announce_a) = signed_announce(0x11, "a");
    let (b, announce_b) = signed_announce(0x22, "b");

    // Held: filtered bytes until released (29dc449a), not a filtered
    // announce.
    engine.handle_inbound(
        InboundFrame::new(&announce_a, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(filtered_flags(&mut engine), (true, false));

    // Limiting with the hold full: a filtered announce.
    engine.handle_inbound(
        InboundFrame::new(&announce_b, InterfaceId(1), 10_001.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(filtered_flags(&mut engine), (true, true));

    // Replacing the held announce for a destination: a filtered announce.
    engine.handle_inbound(
        InboundFrame::new(&announce_a, InterfaceId(1), 10_002.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(filtered_flags(&mut engine), (true, true));
    assert!(!engine.has_path(&a));

    // Not limiting: the full hold no longer drops anything (f96cef7e's
    // early drop is gone).
    engine
        .interfaces
        .get_mut(&InterfaceId(1))
        .unwrap()
        .ingress_control
        .enabled = false;
    engine.handle_inbound(
        InboundFrame::new(&announce_b, InterfaceId(1), 10_003.0),
        &mut rng,
    );
    assert_eq!(filtered_flags(&mut engine), (false, false));
    assert!(engine.has_path(&b));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
}

#[test]
fn announce_with_too_many_hops_to_hold_is_a_filtered_announce() {
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let (_, mut announce) = signed_announce(0x33, "far");
    // Arrives with PATHFINDER_M - 1 hops after the inbound increment.
    announce[1] = constants::PATHFINDER_M - 2;
    engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert_eq!(filtered_flags(&mut engine), (true, true));
}

#[test]
fn blackholed_announce_is_a_filtered_announce() {
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x44; 32]));
    engine.blackhole_identity(*identity.hash(), 0.0, None, None);
    let (dest, announce) = signed_announce(0x44, "blackholed");
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert!(!engine.has_path(&dest));
    assert_eq!(filtered_flags(&mut engine), (true, true));
}

#[test]
fn ingress_limiting_holds_only_valid_announces() {
    // Upstream's preprocess_inbound validates an announce's signature,
    // blackholed identity and stamp before ingress limiting: while an
    // interface is limiting, an invalid announce is a protocol violation
    // and a blackholed one a filtered announce, neither held.
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);

    let (forged, mut announce) = signed_announce(0x91, "forged");
    // The last signature byte: public key, name hash and random blob come
    // first, then the 64-byte signature.
    let signature_end = RawPacket::data_offset(constants::HEADER_1) + 64 + 10 + 10 + 64;
    announce[signature_end - 1] ^= 0x01;
    let actions = engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert!(actions
        .iter()
        .any(|action| matches!(action, TransportAction::ProtocolViolation { .. })));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert!(!engine.has_path(&forged));

    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x92; 32]));
    engine.blackhole_identity(*identity.hash(), 0.0, None, None);
    let (blackholed, announce) = signed_announce(0x92, "blackholed");
    engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_001.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert_eq!(filtered_flags(&mut engine), (true, true));
    assert!(!engine.has_path(&blackholed));

    // A valid announce in the same burst is held.
    let (_, announce) = signed_announce(0x93, "valid");
    engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_002.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
}

/// `signed_announce_with`, relayed by transport node `transport_id` with
/// `hops` on the wire, as a transport node answers a path request from its
/// path table.
fn relayed_announce_with(
    seed: u8,
    aspect: &str,
    random_hash: [u8; 10],
    context: u8,
    transport_id: [u8; 16],
    hops: u8,
) -> ([u8; 16], Vec<u8>) {
    let (dest_hash, raw) = signed_announce_with(seed, aspect, random_hash, context);
    let packet = RawPacket::unpack(&raw).unwrap();
    let flags = PacketFlags {
        header_type: constants::HEADER_2,
        transport_type: constants::TRANSPORT_TRANSPORT,
        ..packet.flags
    };
    let relayed = RawPacket::pack(
        flags,
        hops,
        &dest_hash,
        Some(&transport_id),
        context,
        packet.data(),
    )
    .unwrap()
    .raw;
    (dest_hash, relayed)
}

#[test]
fn a_direct_path_response_replaces_a_relayed_cached_one() {
    // relay-b, 2026-11-16: a transport node forwards a path request for D on
    // every interface. Transport node C answers first from its path table
    // with the announce it holds (3 hops here); D answers directly a moment
    // later with a fresh path-response announce (1 hop, new blob, newer
    // emission). Upstream replaces the path with D's answer.
    let mut config = make_config(true);
    config.prefer_shorter_path = true;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL)); // to C
    engine.register_interface(make_interface(2, constants::MODE_FULL)); // to D
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let now = 10_000.0;
    let (dest, cached) = relayed_announce_with(
        0x61,
        "probe",
        blob_emitted_at(9_000),
        constants::CONTEXT_PATH_RESPONSE,
        [0xCC; 16],
        2,
    );
    engine.record_outbound_path_request(dest, now - 1.0);
    engine.handle_inbound(InboundFrame::new(&cached, InterfaceId(1), now), &mut rng);
    assert_eq!(engine.hops_to(&dest), Some(3));

    let (_, direct) = signed_announce_with(
        0x61,
        "probe",
        blob_emitted_at(9_999),
        constants::CONTEXT_PATH_RESPONSE,
    );
    engine.handle_inbound(
        InboundFrame::new(&direct, InterfaceId(2), now + 0.1),
        &mut rng,
    );
    assert_eq!(
        engine.hops_to(&dest),
        Some(1),
        "the direct answer should win"
    );
}

#[test]
fn the_same_announce_over_a_shorter_route_replaces_a_long_path() {
    // relay-b, 2026-11-16: relay-a's periodic announce reached relay-b first
    // over 4 hops, then directly. With prefer_shorter_path the direct route
    // replaces the long one; without it the long one stays, as upstream.
    for prefer_shorter_path in [true, false] {
        let mut config = make_config(true);
        config.prefer_shorter_path = prefer_shorter_path;
        let mut engine = unenforced_engine(config);
        engine.register_interface(make_interface(1, constants::MODE_FULL));
        engine.register_interface(make_interface(2, constants::MODE_FULL));
        let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
        let blob = blob_emitted_at(9_990);
        let (dest, relayed) =
            relayed_announce_with(0x62, "probe", blob, constants::CONTEXT_NONE, [0xCD; 16], 3);
        engine.handle_inbound(
            InboundFrame::new(&relayed, InterfaceId(1), 10_000.0),
            &mut rng,
        );
        assert_eq!(engine.hops_to(&dest), Some(4));

        let (_, direct) = signed_announce_with(0x62, "probe", blob, constants::CONTEXT_NONE);
        engine.handle_inbound(
            InboundFrame::new(&direct, InterfaceId(2), 10_000.5),
            &mut rng,
        );
        let expected = if prefer_shorter_path { 1 } else { 4 };
        assert_eq!(
            engine.hops_to(&dest),
            Some(expected),
            "prefer_shorter_path={prefer_shorter_path}"
        );
    }
}

#[test]
fn waiting_local_path_request_skips_ingress_limiting() {
    // Upstream skips the ingress limit check while a path request, local
    // or for discovery, waits for the destination (logged since daec67a1).
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let (requested, announce_requested) = signed_announce(0x55, "requested");
    let (other, announce_other) = signed_announce(0x66, "other");

    engine.record_outbound_path_request(requested, 9_999.0);
    engine.handle_inbound(
        InboundFrame::new(&announce_requested, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert!(engine.has_path(&requested));

    // The same burst still holds an announce nobody asked for.
    engine.handle_inbound(
        InboundFrame::new(&announce_other, InterfaceId(1), 10_001.0),
        &mut rng,
    );
    assert!(!engine.has_path(&other));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
}

#[test]
fn only_valid_announces_start_or_end_an_announce_burst() {
    // As upstream's `preprocess_inbound`, ingress control judges an
    // announce only after its signature and identity pass, so an invalid
    // or blackholed one neither starts nor ends a burst.
    let config = crate::transport::types::IngressControlConfig::enabled();
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = config;
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.ia_samples = constants::IC_DEQUE_MIN_SAMPLE + 1;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let blackholed_identity =
        rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x41; 32]));
    engine.blackhole_identity(*blackholed_identity.hash(), 0.0, None, None);
    let (_, blackholed) = signed_announce(0x41, "blackholed");
    let (_, mut invalid) = signed_announce(0x42, "invalid");
    *invalid.last_mut().unwrap() ^= 0xFF;

    let mut now = 10_000.0;
    for raw in [&blackholed, &invalid] {
        engine.handle_inbound(InboundFrame::new(raw, InterfaceId(1), now), &mut rng);
        assert!(!engine.ingress_control.burst_active(&InterfaceId(1)));
    }
    assert!(engine.take_announce_receipts().is_empty());

    let (_, starts) = signed_announce(0x43, "starts");
    engine.handle_inbound(InboundFrame::new(&starts, InterfaceId(1), now), &mut rng);
    assert!(engine.ingress_control.burst_active(&InterfaceId(1)));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(engine.take_announce_receipts(), vec![(InterfaceId(1), 0)]);

    // Past the hold, with the frequency down, only a valid announce ends
    // the burst; it is still limited, and the next one passes, counted as
    // received with its bytes.
    engine.interfaces.get_mut(&InterfaceId(1)).unwrap().ia_freq = 0.0;
    now += config.burst_hold + 1.0;
    for raw in [&blackholed, &invalid] {
        engine.handle_inbound(InboundFrame::new(raw, InterfaceId(1), now), &mut rng);
        assert!(engine.ingress_control.burst_active(&InterfaceId(1)));
    }
    let (_, ends) = signed_announce(0x44, "ends");
    engine.handle_inbound(InboundFrame::new(&ends, InterfaceId(1), now), &mut rng);
    assert!(!engine.ingress_control.burst_active(&InterfaceId(1)));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 2);
    let (passes_dest, passes) = signed_announce(0x45, "passes");
    engine.handle_inbound(InboundFrame::new(&passes, InterfaceId(1), now), &mut rng);
    assert!(engine.has_path(&passes_dest));
    assert_eq!(
        engine.take_announce_receipts(),
        vec![(InterfaceId(1), 0), (InterfaceId(1), passes.len())]
    );
}

#[test]
fn held_and_released_announces_count_as_received() {
    // Upstream c850cdac: an announce ingress control takes up counts as
    // received without bytes; once released and accepted, with its size.
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.ia_samples = constants::IC_DEQUE_MIN_SAMPLE + 1;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let (dest, announce) = signed_announce(0x77, "released");

    engine.handle_inbound(
        InboundFrame::new(&announce, InterfaceId(1), 10_000.0),
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(engine.take_announce_receipts(), vec![(InterfaceId(1), 0)]);

    // As upstream, the first release meets the burst, which it ends, and is
    // held again; the next one is accepted.
    engine.interfaces.get_mut(&InterfaceId(1)).unwrap().ia_freq = 0.0;
    let first_release = 10_000.0 + constants::IC_BURST_PENALTY + 1.0;
    engine.tick(first_release, &mut rng);
    assert!(!engine.has_path(&dest));
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert_eq!(engine.take_announce_receipts(), vec![(InterfaceId(1), 0)]);

    engine.tick(
        first_release + constants::IC_HELD_RELEASE_INTERVAL + 1.0,
        &mut rng,
    );
    assert!(engine.has_path(&dest));
    assert_eq!(
        engine.take_announce_receipts(),
        vec![(InterfaceId(1), announce.len())]
    );
}

#[test]
fn held_announces_that_cannot_update_a_path_are_culled() {
    // Upstream 85d36979: before releasing, ingress control drops held
    // announces whose destination gained a path they can no longer update.
    let mut engine = unenforced_engine(make_config(true));
    let mut limited = make_interface(1, constants::MODE_FULL);
    limited.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    limited.ia_freq = constants::IC_BURST_FREQ + 1.0;
    limited.ia_samples = constants::IC_DEQUE_MIN_SAMPLE + 1;
    limited.started = 0.0;
    engine.register_interface(limited);
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let now = 10_000.0;
    let (stale, announce_stale_old) = signed_announce_with(
        0x21,
        "stale",
        blob_emitted_at(9_000),
        constants::CONTEXT_NONE,
    );
    let (_, announce_stale_new) = signed_announce_with(
        0x21,
        "stale",
        blob_emitted_at(9_500),
        constants::CONTEXT_NONE,
    );
    let (fresh, announce_fresh) = signed_announce_with(
        0x22,
        "fresh",
        blob_emitted_at(9_000),
        constants::CONTEXT_NONE,
    );

    for announce in [&announce_stale_old, &announce_fresh] {
        engine.handle_inbound(InboundFrame::new(announce, InterfaceId(1), now), &mut rng);
    }
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 2);

    // A newer announce for the first destination arrives where nothing is
    // held, so the held one can no longer update its path.
    engine.handle_inbound(
        InboundFrame::new(&announce_stale_new, InterfaceId(2), now),
        &mut rng,
    );
    assert!(engine.has_path(&stale));

    // While still bursting nothing is culled.
    engine.tick(now + constants::IC_BURST_PENALTY + 1.0, &mut rng);
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 2);

    // The stale one is culled and the fresh one released; as upstream, it
    // meets the burst, which it ends, and is held again.
    engine.interfaces.get_mut(&InterfaceId(1)).unwrap().ia_freq = 0.0;
    let first_release = now + constants::IC_BURST_PENALTY + 2.0;
    engine.tick(first_release, &mut rng);
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 1);
    assert!(!engine.has_path(&fresh));
    assert_eq!(engine.take_released_traffic().len(), 1);

    engine.tick(
        first_release + constants::IC_HELD_RELEASE_INTERVAL + 1.0,
        &mut rng,
    );
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 0);
    assert!(engine.has_path(&fresh));
    let released = engine.take_released_traffic();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].size, announce_fresh.len());
    assert_eq!(
        engine.paths.table[&stale]
            .primary()
            .unwrap()
            .receiving_interface,
        InterfaceId(2)
    );
}

#[test]
fn announces_that_cannot_update_a_known_path_are_prefiltered() {
    // Upstream 096e6726: for a destination with a path, an announce that
    // could not update it is a received announce without bytes and a
    // filtered announce, dropped before its signature is validated.
    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let now = 10_000.0;
    let (dest, newer) = signed_announce_with(
        0x31,
        "known",
        blob_emitted_at(9_500),
        constants::CONTEXT_NONE,
    );
    let (_, mut older) = signed_announce_with(
        0x31,
        "known",
        blob_emitted_at(9_000),
        constants::CONTEXT_NONE,
    );
    engine.handle_inbound(InboundFrame::new(&newer, InterfaceId(1), now), &mut rng);
    assert!(engine.has_path(&dest));
    engine.take_announce_receipts();
    // Remove the newer announce's retransmission, which would exempt it.
    engine.announces.table.remove(&dest);

    // A corrupted signature is not even looked at.
    let last = older.len() - 1;
    older[last] ^= 0xff;
    let actions = engine.handle_inbound(InboundFrame::new(&older, InterfaceId(1), now), &mut rng);
    assert_eq!(filtered_flags(&mut engine), (true, true));
    assert_eq!(engine.take_announce_receipts(), vec![(InterfaceId(1), 0)]);
    assert!(!actions
        .iter()
        .any(|action| matches!(action, TransportAction::ProtocolViolation { .. })));

    // A path response is exempt, and so is a destination with a waiting
    // path request: both go on to normal processing.
    let (_, response) = signed_announce_with(
        0x31,
        "known",
        blob_emitted_at(9_000),
        constants::CONTEXT_PATH_RESPONSE,
    );
    engine.handle_inbound(InboundFrame::new(&response, InterfaceId(1), now), &mut rng);
    assert!(!filtered_flags(&mut engine).1);
    engine.record_outbound_path_request(dest, now);
    let (_, requested) = signed_announce_with(
        0x31,
        "known",
        blob_emitted_at(8_000),
        constants::CONTEXT_NONE,
    );
    engine.handle_inbound(InboundFrame::new(&requested, InterfaceId(1), now), &mut rng);
    assert!(!filtered_flags(&mut engine).1);
}

#[test]
fn held_frames_are_filtered_and_releases_are_charged_again() {
    // Upstream 29dc449a: `preprocess_inbound` returns false after holding,
    // so the held frame's bytes are filtered, and the release goes through
    // `Transport.inbound` with accounting, so its frame is charged again.
    let mut engine = unenforced_engine(make_config(true));
    let mut inbound = make_interface(1, constants::MODE_FULL);
    inbound.ingress_control = crate::transport::types::IngressControlConfig::enabled();
    inbound.ia_freq = constants::IC_BURST_FREQ + 1.0;
    inbound.ia_samples = constants::IC_DEQUE_MIN_SAMPLE + 1;
    inbound.started = 0.0;
    engine.register_interface(inbound);
    let mut rng = rns_crypto::FixedRng::new(&[0x88; 32]);
    let (accepted, announce_accepted) = signed_announce(0x77, "released");
    let (_, announce_blackholed) = signed_announce(0x78, "blackholed");

    for announce in [&announce_accepted, &announce_blackholed] {
        engine.handle_inbound(
            InboundFrame::new(announce, InterfaceId(1), 10_000.0),
            &mut rng,
        );
        // Held: filtered bytes, but not a filtered announce.
        assert_eq!(filtered_flags(&mut engine), (true, false));
    }
    assert_eq!(engine.held_announce_count(&InterfaceId(1)), 2);
    assert!(engine.take_released_traffic().is_empty());

    // The second one's identity is blackholed while it is held.
    let identity = rns_crypto::identity::Identity::new(&mut rns_crypto::FixedRng::new(&[0x78; 32]));
    engine.blackhole_identity(*identity.hash(), 0.0, None, None);

    engine.interfaces.get_mut(&InterfaceId(1)).unwrap().ia_freq = 0.0;
    let mut now = 10_000.0 + constants::IC_BURST_PENALTY + 1.0;
    let mut released = Vec::new();
    while engine.held_announce_count(&InterfaceId(1)) > 0 {
        engine.tick(now, &mut rng);
        released.extend(engine.take_released_traffic());
        now += constants::IC_HELD_RELEASE_INTERVAL + 1.0;
    }
    assert!(engine.has_path(&accepted));
    released.sort_by_key(|traffic| traffic.filtered);
    assert_eq!(
        released,
        vec![
            ReleasedTraffic {
                interface: InterfaceId(1),
                size: announce_accepted.len(),
                filtered: false,
                filtered_announce: false,
            },
            ReleasedTraffic {
                interface: InterfaceId(1),
                size: announce_blackholed.len(),
                filtered: true,
                filtered_announce: true,
            },
            // As upstream, the blackholed one is filtered before ingress
            // control sees it, so the burst outlasts it; the accepted one
            // ends the burst on its first release and is held again:
            // filtered bytes, but not a filtered announce.
            ReleasedTraffic {
                interface: InterfaceId(1),
                size: announce_accepted.len(),
                filtered: true,
                filtered_announce: false,
            },
        ]
    );
}

fn signalled_link_request(dest_hash: &[u8; 16], header_type: u8, mtu: u32) -> RawPacket {
    let mut payload = vec![0x5A; constants::LINK_ECPUBSIZE];
    payload.extend_from_slice(&crate::link::handshake::build_signalling_bytes(
        mtu,
        crate::link::types::LinkMode::Aes256Cbc,
    ));
    let (transport_type, transport_id) = if header_type == constants::HEADER_2 {
        (constants::TRANSPORT_TRANSPORT, Some(&[0x42; 16]))
    } else {
        (constants::TRANSPORT_BROADCAST, None)
    };
    RawPacket::pack(
        PacketFlags {
            header_type,
            context_flag: constants::FLAG_UNSET,
            transport_type,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_LINKREQUEST,
        },
        0,
        dest_hash,
        transport_id,
        constants::CONTEXT_NONE,
        &payload,
    )
    .unwrap()
}

fn signalled_mtu(raw: &[u8]) -> Option<u32> {
    let data = &RawPacket::unpack(raw).unwrap().data().to_vec();
    (data.len() == constants::LINK_ECPUBSIZE + constants::LINK_MTU_SIZE).then(|| {
        let s = &data[constants::LINK_ECPUBSIZE..];
        (((s[0] as u32) << 16) | ((s[1] as u32) << 8) | s[2] as u32) & constants::LINK_MTU_BYTEMASK
    })
}

/// Upstream Transport.py strips link MTU signalling when forwarding a link
/// request onto an interface that is neither AUTOCONFIGURE_MTU nor
/// FIXED_MTU (a radio, serial line, UDP, I2P), and clamps it on one that is.
#[test]
fn forwarded_link_request_mtu_follows_next_hop_upgradability() {
    for (upgradable, expected) in [(false, None), (true, Some(16_384))] {
        let mut config = make_config(true);
        config.identity_hash = Some([0x42; 16]);
        let mut engine = unenforced_engine(config);
        let mut inbound = make_interface(1, constants::MODE_FULL);
        inbound.mtu = 262_144;
        inbound.mtu_upgradable = true;
        engine.register_interface(inbound);
        let mut outbound = make_interface(2, constants::MODE_FULL);
        outbound.mtu = if upgradable { 16_384 } else { 508 };
        outbound.mtu_upgradable = upgradable;
        engine.register_interface(outbound);
        let dest_hash = [0x99; 16];
        engine.inject_path(
            dest_hash,
            make_path_entry(1000.0, 2, InterfaceId(2), [0x77; 16]),
        );

        let request = signalled_link_request(&dest_hash, constants::HEADER_2, 262_144);
        let actions = engine.handle_inbound(
            InboundFrame::new(&request.raw, InterfaceId(1), 1001.0),
            &mut rns_crypto::FixedRng::new(&[0x11; 32]),
        );
        let sends = issue183_sends_on(&actions, InterfaceId(2));
        assert_eq!(sends.len(), 1, "link request must be forwarded");
        assert_eq!(signalled_mtu(sends[0]), expected, "upgradable={upgradable}");
    }
}

/// Upstream Transport.py clamps the MTU a link request for a local
/// destination signals to the receiving interface's HW_MTU when that
/// interface is MTU-upgradable, and to the default MTU otherwise.
#[test]
fn local_link_request_mtu_is_clamped_to_receiving_interface() {
    for (mtu, upgradable, expected) in [(508, false, 500), (16_384, true, 16_384)] {
        let mut engine = unenforced_engine(make_config(false));
        let mut iface = make_interface(1, constants::MODE_FULL);
        iface.mtu = mtu;
        iface.mtu_upgradable = upgradable;
        engine.register_interface(iface);
        let dest_hash = [0xAB; 16];
        engine.register_destination(dest_hash, constants::DESTINATION_SINGLE);

        let request = signalled_link_request(&dest_hash, constants::HEADER_1, 262_144);
        let actions = engine.handle_inbound(
            InboundFrame::new(&request.raw, InterfaceId(1), 1001.0),
            &mut rns_crypto::FixedRng::new(&[0x12; 32]),
        );
        let raw = actions
            .iter()
            .find_map(|action| match action {
                TransportAction::DeliverLocal { raw, .. } => Some(raw),
                _ => None,
            })
            .expect("link request should be delivered locally");
        assert_eq!(signalled_mtu(raw), Some(expected), "mtu={mtu}");
    }
}

/// Regression: an announce that arrives with PATHFINDER_M - 1 hops carries
/// PATHFINDER_M once counted, which no node decodes (upstream's
/// `Packet.unpack` rejects it and counts a protocol violation on the
/// receiving interface). It still updates the path table, but is neither
/// rebroadcast nor forwarded to local clients, as upstream's `Packet.send`
/// refuses it; its retries are spent as usual.
#[test]
fn announce_reaching_pathfinder_m_hops_is_not_sent_on() {
    let (packet, _) = signed_announce_packet(0x64, None);
    let dest = packet.destination_hash;
    let mut raw = packet.raw.clone();
    raw[1] = constants::PATHFINDER_M - 1;

    let mut engine = unenforced_engine(make_config(true));
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    let mut local_client = make_interface(3, constants::MODE_FULL);
    local_client.is_local_client = true;
    engine.register_interface(local_client);

    let mut rng = rns_crypto::FixedRng::new(&[0x77; 32]);
    let actions = engine.handle_inbound(
        InboundFrame {
            raw: &raw,
            iface: InterfaceId(1),
            now: 1000.0,
            rx: RxMetadata::default(),
        },
        &mut rng,
    );
    assert_eq!(engine.hops_to(&dest), Some(constants::PATHFINDER_M));
    assert!(announce_received(&actions).is_some());
    assert!(!actions
        .iter()
        .any(|a| matches!(a, TransportAction::ForwardToLocalClients { .. })));

    let mut now = 1000.0;
    for _ in 0..=constants::PATHFINDER_R {
        now += constants::PATHFINDER_G + constants::PATHFINDER_RW + 1.0;
        let actions = engine.tick(now, &mut rng);
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                TransportAction::SendOnInterface { .. }
                    | TransportAction::BroadcastOnAllInterfaces { .. }
                    | TransportAction::AnnounceRetransmit { .. }
            )),
            "announce with {} hops was sent: {:?}",
            constants::PATHFINDER_M,
            actions
        );
    }
    now += constants::PATHFINDER_G + constants::PATHFINDER_RW + 1.0;
    engine.tick(now, &mut rng);
    assert_eq!(engine.announce_table_count(), 0);
}

/// A transit node with a path to `TRANSIT_DEST` out of interface 2, and a
/// cap of `cap` reverse entries.
fn transit_engine_with_reverse_cap(cap: usize) -> TransportEngine {
    let mut config = make_config(true);
    config.max_reverse_entries = cap;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.inject_path(
        TRANSIT_DEST,
        make_path_entry(1000.0, 2, InterfaceId(2), [0x29; 16]),
    );
    engine
}

const TRANSIT_DEST: [u8; 16] = [0xB7; 16];

/// A data packet addressed to `TRANSIT_DEST` through this node, distinct
/// for each `n`; returns it with the key of its reverse entry.
fn transit_data_packet(n: u32) -> (RawPacket, [u8; 16]) {
    let packet = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        &TRANSIT_DEST,
        Some(&[0x42; 16]),
        constants::CONTEXT_NONE,
        &n.to_be_bytes(),
    )
    .unwrap();
    let key = packet.get_truncated_hash();
    (packet, key)
}

fn forward_transit_data(engine: &mut TransportEngine, n: u32, now: f64) -> [u8; 16] {
    let (packet, key) = transit_data_packet(n);
    let actions = engine.handle_inbound(
        InboundFrame::new(&packet.raw, InterfaceId(1), now),
        &mut rns_crypto::FixedRng::new(&[0x44; 32]),
    );
    assert!(actions.iter().any(|action| matches!(
        action,
        TransportAction::SendOnInterface { interface, .. } if *interface == InterfaceId(2)
    )));
    key
}

/// Below its cap the reverse table keeps an entry for every forwarded
/// packet, and evicts nothing.
#[test]
fn reverse_table_below_cap_keeps_every_entry() {
    let cap = 256usize;
    let mut engine = transit_engine_with_reverse_cap(cap);
    let keys: Vec<_> = (0..cap as u32)
        .map(|n| forward_transit_data(&mut engine, n, 1000.0 + f64::from(n) * 0.01))
        .collect();
    assert_eq!(engine.reverse_table_count(), cap);
    assert_eq!(engine.reverse_cap_evict_count(), 0);
    assert!(keys
        .iter()
        .all(|key| engine.routes.reverse.contains_key(key)));
}

/// At the cap, entries the periodic cull would remove go first, and only
/// then are live entries evicted.
#[test]
fn reverse_table_cap_culls_expired_entries_before_evicting() {
    let cap = 256usize;
    let mut engine = transit_engine_with_reverse_cap(cap);
    let half = cap as u32 / 2;
    let old: Vec<_> = (0..half)
        .map(|n| forward_transit_data(&mut engine, n, 1000.0))
        .collect();
    let recent: Vec<_> = (half..cap as u32)
        .map(|n| forward_transit_data(&mut engine, n, 1150.0))
        .collect();
    assert_eq!(engine.reverse_table_count(), cap);

    let now = 1000.0 + constants::REVERSE_TIMEOUT + 1.0;
    let newest = forward_transit_data(&mut engine, cap as u32, now);
    assert_eq!(engine.reverse_cap_evict_count(), 0);
    assert!(old
        .iter()
        .all(|key| !engine.routes.reverse.contains_key(key)));
    assert!(recent
        .iter()
        .all(|key| engine.routes.reverse.contains_key(key)));
    assert!(engine.routes.reverse.contains_key(&newest));
    assert_eq!(engine.reverse_table_count(), cap - half as usize + 1);
}

/// A flood of forwarded packets inside the reverse timeout stays within the
/// cap: the oldest entries are evicted, a batch at a time, so most inserts
/// at the cap find room without another pass over the table.
#[test]
fn reverse_table_flood_stays_within_cap() {
    let cap = 256usize;
    let mut engine = transit_engine_with_reverse_cap(cap);
    let count = 4000u32;
    let mut keys = Vec::new();
    let mut eviction_passes = 0usize;
    for n in 0..count {
        let before = engine.reverse_cap_evict_count();
        keys.push(forward_transit_data(
            &mut engine,
            n,
            1000.0 + f64::from(n) * 0.01,
        ));
        if engine.reverse_cap_evict_count() != before {
            eviction_passes += 1;
        }
        assert!(engine.reverse_table_count() <= cap);
    }
    assert_eq!(
        engine.reverse_cap_evict_count(),
        count as usize - engine.reverse_table_count()
    );
    // Oldest out, newest in.
    let kept = engine.reverse_table_count();
    assert!(keys[..keys.len() - kept]
        .iter()
        .all(|key| !engine.routes.reverse.contains_key(key)));
    assert!(keys[keys.len() - kept..]
        .iter()
        .all(|key| engine.routes.reverse.contains_key(key)));
    // Each pass makes room for cap / 32 inserts, so the passes, each one
    // scan of the table, grow with the flood, not with the flood times the
    // table size.
    let batch = cap / 32;
    assert!(eviction_passes <= (count as usize - cap) / batch + 1);
    assert!(eviction_passes >= (count as usize - cap) / batch);
}

/// A transit node with a path to `TRANSIT_DEST` out of interface 2, and a
/// cap of `cap` link entries.
fn transit_engine_with_link_cap(cap: usize) -> TransportEngine {
    let mut config = make_config(true);
    config.max_link_entries = cap;
    let mut engine = unenforced_engine(config);
    engine.register_interface(make_interface(1, constants::MODE_FULL));
    engine.register_interface(make_interface(2, constants::MODE_FULL));
    engine.inject_path(
        TRANSIT_DEST,
        make_path_entry(1000.0, 2, InterfaceId(2), [0x29; 16]),
    );
    engine
}

/// Forward a link request to `TRANSIT_DEST`, distinct for each `n`;
/// returns its link id and the link ids reported closed.
fn forward_transit_link_request(
    engine: &mut TransportEngine,
    n: u32,
    now: f64,
) -> ([u8; 16], Vec<[u8; 16]>) {
    let mut payload = vec![0x5A; constants::LINK_ECPUBSIZE];
    payload[..4].copy_from_slice(&n.to_be_bytes());
    let request = RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_2,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_TRANSPORT,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_LINKREQUEST,
        },
        0,
        &TRANSIT_DEST,
        Some(&[0x42; 16]),
        constants::CONTEXT_NONE,
        &payload,
    )
    .unwrap();
    let actions = engine.handle_inbound(
        InboundFrame::new(&request.raw, InterfaceId(1), now),
        &mut rns_crypto::FixedRng::new(&[0x45; 32]),
    );
    let link_id = actions
        .iter()
        .find_map(|action| match action {
            TransportAction::LinkRequestReceived { link_id, .. } => Some(*link_id),
            _ => None,
        })
        .expect("link request is forwarded");
    let closed = actions
        .iter()
        .filter_map(|action| match action {
            TransportAction::LinkClosed { link_id } => Some(*link_id),
            _ => None,
        })
        .collect();
    (link_id, closed)
}

/// Below its cap the link table keeps an entry for every forwarded link
/// request, and evicts nothing.
#[test]
fn link_table_below_cap_keeps_every_entry() {
    let cap = 256usize;
    let mut engine = transit_engine_with_link_cap(cap);
    let mut ids = Vec::new();
    for n in 0..cap as u32 {
        let (link_id, closed) =
            forward_transit_link_request(&mut engine, n, 1000.0 + f64::from(n) * 0.001);
        assert!(closed.is_empty());
        ids.push(link_id);
    }
    assert_eq!(engine.link_table_count(), cap);
    assert_eq!(engine.link_cap_evict_count(), 0);
    assert!(ids.iter().all(|id| engine.routes.links.contains_key(id)));
}

/// A flood of link requests inside the proof timeout stays within the cap:
/// the oldest entries are evicted and reported closed, a batch at a time,
/// so most inserts at the cap find room without another pass.
#[test]
fn link_table_flood_stays_within_cap() {
    let cap = 256usize;
    let mut engine = transit_engine_with_link_cap(cap);
    let count = 4000u32;
    let mut ids = Vec::new();
    let mut closed_ids = Vec::new();
    let mut eviction_passes = 0usize;
    for n in 0..count {
        let (link_id, closed) =
            forward_transit_link_request(&mut engine, n, 1000.0 + f64::from(n) * 0.001);
        if !closed.is_empty() {
            eviction_passes += 1;
        }
        closed_ids.extend(closed);
        ids.push(link_id);
        assert!(engine.link_table_count() <= cap);
        assert!(engine.routes.links.contains_key(&link_id));
    }
    let kept = engine.link_table_count();
    assert_eq!(engine.link_cap_evict_count(), count as usize - kept);
    // Oldest out and reported closed; newest in.
    let mut evicted = ids[..ids.len() - kept].to_vec();
    evicted.sort();
    closed_ids.sort();
    assert_eq!(closed_ids, evicted);
    assert!(ids[ids.len() - kept..]
        .iter()
        .all(|id| engine.routes.links.contains_key(id)));
    let batch = cap / 32;
    assert!(eviction_passes <= (count as usize - cap) / batch + 1);
    assert!(eviction_passes >= (count as usize - cap) / batch);
}

/// At the cap, entries the cull would remove are evicted first, then links
/// whose proof is pending, oldest first; validated links carrying traffic
/// outlast a flood of link requests.
#[test]
fn link_table_cap_evicts_stale_then_pending_before_validated() {
    let cap = 64usize;
    let mut engine = transit_engine_with_link_cap(cap);
    let now = 2000.0;
    let entry = |validated: bool, timestamp: f64| LinkEntry {
        timestamp,
        next_hop_transport_id: [0x29; 16],
        next_hop_interface: InterfaceId(2),
        remaining_hops: 2,
        received_interface: InterfaceId(1),
        taken_hops: 1,
        destination_hash: TRANSIT_DEST,
        validated,
        proof_timeout: now + 100.0,
        traffic: 0,
    };
    // Entries the cull would remove, though the newest of all: a validated
    // link whose interface is gone, and a link whose proof is overdue.
    let stale = [[0xE0; 16], [0xE1; 16]];
    engine.register_link(
        stale[0],
        LinkEntry {
            next_hop_interface: InterfaceId(9),
            ..entry(true, now)
        },
    );
    engine.register_link(
        stale[1],
        LinkEntry {
            proof_timeout: now - 1.0,
            ..entry(false, now)
        },
    );
    let validated: Vec<[u8; 16]> = (0..40u8).map(|i| [i; 16]).collect();
    for id in &validated {
        engine.register_link(*id, entry(true, 100.0 + now - constants::LINK_TIMEOUT));
    }
    let pending: Vec<[u8; 16]> = (0..22u8).map(|i| [0x80 + i; 16]).collect();
    for (i, id) in pending.iter().enumerate() {
        engine.register_link(*id, entry(false, now - 10.0 + i as f64 * 0.01));
    }
    assert_eq!(engine.link_table_count(), cap);

    let (first, closed) = forward_transit_link_request(&mut engine, 0, now);
    let mut closed_sorted = closed.clone();
    closed_sorted.sort();
    assert_eq!(closed_sorted, stale);
    assert!(engine.routes.links.contains_key(&first));

    let (_, closed) = forward_transit_link_request(&mut engine, 1, now);
    assert!(closed.is_empty());
    let (_, closed) = forward_transit_link_request(&mut engine, 2, now);
    assert_eq!(closed, pending[..2]);

    // A flood of link requests churns pending entries only.
    for n in 3..1000 {
        forward_transit_link_request(&mut engine, n, now + f64::from(n) * 0.001);
        assert!(engine.link_table_count() <= cap);
    }
    assert!(validated
        .iter()
        .all(|id| engine.routes.links.contains_key(id)));
    assert!(pending
        .iter()
        .all(|id| !engine.routes.links.contains_key(id)));
}
