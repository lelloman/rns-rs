use super::*;
use rns_core::stamp::StampCost;
use rns_crypto::identity::Identity;
use rns_crypto::{FixedRng, OsRng};

fn make_rng(seed: u8) -> FixedRng {
    FixedRng::new(&[seed; 128])
}

fn make_dest_keys(rng: &mut dyn Rng) -> (Ed25519PrivateKey, [u8; 32]) {
    let sig_prv = Ed25519PrivateKey::generate(rng);
    let sig_pub_bytes = sig_prv.public_key().public_bytes();
    (sig_prv, sig_pub_bytes)
}

#[test]
fn test_register_link_destination() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = make_rng(0x01);
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let dest_hash = [0xDD; 16];

    mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    assert!(mgr.is_link_destination(&dest_hash));

    mgr.deregister_link_destination(&dest_hash);
    assert!(!mgr.is_link_destination(&dest_hash));
}

#[test]
fn test_create_link() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];

    let sig_pub_bytes = [0xAA; 32]; // dummy sig pub for test
    let (link_id, actions) = mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    assert_ne!(link_id, [0u8; 16]);
    // Should have RegisterLinkDest + SendPacket
    assert_eq!(actions.len(), 2);
    assert!(matches!(
        actions[0],
        LinkManagerAction::RegisterLinkDest { .. }
    ));
    assert!(matches!(actions[1], LinkManagerAction::SendPacket { .. }));

    // Link should be in Pending state
    assert_eq!(mgr.link_state(&link_id), Some(LinkState::Pending));
}

#[test]
fn create_link_with_stamped_keys_emits_stamped_link_request() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dest_hash = [0xDC; 16];
    let sig_pub_bytes = [0xAA; 32];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let (prv, sig_prv, _) =
        crate::stamps::generate_stamped_link_keys(&dest_hash, StampCost::from_whole(4), deadline)
            .unwrap();

    let (_, actions) = mgr.create_link_with_keys(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        Some((prv, sig_prv)),
        &mut rng,
    );
    let raw = actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("link request packet");
    let packet = RawPacket::unpack(&raw).unwrap();
    let value = rns_core::link::handshake::link_request_stamp_value(&dest_hash, packet.data())
        .expect("stamped link request value");
    assert!(value.meets(StampCost::from_whole(4)));
}

#[test]
fn every_outbound_link_request_signals_aes_256_cbc() {
    let dest_hash = [0xDB; 16];
    let sig_pub_bytes = [0xAA; 32];
    let signalled_mode = |mgr: &mut LinkManager, keys| {
        let (link_id, actions) = mgr.create_link_with_keys(
            &dest_hash,
            &sig_pub_bytes,
            1,
            constants::MTU as u32,
            keys,
            &mut OsRng,
        );
        let raw = extract_any_send_packet(&actions);
        let packet = RawPacket::unpack(&raw).unwrap();
        let (_, _, signalled_mtu, mode) =
            rns_core::link::handshake::parse_linkrequest_data(packet.data()).unwrap();
        assert_eq!(mgr.links.get(&link_id).unwrap().engine.mode(), mode);
        (signalled_mtu.is_some(), mode)
    };

    let mut mgr = LinkManager::unenforced();
    assert_eq!(signalled_mode(&mut mgr, None), (true, LinkMode::Aes256Cbc));
    let mut stamped = OsRng;
    let keys = (
        X25519PrivateKey::generate(&mut stamped),
        Ed25519PrivateKey::generate(&mut stamped),
    );
    assert_eq!(
        signalled_mode(&mut mgr, Some(keys)),
        (true, LinkMode::Aes256Cbc)
    );
    // Without MTU signalling the request carries no mode, which both sides
    // read as upstream's MODE_DEFAULT, AES-256-CBC.
    mgr.set_link_mtu_discovery(false);
    assert_eq!(signalled_mode(&mut mgr, None), (false, LinkMode::Aes256Cbc));
}

#[test]
fn an_aes_128_link_request_is_dropped_without_a_proof() {
    let mut manager = LinkManager::unenforced();
    let mut rng = make_rng(0x1A);
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let destination = [0x1A; 16];
    manager.register_link_destination(
        destination,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let request_for = |mode| {
        let data = rns_core::link::handshake::build_linkrequest_data(
            &X25519PrivateKey::generate(&mut OsRng)
                .public_key()
                .public_bytes(),
            &Ed25519PrivateKey::generate(&mut OsRng)
                .public_key()
                .public_bytes(),
            Some(constants::MTU as u32),
            mode,
        );
        RawPacket::pack(
            rns_core::packet::PacketFlags {
                header_type: constants::HEADER_1,
                context_flag: constants::FLAG_UNSET,
                transport_type: constants::TRANSPORT_BROADCAST,
                destination_type: constants::DESTINATION_SINGLE,
                packet_type: constants::PACKET_TYPE_LINKREQUEST,
            },
            0,
            &destination,
            None,
            constants::CONTEXT_NONE,
            &data,
        )
        .unwrap()
    };
    let interface = rns_core::transport::types::InterfaceId(7);

    // Upstream's validate_request drops it in prove(): no proof, no link,
    // and it is not a malformed request.
    let packet = request_for(LinkMode::Aes128Cbc);
    let actions = manager.handle_local_delivery(
        destination,
        &packet.raw,
        packet.packet_hash,
        interface,
        &mut rng,
    );
    assert!(actions.is_empty(), "{actions:?}");
    assert_eq!(manager.link_count(), 0);

    // The same request in AES-256-CBC is proved.
    let packet = request_for(LinkMode::Aes256Cbc);
    let actions = manager.handle_local_delivery(
        destination,
        &packet.raw,
        packet.packet_hash,
        interface,
        &mut rng,
    );
    assert!(actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::SendPacket { .. })));
    assert_eq!(manager.link_count(), 1);
}

/// A request signalling a reserved mode (2 to 7) is refused as upstream's
/// `validate_request` refuses it, in `Link.handshake()`: no proof, no link,
/// and, as for any request it refuses, no protocol violation.
#[test]
fn a_reserved_link_mode_request_is_dropped_without_a_proof() {
    let mut manager = LinkManager::unenforced();
    let mut rng = make_rng(0x1B);
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let destination = [0x1B; 16];
    manager.register_link_destination(
        destination,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let interface = rns_core::transport::types::InterfaceId(7);
    for mode in 2u8..=7 {
        let mut data = rns_core::link::handshake::build_linkrequest_data(
            &X25519PrivateKey::generate(&mut OsRng)
                .public_key()
                .public_bytes(),
            &Ed25519PrivateKey::generate(&mut OsRng)
                .public_key()
                .public_bytes(),
            Some(constants::MTU as u32),
            LinkMode::Aes256Cbc,
        );
        data[constants::LINK_ECPUBSIZE] =
            (data[constants::LINK_ECPUBSIZE] & !constants::LINK_MODE_BYTEMASK) | (mode << 5);
        let packet = RawPacket::pack(
            rns_core::packet::PacketFlags {
                header_type: constants::HEADER_1,
                context_flag: constants::FLAG_UNSET,
                transport_type: constants::TRANSPORT_BROADCAST,
                destination_type: constants::DESTINATION_SINGLE,
                packet_type: constants::PACKET_TYPE_LINKREQUEST,
            },
            0,
            &destination,
            None,
            constants::CONTEXT_NONE,
            &data,
        )
        .unwrap();
        let actions = manager.handle_local_delivery(
            destination,
            &packet.raw,
            packet.packet_hash,
            interface,
            &mut rng,
        );
        assert!(actions.is_empty(), "mode {mode}: {actions:?}");
        assert_eq!(manager.link_count(), 0);
    }
}

#[test]
fn malformed_linkrequest_reports_protocol_violation() {
    let mut manager = LinkManager::unenforced();
    let mut rng = make_rng(0x19);
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let destination = [0x19; 16];
    manager.register_link_destination(
        destination,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let packet = RawPacket::pack(
        rns_core::packet::PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_SINGLE,
            packet_type: constants::PACKET_TYPE_LINKREQUEST,
        },
        0,
        &destination,
        None,
        constants::CONTEXT_NONE,
        &[0x20; 65],
    )
    .unwrap();
    let interface = rns_core::transport::types::InterfaceId(7);
    let actions = manager.handle_local_delivery(
        destination,
        &packet.raw,
        packet.packet_hash,
        interface,
        &mut rng,
    );
    assert!(matches!(
        actions.as_slice(),
        [LinkManagerAction::ProtocolViolation { receiving_interface }] if *receiving_interface == interface
    ));
}

#[test]
fn link_mtu_discovery_can_be_disabled_without_changing_public_create_api() {
    let mut mgr = LinkManager::unenforced();
    mgr.set_link_mtu_discovery(false);
    let mut rng = make_rng(0x18);
    let dest_hash = [0x18; 16];
    let (link_id, actions) = mgr.create_link(&dest_hash, &[0x28; 32], 1, 1200, &mut rng);
    let raw = extract_any_send_packet(&actions);
    let packet = RawPacket::unpack(&raw).unwrap();
    let (_, _, signalled_mtu, _) =
        rns_core::link::handshake::parse_linkrequest_data(packet.data()).unwrap();

    assert_eq!(signalled_mtu, None);
    assert_eq!(
        mgr.links.get(&link_id).unwrap().engine.mtu(),
        constants::MTU as u32
    );
}

#[test]
fn test_full_handshake_via_manager() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];

    // Setup responder
    let mut responder_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    responder_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );

    // Setup initiator
    let mut initiator_mgr = LinkManager::unenforced();

    // Step 1: Initiator creates link (needs dest signing pub key for LRPROOF verification)
    let (link_id, init_actions) = initiator_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    assert_eq!(init_actions.len(), 2);

    // Extract the LINKREQUEST packet raw bytes
    let linkrequest_raw = match &init_actions[1] {
        LinkManagerAction::SendPacket { raw, .. } => raw.to_vec(),
        _ => panic!("Expected SendPacket"),
    };

    // Parse to get packet_hash and dest_hash
    let lr_packet = RawPacket::unpack(&linkrequest_raw).unwrap();

    // Step 2: Responder handles LINKREQUEST
    let resp_actions = responder_mgr.handle_local_delivery(
        lr_packet.destination_hash,
        &linkrequest_raw,
        lr_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    // Should have RegisterLinkDest + SendPacket(LRPROOF)
    assert!(resp_actions.len() >= 2);
    assert!(matches!(
        resp_actions[0],
        LinkManagerAction::RegisterLinkDest { .. }
    ));

    // Extract LRPROOF packet
    let lrproof_raw = match &resp_actions[1] {
        LinkManagerAction::SendPacket { raw, .. } => raw.to_vec(),
        _ => panic!("Expected SendPacket for LRPROOF"),
    };

    // Step 3: Initiator handles LRPROOF
    let lrproof_packet = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = initiator_mgr.handle_local_delivery(
        lrproof_packet.destination_hash,
        &lrproof_raw,
        lrproof_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Should have LinkEstablished + SendPacket(LRRTT)
    let has_established = init_actions2
        .iter()
        .any(|a| matches!(a, LinkManagerAction::LinkEstablished { .. }));
    assert!(has_established, "Initiator should emit LinkEstablished");

    // Extract LRRTT
    let lrrtt_raw = init_actions2
        .iter()
        .find_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("Should have LRRTT SendPacket");

    // Step 4: Responder handles LRRTT
    let lrrtt_packet = RawPacket::unpack(&lrrtt_raw).unwrap();
    let resp_link_id = lrrtt_packet.destination_hash;
    let resp_actions2 = responder_mgr.handle_local_delivery(
        resp_link_id,
        &lrrtt_raw,
        lrrtt_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let has_established = resp_actions2
        .iter()
        .any(|a| matches!(a, LinkManagerAction::LinkEstablished { .. }));
    assert!(has_established, "Responder should emit LinkEstablished");

    // Both sides should be Active
    assert_eq!(initiator_mgr.link_state(&link_id), Some(LinkState::Active));
    assert_eq!(responder_mgr.link_state(&link_id), Some(LinkState::Active));

    // Both should have RTT
    assert!(initiator_mgr.link_rtt(&link_id).is_some());
    assert!(responder_mgr.link_rtt(&link_id).is_some());

    // Both count the LINKREQUEST and LRPROOF towards the establishment
    // cost, as upstream does; the LRRTT is not part of it.
    let cost = linkrequest_raw.len() + lrproof_raw.len();
    for mgr in [&initiator_mgr, &responder_mgr] {
        assert_eq!(mgr.links[&link_id].engine.establishment_cost(), cost);
    }
}

#[test]
fn test_encrypted_data_exchange() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let mut init_mgr = LinkManager::unenforced();

    // Handshake
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    let lrrtt_pkt = RawPacket::unpack(&lrrtt_raw).unwrap();
    resp_mgr.handle_local_delivery(
        lrrtt_pkt.destination_hash,
        &lrrtt_raw,
        lrrtt_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Send data from initiator to responder
    let actions =
        init_mgr.send_on_link(&link_id, b"hello link!", constants::CONTEXT_NONE, &mut rng);
    assert_eq!(actions.len(), 1);
    assert!(matches!(actions[0], LinkManagerAction::SendPacket { .. }));
}

#[test]
fn test_request_response() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );

    // Register a request handler
    resp_mgr.register_request_handler("/status", None, |_link_id, _path, _data, _remote| {
        Some(b"OK".to_vec())
    });

    let mut init_mgr = LinkManager::unenforced();

    // Complete handshake
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    let lrrtt_pkt = RawPacket::unpack(&lrrtt_raw).unwrap();
    resp_mgr.handle_local_delivery(
        lrrtt_pkt.destination_hash,
        &lrrtt_raw,
        lrrtt_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Send request from initiator
    let req_actions = init_mgr.send_request(&link_id, "/status", b"query", &mut rng);
    assert_eq!(req_actions.len(), 1);

    // Deliver request to responder
    let req_raw = extract_send_packet_from(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Should have a response SendPacket
    let has_response = resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
    assert!(has_response, "Handler should produce a response packet");
}

/// Links to a destination registered without requests are established,
/// and requests on them go unanswered, even for paths other destinations
/// answer, as upstream's Destination without request handlers.
#[test]
fn requests_on_a_destination_without_requests_go_unanswered() {
    let mut rng = OsRng;
    let dest_hash = [0xDE; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination_without_requests(dest_hash, sig_prv, sig_pub_bytes);
    resp_mgr.register_request_handler("/status", None, |_link_id, _path, _data, _remote| {
        Some(b"OK".to_vec())
    });
    resp_mgr.register_management_path(crate::management::path_path_hash());

    let mut init_mgr = LinkManager::unenforced();
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let deliver = |mgr: &mut LinkManager, raw: &[u8], rng: &mut OsRng| {
        let packet = RawPacket::unpack(raw).unwrap();
        mgr.handle_local_delivery(
            packet.destination_hash,
            raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            rng,
        )
    };
    let resp_actions = deliver(&mut resp_mgr, &extract_send_packet(&init_actions), &mut rng);
    let init_actions = deliver(
        &mut init_mgr,
        &extract_send_packet_at(&resp_actions, 1),
        &mut rng,
    );
    deliver(
        &mut resp_mgr,
        &extract_any_send_packet(&init_actions),
        &mut rng,
    );
    assert_eq!(
        resp_mgr.link_state(&link_id),
        Some(rns_core::link::LinkState::Active)
    );

    for path in ["/status", "/path"] {
        let req_actions = init_mgr.send_request(&link_id, path, b"query", &mut rng);
        let resp_actions = deliver(
            &mut resp_mgr,
            &extract_send_packet_from(&req_actions),
            &mut rng,
        );
        assert!(
            !resp_actions.iter().any(|a| matches!(
                a,
                LinkManagerAction::SendPacket { .. } | LinkManagerAction::ManagementRequest { .. }
            )),
            "{path} was answered"
        );
    }
}

#[test]
fn packet_request_at_exact_size_limit_is_dispatched() {
    use std::sync::{Arc, Mutex};

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let observed = Arc::new(Mutex::new(false));
    resp_mgr.register_request_handler("/bounded", None, {
        let observed = Arc::clone(&observed);
        move |_link_id, _path, _data, _remote| {
            *observed.lock().unwrap() = true;
            None
        }
    });

    let request_actions = init_mgr.send_request(&link_id, "/bounded", b"\xc0", &mut rng);
    let raw = extract_any_send_packet(&request_actions);
    let packet = RawPacket::unpack(&raw).unwrap();
    let packed_size = resp_mgr.links[&link_id]
        .engine
        .decrypt(packet.data())
        .unwrap()
        .len();
    resp_mgr.links.get_mut(&link_id).unwrap().max_request_size = Some(packed_size);

    resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(*observed.lock().unwrap());
}

#[test]
fn packet_request_one_byte_over_size_limit_is_ignored_before_dispatch() {
    use std::sync::{Arc, Mutex};

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let observed = Arc::new(Mutex::new(false));
    resp_mgr.register_request_handler("/bounded", None, {
        let observed = Arc::clone(&observed);
        move |_link_id, _path, _data, _remote| {
            *observed.lock().unwrap() = true;
            None
        }
    });

    let request_actions = init_mgr.send_request(&link_id, "/bounded", b"\xc0", &mut rng);
    let raw = extract_any_send_packet(&request_actions);
    let packet = RawPacket::unpack(&raw).unwrap();
    let packed_size = resp_mgr.links[&link_id]
        .engine
        .decrypt(packet.data())
        .unwrap()
        .len();
    resp_mgr.links.get_mut(&link_id).unwrap().max_request_size = Some(packed_size - 1);

    let actions = resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(actions.is_empty());
    assert!(!*observed.lock().unwrap());
}

#[test]
fn test_send_request_wraps_invalid_msgpack_data_as_bin() {
    use std::sync::{Arc, Mutex};

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let invalid = vec![0xC1];
    let expected = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(invalid.clone()));
    let captured = Arc::new(Mutex::new(None::<Vec<u8>>));
    let captured_for_handler = Arc::clone(&captured);

    resp_mgr.register_request_handler("/bin", None, move |_link_id, _path, data, _remote| {
        *captured_for_handler.lock().unwrap() = Some(data.to_vec());
        Some(rns_core::msgpack::pack(&rns_core::msgpack::Value::Bool(
            true,
        )))
    });

    let req_actions = init_mgr.send_request(&link_id, "/bin", &invalid, &mut rng);
    let req_raw = extract_send_packet_from(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(
        resp_actions
            .iter()
            .any(|a| matches!(a, LinkManagerAction::SendPacket { .. })),
        "handler should still produce a response"
    );
    assert_eq!(*captured.lock().unwrap(), Some(expected));
}

#[test]
fn test_invalid_response_bytes_are_returned_as_msgpack_bin() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let invalid_response = vec![0xC1];
    let expected =
        rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(invalid_response.clone()));

    resp_mgr.register_request_handler("/invalid-response", None, {
        let invalid_response = invalid_response.clone();
        move |_link_id, _path, _data, _remote| Some(invalid_response.clone())
    });

    let req_actions = init_mgr.send_request(&link_id, "/invalid-response", b"\xc0", &mut rng);
    let req_raw = extract_send_packet_from(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let resp_raw = extract_any_send_packet(&resp_actions);
    let resp_pkt = RawPacket::unpack(&resp_raw).unwrap();
    let init_actions = init_mgr.handle_local_delivery(
        resp_pkt.destination_hash,
        &resp_raw,
        resp_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let response_data = init_actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::ResponseReceived { data, .. } => Some(data.clone()),
            _ => None,
        })
        .expect("initiator should receive a response");
    assert_eq!(response_data, expected);
}

#[test]
fn packet_response_at_exact_size_limit_is_accepted() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let payload = vec![0xA5; 64];
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload.clone()));
    resp_mgr.register_request_handler("/bounded-response", None, {
        let response_value = response_value.clone();
        move |_, _, _, _| Some(response_value.clone())
    });

    let request_actions = init_mgr.send_request_with_max_response_size(
        &link_id,
        "/bounded-response",
        b"\xc0",
        Some(payload.len()),
        &mut rng,
    );
    let request_raw = extract_any_send_packet(&request_actions);
    let request = RawPacket::unpack(&request_raw).unwrap();
    let response_actions = resp_mgr.handle_local_delivery(
        request.destination_hash,
        &request_raw,
        request.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let response_raw = extract_any_send_packet(&response_actions);
    let response = RawPacket::unpack(&response_raw).unwrap();
    let actions = init_mgr.handle_local_delivery(
        response.destination_hash,
        &response_raw,
        response.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::ResponseReceived { data, .. } if data == &response_value
    )));
    assert!(!actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::RequestFailed { .. })));
}

#[test]
fn packet_response_one_byte_over_size_limit_fails_request() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let payload = vec![0xA5; 64];
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload.clone()));
    resp_mgr.register_request_handler("/bounded-response", None, {
        let response_value = response_value.clone();
        move |_, _, _, _| Some(response_value.clone())
    });

    let request_actions = init_mgr.send_request_with_max_response_size(
        &link_id,
        "/bounded-response",
        b"\xc0",
        Some(payload.len() - 1),
        &mut rng,
    );
    let request_raw = extract_any_send_packet(&request_actions);
    let request = RawPacket::unpack(&request_raw).unwrap();
    let request_id = request.get_truncated_hash();
    let response_actions = resp_mgr.handle_local_delivery(
        request.destination_hash,
        &request_raw,
        request.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let response_raw = extract_any_send_packet(&response_actions);
    let response = RawPacket::unpack(&response_raw).unwrap();
    let actions = init_mgr.handle_local_delivery(
        response.destination_hash,
        &response_raw,
        response.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::RequestFailed {
            request_id: failed_id,
            reason: RequestFailure::ResponseTooLarge { size: 64, maximum: 63 },
            ..
        } if failed_id == &request_id
    )));
    assert!(!actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::ResponseReceived { .. })));
    assert!(!init_mgr.links[&link_id]
        .pending_requests
        .contains_key(&request_id));
    assert!(init_mgr
        .handle_local_delivery(
            response.destination_hash,
            &response_raw,
            response.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        )
        .is_empty());
}

#[test]
fn test_request_acl_deny_unidentified() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );

    // Register handler with ACL (only allow specific identity)
    resp_mgr.register_request_handler(
        "/restricted",
        Some(vec![[0xAA; 16]]),
        |_link_id, _path, _data, _remote| Some(b"secret".to_vec()),
    );

    let mut init_mgr = LinkManager::unenforced();

    // Complete handshake (without identification)
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    let lrrtt_pkt = RawPacket::unpack(&lrrtt_raw).unwrap();
    resp_mgr.handle_local_delivery(
        lrrtt_pkt.destination_hash,
        &lrrtt_raw,
        lrrtt_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Send request without identifying first
    let req_actions = init_mgr.send_request(&link_id, "/restricted", b"query", &mut rng);
    let req_raw = extract_send_packet_from(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Should be denied — no response packet
    let has_response = resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
    assert!(!has_response, "Unidentified peer should be denied");
}

#[test]
fn test_teardown_link() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut mgr = LinkManager::unenforced();

    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&dest_hash, &dummy_sig, 1, constants::MTU as u32, &mut rng);
    assert_eq!(mgr.link_count(), 1);

    let actions = mgr.teardown_link(&link_id);
    let has_close = actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::LinkClosed { .. }));
    assert!(has_close);
    assert!(!actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. })));
    assert!(mgr.teardown_link(&link_id).is_empty());

    // After tick, closed links should be cleaned up
    let tick_actions = mgr.tick(&mut rng);
    let has_deregister = tick_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::DeregisterLinkDest { .. }));
    assert!(has_deregister);
    assert_eq!(mgr.link_count(), 0);
    assert_eq!(mgr.active_link_count(), 0);
}

#[test]
fn tick_removes_every_closed_pending_link() {
    let mut rng = OsRng;
    let mut mgr = LinkManager::unenforced();
    let dummy_sig = [0xAA; 32];
    let mut link_ids = Vec::new();

    for suffix in 0..4 {
        let mut dest_hash = [0xDD; 16];
        dest_hash[15] = suffix;
        let (link_id, _) =
            mgr.create_link(&dest_hash, &dummy_sig, 1, constants::MTU as u32, &mut rng);
        link_ids.push(link_id);
    }
    assert_eq!(mgr.link_count(), link_ids.len());
    for link_id in &link_ids {
        assert!(mgr.is_link_destination(link_id));
    }

    for link_id in &link_ids {
        mgr.teardown_link(link_id);
    }
    let actions = mgr.tick(&mut rng);
    let deregistered: Vec<LinkId> = actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::DeregisterLinkDest { link_id } => Some(*link_id),
            _ => None,
        })
        .collect();

    assert_eq!(mgr.link_count(), 0);
    assert_eq!(deregistered.len(), link_ids.len());
    for link_id in link_ids {
        assert!(deregistered.contains(&link_id));
        assert!(!mgr.is_link_destination(&link_id));
    }
}

#[test]
fn active_teardown_sends_linkclose_and_remote_closed_teardown_is_noop() {
    let (mut initiator, mut responder, link_id) = setup_active_link();
    let actions = initiator.teardown_link(&link_id);
    let close_packet = actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
                .ok()
                .filter(|packet| packet.context == constants::CONTEXT_LINKCLOSE),
            _ => None,
        })
        .expect("active teardown must emit LINKCLOSE");
    assert!(close_packet.raw.len() > constants::HEADER_MINSIZE);
    let plaintext = responder
        .links
        .get(&link_id)
        .unwrap()
        .engine
        .decrypt(close_packet.data())
        .expect("LINKCLOSE payload must authenticate");
    assert_eq!(plaintext, link_id);
    assert!(initiator.teardown_link(&link_id).is_empty());

    responder
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .handle_teardown();
    assert!(responder.teardown_link(&link_id).is_empty());
}

fn linkclose_packets(actions: &[LinkManagerAction]) -> Vec<RawPacket> {
    actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
                .ok()
                .filter(|packet| packet.context == constants::CONTEXT_LINKCLOSE),
            _ => None,
        })
        .collect()
}

fn closed_reason(actions: &[LinkManagerAction], link_id: &LinkId) -> Option<TeardownReason> {
    actions.iter().find_map(|action| match action {
        LinkManagerAction::LinkClosed {
            link_id: id,
            reason,
        } if id == link_id => *reason,
        _ => None,
    })
}

/// Deliver a LINKCLOSE packet to `peer` and return the reason it closed with.
fn deliver_linkclose(peer: &mut LinkManager, packet: &RawPacket) -> Option<TeardownReason> {
    let actions = peer.handle_local_delivery(
        packet.destination_hash,
        &packet.raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert_eq!(
        peer.link_state(&packet.destination_hash),
        Some(LinkState::Closed)
    );
    closed_reason(&actions, &packet.destination_hash)
}

/// Python's watchdog closes a stale link with `__teardown_packet()` before
/// setting CLOSED/TIMEOUT, and it does so for both roles.
fn assert_stale_timeout_sends_linkclose(close_from_initiator: bool) {
    let (initiator, responder, link_id) = setup_active_link();
    let (mut closer, mut peer) = if close_from_initiator {
        (initiator, responder)
    } else {
        (responder, initiator)
    };
    let mut rng = OsRng;
    let stale_at = time::now() + 100_000.0;

    let actions = closer.tick_at(stale_at, &mut rng);
    assert_eq!(closer.link_state(&link_id), Some(LinkState::Stale));
    assert!(linkclose_packets(&actions).is_empty());
    assert_eq!(closed_reason(&actions, &link_id), None);

    let actions = closer.tick_at(stale_at + 1_000.0, &mut rng);
    assert_eq!(
        closed_reason(&actions, &link_id),
        Some(TeardownReason::Timeout)
    );
    let close_packets = linkclose_packets(&actions);
    assert_eq!(close_packets.len(), 1, "stale timeout must emit LINKCLOSE");
    assert_eq!(close_packets[0].destination_hash, link_id);

    let expected_peer_reason = if close_from_initiator {
        TeardownReason::InitiatorClosed
    } else {
        TeardownReason::DestinationClosed
    };
    assert_eq!(
        deliver_linkclose(&mut peer, &close_packets[0]),
        Some(expected_peer_reason)
    );
}

#[test]
fn initiator_stale_timeout_sends_linkclose_that_closes_the_peer() {
    assert_stale_timeout_sends_linkclose(true);
}

#[test]
fn responder_stale_timeout_sends_linkclose_that_closes_the_peer() {
    assert_stale_timeout_sends_linkclose(false);
}

#[test]
fn establishment_timeout_closes_without_linkclose() {
    let mut rng = OsRng;
    let mut mgr = LinkManager::unenforced();
    let (link_id, _) =
        mgr.create_link(&[0xDD; 16], &[0xAA; 32], 1, constants::MTU as u32, &mut rng);

    let actions = mgr.tick_at(time::now() + 100_000.0, &mut rng);
    assert_eq!(
        closed_reason(&actions, &link_id),
        Some(TeardownReason::Timeout)
    );
    assert!(linkclose_packets(&actions).is_empty());
}

fn failed_pending_links(actions: &[LinkManagerAction]) -> Vec<[u8; 16]> {
    actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::PendingLinkFailed { dest_hash } => Some(*dest_hash),
            _ => None,
        })
        .collect()
}

#[test]
fn initiated_link_that_never_activates_is_reported_once_on_removal() {
    // Transport.py 842-865: a closed link in `pending_links`.
    let mut rng = OsRng;
    let mut mgr = LinkManager::unenforced();
    let dest_hash = [0xDE; 16];
    mgr.create_link(&dest_hash, &[0xAA; 32], 1, constants::MTU as u32, &mut rng);

    let at = time::now() + 100_000.0;
    let actions = mgr.tick_at(at, &mut rng);
    assert_eq!(failed_pending_links(&actions), vec![dest_hash]);
    assert_eq!(mgr.link_count(), 0);
    assert!(failed_pending_links(&mgr.tick_at(at + 1.0, &mut rng)).is_empty());
}

#[test]
fn closing_an_established_link_is_not_a_failed_pending_link() {
    let (mut initiator, mut responder, link_id) = setup_active_link();
    let mut rng = OsRng;
    let at = time::now() + 100_000.0;
    initiator.teardown_link(&link_id);
    assert!(failed_pending_links(&initiator.tick_at(at, &mut rng)).is_empty());
    // The responder never initiated the link.
    responder.teardown_link(&link_id);
    assert!(failed_pending_links(&responder.tick_at(at, &mut rng)).is_empty());
}

/// Python `LinkChannelOutlet.timed_out` calls `Link.teardown()`, which sends
/// LINKCLOSE and closes the local link.
#[test]
fn channel_retry_exhaustion_tears_down_link_with_linkclose() {
    let (mut initiator, mut responder, link_id) = setup_active_link();
    let actions = initiator.process_channel_actions(
        &link_id,
        vec![rns_core::channel::ChannelAction::TeardownLink],
        &mut OsRng,
    );

    assert_eq!(initiator.link_state(&link_id), Some(LinkState::Closed));
    assert_eq!(
        closed_reason(&actions, &link_id),
        Some(TeardownReason::InitiatorClosed)
    );
    let close_packets = linkclose_packets(&actions);
    assert_eq!(close_packets.len(), 1);
    assert_eq!(
        deliver_linkclose(&mut responder, &close_packets[0]),
        Some(TeardownReason::InitiatorClosed)
    );
}

/// Python `Resource.cancel` on a CORRUPT resource calls `Link.teardown()`.
#[test]
fn corrupt_resource_teardown_sends_linkclose() {
    let (mut initiator, mut responder, link_id) = setup_active_link();
    let actions = responder.process_resource_actions(
        &link_id,
        vec![ResourceAction::TeardownLink],
        &mut OsRng,
    );

    assert_eq!(responder.link_state(&link_id), Some(LinkState::Closed));
    assert_eq!(
        closed_reason(&actions, &link_id),
        Some(TeardownReason::DestinationClosed)
    );
    let close_packets = linkclose_packets(&actions);
    assert_eq!(close_packets.len(), 1);
    assert_eq!(
        deliver_linkclose(&mut initiator, &close_packets[0]),
        Some(TeardownReason::DestinationClosed)
    );
}

#[test]
fn forged_or_empty_linkclose_does_not_close_an_active_link() {
    let (_initiator, mut responder, link_id) = setup_active_link();
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let mut rng = OsRng;

    for forged_payload in [Vec::new(), vec![0x55; 48]] {
        let packet = RawPacket::pack(
            flags,
            0,
            &link_id,
            None,
            constants::CONTEXT_LINKCLOSE,
            &forged_payload,
        )
        .unwrap();
        let actions = responder.handle_local_delivery(
            link_id,
            &packet.raw,
            [0u8; 32],
            rns_core::transport::types::InterfaceId(1),
            &mut rng,
        );

        assert_eq!(responder.link_state(&link_id), Some(LinkState::Active));
        assert!(!actions
            .iter()
            .any(|action| matches!(action, LinkManagerAction::LinkClosed { .. })));
    }
}

#[test]
fn test_identify_on_link() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let mut init_mgr = LinkManager::unenforced();

    // Complete handshake
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    let lrrtt_pkt = RawPacket::unpack(&lrrtt_raw).unwrap();
    resp_mgr.handle_local_delivery(
        lrrtt_pkt.destination_hash,
        &lrrtt_raw,
        lrrtt_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // Identify initiator to responder
    let identity = Identity::new(&mut rng);
    let id_actions = init_mgr.identify(&link_id, &identity, &mut rng);
    assert_eq!(id_actions.len(), 1);

    // Deliver identify to responder
    let id_raw = extract_send_packet_from(&id_actions);
    let id_pkt = RawPacket::unpack(&id_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        id_pkt.destination_hash,
        &id_raw,
        id_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let has_identified = resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::RemoteIdentified { .. }));
    assert!(has_identified, "Responder should emit RemoteIdentified");
}

#[test]
fn test_path_hash_computation() {
    let h1 = compute_path_hash("/status");
    let h2 = compute_path_hash("/path");
    assert_ne!(h1, h2);

    // Deterministic
    assert_eq!(h1, compute_path_hash("/status"));
}

#[test]
fn test_link_count() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;

    assert_eq!(mgr.link_count(), 0);

    let dummy_sig = [0xAA; 32];
    mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);
    assert_eq!(mgr.link_count(), 1);
    assert_eq!(mgr.active_link_count(), 0);

    mgr.create_link(&[0x22; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);
    assert_eq!(mgr.link_count(), 2);
    assert_eq!(mgr.active_link_count(), 0);

    let (active, _, _) = setup_active_link();
    assert_eq!(active.link_count(), 1);
    assert_eq!(active.active_link_count(), 1);
}

// --- Test helpers ---

fn extract_send_packet(actions: &[LinkManagerAction]) -> Vec<u8> {
    extract_send_packet_at(actions, actions.len() - 1)
}

fn extract_send_packet_at(actions: &[LinkManagerAction], idx: usize) -> Vec<u8> {
    match &actions[idx] {
        LinkManagerAction::SendPacket { raw, .. } => raw.to_vec(),
        other => panic!("Expected SendPacket at index {}, got {:?}", idx, other),
    }
}

pub(super) fn extract_any_send_packet(actions: &[LinkManagerAction]) -> Vec<u8> {
    actions
        .iter()
        .find_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("Expected at least one SendPacket action")
}

fn extract_send_packet_from(actions: &[LinkManagerAction]) -> Vec<u8> {
    extract_any_send_packet(actions)
}

/// Set up two linked managers with an active link.
/// Returns (initiator_mgr, responder_mgr, link_id).
pub(super) fn setup_active_link() -> (LinkManager, LinkManager, LinkId) {
    setup_active_link_with_max_request_size(None)
}

/// An active link whose initiator signalled `mtu`.
fn setup_active_link_with_mtu(mtu: u32) -> (LinkManager, LinkManager, LinkId) {
    let (init_mgr, resp_mgr, link_id, lrrtt_raw) = setup_link_awaiting_rtt_with_mtu(None, mtu);
    activate_link(init_mgr, resp_mgr, link_id, lrrtt_raw)
}

fn setup_link_awaiting_rtt(
    max_request_size: Option<usize>,
) -> (LinkManager, LinkManager, LinkId, Vec<u8>) {
    setup_link_awaiting_rtt_with_mtu(max_request_size, constants::MTU as u32)
}

fn setup_link_awaiting_rtt_with_mtu(
    max_request_size: Option<usize>,
    mtu: u32,
) -> (LinkManager, LinkManager, LinkId, Vec<u8>) {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    assert!(resp_mgr.set_link_destination_max_request_size(&dest_hash, max_request_size));
    let mut init_mgr = LinkManager::unenforced();

    let (link_id, init_actions) =
        init_mgr.create_link(&dest_hash, &sig_pub_bytes, 1, mtu, &mut rng);
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    (init_mgr, resp_mgr, link_id, lrrtt_raw)
}

fn setup_active_link_with_max_request_size(
    max_request_size: Option<usize>,
) -> (LinkManager, LinkManager, LinkId) {
    let (init_mgr, resp_mgr, link_id, lrrtt_raw) = setup_link_awaiting_rtt(max_request_size);
    activate_link(init_mgr, resp_mgr, link_id, lrrtt_raw)
}

fn activate_link(
    init_mgr: LinkManager,
    mut resp_mgr: LinkManager,
    link_id: LinkId,
    lrrtt_raw: Vec<u8>,
) -> (LinkManager, LinkManager, LinkId) {
    let mut rng = OsRng;
    let lrrtt_pkt = RawPacket::unpack(&lrrtt_raw).unwrap();
    resp_mgr.handle_local_delivery(
        lrrtt_pkt.destination_hash,
        &lrrtt_raw,
        lrrtt_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert_eq!(init_mgr.link_state(&link_id), Some(LinkState::Active));
    assert_eq!(resp_mgr.link_state(&link_id), Some(LinkState::Active));

    (init_mgr, resp_mgr, link_id)
}

#[test]
fn request_size_limit_is_inherited_when_link_is_accepted() {
    let (_init_mgr, resp_mgr, link_id) = setup_active_link_with_max_request_size(Some(321));
    assert_eq!(resp_mgr.links[&link_id].max_request_size, Some(321));
}

#[test]
fn request_size_limit_updates_existing_responder_links() {
    let (_init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let dest_hash = resp_mgr.links[&link_id].dest_hash;
    assert!(resp_mgr.set_link_destination_max_request_size(&dest_hash, Some(654)));
    assert_eq!(resp_mgr.links[&link_id].max_request_size, Some(654));
}

#[test]
fn setting_request_size_limit_for_unknown_destination_fails() {
    let mut mgr = LinkManager::unenforced();
    assert!(!mgr.set_link_destination_max_request_size(&[0xEE; 16], Some(1)));
}

fn packed_keepalive(link_id: &LinkId, payload: &[u8]) -> (Vec<u8>, RawPacket) {
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let (raw, _) = RawPacket::pack_raw_with_hash(
        flags,
        0,
        link_id,
        None,
        constants::CONTEXT_KEEPALIVE,
        payload,
    )
    .unwrap();
    let packet = RawPacket::unpack(&raw).unwrap();
    (raw, packet)
}

fn keepalive_packets(actions: &[LinkManagerAction]) -> Vec<RawPacket> {
    actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw).ok(),
            _ => None,
        })
        .filter(|packet| packet.context == constants::CONTEXT_KEEPALIVE)
        .collect()
}

#[test]
fn initiator_tick_emits_ff_keepalive_probe_when_outbound_is_quiet() {
    let (mut initiator, _, link_id) = setup_active_link();
    let now = time::now();
    let keepalive = initiator.links[&link_id].engine.keepalive_interval();
    let engine = &mut initiator.links.get_mut(&link_id).unwrap().engine;
    engine.record_inbound(now);
    engine.record_outbound(now - keepalive - 1.0, true);

    let packets = keepalive_packets(&initiator.tick(&mut OsRng));
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].data(), [0xff]);
}

#[test]
fn responder_tick_never_originates_keepalive_probe() {
    let (_, mut responder, link_id) = setup_active_link();
    let now = time::now();
    let keepalive = responder.links[&link_id].engine.keepalive_interval();
    let engine = &mut responder.links.get_mut(&link_id).unwrap().engine;
    engine.record_inbound(now - keepalive - 1.0);
    engine.record_outbound(now - keepalive - 1.0, false);

    assert!(keepalive_packets(&responder.tick(&mut OsRng)).is_empty());
}

#[test]
fn responder_acknowledges_ff_probe_after_outbound_silence() {
    let (_, mut responder, link_id) = setup_active_link();
    let now = time::now();
    let keepalive = responder.links[&link_id].engine.keepalive_interval();
    responder
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .record_outbound(now - keepalive - 1.0, false);
    let (raw, packet) = packed_keepalive(&link_id, &[0xff]);

    let actions = responder.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    let packets = keepalive_packets(&actions);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].data(), [0xfe]);
}

/// Any packet the responder sends counts as outbound, as with Python's
/// `Packet.send`, so a probe right after it goes unanswered.
#[test]
fn sent_link_packets_refresh_the_outbound_timer() {
    let (_, mut responder, link_id) = setup_active_link();
    let now = time::now();
    let keepalive = responder.links[&link_id].engine.keepalive_interval();
    responder
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .record_outbound(now - keepalive - 1.0, false);

    let actions = responder
        .try_send_on_link(&link_id, b"data", constants::CONTEXT_NONE, &mut OsRng)
        .unwrap();
    let raw = extract_any_send_packet(&actions);
    responder.record_outbound_packet(&RawPacket::unpack(&raw).unwrap());

    let (raw, packet) = packed_keepalive(&link_id, &[0xff]);
    let actions = responder.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert!(keepalive_packets(&actions).is_empty());
}

/// Python's `Link.__receive` reactivates a STALE link before it looks at
/// the packet, so a stale responder answers the probe that revives it.
#[test]
fn stale_responder_reactivates_and_acknowledges_probe() {
    let (_, mut responder, link_id) = setup_active_link();
    let now = time::now();
    let engine = &mut responder.links.get_mut(&link_id).unwrap().engine;
    let keepalive = engine.keepalive_interval();
    engine.record_outbound(now - keepalive - 1.0, false);
    engine.tick(now + 10_000.0);
    assert_eq!(engine.state(), LinkState::Stale);
    let (raw, packet) = packed_keepalive(&link_id, &[0xff]);

    let actions = responder.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Active));
    let packets = keepalive_packets(&actions);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].data(), [0xfe]);
}

#[test]
fn recent_responder_traffic_suppresses_keepalive_ack() {
    let (_, mut responder, link_id) = setup_active_link();
    responder
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .record_outbound(time::now(), false);
    let (raw, packet) = packed_keepalive(&link_id, &[0xff]);

    let actions = responder.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert!(keepalive_packets(&actions).is_empty());
}

fn packed_link_proof(link_id: &LinkId, packet_hash: &[u8; 32], signature: &[u8; 64]) -> Vec<u8> {
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_PROOF,
    };
    let mut proof = Vec::with_capacity(96);
    proof.extend_from_slice(packet_hash);
    proof.extend_from_slice(signature);
    RawPacket::pack_raw_with_hash(flags, 0, link_id, None, constants::CONTEXT_NONE, &proof)
        .unwrap()
        .0
}

/// A long run of confirmed sends only ever brings proofs back to the
/// initiator; Python counts those as inbound for the stale check, so the
/// manager has to record them on the engine.
#[test]
fn validated_link_proof_is_recorded_on_the_initiator() {
    let (mut initiator, responder, link_id) = setup_active_link();
    assert_eq!(initiator.links[&link_id].engine.last_proof(), 0.0);
    let before = time::now();

    let packet_hash = [0x5A; 32];
    let signature = responder.links[&link_id]
        .engine
        .sign_packet_hash(&packet_hash);
    let raw = packed_link_proof(&link_id, &packet_hash, &signature);
    let packet = RawPacket::unpack(&raw).unwrap();
    initiator.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );

    assert!(initiator.links[&link_id].engine.last_proof() >= before);
}

#[test]
fn forged_link_proof_is_not_recorded() {
    let (mut initiator, _, link_id) = setup_active_link();

    let raw = packed_link_proof(&link_id, &[0x5A; 32], &[0x11; 64]);
    let packet = RawPacket::unpack(&raw).unwrap();
    initiator.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );

    assert_eq!(initiator.links[&link_id].engine.last_proof(), 0.0);
}

#[test]
fn keepalive_ack_does_not_create_ping_pong_reply() {
    let (mut initiator, _, link_id) = setup_active_link();
    let (raw, packet) = packed_keepalive(&link_id, &[0xfe]);

    let actions = initiator.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert!(keepalive_packets(&actions).is_empty());
}

fn packed_link_packet(link_id: &LinkId, packet_type: u8, context: u8, data: &[u8]) -> Vec<u8> {
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type,
    };
    RawPacket::pack_raw_with_hash(flags, 0, link_id, None, context, data)
        .unwrap()
        .0
}

/// Python's `Link.__receive` counts a packet as inbound before it decrypts
/// or dispatches it: an undecryptable packet and a resource proof both
/// reactivate a stale link, a proof of a sent packet does not.
#[test]
fn every_received_link_packet_counts_as_inbound() {
    let cases = [
        (constants::PACKET_TYPE_DATA, constants::CONTEXT_NONE, true),
        (
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_REQUEST,
            true,
        ),
        (
            constants::PACKET_TYPE_DATA,
            constants::CONTEXT_RESOURCE,
            true,
        ),
        (
            constants::PACKET_TYPE_PROOF,
            constants::CONTEXT_RESOURCE_PRF,
            true,
        ),
        (constants::PACKET_TYPE_PROOF, constants::CONTEXT_NONE, false),
    ];
    for (packet_type, context, counts) in cases {
        let (mut initiator, _, link_id) = setup_active_link();
        let engine = &mut initiator.links.get_mut(&link_id).unwrap().engine;
        engine.tick(time::now() + 10_000.0);
        assert_eq!(engine.state(), LinkState::Stale);
        let raw = packed_link_packet(&link_id, packet_type, context, &[0x42; 64]);
        let packet = RawPacket::unpack(&raw).unwrap();
        initiator.handle_local_delivery(
            packet.destination_hash,
            &raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut OsRng,
        );
        let expected = if counts {
            LinkState::Active
        } else {
            LinkState::Stale
        };
        assert_eq!(
            initiator.link_state(&link_id),
            Some(expected),
            "packet type {packet_type} context {context:#04x}"
        );
    }
}

/// Python drops a keepalive probe arriving at the initiator: it must not
/// keep the initiator's side of the link alive nor count as traffic.
#[test]
fn initiator_ignores_a_keepalive_probe() {
    let (mut initiator, _, link_id) = setup_active_link();
    let engine = &mut initiator.links.get_mut(&link_id).unwrap().engine;
    engine.tick(time::now() + 10_000.0);
    assert_eq!(engine.state(), LinkState::Stale);
    let rx_before = engine.rx_packets();
    let (raw, packet) = packed_keepalive(&link_id, &[0xff]);

    let actions = initiator.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    assert!(actions.is_empty());
    let engine = &initiator.links[&link_id].engine;
    assert_eq!(engine.state(), LinkState::Stale);
    assert_eq!(engine.rx_packets(), rx_before);

    // The responder's answer does count.
    let (raw, packet) = packed_keepalive(&link_id, &[0xfe]);
    initiator.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    let engine = &initiator.links[&link_id].engine;
    assert_eq!(engine.state(), LinkState::Active);
    assert_eq!(engine.rx_packets(), rx_before + 1);
}

// ====================================================================
// Phase 8a: Resource wiring tests
// ====================================================================

#[test]
fn test_resource_strategy_default() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);

    // Default strategy is AcceptNone
    let link = mgr.links.get(&link_id).unwrap();
    assert_eq!(link.resource_strategy, ResourceStrategy::AcceptNone);
}

#[test]
fn test_set_resource_strategy() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);

    mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    assert_eq!(
        mgr.links.get(&link_id).unwrap().resource_strategy,
        ResourceStrategy::AcceptAll
    );

    mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
    assert_eq!(
        mgr.links.get(&link_id).unwrap().resource_strategy,
        ResourceStrategy::AcceptApp
    );
}

#[test]
fn test_send_resource_on_active_link() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Send resource data
    let data = vec![0xAB; 100]; // small enough for a single part
    let actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Should produce at least a SendPacket (advertisement)
    let has_send = actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
    assert!(
        has_send,
        "send_resource should emit advertisement SendPacket"
    );
}

#[test]
fn test_large_send_request_uses_request_resource() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let data = vec![0xAB; 2048];
    let actions = init_mgr.send_request(&link_id, "/large", &data, &mut rng);

    let adv = first_resource_advertisement(&init_mgr, &link_id, &actions);
    assert!(adv.is_request());
    assert!(!adv.is_response());
    assert_eq!(adv.request_id.as_ref().map(Vec::len), Some(16));
    let request_id = LinkManager::response_request_id(&adv.request_id).unwrap();
    assert_eq!(
        init_mgr.links[&link_id]
            .pending_requests
            .get(&request_id)
            .and_then(|request| request.deadline),
        None,
        "resource request timeout must wait for delivery proof"
    );
    assert!(init_mgr.links[&link_id]
        .pending_requests
        .contains_key(&request_id));

    let has_request_packet = actions.iter().any(|action| match action {
        LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
            .map(|pkt| pkt.context == constants::CONTEXT_REQUEST)
            .unwrap_or(false),
        _ => false,
    });
    assert!(!has_request_packet);
}

#[test]
fn unanswered_packet_request_expires_from_pending_set() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let actions = init_mgr.send_request(&link_id, "/no-response", b"\xc0", &mut rng);
    let raw = extract_any_send_packet(&actions);
    let request_id = RawPacket::unpack(&raw).unwrap().get_truncated_hash();
    assert!(init_mgr.links[&link_id]
        .pending_requests
        .get(&request_id)
        .is_some_and(|request| request.deadline.is_some()));

    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .pending_requests
        .get_mut(&request_id)
        .unwrap()
        .deadline = Some(time::now() - 1.0);
    let actions = init_mgr.tick(&mut rng);

    assert!(!init_mgr.links[&link_id]
        .pending_requests
        .contains_key(&request_id));
    // As upstream, the requester learns the request failed.
    assert!(actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::RequestFailed {
            request_id: id,
            reason: RequestFailure::TimedOut,
            ..
        } if *id == request_id
    )));
}

#[test]
fn a_request_timeout_replaces_the_default_deadline() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let actions =
        init_mgr.send_request_with_options(&link_id, "/t", b"x", None, Some(0.0), &mut rng);
    let raw = extract_any_send_packet(&actions);
    let request_id = RawPacket::unpack(&raw).unwrap().get_truncated_hash();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let actions = init_mgr.tick(&mut rng);
    assert!(actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::RequestFailed { request_id: id, .. } if *id == request_id
    )));
}

#[test]
fn invalid_resource_advertisement_tears_down_link_once() {
    let (_init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let actions = resp_mgr.handle_resource_adv(&link_id, &[0xc1], &mut rng);

    assert_eq!(resp_mgr.link_state(&link_id), Some(LinkState::Closed));
    assert_eq!(
        actions
            .iter()
            .filter(|action| matches!(action, LinkManagerAction::LinkClosed { .. }))
            .count(),
        1
    );
    assert!(resp_mgr
        .handle_resource_adv(&link_id, &[0xc1], &mut rng)
        .is_empty());
}

#[test]
fn oversized_resource_advertisement_tears_down_link() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let adv_actions = init_mgr.send_resource_with_auto_compress(
        &link_id,
        &deterministic_bytes(1024),
        None,
        false,
        &mut rng,
    );
    let mut adv = first_resource_advertisement(&init_mgr, &link_id, &adv_actions);
    adv.transfer_size = (constants::RESOURCE_MAX_EFFICIENT_SIZE * 3 + 1) as u64;

    let actions = resp_mgr.handle_resource_adv(&link_id, &adv.pack(0), &mut rng);

    assert_eq!(resp_mgr.link_state(&link_id), Some(LinkState::Closed));
    assert!(actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::LinkClosed { .. })));
}

#[test]
fn request_resource_without_any_handler_is_ignored() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let data = deterministic_bytes(4096);

    let adv_actions = init_mgr.send_request(&link_id, "/missing", &data, &mut rng);
    let adv_raw = extract_any_send_packet(&adv_actions);
    let adv_pkt = RawPacket::unpack(&adv_raw).unwrap();
    assert_eq!(adv_pkt.context, constants::CONTEXT_RESOURCE_ADV);

    let actions = resp_mgr.handle_local_delivery(
        adv_pkt.destination_hash,
        &adv_raw,
        adv_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(
        actions.is_empty(),
        "unhandled request resource must be ignored"
    );
    assert!(resp_mgr.links[&link_id].incoming_resources.is_empty());
}

#[test]
fn request_resource_at_exact_declared_size_limit_is_accepted() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.register_request_handler("/bounded", None, |_, _, _, _| None);
    let request = deterministic_bytes(4096);
    let adv_actions = init_mgr.send_request(&link_id, "/bounded", &request, &mut rng);
    let adv = first_resource_advertisement(&init_mgr, &link_id, &adv_actions);
    resp_mgr.links.get_mut(&link_id).unwrap().max_request_size = Some(adv.data_size as usize);
    let raw = extract_any_send_packet(&adv_actions);
    let packet = RawPacket::unpack(&raw).unwrap();

    let actions = resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(
        !actions.is_empty(),
        "accepted resource should request parts"
    );
    assert_eq!(resp_mgr.links[&link_id].incoming_resources.len(), 1);
}

#[test]
fn request_resource_one_byte_over_declared_size_limit_is_rejected() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.register_request_handler("/bounded", None, |_, _, _, _| None);
    let adv_actions =
        init_mgr.send_request(&link_id, "/bounded", &deterministic_bytes(4096), &mut rng);
    let adv = first_resource_advertisement(&init_mgr, &link_id, &adv_actions);
    resp_mgr.links.get_mut(&link_id).unwrap().max_request_size = Some(adv.data_size as usize - 1);
    let raw = extract_any_send_packet(&adv_actions);
    let packet = RawPacket::unpack(&raw).unwrap();

    let actions = resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(!actions.is_empty(), "rejected resource should send an RCL");
    assert!(resp_mgr.links[&link_id].incoming_resources.is_empty());
}

#[test]
fn request_size_limit_does_not_reject_ordinary_resources() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let link = resp_mgr.links.get_mut(&link_id).unwrap();
    link.max_request_size = Some(0);
    link.resource_strategy = ResourceStrategy::AcceptAll;
    let adv_actions = init_mgr.send_resource_with_auto_compress(
        &link_id,
        &deterministic_bytes(4096),
        None,
        false,
        &mut rng,
    );
    let raw = extract_any_send_packet(&adv_actions);
    let packet = RawPacket::unpack(&raw).unwrap();

    let actions = resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(!actions.is_empty(), "ordinary resource should be accepted");
    assert_eq!(resp_mgr.links[&link_id].incoming_resources.len(), 1);
}

#[test]
fn unsolicited_response_resource_is_ignored() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let unsolicited_id = [0xEF; 16];

    let adv_actions = resp_mgr.send_response_resource(
        &link_id,
        &unsolicited_id,
        &deterministic_bytes(4096),
        None,
        false,
        &mut rng,
    );
    let adv_raw = extract_any_send_packet(&adv_actions);
    let adv_pkt = RawPacket::unpack(&adv_raw).unwrap();
    let actions = init_mgr.handle_local_delivery(
        adv_pkt.destination_hash,
        &adv_raw,
        adv_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(
        actions.is_empty(),
        "unsolicited response resource must be ignored"
    );
    assert!(init_mgr.links[&link_id].incoming_resources.is_empty());
}

#[test]
fn resource_packets_are_suppressed_after_link_closes() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr.send_resource_with_auto_compress(
        &link_id,
        &deterministic_bytes(4096),
        None,
        false,
        &mut rng,
    );
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .handle_teardown();

    for action in [
        ResourceAction::SendAdvertisement(vec![1]),
        ResourceAction::SendPart(vec![2]),
        ResourceAction::SendRequest(vec![3]),
        ResourceAction::SendHmu(vec![4]),
        ResourceAction::SendProof(vec![5; 64]),
    ] {
        let emitted = init_mgr.process_resource_actions(&link_id, vec![action], &mut rng);
        assert!(
            !emitted
                .iter()
                .any(|item| matches!(item, LinkManagerAction::SendPacket { .. })),
            "closed link emitted a resource packet"
        );
    }
    assert!(init_mgr.links[&link_id]
        .outgoing_resources
        .iter()
        .all(|sender| sender.status == rns_core::resource::ResourceStatus::Failed));
}

#[test]
fn large_request_resource_reaches_registered_handler_and_returns_response() {
    use std::sync::{Arc, Mutex};

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let request_value =
        rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(deterministic_bytes(4096)));
    let observed = Arc::new(Mutex::new(None));
    resp_mgr.register_request_handler("/large-request", None, {
        let observed = Arc::clone(&observed);
        move |_link_id, _path, data, _remote| {
            *observed.lock().unwrap() = Some(data.to_vec());
            Some(rns_core::msgpack::pack(&rns_core::msgpack::Value::Bool(
                true,
            )))
        }
    });

    let initial = init_mgr.send_request(&link_id, "/large-request", &request_value, &mut rng);
    let mut pending: Vec<(char, LinkManagerAction)> =
        initial.into_iter().map(|action| ('i', action)).collect();
    let mut response = None;

    for _ in 0..300 {
        if pending.is_empty() || response.is_some() {
            break;
        }
        let mut next = Vec::new();
        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let packet = RawPacket::unpack(&raw).unwrap();
            let actions = if source == 'i' {
                resp_mgr.handle_local_delivery(
                    packet.destination_hash,
                    &raw,
                    packet.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            } else {
                init_mgr.handle_local_delivery(
                    packet.destination_hash,
                    &raw,
                    packet.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            };
            for action in &actions {
                if let LinkManagerAction::ResponseReceived { data, .. } = action {
                    response = Some(data.clone());
                }
                assert!(!matches!(
                    action,
                    LinkManagerAction::ResourceAcceptQuery { .. }
                ));
            }
            let next_source = if source == 'i' { 'r' } else { 'i' };
            next.extend(actions.into_iter().map(|action| (next_source, action)));
        }
        pending = next;
    }

    assert_eq!(*observed.lock().unwrap(), Some(request_value));
    assert_eq!(
        response,
        Some(rns_core::msgpack::pack(&rns_core::msgpack::Value::Bool(
            true
        )))
    );
    assert!(init_mgr.links[&link_id].pending_requests.is_empty());
}

fn first_resource_advertisement(
    mgr: &LinkManager,
    link_id: &LinkId,
    actions: &[LinkManagerAction],
) -> rns_core::resource::ResourceAdvertisement {
    let adv_raw = actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => {
                let pkt = RawPacket::unpack(raw).ok()?;
                (pkt.context == constants::CONTEXT_RESOURCE_ADV).then_some(raw)
            }
            _ => None,
        })
        .expect("sender should emit a resource advertisement");
    let adv_pkt = RawPacket::unpack(adv_raw).unwrap();
    let plaintext = mgr
        .links
        .get(link_id)
        .unwrap()
        .engine
        .decrypt(adv_pkt.data())
        .unwrap();
    rns_core::resource::ResourceAdvertisement::unpack(&plaintext).unwrap()
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 16) as u8
        })
        .collect()
}

struct CountingReader {
    inner: std::io::Cursor<Vec<u8>>,
    bytes_read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Read for CountingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.bytes_read
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        Ok(count)
    }
}

#[test]
fn stream_receive_mode_delivers_verified_segments_in_order() {
    for len in [
        // One segment, then several with a partial last one.
        50_000,
        constants::RESOURCE_MAX_EFFICIENT_SIZE * 2 + 12345,
    ] {
        let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
        let mut rng = OsRng;
        resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
        resp_mgr
            .set_resource_receive_mode(&link_id, ResourceReceiveMode::Stream { max_bytes: None });

        let data = deterministic_bytes(len);
        let initial = init_mgr.send_resource_stream(
            &link_id,
            ResourceTransferId(7),
            Box::new(std::io::Cursor::new(data.clone())),
            data.len() as u64,
            None,
            false,
            &mut rng,
        );
        let (received, completed, _progress, failures, _rounds) = drive_link_manager_packets(
            &mut init_mgr,
            &mut resp_mgr,
            initial,
            'i',
            &mut rng,
            30_000,
        );
        assert!(
            failures.is_empty(),
            "streamed transfer failed: {failures:?}"
        );
        assert!(completed);
        assert_eq!(received, Some(data), "Resource of {len} bytes");
        // Nothing of the Resource is kept once it was handed over.
        assert!(resp_mgr.links[&link_id].incoming_splits.is_empty());
    }
}

/// A Resource advertised as soon as the link is up, before the application
/// could set the link's receive mode, is received as the destination asks:
/// to a file, not in memory.
#[test]
fn a_link_starts_with_its_destinations_receive_mode() {
    let directory = tempfile::tempdir().unwrap();
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp_mgr = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    resp_mgr.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptAll,
    );
    assert!(resp_mgr.set_link_destination_resource_receive_mode(
        &dest_hash,
        ResourceReceiveMode::TemporaryFile {
            directory: directory.path().to_path_buf(),
            max_bytes: None,
        },
    ));
    assert!(!resp_mgr
        .set_link_destination_resource_receive_mode(&[0xEE; 16], ResourceReceiveMode::default()));
    let mut init_mgr = LinkManager::unenforced();
    let (link_id, init_actions) = init_mgr.create_link(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        &mut rng,
    );
    let lr_raw = extract_send_packet(&init_actions);
    let lr_pkt = RawPacket::unpack(&lr_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        lr_pkt.destination_hash,
        &lr_raw,
        lr_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrproof_raw = extract_send_packet_at(&resp_actions, 1);
    let lrproof_pkt = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions2 = init_mgr.handle_local_delivery(
        lrproof_pkt.destination_hash,
        &lrproof_raw,
        lrproof_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let lrrtt_raw = extract_any_send_packet(&init_actions2);
    let (mut init_mgr, mut resp_mgr, link_id) =
        activate_link(init_mgr, resp_mgr, link_id, lrrtt_raw);

    assert!(matches!(
        &resp_mgr.links[&link_id].resource_receive_mode,
        ResourceReceiveMode::TemporaryFile { directory: d, .. } if d == directory.path()
    ));

    let data = deterministic_bytes(600);
    let initial = init_mgr.send_resource(&link_id, &data, None, &mut rng);
    let (received, completed, _progress, failures, _rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 1_000);
    assert_eq!(received, Some(data));
    assert!(completed);
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn stream_receive_mode_refuses_a_resource_over_its_limit() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    resp_mgr.set_resource_receive_mode(
        &link_id,
        ResourceReceiveMode::Stream {
            max_bytes: Some(10_000),
        },
    );
    let data = deterministic_bytes(50_000);
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(8),
        Box::new(std::io::Cursor::new(data.clone())),
        data.len() as u64,
        None,
        false,
        &mut rng,
    );
    let (received, completed, _progress, _failures, _rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 30_000);
    assert_eq!(received, None);
    assert!(!completed);
}

#[test]
fn streaming_resource_reads_one_segment_at_a_time_and_receives_to_disk() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let directory = tempfile::tempdir().unwrap();
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    resp_mgr.set_resource_receive_mode(
        &link_id,
        ResourceReceiveMode::TemporaryFile {
            directory: directory.path().to_path_buf(),
            max_bytes: None,
        },
    );

    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 4 + 12345);
    let length = data.len();
    let bytes_read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = CountingReader {
        inner: std::io::Cursor::new(data.clone()),
        bytes_read: bytes_read.clone(),
    };
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(42),
        Box::new(reader),
        data.len() as u64,
        None,
        false,
        &mut rng,
    );

    // One segment, and with a segment builder the next one too, to be built
    // while the first is transferred: never more.
    let ahead = if LinkManager::builds_segments() { 2 } else { 1 };
    assert_eq!(
        bytes_read.load(std::sync::atomic::Ordering::Relaxed),
        constants::RESOURCE_MAX_EFFICIENT_SIZE * ahead,
        "starting a stream must read at most one segment ahead"
    );
    assert_eq!(init_mgr.links[&link_id].outgoing_resources.len(), 1);

    let (received, completed, _progress, failures, _rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 30_000);
    assert_eq!(received, Some(data));
    assert!(completed);
    assert!(
        failures.is_empty(),
        "streaming transfer failed: {failures:?}"
    );
    assert_eq!(
        bytes_read.load(std::sync::atomic::Ordering::Relaxed),
        length
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn incoming_parts_are_decrypted_as_they_arrive_and_the_feeds_end() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    resp_mgr.set_resource_receive_mode(&link_id, ResourceReceiveMode::Stream { max_bytes: None });
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 2 + 999);
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(5),
        Box::new(std::io::Cursor::new(data.clone())),
        data.len() as u64,
        None,
        false,
        &mut rng,
    );
    let (received, completed, _progress, failures, _rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 30_000);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(received, Some(data));
    assert!(completed);
    let feeding = !crate::engine::FOLD_WORK && !proof_pool::one_cpu();
    assert_eq!(resp_mgr.decrypt_feeder.is_some(), feeding);
    // Every segment took its decryption back at assembly.
    assert_eq!(resp_mgr.decryptions_fed(), 0);
}

#[test]
fn small_resources_decrypt_at_assembly_without_the_thread() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(4096);
    let initial = init_mgr.send_resource_with_auto_compress(&link_id, &data, None, false, &mut rng);
    let (received, completed, _progress, failures, _rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 1_000);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(received, Some(data));
    assert!(completed);
    assert!(
        resp_mgr.decrypt_feeder.is_none(),
        "no thread for a small resource"
    );
}

#[test]
fn a_decryption_fed_for_a_resource_that_ends_early_is_dropped() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE / 2);
    let mut pending: Vec<(char, LinkManagerAction)> = init_mgr
        .send_resource_with_auto_compress(&link_id, &data, None, false, &mut rng)
        .into_iter()
        .map(|a| ('i', a))
        .collect();
    // Deliver until the receiver holds some parts, but not all of them.
    let mut rounds = 0;
    while resp_mgr.decryptions_fed() == 0 && !pending.is_empty() && rounds < 1000 {
        rounds += 1;
        let mut next = Vec::new();
        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let packet = RawPacket::unpack(&raw).unwrap();
            let (target, target_source) = if source == 'i' {
                (&mut resp_mgr, 'r')
            } else {
                (&mut init_mgr, 'i')
            };
            let actions = target.handle_local_delivery(
                packet.destination_hash,
                &raw,
                packet.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            next.extend(actions.into_iter().map(|a| (target_source, a)));
            if resp_mgr.decryptions_fed() > 0 {
                break;
            }
        }
        pending = next;
    }
    if crate::engine::FOLD_WORK || proof_pool::one_cpu() {
        assert_eq!(resp_mgr.decryptions_fed(), 0);
        return;
    }
    assert_eq!(resp_mgr.decryptions_fed(), 1, "a decryption is being fed");
    // The link closes before the resource assembles: the next tick drops it.
    resp_mgr.links.remove(&link_id);
    resp_mgr.tick(&mut rng);
    assert_eq!(resp_mgr.decryptions_fed(), 0);
}

/// Pump packets between two managers as the driver does, running the
/// sender's idle work once the packets of a round are handled. Returns the
/// received data, whether the sender completed, and how many proofs found
/// the next segment already prepared.
/// What [`drive_stream_with_idle_work`] observed.
struct StreamRun {
    received: Option<Vec<u8>>,
    completed: bool,
    /// The sender reported completion as a buffered Resource.
    buffered_completed: bool,
    /// Progress the sender reported as a buffered Resource and as a stream.
    buffered_progress: usize,
    stream_progress: usize,
    /// Proofs that found the next segment already prepared.
    prepared_at_proof: usize,
    /// Idle turns the receiving side spent decrypting parts ahead.
    receiver_idle_turns: usize,
    /// The window limit each later segment's receiver started with.
    later_segment_window_max: Vec<usize>,
}

fn drive_stream_with_idle_work(
    init_mgr: &mut LinkManager,
    resp_mgr: &mut LinkManager,
    link_id: &LinkId,
    initial: Vec<LinkManagerAction>,
    rng: &mut dyn Rng,
) -> StreamRun {
    let mut pending: Vec<(char, Vec<u8>)> = initial
        .into_iter()
        .filter_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(('i', raw.to_vec())),
            _ => None,
        })
        .collect();
    let (mut received, mut completed, mut prepared_at_proof) = (None, false, 0);
    let (mut buffered_completed, mut buffered_progress, mut stream_progress) = (false, 0, 0);
    let mut receiver_idle_turns = 0;
    let mut later_segment_window_max = Vec::new();
    for _ in 0..30_000 {
        if pending.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for (source, raw) in pending.drain(..) {
            let pkt = RawPacket::unpack(&raw).unwrap();
            let (target, target_source) = if source == 'i' {
                (&mut *resp_mgr, 'r')
            } else {
                (&mut *init_mgr, 'i')
            };
            if target_source == 'i' && pkt.context == constants::CONTEXT_RESOURCE_PRF {
                let resources = &target.links[link_id].outgoing_resources;
                let current = resources
                    .iter()
                    .filter(|s| s.status != rns_core::resource::ResourceStatus::Queued)
                    .map(|s| s.segment_index)
                    .max();
                if current.is_some_and(|index| {
                    resources.iter().any(|s| {
                        s.segment_index == index + 1
                            && s.status == rns_core::resource::ResourceStatus::Queued
                    })
                }) {
                    prepared_at_proof += 1;
                }
            }
            let actions = target.handle_local_delivery(
                pkt.destination_hash,
                &raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                rng,
            );
            if target_source == 'r' && pkt.context == constants::CONTEXT_RESOURCE_ADV {
                if let Some(receiver) = target.links[link_id]
                    .incoming_resources
                    .iter()
                    .find(|r| r.segment_index > 1 && r.received_count == 0)
                {
                    later_segment_window_max.push(receiver.window.window_max);
                }
            }
            for action in actions {
                match action {
                    LinkManagerAction::SendPacket { raw, .. } => {
                        next.push((target_source, raw.to_vec()))
                    }
                    LinkManagerAction::ResourceReceived { data, .. } => received = Some(data),
                    LinkManagerAction::ResourceStreamCompleted { .. } => completed = true,
                    LinkManagerAction::ResourceCompleted { .. } if target_source == 'i' => {
                        buffered_completed = true
                    }
                    LinkManagerAction::ResourceProgress { .. } if target_source == 'i' => {
                        buffered_progress += 1
                    }
                    LinkManagerAction::ResourceStreamProgress { .. } => stream_progress += 1,
                    LinkManagerAction::ResourceFailed { error, .. } => panic!("{error}"),
                    LinkManagerAction::ResourceStreamFailed { error, .. } => panic!("{error:?}"),
                    _ => {}
                }
            }
        }
        while init_mgr.has_idle_work() {
            for action in init_mgr.run_idle_work(rng) {
                if let LinkManagerAction::SendPacket { raw, .. } = action {
                    next.push(('i', raw.to_vec()));
                }
            }
        }
        while resp_mgr.has_idle_work() {
            assert!(resp_mgr.run_idle_work(rng).is_empty());
            receiver_idle_turns += 1;
        }
        pending = next;
    }
    StreamRun {
        received,
        completed,
        buffered_completed,
        buffered_progress,
        stream_progress,
        prepared_at_proof,
        receiver_idle_turns,
        later_segment_window_max,
    }
}

#[test]
fn streaming_resource_prepares_the_next_segment_while_awaiting_the_proof() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 3 + 777);
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(7),
        Box::new(std::io::Cursor::new(data.clone())),
        data.len() as u64,
        None,
        false,
        &mut rng,
    );
    assert!(!init_mgr.has_idle_work());
    let run =
        drive_stream_with_idle_work(&mut init_mgr, &mut resp_mgr, &link_id, initial, &mut rng);
    assert_eq!(run.received, Some(data));
    assert!(run.completed);
    // Segments 2, 3 and 4 were ready when the proofs of 1, 2 and 3 came:
    // prepared in idle time, or taken from the segment builder.
    if LinkManager::builds_segments() {
        assert!(init_mgr.segment_builder.is_some());
        assert_eq!(run.prepared_at_proof, 0);
    } else {
        assert_eq!(run.prepared_at_proof, 3);
    }
    // Without the decryption thread the receiver decrypted parts ahead of
    // each segment's assembly in idle slices; with it, the thread did.
    assert_eq!(
        run.receiver_idle_turns > 0,
        !LinkManager::feeds_decryption()
    );
    // Segments 2, 3 and 4 kept the fast-link window the first one reached,
    // instead of starting slow again.
    assert_eq!(
        run.later_segment_window_max,
        [constants::RESOURCE_WINDOW_MAX_FAST; 3]
    );
    assert!(!resp_mgr.has_idle_work());
    assert!(!init_mgr.has_idle_work());
    assert!(init_mgr.links[&link_id].outgoing_resources.is_empty());
    assert!(init_mgr.links[&link_id].outgoing_streams.is_empty());
}

#[test]
fn owned_split_resource_builds_each_segment_while_the_one_before_is_in_flight() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 3 + 777);
    let initial = init_mgr.send_owned_resource(
        &link_id,
        data.clone(),
        None,
        ResourceSendOptions {
            auto_compress: false,
            ..ResourceSendOptions::default()
        },
        &mut rng,
    );
    // Only the first of the four segments is built before it is advertised.
    assert_eq!(init_mgr.links[&link_id].outgoing_resources.len(), 1);
    assert_eq!(init_mgr.links[&link_id].outgoing_streams.len(), 1);
    let run =
        drive_stream_with_idle_work(&mut init_mgr, &mut resp_mgr, &link_id, initial, &mut rng);
    assert_eq!(run.received, Some(data));
    // Reported as a buffered Resource, not as a stream.
    assert!(run.buffered_completed);
    assert!(!run.completed);
    assert!(run.buffered_progress > 0);
    assert_eq!(run.stream_progress, 0);
    if LinkManager::builds_segments() {
        assert_eq!(run.prepared_at_proof, 0);
    } else {
        assert_eq!(run.prepared_at_proof, 3);
    }
    assert!(init_mgr.links[&link_id].outgoing_resources.is_empty());
    assert!(init_mgr.links[&link_id].outgoing_streams.is_empty());
}

#[test]
fn owned_resource_in_one_segment_is_built_at_once() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE - 3 - 4);
    init_mgr.send_owned_resource(
        &link_id,
        data,
        Some(vec![1, 2, 3, 4]),
        ResourceSendOptions::default(),
        &mut rng,
    );
    assert_eq!(init_mgr.links[&link_id].outgoing_resources.len(), 1);
    assert!(init_mgr.links[&link_id].outgoing_streams.is_empty());
}

#[test]
fn owned_split_resource_timeout_fails_once_as_a_buffered_resource() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 2);
    let initial = init_mgr.send_owned_resource(
        &link_id,
        data,
        None,
        ResourceSendOptions {
            auto_compress: false,
            ..ResourceSendOptions::default()
        },
        &mut rng,
    );
    send_first_segment_withholding_its_proof(&mut init_mgr, &mut resp_mgr, initial, &mut rng);
    assert!(init_mgr.run_idle_work(&mut rng).is_empty());
    let link = init_mgr.links.get_mut(&link_id).unwrap();
    let in_flight = link
        .outgoing_resources
        .iter_mut()
        .find(|s| s.status == rns_core::resource::ResourceStatus::AwaitingProof)
        .unwrap();
    in_flight.retries_left = 0;
    in_flight.last_part_sent = 0.0;
    let actions = init_mgr.tick(&mut rng);
    let failures: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::ResourceFailed { error, .. } => Some(error.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        failures,
        [rns_core::resource::ResourceError::Timeout.to_string()]
    );
    assert!(!actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ResourceStreamFailed { .. })));
    let link = &init_mgr.links[&link_id];
    assert!(link.outgoing_resources.is_empty());
    assert!(link.outgoing_streams.is_empty());
    assert!(link.outgoing_splits.is_empty());
}

#[test]
fn owned_split_resource_reports_no_failure_when_cancelled() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr.send_owned_resource(
        &link_id,
        deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 2),
        None,
        ResourceSendOptions::default(),
        &mut rng,
    );
    assert_eq!(init_mgr.links[&link_id].outgoing_streams.len(), 1);
    // As a buffered Resource: cancelling all transfers reports no failure.
    let actions = init_mgr.cancel_all_resources(&mut rng);
    assert!(!actions.iter().any(|a| matches!(
        a,
        LinkManagerAction::ResourceFailed { .. } | LinkManagerAction::ResourceStreamFailed { .. }
    )));
    assert!(init_mgr.links[&link_id].outgoing_streams.is_empty());
}

/// Deliver the packets of a split Resource that `initial` starts until its
/// first segment is fully sent, withholding the receiver's proof of it.
fn send_first_segment_withholding_its_proof(
    init_mgr: &mut LinkManager,
    resp_mgr: &mut LinkManager,
    initial: Vec<LinkManagerAction>,
    rng: &mut dyn Rng,
) {
    let mut pending = initial;
    for _ in 0..10_000 {
        if init_mgr.has_idle_work() {
            break;
        }
        let mut next = Vec::new();
        for action in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let pkt = RawPacket::unpack(&raw).unwrap();
            for reply in resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                &raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                rng,
            ) {
                let LinkManagerAction::SendPacket { raw, .. } = reply else {
                    continue;
                };
                let pkt = RawPacket::unpack(&raw).unwrap();
                if pkt.context == constants::CONTEXT_RESOURCE_PRF {
                    continue;
                }
                next.extend(init_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    rng,
                ));
            }
        }
        pending = next;
    }
    assert!(init_mgr.has_idle_work());
}

#[test]
fn stream_segment_timeout_drops_the_prepared_segment_and_fails_the_stream_once() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE * 2);
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(9),
        Box::new(std::io::Cursor::new(data.clone())),
        data.len() as u64,
        None,
        false,
        &mut rng,
    );
    send_first_segment_withholding_its_proof(&mut init_mgr, &mut resp_mgr, initial, &mut rng);
    assert!(init_mgr.run_idle_work(&mut rng).is_empty());
    // The next segment is prepared: among the senders, or on the builder.
    let original_hash = init_mgr.links[&link_id].outgoing_resources[0].original_hash;
    if LinkManager::builds_segments() {
        assert_eq!(init_mgr.links[&link_id].outgoing_resources.len(), 1);
        assert!(init_mgr.segment_building(&link_id, &original_hash));
    } else {
        assert_eq!(init_mgr.links[&link_id].outgoing_resources.len(), 2);
    }

    let link = init_mgr.links.get_mut(&link_id).unwrap();
    let in_flight = link
        .outgoing_resources
        .iter_mut()
        .find(|s| s.status == rns_core::resource::ResourceStatus::AwaitingProof)
        .unwrap();
    in_flight.retries_left = 0;
    in_flight.last_part_sent = 0.0;
    let actions = init_mgr.tick(&mut rng);
    let stream_failures = actions
        .iter()
        .filter(|a| {
            matches!(
                a,
                LinkManagerAction::ResourceStreamFailed {
                    transfer_id: ResourceTransferId(9),
                    ..
                }
            )
        })
        .count();
    assert_eq!(stream_failures, 1);
    assert!(!actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ResourceFailed { .. })));
    let link = &init_mgr.links[&link_id];
    assert!(link.outgoing_resources.is_empty());
    assert!(link.outgoing_streams.is_empty());
    assert!(link.outgoing_splits.is_empty());
    // A segment built for the failed stream goes at the next tick.
    init_mgr.tick(&mut rng);
    assert!(!init_mgr.segment_building(&link_id, &original_hash));
}

#[test]
fn streaming_resource_exact_data_limit_splits_for_first_segment_metadata() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE);
    let metadata = vec![1, 2, 3, 4, 5];
    let metadata_overhead = 3 + metadata.len();
    let bytes_read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = CountingReader {
        inner: std::io::Cursor::new(data.clone()),
        bytes_read: bytes_read.clone(),
    };

    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(44),
        Box::new(reader),
        data.len() as u64,
        Some(metadata),
        false,
        &mut rng,
    );
    let advertisement = first_resource_advertisement(&init_mgr, &link_id, &initial);

    assert_eq!(advertisement.total_segments, 2);
    assert_eq!(advertisement.segment_index, 1);
    assert_eq!(
        advertisement.data_size as usize,
        data.len() + metadata_overhead
    );
    // With a segment builder, the second (last) segment is read at once,
    // to be built while the first is transferred.
    let first = constants::RESOURCE_MAX_EFFICIENT_SIZE - metadata_overhead;
    let expected = if LinkManager::builds_segments() {
        data.len()
    } else {
        first
    };
    assert_eq!(
        bytes_read.load(std::sync::atomic::Ordering::Relaxed),
        expected,
        "metadata must reduce only the first segment's data capacity"
    );
}

#[test]
fn streaming_compressed_periodic_resource_preserves_segment_boundaries() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let directory = tempfile::tempdir().unwrap();
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    resp_mgr.set_resource_receive_mode(
        &link_id,
        ResourceReceiveMode::TemporaryFile {
            directory: directory.path().to_path_buf(),
            max_bytes: None,
        },
    );

    let length = constants::RESOURCE_MAX_EFFICIENT_SIZE * 2 + 73_003;
    let data: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
    let metadata = rns_core::msgpack::pack(&rns_core::msgpack::Value::Array(vec![
        rns_core::msgpack::Value::Str("streaming.bin".into()),
    ]));
    let initial = init_mgr.send_resource_stream(
        &link_id,
        ResourceTransferId(43),
        Box::new(std::io::Cursor::new(data.clone())),
        data.len() as u64,
        Some(metadata),
        true,
        &mut rng,
    );

    let (received, completed, _progress, failures, rounds) =
        drive_link_manager_packets(&mut init_mgr, &mut resp_mgr, initial, 'i', &mut rng, 30_000);
    assert_eq!(
        received.as_deref(),
        Some(data.as_slice()),
        "compressed streaming transfer differed after {rounds} rounds"
    );
    assert!(completed);
    assert!(
        failures.is_empty(),
        "compressed streaming transfer failed: {failures:?}"
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

type DrivenPackets = (
    Option<Vec<u8>>,
    bool,
    Vec<(char, usize, usize)>,
    Vec<(char, String)>,
    usize,
);

fn drive_link_manager_packets(
    init_mgr: &mut LinkManager,
    resp_mgr: &mut LinkManager,
    initial_actions: Vec<LinkManagerAction>,
    initial_source: char,
    rng: &mut dyn Rng,
    max_rounds: usize,
) -> DrivenPackets {
    let mut pending: Vec<(char, LinkManagerAction)> = initial_actions
        .into_iter()
        .map(|a| (initial_source, a))
        .collect();
    let mut rounds = 0;
    let mut received_data = None;
    let mut sender_completed = false;
    let mut progress = Vec::new();
    let mut failures = Vec::new();
    // A streamed Resource, rebuilt from its segments.
    let mut streamed = Vec::new();

    while !pending.is_empty() && rounds < max_rounds {
        rounds += 1;
        let mut next = Vec::new();
        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let pkt = RawPacket::unpack(&raw).unwrap();
            let target_actions = if source == 'i' {
                resp_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    rng,
                )
            } else {
                init_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    rng,
                )
            };
            let target_source = if source == 'i' { 'r' } else { 'i' };
            // Each progress report follows its segment's progress.
            let mut segment_reported = false;
            for action in &target_actions {
                match action {
                    LinkManagerAction::ResourceSegmentProgress {
                        segment_progress,
                        transfer_size,
                        ..
                    } => {
                        assert!(*segment_progress > 0.0 && *segment_progress <= 1.0);
                        assert!(*transfer_size > 0);
                        segment_reported = true;
                    }
                    LinkManagerAction::ResourceProgress { .. }
                    | LinkManagerAction::ResourceStreamProgress { .. } => {
                        assert!(segment_reported, "progress without segment progress");
                    }
                    _ => {}
                }
            }
            for action in &target_actions {
                match action {
                    LinkManagerAction::ResourceReceived { data, .. } => {
                        received_data = Some(data.clone());
                    }
                    LinkManagerAction::ResourceFileReceived { resource, .. } => {
                        received_data = Some(std::fs::read(resource.path()).unwrap());
                    }
                    LinkManagerAction::ResourceSegmentReceived { offset, data, .. } => {
                        // Segments arrive in order, each at most one
                        // efficient segment: the mode's memory bound.
                        assert_eq!(*offset, streamed.len() as u64);
                        assert!(data.len() <= constants::RESOURCE_MAX_EFFICIENT_SIZE);
                        streamed.extend_from_slice(data);
                    }
                    LinkManagerAction::ResourceStreamReceived { resource, .. } => {
                        assert_eq!(resource.size, streamed.len() as u64);
                        received_data = Some(std::mem::take(&mut streamed));
                    }
                    LinkManagerAction::ResourceCompleted { .. } => {
                        sender_completed = true;
                    }
                    LinkManagerAction::ResourceStreamCompleted { .. } => {
                        sender_completed = true;
                    }
                    LinkManagerAction::ResourceProgress {
                        received, total, ..
                    } => {
                        progress.push((target_source, *received, *total));
                    }
                    LinkManagerAction::ResourceFailed { error, .. } => {
                        failures.push((target_source, error.clone()));
                    }
                    LinkManagerAction::ResourceStreamFailed { error, .. } => {
                        failures.push((target_source, format!("{error:?}")));
                    }
                    _ => {}
                }
            }
            next.extend(target_actions.into_iter().map(|a| (target_source, a)));
        }
        pending = next;
    }

    (received_data, sender_completed, progress, failures, rounds)
}

#[test]
fn test_send_resource_auto_compress_option_controls_adv_flag() {
    let data = vec![0x41; 2048];

    let (mut compressed_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let actions =
        compressed_mgr.send_resource_with_auto_compress(&link_id, &data, None, true, &mut rng);
    let adv = first_resource_advertisement(&compressed_mgr, &link_id, &actions);
    assert!(
        adv.flags.compressed,
        "compressible resource should compress"
    );

    let (mut plain_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let actions =
        plain_mgr.send_resource_with_auto_compress(&link_id, &data, None, false, &mut rng);
    let adv = first_resource_advertisement(&plain_mgr, &link_id, &actions);
    assert!(
        !adv.flags.compressed,
        "auto_compress=false should keep resource uncompressed"
    );
}

/// A large incompressible resource goes out uncompressed, without the
/// bzip2 attempt, and a compressible one compressed; both arrive intact.
#[test]
fn large_resource_is_compressed_only_when_compressible() {
    let len = constants::RESOURCE_MAX_EFFICIENT_SIZE + 300 * 1024;
    let mut random = vec![0u8; len];
    OsRng.fill_bytes(&mut random);
    let text: Vec<u8> = b"a resource is split into segments and parts\n"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect();
    for (data, compressed) in [(random, false), (text, true)] {
        let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
        let mut rng = OsRng;
        resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
        let actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);
        let adv = first_resource_advertisement(&init_mgr, &link_id, &actions);
        assert_eq!(adv.flags.compressed, compressed);
        assert_eq!(adv.total_segments, 2);

        let (received, sender_completed, _, failures, rounds) = drive_link_manager_packets(
            &mut init_mgr,
            &mut resp_mgr,
            actions,
            'i',
            &mut rng,
            10_000,
        );
        assert!(
            received.as_ref() == Some(&data),
            "compressed={compressed}: not delivered in {rounds} rounds; failures={failures:?}"
        );
        assert!(sender_completed);
    }
}

#[test]
fn test_send_resource_on_inactive_link() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);

    // Link is Pending, not Active
    let actions = mgr.send_resource(&link_id, b"data", None, &mut rng);
    assert!(actions.is_empty(), "Cannot send resource on inactive link");
}

#[test]
fn test_send_resource_without_session_key_uses_encrypt_fallback_path() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .clear_session_for_testing();

    let actions = init_mgr.send_resource(&link_id, b"data", None, &mut rng);

    assert!(
        actions.is_empty(),
        "without a session key, no advertisement should be emitted"
    );
    assert_eq!(
        init_mgr
            .links
            .get(&link_id)
            .map(|managed| managed.outgoing_resources.len()),
        Some(1)
    );
}

#[test]
fn test_resource_adv_rejected_by_accept_none() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Responder uses default AcceptNone strategy
    // Send resource from initiator
    let data = vec![0xCD; 100];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Deliver advertisement to responder
    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            // AcceptNone: should not produce ResourceReceived, may produce SendPacket (RCL)
            let has_resource_received = resp_actions
                .iter()
                .any(|a| matches!(a, LinkManagerAction::ResourceReceived { .. }));
            assert!(
                !has_resource_received,
                "AcceptNone should not accept resource"
            );
        }
    }
}

#[test]
fn test_resource_adv_accepted_by_accept_all() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Set responder to AcceptAll
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    // Send resource from initiator
    let data = vec![0xCD; 100];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Deliver advertisement to responder
    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            // AcceptAll: should accept and produce a SendPacket (request for parts)
            let has_send = resp_actions
                .iter()
                .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
            assert!(has_send, "AcceptAll should accept and request parts");
        }
    }
}

#[test]
fn test_resource_accept_app_query() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Set responder to AcceptApp
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    // Send resource from initiator
    let data = vec![0xCD; 100];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Deliver advertisement to responder
    let mut got_query = false;
    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            for a in &resp_actions {
                if matches!(a, LinkManagerAction::ResourceAcceptQuery { .. }) {
                    got_query = true;
                }
            }
        }
    }
    assert!(got_query, "AcceptApp should emit ResourceAcceptQuery");
}

#[test]
fn resource_accept_query_reports_the_app_flag() {
    for app_flag in [false, true] {
        let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
        let mut rng = OsRng;
        resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
        let options = ResourceSendOptions {
            auto_compress: false,
            app_flag,
        };
        let adv_actions =
            init_mgr.send_resource_with_options(&link_id, &[0xCD; 100], None, options, &mut rng);
        assert_eq!(
            first_resource_advertisement(&init_mgr, &link_id, &adv_actions).app_flag_set(),
            app_flag
        );
        let mut queried = None;
        for action in &adv_actions {
            if let LinkManagerAction::SendPacket { raw, .. } = action {
                let pkt = RawPacket::unpack(raw).unwrap();
                for a in resp_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                ) {
                    if let LinkManagerAction::ResourceAcceptQuery { app_flag, .. } = a {
                        queried = Some(app_flag);
                    }
                }
            }
        }
        assert_eq!(queried, Some(app_flag));
    }
}

#[test]
fn test_resource_accept_app_accept() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    let data = vec![0xCD; 100];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            for a in &resp_actions {
                if let LinkManagerAction::ResourceAcceptQuery {
                    link_id: lid,
                    resource_hash,
                    ..
                } = a
                {
                    // Accept the resource
                    let accept_actions =
                        resp_mgr.accept_resource(lid, resource_hash, true, &mut rng);
                    // Should produce a SendPacket (request for parts)
                    let has_send = accept_actions
                        .iter()
                        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
                    assert!(
                        has_send,
                        "Accepting resource should produce request for parts"
                    );
                }
            }
        }
    }
}

#[test]
fn test_resource_accept_app_reject() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    let data = vec![0xCD; 100];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            for a in &resp_actions {
                if let LinkManagerAction::ResourceAcceptQuery {
                    link_id: lid,
                    resource_hash,
                    ..
                } = a
                {
                    // Reject the resource
                    let reject_actions =
                        resp_mgr.accept_resource(lid, resource_hash, false, &mut rng);
                    // Rejecting should send a cancel and not request parts
                    // No ResourceReceived should appear
                    let has_resource_received = reject_actions
                        .iter()
                        .any(|a| matches!(a, LinkManagerAction::ResourceReceived { .. }));
                    assert!(!has_resource_received);
                }
            }
        }
    }
}

/// With CPU work folded, a compressed resource is assembled on the driver
/// loop without a receive worker, and an uncompressed resource completing
/// after it on the same link is delivered after it.
#[cfg(not(any(feature = "engine-parallel", feature = "compact-threads")))]
#[test]
fn folded_assembly_keeps_resource_order_on_the_link() {
    use std::collections::VecDeque;
    let (mut sender, mut receiver, link_id) = setup_active_link();
    let mut rng = OsRng;
    receiver.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
    let (wake, _events) = crate::event::channel();
    receiver.set_receive_worker_wake(wake);
    let compressible = vec![0x42; 32 * 1024];
    let plain: Vec<u8> = (0..32 * 1024).map(|i| (i * 131 + 7) as u8).collect();
    let mut queue: VecDeque<(bool, LinkManagerAction)> = VecDeque::new();
    for (data, compress) in [(&compressible, true), (&plain, false)] {
        let actions =
            sender.send_resource_with_auto_compress(&link_id, data, None, compress, &mut rng);
        queue.extend(actions.into_iter().map(|a| (true, a)));
    }
    let mut received = Vec::new();
    let mut saw_folded = false;
    for _ in 0..5000 {
        let Some((from_sender, action)) = queue.pop_front() else {
            if !receiver.has_idle_work() {
                break;
            }
            let actions = receiver.run_idle_work(&mut rng);
            queue.extend(actions.into_iter().map(|a| (false, a)));
            continue;
        };
        saw_folded |= receiver.has_folded_assembly();
        match action {
            LinkManagerAction::SendPacket { raw, .. } => {
                let packet = RawPacket::unpack(&raw).unwrap();
                let target = if from_sender {
                    &mut receiver
                } else {
                    &mut sender
                };
                let actions = target.handle_local_delivery(
                    packet.destination_hash,
                    &raw,
                    packet.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                );
                queue.extend(actions.into_iter().map(|a| (!from_sender, a)));
            }
            LinkManagerAction::ResourceReceived { data, .. } if !from_sender => received.push(data),
            _ => {}
        }
    }
    assert!(
        saw_folded,
        "the compressed resource was assembled on the loop"
    );
    assert!(
        receiver.receive_worker.is_none(),
        "no receive worker thread"
    );
    assert_eq!(received, vec![compressible, plain]);
}

#[test]
fn retried_resource_advertisements_deliver_once() {
    use std::collections::VecDeque;

    // Exercise both synchronous multi-part assembly and compressed worker assembly.
    for compressed in [false, true] {
        let (mut sender, mut receiver, link_id) = setup_active_link();
        let mut rng = OsRng;
        receiver.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);
        let (wake, _events) = crate::event::channel();
        receiver.set_receive_worker_wake(wake);
        let payload = vec![0x42; 32 * 1024];
        let advertisements = sender.send_resource_with_auto_compress(
            &link_id,
            &payload,
            Some(b"operation"),
            compressed,
            &mut rng,
        );
        let raw_adv = advertisements
            .iter()
            .find_map(|a| match a {
                LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
                _ => None,
            })
            .unwrap();
        let mut queue: VecDeque<_> = advertisements.into_iter().map(|a| (true, a)).collect();
        // A stopped receiver can accumulate several sender advertisement retries.
        for _ in 0..3 {
            queue.push_back((
                true,
                LinkManagerAction::SendPacket {
                    raw: raw_adv.clone().into(),
                    dest_type: constants::DESTINATION_LINK,
                    attached_interface: None,
                },
            ));
        }
        let mut delivered = 0;
        let mut proofs = 0;
        let mut repeated_after_part = false;
        for _ in 0..2000 {
            let Some((from_sender, action)) = queue.pop_front() else {
                let ready = receiver.wait_receive_for(&link_id, &mut rng);
                if ready.is_empty() {
                    break;
                }
                queue.extend(ready.into_iter().map(|a| (false, a)));
                continue;
            };
            match action {
                LinkManagerAction::SendPacket { raw, .. } => {
                    let packet = RawPacket::unpack(&raw).unwrap();
                    let target = if from_sender {
                        &mut receiver
                    } else {
                        &mut sender
                    };
                    let actions = target.handle_local_delivery(
                        packet.destination_hash,
                        &raw,
                        packet.packet_hash,
                        rns_core::transport::types::InterfaceId(0),
                        &mut rng,
                    );
                    queue.extend(actions.into_iter().map(|a| (!from_sender, a)));
                    if from_sender
                        && packet.context == constants::CONTEXT_RESOURCE
                        && !repeated_after_part
                    {
                        repeated_after_part = true;
                        // Also retry after progress, including while worker assembly may be pending.
                        queue.push_front((
                            true,
                            LinkManagerAction::SendPacket {
                                raw: raw_adv.clone().into(),
                                dest_type: constants::DESTINATION_LINK,
                                attached_interface: None,
                            },
                        ));
                    }
                }
                LinkManagerAction::ResourceReceived { data, metadata, .. } => {
                    assert!(!from_sender);
                    assert_eq!(data, payload);
                    assert_eq!(metadata.as_deref(), Some(b"operation".as_slice()));
                    delivered += 1;
                }
                LinkManagerAction::ResourceCompleted { .. } if from_sender => proofs += 1,
                LinkManagerAction::ResourceFailed { error, .. } => {
                    panic!("transfer failed: {error}")
                }
                _ => {}
            }
        }
        assert!(queue.is_empty());
        assert!(repeated_after_part);
        assert_eq!(
            delivered, 1,
            "retries must not duplicate application delivery"
        );
        assert_eq!(proofs, 1);
        assert_eq!(
            receiver.links[&link_id].incoming_resources.len()
                + receiver.links[&link_id].concluded_incoming.len(),
            1
        );
        // Once the concluded receiver is dropped, its hash still screens a
        // retry until the next tick.
        receiver.prune_concluded_incoming(&link_id);
        assert!(receiver.links[&link_id].incoming_resources.is_empty());
        assert_eq!(receiver.links[&link_id].concluded_incoming.len(), 1);
        let packet = RawPacket::unpack(&raw_adv).unwrap();
        let actions = receiver.handle_local_delivery(
            packet.destination_hash,
            &raw_adv,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
        assert!(actions.iter().all(|action| !matches!(
            action,
            LinkManagerAction::SendPacket { .. } | LinkManagerAction::ResourceReceived { .. }
        )));
        assert!(receiver.links[&link_id].incoming_resources.is_empty());
    }
}

#[test]
fn retried_resource_advertisements_do_not_repeat_application_approval() {
    let (mut sender, mut receiver, link_id) = setup_active_link();
    let mut rng = OsRng;
    receiver.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
    let actions = sender.send_resource(&link_id, b"first", None, &mut rng);
    let adv = first_resource_advertisement(&receiver, &link_id, &actions).pack(0);
    let first = receiver.handle_resource_adv(&link_id, &adv, &mut rng);
    assert!(matches!(
        first.as_slice(),
        [LinkManagerAction::ResourceAcceptQuery { .. }]
    ));
    for _ in 0..3 {
        assert!(receiver
            .handle_resource_adv(&link_id, &adv, &mut rng)
            .is_empty());
    }
    assert_eq!(receiver.links[&link_id].incoming_resources.len(), 1);
    let actions = sender.send_resource(&link_id, b"second", None, &mut rng);
    let distinct = first_resource_advertisement(&receiver, &link_id, &actions).pack(0);
    assert!(matches!(
        receiver
            .handle_resource_adv(&link_id, &distinct, &mut rng)
            .as_slice(),
        [LinkManagerAction::ResourceAcceptQuery { .. }]
    ));
    assert_eq!(receiver.links[&link_id].incoming_resources.len(), 2);
}

#[test]
fn incoming_resources_per_link_are_capped() {
    use super::resource_handling::MAX_ACTIVE_INCOMING_RESOURCES;

    let (mut sender, mut receiver, link_id) = setup_active_link();
    let mut rng = OsRng;
    receiver.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
    let mut advertise = |sender: &mut LinkManager, receiver: &LinkManager, index: usize| {
        let payload = format!("item {index}");
        let actions = sender.send_resource(&link_id, payload.as_bytes(), None, &mut rng);
        first_resource_advertisement(receiver, &link_id, &actions).pack(0)
    };
    let mut first_hash = None;
    for index in 0..MAX_ACTIVE_INCOMING_RESOURCES {
        let adv = advertise(&mut sender, &receiver, index);
        let actions = receiver.handle_resource_adv(&link_id, &adv, &mut OsRng);
        match actions.as_slice() {
            [LinkManagerAction::ResourceAcceptQuery { resource_hash, .. }] => {
                first_hash.get_or_insert_with(|| resource_hash.clone());
            }
            other => panic!("expected an accept query, got {other:?}"),
        }
    }

    let adv = advertise(&mut sender, &receiver, MAX_ACTIVE_INCOMING_RESOURCES);
    let refused = receiver.handle_resource_adv(&link_id, &adv, &mut OsRng);
    assert!(!refused
        .iter()
        .any(|action| matches!(action, LinkManagerAction::ResourceAcceptQuery { .. })));
    assert!(refused.iter().any(|action| match action {
        LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
            .is_ok_and(|packet| packet.context == constants::CONTEXT_RESOURCE_RCL),
        _ => false,
    }));
    assert_eq!(
        receiver.links[&link_id].incoming_resources.len(),
        MAX_ACTIVE_INCOMING_RESOURCES
    );

    // A finished transfer frees its slot for the next advertisement.
    receiver.accept_resource(&link_id, &first_hash.unwrap(), false, &mut OsRng);
    let adv = advertise(&mut sender, &receiver, MAX_ACTIVE_INCOMING_RESOURCES + 1);
    assert!(matches!(
        receiver
            .handle_resource_adv(&link_id, &adv, &mut OsRng)
            .as_slice(),
        [LinkManagerAction::ResourceAcceptQuery { .. }]
    ));
}

#[test]
fn test_resource_full_transfer() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Set responder to AcceptAll
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    // Small data (fits in single SDU)
    let original_data = b"Hello, Resource Transfer!".to_vec();
    let adv_actions = init_mgr.send_resource(&link_id, &original_data, None, &mut rng);

    // Drive the full transfer protocol between the two managers.
    // Tag each SendPacket with its source ('i' = initiator, 'r' = responder).
    let mut pending: Vec<(char, LinkManagerAction)> =
        adv_actions.into_iter().map(|a| ('i', a)).collect();
    let mut rounds = 0;
    let max_rounds = 50;
    let mut resource_received = false;
    let mut sender_completed = false;

    while !pending.is_empty() && rounds < max_rounds {
        rounds += 1;
        let mut next: Vec<(char, LinkManagerAction)> = Vec::new();

        for (source, action) in pending.drain(..) {
            if let LinkManagerAction::SendPacket { raw, .. } = action {
                let pkt = RawPacket::unpack(&raw).unwrap();

                // Deliver only to the OTHER side
                let target_actions = if source == 'i' {
                    resp_mgr.handle_local_delivery(
                        pkt.destination_hash,
                        &raw,
                        pkt.packet_hash,
                        rns_core::transport::types::InterfaceId(0),
                        &mut rng,
                    )
                } else {
                    init_mgr.handle_local_delivery(
                        pkt.destination_hash,
                        &raw,
                        pkt.packet_hash,
                        rns_core::transport::types::InterfaceId(0),
                        &mut rng,
                    )
                };

                let target_source = if source == 'i' { 'r' } else { 'i' };
                for a in &target_actions {
                    match a {
                        LinkManagerAction::ResourceReceived { data, .. } => {
                            assert_eq!(*data, original_data);
                            resource_received = true;
                        }
                        LinkManagerAction::ResourceCompleted { .. } => {
                            sender_completed = true;
                        }
                        _ => {}
                    }
                }
                next.extend(target_actions.into_iter().map(|a| (target_source, a)));
            }
        }
        pending = next;
    }

    assert!(
        resource_received,
        "Responder should receive resource data (rounds={})",
        rounds
    );
    assert!(
        sender_completed,
        "Sender should get completion proof (rounds={})",
        rounds
    );
}

#[test]
fn resource_app_flag_is_advertised_and_delivered() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    let original_data = b"flagged resource".to_vec();
    let options = ResourceSendOptions {
        auto_compress: false,
        app_flag: true,
    };
    let adv_actions =
        init_mgr.send_resource_with_options(&link_id, &original_data, None, options, &mut rng);
    let adv = first_resource_advertisement(&init_mgr, &link_id, &adv_actions);
    assert!(adv.flags.app_flag);
    let managed = init_mgr.links.get(&link_id).unwrap();
    assert_eq!(
        managed.outgoing_resources[0].advertisement_mdu,
        managed.engine.mdu()
    );

    let mut pending: Vec<(char, LinkManagerAction)> =
        adv_actions.into_iter().map(|a| ('i', a)).collect();
    let mut delivered_flag = None;
    for _ in 0..50 {
        if pending.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for (source, action) in pending.drain(..) {
            if let LinkManagerAction::SendPacket { raw, .. } = action {
                let pkt = RawPacket::unpack(&raw).unwrap();
                let target = if source == 'i' {
                    &mut resp_mgr
                } else {
                    &mut init_mgr
                };
                let actions = target.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                );
                for a in &actions {
                    if let LinkManagerAction::ResourceReceived { data, app_flag, .. } = a {
                        assert_eq!(*data, original_data);
                        delivered_flag = Some(*app_flag);
                    }
                }
                let target_source = if source == 'i' { 'r' } else { 'i' };
                next.extend(actions.into_iter().map(|a| (target_source, a)));
            }
        }
        pending = next;
    }
    assert_eq!(delivered_flag, Some(true));
}

#[test]
fn split_resource_segments_all_carry_the_app_flag() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE + 1024);
    let options = ResourceSendOptions {
        auto_compress: false,
        app_flag: true,
    };
    init_mgr.send_resource_with_options(&link_id, &data, None, options, &mut rng);
    let managed = init_mgr.links.get(&link_id).unwrap();
    assert_eq!(managed.outgoing_resources.len(), 2);
    assert!(managed
        .outgoing_resources
        .iter()
        .all(|sender| sender.flags.split && sender.flags.app_flag));
}

#[test]
fn test_split_resource_advertisement_and_progress_entries() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE + 1024);

    let actions = init_mgr.send_resource_with_auto_compress(&link_id, &data, None, false, &mut rng);
    let adv = first_resource_advertisement(&init_mgr, &link_id, &actions);

    assert!(adv.flags.split);
    assert_eq!(adv.segment_index, 1);
    assert_eq!(adv.total_segments, 2);
    assert_eq!(adv.data_size, data.len() as u64);

    let managed = init_mgr.links.get(&link_id).unwrap();
    assert_eq!(managed.outgoing_splits.len(), 1);
    assert_eq!(
        managed
            .outgoing_resources
            .iter()
            .filter(|sender| sender.flags.split)
            .count(),
        2
    );

    let entries = init_mgr.resource_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].direction, "outgoing");
    assert!(entries[0].total_parts > managed.outgoing_resources[0].total_parts());
    assert_eq!(entries[0].transferred_parts, 0);
}

#[test]
fn test_split_resource_full_transfer_and_monotonic_progress() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    let original_data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE + 2048);
    let initial_actions =
        init_mgr.send_resource_with_auto_compress(&link_id, &original_data, None, false, &mut rng);

    let (received_data, sender_completed, progress, failures, rounds) = drive_link_manager_packets(
        &mut init_mgr,
        &mut resp_mgr,
        initial_actions,
        'i',
        &mut rng,
        10_000,
    );

    assert!(
            received_data.as_ref().is_some_and(|data| data == &original_data),
            "split transfer did not deliver payload in {rounds} rounds; sender_completed={sender_completed}; failures={failures:?}; last_progress={:?}; init_entries={:?}; resp_entries={:?}",
            progress.last(),
            init_mgr.resource_entries(),
            resp_mgr.resource_entries()
        );
    assert!(
        sender_completed,
        "sender did not complete in {rounds} rounds"
    );
    assert!(
        progress
            .iter()
            .any(|(_, received, total)| received == total),
        "expected final progress update"
    );

    let mut init_last = 0;
    let mut resp_last = 0;
    for (side, received, total) in progress {
        assert!(received <= total);
        match side {
            'i' => {
                assert!(
                    received >= init_last,
                    "initiator progress regressed from {init_last} to {received}"
                );
                init_last = received;
            }
            'r' => {
                assert!(
                    received >= resp_last,
                    "responder progress regressed from {resp_last} to {received}"
                );
                resp_last = received;
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn test_split_resource_accept_app_queries_only_first_segment() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    let original_data = deterministic_bytes(constants::RESOURCE_MAX_EFFICIENT_SIZE + 1024);
    let adv_actions =
        init_mgr.send_resource_with_auto_compress(&link_id, &original_data, None, false, &mut rng);
    let adv_raw = extract_any_send_packet(&adv_actions);
    let adv_pkt = RawPacket::unpack(&adv_raw).unwrap();
    let query_actions = resp_mgr.handle_local_delivery(
        adv_pkt.destination_hash,
        &adv_raw,
        adv_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let queries: Vec<_> = query_actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::ResourceAcceptQuery { resource_hash, .. } => {
                Some(resource_hash.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(queries.len(), 1);

    let accept_actions = resp_mgr.accept_resource(&link_id, &queries[0], true, &mut rng);
    let (received_data, sender_completed, _progress, failures, rounds) = drive_link_manager_packets(
        &mut init_mgr,
        &mut resp_mgr,
        accept_actions,
        'r',
        &mut rng,
        10_000,
    );

    assert!(
        failures.is_empty(),
        "split AcceptApp transfer failed: {failures:?}"
    );
    assert!(
        received_data
            .as_ref()
            .is_some_and(|data| data == &original_data),
        "split AcceptApp transfer did not deliver in {rounds} rounds"
    );
    assert!(sender_completed);
}

pub(super) fn deliver_cancel_packet(
    manager: &mut LinkManager,
    raw: &[u8],
) -> Vec<LinkManagerAction> {
    let packet = RawPacket::unpack(raw).unwrap();
    manager.handle_local_delivery(
        packet.destination_hash,
        raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    )
}

#[test]
fn resource_cancellation_rejects_unauthenticated_malformed_and_unknown_targets() {
    for context in [
        constants::CONTEXT_RESOURCE_ICL,
        constants::CONTEXT_RESOURCE_RCL,
    ] {
        let (mut sender, mut receiver, link) = setup_active_link();
        receiver.set_resource_strategy(&link, ResourceStrategy::AcceptAll);
        for body in [b"first".as_slice(), b"second".as_slice()] {
            let adv = sender.send_resource(&link, body, None, &mut OsRng);
            deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&adv));
        }
        let hash = sender.links[&link].outgoing_resources[0].resource_hash;
        let (peer, target) = if context == constants::CONTEXT_RESOURCE_ICL {
            (&sender, &mut receiver)
        } else {
            (&receiver, &mut sender)
        };
        let mut packets = vec![extract_any_send_packet(
            &peer.build_link_packet(&link, context, &hash),
        )];
        let mut tampered =
            extract_any_send_packet(&peer.send_on_link(&link, &hash, context, &mut OsRng));
        *tampered.last_mut().unwrap() ^= 1;
        packets.push(tampered);
        for payload in [vec![], vec![1; 31], vec![1; 33], vec![1; 32]] {
            packets.push(extract_any_send_packet(
                &peer.send_on_link(&link, &payload, context, &mut OsRng),
            ));
        }
        for raw in packets {
            let actions = deliver_cancel_packet(target, &raw);
            assert!(
                !actions
                    .iter()
                    .any(|a| matches!(a, LinkManagerAction::ResourceFailed { .. })),
                "invalid cancellation must not fail a transfer (context={context})"
            );
            assert_eq!(target.resource_transfer_count(), 2);
        }
    }
}

#[test]
fn resource_cancellation_is_scoped_and_duplicate_cancellation_is_inert() {
    for context in [
        constants::CONTEXT_RESOURCE_ICL,
        constants::CONTEXT_RESOURCE_RCL,
    ] {
        let (mut sender, mut receiver, link) = setup_active_link();
        receiver.set_resource_strategy(&link, ResourceStrategy::AcceptAll);
        let first = sender.send_resource(&link, b"cancel this", None, &mut OsRng);
        deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&first));
        let survivor = b"keep this transfer";
        let second = sender.send_resource(&link, survivor, None, &mut OsRng);
        let requests = deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&second));
        let hash = sender.links[&link].outgoing_resources[0].resource_hash;
        let survivor_hash = sender.links[&link].outgoing_resources[1].resource_hash;
        let (peer, target) = if context == constants::CONTEXT_RESOURCE_ICL {
            (&sender, &mut receiver)
        } else {
            (&receiver, &mut sender)
        };
        let raw = extract_any_send_packet(&peer.send_on_link(&link, &hash, context, &mut OsRng));
        let actions = deliver_cancel_packet(target, &raw);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, LinkManagerAction::ResourceFailed { .. }))
                .count(),
            1
        );
        assert_eq!(target.resource_transfer_count(), 1);
        assert!(deliver_cancel_packet(target, &raw).is_empty());
        if context == constants::CONTEXT_RESOURCE_ICL {
            assert_eq!(
                target.links[&link].incoming_resources[0].resource_hash,
                survivor_hash
            );
        } else {
            assert_eq!(
                target.links[&link].outgoing_resources[0].resource_hash,
                survivor_hash
            );
        }
        let (data, completed, _, failures, _) =
            drive_link_manager_packets(&mut sender, &mut receiver, requests, 'r', &mut OsRng, 100);
        assert_eq!(data.as_deref(), Some(survivor.as_slice()));
        assert!(completed);
        assert!(failures.is_empty());
    }
}

#[test]
fn resource_cancellation_cleans_only_matching_split_storage_and_stream() {
    for streaming in [false, true] {
        let (mut sender, mut receiver, link) = setup_active_link();
        receiver.set_resource_strategy(&link, ResourceStrategy::AcceptAll);
        let directory = tempfile::tempdir().unwrap();
        receiver.set_resource_receive_mode(
            &link,
            ResourceReceiveMode::TemporaryFile {
                directory: directory.path().to_owned(),
                max_bytes: None,
            },
        );
        let length = constants::RESOURCE_MAX_EFFICIENT_SIZE + 16;
        for id in 0..2 {
            let data = vec![42 + id as u8; length];
            let adv = if streaming {
                sender.send_resource_stream(
                    &link,
                    ResourceTransferId(id),
                    Box::new(std::io::Cursor::new(data)),
                    length as u64,
                    None,
                    false,
                    &mut OsRng,
                )
            } else {
                sender.send_resource_with_auto_compress(&link, &data, None, false, &mut OsRng)
            };
            deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&adv));
        }
        let hashes: Vec<_> = receiver.links[&link]
            .incoming_resources
            .iter()
            .map(|r| r.resource_hash.clone())
            .collect();
        let original: Vec<_> = receiver.links[&link]
            .incoming_resources
            .iter()
            .map(|r| LinkManager::resource_hash_key(&r.original_hash).unwrap())
            .collect();
        let paths: Vec<_> = original
            .iter()
            .map(
                |hash| match &receiver.links[&link].incoming_splits[hash].storage {
                    IncomingSplitStorage::File { path, .. } => path.clone(),
                    _ => panic!("expected file storage"),
                },
            )
            .collect();
        let icl = extract_any_send_packet(&sender.send_on_link(
            &link,
            &hashes[0],
            constants::CONTEXT_RESOURCE_ICL,
            &mut OsRng,
        ));
        let actions = deliver_cancel_packet(&mut receiver, &icl);
        // The cancelled transfer fails and, as upstream, answers with RCL.
        assert_eq!(actions.len(), 2);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, LinkManagerAction::ResourceFailed { .. }))
                .count(),
            1
        );
        assert!(!paths[0].exists());
        assert!(paths[1].exists());
        assert_eq!(receiver.links[&link].incoming_splits.len(), 1);
        assert!(receiver.links[&link]
            .incoming_splits
            .contains_key(&original[1]));
        let rcl = extract_any_send_packet(&receiver.send_on_link(
            &link,
            &hashes[0],
            constants::CONTEXT_RESOURCE_RCL,
            &mut OsRng,
        ));
        let actions = deliver_cancel_packet(&mut sender, &rcl);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, LinkManagerAction::ResourceFailed { .. }))
                .count(),
            1
        );
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(
                    a,
                    LinkManagerAction::ResourceStreamFailed {
                        transfer_id: ResourceTransferId(0),
                        ..
                    }
                ))
                .count(),
            usize::from(streaming)
        );
        assert!(deliver_cancel_packet(&mut sender, &rcl).is_empty());
        assert_eq!(sender.links[&link].outgoing_splits.len(), 1);
        assert!(sender.links[&link]
            .outgoing_resources
            .iter()
            .all(|r| r.original_hash == original[1]));
        assert_eq!(
            sender.links[&link].outgoing_resources.len(),
            if streaming { 1 } else { 2 }
        );
        assert_eq!(
            sender.links[&link].outgoing_streams.len(),
            usize::from(streaming)
        );
        if streaming {
            assert!(sender.links[&link]
                .outgoing_streams
                .contains_key(&original[1]));
        }
    }
}

#[test]
fn resource_cancellation_preserves_unrelated_pending_requests() {
    for context in [
        constants::CONTEXT_RESOURCE_ICL,
        constants::CONTEXT_RESOURCE_RCL,
    ] {
        let (mut sender, mut receiver, link) = setup_active_link();
        receiver.set_resource_strategy(&link, ResourceStrategy::AcceptAll);
        for id in 1..=2 {
            let adv = sender.send_resource(&link, &[id], None, &mut OsRng);
            deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&adv));
        }
        let hash = sender.links[&link].outgoing_resources[0].resource_hash;
        let (peer, target) = if context == constants::CONTEXT_RESOURCE_ICL {
            (&sender, &mut receiver)
        } else {
            (&receiver, &mut sender)
        };
        let managed = target.links.get_mut(&link).unwrap();
        for (index, id) in [1u8, 2].into_iter().enumerate() {
            managed.pending_requests.insert(
                [id; 16],
                PendingRequest {
                    deadline: None,
                    max_response_size: None,
                    timeout: None,
                },
            );
            if context == constants::CONTEXT_RESOURCE_ICL {
                managed.incoming_resources[index].flags.is_response = true;
                managed.incoming_resources[index].request_id = Some(vec![id; 16]);
            } else {
                managed.outgoing_resources[index].flags.is_request = true;
                managed.outgoing_resources[index].request_id = Some(vec![id; 16]);
            }
        }
        let raw = extract_any_send_packet(&peer.send_on_link(&link, &hash, context, &mut OsRng));
        deliver_cancel_packet(target, &raw);
        assert!(!target.links[&link].pending_requests.contains_key(&[1; 16]));
        assert!(target.links[&link].pending_requests.contains_key(&[2; 16]));
    }
}

#[test]
fn resource_cancellation_on_storage_failure_names_the_failed_resource() {
    let (mut sender, mut receiver, link) = setup_active_link();
    receiver.set_resource_strategy(&link, ResourceStrategy::AcceptAll);
    let directory = tempfile::tempdir().unwrap();
    let blocked = directory.path().join("not-a-directory");
    std::fs::write(&blocked, b"block file creation").unwrap();
    receiver.set_resource_receive_mode(
        &link,
        ResourceReceiveMode::TemporaryFile {
            directory: blocked,
            max_bytes: None,
        },
    );
    let adv = sender.send_resource(&link, b"fails to store", None, &mut OsRng);
    let requests = deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&adv));
    let hash = sender.links[&link].outgoing_resources[0].resource_hash;
    sender.send_resource(&link, b"unrelated", None, &mut OsRng);
    let parts = deliver_cancel_packet(&mut sender, &extract_any_send_packet(&requests));
    let actions = deliver_cancel_packet(&mut receiver, &extract_any_send_packet(&parts));
    let cancellation = actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => {
                let packet = RawPacket::unpack(raw).unwrap();
                (packet.context == constants::CONTEXT_RESOURCE_RCL).then_some((raw, packet))
            }
            _ => None,
        })
        .expect("storage failure must cancel the Resource");
    assert_eq!(
        sender.links[&link]
            .engine
            .decrypt(cancellation.1.data())
            .unwrap(),
        hash
    );
    deliver_cancel_packet(&mut sender, cancellation.0);
    assert_eq!(sender.links[&link].outgoing_resources.len(), 1);
    assert_ne!(
        sender.links[&link].outgoing_resources[0].resource_hash,
        hash
    );
}

#[test]
fn test_resource_cancel_icl() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    // Use large data so transfer is multi-part
    let data = vec![0xAB; 2000];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Deliver advertisement — responder accepts and sends request
    for action in &adv_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
        }
    }

    // Verify there are incoming resources on the responder
    assert!(!resp_mgr
        .links
        .get(&link_id)
        .unwrap()
        .incoming_resources
        .is_empty());

    // Simulate ICL (cancel from initiator side) by calling handle_resource_icl
    let hash = resp_mgr.links[&link_id].incoming_resources[0]
        .resource_hash
        .clone();
    let icl_actions = resp_mgr.handle_resource_icl(&link_id, &hash, &mut rng);

    // Should have resource failed
    let has_failed = icl_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ResourceFailed { .. }));
    assert!(has_failed, "ICL should produce ResourceFailed");
    // And, as upstream cancels the incoming resource in turn, answer with
    // RESOURCE_RCL naming it.
    let rcl: Vec<_> = icl_actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw).ok(),
            _ => None,
        })
        .filter(|p| p.context == constants::CONTEXT_RESOURCE_RCL)
        .collect();
    assert_eq!(rcl.len(), 1);
    let link = &resp_mgr.links[&link_id];
    assert_eq!(link.engine.decrypt(rcl[0].data()).unwrap(), hash);
}

#[test]
fn test_resource_cancel_rcl() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Create a resource sender
    let data = vec![0xAB; 2000];
    init_mgr.send_resource(&link_id, &data, None, &mut rng);

    // Verify there are outgoing resources
    assert!(!init_mgr
        .links
        .get(&link_id)
        .unwrap()
        .outgoing_resources
        .is_empty());

    // Simulate RCL (cancel from receiver side)
    let hash = init_mgr.links[&link_id].outgoing_resources[0].resource_hash;
    let rcl_actions = init_mgr.handle_resource_rcl(&link_id, &hash);

    let has_failed = rcl_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ResourceFailed { .. }));
    assert!(has_failed, "RCL should produce ResourceFailed");
}

#[test]
fn test_cancel_all_resources_clears_active_transfers() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let actions = init_mgr.send_resource(&link_id, b"resource body", None, &mut rng);
    assert!(!actions.is_empty());
    assert_eq!(init_mgr.resource_transfer_count(), 1);

    let cancel_actions = init_mgr.cancel_all_resources(&mut rng);

    assert_eq!(init_mgr.resource_transfer_count(), 0);
    assert!(cancel_actions.iter().any(|action| match action {
        LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
            .map(|packet| packet.context == constants::CONTEXT_RESOURCE_ICL)
            .unwrap_or(false),
        _ => false,
    }));

    let duplicate_cancel_actions = init_mgr.cancel_all_resources(&mut rng);
    assert!(duplicate_cancel_actions.is_empty());
    assert_eq!(init_mgr.resource_transfer_count(), 0);
}

#[test]
fn cancel_all_resources_cancels_every_simultaneous_transfer() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    for index in 0..4 {
        let advertisement = init_mgr.send_resource(
            &link_id,
            format!("initiator resource {index}").as_bytes(),
            None,
            &mut rng,
        );
        let raw = extract_any_send_packet(&advertisement);
        let packet = RawPacket::unpack(&raw).unwrap();
        resp_mgr.handle_local_delivery(
            packet.destination_hash,
            &raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );

        let advertisement = resp_mgr.send_resource(
            &link_id,
            format!("responder resource {index}").as_bytes(),
            None,
            &mut rng,
        );
        let raw = extract_any_send_packet(&advertisement);
        let packet = RawPacket::unpack(&raw).unwrap();
        init_mgr.handle_local_delivery(
            packet.destination_hash,
            &raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
    }

    assert_eq!(init_mgr.resource_transfer_count(), 8);
    assert_eq!(resp_mgr.resource_transfer_count(), 8);

    for manager in [&mut init_mgr, &mut resp_mgr] {
        let actions = manager.cancel_all_resources(&mut rng);
        let cancellation_contexts: Vec<u8> = actions
            .iter()
            .filter_map(|action| match action {
                LinkManagerAction::SendPacket { raw, .. } => {
                    RawPacket::unpack(raw).ok().map(|packet| packet.context)
                }
                _ => None,
            })
            .filter(|context| {
                matches!(
                    *context,
                    constants::CONTEXT_RESOURCE_ICL | constants::CONTEXT_RESOURCE_RCL
                )
            })
            .collect();

        assert_eq!(manager.resource_transfer_count(), 0);
        assert_eq!(
            cancellation_contexts
                .iter()
                .filter(|context| **context == constants::CONTEXT_RESOURCE_ICL)
                .count(),
            4
        );
        assert_eq!(
            cancellation_contexts
                .iter()
                .filter(|context| **context == constants::CONTEXT_RESOURCE_RCL)
                .count(),
            4
        );
    }
}

#[test]
fn cancelling_stream_reports_one_terminal_failure() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let transfer_id = ResourceTransferId(42);
    let length = constants::RESOURCE_MAX_EFFICIENT_SIZE as u64 + 1;
    init_mgr.send_resource_stream(
        &link_id,
        transfer_id,
        Box::new(std::io::Cursor::new(vec![0x5a; length as usize])),
        length,
        None,
        false,
        &mut rng,
    );

    let actions = init_mgr.cancel_all_resources(&mut rng);
    assert_eq!(
        actions
            .iter()
            .filter(|action| matches!(
                action,
                LinkManagerAction::ResourceStreamFailed {
                    transfer_id: failed,
                    error: ResourceTransferError::Cancelled,
                    ..
                } if *failed == transfer_id
            ))
            .count(),
        1
    );
    assert_eq!(init_mgr.resource_transfer_count(), 0);
}

#[test]
fn receiver_cancel_sends_rcl_while_active_and_closed_cleanup_is_local_only() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);

    let advertisement = init_mgr.send_resource(&link_id, b"incoming body", None, &mut rng);
    let raw = extract_any_send_packet(&advertisement);
    let packet = RawPacket::unpack(&raw).unwrap();
    resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert_eq!(resp_mgr.resource_transfer_count(), 1);
    let active_cancel = resp_mgr.cancel_all_resources(&mut rng);
    assert_eq!(resp_mgr.resource_transfer_count(), 0);
    assert!(active_cancel.iter().any(|action| match action {
        LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
            .map(|packet| packet.context == constants::CONTEXT_RESOURCE_RCL)
            .unwrap_or(false),
        _ => false,
    }));
    let duplicate_cancel = resp_mgr.cancel_all_resources(&mut rng);
    assert!(duplicate_cancel.is_empty());
    assert_eq!(resp_mgr.resource_transfer_count(), 0);

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptApp);
    let advertisement = init_mgr.send_resource(&link_id, b"second body", None, &mut rng);
    let raw = extract_any_send_packet(&advertisement);
    let packet = RawPacket::unpack(&raw).unwrap();
    resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    resp_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .handle_teardown();
    let closed_cancel = resp_mgr.cancel_all_resources(&mut rng);
    assert_eq!(resp_mgr.resource_transfer_count(), 0);
    assert!(!closed_cancel
        .iter()
        .any(|action| matches!(action, LinkManagerAction::SendPacket { .. })));
}

#[test]
fn stale_sender_cancel_cleans_up_without_icl() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr.send_resource(&link_id, b"stale transfer", None, &mut rng);
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .tick(time::now() + 100_000.0);
    assert_eq!(init_mgr.link_state(&link_id), Some(LinkState::Stale));

    let actions = init_mgr.cancel_all_resources(&mut rng);
    assert_eq!(init_mgr.resource_transfer_count(), 0);
    assert!(!actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::SendPacket { .. })));
}

#[test]
fn test_resource_tick_cleans_up() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let data = vec![0xAB; 100];
    init_mgr.send_resource(&link_id, &data, None, &mut rng);

    assert!(!init_mgr
        .links
        .get(&link_id)
        .unwrap()
        .outgoing_resources
        .is_empty());

    // Cancel the sender to make it Complete
    let hash = init_mgr.links[&link_id].outgoing_resources[0].resource_hash;
    init_mgr.handle_resource_rcl(&link_id, &hash);

    // Tick should clean up completed resources
    init_mgr.tick(&mut rng);

    assert!(
        init_mgr
            .links
            .get(&link_id)
            .unwrap()
            .outgoing_resources
            .is_empty(),
        "Tick should clean up completed/failed outgoing resources"
    );
}

#[test]
fn test_build_link_packet() {
    let (init_mgr, _resp_mgr, link_id) = setup_active_link();

    let actions = init_mgr.build_link_packet(&link_id, constants::CONTEXT_RESOURCE, b"test data");
    assert_eq!(actions.len(), 1);
    if let LinkManagerAction::SendPacket { raw, dest_type, .. } = &actions[0] {
        let pkt = RawPacket::unpack(raw).unwrap();
        assert_eq!(pkt.context, constants::CONTEXT_RESOURCE);
        assert_eq!(*dest_type, constants::DESTINATION_LINK);
    } else {
        panic!("Expected SendPacket");
    }
}

#[test]
fn link_traffic_accounting_uses_ciphertext_data_once() {
    let (mut initiator, mut responder, link_id) = setup_active_link();
    let before_tx = initiator.links[&link_id].engine.tx_packets();
    let before_tx_bytes = initiator.links[&link_id].engine.tx_bytes();
    let before_rx = responder.links[&link_id].engine.rx_packets();
    let before_rx_bytes = responder.links[&link_id].engine.rx_bytes();
    let actions = initiator.send_on_link(
        &link_id,
        b"short plaintext",
        constants::CONTEXT_NONE,
        &mut OsRng,
    );
    let raw = actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .unwrap();
    let packet = RawPacket::unpack(&raw).unwrap();
    assert!(packet.data().len() > b"short plaintext".len());

    initiator.record_outbound_packet(&packet);
    assert_eq!(initiator.links[&link_id].engine.tx_packets(), before_tx + 1);
    assert_eq!(
        initiator.links[&link_id].engine.tx_bytes(),
        before_tx_bytes + packet.data().len() as u64
    );

    responder.handle_local_delivery(
        link_id,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(1),
        &mut OsRng,
    );
    assert_eq!(responder.links[&link_id].engine.rx_packets(), before_rx + 1);
    assert_eq!(
        responder.links[&link_id].engine.rx_bytes(),
        before_rx_bytes + packet.data().len() as u64
    );
}

#[test]
fn test_build_link_packet_returns_empty_when_mtu_too_small() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    init_mgr.set_link_mtu(&link_id, 84);

    let actions = init_mgr.build_link_packet(&link_id, constants::CONTEXT_RESOURCE, &[0xAA; 200]);
    assert!(actions.is_empty(), "oversized packet should not be built");
}

#[test]
fn test_process_resource_actions_encrypted_variants_drop_on_encrypt_failure() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .clear_session_for_testing();

    let cases = vec![
        ResourceAction::SendAdvertisement(vec![1, 2, 3]),
        ResourceAction::SendRequest(vec![4, 5, 6]),
        ResourceAction::SendHmu(vec![7, 8, 9]),
        ResourceAction::SendCancelInitiator(vec![13, 14, 15]),
        ResourceAction::SendCancelReceiver(vec![16, 17, 18]),
    ];

    for action in cases {
        let out = init_mgr.process_resource_actions(&link_id, vec![action], &mut rng);
        assert!(
            out.is_empty(),
            "encrypt failure should suppress packet emission"
        );
    }
}

#[test]
fn test_resource_proof_is_raw_proof_packet() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let proof = vec![0x22; 64];

    let out = init_mgr.process_resource_actions(
        &link_id,
        vec![ResourceAction::SendProof(proof.clone())],
        &mut rng,
    );
    let raw = extract_any_send_packet(&out);
    let pkt = RawPacket::unpack(&raw).unwrap();

    assert_eq!(pkt.flags.packet_type, constants::PACKET_TYPE_PROOF);
    assert_eq!(pkt.context, constants::CONTEXT_RESOURCE_PRF);
    assert_eq!(pkt.data(), proof);
}

// ====================================================================
// Phase 8b: Channel message & data callback tests
// ====================================================================

#[test]
fn test_channel_message_delivery() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Send channel message from initiator
    let chan_actions = init_mgr
        .send_channel_message(&link_id, 42, b"channel data", &mut rng)
        .expect("active link channel send should succeed");
    assert!(!chan_actions.is_empty());

    // Deliver to responder
    let mut got_channel_msg = false;
    for action in &chan_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            let resp_actions = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            for a in &resp_actions {
                if let LinkManagerAction::ChannelMessageReceived {
                    msgtype, payload, ..
                } = a
                {
                    assert_eq!(*msgtype, 42);
                    assert_eq!(*payload, b"channel data");
                    got_channel_msg = true;
                }
            }
        }
    }
    assert!(got_channel_msg, "Responder should receive channel message");
}

#[test]
fn test_channel_send_fails_and_frees_its_sequence_when_encrypt_fails() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .clear_session_for_testing();

    let err = init_mgr
        .send_channel_message(&link_id, 42, b"channel data", &mut rng)
        .expect_err("a message that cannot be sent must be reported");
    assert_eq!(err, crate::ChannelSendError::NotReady);

    let link = &init_mgr.links[&link_id];
    assert!(
        link.pending_channel_packets.is_empty(),
        "failed packet encryption must not track a pending channel proof"
    );
    assert_eq!(
        link.channel.as_ref().unwrap().outstanding(),
        0,
        "the unsent message must not hold a sequence"
    );
    assert_eq!((link.channel_send_ok, link.channel_send_not_ready), (0, 1));
}

#[test]
fn test_channel_resend_that_cannot_be_sent_stays_tracked_for_a_retry() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr
        .send_channel_message(&link_id, 42, b"channel data", &mut rng)
        .expect("first send should succeed");
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .clear_session_for_testing();

    let actions = time_out(&mut init_mgr, &link_id, 0);
    assert!(sent_sizes(&actions).is_empty());

    let channel = init_mgr.links[&link_id].channel.as_ref().unwrap();
    assert_eq!(channel.outstanding(), 1, "the envelope must not be dropped");
    assert_eq!(channel.get_tries(0), Some(2));
    // Still unsendable when its tries run out, the link goes down as on
    // any exhausted retries.
    let mut torn_down = false;
    for _ in 0..rns_core::constants::CHANNEL_MAX_TRIES {
        let actions = time_out(&mut init_mgr, &link_id, 0);
        torn_down |= closed_reason(&actions, &link_id).is_some();
    }
    assert!(torn_down);
    assert_eq!(init_mgr.link_state(&link_id), Some(LinkState::Closed));
}

#[test]
fn channel_packet_ahead_of_the_receive_window_is_not_proven() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    // Whether the responder proves the CHANNEL packet carrying `sequence`.
    let mut proven = |sequence: u16| {
        let envelope = rns_core::channel::envelope::pack_envelope(42, sequence, b"data");
        let actions = init_mgr.process_channel_actions(
            &link_id,
            vec![rns_core::channel::ChannelAction::SendOnLink {
                raw: envelope,
                sequence,
                resend: false,
            }],
            &mut rng,
        );
        let raw = extract_any_send_packet(&actions);
        let pkt = RawPacket::unpack(&raw).unwrap();
        resp_mgr
            .handle_local_delivery(
                pkt.destination_hash,
                &raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            )
            .iter()
            .any(|action| match action {
                LinkManagerAction::SendPacket { raw, .. } => {
                    RawPacket::unpack(raw).unwrap().flags.packet_type
                        == constants::PACKET_TYPE_PROOF
                }
                _ => false,
            })
    };

    let beyond = rns_core::constants::CHANNEL_WINDOW_MAX_FAST + 1;
    assert!(!proven(beyond), "a dropped message must be resent");
    assert!(proven(1), "a message within the window is proven");
    assert!(proven(1), "so is a duplicate");
    assert!(proven(0));
    assert!(proven(0), "and one already delivered");
}

#[test]
fn test_channel_proof_reopens_send_window() {
    let (mut init_mgr, resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    init_mgr
        .send_channel_message(&link_id, 42, b"first", &mut rng)
        .expect("first send should succeed");
    init_mgr
        .send_channel_message(&link_id, 42, b"second", &mut rng)
        .expect("second send should succeed");

    let err = init_mgr
        .send_channel_message(&link_id, 42, b"third", &mut rng)
        .expect_err("third send should hit the initial channel window");
    assert_eq!(err, crate::ChannelSendError::NotReady);

    let queued_packets = init_mgr
        .links
        .get(&link_id)
        .unwrap()
        .pending_channel_packets
        .clone();
    assert_eq!(queued_packets.len(), 2);
    for tracked_hash in queued_packets.keys().take(1) {
        let mut proof_data = Vec::with_capacity(96);
        proof_data.extend_from_slice(tracked_hash);
        proof_data.extend_from_slice(
            &resp_mgr.links[&link_id]
                .engine
                .sign_packet_hash(tracked_hash),
        );
        let flags = PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_PROOF,
        };
        let proof = RawPacket::pack(
            flags,
            0,
            &link_id,
            None,
            constants::CONTEXT_NONE,
            &proof_data,
        )
        .expect("proof packet should pack");
        let ack_actions = init_mgr.handle_local_delivery(
            link_id,
            &proof.raw,
            proof.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
        // The proof frees a channel slot and is reported for the packet's
        // receipt; nothing is sent.
        assert!(
            matches!(
                ack_actions.as_slice(),
                [LinkManagerAction::PacketProved { link_id: proved, packet_hash }]
                    if *proved == link_id && packet_hash == tracked_hash
            ),
            "unexpected actions: {ack_actions:?}"
        );
    }

    init_mgr
        .send_channel_message(&link_id, 42, b"third", &mut rng)
        .expect("proof should free one channel slot");
}

#[cfg(feature = "engine-parallel")]
#[test]
fn link_proofs_verified_on_the_pool_reopen_the_window_and_bad_ones_do_not() {
    let (mut init_mgr, resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let (wake, events) = crate::event::channel();
    init_mgr.set_receive_worker_wake(wake);
    init_mgr.set_proof_verify_threads(ProofVerifyThreads::Fixed(2));

    for payload in [&b"first"[..], b"second"] {
        init_mgr
            .send_channel_message(&link_id, 42, payload, &mut rng)
            .unwrap();
    }
    let tracked: Vec<[u8; 32]> = init_mgr.links[&link_id]
        .pending_channel_packets
        .keys()
        .copied()
        .collect();
    assert_eq!(tracked.len(), 2);
    // The first proof is the peer's; the second is signed with the wrong key.
    let signers = [
        &resp_mgr.links[&link_id].engine,
        &init_mgr.links[&link_id].engine,
    ];
    let proofs: Vec<_> = tracked
        .iter()
        .zip(signers)
        .map(|(hash, signer)| {
            let mut data = hash.to_vec();
            data.extend_from_slice(&signer.sign_packet_hash(hash));
            let flags = PacketFlags {
                header_type: constants::HEADER_1,
                context_flag: constants::FLAG_UNSET,
                transport_type: constants::TRANSPORT_BROADCAST,
                destination_type: constants::DESTINATION_LINK,
                packet_type: constants::PACKET_TYPE_PROOF,
            };
            RawPacket::pack(flags, 0, &link_id, None, constants::CONTEXT_NONE, &data).unwrap()
        })
        .collect();
    for proof in &proofs {
        let actions = init_mgr.handle_local_delivery(
            link_id,
            &proof.raw,
            proof.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
        assert!(actions.is_empty());
    }
    // Nothing is settled before the pool's verdicts are taken.
    assert_eq!(init_mgr.links[&link_id].pending_channel_packets.len(), 2);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut wakes = 0;
    while init_mgr.links[&link_id].channel_proofs_received == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "no verdict from the pool"
        );
        if events
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_ok()
        {
            wakes += 1;
        }
        init_mgr
            .poll_proof_pool(&mut rng)
            .expect("the pool is running");
    }
    // Let the bad proof's verdict arrive too.
    std::thread::sleep(std::time::Duration::from_millis(100));
    init_mgr.poll_proof_pool(&mut rng);
    assert!(wakes >= 1);
    let link = &init_mgr.links[&link_id];
    assert_eq!(link.channel_proofs_received, 1);
    assert_eq!(link.pending_channel_packets.len(), 1);
    assert!(link.pending_channel_packets.contains_key(&tracked[1]));
    init_mgr
        .send_channel_message(&link_id, 42, b"third", &mut rng)
        .expect("the verified proof frees one channel slot");
}

#[cfg(feature = "engine-parallel")]
#[test]
fn link_proofs_signed_on_the_pool_go_out_once_signed_and_verify() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let (wake, events) = crate::event::channel();
    resp_mgr.set_receive_worker_wake(wake);
    resp_mgr.set_proof_verify_threads(ProofVerifyThreads::Fixed(1));

    let sent = init_mgr
        .send_channel_message(&link_id, 42, b"signed elsewhere", &mut rng)
        .unwrap();
    let raw = extract_any_send_packet(&sent);
    let packet = RawPacket::unpack(&raw).unwrap();
    let received = resp_mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let is_proof = |action: &LinkManagerAction| {
        matches!(action, LinkManagerAction::SendPacket { raw, .. }
            if RawPacket::unpack(raw).is_ok_and(|p| p.flags.packet_type == constants::PACKET_TYPE_PROOF))
    };
    assert!(received
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ChannelMessageReceived { .. })));
    assert!(
        !received.iter().any(is_proof),
        "the proof waits for the pool's signature"
    );

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let proof_raw = loop {
        assert!(
            std::time::Instant::now() < deadline,
            "no signature from the pool"
        );
        let _ = events.recv_timeout(std::time::Duration::from_millis(50));
        let actions = resp_mgr
            .poll_proof_pool(&mut rng)
            .expect("the pool is running");
        if let Some(LinkManagerAction::SendPacket { raw, .. }) =
            actions.iter().find(|a| is_proof(a))
        {
            break raw.clone();
        }
    };
    let proof = RawPacket::unpack(&proof_raw).unwrap();
    init_mgr.handle_local_delivery(
        proof.destination_hash,
        &proof_raw,
        proof.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert_eq!(init_mgr.links[&link_id].channel_proofs_received, 1);
    assert!(init_mgr.links[&link_id].pending_channel_packets.is_empty());
}

#[test]
fn responder_channel_message_receives_initiator_delivery_proof() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let sent = resp_mgr
        .send_channel_message(&link_id, 42, b"final server message", &mut rng)
        .expect("responder channel send should succeed");
    let message_raw = extract_any_send_packet(&sent);
    let message = RawPacket::unpack(&message_raw).unwrap();
    let received = init_mgr.handle_local_delivery(
        message.destination_hash,
        &message_raw,
        message.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(received.iter().any(|action| matches!(
        action,
        LinkManagerAction::ChannelMessageReceived { payload, .. }
            if payload == b"final server message"
    )));

    let proof_raw = received
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. }
                if RawPacket::unpack(raw).is_ok_and(|packet| {
                    packet.flags.packet_type == constants::PACKET_TYPE_PROOF
                }) =>
            {
                Some(raw.clone())
            }
            _ => None,
        })
        .expect("initiator must prove responder-to-initiator channel delivery");
    let proof = RawPacket::unpack(&proof_raw).unwrap();
    resp_mgr.handle_local_delivery(
        proof.destination_hash,
        &proof_raw,
        proof.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let responder = &resp_mgr.links[&link_id];
    assert!(responder.pending_channel_packets.is_empty());
    assert_eq!(responder.channel.as_ref().unwrap().outstanding(), 0);
    assert_eq!(responder.channel_proofs_received, 1);
}

#[test]
fn test_generic_link_data_delivery() {
    let (init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Send generic data with a custom context
    let actions = init_mgr.send_on_link(&link_id, b"raw stuff", 0x42, &mut rng);
    assert_eq!(actions.len(), 1);

    // Deliver to responder
    let raw = extract_any_send_packet(&actions);
    let pkt = RawPacket::unpack(&raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        pkt.destination_hash,
        &raw,
        pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let has_data = resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::LinkDataReceived { context: 0x42, .. }));
    assert!(
        has_data,
        "Responder should receive LinkDataReceived for unknown context"
    );
}

#[test]
fn direct_link_signalling_is_its_own_unproven_action() {
    let (init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let framed = rns_core::holepunch::encode_signal(rns_core::holepunch::HELLO, b"body");
    let actions = init_mgr.send_on_link(
        &link_id,
        &framed,
        rns_core::holepunch::CONTEXT_DIRECT_LINK,
        &mut rng,
    );
    let raw = extract_any_send_packet(&actions);
    let pkt = RawPacket::unpack(&raw).unwrap();
    assert!(pkt.is_unproven_link_data());
    let resp_actions = resp_mgr.handle_local_delivery(
        pkt.destination_hash,
        &raw,
        pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    // Decrypted for the Direct Link handler; never shown to the
    // application as link data, and never proven.
    assert!(resp_actions.iter().any(|a| matches!(
        a,
        LinkManagerAction::DirectLinkSignal { link_id: id, data } if *id == link_id && *data == framed
    )));
    assert!(!resp_actions.iter().any(|a| matches!(
        a,
        LinkManagerAction::LinkDataReceived { .. } | LinkManagerAction::ProofRequired { .. }
    )));
    assert!(!resp_actions.iter().any(|a| match a {
        LinkManagerAction::SendPacket { raw, .. } => {
            RawPacket::unpack(raw).unwrap().flags.packet_type == constants::PACKET_TYPE_PROOF
        }
        _ => false,
    }));
}

#[test]
fn test_invalid_encrypted_contexts_are_ignored_without_blocking_later_receive() {
    let (init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let contexts = [
        constants::CONTEXT_CHANNEL,
        constants::CONTEXT_REQUEST,
        constants::CONTEXT_RESPONSE,
        constants::CONTEXT_RESOURCE_ADV,
        constants::CONTEXT_RESOURCE_REQ,
        constants::CONTEXT_RESOURCE_HMU,
        constants::CONTEXT_RESOURCE_PRF,
        0x42,
    ];

    for context in contexts {
        let flags = PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_DATA,
        };
        let pkt = RawPacket::pack(flags, 0, &link_id, None, context, b"invalid-ciphertext")
            .expect("test packet should pack");
        let actions = resp_mgr.handle_local_delivery(
            pkt.destination_hash,
            &pkt.raw,
            pkt.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
        assert!(
            actions.is_empty(),
            "invalid ciphertext for context {context:#x} should be ignored"
        );
    }

    let valid_actions = init_mgr.send_on_link(&link_id, b"still receiving", 0x42, &mut rng);
    let valid_raw = extract_any_send_packet(&valid_actions);
    let valid_packet = RawPacket::unpack(&valid_raw).expect("valid packet should unpack");
    let recovered_actions = resp_mgr.handle_local_delivery(
        valid_packet.destination_hash,
        &valid_raw,
        valid_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(recovered_actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::LinkDataReceived {
            context: 0x42,
            data,
            ..
        } if data == b"still receiving"
    )));
}

#[test]
fn test_resource_part_without_matching_receiver_is_ignored() {
    let (_init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let flags = PacketFlags {
        header_type: constants::HEADER_1,
        context_flag: constants::FLAG_UNSET,
        transport_type: constants::TRANSPORT_BROADCAST,
        destination_type: constants::DESTINATION_LINK,
        packet_type: constants::PACKET_TYPE_DATA,
    };
    let pkt = RawPacket::pack(
        flags,
        0,
        &link_id,
        None,
        constants::CONTEXT_RESOURCE,
        b"orphan-part",
    )
    .expect("test packet should pack");

    let actions = resp_mgr.handle_local_delivery(
        pkt.destination_hash,
        &pkt.raw,
        pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(actions.is_empty(), "orphan resource part should be ignored");
}

#[test]
fn test_response_delivery() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Register handler on responder
    resp_mgr.register_request_handler("/echo", None, |_link_id, _path, data, _remote| {
        Some(data.to_vec())
    });

    // Send request from initiator
    let req_actions = init_mgr.send_request(&link_id, "/echo", b"\xc0", &mut rng); // msgpack nil
    assert!(!req_actions.is_empty());

    // Deliver request to responder — should produce response
    let req_raw = extract_any_send_packet(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let has_resp_send = resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. }));
    assert!(has_resp_send, "Handler should produce response");

    // Deliver response back to initiator
    let resp_raw = extract_any_send_packet(&resp_actions);
    let resp_pkt = RawPacket::unpack(&resp_raw).unwrap();
    let init_actions = init_mgr.handle_local_delivery(
        resp_pkt.destination_hash,
        &resp_raw,
        resp_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let has_response_received = init_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::ResponseReceived { .. }));
    assert!(
        has_response_received,
        "Initiator should receive ResponseReceived"
    );
}

#[test]
fn deferred_request_response_round_trip() {
    use std::sync::{Arc, Mutex};

    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let deferred = Arc::new(Mutex::new(None));
    resp_mgr.register_deferred_request_handler("/deferred", None, {
        let deferred = Arc::clone(&deferred);
        move |received_link, _, request_id, data, _| {
            *deferred.lock().unwrap() = Some((received_link, request_id, data.to_vec()));
        }
    });

    let request_actions = init_mgr.send_request(&link_id, "/deferred", b"\xa5hello", &mut rng);
    let request_raw = extract_any_send_packet(&request_actions);
    let request_packet = RawPacket::unpack(&request_raw).unwrap();
    let immediate = resp_mgr.handle_local_delivery(
        request_packet.destination_hash,
        &request_raw,
        request_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(
        immediate
            .iter()
            .all(|action| !matches!(action, LinkManagerAction::SendPacket { .. })),
        "deferred handlers must not send an immediate response"
    );

    let (received_link, request_id, data) = deferred.lock().unwrap().take().unwrap();
    assert_eq!(received_link, link_id);
    assert_eq!(data, b"\xa5hello");
    let response_actions =
        resp_mgr.send_deferred_response(&link_id, &request_id, b"\xa2OK", &mut rng);
    let response_raw = extract_any_send_packet(&response_actions);
    let response_packet = RawPacket::unpack(&response_raw).unwrap();
    let delivered = init_mgr.handle_local_delivery(
        response_packet.destination_hash,
        &response_raw,
        response_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(delivered.iter().any(|action| matches!(
        action,
        LinkManagerAction::ResponseReceived { data, .. } if data == b"\xa2OK"
    )));
}

#[test]
fn test_large_response_uses_resource_fallback() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Register handler on responder with payload that cannot fit a direct
    // CONTEXT_RESPONSE packet.
    let large_payload: Vec<u8> = (0..5000u32).map(|i| (i & 0xFF) as u8).collect();
    resp_mgr.register_request_handler("/large", None, {
        let large_payload = large_payload.clone();
        move |_link_id, _path, _data, _remote| Some(large_payload.clone())
    });

    // Send request from initiator.
    let req_actions = init_mgr.send_request(&link_id, "/large", b"\xc0", &mut rng);
    assert!(!req_actions.is_empty());

    // Deliver request to responder and inspect responder outbound packets.
    let req_raw = extract_any_send_packet(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let mut has_resource_adv = false;
    let mut has_direct_response = false;
    for action in &resp_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            if pkt.context == constants::CONTEXT_RESOURCE_ADV {
                has_resource_adv = true;
            }
            if pkt.context == constants::CONTEXT_RESPONSE {
                has_direct_response = true;
            }
        }
    }

    assert!(
        has_resource_adv,
        "Large response should advertise a response resource"
    );
    assert!(
        !has_direct_response,
        "Large response should not use direct CONTEXT_RESPONSE packet"
    );
}

#[test]
fn test_send_management_response_without_session_key_uses_resource_fallback_path() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    init_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .clear_session_for_testing();

    let large_response: Vec<u8> = (0..5000u32).map(|i| (i & 0xFF) as u8).collect();
    let actions =
        init_mgr.send_management_response(&link_id, &[0x11; 16], &large_response, &mut rng);

    assert!(
        actions.is_empty(),
        "without a session key, no response packets should be emitted"
    );
    assert_eq!(
        init_mgr
            .links
            .get(&link_id)
            .map(|managed| managed.outgoing_resources.len()),
        Some(1)
    );
}

#[test]
fn test_send_channel_message_on_no_channel() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);

    // Link is Pending (no channel), should return empty
    let err = mgr
        .send_channel_message(&link_id, 1, b"test", &mut rng)
        .expect_err("pending link should reject channel send");
    assert_eq!(err, crate::ChannelSendError::NoChannel);
}

#[test]
fn test_send_on_link_requires_active() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dummy_sig = [0xAA; 32];
    let (link_id, _) = mgr.create_link(&[0x11; 16], &dummy_sig, 1, constants::MTU as u32, &mut rng);

    let actions = mgr.send_on_link(&link_id, b"test", constants::CONTEXT_NONE, &mut rng);
    assert!(actions.is_empty(), "Cannot send on pending link");
}

#[test]
fn test_send_on_link_unknown_link() {
    let mgr = LinkManager::unenforced();
    let mut rng = OsRng;

    let actions = mgr.send_on_link(&[0xFF; 16], b"test", constants::CONTEXT_NONE, &mut rng);
    assert!(actions.is_empty());
}

#[test]
fn test_resource_full_transfer_large() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    // Multi-part data (larger than a single SDU of 464 bytes)
    let original_data: Vec<u8> = (0..2000u32)
        .map(|i| {
            let pos = i as usize;
            (pos ^ (pos >> 8) ^ (pos >> 16)) as u8
        })
        .collect();

    let adv_actions = init_mgr.send_resource(&link_id, &original_data, None, &mut rng);

    let mut pending: Vec<(char, LinkManagerAction)> =
        adv_actions.into_iter().map(|a| ('i', a)).collect();
    let mut rounds = 0;
    let max_rounds = 200;
    let mut resource_received = false;
    let mut sender_completed = false;

    while !pending.is_empty() && rounds < max_rounds {
        rounds += 1;
        let mut next: Vec<(char, LinkManagerAction)> = Vec::new();

        for (source, action) in pending.drain(..) {
            if let LinkManagerAction::SendPacket { raw, .. } = action {
                let pkt = match RawPacket::unpack(&raw) {
                    Ok(p) => p,
                    Err(_) => continue,
                };

                let target_actions = if source == 'i' {
                    resp_mgr.handle_local_delivery(
                        pkt.destination_hash,
                        &raw,
                        pkt.packet_hash,
                        rns_core::transport::types::InterfaceId(0),
                        &mut rng,
                    )
                } else {
                    init_mgr.handle_local_delivery(
                        pkt.destination_hash,
                        &raw,
                        pkt.packet_hash,
                        rns_core::transport::types::InterfaceId(0),
                        &mut rng,
                    )
                };

                let target_source = if source == 'i' { 'r' } else { 'i' };
                for a in &target_actions {
                    match a {
                        LinkManagerAction::ResourceReceived { data, .. } => {
                            assert_eq!(*data, original_data);
                            resource_received = true;
                        }
                        LinkManagerAction::ResourceCompleted { .. } => {
                            sender_completed = true;
                        }
                        _ => {}
                    }
                }
                next.extend(target_actions.into_iter().map(|a| (target_source, a)));
            }
        }
        pending = next;
    }

    assert!(
        resource_received,
        "Should receive large resource (rounds={})",
        rounds
    );
    assert!(
        sender_completed,
        "Sender should complete (rounds={})",
        rounds
    );
}

#[test]
fn test_resource_receiver_stores_original_advertisement_plaintext() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    let data = vec![0x41; 256];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    let adv_raw = adv_actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => {
                let pkt = RawPacket::unpack(raw).ok()?;
                (pkt.context == constants::CONTEXT_RESOURCE_ADV).then_some(raw.clone())
            }
            _ => None,
        })
        .expect("sender should emit a resource advertisement");

    let adv_pkt = RawPacket::unpack(&adv_raw).unwrap();
    let adv_plaintext = resp_mgr
        .links
        .get(&link_id)
        .unwrap()
        .engine
        .decrypt(adv_pkt.data())
        .unwrap();

    let _resp_actions = resp_mgr.handle_local_delivery(
        adv_pkt.destination_hash,
        &adv_raw,
        adv_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let receiver = resp_mgr
        .links
        .get(&link_id)
        .and_then(|managed| managed.incoming_resources.first())
        .expect("advertisement should create an incoming receiver");
    assert_eq!(receiver.advertisement_packet, adv_plaintext);
    assert_eq!(
        receiver.max_decompressed_size,
        constants::RESOURCE_AUTO_COMPRESS_MAX_SIZE
    );
}

#[test]
fn test_corrupt_compressed_resource_rejects_and_tears_down_link() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    let data = vec![b'A'; 4096];
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);

    let mut request_actions = Vec::new();
    for action in &adv_actions {
        let LinkManagerAction::SendPacket { raw, .. } = action else {
            continue;
        };
        let pkt = RawPacket::unpack(raw).unwrap();
        let actions = resp_mgr.handle_local_delivery(
            pkt.destination_hash,
            raw,
            pkt.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );
        request_actions.extend(actions);
    }

    {
        let receiver = resp_mgr
            .links
            .get_mut(&link_id)
            .and_then(|managed| managed.incoming_resources.first_mut())
            .expect("receiver should exist after advertisement");
        assert!(receiver.flags.compressed, "test data should be compressed");
        receiver.max_decompressed_size = 64;
    }

    let mut responder_actions = Vec::new();
    for action in request_actions {
        let LinkManagerAction::SendPacket { raw, .. } = action else {
            continue;
        };
        let pkt = RawPacket::unpack(&raw).unwrap();
        let actions = init_mgr.handle_local_delivery(
            pkt.destination_hash,
            &raw,
            pkt.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            &mut rng,
        );

        for action in actions {
            let LinkManagerAction::SendPacket { raw, .. } = &action else {
                continue;
            };
            let pkt = RawPacket::unpack(raw).unwrap();
            let delivered = resp_mgr.handle_local_delivery(
                pkt.destination_hash,
                raw,
                pkt.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut rng,
            );
            responder_actions.extend(delivered);
        }
    }

    assert!(
        responder_actions.iter().any(|action| matches!(
            action,
            LinkManagerAction::ResourceFailed { error, .. }
                if error == "Resource too large"
        )),
        "corrupt oversized resource should fail with TooLarge"
    );
    assert!(
        responder_actions.iter().any(|action| matches!(
            action,
            LinkManagerAction::LinkClosed { link_id: closed_id, .. } if *closed_id == link_id
        )),
        "corrupt oversized resource should tear down the link"
    );
    assert!(
        responder_actions.iter().any(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
                .map(|pkt| pkt.context == constants::CONTEXT_RESOURCE_RCL)
                .unwrap_or(false),
            _ => false,
        }),
        "corrupt oversized resource should send a receiver cancel/reject packet"
    );
    assert_eq!(
        resp_mgr
            .links
            .get(&link_id)
            .map(|managed| managed.engine.state()),
        Some(LinkState::Closed)
    );
}

#[test]
fn test_resource_hmu_timeout_extension_in_link_manager_flow() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    // Large and incompressible enough to require multiple hashmap segments
    // even with the live Bzip2Compressor in the LinkManager path.
    let mut state = 0x1234_5678u32;
    let data: Vec<u8> = (0..50000)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 16) as u8
        })
        .collect();
    let adv_actions = init_mgr.send_resource(&link_id, &data, None, &mut rng);
    let mut pending: Vec<(char, LinkManagerAction)> =
        adv_actions.into_iter().map(|a| ('i', a)).collect();

    let mut rounds = 0;

    // Drive the real link-manager exchange until the receiver is genuinely
    // waiting for an HMU after exhausting the advertised hashmap segment.
    while rounds < 300 {
        rounds += 1;
        let mut next: Vec<(char, LinkManagerAction)> = Vec::new();

        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };

            let pkt = match RawPacket::unpack(&raw) {
                Ok(p) => p,
                Err(_) => continue,
            };

            let target_actions = if source == 'i' {
                resp_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            } else {
                init_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            };

            let target_source = if source == 'i' { 'r' } else { 'i' };
            next.extend(target_actions.into_iter().map(|a| (target_source, a)));
        }

        if resp_mgr
            .links
            .get(&link_id)
            .and_then(|managed| managed.incoming_resources.first())
            .is_some_and(|receiver| receiver.waiting_for_hmu)
        {
            break;
        }

        pending = next;
    }

    assert!(
        resp_mgr
            .links
            .get(&link_id)
            .and_then(|managed| managed.incoming_resources.first())
            .is_some_and(|receiver| receiver.waiting_for_hmu),
        "expected receiver to reach a live HMU wait state"
    );

    // Prime the live receiver once so it computes the same EIFR it will use
    // for timeout decisions in this HMU-wait state.
    let prime_actions = {
        let managed = resp_mgr.links.get_mut(&link_id).unwrap();
        let receiver = managed.incoming_resources.first_mut().unwrap();
        let decrypt_fn = |parts: &[&[u8]], skip: usize| -> Result<Vec<u8>, ()> {
            managed.engine.decrypt_chunks(parts, skip).map_err(|_| ())
        };
        receiver.tick(
            receiver.last_activity + 0.0001,
            &decrypt_fn,
            &Bzip2Compressor,
        )
    };
    assert!(
        !prime_actions
            .iter()
            .any(|a| matches!(a, ResourceAction::SendRequest(_))),
        "fresh HMU wait state should not immediately emit a retry request"
    );

    let (late_delta, retries_before) = {
        let managed = resp_mgr
            .links
            .get_mut(&link_id)
            .expect("receiver link should still exist");
        let receiver = managed
            .incoming_resources
            .first_mut()
            .expect("receiver should have an active incoming resource");

        assert!(
            receiver.waiting_for_hmu,
            "receiver should be waiting for HMU"
        );

        let eifr = receiver.eifr.unwrap_or_else(|| {
            (constants::RESOURCE_SDU as f64 * 8.0) / receiver.rtt.unwrap_or(0.5)
        });
        let expected_tof = if receiver.outstanding_parts > 0 {
            (receiver.outstanding_parts as f64 * constants::RESOURCE_SDU as f64 * 8.0) / eifr
        } else {
            (3.0 * constants::RESOURCE_SDU as f64) / eifr
        };
        let expected_hmu_wait =
            (constants::RESOURCE_SDU as f64 * 8.0 * constants::RESOURCE_HMU_WAIT_FACTOR) / eifr;
        let old_delta = constants::RESOURCE_PART_TIMEOUT_FACTOR_AFTER_RTT * expected_tof
            + constants::RESOURCE_RETRY_GRACE_TIME;
        (
            old_delta + expected_hmu_wait + expected_hmu_wait.max(1.0),
            receiver.retries_left,
        )
    };
    {
        let managed = resp_mgr.links.get(&link_id).unwrap();
        let receiver = managed.incoming_resources.first().unwrap();
        assert_eq!(receiver.retries_left, retries_before);
        assert!(
            receiver.eifr.is_some(),
            "receiver tick should have populated EIFR"
        );
    }

    let late_resource_actions = {
        let managed = resp_mgr.links.get_mut(&link_id).unwrap();
        let receiver = managed.incoming_resources.first_mut().unwrap();
        let decrypt_fn = |parts: &[&[u8]], skip: usize| -> Result<Vec<u8>, ()> {
            managed.engine.decrypt_chunks(parts, skip).map_err(|_| ())
        };
        receiver.tick(
            receiver.last_activity + late_delta,
            &decrypt_fn,
            &Bzip2Compressor,
        )
    };
    let late_actions = resp_mgr.process_resource_actions(&link_id, late_resource_actions, &mut rng);
    let retry_raw = late_actions
        .iter()
        .find_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => {
                let pkt = RawPacket::unpack(raw).ok()?;
                (pkt.context == constants::CONTEXT_RESOURCE_REQ).then_some(raw.clone())
            }
            _ => None,
        })
        .expect("receiver should emit a resource retry request after extended timeout");

    {
        let managed = resp_mgr.links.get(&link_id).unwrap();
        let receiver = managed.incoming_resources.first().unwrap();
        assert_eq!(receiver.retries_left, retries_before - 1);
    }

    let retry_pkt = RawPacket::unpack(&retry_raw).unwrap();
    let retry_plaintext = resp_mgr
        .links
        .get(&link_id)
        .unwrap()
        .engine
        .decrypt(retry_pkt.data())
        .expect("retry request should decrypt");
    assert_eq!(retry_plaintext[0], constants::RESOURCE_HASHMAP_IS_EXHAUSTED);

    // Deliver the retry request to the sender and verify it turns into a
    // real HMU packet in the live LinkManager flow.
    let retry_to_sender = init_mgr.handle_local_delivery(
        retry_pkt.destination_hash,
        &retry_raw,
        retry_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(
        retry_to_sender.iter().any(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => RawPacket::unpack(raw)
                .map(|pkt| pkt.context == constants::CONTEXT_RESOURCE_HMU)
                .unwrap_or(false),
            _ => false,
        }),
        "sender should answer the exhausted retry request with a live HMU packet"
    );
}

#[test]
fn test_process_resource_actions_mapping() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    // Test that various ResourceActions map to correct LinkManagerActions
    let actions = vec![
        ResourceAction::DataReceived {
            data: vec![1, 2, 3],
            metadata: Some(vec![4, 5]),
            app_flag: true,
        },
        ResourceAction::Completed,
        ResourceAction::Failed(rns_core::resource::ResourceError::Timeout),
        ResourceAction::ProgressUpdate {
            received: 10,
            total: 20,
        },
        ResourceAction::TeardownLink,
    ];

    let result = init_mgr.process_resource_actions(&link_id, actions, &mut rng);

    assert!(matches!(
        result[0],
        LinkManagerAction::ResourceReceived { app_flag: true, .. }
    ));
    assert!(matches!(
        result[1],
        LinkManagerAction::ResourceCompleted { .. }
    ));
    assert!(matches!(
        result[2],
        LinkManagerAction::ResourceFailed { .. }
    ));
    assert!(matches!(
        result[3],
        LinkManagerAction::ResourceProgress {
            received: 10,
            total: 20,
            ..
        }
    ));
    assert!(result
        .iter()
        .any(|action| matches!(action, LinkManagerAction::LinkClosed { .. })));
}

#[test]
fn test_link_state_empty() {
    let mgr = LinkManager::unenforced();
    let fake_id = [0xAA; 16];
    assert!(mgr.link_state(&fake_id).is_none());
}

#[test]
fn test_large_response_resource_completes_as_response() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let large_payload: Vec<u8> = (0..5000u32).map(|i| (i & 0xFF) as u8).collect();
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(large_payload));
    resp_mgr.register_request_handler("/large", None, {
        let response_value = response_value.clone();
        move |_link_id, _path, _data, _remote| Some(response_value.clone())
    });

    let req_actions = init_mgr.send_request(&link_id, "/large", b"\xc0", &mut rng);
    let req_raw = extract_any_send_packet(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let request_id = req_pkt.get_truncated_hash();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let mut pending: Vec<(char, LinkManagerAction)> =
        resp_actions.into_iter().map(|a| ('r', a)).collect();
    let mut rounds = 0;
    let mut received_response = None;

    while !pending.is_empty() && rounds < 200 {
        rounds += 1;
        let mut next = Vec::new();

        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let pkt = RawPacket::unpack(&raw).unwrap();
            let target_actions = if source == 'r' {
                init_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            } else {
                resp_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            };

            let target_source = if source == 'r' { 'i' } else { 'r' };
            for target_action in &target_actions {
                match target_action {
                    LinkManagerAction::ResponseReceived {
                        request_id: rid,
                        data,
                        ..
                    } => {
                        received_response = Some((*rid, data.clone()));
                    }
                    LinkManagerAction::ResourceReceived { .. } => {
                        panic!("response resources must complete as ResponseReceived")
                    }
                    LinkManagerAction::ResourceAcceptQuery { .. } => {
                        panic!("response resources must bypass application acceptance")
                    }
                    _ => {}
                }
            }
            next.extend(target_actions.into_iter().map(|a| (target_source, a)));
        }

        pending = next;
    }

    let (received_request_id, received_data) = received_response.unwrap_or_else(|| {
        panic!(
            "large response resource did not complete as ResponseReceived after {} rounds",
            rounds
        )
    });
    assert_eq!(received_request_id, request_id);
    assert_eq!(received_data, response_value);
}

#[test]
fn response_resource_at_exact_declared_size_limit_is_accepted() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let payload = deterministic_bytes(4096);
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload.clone()));
    let expected_size = rns_core::msgpack::pack(&rns_core::msgpack::Value::Array(vec![
        rns_core::msgpack::Value::Bin(vec![0; 16]),
        rns_core::msgpack::Value::Bin(payload),
    ]))
    .len();
    resp_mgr.register_request_handler_response("/bounded-resource", None, {
        let response_value = response_value.clone();
        move |_, _, _, _| {
            Some(RequestResponse::Resource {
                data: response_value.clone(),
                metadata: None,
                auto_compress: false,
            })
        }
    });

    let request_actions = init_mgr.send_request_with_max_response_size(
        &link_id,
        "/bounded-resource",
        b"\xc0",
        Some(expected_size),
        &mut rng,
    );
    let request_raw = extract_any_send_packet(&request_actions);
    let request = RawPacket::unpack(&request_raw).unwrap();
    let response_actions = resp_mgr.handle_local_delivery(
        request.destination_hash,
        &request_raw,
        request.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let adv = first_resource_advertisement(&resp_mgr, &link_id, &response_actions);
    assert_eq!(adv.data_size as usize, expected_size);
    let adv_raw = extract_any_send_packet(&response_actions);
    let adv_packet = RawPacket::unpack(&adv_raw).unwrap();
    let actions = init_mgr.handle_local_delivery(
        adv_packet.destination_hash,
        &adv_raw,
        adv_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(!actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::RequestFailed { .. })));
    assert_eq!(init_mgr.links[&link_id].incoming_resources.len(), 1);
}

#[test]
fn response_resource_one_byte_over_declared_size_limit_is_rejected() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let payload = deterministic_bytes(4096);
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload.clone()));
    let expected_size = rns_core::msgpack::pack(&rns_core::msgpack::Value::Array(vec![
        rns_core::msgpack::Value::Bin(vec![0; 16]),
        rns_core::msgpack::Value::Bin(payload),
    ]))
    .len();
    resp_mgr.register_request_handler_response("/bounded-resource", None, {
        let response_value = response_value.clone();
        move |_, _, _, _| {
            Some(RequestResponse::Resource {
                data: response_value.clone(),
                metadata: None,
                auto_compress: false,
            })
        }
    });

    let request_actions = init_mgr.send_request_with_max_response_size(
        &link_id,
        "/bounded-resource",
        b"\xc0",
        Some(expected_size - 1),
        &mut rng,
    );
    let request_raw = extract_any_send_packet(&request_actions);
    let request = RawPacket::unpack(&request_raw).unwrap();
    let request_id = request.get_truncated_hash();
    let response_actions = resp_mgr.handle_local_delivery(
        request.destination_hash,
        &request_raw,
        request.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    let adv_raw = extract_any_send_packet(&response_actions);
    let adv_packet = RawPacket::unpack(&adv_raw).unwrap();
    let actions = init_mgr.handle_local_delivery(
        adv_packet.destination_hash,
        &adv_raw,
        adv_packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    assert!(actions.iter().any(|action| matches!(
        action,
        LinkManagerAction::RequestFailed {
            request_id: failed_id,
            reason: RequestFailure::ResponseTooLarge { size, maximum },
            ..
        } if failed_id == &request_id
            && *size == expected_size as u64
            && *maximum == expected_size - 1
    )));
    assert!(init_mgr.links[&link_id].incoming_resources.is_empty());
    assert!(!init_mgr.links[&link_id]
        .pending_requests
        .contains_key(&request_id));
}

#[test]
fn test_response_resource_preserves_metadata() {
    response_resource_metadata_roundtrip(false);
}

#[test]
fn test_file_response_preserves_raw_bytes_and_metadata() {
    response_resource_metadata_roundtrip(true);
}

fn response_resource_metadata_roundtrip(file: bool) {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let payload = b"bundle-data".to_vec();
    let metadata = b"git-status-ok".to_vec();
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload.clone()));
    resp_mgr.register_request_handler_response("/fetch", None, {
        let response_value = response_value.clone();
        let metadata = metadata.clone();
        move |_link_id, _path, _data, _remote| {
            Some(if file {
                RequestResponse::File {
                    data: payload.clone(),
                    metadata: metadata.clone(),
                    auto_compress: false,
                }
            } else {
                RequestResponse::Resource {
                    data: response_value.clone(),
                    metadata: Some(metadata.clone()),
                    auto_compress: false,
                }
            })
        }
    });

    let req_actions = init_mgr.send_request(&link_id, "/fetch", b"\xc0", &mut rng);
    let req_raw = extract_any_send_packet(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let request_id = req_pkt.get_truncated_hash();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let mut pending: Vec<(char, LinkManagerAction)> =
        resp_actions.into_iter().map(|a| ('r', a)).collect();
    let mut received_response = None;

    for _ in 0..200 {
        if pending.is_empty() || received_response.is_some() {
            break;
        }

        let mut next = Vec::new();
        for (source, action) in pending.drain(..) {
            let LinkManagerAction::SendPacket { raw, .. } = action else {
                continue;
            };
            let pkt = RawPacket::unpack(&raw).unwrap();
            let target_actions = if source == 'r' {
                init_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            } else {
                resp_mgr.handle_local_delivery(
                    pkt.destination_hash,
                    &raw,
                    pkt.packet_hash,
                    rns_core::transport::types::InterfaceId(0),
                    &mut rng,
                )
            };

            let target_source = if source == 'r' { 'i' } else { 'r' };
            for target_action in &target_actions {
                match target_action {
                    LinkManagerAction::ResponseReceived {
                        request_id: rid,
                        data,
                        metadata: response_metadata,
                        ..
                    } => {
                        received_response = Some((*rid, data.clone(), response_metadata.clone()));
                    }
                    LinkManagerAction::ResourceReceived { .. } => {
                        panic!("response resources must complete as ResponseReceived")
                    }
                    _ => {}
                }
            }
            next.extend(target_actions.into_iter().map(|a| (target_source, a)));
        }
        pending = next;
    }

    let (received_request_id, received_data, received_metadata) = received_response
        .expect("resource response with metadata should complete as ResponseReceived");
    assert_eq!(received_request_id, request_id);
    assert_eq!(received_data, response_value);
    assert_eq!(received_metadata, Some(metadata));
}

#[test]
fn test_negotiated_mtu_response_uses_resource_before_global_mtu() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    init_mgr.set_link_mtu(&link_id, 300);
    resp_mgr.set_link_mtu(&link_id, 300);

    let payload = vec![0xAB; 350];
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload));
    resp_mgr.register_request_handler("/mtu", None, {
        let response_value = response_value.clone();
        move |_link_id, _path, _data, _remote| Some(response_value.clone())
    });

    let req_actions = init_mgr.send_request(&link_id, "/mtu", b"\xc0", &mut rng);
    let req_raw = extract_any_send_packet(&req_actions);
    let req_pkt = RawPacket::unpack(&req_raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        req_pkt.destination_hash,
        &req_raw,
        req_pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    let mut has_resource_adv = false;
    let mut direct_response_len = None;
    for action in &resp_actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            has_resource_adv |= pkt.context == constants::CONTEXT_RESOURCE_ADV;
            if pkt.context == constants::CONTEXT_RESPONSE {
                direct_response_len = Some(raw.len());
            }
        }
    }

    assert!(
        has_resource_adv,
        "responses larger than the negotiated link MTU should use resource fallback"
    );
    assert!(
        direct_response_len.is_none(),
        "sent direct response of {} bytes on a 300 byte negotiated MTU",
        direct_response_len.unwrap_or_default()
    );
}

#[test]
fn test_large_management_response_uses_resource_fallback() {
    let (_init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;

    let payload = vec![0xBC; 5000];
    let response_value = rns_core::msgpack::pack(&rns_core::msgpack::Value::Bin(payload));
    let actions =
        resp_mgr.send_management_response(&link_id, &[0x55; 16], &response_value, &mut rng);

    let mut has_resource_adv = false;
    let mut has_direct_response = false;
    for action in &actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            let pkt = RawPacket::unpack(raw).unwrap();
            has_resource_adv |= pkt.context == constants::CONTEXT_RESOURCE_ADV;
            has_direct_response |= pkt.context == constants::CONTEXT_RESPONSE;
        }
    }

    assert!(
        has_resource_adv,
        "large management responses should advertise a response resource"
    );
    assert!(
        !has_direct_response,
        "large management responses should not use a direct CONTEXT_RESPONSE packet"
    );
}

#[test]
fn identify_and_request_before_rtt_wait_for_handshake() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let (mut initiator, mut responder, link_id, rtt) = setup_link_awaiting_rtt(None);
    let mut rng = OsRng;
    let identity = Identity::new(&mut rng);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    responder.register_request_handler("/early", None, move |_, _, _, remote| {
        assert!(
            remote.is_some(),
            "identity must be processed before the request"
        );
        observed.fetch_add(1, Ordering::SeqCst);
        Some(b"\xc3".to_vec())
    });
    for actions in [
        initiator.identify(&link_id, &identity, &mut rng),
        initiator.send_request(&link_id, "/early", b"\xc0", &mut rng),
    ] {
        let raw = extract_any_send_packet(&actions);
        let packet = RawPacket::unpack(&raw).unwrap();
        let delivered = responder.handle_local_delivery(
            link_id,
            &raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(7),
            &mut rng,
        );
        assert!(
            delivered.is_empty(),
            "application traffic must wait for LRRTT"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Handshake));
    let packet = RawPacket::unpack(&rtt).unwrap();
    let actions = responder.handle_local_delivery(
        link_id,
        &rtt,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(7),
        &mut rng,
    );
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Active));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. })));
}

#[test]
fn pre_rtt_requests_are_bounded_and_require_authenticated_handshake() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let (mut initiator, mut responder, link_id, rtt) = setup_link_awaiting_rtt(None);
    let mut rng = OsRng;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    responder.register_request_handler("/early", None, move |_, _, _, _| {
        observed.fetch_add(1, Ordering::SeqCst);
        None
    });
    let interface = rns_core::transport::types::InterfaceId(7);
    let request =
        extract_any_send_packet(&initiator.send_request(&link_id, "/early", b"\xc0", &mut rng));
    let mut unauthenticated = request.clone();
    *unauthenticated.last_mut().unwrap() ^= 1;
    let packet = RawPacket::unpack(&unauthenticated).unwrap();
    responder.handle_local_delivery(
        link_id,
        &unauthenticated,
        packet.packet_hash,
        interface,
        &mut rng,
    );
    assert!(responder.links[&link_id].pre_rtt_packets.is_empty());

    for _ in 0..MAX_PRE_RTT_PACKETS + 2 {
        let raw =
            extract_any_send_packet(&initiator.send_request(&link_id, "/early", b"\xc0", &mut rng));
        let packet = RawPacket::unpack(&raw).unwrap();
        assert!(responder
            .handle_local_delivery(link_id, &raw, packet.packet_hash, interface, &mut rng)
            .is_empty());
    }
    assert_eq!(
        responder.links[&link_id].pre_rtt_packets.len(),
        MAX_PRE_RTT_PACKETS
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let mut invalid_rtt = rtt.clone();
    *invalid_rtt.last_mut().unwrap() ^= 1;
    let packet = RawPacket::unpack(&invalid_rtt).unwrap();
    responder.handle_local_delivery(
        link_id,
        &invalid_rtt,
        packet.packet_hash,
        interface,
        &mut rng,
    );
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Handshake));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let packet = RawPacket::unpack(&rtt).unwrap();
    responder.handle_local_delivery(link_id, &rtt, packet.packet_hash, interface, &mut rng);
    assert_eq!(calls.load(Ordering::SeqCst), MAX_PRE_RTT_PACKETS);
    assert!(responder.links[&link_id].pre_rtt_packets.is_empty());
    // A duplicate final handshake cannot execute the queued requests again.
    responder.handle_local_delivery(link_id, &rtt, packet.packet_hash, interface, &mut rng);
    assert_eq!(calls.load(Ordering::SeqCst), MAX_PRE_RTT_PACKETS);
}

#[test]
fn pre_rtt_requests_have_a_byte_budget() {
    let (initiator, mut responder, link_id, _) = setup_link_awaiting_rtt(None);
    let mut rng = OsRng;
    let plaintext = rns_core::msgpack::pack(&rns_core::msgpack::Value::Array(vec![
        rns_core::msgpack::Value::UInt(1),
        rns_core::msgpack::Value::Bin(vec![0; 16]),
        rns_core::msgpack::Value::Bin(vec![0; 20_000]),
    ]));
    let encrypted = initiator.links[&link_id]
        .engine
        .encrypt(&plaintext, &mut rng)
        .unwrap();
    let packet = RawPacket::pack_with_max_mtu(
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
        constants::CONTEXT_REQUEST,
        &encrypted,
        32_768,
    )
    .unwrap();
    for _ in 0..2 {
        responder.handle_local_delivery(
            link_id,
            &packet.raw,
            packet.packet_hash,
            rns_core::transport::types::InterfaceId(7),
            &mut rng,
        );
    }
    // One large authenticated request fits, but two exceed the byte budget
    // even though they are well below the packet-count limit.
    assert_eq!(responder.links[&link_id].pre_rtt_packets.len(), 1);
}

#[test]
fn memory_split_storage_reserves_the_advertised_size_up_to_the_limit() {
    let mode = ResourceReceiveMode::Memory {
        max_bytes: 64 << 20,
    };
    let capacity =
        |data_size| match LinkManager::incoming_storage(&mode, &[7; 32], data_size).unwrap() {
            IncomingSplitStorage::Memory(buffer) => {
                assert!(buffer.is_empty());
                buffer.capacity()
            }
            IncomingSplitStorage::File { .. } | IncomingSplitStorage::Stream { .. } => {
                unreachable!()
            }
        };
    assert_eq!(capacity(67_108_800), 67_108_800);
    // A peer's larger claim never reserves past the configured limit.
    assert_eq!(capacity(u64::MAX), 64 << 20);
    assert_eq!(capacity(0), 0);
}

#[test]
fn stamped_link_request_completes_the_handshake_with_a_responder() {
    let mut rng = OsRng;
    let mut initiator = LinkManager::unenforced();
    let mut responder = LinkManager::unenforced();
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let dest_hash = [0xDE; 16];
    responder.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );

    // Keys ground ahead of time, as the driver's stamp worker does.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let (prv, link_sig_prv, stamp_value) =
        crate::stamps::generate_stamped_link_keys(&dest_hash, StampCost::from_whole(4), deadline)
            .unwrap();
    let expected_pub = prv.public_key().public_bytes();

    let (link_id, init_actions) = initiator.create_link_with_keys(
        &dest_hash,
        &sig_pub_bytes,
        1,
        constants::MTU as u32,
        Some((prv, link_sig_prv)),
        &mut rng,
    );
    assert_eq!(initiator.link_state(&link_id), Some(LinkState::Pending));

    let linkrequest_raw = init_actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("LINKREQUEST send packet");
    let linkrequest = RawPacket::unpack(&linkrequest_raw).unwrap();
    let (peer_pub, _, _, _) =
        rns_core::link::handshake::parse_linkrequest_data(linkrequest.data()).unwrap();
    assert_eq!(peer_pub, expected_pub, "request carries the stamped key");
    assert_eq!(
        rns_core::link::handshake::link_request_stamp_value(&dest_hash, linkrequest.data()),
        Some(stamp_value)
    );
    assert!(stamp_value.meets(StampCost::from_whole(4)));

    // Responder accepts the stamped request and proves the link.
    let resp_actions = responder.handle_local_delivery(
        linkrequest.destination_hash,
        &linkrequest_raw,
        linkrequest.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(
        !resp_actions
            .iter()
            .any(|action| matches!(action, LinkManagerAction::ProtocolViolation { .. })),
        "stamped request must not be a protocol violation"
    );
    let lrproof_raw = resp_actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("LRPROOF send packet");
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Handshake));

    let lrproof = RawPacket::unpack(&lrproof_raw).unwrap();
    let init_actions = initiator.handle_local_delivery(
        lrproof.destination_hash,
        &lrproof_raw,
        lrproof.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(init_actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::LinkEstablished { .. })));
    let lrrtt_raw = init_actions
        .iter()
        .find_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
            _ => None,
        })
        .expect("LRRTT send packet");

    let lrrtt = RawPacket::unpack(&lrrtt_raw).unwrap();
    let resp_actions = responder.handle_local_delivery(
        lrrtt.destination_hash,
        &lrrtt_raw,
        lrrtt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );
    assert!(resp_actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::LinkEstablished { .. })));

    assert_eq!(initiator.link_state(&link_id), Some(LinkState::Active));
    assert_eq!(responder.link_state(&link_id), Some(LinkState::Active));
}

#[test]
fn create_link_with_keys_none_generates_fresh_unstamped_keys() {
    let mut mgr = LinkManager::unenforced();
    let mut rng = OsRng;
    let dest_hash = [0xDF; 16];
    let (id_a, actions_a) = mgr.create_link_with_keys(
        &dest_hash,
        &[0xAA; 32],
        1,
        constants::MTU as u32,
        None,
        &mut rng,
    );
    let (id_b, actions_b) = mgr.create_link_with_keys(
        &dest_hash,
        &[0xAA; 32],
        1,
        constants::MTU as u32,
        None,
        &mut rng,
    );
    assert_ne!(id_a, id_b);
    let request = |actions: &[LinkManagerAction]| {
        actions
            .iter()
            .find_map(|action| match action {
                LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
                _ => None,
            })
            .map(|raw| RawPacket::unpack(&raw).unwrap().data().to_vec())
            .expect("LINKREQUEST send packet")
    };
    assert_ne!(request(&actions_a), request(&actions_b));
    assert_eq!(mgr.link_count(), 2);
}

/// Build a LINKREQUEST to `dest_hash` whose stamp value satisfies `accept`.
fn link_request_with_stamp_value(
    dest_hash: &[u8; 16],
    dest_sig_pub: &[u8; 32],
    keys: Option<(rns_crypto::x25519::X25519PrivateKey, Ed25519PrivateKey)>,
    accept: impl Fn(rns_core::stamp::StampValue) -> bool,
) -> (Vec<u8>, rns_core::stamp::StampValue) {
    let mut rng = OsRng;
    let mut keys = keys;
    for _ in 0..1000 {
        let mut initiator = LinkManager::unenforced();
        let (_, actions) = initiator.create_link_with_keys(
            dest_hash,
            dest_sig_pub,
            1,
            constants::MTU as u32,
            keys.take(),
            &mut rng,
        );
        let raw = actions
            .iter()
            .find_map(|action| match action {
                LinkManagerAction::SendPacket { raw, .. } => Some(raw.to_vec()),
                _ => None,
            })
            .expect("LINKREQUEST send packet");
        let packet = RawPacket::unpack(&raw).unwrap();
        let value =
            rns_core::link::handshake::link_request_stamp_value(dest_hash, packet.data()).unwrap();
        if accept(value) {
            return (raw, value);
        }
    }
    panic!("no link request with an acceptable stamp value");
}

fn deliver_link_request(responder: &mut LinkManager, raw: &[u8]) -> Vec<LinkManagerAction> {
    let packet = RawPacket::unpack(raw).unwrap();
    responder.handle_local_delivery(
        packet.destination_hash,
        raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    )
}

fn proves_link(actions: &[LinkManagerAction]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, LinkManagerAction::SendPacket { .. }))
}

#[test]
fn enforced_link_cost_drops_requests_below_the_destination_cost() {
    // `LR_STAMPS_ENFORCED and not stamp_valid(...)` (Link.validate_request,
    // with the `not` upstream restored in 50e939ab); fractional costs since
    // upstream 796ef2d4.
    const COST: StampCost = StampCost::from_fp(6 * 256 + 128);
    let mut rng = OsRng;
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let dest_hash = [0xE1; 16];
    let mut responder = LinkManager::unenforced();
    responder.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let costs = responder.link_request_costs().clone();
    assert_eq!(costs.set(dest_hash, COST.as_f64()), COST);
    costs.set_enforced(true);

    // Below the cost: dropped silently, no proof, no protocol violation.
    let (low, low_value) =
        link_request_with_stamp_value(&dest_hash, &sig_pub_bytes, None, |v| !v.meets(COST));
    let actions = deliver_link_request(&mut responder, &low);
    assert!(
        actions.is_empty(),
        "value {low_value} below cost {COST} must be dropped, got {actions:?}"
    );

    // Ground to the cost: accepted and proven.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let (prv, link_sig_prv, _) =
        crate::stamps::generate_stamped_link_keys(&dest_hash, COST, deadline).unwrap();
    let (stamped, stamped_value) = link_request_with_stamp_value(
        &dest_hash,
        &sig_pub_bytes,
        Some((prv, link_sig_prv)),
        |_| true,
    );
    assert!(stamped_value.meets(COST));
    assert!(proves_link(&deliver_link_request(&mut responder, &stamped)));

    // Enforcement off (the upstream default): the low request is accepted.
    costs.set_enforced(false);
    let (low, _) =
        link_request_with_stamp_value(&dest_hash, &sig_pub_bytes, None, |v| !v.meets(COST));
    assert!(proves_link(&deliver_link_request(&mut responder, &low)));
}

#[test]
fn enforced_link_cost_defaults_to_lr_cost_and_zero_disables() {
    let mut rng = OsRng;
    let (sig_prv, sig_pub_bytes) = make_dest_keys(&mut rng);
    let dest_hash = [0xE2; 16];
    let mut responder = LinkManager::unenforced();
    responder.register_link_destination(
        dest_hash,
        sig_prv,
        sig_pub_bytes,
        ResourceStrategy::AcceptNone,
    );
    let costs = responder.link_request_costs().clone();
    costs.set_enforced(true);
    // The fractional `LR_COST` is announced and required as is.
    let default_cost = constants::LINK_REQUEST_STAMP_COST;

    // No configured cost: `get_link_cost` falls back to `LR_COST`.
    let (low, _) =
        link_request_with_stamp_value(&dest_hash, &sig_pub_bytes, None, |v| !v.meets(default_cost));
    assert!(deliver_link_request(&mut responder, &low).is_empty());

    // A cost of 0 disables the requirement.
    costs.set(dest_hash, 0.0);
    let (low, _) =
        link_request_with_stamp_value(&dest_hash, &sig_pub_bytes, None, |v| !v.meets(default_cost));
    assert!(proves_link(&deliver_link_request(&mut responder, &low)));
}

#[test]
fn plain_link_data_asks_the_driver_before_it_is_proved() {
    let (init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    let actions = init_mgr.send_on_link(&link_id, b"plain", constants::CONTEXT_NONE, &mut rng);
    let raw = extract_any_send_packet(&actions);
    let pkt = RawPacket::unpack(&raw).unwrap();
    let resp_actions = resp_mgr.handle_local_delivery(
        pkt.destination_hash,
        &raw,
        pkt.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut rng,
    );

    // No proof is sent on its own; the driver is asked, with the link's
    // destination, which decides by that destination's proof strategy.
    assert!(!resp_actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::SendPacket { .. })));
    let dest_hash = resp_mgr.links[&link_id].dest_hash;
    let asked: Vec<_> = resp_actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::ProofRequired {
                link_id: l,
                dest_hash: d,
                packet_hash,
            } => Some((*l, *d, *packet_hash)),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec![(link_id, dest_hash, pkt.packet_hash)]);

    // When it is wanted, the proof is a link PROOF carrying the packet hash.
    let proof = resp_mgr.prove_link_packet(&link_id, &pkt.packet_hash);
    let proof_raw = extract_any_send_packet(&proof);
    let proof_pkt = RawPacket::unpack(&proof_raw).unwrap();
    assert_eq!(proof_pkt.flags.packet_type, constants::PACKET_TYPE_PROOF);
    assert_eq!(proof_pkt.destination_hash, link_id);
    assert_eq!(&proof_pkt.data()[..32], &pkt.packet_hash);
}

#[test]
fn direct_route_is_attached_and_restored() {
    use rns_core::transport::types::InterfaceId;
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let transport = InterfaceId(1);
    let direct = InterfaceId(50_000);
    init_mgr.set_link_route_hint(&link_id, transport, Some([0x77; 16]));
    let mtu_before = init_mgr.links[&link_id].engine.mtu();

    assert!(init_mgr.attach_direct_route(&link_id, direct, 400, None));
    let route = init_mgr.get_link_route_hint(&link_id).unwrap();
    assert_eq!(route.interface, direct);
    assert_eq!(route.transport_id, None);
    assert_eq!(init_mgr.direct_route_interface(&link_id), Some(direct));
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 400.min(mtu_before));
    // Packets on either route are accepted, on any other they are not.
    assert!(init_mgr.link_route_accepts(&link_id, direct));
    assert!(init_mgr.link_route_accepts(&link_id, transport));
    assert!(!init_mgr.link_route_accepts(&link_id, InterfaceId(2)));
    // A route update while direct changes the fallback, not the route.
    init_mgr.set_link_route_hint(&link_id, InterfaceId(3), None);
    assert_eq!(
        init_mgr.get_link_route_hint(&link_id).unwrap().interface,
        direct
    );
    assert!(init_mgr.link_route_accepts(&link_id, InterfaceId(3)));
    init_mgr.set_link_route_hint(&link_id, transport, Some([0x77; 16]));

    assert_eq!(
        init_mgr
            .detach_direct_route(&link_id, &mut OsRng)
            .map(|(i, _)| i),
        Some(direct)
    );
    let route = init_mgr.get_link_route_hint(&link_id).unwrap();
    assert_eq!(route.interface, transport);
    assert_eq!(route.transport_id, Some([0x77; 16]));
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);
    assert!(!init_mgr.link_route_accepts(&link_id, direct));
    assert!(init_mgr.detach_direct_route(&link_id, &mut OsRng).is_none());
    assert_eq!(init_mgr.direct_route_interface(&link_id), None);
}

#[test]
fn direct_route_never_raises_the_mtu() {
    use rns_core::transport::types::InterfaceId;
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let mtu_before = init_mgr.links[&link_id].engine.mtu();
    assert!(init_mgr.attach_direct_route(&link_id, InterfaceId(50_000), mtu_before + 1000, None));
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);
    // A second upgrade keeps the original route and MTU as the fallback.
    init_mgr.set_link_route_hint(&link_id, InterfaceId(1), None);
    assert!(init_mgr.attach_direct_route(&link_id, InterfaceId(50_001), 300, None));
    assert_eq!(
        init_mgr
            .detach_direct_route(&link_id, &mut OsRng)
            .map(|(i, _)| i),
        Some(InterfaceId(50_001))
    );
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);
    assert_eq!(
        init_mgr.get_link_route_hint(&link_id).unwrap().interface,
        InterfaceId(1)
    );
}

#[test]
fn stale_link_on_a_direct_route_reports_the_path_failed() {
    use rns_core::transport::types::InterfaceId;
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let stale = vec![rns_core::link::LinkAction::StateChanged {
        link_id,
        new_state: LinkState::Stale,
        reason: None,
    }];
    let failed = |actions: &[LinkManagerAction]| {
        actions.iter().any(
            |a| matches!(a, LinkManagerAction::DirectPathFailed { link_id: id } if *id == link_id),
        )
    };
    assert!(!failed(&init_mgr.process_link_actions(&link_id, &stale)));
    init_mgr.attach_direct_route(&link_id, InterfaceId(50_000), 1400, None);
    assert!(failed(&init_mgr.process_link_actions(&link_id, &stale)));
}

fn keepalive_probe(link_id: &LinkId) -> Vec<u8> {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type: constants::PACKET_TYPE_DATA,
        },
        0,
        link_id,
        None,
        constants::CONTEXT_KEEPALIVE,
        &[0xff],
    )
    .unwrap()
    .raw
    .to_vec()
}

fn replies_to_keepalive(mgr: &mut LinkManager, link_id: &LinkId) -> bool {
    let raw = keepalive_probe(link_id);
    let packet = RawPacket::unpack(&raw).unwrap();
    let actions = mgr.handle_local_delivery(
        packet.destination_hash,
        &raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(0),
        &mut OsRng,
    );
    actions.iter().any(|a| match a {
        LinkManagerAction::SendPacket { raw, .. } => {
            RawPacket::unpack(raw).unwrap().context == constants::CONTEXT_KEEPALIVE
        }
        _ => false,
    })
}

#[test]
fn responder_on_a_direct_route_answers_every_keepalive() {
    use rns_core::transport::types::InterfaceId;
    let (_init_mgr, mut resp_mgr, link_id) = setup_active_link();
    // Having just sent something, the responder skips the reply, as
    // upstream does.
    let now = time::now();
    resp_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .record_outbound(now, false);
    assert!(!replies_to_keepalive(&mut resp_mgr, &link_id));

    // On a direct route it answers anyway.
    resp_mgr.set_link_route_hint(&link_id, InterfaceId(0), None);
    resp_mgr.attach_direct_route(&link_id, InterfaceId(50_000), 1400, None);
    resp_mgr
        .links
        .get_mut(&link_id)
        .unwrap()
        .engine
        .record_outbound(time::now(), false);
    assert!(replies_to_keepalive(&mut resp_mgr, &link_id));
}

/// Python's `Packet.send` only refuses a CLOSED link, so packets and
/// single-packet requests still go out on a STALE one; a request sent as a
/// resource does not, as resources need an ACTIVE link.
#[test]
fn packets_and_requests_go_out_on_a_stale_link() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let engine = &mut init_mgr.links.get_mut(&link_id).unwrap().engine;
    engine.tick(time::now() + 10_000.0);
    assert_eq!(engine.state(), LinkState::Stale);
    let mut rng = OsRng;
    let actions = init_mgr
        .try_send_on_link(&link_id, b"data", constants::CONTEXT_NONE, &mut rng)
        .expect("a stale link still sends");
    assert!(!extract_any_send_packet(&actions).is_empty());

    let actions = init_mgr.send_request(&link_id, "/path", b"small", &mut rng);
    let raw = extract_any_send_packet(&actions);
    assert_eq!(
        RawPacket::unpack(&raw).unwrap().context,
        constants::CONTEXT_REQUEST
    );

    let large = vec![0x55; 4 * init_mgr.links[&link_id].engine.mdu()];
    assert!(init_mgr
        .send_request(&link_id, "/path", &large, &mut rng)
        .is_empty());

    // A closed link sends nothing.
    init_mgr.links.get_mut(&link_id).unwrap().engine.teardown();
    assert!(init_mgr
        .try_send_on_link(&link_id, b"data", constants::CONTEXT_NONE, &mut rng)
        .is_err());
}

#[test]
fn direct_link_signalling_still_goes_out_on_a_stale_link() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let engine = &mut init_mgr.links.get_mut(&link_id).unwrap().engine;
    engine.tick(time::now() + 10_000.0);
    assert_eq!(engine.state(), LinkState::Stale);
    let mut rng = OsRng;
    let actions = init_mgr.send_direct_link_signal(&link_id, b"\x01\x05signal", &mut rng);
    let raw = extract_any_send_packet(&actions);
    assert_eq!(
        RawPacket::unpack(&raw).unwrap().context,
        rns_core::holepunch::CONTEXT_DIRECT_LINK
    );
}

#[test]
fn discovered_direct_mtu_applies_up_to_the_original_mtu() {
    use rns_core::transport::types::InterfaceId;
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let direct = InterfaceId(50_000);
    let mtu_before = init_mgr.links[&link_id].engine.mtu();
    // Not on a direct path yet: nothing changes.
    assert_eq!(init_mgr.set_direct_mtu(&link_id, direct, 300), None);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);

    assert!(init_mgr.attach_direct_route(&link_id, direct, 200, None));
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 200.min(mtu_before));
    // Another interface's discovery is not this link's.
    assert_eq!(
        init_mgr.set_direct_mtu(&link_id, InterfaceId(50_001), 300),
        None
    );
    let lower = mtu_before - 50;
    assert_eq!(
        init_mgr.set_direct_mtu(&link_id, direct, lower),
        Some(lower)
    );
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), lower);
    // Never above what the link had before its direct path.
    assert_eq!(
        init_mgr.set_direct_mtu(&link_id, direct, mtu_before + 1000),
        Some(mtu_before)
    );
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);
    init_mgr.detach_direct_route(&link_id, &mut OsRng);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), mtu_before);
}

/// What `peer` makes of the packets in `actions`, and the size of the
/// largest of them.
fn delivered_to(
    peer: &mut LinkManager,
    actions: &[LinkManagerAction],
) -> (Vec<LinkManagerAction>, usize) {
    let mut out = Vec::new();
    let mut largest = 0;
    for action in actions {
        if let LinkManagerAction::SendPacket { raw, .. } = action {
            largest = largest.max(raw.len());
            let packet = RawPacket::unpack(raw).unwrap();
            out.extend(peer.handle_local_delivery(
                packet.destination_hash,
                raw,
                packet.packet_hash,
                rns_core::transport::types::InterfaceId(0),
                &mut OsRng,
            ));
        }
    }
    (out, largest)
}

fn channel_payloads(actions: &[LinkManagerAction]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::ChannelMessageReceived { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .collect()
}

fn link_data(actions: &[LinkManagerAction]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::LinkDataReceived { data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn link_packets_and_channel_messages_fill_the_link_mtu() {
    // A link MTU above the base MTU, as signalled over TCP: a packet and a
    // channel message up to the link's MDU go out in one packet each, as
    // upstream packs them against the link MTU.
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link_with_mtu(2000);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 2000);
    let mdu = init_mgr.links[&link_id].engine.mdu();
    assert!(mdu > constants::LINK_MDU);
    let mut rng = OsRng;

    let data = vec![0x11; mdu];
    let actions = init_mgr
        .try_send_on_link(&link_id, &data, constants::CONTEXT_NONE, &mut rng)
        .expect("a packet of the link MDU fits");
    let (received, largest) = delivered_to(&mut resp_mgr, &actions);
    assert!(largest > constants::MTU && largest <= 2000);
    assert_eq!(link_data(&received), vec![data]);

    let message = vec![0x22; mdu - constants::CHANNEL_ENVELOPE_OVERHEAD];
    let actions = init_mgr
        .send_channel_message(&link_id, 7, &message, &mut rng)
        .expect("a channel message of the channel MDU fits");
    let (received, largest) = delivered_to(&mut resp_mgr, &actions);
    assert!(largest > constants::MTU && largest <= 2000);
    assert_eq!(channel_payloads(&received), vec![message]);
}

#[test]
fn base_mtu_link_keeps_the_standard_sizes() {
    let (mut init_mgr, _resp_mgr, link_id) = setup_active_link();
    let link = &init_mgr.links[&link_id];
    assert_eq!(link.engine.mtu(), constants::MTU as u32);
    assert_eq!(link.engine.mdu(), constants::LINK_MDU);
    assert_eq!(
        link.channel.as_ref().unwrap().mdu(link.engine.mdu()),
        constants::LINK_MDU - constants::CHANNEL_ENVELOPE_OVERHEAD
    );
    let mut rng = OsRng;
    let over = vec![0; constants::LINK_MDU + 1];
    assert!(matches!(
        init_mgr.try_send_on_link(&link_id, &over, constants::CONTEXT_NONE, &mut rng),
        Err(crate::event::LinkDatagramError::PayloadTooLarge { maximum, .. })
            if maximum == constants::LINK_MDU
    ));
    let over = vec![0; constants::LINK_MDU - constants::CHANNEL_ENVELOPE_OVERHEAD + 1];
    assert!(init_mgr
        .send_channel_message(&link_id, 7, &over, &mut rng)
        .is_err());
    let fits = vec![0; constants::LINK_MDU - constants::CHANNEL_ENVELOPE_OVERHEAD];
    let actions = init_mgr
        .send_channel_message(&link_id, 7, &fits, &mut rng)
        .unwrap();
    assert!(extract_any_send_packet(&actions).len() <= constants::MTU);
}

/// Put both ends of a link on a direct path whose peer accepts
/// `peer_max_packet`, and report a path MTU of `path_mtu`.
fn go_direct(
    init_mgr: &mut LinkManager,
    resp_mgr: &mut LinkManager,
    link_id: &LinkId,
    peer_max_packet: Option<u32>,
    path_mtu: u32,
) {
    use rns_core::transport::types::InterfaceId;
    let direct = InterfaceId(50_000);
    for mgr in [init_mgr, resp_mgr] {
        mgr.set_link_route_hint(link_id, InterfaceId(1), None);
        assert!(mgr.attach_direct_route(link_id, direct, 1200, peer_max_packet));
        mgr.set_direct_mtu(link_id, direct, path_mtu);
    }
}

fn mtu_mdu(mgr: &LinkManager, link_id: &LinkId) -> (u32, usize) {
    let engine = &mgr.links[link_id].engine;
    (engine.mtu(), engine.mdu())
}

/// Time out the channel envelope `sequence` on `mgr` and turn what the
/// channel does about it into link manager actions.
fn time_out(mgr: &mut LinkManager, link_id: &LinkId, sequence: u16) -> Vec<LinkManagerAction> {
    let channel_actions = mgr
        .links
        .get_mut(link_id)
        .unwrap()
        .channel
        .as_mut()
        .unwrap()
        .packet_timeout(sequence, time::now());
    mgr.process_channel_actions(link_id, channel_actions, &mut OsRng)
}

fn sent_sizes(actions: &[LinkManagerAction]) -> Vec<usize> {
    actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => Some(raw.len()),
            _ => None,
        })
        .collect()
}

#[test]
fn direct_path_carries_packets_up_to_its_mtu_when_the_peer_accepts_them() {
    use rns_core::holepunch::DIRECT_MAX_PACKET;
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let standard = mtu_mdu(&init_mgr, &link_id);
    assert_eq!(standard, (constants::MTU as u32, constants::LINK_MDU));
    go_direct(
        &mut init_mgr,
        &mut resp_mgr,
        &link_id,
        Some(DIRECT_MAX_PACKET),
        1472,
    );
    let mdu = rns_core::link::compute_mdu(1472);
    assert_eq!(mtu_mdu(&init_mgr, &link_id), (1472, mdu));
    let entry = init_mgr
        .link_entries()
        .into_iter()
        .find(|entry| entry.link_id == link_id)
        .unwrap();
    assert_eq!(entry.mdu, mdu);
    let mut rng = OsRng;

    let data = vec![0x11; mdu];
    let actions = init_mgr
        .try_send_on_link(&link_id, &data, constants::CONTEXT_NONE, &mut rng)
        .unwrap();
    let (received, largest) = delivered_to(&mut resp_mgr, &actions);
    assert!(largest > constants::MTU && largest <= 1472);
    assert_eq!(link_data(&received), vec![data]);

    let message = vec![0x22; mdu - constants::CHANNEL_ENVELOPE_OVERHEAD];
    let actions = init_mgr
        .send_channel_message(&link_id, 7, &message, &mut rng)
        .unwrap();
    let (received, _) = delivered_to(&mut resp_mgr, &actions);
    assert_eq!(channel_payloads(&received), vec![message]);

    // Resources keep parts that fit the original path, on both sides.
    for mgr in [&init_mgr, &resp_mgr] {
        assert_eq!(
            LinkManager::resource_mtu_for_link(&mgr.links[&link_id]),
            constants::MTU as u32
        );
    }

    // Back on the original path, the link has its standard sizes again.
    init_mgr.detach_direct_route(&link_id, &mut OsRng);
    assert_eq!(mtu_mdu(&init_mgr, &link_id), standard);
    let over = vec![0; constants::LINK_MDU + 1];
    assert!(matches!(
        init_mgr.try_send_on_link(&link_id, &over, constants::CONTEXT_NONE, &mut rng),
        Err(crate::event::LinkDatagramError::PayloadTooLarge { maximum, .. })
            if maximum == constants::LINK_MDU
    ));
    let over = vec![0; constants::LINK_MDU - constants::CHANNEL_ENVELOPE_OVERHEAD + 1];
    assert!(init_mgr
        .send_channel_message(&link_id, 7, &over, &mut rng)
        .is_err());
}

#[test]
fn direct_path_mtu_stops_at_what_the_peer_accepts() {
    // A peer that does not say what it accepts gets nothing above the
    // link's MTU.
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    go_direct(&mut init_mgr, &mut resp_mgr, &link_id, None, 1472);
    assert_eq!(
        mtu_mdu(&init_mgr, &link_id),
        (constants::MTU as u32, constants::LINK_MDU)
    );
    // One that does, no more than it said, nor less than the base MTU.
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    go_direct(&mut init_mgr, &mut resp_mgr, &link_id, Some(800), 1472);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 800);
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    go_direct(&mut init_mgr, &mut resp_mgr, &link_id, Some(100), 1472);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), constants::MTU as u32);
    // A link MTU above the path's comes down to it, and resources follow
    // the MTU the path started at.
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link_with_mtu(16384);
    go_direct(
        &mut init_mgr,
        &mut resp_mgr,
        &link_id,
        Some(rns_core::holepunch::DIRECT_MAX_PACKET),
        1472,
    );
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 1472);
    assert_eq!(
        LinkManager::resource_mtu_for_link(&init_mgr.links[&link_id]),
        1200
    );
    init_mgr.detach_direct_route(&link_id, &mut OsRng);
    assert_eq!(init_mgr.links[&link_id].engine.mtu(), 16384);
}

/// Link packets in `actions`, each with the plaintext's packet context
/// and, for Direct Link signalling, its kind.
fn signal_kinds(mgr: &LinkManager, link_id: &LinkId, actions: &[LinkManagerAction]) -> Vec<u8> {
    let engine = &mgr.links[link_id].engine;
    actions
        .iter()
        .filter_map(|a| match a {
            LinkManagerAction::SendPacket { raw, .. } => {
                let packet = RawPacket::unpack(raw).unwrap();
                (packet.context == rns_core::holepunch::CONTEXT_DIRECT_LINK)
                    .then(|| engine.decrypt(packet.data()).unwrap()[1])
            }
            _ => None,
        })
        .collect()
}

fn outstanding(mgr: &LinkManager, link_id: &LinkId) -> usize {
    mgr.links[link_id].channel.as_ref().unwrap().outstanding()
}

/// Both ends on a direct path; the initiator sends a channel message too
/// large for the original route and a small one, and then both fall back.
/// Returns the resends that follow the initiator's fallback.
fn large_message_in_flight_at_fallback(
    init_mgr: &mut LinkManager,
    resp_mgr: &mut LinkManager,
    link_id: &LinkId,
    large: &[u8],
) -> (Vec<LinkManagerAction>, Vec<LinkManagerAction>) {
    use rns_core::holepunch::DIRECT_MAX_PACKET;
    go_direct(init_mgr, resp_mgr, link_id, Some(DIRECT_MAX_PACKET), 1472);
    let mut rng = OsRng;
    let mut sent = init_mgr
        .send_channel_message(link_id, 7, large, &mut rng)
        .unwrap();
    sent.extend(
        init_mgr
            .send_channel_message(link_id, 7, b"small", &mut rng)
            .unwrap(),
    );
    assert!(resp_mgr.detach_direct_route(link_id, &mut rng).is_some());
    let (_, resends) = init_mgr.detach_direct_route(link_id, &mut rng).unwrap();
    (sent, resends)
}

#[test]
fn channel_message_too_large_after_a_fallback_goes_in_parts_that_fit() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let large = vec![0x55; 1000];
    // Both messages were lost with the direct path.
    let (_lost, resends) =
        large_message_in_flight_at_fallback(&mut init_mgr, &mut resp_mgr, &link_id, &large);

    // The fallback resends both at once, every packet sized for the
    // original route: the large one in parts, the small one as it was.
    let sizes = sent_sizes(&resends);
    assert!(sizes.len() > 2);
    assert!(sizes.iter().all(|size| *size <= constants::MTU));
    let parts = signal_kinds(&init_mgr, &link_id, &resends);
    assert_eq!(parts.len(), sizes.len() - 1);
    assert!(parts
        .iter()
        .all(|k| *k == rns_core::holepunch::CHANNEL_PART));

    // The peer gets both, in order, and acknowledges the large one.
    let (received, _) = delivered_to(&mut resp_mgr, &resends);
    assert_eq!(channel_payloads(&received), vec![large, b"small".to_vec()]);
    assert_eq!(
        signal_kinds(&resp_mgr, &link_id, &received),
        vec![rns_core::holepunch::CHANNEL_PART_ACK]
    );
    assert!(received
        .iter()
        .all(|a| !matches!(a, LinkManagerAction::DirectLinkSignal { .. })));
    assert_eq!(outstanding(&init_mgr, &link_id), 2);
    // The receipt delivers the large one, the proof the small one.
    delivered_to(&mut init_mgr, &received);
    assert_eq!(outstanding(&init_mgr, &link_id), 0);
}

#[test]
fn channel_message_in_parts_the_peer_already_has_is_acknowledged_not_repeated() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let large = vec![0x66; 1200];
    // The messages arrived on the direct path; only their proofs were lost.
    let (sent, resends) =
        large_message_in_flight_at_fallback(&mut init_mgr, &mut resp_mgr, &link_id, &large);
    let (received, _) = delivered_to(&mut resp_mgr, &sent);
    assert_eq!(channel_payloads(&received), vec![large, b"small".to_vec()]);

    let (received, _) = delivered_to(&mut resp_mgr, &resends);
    assert!(channel_payloads(&received).is_empty());
    assert_eq!(
        signal_kinds(&resp_mgr, &link_id, &received),
        vec![rns_core::holepunch::CHANNEL_PART_ACK]
    );
    delivered_to(&mut init_mgr, &received);
    assert_eq!(outstanding(&init_mgr, &link_id), 0);
}

#[test]
fn channel_message_in_parts_closes_the_link_when_its_retries_run_out() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    large_message_in_flight_at_fallback(&mut init_mgr, &mut resp_mgr, &link_id, &[0x55; 1000]);
    // Every retry sends the parts again on the original route; if none of
    // them gets through, the channel gives up on the message as on any it
    // cannot deliver.
    for _ in 1..constants::CHANNEL_MAX_TRIES {
        let actions = time_out(&mut init_mgr, &link_id, 0);
        let sizes = sent_sizes(&actions);
        assert!(sizes.len() > 1);
        assert!(sizes.iter().all(|size| *size <= constants::MTU));
    }
    assert!(time_out(&mut init_mgr, &link_id, 0)
        .iter()
        .any(|a| matches!(a, LinkManagerAction::LinkClosed { .. })));
}

#[test]
fn fallback_gives_messages_lost_on_the_direct_path_their_retries_again() {
    use rns_core::holepunch::DIRECT_MAX_PACKET;
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    go_direct(
        &mut init_mgr,
        &mut resp_mgr,
        &link_id,
        Some(DIRECT_MAX_PACKET),
        1472,
    );
    let mut rng = OsRng;
    init_mgr
        .send_channel_message(&link_id, 7, b"lost", &mut rng)
        .unwrap();
    // Its tries run low on the dead direct path before the peer's FALLBACK
    // arrives.
    for _ in 2..constants::CHANNEL_MAX_TRIES {
        time_out(&mut init_mgr, &link_id, 0);
    }
    let (_, resends) = init_mgr.detach_direct_route(&link_id, &mut rng).unwrap();
    assert_eq!(sent_sizes(&resends).len(), 1);
    let channel = init_mgr.links[&link_id].channel.as_ref().unwrap();
    assert_eq!(channel.get_tries(0), Some(1));
    // A full set of retries on the original route.
    for _ in 1..constants::CHANNEL_MAX_TRIES {
        assert_eq!(sent_sizes(&time_out(&mut init_mgr, &link_id, 0)).len(), 1);
    }
}

#[test]
fn channel_parts_reach_the_channel_only_on_a_link_that_ran_a_direct_path() {
    let (init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let raw = rns_core::channel::envelope::pack_envelope(7, 0, b"part");
    let part = rns_core::holepunch::encode_signal(
        rns_core::holepunch::CHANNEL_PART,
        &rns_core::holepunch::channel_parts::encode_channel_part(
            &rns_core::holepunch::channel_parts::ChannelPart {
                sequence: 0,
                index: 0,
                count: 1,
                data: &raw,
            },
        ),
    );
    let mut rng = OsRng;
    let packet = init_mgr.send_direct_link_signal(&link_id, &part, &mut rng);
    // Never upgraded: it is signalling like any other, left to Direct Link.
    let (received, _) = delivered_to(&mut resp_mgr, &packet);
    assert!(channel_payloads(&received).is_empty());
    assert!(received
        .iter()
        .any(|a| matches!(a, LinkManagerAction::DirectLinkSignal { .. })));

    resp_mgr.attach_direct_route(
        &link_id,
        rns_core::transport::types::InterfaceId(50_000),
        1200,
        None,
    );
    let (received, _) = delivered_to(&mut resp_mgr, &packet);
    assert_eq!(channel_payloads(&received), vec![b"part".to_vec()]);
}

#[test]
fn channel_retries_running_out_on_the_direct_path_fall_back_before_resending() {
    use rns_core::holepunch::DIRECT_MAX_PACKET;
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    go_direct(
        &mut init_mgr,
        &mut resp_mgr,
        &link_id,
        Some(DIRECT_MAX_PACKET),
        1472,
    );
    let mut rng = OsRng;
    init_mgr
        .send_channel_message(&link_id, 7, &[0x55; 1000], &mut rng)
        .unwrap();
    init_mgr
        .send_channel_message(&link_id, 7, b"small", &mut rng)
        .unwrap();
    // Sequence 0 runs out of tries on the direct path.
    for _ in 1..constants::CHANNEL_MAX_TRIES {
        assert_eq!(sent_sizes(&time_out(&mut init_mgr, &link_id, 0)).len(), 1);
    }
    let actions = time_out(&mut init_mgr, &link_id, 0);
    assert!(actions
        .iter()
        .any(|a| matches!(a, LinkManagerAction::DirectPathFailed { .. })));
    // The link is back on its original route and MTU before the resends
    // are packed: both go out sized for that route, the large one in
    // parts.
    assert_eq!(init_mgr.direct_route_interface(&link_id), None);
    assert_eq!(
        mtu_mdu(&init_mgr, &link_id),
        (constants::MTU as u32, constants::LINK_MDU)
    );
    let sizes = sent_sizes(&actions);
    assert!(sizes.len() > 2);
    assert!(sizes.iter().all(|size| *size <= constants::MTU));
    assert_eq!(
        signal_kinds(&init_mgr, &link_id, &actions).len(),
        sizes.len() - 1
    );
    assert_eq!(
        init_mgr.links[&link_id]
            .channel
            .as_ref()
            .unwrap()
            .outstanding(),
        2
    );
}

/// The raws of the link manager's `SendPacket` actions, counted as the
/// driver counts them when it dispatches them.
fn dispatch_counted(mgr: &mut LinkManager, actions: &[LinkManagerAction]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|action| match action {
            LinkManagerAction::SendPacket { raw, .. } => {
                mgr.count_sent_link_packet(&RawPacket::unpack(raw).unwrap());
                Some(raw.to_vec())
            }
            _ => None,
        })
        .collect()
}

fn deliver_on(
    mgr: &mut LinkManager,
    raw: &[u8],
    interface: u64,
    rng: &mut dyn Rng,
) -> Vec<LinkManagerAction> {
    let packet = RawPacket::unpack(raw).unwrap();
    mgr.handle_local_delivery(
        packet.destination_hash,
        raw,
        packet.packet_hash,
        rns_core::transport::types::InterfaceId(interface),
        rng,
    )
}

fn link_packet(link_id: &LinkId, packet_type: u8, context: u8, data: &[u8]) -> Vec<u8> {
    RawPacket::pack(
        PacketFlags {
            header_type: constants::HEADER_1,
            context_flag: constants::FLAG_UNSET,
            transport_type: constants::TRANSPORT_BROADCAST,
            destination_type: constants::DESTINATION_LINK,
            packet_type,
        },
        0,
        link_id,
        None,
        context,
        data,
    )
    .unwrap()
    .raw
    .to_vec()
}

// upstream 01ffb98e: `Link.__receive` adds `len(packet.raw)` to
// `Transport.link_rxb` for every packet a link accepts, and `Packet.send`
// adds `len(self.raw)` to `link_txb` for every packet sent on a link it
// does not refuse as closed (`Packet.resend()` adds nothing).
#[test]
fn local_link_traffic_counts_raw_bytes_as_upstream() {
    let mut rng = OsRng;
    let dest_hash = [0xDD; 16];
    let mut resp = LinkManager::unenforced();
    let (sig_prv, sig_pub) = make_dest_keys(&mut rng);
    resp.register_link_destination(dest_hash, sig_prv, sig_pub, ResourceStrategy::AcceptNone);
    let mut init = LinkManager::unenforced();
    let len = |raws: &[Vec<u8>]| raws.iter().map(Vec::len).sum::<usize>() as u64;
    let (mut init_rx, mut init_tx, mut resp_rx, mut resp_tx) = (0, 0, 0, 0);

    // The link request goes to the destination: neither side counts it.
    let (link_id, actions) =
        init.create_link(&dest_hash, &sig_pub, 1, constants::MTU as u32, &mut rng);
    let request = dispatch_counted(&mut init, &actions);
    assert_eq!(request.len(), 1);
    let actions = deliver_on(&mut resp, &request[0], 0, &mut rng);
    assert_eq!(init.local_link_traffic(), (0, 0));
    assert_eq!(resp.local_link_traffic(), (0, 0));

    // The proof is sent on the link; the initiator validates it outside
    // `Link.receive`, so it does not count as received.
    let proof = dispatch_counted(&mut resp, &actions);
    resp_tx += len(&proof);
    let actions = deliver_on(&mut init, &proof[0], 0, &mut rng);
    assert_eq!(init.local_link_traffic(), (0, 0));
    assert_eq!(resp.local_link_traffic(), (0, resp_tx));

    // The RTT packet reaches the responder's link in its handshake.
    let rtt = dispatch_counted(&mut init, &actions);
    init_tx += len(&rtt);
    let actions = deliver_on(&mut resp, &rtt[0], 0, &mut rng);
    resp_rx += rtt[0].len() as u64;
    resp_tx += len(&dispatch_counted(&mut resp, &actions));
    assert_eq!(resp.link_state(&link_id), Some(LinkState::Active));
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // Data both ways, as sent.
    let actions = init.send_on_link(&link_id, b"hello", constants::CONTEXT_NONE, &mut rng);
    let data = dispatch_counted(&mut init, &actions);
    init_tx += len(&data);
    let actions = deliver_on(&mut resp, &data[0], 0, &mut rng);
    resp_rx += data[0].len() as u64;
    resp_tx += len(&dispatch_counted(&mut resp, &actions));
    let actions = resp.send_on_link(&link_id, b"hi there", constants::CONTEXT_NONE, &mut rng);
    let data = dispatch_counted(&mut resp, &actions);
    resp_tx += len(&data);
    let actions = deliver_on(&mut init, &data[0], 0, &mut rng);
    init_rx += data[0].len() as u64;
    init_tx += len(&dispatch_counted(&mut init, &actions));
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // Keepalives: the responder's link takes the probe, the initiator's
    // its answer, but not its own probe echoed back.
    let probe = link_packet(
        &link_id,
        constants::PACKET_TYPE_DATA,
        constants::CONTEXT_KEEPALIVE,
        &[0xff],
    );
    let actions = deliver_on(&mut resp, &probe, 0, &mut rng);
    resp_rx += probe.len() as u64;
    resp_tx += len(&dispatch_counted(&mut resp, &actions));
    deliver_on(&mut init, &probe, 0, &mut rng);
    let answer = link_packet(
        &link_id,
        constants::PACKET_TYPE_DATA,
        constants::CONTEXT_KEEPALIVE,
        &[0xfe],
    );
    deliver_on(&mut init, &answer, 0, &mut rng);
    init_rx += answer.len() as u64;
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // Not handed to `Link.receive`: a cache request (Transport answers it)
    // and a packet proof (it goes to the receipts).
    let cache_request = link_packet(
        &link_id,
        constants::PACKET_TYPE_DATA,
        constants::CONTEXT_CACHE_REQUEST,
        &[0x11; 32],
    );
    deliver_on(&mut resp, &cache_request, 0, &mut rng);
    let packet_proof = link_packet(
        &link_id,
        constants::PACKET_TYPE_PROOF,
        constants::CONTEXT_NONE,
        &[0x22; 96],
    );
    deliver_on(&mut init, &packet_proof, 0, &mut rng);
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // A resource proof is, on the link's interface only.
    let resource_proof = link_packet(
        &link_id,
        constants::PACKET_TYPE_PROOF,
        constants::CONTEXT_RESOURCE_PRF,
        &[0x33; 64],
    );
    deliver_on(&mut resp, &resource_proof, 7, &mut rng);
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));
    deliver_on(&mut resp, &resource_proof, 0, &mut rng);
    resp_rx += resource_proof.len() as u64;
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // A channel envelope counts when first sent, not when resent.
    let send = |resend| rns_core::channel::ChannelAction::SendOnLink {
        raw: b"envelope".to_vec(),
        sequence: 0,
        resend,
    };
    let actions = resp.process_channel_actions(&link_id, vec![send(false)], &mut rng);
    resp_tx += len(&dispatch_counted(&mut resp, &actions));
    let actions = resp.process_channel_actions(&link_id, vec![send(true)], &mut rng);
    assert_eq!(dispatch_counted(&mut resp, &actions).len(), 1);
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));

    // So does a resource part: requested twice, it is sent twice and
    // counted once.
    let actions = init.send_resource(&link_id, &[0x5a; 1200], None, &mut rng);
    init_tx += len(&dispatch_counted(&mut init, &actions));
    let sender = &init.links[&link_id].outgoing_resources[0];
    let mut request = vec![constants::RESOURCE_HASHMAP_IS_NOT_EXHAUSTED];
    request.extend_from_slice(&sender.resource_hash);
    for hash in &sender.part_hashes {
        request.extend_from_slice(hash);
    }
    let mut actions = Vec::new();
    init.handle_resource_req_into(&link_id, &request, &mut rng, &mut actions);
    let parts = dispatch_counted(&mut init, &actions);
    assert!(!parts.is_empty());
    init_tx += len(&parts);
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    let mut actions = Vec::new();
    init.handle_resource_req_into(&link_id, &request, &mut rng, &mut actions);
    assert_eq!(dispatch_counted(&mut init, &actions), parts);
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));

    // LINKCLOSE goes out before the link closes and counts; a closed link
    // then takes nothing.
    let actions = resp.teardown_link(&link_id);
    let close = dispatch_counted(&mut resp, &actions);
    assert_eq!(close.len(), 1);
    resp_tx += len(&close);
    assert_eq!(resp.link_state(&link_id), Some(LinkState::Closed));
    let actions = init.send_on_link(&link_id, b"late", constants::CONTEXT_NONE, &mut rng);
    let late = dispatch_counted(&mut init, &actions);
    init_tx += len(&late);
    deliver_on(&mut resp, &late[0], 0, &mut rng);
    assert_eq!(init.local_link_traffic(), (init_rx, init_tx));
    assert_eq!(resp.local_link_traffic(), (resp_rx, resp_tx));
}

/// Upstream c40791e5 registers an outgoing resource with its link, and
/// marks it advertised, before its advertisement is sent, so a request
/// answering the advertisement at once finds it. The link manager only
/// hands out the advertisement once the sender is registered and
/// advertised, so the request that answers it is served.
#[test]
fn an_outgoing_resource_is_registered_before_its_advertisement_leaves() {
    let (mut init_mgr, mut resp_mgr, link_id) = setup_active_link();
    let mut rng = OsRng;
    resp_mgr.set_resource_strategy(&link_id, ResourceStrategy::AcceptAll);

    let adv_actions = init_mgr.send_resource(&link_id, b"registered first", None, &mut rng);
    let managed = init_mgr.links.get(&link_id).unwrap();
    assert_eq!(managed.outgoing_resources.len(), 1);
    let sender = &managed.outgoing_resources[0];
    assert_eq!(
        sender.status,
        rns_core::resource::ResourceStatus::Advertised
    );
    assert!(sender.adv_sent > 0.0);
    assert_eq!(sender.retries_left, sender.max_adv_retries);

    let deliver = |mgr: &mut LinkManager, raw: &[u8], rng: &mut OsRng| {
        let pkt = RawPacket::unpack(raw).unwrap();
        mgr.handle_local_delivery(
            pkt.destination_hash,
            raw,
            pkt.packet_hash,
            rns_core::transport::types::InterfaceId(0),
            rng,
        )
    };
    let sent = |actions: &[LinkManagerAction], context: u8| -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|action| match action {
                LinkManagerAction::SendPacket { raw, .. }
                    if RawPacket::unpack(raw).unwrap().context == context =>
                {
                    Some(raw.to_vec())
                }
                _ => None,
            })
            .collect()
    };

    let advertisements = sent(&adv_actions, constants::CONTEXT_RESOURCE_ADV);
    assert_eq!(advertisements.len(), 1);
    let answer = deliver(&mut resp_mgr, &advertisements[0], &mut rng);
    let requests = sent(&answer, constants::CONTEXT_RESOURCE_REQ);
    assert_eq!(requests.len(), 1, "the receiver requests the parts at once");
    let served = deliver(&mut init_mgr, &requests[0], &mut rng);
    assert!(
        !sent(&served, constants::CONTEXT_RESOURCE).is_empty(),
        "the immediate request finds the registered resource and gets its parts"
    );
}
