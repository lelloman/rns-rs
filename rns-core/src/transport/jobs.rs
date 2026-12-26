use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::announce_proc::build_retransmit_announce;
use super::tables::AnnounceMap;
use super::types::{InterfaceId, TransportAction};
use crate::constants;

/// Process announces pending retransmission.
///
/// Transport.py:519-577: For each announce_table entry where the
/// retransmit timeout has passed, either complete (remove) or
/// retransmit and schedule the next retry.
///
/// A broadcast whose announce was heard again on some interfaces while it
/// waited (upstream da368e05) gets those interfaces recorded in
/// `blocked_broadcasts`, by destination, for the gating that expands the
/// broadcast to skip them.
pub fn process_pending_announces(
    announce_table: &mut AnnounceMap,
    held_announces: &mut AnnounceMap,
    transport_identity_hash: &[u8; 16],
    now: f64,
    blocked_broadcasts: &mut BTreeMap<[u8; 16], BTreeSet<InterfaceId>>,
) -> Vec<TransportAction> {
    let mut actions = Vec::new();
    let mut completed = Vec::new();
    let mut due = Vec::new();

    for (dest_hash, entry) in announce_table.iter() {
        // Check local rebroadcast limit (Transport.py:523 checks retries >= LOCAL_REBROADCASTS_MAX)
        if entry.retries >= constants::LOCAL_REBROADCASTS_MAX {
            completed.push(*dest_hash);
            continue;
        }

        // Check retry limit
        if entry.retries > constants::PATHFINDER_R {
            completed.push(*dest_hash);
            continue;
        }

        // Check if it's time to retransmit
        if now > entry.retransmit_timeout {
            due.push((*dest_hash, entry.hops));
        }
    }

    due.sort_by_key(|(dest_hash, hops)| (*hops, *dest_hash));

    for (dest_hash, _) in due {
        let retransmit = announce_table
            .update(&dest_hash, |entry| {
                entry.retransmit_timeout = now + constants::PATHFINDER_G + constants::PATHFINDER_RW;
                entry.retries += 1;

                // An announce that arrived with PATHFINDER_M - 1 hops reaches
                // PATHFINDER_M here, which no node decodes. Upstream builds the
                // packet and `Packet.send` refuses it; the retry still counts.
                if entry.hops >= constants::PATHFINDER_M {
                    None
                } else {
                    let raw = build_retransmit_announce(entry, transport_identity_hash);
                    if entry.attached_interface.is_none() && !entry.blocked_interfaces.is_empty() {
                        blocked_broadcasts.insert(dest_hash, entry.blocked_interfaces.clone());
                    }
                    Some((raw, entry.attached_interface, entry.hops))
                }
            })
            .flatten();

        if let Some(held) = held_announces.remove(&dest_hash) {
            announce_table.insert(dest_hash, held);
        }

        if let Some((raw, attached_interface, hops)) = retransmit {
            log::trace!(target: crate::logging::PATHING_LOG_TARGET,
                "Rebroadcasting announce for {:02x?} with hop count {}{}",
                &dest_hash[..4],
                hops,
                if attached_interface.is_some() { " as path response" } else { "" },
            );
            if let Some(attached) = attached_interface {
                actions.push(TransportAction::SendOnInterface {
                    interface: attached,
                    raw: raw.into(),
                });
            } else {
                actions.push(TransportAction::BroadcastOnAllInterfaces {
                    raw: raw.into(),
                    exclude: None,
                });
            }

            actions.push(TransportAction::AnnounceRetransmit {
                destination_hash: dest_hash,
                hops,
                interface: attached_interface,
            });
        }
    }

    for dest_hash in &completed {
        announce_table.remove(dest_hash);
    }

    actions
}

/// Cull expired entries from the reverse table.
pub fn cull_reverse_table(
    reverse_table: &mut super::tables::ReverseTable,
    interfaces: &alloc::collections::BTreeMap<InterfaceId, super::types::InterfaceInfo>,
    now: f64,
) -> usize {
    let mut stale = Vec::new();
    for (hash, entry) in reverse_table.iter() {
        if now > entry.timestamp + constants::REVERSE_TIMEOUT
            || !interfaces.contains_key(&entry.outbound_interface)
            || !interfaces.contains_key(&entry.receiving_interface)
        {
            stale.push(*hash);
        }
    }

    let count = stale.len();
    for hash in stale {
        reverse_table.remove(&hash);
    }
    count
}

/// Whether the link table cull removes `entry`: a validated link after
/// `LINK_TIMEOUT` without traffic or once an interface of it is gone, an
/// unvalidated one once its proof timeout has passed.
pub(crate) fn link_entry_is_stale(
    entry: &super::tables::LinkEntry,
    interfaces: &alloc::collections::BTreeMap<InterfaceId, super::types::InterfaceInfo>,
    now: f64,
) -> bool {
    if entry.validated {
        now > entry.timestamp + constants::LINK_TIMEOUT
            || !interfaces.contains_key(&entry.next_hop_interface)
            || !interfaces.contains_key(&entry.received_interface)
    } else {
        now > entry.proof_timeout
    }
}

/// Cull expired entries from the link table.
pub fn cull_link_table(
    link_table: &mut super::tables::LinkTable,
    interfaces: &alloc::collections::BTreeMap<InterfaceId, super::types::InterfaceInfo>,
    now: f64,
) -> (usize, Vec<TransportAction>) {
    let mut stale = Vec::new();
    for (link_id, entry) in link_table.iter() {
        if link_entry_is_stale(entry, interfaces, now) {
            stale.push(*link_id);
        }
    }

    let count = stale.len();
    let mut actions = Vec::new();
    for id in &stale {
        actions.push(TransportAction::LinkClosed { link_id: *id });
    }
    for id in stale {
        link_table.remove(&id);
    }
    (count, actions)
}

/// Whether paths learnt on this interface are treated as slow: a known,
/// non-zero bitrate below `PATH_SLOW_BITRATE`.
fn is_slow_interface(
    interfaces: &alloc::collections::BTreeMap<InterfaceId, super::types::InterfaceInfo>,
    interface_id: &InterfaceId,
) -> bool {
    interfaces
        .get(interface_id)
        .and_then(|info| info.bitrate)
        .is_some_and(|bitrate| 0 < bitrate && bitrate < crate::constants::PATH_SLOW_BITRATE)
}

/// Cull expired entries from the path table.
///
/// Culls individual paths within each PathSet, then removes empty PathSets.
/// A hops-0 (instance-local) path is removed only when its interface is gone
/// or by the never-used pool cap (upstream 5bd93ad9).
/// Never-used paths expire after `unused_path_linger`, multiplied by
/// `PATH_SLOW_LINGER_FACTOR` on slow interfaces, where paths are expensive to
/// relearn. With `pool` given, the never-used pool is trimmed to its target:
/// destinations on fast interfaces are removed before those on slow ones, each
/// group ordered by expiry ascending so the earliest-expiring ones go first,
/// then by destination hash as upstream's sort key does (Transport.py:1202,
/// 1226). Removing the newest entries instead would keep stale paths and
/// discard fresh ones. Without `pool` the pool is left as it is, as upstream
/// does on passes where its pool check is not due.
///
/// The pool counts destinations, as upstream's table with one path each does,
/// not the alternative paths stored beside the primary: counting those would
/// divide the pool by `max_paths_per_destination`. A destination with any used
/// path is in use, and one trimmed from the pool loses all its paths. It ranks
/// by its latest-expiring path, and as slow if any of its paths is.
pub fn cull_path_table(
    path_table: &mut alloc::collections::BTreeMap<[u8; 16], super::tables::PathSet>,
    interfaces: &alloc::collections::BTreeMap<InterfaceId, super::types::InterfaceInfo>,
    now: f64,
    unused_path_linger: f64,
    pool: Option<UnusedPoolLimits>,
    hop_limiter: u8,
) -> usize {
    // Upstream counts used destinations over the whole table before removing
    // stale ones, and sizes the never-used pool from that count.
    let unused_pool_target = pool.map(|pool| {
        let used_count = path_table
            .values()
            .filter(|ps| ps.iter().any(|p| p.used != 0.0))
            .count();
        pool.target(used_count)
    });
    let mut culled = 0usize;
    let mut unused: alloc::vec::Vec<(u8, f64, [u8; 16])> = alloc::vec::Vec::new();
    for (dest_hash, ps) in path_table.iter_mut() {
        let before = ps.len();
        ps.retain(|p| {
            let linger = if is_slow_interface(interfaces, &p.receiving_interface) {
                unused_path_linger * crate::constants::PATH_SLOW_LINGER_FACTOR
            } else {
                unused_path_linger
            };
            // Upstream 5bd93ad9: a hops-0 path is instance-local (a local
            // client's destination) and is not removed for expiry or for
            // lingering unused.
            let instance_local = p.hops == 0;
            // Upstream f96cef7e also removes a path, used or not, with more
            // hops than the hop limiter allows.
            (now <= p.expires || instance_local)
                && interfaces.contains_key(&p.receiving_interface)
                && !(!instance_local && p.used == 0.0 && now > p.timestamp + linger)
                && p.hops <= hop_limiter
        });
        culled += before - ps.len();
        if unused_pool_target.is_none() {
            continue;
        }
        if ps.is_empty() || ps.iter().any(|p| p.used != 0.0) {
            continue;
        }
        let slow = ps
            .iter()
            .any(|p| is_slow_interface(interfaces, &p.receiving_interface));
        let expires = ps.iter().map(|p| p.expires).fold(f64::MIN, f64::max);
        unused.push((u8::from(slow), expires, *dest_hash));
    }
    let unused_pool_target = unused_pool_target.unwrap_or(usize::MAX);
    if unused.len() > unused_pool_target {
        let remove_count = unused.len() - unused_pool_target;
        // Upstream sorts (slow, expiry, destination hash) tuples.
        unused.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.total_cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        for (_, _, dest_hash) in unused.into_iter().take(remove_count) {
            if let Some(ps) = path_table.remove(&dest_hash) {
                culled += ps.len();
            }
        }
    }
    path_table.retain(|_, ps| !ps.is_empty());
    if culled > 0 {
        log::trace!(target: crate::logging::PATHING_LOG_TARGET,
            "Removed {} expired, unavailable, unused or excessive hops path table entries",
            culled,
        );
    }
    culled
}

/// The bounds on the pool of never-used paths (upstream 023849ed): its
/// target is `max` until more than `used_target` destinations are in use, then
/// shrinks by one per extra used destination, down to `min`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnusedPoolLimits {
    /// Largest target for the never-used pool, in destinations.
    pub max: usize,
    /// Smallest target for the never-used pool, in destinations.
    pub min: usize,
    /// Number of used destinations above which the target starts to shrink.
    pub used_target: usize,
}

impl UnusedPoolLimits {
    /// Upstream's limits: `PATH_POOL_UNUSED_MAX`, `PATH_POOL_UNUSED_MIN` and `PATH_POOL_USED_TARGET`.
    pub const UPSTREAM: Self = Self {
        max: crate::constants::PATH_POOL_UNUSED_MAX,
        min: crate::constants::PATH_POOL_UNUSED_MIN,
        used_target: crate::constants::PATH_POOL_USED_TARGET,
    };

    /// A target that does not depend on how many destinations are in use.
    pub const fn fixed(target: usize) -> Self {
        Self {
            max: target,
            min: target,
            used_target: usize::MAX,
        }
    }

    /// The never-used pool target with `used_count` destinations in use.
    pub fn target(&self, used_count: usize) -> usize {
        let trim = used_count.saturating_sub(self.used_target);
        self.min.max(self.max.saturating_sub(trim))
    }
}

/// Remove path state entries that no longer have a corresponding path.
pub fn cull_path_states(
    path_states: &mut alloc::collections::BTreeMap<[u8; 16], u8>,
    path_table: &alloc::collections::BTreeMap<[u8; 16], super::tables::PathSet>,
) -> usize {
    let mut stale = Vec::new();
    for dest_hash in path_states.keys() {
        let has_path = path_table.get(dest_hash).is_some_and(|ps| !ps.is_empty());
        if !has_path {
            stale.push(*dest_hash);
        }
    }

    let count = stale.len();
    for hash in stale {
        path_states.remove(&hash);
    }
    count
}

/// Forget accepted emissions stored more than `PATHFINDER_E` ago, the
/// longest a path stored from them lives, and the oldest beyond
/// `ACCEPTED_EMISSIONS_MAX`. Returns how many were removed.
pub(super) fn cull_accepted_emissions(
    accepted: &mut BTreeMap<[u8; 16], super::AcceptedEmission>,
    now: f64,
) -> usize {
    let before = accepted.len();
    accepted.retain(|_, emission| now < emission.stored_at + constants::PATHFINDER_E);
    if accepted.len() > constants::ACCEPTED_EMISSIONS_MAX {
        let surplus = accepted.len() - constants::ACCEPTED_EMISSIONS_MAX;
        let mut oldest: Vec<(f64, [u8; 16])> = accepted
            .iter()
            .map(|(dest, emission)| (emission.stored_at, *dest))
            .collect();
        oldest.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        for (_, dest) in oldest.into_iter().take(surplus) {
            accepted.remove(&dest);
        }
    }
    before - accepted.len()
}

#[cfg(test)]
mod tests {
    use super::super::tables::*;
    use super::super::types::*;
    use super::*;
    use alloc::collections::BTreeMap;

    fn make_announce_entry(
        dest_hash: [u8; 16],
        retransmit_timeout: f64,
        retries: u8,
        local_rebroadcasts: u8,
    ) -> AnnounceEntry {
        AnnounceEntry {
            timestamp: 1000.0,
            retransmit_timeout,
            retries,
            received_from: [0xAA; 16],
            hops: 2,
            packet_raw: vec![0x01, 0x02], // minimal
            packet_data: vec![0xCC; 10],
            destination_hash: dest_hash,
            context_flag: 0,
            local_rebroadcasts,
            block_rebroadcasts: false,
            attached_interface: None,
            packet_hash: [0; 32],
            blocked_interfaces: Default::default(),
        }
    }

    fn make_interface_info(id: u64) -> InterfaceInfo {
        InterfaceInfo {
            stamp_costs: Default::default(),
            id: InterfaceId(id),
            name: String::from("test"),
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
    fn test_process_pending_retransmit() {
        let dest = [0x11; 16];
        let mut table = AnnounceMap::new();
        table.insert(dest, make_announce_entry(dest, 999.0, 0, 0));
        let mut held = AnnounceMap::new();
        let transport_hash = [0xBB; 16];

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &transport_hash,
            1000.0,
            &mut BTreeMap::new(),
        );

        // Should have retransmitted (broadcast + announce retransmit notification)
        assert_eq!(actions.len(), 2);
        assert!(matches!(
            &actions[0],
            TransportAction::BroadcastOnAllInterfaces { .. }
        ));
        assert!(matches!(
            &actions[1],
            TransportAction::AnnounceRetransmit { .. }
        ));

        // Retries should have increased
        assert_eq!(table[&dest].retries, 1);
    }

    #[test]
    fn test_process_pending_retry_limit_reached() {
        let dest = [0x22; 16];
        let mut table = AnnounceMap::new();
        table.insert(dest, make_announce_entry(dest, 999.0, 2, 0)); // retries > PATHFINDER_R(1)
        let mut held = AnnounceMap::new();

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &[0; 16],
            1000.0,
            &mut BTreeMap::new(),
        );

        assert!(actions.is_empty());
        assert!(!table.contains_key(&dest)); // removed
    }

    #[test]
    fn test_process_pending_local_rebroadcast_limit() {
        let dest = [0x33; 16];
        let mut table = AnnounceMap::new();
        // Python Transport.py:523: checks retries >= LOCAL_REBROADCASTS_MAX(2)
        let entry = make_announce_entry(dest, 999.0, 2, 0); // retries=2 >= MAX(2), retries > 0
        table.insert(dest, entry);
        let mut held = AnnounceMap::new();

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &[0; 16],
            1000.0,
            &mut BTreeMap::new(),
        );

        assert!(actions.is_empty());
        assert!(!table.contains_key(&dest));
    }

    #[test]
    fn test_process_pending_not_yet_time() {
        let dest = [0x44; 16];
        let mut table = AnnounceMap::new();
        table.insert(dest, make_announce_entry(dest, 2000.0, 0, 0)); // timeout in future
        let mut held = AnnounceMap::new();

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &[0; 16],
            1000.0,
            &mut BTreeMap::new(),
        );

        assert!(actions.is_empty());
        assert!(table.contains_key(&dest)); // still there
    }

    #[test]
    fn process_pending_retransmits_due_announces_in_hop_order() {
        let high_hop_dest = [0x11; 16];
        let low_hop_dest = [0x22; 16];
        let mut high_hop = make_announce_entry(high_hop_dest, 999.0, 0, 0);
        high_hop.hops = 5;
        let mut low_hop = make_announce_entry(low_hop_dest, 999.0, 0, 0);
        low_hop.hops = 1;
        let mut table = AnnounceMap::new();
        table.insert(high_hop_dest, high_hop);
        table.insert(low_hop_dest, low_hop);
        let mut held = AnnounceMap::new();

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &[0; 16],
            1000.0,
            &mut BTreeMap::new(),
        );

        let sent_hops: Vec<u8> = actions
            .iter()
            .filter_map(|action| match action {
                TransportAction::BroadcastOnAllInterfaces { raw, .. } => raw.get(1).copied(),
                TransportAction::SendOnInterface { raw, .. } => raw.get(1).copied(),
                _ => None,
            })
            .collect();
        assert_eq!(sent_hops, vec![1, 5]);
    }

    #[test]
    fn process_pending_reinserts_held_announce_after_path_response_retransmit() {
        let dest = [0x55; 16];
        let mut path_response = make_announce_entry(dest, 999.0, 0, 0);
        path_response.hops = 2;
        path_response.block_rebroadcasts = true;
        let mut held_entry = make_announce_entry(dest, 1500.0, 0, 0);
        held_entry.hops = 7;
        held_entry.block_rebroadcasts = false;
        held_entry.packet_data = vec![0x77; 10];
        let mut table = AnnounceMap::new();
        table.insert(dest, path_response);
        let mut held = AnnounceMap::new();
        held.insert(dest, held_entry.clone());

        let actions = process_pending_announces(
            &mut table,
            &mut held,
            &[0; 16],
            1000.0,
            &mut BTreeMap::new(),
        );

        assert!(actions.iter().any(|action| matches!(
            action,
            TransportAction::AnnounceRetransmit {
                destination_hash,
                hops: 2,
                ..
            } if *destination_hash == dest
        )));
        assert!(held.is_empty());
        let active = table
            .get(&dest)
            .expect("held announce should be reinserted");
        assert_eq!(active.hops, 7);
        assert_eq!(active.packet_data, vec![0x77; 10]);
        assert!(!active.block_rebroadcasts);
    }

    #[test]
    fn test_cull_reverse_table_timeout() {
        let mut table = crate::transport::tables::ReverseTable::default();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(InterfaceId(2), make_interface_info(2));

        table.insert(
            [0x11; 16],
            ReverseEntry {
                receiving_interface: InterfaceId(1),
                outbound_interface: InterfaceId(2),
                timestamp: 100.0,
            },
        );

        // Kept for three minutes (upstream 023849ed), then culled.
        assert_eq!(cull_reverse_table(&mut table, &interfaces, 280.0), 0);
        let count = cull_reverse_table(&mut table, &interfaces, 281.0);
        assert_eq!(count, 1);
        assert!(table.is_empty());
    }

    #[test]
    fn unused_path_pool_target_follows_used_count() {
        let pool = UnusedPoolLimits::UPSTREAM;
        assert_eq!(pool.target(0), 1536);
        assert_eq!(pool.target(2048), 1536);
        assert_eq!(pool.target(2148), 1436);
        assert_eq!(pool.target(3072), 512);
        assert_eq!(pool.target(10_000), 512);
        assert_eq!(UnusedPoolLimits::fixed(2).target(1_000_000), 2);
    }

    #[test]
    fn unused_pool_shrinks_once_used_paths_exceed_their_target() {
        // Three used paths over a used target of one trim the unused pool
        // from four to two, culling the earliest-expiring unused paths.
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        let mut table = BTreeMap::new();
        for i in 0..3u8 {
            table.insert([0x10 + i; 16], path_with_usage(100.0, 9_000.0, 150.0));
        }
        for i in 0..4u8 {
            table.insert(
                [0x20 + i; 16],
                path_with_usage(100.0, 1_000.0 + f64::from(i), 0.0),
            );
        }
        let pool = UnusedPoolLimits {
            max: 4,
            min: 1,
            used_target: 1,
        };
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            99_999.0,
            Some(pool),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 2);
        assert!(!table.contains_key(&[0x20; 16]));
        assert!(!table.contains_key(&[0x21; 16]));
        assert!(table.contains_key(&[0x22; 16]));
        assert!(table.contains_key(&[0x23; 16]));
        assert_eq!(table.len(), 5);
    }

    #[test]
    fn test_cull_reverse_table_missing_interface() {
        let mut table = crate::transport::tables::ReverseTable::default();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        // Interface 2 is missing

        table.insert(
            [0x22; 16],
            ReverseEntry {
                receiving_interface: InterfaceId(1),
                outbound_interface: InterfaceId(2), // missing
                timestamp: 1000.0,
            },
        );

        let count = cull_reverse_table(&mut table, &interfaces, 1001.0);
        assert_eq!(count, 1);
    }

    #[test]
    fn test_cull_link_table_validated_timeout() {
        let mut table = LinkTable::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(InterfaceId(2), make_interface_info(2));

        table.insert(
            [0x33; 16],
            LinkEntry {
                timestamp: 100.0,
                next_hop_transport_id: [0; 16],
                next_hop_interface: InterfaceId(1),
                remaining_hops: 3,
                received_interface: InterfaceId(2),
                taken_hops: 2,
                destination_hash: [0xAA; 16],
                validated: true,
                proof_timeout: 200.0,
                traffic: 0,
            },
        );

        // now > 100.0 + 900.0 = 1000.0
        let (count, closed_actions) = cull_link_table(&mut table, &interfaces, 1100.0);
        assert_eq!(count, 1);
        assert_eq!(closed_actions.len(), 1);
        assert!(
            matches!(&closed_actions[0], TransportAction::LinkClosed { link_id } if *link_id == [0x33; 16])
        );
    }

    #[test]
    fn test_cull_link_table_unvalidated_proof_timeout() {
        let mut table = LinkTable::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(InterfaceId(2), make_interface_info(2));

        table.insert(
            [0x44; 16],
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

        // now > proof_timeout (200.0)
        let (count, closed_actions) = cull_link_table(&mut table, &interfaces, 201.0);
        assert_eq!(count, 1);
        assert_eq!(closed_actions.len(), 1);
        assert!(
            matches!(&closed_actions[0], TransportAction::LinkClosed { link_id } if *link_id == [0x44; 16])
        );
    }

    #[test]
    fn test_cull_path_table() {
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));

        table.insert(
            [0x55; 16],
            super::super::tables::PathSet::from_single(
                PathEntry {
                    timestamp: 100.0,
                    next_hop: [0; 16],
                    hops: 2,
                    expires: 500.0,
                    random_blobs: Vec::new(),
                    receiving_interface: InterfaceId(1),
                    packet_hash: [0; 32],
                    announce_raw: None,
                    used: 0.0,
                },
                1,
            ),
        );

        let count = cull_path_table(
            &mut table,
            &interfaces,
            600.0,
            crate::constants::UNUSED_PATH_LINGER,
            Some(UnusedPoolLimits::UPSTREAM),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
    }

    #[test]
    fn instance_local_paths_go_only_with_their_interface_or_the_pool_cap() {
        // Upstream 5bd93ad9: a hops-0 path is not removed for expiry or for
        // lingering unused, whatever interface it was learnt on; a missing
        // interface and the never-used pool cap still remove it. A path one
        // hop away goes on either count.
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(
            InterfaceId(2),
            InterfaceInfo {
                is_local_client: true,
                ..make_interface_info(2)
            },
        );
        let path = |hops: u8, iface: u64, expires: f64| {
            super::super::tables::PathSet::from_single(
                PathEntry {
                    timestamp: 100.0,
                    next_hop: [0; 16],
                    hops,
                    expires,
                    random_blobs: Vec::new(),
                    receiving_interface: InterfaceId(iface),
                    packet_hash: [0; 32],
                    announce_raw: None,
                    used: 0.0,
                },
                1,
            )
        };
        let now = 100.0 + crate::constants::UNUSED_PATH_LINGER + 1.0;
        let cull = |table: &mut BTreeMap<[u8; 16], super::super::tables::PathSet>,
                    pool: Option<UnusedPoolLimits>| {
            cull_path_table(
                table,
                &interfaces,
                now,
                crate::constants::UNUSED_PATH_LINGER,
                pool,
                crate::constants::HOP_LIMITER,
            )
        };

        let mut table = BTreeMap::new();
        // Unused past the linger.
        table.insert([0x01; 16], path(0, 1, 99_999.0));
        table.insert([0x02; 16], path(0, 2, 99_999.0));
        table.insert([0x03; 16], path(1, 2, 99_999.0));
        // Expired.
        table.insert([0x04; 16], path(0, 1, 200.0));
        table.insert([0x05; 16], path(1, 1, 200.0));
        // Interface gone.
        table.insert([0x06; 16], path(0, 3, 99_999.0));
        cull(&mut table, Some(UnusedPoolLimits::fixed(2048)));
        let kept: Vec<u8> = table.keys().map(|key| key[0]).collect();
        assert_eq!(kept, vec![0x01, 0x02, 0x04]);

        // The never-used pool cap removes instance-local paths too.
        cull(&mut table, Some(UnusedPoolLimits::fixed(0)));
        assert!(table.is_empty());
    }

    /// A destination with one path per `(expires, used, interface)`, each
    /// through its own next hop.
    fn paths_of_destination(paths: &[(f64, f64, u64)]) -> PathSet {
        let mut set: Option<PathSet> = None;
        for (index, (expires, used, interface)) in paths.iter().enumerate() {
            let entry = PathEntry {
                timestamp: 100.0,
                next_hop: [index as u8 + 1; 16],
                hops: index as u8 + 1,
                expires: *expires,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(*interface),
                packet_hash: [0; 32],
                announce_raw: None,
                used: *used,
            };
            match set.as_mut() {
                Some(set) => set.upsert(entry),
                None => set = Some(PathSet::from_single(entry, paths.len())),
            }
        }
        set.unwrap()
    }

    fn cull_to_pool(table: &mut BTreeMap<[u8; 16], PathSet>, pool: UnusedPoolLimits) -> usize {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(
            InterfaceId(2),
            InterfaceInfo {
                bitrate: Some(crate::constants::PATH_SLOW_BITRATE - 1),
                ..make_interface_info(2)
            },
        );
        cull_path_table(
            table,
            &interfaces,
            200.0,
            crate::constants::UNUSED_PATH_LINGER,
            Some(pool),
            crate::constants::HOP_LIMITER,
        )
    }

    /// A relay with four paths per destination kept a quarter as many
    /// never-used destinations as one with a single path.
    #[test]
    fn never_used_pool_counts_destinations_whatever_their_alternatives() {
        for paths_per_destination in [1usize, 2, 4] {
            let mut table = BTreeMap::new();
            for index in 0..10u8 {
                let expires = 1000.0 + f64::from(index);
                table.insert(
                    [index; 16],
                    paths_of_destination(&alloc::vec![(expires, 0.0, 1); paths_per_destination]),
                );
            }
            let culled = cull_to_pool(&mut table, UnusedPoolLimits::fixed(6));
            assert_eq!(culled, 4 * paths_per_destination);
            let kept: Vec<u8> = table.keys().map(|key| key[0]).collect();
            assert_eq!(kept, vec![4, 5, 6, 7, 8, 9]);
            assert!(table.values().all(|set| set.len() == paths_per_destination));
        }
    }

    #[test]
    fn alternatives_of_a_used_destination_are_outside_the_never_used_pool() {
        let mut table = BTreeMap::new();
        table.insert(
            [0x01; 16],
            paths_of_destination(&[(1000.0, 150.0, 1), (1000.0, 0.0, 1)]),
        );
        table.insert([0x02; 16], paths_of_destination(&[(2000.0, 0.0, 1)]));
        assert_eq!(cull_to_pool(&mut table, UnusedPoolLimits::fixed(0)), 1);
        assert_eq!(table.len(), 1);
        assert_eq!(table[&[0x01; 16]].len(), 2);
    }

    #[test]
    fn used_destinations_shrink_the_pool_once_each() {
        let limits = UnusedPoolLimits {
            max: 3,
            min: 0,
            used_target: 1,
        };
        let mut table = BTreeMap::new();
        // Two destinations in use, over four used paths: one above the target.
        for dest in [0x01, 0x02] {
            table.insert(
                [dest; 16],
                paths_of_destination(&[(1000.0, 150.0, 1), (1000.0, 150.0, 1)]),
            );
        }
        for dest in [0x03, 0x04, 0x05] {
            table.insert([dest; 16], paths_of_destination(&[(1000.0, 0.0, 1)]));
        }
        assert_eq!(cull_to_pool(&mut table, limits), 1);
        assert!(!table.contains_key(&[0x03; 16]));
        assert_eq!(table.len(), 4);
    }

    #[test]
    fn never_used_destinations_rank_by_their_latest_expiry_and_slowest_interface() {
        let mut table = BTreeMap::new();
        // Its first path expires first of all, its second last.
        table.insert(
            [0x01; 16],
            paths_of_destination(&[(500.0, 0.0, 1), (3000.0, 0.0, 1)]),
        );
        table.insert([0x02; 16], paths_of_destination(&[(2000.0, 0.0, 1)]));
        // Expires early, but one path is over a slow interface.
        table.insert(
            [0x03; 16],
            paths_of_destination(&[(600.0, 0.0, 1), (600.0, 0.0, 2)]),
        );
        assert_eq!(cull_to_pool(&mut table, UnusedPoolLimits::fixed(2)), 1);
        assert!(!table.contains_key(&[0x02; 16]));
        assert_eq!(cull_to_pool(&mut table, UnusedPoolLimits::fixed(1)), 2);
        assert!(table.contains_key(&[0x03; 16]));
    }

    fn path_with_usage(timestamp: f64, expires: f64, used: f64) -> super::super::tables::PathSet {
        super::super::tables::PathSet::from_single(
            PathEntry {
                timestamp,
                next_hop: [0; 16],
                hops: 1,
                expires,
                random_blobs: Vec::new(),
                receiving_interface: InterfaceId(1),
                packet_hash: [0; 32],
                announce_raw: None,
                used,
            },
            1,
        )
    }

    #[test]
    fn cull_removes_paths_with_more_hops_than_the_hop_limiter() {
        // Upstream f96cef7e: a path beyond the hop limiter goes, used or not;
        // one at the limit stays.
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        let with_hops = |hops: u8, used: f64| {
            super::super::tables::PathSet::from_single(
                PathEntry {
                    timestamp: 100.0,
                    next_hop: [0; 16],
                    hops,
                    expires: 9999.0,
                    random_blobs: Vec::new(),
                    receiving_interface: InterfaceId(1),
                    packet_hash: [0; 32],
                    announce_raw: None,
                    used,
                },
                1,
            )
        };
        table.insert([0x11; 16], with_hops(4, 150.0));
        table.insert([0x22; 16], with_hops(5, 150.0));
        table.insert([0x33; 16], with_hops(5, 0.0));
        table.insert([0x44; 16], with_hops(3, 0.0));

        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            crate::constants::UNUSED_PATH_LINGER,
            Some(UnusedPoolLimits::fixed(2048)),
            4,
        );
        assert_eq!(count, 2);
        assert!(table.contains_key(&[0x11; 16]));
        assert!(!table.contains_key(&[0x22; 16]));
        assert!(!table.contains_key(&[0x33; 16]));
        assert!(table.contains_key(&[0x44; 16]));

        // At the default limiter (PATHFINDER_M) no announced path is culled
        // for its hops.
        table.insert([0x55; 16], with_hops(crate::constants::PATHFINDER_M, 150.0));
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            crate::constants::UNUSED_PATH_LINGER,
            Some(UnusedPoolLimits::fixed(2048)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 0);
    }

    #[test]
    fn test_cull_never_used_paths_after_linger() {
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));

        table.insert([0x11; 16], path_with_usage(100.0, 9999.0, 0.0));
        table.insert([0x22; 16], path_with_usage(100.0, 9999.0, 150.0));

        let count = cull_path_table(
            &mut table,
            &interfaces,
            300.0,
            100.0,
            Some(UnusedPoolLimits::fixed(2048)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert!(!table.contains_key(&[0x11; 16]));
        assert!(table.contains_key(&[0x22; 16]));
    }

    #[test]
    fn test_cull_never_used_pool_to_target() {
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));

        table.insert([0x31; 16], path_with_usage(100.0, 1000.0, 0.0));
        table.insert([0x32; 16], path_with_usage(100.0, 2000.0, 0.0));
        table.insert([0x33; 16], path_with_usage(100.0, 3000.0, 0.0));

        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            9999.0,
            Some(UnusedPoolLimits::fixed(2)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert!(!table.contains_key(&[0x31; 16]));
        assert!(table.contains_key(&[0x32; 16]));
        assert!(table.contains_key(&[0x33; 16]));
    }

    #[test]
    fn unused_pool_cull_removes_the_selected_destinations() {
        // Upstream 1ee89ad8: the pool cull queued each entry's expiry instead
        // of its destination hash, so no path was removed and the pool never
        // shrank. Culling must leave exactly the target and be stable after.
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        for i in 0..5u8 {
            table.insert(
                [0x50 + i; 16],
                path_with_usage(100.0, 1000.0 + f64::from(i), 0.0),
            );
        }

        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                200.0,
                9999.0,
                Some(UnusedPoolLimits::fixed(2)),
                crate::constants::HOP_LIMITER
            ),
            3
        );
        assert_eq!(table.len(), 2);
        assert!(table.contains_key(&[0x53; 16]));
        assert!(table.contains_key(&[0x54; 16]));
        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                200.0,
                9999.0,
                Some(UnusedPoolLimits::fixed(2)),
                crate::constants::HOP_LIMITER
            ),
            0
        );
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn unused_path_pool_order_is_by_expiry_not_insertion() {
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));

        // Insert newest-expiring first so insertion order and expiry order
        // disagree; culling must still drop the earliest-expiring entry.
        table.insert([0x41; 16], path_with_usage(100.0, 3000.0, 0.0));
        table.insert([0x42; 16], path_with_usage(100.0, 1000.0, 0.0));
        table.insert([0x43; 16], path_with_usage(100.0, 2000.0, 0.0));

        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            9999.0,
            Some(UnusedPoolLimits::fixed(2)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert!(!table.contains_key(&[0x42; 16]));
        assert!(table.contains_key(&[0x41; 16]));
        assert!(table.contains_key(&[0x43; 16]));
    }

    fn path_on_interface(
        interface: InterfaceId,
        timestamp: f64,
        expires: f64,
        used: f64,
    ) -> super::super::tables::PathSet {
        super::super::tables::PathSet::from_single(
            PathEntry {
                timestamp,
                next_hop: [0; 16],
                hops: 1,
                expires,
                random_blobs: Vec::new(),
                receiving_interface: interface,
                packet_hash: [0; 32],
                announce_raw: None,
                used,
            },
            1,
        )
    }

    fn slow_and_fast_interfaces() -> BTreeMap<InterfaceId, InterfaceInfo> {
        let mut interfaces = BTreeMap::new();
        let mut slow = make_interface_info(1);
        slow.bitrate = Some(crate::constants::PATH_SLOW_BITRATE - 1);
        interfaces.insert(InterfaceId(1), slow);
        let mut fast = make_interface_info(2);
        fast.bitrate = Some(crate::constants::PATH_SLOW_BITRATE);
        interfaces.insert(InterfaceId(2), fast);
        // No bitrate known: not slow.
        interfaces.insert(InterfaceId(3), make_interface_info(3));
        // A zero bitrate is "unknown", not slow.
        let mut zero = make_interface_info(4);
        zero.bitrate = Some(0);
        interfaces.insert(InterfaceId(4), zero);
        interfaces
    }

    #[test]
    fn never_used_paths_on_slow_interfaces_linger_longer() {
        let interfaces = slow_and_fast_interfaces();
        let linger = 100.0;
        let mut table = BTreeMap::new();
        for (dest, iface) in [(0x51u8, 1u64), (0x52, 2), (0x53, 3), (0x54, 4)] {
            table.insert(
                [dest; 16],
                path_on_interface(InterfaceId(iface), 100.0, 99_999.0, 0.0),
            );
        }
        // Past the plain linger: everything but the slow-interface path goes.
        let now = 100.0 + linger + 1.0;
        let count = cull_path_table(
            &mut table,
            &interfaces,
            now,
            linger,
            Some(UnusedPoolLimits::fixed(2048)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 3);
        assert!(table.contains_key(&[0x51; 16]));

        // The slow-interface path survives until the factored linger passes.
        let before_factored = 100.0 + linger * crate::constants::PATH_SLOW_LINGER_FACTOR;
        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                before_factored,
                linger,
                Some(UnusedPoolLimits::fixed(2048)),
                crate::constants::HOP_LIMITER
            ),
            0
        );
        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                before_factored + 1.0,
                linger,
                Some(UnusedPoolLimits::fixed(2048)),
                crate::constants::HOP_LIMITER
            ),
            1
        );
        assert!(table.is_empty());
    }

    #[test]
    fn used_paths_on_slow_interfaces_are_not_special() {
        let interfaces = slow_and_fast_interfaces();
        let mut table = BTreeMap::new();
        table.insert(
            [0x61; 16],
            path_on_interface(InterfaceId(1), 100.0, 500.0, 150.0),
        );
        // A used path expires on its own timer regardless of the interface.
        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                499.0,
                10.0,
                Some(UnusedPoolLimits::fixed(2048)),
                crate::constants::HOP_LIMITER
            ),
            0
        );
        assert_eq!(
            cull_path_table(
                &mut table,
                &interfaces,
                501.0,
                10.0,
                Some(UnusedPoolLimits::fixed(2048)),
                crate::constants::HOP_LIMITER
            ),
            1
        );
    }

    #[test]
    fn unused_pool_cull_removes_fast_interface_paths_before_slow_ones() {
        let interfaces = slow_and_fast_interfaces();
        let mut table = BTreeMap::new();
        // Slow-interface paths expire earliest, which would make them the
        // first victims under plain expiry ordering.
        table.insert(
            [0x71; 16],
            path_on_interface(InterfaceId(1), 100.0, 1000.0, 0.0),
        );
        table.insert(
            [0x72; 16],
            path_on_interface(InterfaceId(1), 100.0, 1100.0, 0.0),
        );
        table.insert(
            [0x73; 16],
            path_on_interface(InterfaceId(2), 100.0, 3000.0, 0.0),
        );
        table.insert(
            [0x74; 16],
            path_on_interface(InterfaceId(3), 100.0, 2000.0, 0.0),
        );
        table.insert(
            [0x75; 16],
            path_on_interface(InterfaceId(4), 100.0, 4000.0, 0.0),
        );

        // Cull two to reach a pool target of three: the two earliest-expiring
        // fast-interface paths go, the slow-interface ones stay.
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            99_999.0,
            Some(UnusedPoolLimits::fixed(3)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 2);
        assert!(table.contains_key(&[0x71; 16]));
        assert!(table.contains_key(&[0x72; 16]));
        assert!(!table.contains_key(&[0x74; 16]), "fast, expires 2000");
        assert!(!table.contains_key(&[0x73; 16]), "fast, expires 3000");
        assert!(table.contains_key(&[0x75; 16]), "fast, expires 4000");

        // The last fast-interface path goes before any slow one.
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            99_999.0,
            Some(UnusedPoolLimits::fixed(2)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert!(!table.contains_key(&[0x75; 16]));

        // Once only slow-interface paths remain they are culled by expiry.
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            99_999.0,
            Some(UnusedPoolLimits::fixed(1)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert!(!table.contains_key(&[0x71; 16]));
        assert!(table.contains_key(&[0x72; 16]));
    }

    #[test]
    fn test_cull_path_states() {
        let mut states = BTreeMap::new();
        let path_table = BTreeMap::new(); // empty path table

        states.insert([0x66; 16], constants::STATE_RESPONSIVE);
        states.insert([0x77; 16], constants::STATE_UNRESPONSIVE);

        let count = cull_path_states(&mut states, &path_table);
        assert_eq!(count, 2);
        assert!(states.is_empty());
    }

    #[test]
    fn test_cull_retains_valid_entries() {
        let mut table = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));

        table.insert(
            [0x88; 16],
            super::super::tables::PathSet::from_single(
                PathEntry {
                    timestamp: 1000.0,
                    next_hop: [0; 16],
                    hops: 1,
                    expires: 9999.0, // far future
                    random_blobs: Vec::new(),
                    receiving_interface: InterfaceId(1),
                    packet_hash: [0; 32],
                    announce_raw: None,
                    used: 0.0,
                },
                1,
            ),
        );

        let count = cull_path_table(
            &mut table,
            &interfaces,
            1100.0,
            crate::constants::UNUSED_PATH_LINGER,
            Some(UnusedPoolLimits::UPSTREAM),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 0);
        assert_eq!(table.len(), 1);
    }

    fn link(
        validated: bool,
        timestamp: f64,
        proof_timeout: f64,
        next: u64,
        recv: u64,
    ) -> LinkEntry {
        LinkEntry {
            timestamp,
            next_hop_transport_id: [0x77; 16],
            next_hop_interface: InterfaceId(next),
            remaining_hops: 2,
            received_interface: InterfaceId(recv),
            taken_hops: 2,
            destination_hash: [0x99; 16],
            validated,
            proof_timeout,
            traffic: 0,
        }
    }

    /// Upstream culls a validated link once more than LINK_TIMEOUT has
    /// passed since its last activity or when either of its interfaces is
    /// gone, and an unvalidated one once past its proof timeout.
    #[test]
    fn cull_link_table_follows_upstream_timeouts_and_interfaces() {
        let now = 2000.0;
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        interfaces.insert(InterfaceId(2), make_interface_info(2));
        let mut table = LinkTable::new();
        let entries = [
            (
                0x01,
                link(true, now - constants::LINK_TIMEOUT, 0.0, 2, 1),
                false,
            ),
            (
                0x02,
                link(true, now - constants::LINK_TIMEOUT - 1.0, 0.0, 2, 1),
                true,
            ),
            (0x03, link(true, now, 0.0, 9, 1), true),
            (0x04, link(true, now, 0.0, 2, 9), true),
            (0x05, link(false, now, now, 2, 1), false),
            (0x06, link(false, now, now - 1.0, 2, 1), true),
        ];
        for (id, entry, _) in &entries {
            table.insert([*id; 16], entry.clone());
        }
        let (count, actions) = cull_link_table(&mut table, &interfaces, now);
        let stale: Vec<_> = entries
            .iter()
            .filter(|(_, _, stale)| *stale)
            .map(|(id, _, _)| [*id; 16])
            .collect();
        assert_eq!(count, stale.len());
        assert_eq!(actions.len(), stale.len());
        let left: Vec<_> = table.keys().copied().collect();
        assert_eq!(left, vec![[0x01; 16], [0x05; 16]]);
    }

    /// Transport.py:956-961: an announce is retransmitted once the time is
    /// past its retransmit timeout, and the next one is due PATHFINDER_G +
    /// PATHFINDER_RW later.
    #[test]
    fn retransmit_waits_until_past_its_timeout_and_reschedules() {
        let dest = [0x12; 16];
        let mut table = AnnounceMap::new();
        table.insert(dest, make_announce_entry(dest, 1000.0, 0, 0));
        let mut held = AnnounceMap::new();
        assert!(process_pending_announces(
            &mut table,
            &mut held,
            &[0xBB; 16],
            1000.0,
            &mut BTreeMap::new()
        )
        .is_empty());
        assert!(!process_pending_announces(
            &mut table,
            &mut held,
            &[0xBB; 16],
            1000.5,
            &mut BTreeMap::new()
        )
        .is_empty());
        assert_eq!(
            table[&dest].retransmit_timeout,
            1000.5 + constants::PATHFINDER_G + constants::PATHFINDER_RW
        );
    }

    /// The cull count covers paths removed from a destination that keeps
    /// other paths.
    #[test]
    fn cull_counts_paths_removed_from_a_remaining_set() {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(InterfaceId(1), make_interface_info(1));
        let mut set = path_with_usage(100.0, 150.0, 0.0);
        let mut second = set.primary().unwrap().clone();
        second.next_hop = [0x01; 16];
        second.expires = 3000.0;
        set = {
            let mut grown =
                super::super::tables::PathSet::from_single(set.primary().unwrap().clone(), 2);
            grown.upsert(second);
            grown
        };
        let mut table = BTreeMap::new();
        table.insert([0x61; 16], set);
        let count = cull_path_table(
            &mut table,
            &interfaces,
            200.0,
            9999.0,
            Some(UnusedPoolLimits::fixed(1)),
            crate::constants::HOP_LIMITER,
        );
        assert_eq!(count, 1);
        assert_eq!(table[&[0x61; 16]].len(), 1);
    }

    /// Accepted emissions are kept for `PATHFINDER_E` after they were
    /// stored, and the oldest beyond `ACCEPTED_EMISSIONS_MAX` are dropped.
    #[test]
    fn cull_accepted_emissions_by_age_and_count() {
        use super::super::AcceptedEmission;
        let now = constants::PATHFINDER_E + 1000.0;
        let mut accepted = BTreeMap::new();
        let stored = |stored_at| AcceptedEmission {
            emitted: 1,
            stored_at,
        };
        accepted.insert([1; 16], stored(999.0));
        accepted.insert([2; 16], stored(1001.0));
        assert_eq!(cull_accepted_emissions(&mut accepted, now), 1);
        assert!(accepted.contains_key(&[2; 16]));

        let mut accepted = BTreeMap::new();
        for i in 0..constants::ACCEPTED_EMISSIONS_MAX + 2 {
            let mut dest = [0; 16];
            dest[..8].copy_from_slice(&(i as u64).to_be_bytes());
            accepted.insert(dest, stored(now - i as f64));
        }
        assert_eq!(cull_accepted_emissions(&mut accepted, now), 2);
        assert_eq!(accepted.len(), constants::ACCEPTED_EMISSIONS_MAX);
        let oldest = constants::ACCEPTED_EMISSIONS_MAX as u64 + 1;
        for i in [oldest, oldest - 1] {
            let mut dest = [0; 16];
            dest[..8].copy_from_slice(&i.to_be_bytes());
            assert!(!accepted.contains_key(&dest));
        }
    }
}
