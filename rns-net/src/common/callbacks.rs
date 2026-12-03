//! Application callback trait for driver events.

use crate::{DestHash, IdentityHash, InterfaceId, LinkId, PacketHash, TeardownReason};

/// Names a packet queued with `RnsNode::send_packet_deferred` until
/// [`Callbacks::on_packet_sent`] reports its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendTicket(pub u64);

/// Receives one link's data packets on the link's own thread; see
/// [`Callbacks::link_packet_handler`].
pub trait LinkPacketHandler: Send {
    /// One data packet: its context byte and plaintext.
    fn on_packet(&mut self, context: u8, data: Vec<u8>);
}

/// Receives the driver's events for the application. Every method has a
/// default: notifications are ignored, and queries answer as their own
/// documentation says. Override only the events the application uses.
pub trait Callbacks: Send {
    /// A validated announce was received. The default ignores it.
    fn on_announce(&mut self, _announced: crate::common::destination::AnnouncedIdentity) {}

    /// The path to `dest_hash` was learned or changed; it is now `hops` hops
    /// away. The default ignores it.
    fn on_path_updated(&mut self, _dest_hash: DestHash, _hops: u8) {}

    /// A packet for a local destination that is not handled by a link was
    /// delivered, as raw packet bytes with its packet hash. The default
    /// drops it, so an application that registers destinations to receive
    /// single packets must override this.
    fn on_local_delivery(&mut self, _dest_hash: DestHash, _raw: Vec<u8>, _packet_hash: PacketHash) {
    }

    /// Called when an interface comes online.
    fn on_interface_up(&mut self, _id: InterfaceId) {}

    /// Called when an interface goes offline.
    fn on_interface_down(&mut self, _id: InterfaceId) {}

    /// Called when a link is fully established.
    fn on_link_established(
        &mut self,
        _link_id: LinkId,
        _dest_hash: DestHash,
        _rtt: f64,
        _is_initiator: bool,
    ) {
    }

    /// Called when a link is closed.
    fn on_link_closed(&mut self, _link_id: LinkId, _reason: Option<TeardownReason>) {}

    /// Called when a remote peer identifies on a link.
    fn on_remote_identified(
        &mut self,
        _link_id: LinkId,
        _identity_hash: IdentityHash,
        _public_key: [u8; 64],
    ) {
    }

    /// Called when a resource transfer delivers data.
    fn on_resource_received(
        &mut self,
        _link_id: LinkId,
        _data: Vec<u8>,
        _metadata: Option<Vec<u8>>,
    ) {
    }

    /// Called when a resource transfer delivers data, with the application
    /// flag the sender set in the advertisement. The default ignores the flag
    /// and forwards to [`Callbacks::on_resource_received`].
    fn on_resource_received_with_app_flag(
        &mut self,
        link_id: LinkId,
        data: Vec<u8>,
        metadata: Option<Vec<u8>>,
        _app_flag: bool,
    ) {
        self.on_resource_received(link_id, data, metadata);
    }

    /// Called when a resource transfer completes (sender-side proof validated).
    fn on_resource_completed(&mut self, _link_id: LinkId) {}

    /// Called when a resource transfer fails.
    fn on_resource_failed(&mut self, _link_id: LinkId, _error: String) {}

    /// Called when an incoming resource is accepted and its transfer
    /// starts (upstream's `resource_started` callback), with its hash and
    /// the uncompressed data size it advertised.
    fn on_resource_started(&mut self, _link_id: LinkId, _resource_hash: Vec<u8>, _data_size: u64) {}

    /// Called with resource transfer progress updates.
    fn on_resource_progress(&mut self, _link_id: LinkId, _received: usize, _total: usize) {}

    /// Called when a streaming Resource completes on the sender side.
    fn on_resource_stream_completed(
        &mut self,
        _link_id: LinkId,
        _transfer_id: crate::resource::ResourceTransferId,
    ) {
    }

    /// Called when a streaming Resource fails.
    fn on_resource_stream_failed(
        &mut self,
        _link_id: LinkId,
        _transfer_id: crate::resource::ResourceTransferId,
        _error: crate::resource::ResourceTransferError,
    ) {
    }

    /// Called with the progress of the segment of a Resource being sent or
    /// received on `link_id`, ahead of the Resource's own progress: the
    /// part of its parts done, and its transfer size (encrypted, after
    /// any compression), upstream's `get_segment_progress()` and
    /// `get_transfer_size()`.
    fn on_resource_segment_progress(
        &mut self,
        _link_id: LinkId,
        _segment_progress: f64,
        _transfer_size: u64,
    ) {
    }

    /// Called with logical-byte progress for a streaming Resource.
    fn on_resource_stream_progress(
        &mut self,
        _link_id: LinkId,
        _transfer_id: crate::resource::ResourceTransferId,
        _transferred: u64,
        _total: u64,
    ) {
    }

    /// Called with each verified segment of an incoming Resource received
    /// in [`ResourceReceiveMode::Stream`](crate::resource::ResourceReceiveMode::Stream),
    /// in order: `offset` is where `data` starts in the Resource.
    fn on_resource_segment(
        &mut self,
        _link_id: LinkId,
        _original_hash: [u8; 32],
        _offset: u64,
        _data: Vec<u8>,
    ) {
    }

    /// Called when an incoming Resource received in
    /// [`ResourceReceiveMode::Stream`](crate::resource::ResourceReceiveMode::Stream)
    /// has been delivered in full.
    fn on_resource_stream_received(
        &mut self,
        _link_id: LinkId,
        _resource: crate::resource::ReceivedResourceStream,
    ) {
    }

    /// Called when a disk-backed incoming Resource is ready.
    fn on_resource_file_received(
        &mut self,
        _link_id: LinkId,
        _resource: crate::resource::ReceivedResourceFile,
    ) {
    }

    /// Called to ask whether to accept an incoming resource (for AcceptApp strategy).
    /// Return true to accept, false to reject.
    fn on_resource_accept_query(
        &mut self,
        _link_id: LinkId,
        _resource_hash: Vec<u8>,
        _transfer_size: u64,
        _has_metadata: bool,
    ) -> bool {
        false
    }

    /// Called to ask whether to accept an incoming resource (for AcceptApp
    /// strategy), with the application flag set in its advertisement
    /// (Python `ResourceAdvertisement.app_flag_set()`). The default ignores
    /// the flag and forwards to [`Callbacks::on_resource_accept_query`].
    fn on_resource_accept_query_with_app_flag(
        &mut self,
        link_id: LinkId,
        resource_hash: Vec<u8>,
        transfer_size: u64,
        has_metadata: bool,
        _app_flag: bool,
    ) -> bool {
        self.on_resource_accept_query(link_id, resource_hash, transfer_size, has_metadata)
    }

    /// Called when a channel message is received on a link.
    fn on_channel_message(&mut self, _link_id: LinkId, _msgtype: u16, _payload: Vec<u8>) {}

    /// The handler for a link's data packets, asked once per link, on the
    /// driver thread, when its first data packet arrives. A handler gets
    /// the link's packets on a thread of the link's own, in arrival order,
    /// as Python's `Link` packet callback runs since 1.6.2: the driver
    /// queues each packet and moves on, so a slow handler holds up neither
    /// the driver nor other links. A link queues at most 2048 packets; past
    /// that the oldest is dropped and counted in the link's
    /// `inbound_dropped`. When the link closes, the thread delivers what is
    /// still queued and ends. The default, `None`, delivers the link's
    /// packets to [`Callbacks::on_link_data`] instead.
    fn link_packet_handler(&mut self, _link_id: LinkId) -> Option<Box<dyn LinkPacketHandler>> {
        None
    }

    /// Called when generic link data is received on a link with no
    /// [`Callbacks::link_packet_handler`]: one call per packet, on the
    /// driver thread, in the order the packets arrived on the link. Like
    /// every method here it holds up the driver while it runs, so it must
    /// return promptly; a slow application gives the link a handler.
    fn on_link_data(&mut self, _link_id: LinkId, _context: u8, _data: Vec<u8>) {}

    /// Called when a response is received on a link.
    fn on_response(&mut self, _link_id: LinkId, _request_id: [u8; 16], _data: Vec<u8>) {}

    /// Called when a response is received on a link, including resource metadata when present.
    fn on_response_with_metadata(
        &mut self,
        link_id: LinkId,
        request_id: [u8; 16],
        data: Vec<u8>,
        _metadata: Option<Vec<u8>>,
    ) {
        self.on_response(link_id, request_id, data);
    }

    /// Called when a request response is rejected.
    fn on_request_failed(
        &mut self,
        _link_id: LinkId,
        _request_id: [u8; 16],
        _reason: crate::link_manager::RequestFailure,
    ) {
    }

    /// Called for a packet queued with `RnsNode::send_packet_deferred` once it
    /// is encrypted, before it is sent: its hash, which a proof of it will
    /// carry, or `None` when it could not be encrypted or the node is
    /// shutting down, and it was not sent.
    fn on_packet_sent(&mut self, _ticket: SendTicket, _packet_hash: Option<PacketHash>) {}

    /// Called with the plaintext of a single packet for a destination that
    /// delivers decrypted (`RnsNode::deliver_decrypted`), in place of
    /// [`on_local_delivery`](Self::on_local_delivery). Packets that do not
    /// decrypt are dropped, and not proved. Decrypted on several threads,
    /// packets may be reported out of arrival order.
    fn on_packet_received(
        &mut self,
        _dest_hash: DestHash,
        _data: Vec<u8>,
        _packet_hash: PacketHash,
    ) {
    }

    /// Called when a delivery proof is received for a packet we sent.
    /// `rtt` is the round-trip time in seconds.
    fn on_proof(&mut self, _dest_hash: DestHash, _packet_hash: PacketHash, _rtt: f64) {}

    /// [`on_proof`](Self::on_proof), also naming the packet that carried the
    /// proof (`PacketReceipt.proof_packet`), whose reception stats
    /// `RnsNode::packet_rssi` and friends report; `None` for a proof that
    /// arrived on a link. The default forwards to `on_proof`.
    fn on_proof_packet(
        &mut self,
        dest_hash: DestHash,
        packet_hash: PacketHash,
        rtt: f64,
        _proof_packet: Option<PacketHash>,
    ) {
        self.on_proof(dest_hash, packet_hash, rtt);
    }

    /// Called for ProveApp strategy: should we prove this incoming packet?
    /// Return true to generate and send a proof, false to skip.
    fn on_proof_requested(&mut self, _dest_hash: DestHash, _packet_hash: PacketHash) -> bool {
        true
    }

    /// Called when a direct connection is proposed by a peer (for AskApp policy).
    /// Return true to accept, false to reject.
    fn on_direct_connect_proposed(
        &mut self,
        _link_id: LinkId,
        _peer_identity: Option<IdentityHash>,
    ) -> bool {
        false
    }

    /// Called when a direct P2P connection is established via hole punching.
    fn on_direct_connect_established(&mut self, _link_id: LinkId, _interface_id: InterfaceId) {}

    /// Called when a direct connection attempt fails.
    fn on_direct_connect_failed(&mut self, _link_id: LinkId, _reason: u8) {}

    /// Called when an established direct path stops being used (it died,
    /// the peer fell back, or the link showed it failed). The link carries
    /// on over its original route; `interface_id` is the removed direct
    /// interface.
    fn on_direct_connect_lost(&mut self, _link_id: LinkId, _interface_id: InterfaceId) {}
}
