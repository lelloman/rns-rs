# RNS Protocol Specification

Status: Complete for `RNS-Compat/1`

Version: 1.1

Compatibility baseline: Reticulum `1.6.1`, commit
`c40791e5737ff6eb8caf2583e5b067268f3f332a` (canonical `rgit/master`, six
commits after the signed `1.6.1` tag; see [UPSTREAM.md](../UPSTREAM.md)).

This document is the normative protocol specification for the wire protocol
implemented by `rns-rs`. It describes packet formats, cryptographic framing,
destination derivation, announce validation, link establishment, and the
transport rules required for interoperable nodes.

This document intentionally focuses on protocol behavior. CLI behavior, local
storage layout, log formatting, and runtime configuration syntax are out of
scope unless they affect interoperability.

## 1. Scope

The protocol defined here provides:

- destination-based addressing
- encrypted single-packet delivery
- multi-hop forwarding via transport nodes
- authenticated announce propagation
- anonymous link establishment
- reliable resource transfer over links

The protocol does not require any specific physical carrier. It assumes a
medium capable of carrying binary frames with an MTU of at least 500 bytes.

## 2. Terminology

- `Destination`: a network-reachable endpoint identified by a 16-byte hash
- `Identity`: a pair of public/private keypairs consisting of one X25519 key and
  one Ed25519 key
- `Announce`: a signed broadcast stating that a destination is reachable
- `Link`: a bidirectional encrypted session addressed by a `link_id`
- `Transport Node`: a node that stores paths and forwards packets for others
- `Instance`: any node speaking this protocol
- `Packet Hash`: the SHA-256 hash of a packet's hashable part
- `Truncated Hash`: the first 16 bytes of a SHA-256 hash
- `Name Hash`: the first 10 bytes of SHA-256 over a destination name
- `Stamp`: proof-of-work bytes whose SHA-256 product over a defined
  workblock meets a cost (Section 10.2)

Unless otherwise stated, all multi-byte integers are unsigned and encoded in
network byte order.

## 3. Constants

The current protocol profile uses the following constants:

- MTU: 500 bytes
- Truncated hash length: 128 bits
- Full hash length: 256 bits
- Name hash length: 80 bits
- Identity public key length: 64 bytes
- Signature length: 64 bytes
- Ratchet public key length: 32 bytes
- Token overhead: 48 bytes
- Maximum hops: 128 (`PATHFINDER_M`)
- Stamp length of announce and path request stamps: 14 bytes
- Stamp extension marker: `0xC1`
- Stamp cost cap: 100; link request cost cap: 40

Current cryptographic algorithms:

- destination encryption: X25519 + HKDF-SHA256 + AES-CBC + HMAC-SHA256
- signatures: Ed25519
- hashes: SHA-256
- session derivation: HKDF-SHA256

## 4. Identities

An identity consists of:

- one X25519 keypair used for ECDH
- one Ed25519 keypair used for signatures

The public identity encoding is:

```text
[x25519_pub:32][ed25519_pub:32]
```

The private identity encoding is:

```text
[x25519_prv:32][ed25519_prv:32]
```

The identity hash is:

```text
identity_hash = SHA256(public_identity)[:16]
```

## 5. Destination Model

### 5.1 Destination Types

The protocol defines four destination types:

- `SINGLE` = `0x00`
- `GROUP` = `0x01`
- `PLAIN` = `0x02`
- `LINK` = `0x03`

`SINGLE` destinations are identity-bound and support encrypted multi-hop
delivery. `PLAIN` destinations are unencrypted and intended for local/broadcast
use. `GROUP` destinations are shared-key endpoints for local one-hop delivery in
the current compatibility profile. `LINK` destinations are ephemeral session
destinations derived from a link handshake.

In `RNS-Compat/1`, `PLAIN` and `GROUP` traffic is restricted as follows:

- packets to `PLAIN` or `GROUP` destinations MUST NOT be forwarded over multiple hops
- packets to `PLAIN` or `GROUP` destinations are valid only with `hops <= 1`
- `ANNOUNCE` packets for `PLAIN` or `GROUP` destinations are invalid

### 5.2 Destination Naming

A destination name is formed from:

```text
app_name.aspect_1.aspect_2...
```

`app_name` and every `aspect` element MUST NOT contain `.`.

The name hash is:

```text
name_hash = SHA256(utf8("app.aspect1.aspect2..."))[:10]
```

For `SINGLE` destinations, the destination hash is:

```text
destination_hash = SHA256(name_hash || identity_hash)[:16]
```

For destinations not bound to an identity, the destination hash is:

```text
destination_hash = SHA256(name_hash)[:16]
```

## 6. Packet Format

### 6.1 Top-Level Layout

The protocol defines two packet header layouts.

`HEADER_1`:

```text
[flags:1][hops:1][destination_hash:16][context:1][data:*]
```

`HEADER_2`:

```text
[flags:1][hops:1][transport_id:16][destination_hash:16][context:1][data:*]
```

### 6.2 Flags Byte

The flags byte packs five fields:

```text
bit 6      header_type
bit 5      context_flag
bit 4      transport_type
bits 3-2   destination_type
bits 1-0   packet_type
```

Field values:

- `header_type`: `HEADER_1 = 0`, `HEADER_2 = 1`
- `context_flag`: unset `0`, set `1`
- `transport_type`: `BROADCAST = 0`, `TRANSPORT = 1`, `RELAY = 2`, `TUNNEL = 3`
- `packet_type`: `DATA = 0`, `ANNOUNCE = 1`, `LINKREQUEST = 2`, `PROOF = 3`

### 6.3 Hashable Part

The packet hash is computed over the packet's hashable part.

Construction rules:

- start with `flags & 0x0f`
- for `HEADER_1`, append `raw[2..]`
- for `HEADER_2`, skip `transport_id` and append `raw[18..]`

The packet hash is:

```text
packet_hash = SHA256(hashable_part)
```

The truncated packet hash is:

```text
packet_truncated_hash = packet_hash[:16]
```

### 6.4 Packet Validity

A received frame is malformed, and is dropped with a protocol violation
counted on the receiving interface, when:

- it is shorter than its header, so the transport id, destination hash or
  context byte is incomplete
- its data field is empty
- its hop count is 128 (`PATHFINDER_M`) or more

A node does not send a packet whose hop count is 128 or more.

An `ANNOUNCE` is additionally a protocol violation, and dropped, when the
frame exceeds the 500-byte MTU, when its payload is shorter than the 84 bytes
of public key, name hash and random hash, or when it is a `HEADER_1` packet
whose frame is longer than `MTU - 16` bytes. The last rule leaves room for the
16-byte transport id a transport node inserts when it forwards the announce as
`HEADER_2`; a node MUST NOT emit a `HEADER_1` announce that does not leave it.

## 7. Packet Contexts

Defined packet contexts:

- `NONE = 0x00`
- `RESOURCE = 0x01`
- `RESOURCE_ADV = 0x02`
- `RESOURCE_REQ = 0x03`
- `RESOURCE_HMU = 0x04`
- `RESOURCE_PRF = 0x05`
- `RESOURCE_ICL = 0x06`
- `RESOURCE_RCL = 0x07`
- `CACHE_REQUEST = 0x08`
- `REQUEST = 0x09`
- `RESPONSE = 0x0a`
- `PATH_RESPONSE = 0x0b`
- `COMMAND = 0x0c`
- `COMMAND_STATUS = 0x0d`
- `CHANNEL = 0x0e`
- `KEEPALIVE = 0xfa`
- `LINKIDENTIFY = 0xfb`
- `LINKCLOSE = 0xfc`
- `LINKPROOF = 0xfd`
- `LRRTT = 0xfe`
- `LRPROOF = 0xff`

## 8. Cryptographic Token Format

The token format is:

```text
[iv:16][ciphertext:*][hmac:32]
```

Token generation:

1. split the derived key into signing key and encryption key
2. PKCS7-pad the plaintext to a 16-byte block size
3. encrypt with AES-CBC
4. compute `HMAC-SHA256(signing_key, iv || ciphertext)`
5. append the HMAC

Derived key sizes:

- 32 bytes for AES-128-CBC
- 64 bytes for AES-256-CBC

The currently enabled link mode is AES-256-CBC.

## 9. Single-Packet Encryption

To encrypt data to a `SINGLE` destination:

1. generate an ephemeral X25519 keypair
2. perform ECDH against the destination encryption public key, or a ratchet key
3. derive a token key using `HKDF-SHA256(shared_key, salt=identity_hash, context=None)`
4. encrypt the payload with the token format above
5. prepend the ephemeral public key

The resulting ciphertext token is:

```text
[ephemeral_x25519_pub:32][token:*]
```

The receiver:

1. extracts the 32-byte ephemeral public key
2. derives the same shared key with its private key, or a stored ratchet key
3. derives the token key
4. verifies HMAC
5. decrypts and unpads the ciphertext

## 10. Announce Format

Announces are not encrypted. The destination hash remains in the packet header.

Announce payload without ratchet:

```text
[public_key:64][name_hash:10][random_hash:10][signature:64][app_data:*]
```

Announce payload with ratchet, indicated by `context_flag = 1`:

```text
[public_key:64][name_hash:10][random_hash:10][ratchet:32][signature:64][app_data:*]
```

Signature input:

```text
signed_data =
    destination_hash ||
    public_key ||
    name_hash ||
    random_hash ||
    ratchet? ||
    app_data?
```

Validation rules:

1. parse the payload according to `context_flag`
2. construct the announcing identity from `public_key`
3. verify the Ed25519 signature
4. compute `identity_hash = SHA256(public_key)[:16]`
5. compute `expected_hash = SHA256(name_hash || identity_hash)[:16]`
6. reject if `expected_hash != destination_hash`

If a ratchet key is present, it becomes the newest known ratchet for the
destination.

`random_hash` is a 10-byte freshness discriminator used by transport nodes to
reject repeated announces. Its first five bytes are random and its last five
carry the emission time in whole seconds since the epoch, big-endian; path
selection only replaces a path with an announce whose emission second is
strictly newer.

An emitter therefore never sends two announces of one destination with the
same emission second. The emission second of the latest announce built for
a destination, path responses included, is its announce timebase. An
announce that is not a path response, emitted while the current second is
not past that timebase, is deferred by 2.5 seconds and then checked again;
while one deferral waits, any further such announce is dropped. Path
responses are never deferred.

### 10.1 Announce Stamp Extension

An announce may carry a destination stamp in an 18-byte extension
(`EXT_PAYLOAD_LENGTH`) at the end of `app_data`. The extension is part of
`app_data`, so the announce signature covers it:

```text
[marker:1 = 0xc1][flags:1][stamp:14][lr_cost_fraction:1][lr_cost_anchor:1]
```

- `flags` is reserved; emitters write `0x00` and receivers ignore it.
- `lr_cost_anchor` bit 7 is reserved to mark a longer, future extension
  format; bits 0-6 carry the whole part of the destination's link request
  cost (Section 11.7). `lr_cost_fraction` carries its fraction in 1/256
  steps, so the cost is `(anchor << 8 | fraction) / 256`. 12.5 is encoded
  `80 0c`.

A receiver interprets the last 18 bytes of `app_data` as an extension only
when `app_data` is at least that long, the first byte is `0xc1`, anchor bit 7
is clear and the cost is at most 100. Otherwise the announce is unstamped and
`app_data` is left as it is.

The stamp is checked over the unexpanded workblock (Section 10.2):

```text
workblock = destination_hash || public_key || name_hash      (90 bytes)
```

against the destination cost of the receiving interface (`destination_cost`,
default 23.5, `cost_to_fp` 6016). Then:

- a valid stamp is removed from `app_data` (an empty remainder becomes no
  `app_data`), and the announced link request cost is recorded for the
  destination
- an insufficient stamp leaves the extension in `app_data` and records no
  link request cost
- either way the stamp's value is recorded

Stamps are enforced at this baseline (`STAMPS_ENFORCED = true` since
Reticulum 1.6.2): a node drops unstamped announces and announces with
insufficient stamps, both for its own use and for transport. A node that
turns enforcement off accepts and forwards them.

Since Reticulum 1.6.1 a node stamps the announces it emits by default
(`STAMP_DESTINATIONS`). The stamp targets the destination's value, at least
25 (`DESTINATION_VALUE`) and at most 100, and the extension carries the
destination's link request cost: its configured cost clamped to 0-40, or
otherwise `LR_COST` (12.5). A node that cannot hold a stamp (rns-rs without a
stamp store, such as a client started with `RnsNode::connect_shared`)
announces unstamped.

Compatibility notes: releases without stamp support deliver the extension to
the application as part of `app_data`; the signature still validates.
Releases between the first stamp support and upstream `796ef2d4`, including
the 1.6.0 development tips up to `a8cc6cb2`, use a 17-byte extension with a
one-byte cost. The two formats do not read each other, so each treats the
other's stamped announces as unstamped with the extension left in
`app_data`.

### 10.2 Stamp Values

Announce, path request, link request and interface discovery stamps share one
validity rule. For a stamp `s` over a workblock `w`, the stamp product is:

```text
P = SHA256(w || s)          read as a 256-bit big-endian integer
```

Costs are fixed point with 8 fractional bits. A cost `c` maps to
`fp = clamp(floor(c * 256 + 0.5), 0, 100 * 256)` (`cost_to_fp`), so 15.8 is
`fp` 4045, 15.80078125. A cost of `fp = 0` admits every stamp. Otherwise:

```text
(i, f) = divmod(256 * 256 - fp, 256)
target = (TAB[f] << i) >> 33
valid  = P <= target
```

`TAB[f] = floor(2^33 * 2^(f / 256))` for `f = 0..255`, copied verbatim from
upstream `RNS.Stamps` as `TAB` in `rns-crypto/src/stamp_value.rs`, whose
comma-joined decimal entries hash to
`55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48`. A
whole cost `c` gives `target = 2^(256 - c)`: `P` has at least `c` leading
zero bits.

A stamp's value, as nodes record and report it, is the largest grid cost the
product meets: `(lz + 1) * 256 - k` in 1/256 units, where `lz` is the number
of leading zero bits of `P` and `k` the number of `TAB` entries at most equal
to the 34 bits of `P` that start at its leading one bit. A product of zero
has value 256. Comparing a recorded value with a cost is local policy; the
wire decision is the target check.

The unexpanded workblock is the material itself. An expanded workblock of
`n` rounds is:

```text
w = concat over r in 0..n-1 of
      HKDF-SHA256(ikm = material, salt = SHA256(material || msgpack(r)),
                  info = none, length = 256)
```

## 11. Link Establishment

### 11.1 Link Modes

Defined link modes:

- `AES128_CBC = 0x00`
- `AES256_CBC = 0x01`
- `0x02` through `0x07` are reserved in `RNS-Compat/1`

The current interoperable profile enables only `AES256_CBC`, as upstream's
`Link.ENABLED_MODES`. A LINKREQUEST without signalling bytes uses it.

An initiator MUST NOT create a link in any other mode. A responder MUST drop a
LINKREQUEST that signals any other mode, `AES128_CBC` and the reserved values
included, without sending an LRPROOF. As upstream, such a request is refused
like any other request the responder cannot accept, not as a protocol
violation.

A transport node that has to lower the MTU signalled by a LINKREQUEST, whether
forwarding it or delivering it to a local destination, re-encodes the
signalling only for an enabled mode. For any other mode it drops the request
and counts a protocol violation on the receiving interface ("Undecodable path
MTU signalling bytes"), as upstream's `Link.signalling_bytes` raises there.
Signalling that fits, or that is stripped, is passed on whatever its mode.

### 11.2 LINKREQUEST

The initiator generates:

- ephemeral X25519 keypair for the link
- ephemeral Ed25519 keypair for the link

LINKREQUEST payload:

```text
[link_x25519_pub:32][link_ed25519_pub:32][signalling?:3]
```

The optional 3-byte signalling field encodes:

- MTU in 21 bits
- mode in 3 bits

A LINKREQUEST payload of any length other than 64 or 67 bytes is dropped. A
signalled MTU of 0 means the 500-byte protocol MTU. A node with link MTU
discovery disabled (`link_mtu_discovery = no`) omits the signalling.

When the destination requires a link request stamp, `link_x25519_pub` is
itself the stamp; see Section 11.7.

The `link_id` is:

```text
link_id = SHA256(hashable_part_without_optional_signalling)[:16]
```

### 11.3 LRPROOF

The responder:

1. parses the request
2. computes `link_id`
3. generates a responder X25519 keypair
4. derives the session key using X25519 + HKDF-SHA256 with `salt = link_id`
5. signs the proof with the destination's long-term Ed25519 signing key

LRPROOF payload:

```text
[signature:64][responder_x25519_pub:32][signalling?:3]
```

Signature input:

```text
link_id || responder_x25519_pub || destination_ed25519_pub || signalling?
```

The initiator validates the signature using the destination's known Ed25519
public key, performs the same ECDH, derives the same session key, and activates
the link.

### 11.4 Link State Machine

The link state machine is asymmetric during establishment.

Initiator-side behavior:

1. create a local pending link
2. transmit `LINKREQUEST`
3. on valid `LRPROOF`, derive the session key
4. transition immediately from `Pending` to `Active`
5. send encrypted `LRRTT`

Responder-side behavior:

1. on valid `LINKREQUEST`, create a responder link in `Handshake`
2. derive the session key
3. transmit `LRPROOF`
4. remain in `Handshake` until a valid encrypted `LRRTT` is received
5. transition from `Handshake` to `Active`

### 11.5 LRRTT

After successful LRPROOF validation, the initiator sends an encrypted RTT
measurement payload encoded as msgpack float64:

```text
[0xcb][rtt_be_f64:8]
```

The responder decrypts this payload, computes the final RTT as:

```text
max(local_measured_rtt, initiator_reported_rtt)
```

and only then marks the link active.

### 11.6 Link Session Key

The link session key is derived from the raw X25519 shared secret:

```text
derived_key = HKDF-SHA256(shared_key, salt=link_id, context=None, length=mode_length)
```

The link token uses that derived key directly.

### 11.7 Link Request Stamps

A destination's link request cost is the cost carried in its last announce
whose stamp validated (Section 10.1). A missing cost or a cost of 0 means
unstamped.

When the initiator knows a non-zero cost for the destination, and link
request stamping is on (`STAMP_LRS`, on by default), it generates the
ephemeral Ed25519 key first and then searches X25519 private keys until the
public key, taken as a stamp, meets the cost over the unexpanded workblock:

```text
workblock = destination_hash || link_ed25519_pub        (48 bytes)
stamp     = link_x25519_pub                              (32 bytes)
```

The LINKREQUEST carries no further bytes, and `link_id` is derived as in
Section 11.2. If no key is found within `LINK_STAMP_TIMEOUT` (15 seconds) the
link fails without a LINKREQUEST being sent. With `ALWAYS_STAMP_LRS` (on by
default since Reticulum 1.6.2) an initiator also stamps requests to destinations that announced no
cost, at `LR_COST` (12.5).

The responder computes the request's stamp value over the same workblock.
Link request stamps are enforced at this baseline (`LR_STAMPS_ENFORCED =
true` since Reticulum 1.6.2): a responder drops, without an LRPROOF, a
request whose key does not meet the destination's own link request cost: its
configured cost, or `LR_COST`. With enforcement off it accepts the request.

The blackhole list destination `rnstransport.info.blackhole` (Section 15.6)
uses a link request cost of 5.25.

## 12. Link Data and Control

Packets addressed to a link use destination type `LINK`.

Encrypted link payloads use the link session token format. The following contexts
are defined for control traffic:

- `KEEPALIVE`
- `LINKIDENTIFY`
- `LINKCLOSE`
- `LINKPROOF`
- `LRRTT`

`LINKIDENTIFY` carries:

```text
[identity_public_key:64][signature:64]
```

where the signature input is:

```text
link_id || identity_public_key
```

This reveals the initiator identity only to the remote link peer, not to the
transport layer.

## 13. Proofs

Packet proofs are sent as `PROOF` packets.

The explicit proof format is:

```text
[packet_hash:32][signature:64]
```

where the signature is over `packet_hash`.

The current interoperable profile uses explicit proofs.

## 14. Resource Transfer

Resource transfer is performed over a link and is used for payloads that exceed
single-packet limits.

The resource subsystem consists of:

- `RESOURCE_ADV`: advertisement
- `RESOURCE_REQ`: part request
- `RESOURCE_HMU`: hash map update
- `RESOURCE_PRF`: proof of completion
- `RESOURCE_ICL`: initiator cancel
- `RESOURCE_RCL`: receiver cancel

Resource transfer is a distinct subprotocol carried by the packet context
system.

### 14.1 Resource Constants

`RNS-Compat/1` uses the following resource constants:

- map-hash length: 4 bytes
- random prefix length inside encrypted payload: 4 bytes
- resource SDU: 464 bytes
- maximum hashmap entries per advertisement segment: 74
- hashmap exhaustion flag values:
  - `0x00` = not exhausted
  - `0xff` = exhausted
  - `0xfe` = empty (the advertisement carried no hashmap)
- maximum efficient logical segment size: 1,048,575 bytes
- initial/minimum receive window: 4/2 parts
- slow/very-slow/fast maximum windows: 10/4/75 parts
- transfer retries: 16
- advertisement retries: 4

Context values are:

| Context | Value | Packet role |
|---|---:|---|
| `RESOURCE` | `0x01` | encrypted Resource part |
| `RESOURCE_ADV` | `0x02` | encrypted advertisement |
| `RESOURCE_REQ` | `0x03` | encrypted part request |
| `RESOURCE_HMU` | `0x04` | encrypted hash-map update |
| `RESOURCE_PRF` | `0x05` | unencrypted completion proof |
| `RESOURCE_ICL` | `0x06` | encrypted sender cancellation |
| `RESOURCE_RCL` | `0x07` | encrypted receiver rejection/cancellation |

### 14.2 Sender-Side Data Preparation

To prepare a resource for transfer:

1. start from application data bytes
2. if metadata is present, prepend a 3-byte big-endian metadata length, then the
   metadata bytes, then the application data
3. optionally compress that assembled plaintext
4. prepend a 4-byte random prefix to the compressed-or-uncompressed payload
5. encrypt the result using the enclosing link's encryption function
6. split the encrypted byte stream into parts of at most 464 bytes
7. compute a 4-byte map hash for each part

Metadata framing:

```text
[metadata_len_be24:3][metadata:*][application_data:*]
```

Part map hash:

```text
map_hash = SHA256(part_data || random_hash)[:4]
```

Resource hash:

```text
resource_hash = SHA256(unencrypted_data || random_hash)
```

Expected resource proof:

```text
expected_proof = SHA256(unencrypted_data || resource_hash)
```

where `unencrypted_data` means the metadata-prefixed plaintext before
compression/encryption and `random_hash` is the 4-byte resource random hash used
for map hashing and resource hash computation.

### 14.3 Advertisement Payload

The advertisement payload is MessagePack-encoded as a map with string keys. Key
order for the compatible profile is:

```text
t, d, n, h, r, o, i, l, q, f, m
```

Fields:

- `t`: transfer size, unsigned integer
- `d`: unencrypted data size, unsigned integer
- `n`: number of parts, unsigned integer
- `h`: full 32-byte resource hash, binary
- `r`: 4-byte random hash, binary
- `o`: original hash, binary
- `i`: segment index, unsigned integer, 1-based
- `l`: total segments, unsigned integer
- `q`: request id, binary or nil
- `f`: advertisement flags, unsigned integer
- `m`: hashmap segment bytes, binary

Advertisement flags:

```text
bit 0  encrypted
bit 1  compressed
bit 2  split
bit 3  is_request
bit 4  is_response
bit 5  has_metadata
bit 6  app_flag
```

`app_flag` is an application-defined bit. The sender sets it on every segment
of a Resource and the receiver reports it with the delivered data; it has no
protocol meaning. Releases before the flag ignore the bit.

The hashmap segment is the concatenation of consecutive 4-byte part map hashes.

### 14.4 Advertisement Semantics

The sender advertises the first hashmap segment first. If the complete hashmap
does not fit in a single advertisement, additional segments are supplied through
HMU packets described below.

If the packed advertisement would exceed the MDU of the link carrying it, the
sender packs it again with an empty `m`. The receiver then holds no map hash
and asks for the first hashmap segment before requesting any part (see 14.5).

`original_hash` is the first segment hash for multi-segment resources. For a
single-segment resource it equals `resource_hash`.

### 14.5 Part Request Payload

`RESOURCE_REQ` is link-encrypted before transport.

Request payload format:

```text
[hashmap_exhausted:1]
[last_map_hash:4 if exhausted]
[resource_hash:32]
[requested_map_hashes:(N*4)]
```

Rules:

- if `hashmap_exhausted == 0x00`, `last_map_hash` is omitted
- if `hashmap_exhausted == 0xff`, `last_map_hash` MUST be present
- if `hashmap_exhausted == 0xfe`, `last_map_hash` is omitted and no part is
  requested; the sender answers with the HMU for the segment at the
  receiver's consecutive completion point, without the alignment check
- `requested_map_hashes` is a concatenation of 4-byte map hashes for requested
  parts

The receiver builds requests by scanning forward from the current consecutive
completion point. If it reaches unknown hashmap entries, it sets
`hashmap_exhausted = 0xff`, includes the last known map hash, and waits for an
HMU before requesting more parts. If it holds no map hash for part 0 (an
advertisement with an empty hashmap), it sets `hashmap_exhausted = 0xfe` and
waits for the HMU instead.

### 14.6 Resource Parts

Each `RESOURCE` packet carries one encrypted part exactly as sliced from the
sender's encrypted resource byte stream.

There is no additional per-part framing beyond the packet context.

The receiver identifies a part by computing:

```text
SHA256(part_data || random_hash)[:4]
```

and matching it against expected hashes in its current request window.

### 14.7 HMU Payload

`RESOURCE_HMU` is link-encrypted before transport.

HMU format:

```text
[resource_hash:32][msgpack([segment, hashmap_segment])]
```

where:

- `segment` is the zero-based hashmap segment index
- `hashmap_segment` is a binary blob containing consecutive 4-byte map hashes

The sender only emits HMU data when the receiver explicitly reports hashmap
exhaustion in a `RESOURCE_REQ`.

### 14.8 Completion Proof Payload

`RESOURCE_PRF` is not additionally encrypted at the packet layer.

Proof payload format:

```text
[resource_hash:32][proof:32]
```

where:

```text
proof = SHA256(unencrypted_data || resource_hash)
```

Compatibility note: in `RNS-Compat/1`, proof validation checks only the trailing
32-byte `proof` value against the locally expected proof. The leading
`resource_hash` field is present on wire but is not part of the current
validation decision.

### 14.9 Cancel Payloads

`RESOURCE_ICL` and `RESOURCE_RCL` both carry:

```text
[resource_hash:32]
```

Semantics:

- `RESOURCE_ICL`: sender cancels an in-flight transfer
- `RESOURCE_RCL`: receiver rejects or cancels a transfer

### 14.10 Receiver Assembly Rules

After all parts are received:

1. concatenate parts in part-index order
2. decrypt the concatenated encrypted byte stream
3. remove the leading 4-byte random prefix
4. if the advertisement marked `compressed`, decompress the remaining bytes
5. compute `resource_hash = SHA256(unencrypted_data || random_hash)` and verify
   it matches the advertised resource hash
6. compute the expected proof as `SHA256(unencrypted_data || resource_hash)`
7. emit `RESOURCE_PRF`
8. if `has_metadata` is set and `segment_index == 1`, parse the leading metadata
   block as `[len_be24][metadata][data]`

If the hash check fails, the resource is corrupt and the transfer fails.

### 14.11 Multi-Segment Resources

If a resource is split across multiple resource segments:

- the advertisement `split` flag is set
- `segment_index` is 1-based
- `total_segments` gives the total number of segments
- `original_hash` identifies the first segment

The first segment contains metadata and as much application data as fits after
the metadata prefix. Every later segment contains at most 1,048,575 bytes of
application data and no metadata prefix. The first segment's `resource_hash`
becomes `original_hash` for every segment. `data_size` reports the complete
logical size, including the first-segment metadata prefix.

Only segment 1 may be accepted without prior split state. Segment `i > 1` MUST
be rejected unless segment `i-1` completed successfully, its `original_hash`
matches, and its `total_segments` equals the established value. The sender MUST
not advertise segment `i+1` until the proof for segment `i` validates. A failed
or cancelled segment terminates the complete split transfer.

Verified segment data may be written to durable storage immediately. Storage
policy is local behavior and does not alter the wire representation.

### 14.12 Sender State Machine

```text
QUEUED -> ADVERTISED -> TRANSFERRING -> AWAITING_PROOF -> COMPLETE
                    \-> FAILED
                    \-> REJECTED
```

- `QUEUED`: data preparation completed but no advertisement was emitted.
- `ADVERTISED`: the sender waits for a valid request or receiver cancellation.
- `TRANSFERRING`: requested parts and HMU segments may be emitted.
- `AWAITING_PROOF`: all requested parts were sent and the proof timer runs.
- `COMPLETE`: the expected proof was received; for split transfers the next
  segment may now be advertised.
- Retry exhaustion, timeout, cancellation, malformed state transitions, or a
  receiver rejection enter a terminal failure state.

Advertisement retries are bounded by 4 and transfer retries by 16. Timeout
intervals derive from measured link/resource RTT using the constants in the
compatibility implementation; these timers are interoperable heuristics rather
than fields encoded on wire.

### 14.13 Receiver State Machine

```text
ADVERTISED -> ACCEPTED -> TRANSFERRING -> ASSEMBLING -> COMPLETE
           \-> REJECTED                 \-> CORRUPT
                         \-> FAILED
```

Acceptance emits the first `RESOURCE_REQ`. A receiver requests only hashes in
its known map and current window. Unknown map entries trigger the exhaustion
form of `RESOURCE_REQ` and an HMU wait. Once every part is present, assembly and
all hash checks MUST succeed before `RESOURCE_PRF` is emitted. Decryption,
decompression, framing, or hash failure MUST NOT produce a completion proof.

### 14.14 Requests and Responses

Advertisement flags `is_request` and `is_response` associate a Resource with
the 16-byte `request_id` in `q`. Request Resources carry the same packed request
array used by packet requests. Response Resources carry the packed
`[request_id, response_value]` array. They bypass independent-Resource
application acceptance but remain subject to the request endpoint's configured
request/response size limits.

### 14.15 Validation and Failure Rules

- Hashes and request identifiers MUST have their exact specified lengths.
- Part counts MUST be non-zero and equal `ceil(t / sdu)`, where `t` is the
  advertised transfer size of the segment and `sdu` the link's Resource SDU.
  Python derives the count this way and ignores `n`, so any other value cannot
  complete and is refused.
- rns-rs keeps at most 16 incoming Resources in progress per link and refuses
  further advertisements with a receiver cancel until one finishes.
- Metadata length MUST fit its 24-bit prefix and the first logical segment.
- Uncompressed output MUST remain within the receiver's selected local policy.
- HMU data for a different Resource, malformed HMU MessagePack, invalid proof,
  duplicate terminal events, and out-of-order split advertisements MUST be
  ignored or rejected without delivering application data.
- Link teardown cancels every Resource associated with the link.

## 15. Transport Behavior

### 15.1 Core Transport Rules

Transport nodes:

- learn paths from validated announces
- forward transport traffic toward known destinations
- store reverse paths for proofs and responses
- maintain link routing state keyed by `link_id`

### 15.2 Path Freshness

Each path entry stores:

- destination hash
- next hop
- hop count
- expiry time
- a bounded set of seen `random_hash` values
- receiving interface

An incoming announce is admissible when:

- it is not for a local destination
- hop count is at most 128
- signature and destination binding validate
- its `random_hash` has not already been seen for the current path state
- it is not blocked by announce rate limiting or ingress control

### 15.3 Path Expiry

Default path expiry:

- normal interfaces: 7 days
- access point mode: 1 day
- roaming mode: 6 hours
- internal mode: normal 7 day expiry

Interface mode values:

- full: `0x01`
- point-to-point: `0x02`
- access point: `0x03`
- roaming: `0x04`
- boundary: `0x05`
- gateway: `0x06`
- internal: `0x07`

Transport nodes perform recursive path discovery for path requests received on
access point, gateway, roaming and internal interfaces. The per-interface
`recursive_prs` option can enable recursive path discovery regardless of the
configured mode.

A node also rediscovers paths that appear to have gone stale. When a link
request it forwarded is never proven, a transport node requests the path
again: always when the path is gone, and otherwise, at most every 20 seconds
per destination, when the request came from a local client or when the
destination or the link initiator was one hop away. In the last two cases it
skips the interface the link request arrived on and marks the path
unresponsive. A non-transport node expires the path instead, and also
expires and re-requests it when a link it initiated is never established,
unless it is a shared instance client. None of this applies to an
instance-local path (0 hops), which is never rediscovered through links.
These requests are queued (at most 32) and sent one every half second; a
request that skips an interface carries one tag, and with `stamp_prs` one
stamp, on every other interface.

The per-interface `announces_from_internal` option controls whether announces
received on an internal-mode interface may propagate out on the interface where
the option is set. It defaults to enabled. Disabling it only affects announce
propagation; destinations behind internal-mode interfaces may still be resolved
through path requests.

The per-interface `announces_to_internal` option provides the inverse override.
Setting it to `yes` allows announces received on that interface to propagate to
internal-mode interfaces even when its mode would normally prohibit that
direction. Leaving it unset, or setting it to `no`, preserves the normal mode
matrix.

For announce propagation, internal interfaces designate networks that belong to
a network different from any marked as boundary. Announces from boundary
interfaces do not propagate to internal interfaces, but announces from roaming
and internal interfaces can propagate to internal interfaces. Announces from
internal interfaces can propagate to boundary interfaces unless the outbound
interface disables `announces_from_internal`.

For an interactive view of these rules, see the
[Announce Propagation Simulator](https://rns.moscow/announce-sim.html).

When transport is disabled, nodes use an ephemeral transport-facing identity by
default while retaining the configured/stored identity for local state. The
`static_transport_identity` option restores the older behavior of reusing the
stored identity as the transport-facing identity for every instance start. A
node with transport disabled makes interfaces discoverable only with that
option set; a discoverable interface does not set it.

The `local_hops_delta` option masks locally originated zero-hop SINGLE and LINK
traffic by writing a random hop byte in the range 2 through 7 on external interfaces.
PLAIN and GROUP traffic is not modified, and local-client interfaces continue to
see ordinary zero-hop traffic. For zero-hop announces emitted as HEADER_1, the
transport inserts its transport identity header before applying the delta.

### 15.4 Retransmission

Validated announces may be queued for retransmission with:

- up to 1 retransmit retry
- a random grace window up to 0.5 seconds
- local rebroadcast cap of 2

While an announce waits for rebroadcast, every interface on which another
copy of it arrives (the same packet hash, which ignores hops and transport
id) is recorded, unless the interface is a shared medium (serial, KISS, AX.25
KISS, RNode, UDP and pipe interfaces). The rebroadcast is sent on
every interface except the recorded ones, so a neighbour is not sent back an
announce it has already sent. A path response bound to one interface is sent
only there.

A path update accepted only because the existing path was marked
unresponsive (Section 15.3) updates the path table without a rebroadcast.
A local client's path response that answers a pending path request is sent
once, as a path response, on the interface the request came from.

Which announces may update a path is a local heuristic. rns-rs keeps
alternative paths by default and differs from upstream for unresponsive and
alternative paths; `unresponsive_path_recovery = upstream` decides every
path update as upstream does. See
[Interoperability](interoperability.md#unresponsive-path-recovery).

### 15.5 Deduplication

Transport nodes maintain a packet hash list for duplicate suppression.

### 15.6 Blackholing and Ingress Control

Nodes may locally suppress traffic from selected identity hashes. This is a
local policy feature, not a global protocol censorship mechanism.

Nodes may also hold or drop announces based on interface-local ingress control
thresholds.

Announces from a blackholed identity are dropped. A tunnel synthesis from a
blackholed transport identity tears the connection down (Section 15.8). A
transport node may publish its blackhole list at the `SINGLE` destination
`rnstransport.info.blackhole` of its transport identity, which requires a
link request cost of 5.25 (Section 11.7).

A node may drop received packets whose hop count, before it is incremented,
is at or above a hop limiter: a node-wide one (`HOP_LIMITER`, by default 128,
which adds nothing to Section 6.4) and an optional per-interface one, checked
first. Such drops count as hop limiter hits, not protocol violations. A node
may also drop received announces by destination type (name hash). Both are
local policy and do not change the wire format.

### 15.7 Path Requests

A path request is a `DATA` packet, `HEADER_1`, `BROADCAST`, with context
`NONE`, addressed to the `PLAIN` destination `rnstransport.path.request`.
Its payload is:

```text
[destination_hash:16][transport_id:16][tag:16][ext:16, if stamped]
```

`transport_id` is the requesting node's transport identity hash; since
Reticulum 1.6.0 a node always includes it. `tag` is 16 random bytes chosen by
the originator. The legacy form `[destination_hash:16][tag:16]` is still
accepted.

Valid payload lengths are therefore 32, 48 and 64 bytes. A receiver drops a
payload shorter than 16 bytes silently, and counts a protocol violation and
drops a request of exactly 16 bytes (tagless) or of any other length.

A receiver records each `destination_hash || tag` pair and drops a request
whose pair it has already seen, so a request flooded across a mesh is
processed once per node.

The 16-byte extension has the layout:

```text
[marker:1 = 0xc1][flags:1][stamp:14]
```

The stamp is checked over the unexpanded workblock
`destination_hash || tag` (32 bytes) against the path request cost of the
receiving interface (`pr_cost`, default 15.8, `cost_to_fp` 4045), as in
Section 10.2. `flags` is `0x00` on a stamped request. `0xff` with an all-zero
stamp marks an unstamped request relayed by a stamp-aware node; its stamp
fails the check. An extension with any other marker is not a stamp. As for
announces, path request stamps are enforced at this baseline: unstamped and
insufficiently stamped requests are dropped. A node that turns enforcement
off processes them.

Since Reticulum 1.6.1 a node stamps the path requests it originates by
default (`STAMP_PRS`), at `PR_VALUE` (15.8). A request whose stamp is not
found within `PR_STAMP_TIMEOUT` (15 seconds) is not sent.

A node that forwards a request writes its own transport id and keeps the
original tag and extension bytes, which stay valid because the stamp does not
cover the transport id. For a request that carries no extension, a stamping
node:

- forwarding a request from one of its local clients, stamps it itself for
  the client's tag
- forwarding it in a recursive path search, or to its local clients, appends
  the `0xff` relay extension instead

A destination answers a path request with an announce in context
`PATH_RESPONSE`, sent on the interface the request arrived on.

### 15.8 Tunnels

A transport node may synthesize a tunnel on an interface, so that paths
learned through it are restored when the interface reconnects. The synthesis
is a `DATA` packet, `HEADER_1`, `BROADCAST`, addressed to the `PLAIN`
destination `rnstransport.tunnel.synthesize` and sent only on that
interface:

```text
[public_key:64][interface_hash:32][random_hash:16][signature:64][ext:*]
```

```text
tunnel_id = SHA256(public_key || interface_hash)
signature = Ed25519 over public_key || interface_hash || random_hash || ext
```

`public_key` is the sender's transport identity. Since Reticulum 1.6.1 `ext`
is present: a MessagePack map with integer keys, those of interface
discovery (Section 15.9):

| Key | Value |
|---:|---|
| `0xfd` | implementation name, string (`RNS` for upstream, `rns-rs` for rns-rs) |
| `0xfc` | implementation version, dotted numeric string |
| `0x01` | whether the sender has transport enabled, boolean |
| `0xfb` | destination stamp cost of the interface, float |
| `0xfa` | path request stamp cost of the interface, float |

A receiver accepts tunnel syntheses only on TCP, Backbone and I2P
interfaces, and only one per interface. A second synthesis, a synthesis on an
interface whose tunnel is established, a payload shorter than 176 bytes or
longer than the 464-byte MDU, and an `ext` that does not decode, is not a
map, lacks one of the five fields or has a field of the wrong type are
protocol violations, and no tunnel is recorded. A bad signature, or a sender
whose transport identity is blackholed, tears the connection down.

A node that receives a synthesis with `ext` and has not synthesized on that
interface answers with a synthesis of its own, so both ends learn each
other's transport identity. A node that already synthesized on the interface
only records the remote transport identity; otherwise it attaches the tunnel
to the interface. Dialing TCP, Backbone and I2P interfaces synthesize when
they connect, before the interface is reported up.

Compatibility note: releases before 1.6.1 accept only a 176-byte synthesis,
so they record no tunnel from a node that sends `ext`.

### 15.9 Interface Discovery

A discoverable interface is advertised by announces of the `SINGLE`
destination `rnstransport.discovery.interface` bound to the node's transport
identity. Their `app_data` is:

```text
[flags:1][payload:*]
payload = info || stamp:32
```

With flag `0x02` the payload is instead the single-packet ciphertext
(Section 9) of `info || stamp` to the network identity. `info` is a
MessagePack map with integer keys, listed as `NAME` (`0xff`) to `OP_ADDR`
(`0xf0`) in `rns-core/src/discovery.rs`; their meaning is described in
[Interface Discovery](interface-discovery.md). Fields added since 1.4.2 are
the implementation name and version (`0xfd`, `0xfc`), the interface's
destination and path request costs (`0xfb`, `0xfa`, floats) and the
operator's 16-byte LXMF address (`0xf0`).

The stamp is generated over the unexpanded workblock (Section 10.2),
`SHA256(info)` itself, at the interface's discovery stamp value (16 by
default); stacks before 1.6.2 used a 20-round expanded workblock. A receiver
accepts a stamp that meets its required value against the unexpanded
workblock or, failing that, against the legacy 20-round expanded one, and
takes the value from the workblock it is valid against. Upstream plans to
drop the legacy fallback in 1.6.3. Receivers ignore discovery announces with more than 127 hops.

A node with transport disabled announces its discoverable interfaces only
when `static_transport_identity` is set (Section 15.3).

## 16. Compatibility Profile

This document currently specifies the `RNS-Compat/1` profile:

- MTU 500
- 128-bit truncated destination hashes
- announce format as defined in Section 10
- packet layout as defined in Section 6
- explicit proofs
- AES-256-CBC, the only enabled link mode
- stamp extensions on announces and path requests and stamped link request
  keys (Sections 10.1, 11.7 and 15.7), emitted and enforced by default
- tunnel synthesis with its extension (Section 15.8)
- transport heuristics as defined in Section 15

The stamp and tunnel synthesis extensions are backward-compatible additions
to `RNS-Compat/1`: they change no field of an older packet, and the
compatibility notes in Sections 10.1 and 15.8 state how older releases
read them.

Future profiles may define distinct packet layouts, AEAD-based framing, revised
announce freshness rules, or different extension negotiation.

## 17. Extensions

Extensions MUST NOT silently change the meaning of core packet types or contexts.

`rns-rs` currently implements non-core extensions outside this document, notably:

- direct UDP link upgrade ([Direct Link](direct-link-protocol.md), link
  packet context `0x80`)
- transport hooks (WASM, native and built-in; see [Hooks](hooks.md))

These extensions are explicitly non-normative for `RNS-Compat/1`.

## 18. Security Considerations

This protocol provides:

- confidentiality for `SINGLE` destinations and links
- destination authentication through signed announces
- initiator anonymity at the transport layer
- per-packet or per-link forward secrecy where ephemeral keys are used
- proof-of-work costs on announces, path requests and link requests, which a
  node can enforce to make flooding expensive

Known limitations of the current compatible profile:

- destination hashes remain visible in packet headers for routing
- announce replay resistance is heuristic, not globally sequenced
- the compatible token format uses CBC + HMAC rather than a modern AEAD
- open networks remain susceptible to resource-exhaustion attacks; stamps,
  enforced by default since 1.6.2, raise the cost of flooding but do not
  remove it

## 19. Out of Scope

The following are not part of this protocol specification:

- CLI command names
- daemon RPC layout
- local identity file paths
- local path table persistence format
- log message wording
- app store distribution terms

## 20. Conformance and Versioning

`RNS-Compat/1` is the protocol implemented and tested by this repository. A
change to packet layout, cryptographic ordering, context meaning, or a normative
state transition requires a new compatibility profile or an explicitly
backward-compatible extension. Timer tuning, storage policy, CLI behavior, and
resource buffering strategy do not change the profile when their observable
wire behavior remains identical.

Normative constants appear in Sections 3, 6, 10, 11, 12, 14, and 15.7 to
15.9. Transport timing,
queue capacity, interface reconnection, and cache-retention values are local
heuristics unless a section explicitly marks them as interoperable behavior.

## Appendix A. Conformance Vectors

This appendix records canonical vectors that an independent implementation can
use to validate packet encoding, announce construction, link handshake
derivation, and resource advertisement encoding.

The authoritative machine-readable vector files currently live in:

- `tests/fixtures/protocol/packet_vectors.json`
- `tests/fixtures/protocol/announce_vectors.json`
- `tests/fixtures/link/link_handshake_vectors.json`
- `tests/fixtures/resource/advertisement_vectors.json`

The vectors below are representative anchors. A conforming implementation
should reproduce these values exactly.

### A.1 Packet Encoding Vector

Description: `h1_data_single`

Fields:

```text
header_type      = 0
context_flag     = 0
transport_type   = 0
destination_type = 0
packet_type      = 0
hops             = 0
destination_hash = 11111111111111111111111111111111
context          = 00
data             = 68656c6c6f20776f726c64
```

Expected raw packet:

```text
0000111111111111111111111111111111110068656c6c6f20776f726c64
```

Expected hashable part:

```text
00111111111111111111111111111111110068656c6c6f20776f726c64
```

Expected packet hash:

```text
8d3c3f2870fce596d23948839542d9d1280180dba0a2349ade61111f47be4723
```

Expected truncated packet hash:

```text
8d3c3f2870fce596d23948839542d9d1
```

### A.2 Announce Encoding Vector

Description: `no_ratchet_no_appdata`

Fields:

```text
public_key       = 8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
identity_hash    = aca31af0441d81dbec71e82da0b4b5f5
name_hash        = 675555a31d5cc7a9cfd6
destination_hash = 452471d74137d6380aa232f1ea1765cf
random_hash      = aaaaaaaaaaaaaaaaaaaa
```

Expected signature:

```text
e3003008aff37426520812471d887f8b6125cd6e32b1e3561bc42a63ff04b08f5d9c45429fda01876298f4659b51aa30f02c8c71d3a0980de7821b8f2cfc630b
```

Expected announce payload:

```text
8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7675555a31d5cc7a9cfd6aaaaaaaaaaaaaaaaaaaae3003008aff37426520812471d887f8b6125cd6e32b1e3561bc42a63ff04b08f5d9c45429fda01876298f4659b51aa30f02c8c71d3a0980de7821b8f2cfc630b
```

### A.3 Link Handshake Vector

Description: `handshake_aes256_cbc`

Fields:

```text
mode                   = 1
dest_hash              = 310f23ba06979cf967cb060b1972df16
initiator_x25519_pub   = 8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f
initiator_ed25519_pub  = 29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
responder_x25519_pub   = e8980c4ea5ebf8fb6c281098b75cdd32862922a638778251979b6d322ed7e02e
destination_ed25519_pub= 7d59c5623dd40a74aa4d5a32ac645d3b3f95daeae4c22be25476dd6a486f7382
signalling_bytes       = 2001f4
link_id                = 0eed4280e7770b8157cd66fac3f9b8d0
shared_key             = 97e68feaf1f54b3f7bdb458f7c7e3cb2b4c8f8d4afac4dff031e7bf8b5fdfe3c
```

Expected derived key:

```text
6080e432a453d453938cc0ebd1e53f73a5d48e5f21c6dd9c7db7db7da41337c4c2059963e08e4b9d8073d2fcc6c51f2de39c81fc09d2e7a4ebeda4340b556bb3
```

Expected LRPROOF payload:

```text
5243f11746c113379c1dc0aa191d781e91f2923b12aa724ddf075d643fc00e3c20986c6f58f149b6f707a005d959da725033aa03ae2748fac541945b8851050fe8980c4ea5ebf8fb6c281098b75cdd32862922a638778251979b6d322ed7e02e2001f4
```

### A.4 Resource Advertisement Vector

Description: `simple_advertisement`

Fields:

```text
transfer_size = 1000
data_size     = 900
num_parts     = 3
resource_hash = 1111111111111111111111111111111111111111111111111111111111111111
random_hash   = aabbccdd
original_hash = 1111111111111111111111111111111111111111111111111111111111111111
flags         = 0x01
segment_index = 1
total_segments= 1
hashmap       = 010203040102030401020304
```

Expected packed advertisement:

```text
8ba174cd03e8a164cd0384a16e03a168c4201111111111111111111111111111111111111111111111111111111111111111a172c404aabbccdda16fc4201111111111111111111111111111111111111111111111111111111111111111a16601a16901a16c01a171c0a16dc40c010203040102030401020304
```

### A.5 Vector Policy

Independent implementations should treat the machine-readable vector files as
test fixtures, not as the normative source of protocol meaning. The normative
source remains this specification.

### A.6 LINKIDENTIFY Vector

Description: `identity_range`

Fields:

```text
link_id     = 0eed4280e7770b8157cd66fac3f9b8d0
public_key  = 8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
```

Expected signature input:

```text
0eed4280e7770b8157cd66fac3f9b8d08f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
```

Expected plaintext payload:

```text
8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7ba4ce9320ee5094486a65af6bd111639d3df9b701c350748e11df5dfe884e1bfa6c983bd5e211bf0fa66eab28b8d5898a8343876d47010db6ddaf32b86e3c60f
```

For a derived key of:

```text
6080e432a453d453938cc0ebd1e53f73a5d48e5f21c6dd9c7db7db7da41337c4c2059963e08e4b9d8073d2fcc6c51f2de39c81fc09d2e7a4ebeda4340b556bb3
```

and fixed IV:

```text
dddddddddddddddddddddddddddddddd
```

the expected encrypted payload is:

```text
ddddddddddddddddddddddddddddddddb86d81dd6ab97f6204bd68fd7fcfe7c2630f4286f09094c31a9f21533de96a38c33baacefa870395f5a6fef84cb3539e270349f7235ed443c7dce00670ce92499f34e8dbd8a493fd23599a76b1bf1c1aeffcda2941cef713d23dada493209af470dfe640e6f3e11bbbf86496b42e16c7b6d9a322606c6ab1b9e13d38106b8189cffd0b16eb1a536e8326e6a649e9c62cc41d6f4c008c1f5517177da4965a8e51e54a826cd6df456f6e595895431b8e23
```

### A.7 Resource Proof Vector

Description: `small_data`

Fields:

```text
data        = 7265736f757263652064617461
random_hash = aabbccdd
```

Expected resource hash:

```text
f833e4de9045577fa75ec3f9870f278c6ad73b9d18aab838867d3213bc22f861
```

Expected proof:

```text
972c84a8b1074a2a0ecd6de4a9f1fcc2c60c84df3ea5e7e9cc01f8a6b103c1e3
```

Expected `RESOURCE_PRF` payload:

```text
f833e4de9045577fa75ec3f9870f278c6ad73b9d18aab838867d3213bc22f861972c84a8b1074a2a0ecd6de4a9f1fcc2c60c84df3ea5e7e9cc01f8a6b103c1e3
```

### A.8 HMU Vector

Description: `segment_1`

Fields:

```text
resource_hash = 1111111111111111111111111111111111111111111111111111111111111111
segment       = 1
hashmap_bytes = 01020304010203040102030401020304010203040102030401020304010203040102030401020304
```

Expected MessagePack payload:

```text
9201c42801020304010203040102030401020304010203040102030401020304010203040102030401020304
```

Expected full `RESOURCE_HMU` payload:

```text
11111111111111111111111111111111111111111111111111111111111111119201c42801020304010203040102030401020304010203040102030401020304010203040102030401020304
```

### A.9 Resource Request Vector

The receiver constructs `RESOURCE_REQ` payloads directly; this vector is
canonical for the request format.

Example:

```text
hashmap_exhausted = 00
resource_hash     = 1111111111111111111111111111111111111111111111111111111111111111
requested_hashes  = 01020304aabbccdd
```

Expected `RESOURCE_REQ` plaintext:

```text
00111111111111111111111111111111111111111111111111111111111111111101020304aabbccdd
```

Exhaustion example:

```text
hashmap_exhausted = ff
last_map_hash     = 01020304
resource_hash     = 1111111111111111111111111111111111111111111111111111111111111111
requested_hashes  = aabbccdd
```

Expected `RESOURCE_REQ` plaintext:

```text
ff010203041111111111111111111111111111111111111111111111111111111111111111aabbccdd
```

## Appendix B. Executable Coverage Map

| Protocol area | Machine-readable evidence | Executable coverage |
|---|---|---|
| Flags, headers, packet hashes | `tests/fixtures/protocol/flags_vectors.json`, `packet_vectors.json`, `hash_vectors.json` | `rns-core` packet and hash suites |
| Destination derivation | `tests/fixtures/protocol/destination_vectors.json` | destination vector tests |
| Announces | `tests/fixtures/protocol/announce_vectors.json` | announce validation and Python interoperability suites |
| Destination proofs | `tests/fixtures/protocol/proof_vectors.json` | proof generation/validation suites |
| Link handshake and crypto | `tests/fixtures/link/link_handshake_vectors.json`, `link_crypto_vectors.json`, `link_identify_vectors.json` | link-engine vector and live interoperability suites |
| Channel and stream envelopes | `tests/fixtures/link/channel_envelope_vectors.json`, `stream_data_vectors.json` | channel/buffer unit and end-to-end suites |
| Resource advertisements and MessagePack | `tests/fixtures/resource/advertisement_vectors.json`, `msgpack_vectors.json` | advertisement and MessagePack fixture suites |
| Resource maps, HMU, requests, and proofs | `tests/fixtures/resource/part_hash_vectors.json`, `hmu_vectors.json`, `resource_proof_vectors.json` | sender/receiver state-machine suites |
| Split and disk-backed Resources | `tests/fixtures/resource/split_vectors.json` and deterministic generated data | `rns-net` split-boundary, retransmission, concurrent-transfer, streaming-reader, and disk-delivery tests |
| Request/response Resources | deterministic generated data | `rns-net` large request/response and configured-limit tests |
| Interfaces and IFAC framing | pinned runtime fixtures | IFAC, TCP, UDP, Local, KISS, RNode, Pipe, I2P, Backbone, Weave, and Python interoperability suites |
| Packet validity | unit tests in `rns-core/src/packet.rs` | zero-length data, hop boundary and `HEADER_1` announce room tests; driver admission tests |
| Stamp grid, announce, path request and link request stamps | `TAB` and cost/target vectors in `rns-crypto/src/stamp_value.rs`; the Python-generated destination stamp and link cost bytes in `rns-core/src/stamp.rs` | announce and path request stamp suites; `python_rns_stamped_link_request_interop` and `python_rns_link_cost_announced_by_rust_interop` in `rns-net/tests/python_interop.rs` |
| Tunnel synthesis | extension maps in `rns-net/src/common/tunnel_extension.rs` | tunnel driver tests; synthesis in both directions in `rns-net/tests/python_interop.rs` |
| Interface discovery stamps | generated stamps in the `rns-core/src/discovery.rs` tests | discovery suites, stamps accepted against both workblocks |

The coverage map is tied to Reticulum `1.6.1` commit
`c40791e5737ff6eb8caf2583e5b067268f3f332a`. The fixture files in the table
predate it: they were generated against earlier releases (the newest,
`split_vectors.json`, records `1.4.2`) and were not regenerated for this
baseline. The layouts they pin did not change between `1.4.2` and this
baseline. The formats added since (packet validity rules, stamps and the
tunnel synthesis extension) are pinned by the unit vectors and live
interoperability tests named in the table, not by fixture files. The
upstream-parity records under `docs/upstream-parity/` document any later
observed delta before it becomes a new normative baseline.
