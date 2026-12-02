# Configuration

A node reads a single `config` file from its config directory (default
`~/.reticulum`, or `--config PATH`). The format and keys are the same as
Python Reticulum's, so an existing Python config works as is. This page lists
the keys that are specific to rns-rs or that deserve attention when operating
a Rust node. Run `rnsd --exampleconfig` for a commented starting point that
includes an example of every interface type.

## Layout

```ini
[reticulum]
  enable_transport = false
  share_instance = true
  shared_instance_port = 37428
  instance_control_port = 37429

[logging]
  loglevel = 4

[interfaces]
  [[TCP Client]]
    type = TCPClientInterface
    enabled = yes
    target_host = amsterdam.connect.reticulum.network
    target_port = 4965
```

As upstream, an interface section runs only with `enabled = yes` (or
`interface_enabled = yes`); without either it is skipped.

The options every interface takes are converted as upstream converts them:
integers (`gravity`, `hop_limiter`, `ifac_size`, `bitrate`,
`announce_rate_*`, `ic_max_held_announces`), numbers (`destination_cost`,
`pr_cost`, `announce_cap`, the `ic_*` and `ec_*` timings) and booleans
(`enabled`, `ingress_control`, `recursive_prs`, `discoverable` and the
like), and on a discoverable interface its discovery options. A value that
does not convert, in any interface section, disabled ones included, stops
the node from starting with upstream's message, `The interface "NAME" could
not be created. Check your configuration file for errors!`, followed by the
reason. `announce_interval` is in minutes.

Interface types: `AutoInterface`, `TCPClientInterface`, `TCPServerInterface`,
`UDPInterface`, `SerialInterface`, `KISSInterface`, `AX25KISSInterface`,
`PipeInterface`, `RNodeInterface`, `BackboneInterface`, `I2PInterface`, and
`WeaveInterface`. An interface type that was not compiled into the binary is an
error; see [Building](building.md#selecting-interfaces).

## `[reticulum]` keys worth knowing

| Key | Default | Notes |
|-----|---------|-------|
| `enable_transport` | `false` | Forward traffic for other nodes |
| `static_transport_identity` | `false` | With transport disabled, the transport-facing identity is ephemeral unless this is set. Such an instance makes interfaces `discoverable` only with this set; without it, each discoverable interface comes up without discovery and the node logs a warning naming it, as upstream does since `606a1691` (before, a discoverable interface turned this on by itself) |
| `network_identity` | unset | Path (`~` expanded) of an identity shared by a set of transport instances; created there when missing. It signs their interface discovery announces and keys `discovery_encrypt`. A node that is not a shared instance client also hosts the identity's `rnstransport.network` and `rnstransport.network.instance.<identity hash>` destinations: it announces them, stamped, with its other management destinations, answers path requests for them, and accepts links to them, on which requests go unanswered. The transport identity stays in `storage/transport_identity` |
| `local_hops_delta` | `false` | Mask local zero-hop SINGLE/LINK traffic on external interfaces |
| `enable_interface_management` | `true` | Set to `false` to block `rnstatus --attach/--detach/--reload` |
| `panic_on_interface_error` | `false` | End the process with status 255 when an interface hits an error upstream treats as unrecoverable: a serial, KISS, RNode or pipe read failing (a subprocess that ends does not count), a TCP, Backbone or outbound I2P client failing to send or giving up after `max_reconnect_tries`, or a Local connection failing to send or failing a read. Connections a server accepted and interfaces being stopped never count, and neither do Backbone peer pool members, which upstream does not have. The setting is process-wide: a node started with it turns it on. Independently of it, an interface that cannot be created stops the node from starting, and `rnsd` then exits with status 255, as upstream does |
| `shared_instance_type` | `unix` on Linux | `tcp` serves the shared instance and its RPC only on TCP (`shared_instance_port`, `instance_control_port`), without the abstract Unix sockets; clients with the same setting connect over TCP |
| `rpc_key` | derived | Hex RPC key shared instance clients authenticate with, in place of the one derived from the transport identity; up to 32 bytes (an invalid or longer key falls back to the derived one) |
| `force_shared_instance_bitrate` | unset | Bitrate, in bits per second, the shared instance's local interfaces report. Upstream also paces their sends to it; rns-rs only reports it |
| `packet_hashlist_max_entries` | `250000` | Size of the bounded dedup table |
| `packet_hashlist_allocation` | `lazy` | `lazy` grows the table with the packets seen, up to `packet_hashlist_max_entries`; `eager` holds the full table's memory from startup |
| `link_mtu_discovery` | `yes` | Set to `no` to omit MTU signalling from outbound link requests |
| `unresponsive_path_recovery` | `native` | How an announce may update a destination's path, including one marked unresponsive: `native` keeps rns-rs's rules (alternative paths; a copy of an announce already stored on a path is rejected through every other next hop, and once the path is removed, an announce no newer than the one it was stored from is rejected, so looped copies are neither taken nor rebroadcast), `upstream` decides every path update as upstream Transport.py does, trusting any announce emission time as upstream does (`native` distrusts one more than a day in the future). Any other value is an error. rns-rs only; see [Interoperability](interoperability.md#unresponsive-path-recovery) |
| `underlay_mark` | unset | Linux `SO_MARK` for owned IP sockets, see below |
| `probe_port`, `probe_source_rate`, `probe_source_burst`, `probe_total_rate`, `probe_addr`, `probe_protocol`, `direct_connect_policy`, `direct_connect_allowed_identities`, `direct_connect_allow_private_endpoints`, `direct_connect_reupgrade`, `direct_connect_reupgrade_attempts`, `direct_connect_reupgrade_delay`, `direct_connect_reupgrade_max_delay` | | [Direct Link](direct-link.md) |
| `discover_interfaces`, `required_discovery_value`, `autoconnect_policy`, `autoconnect_discovered_interfaces`, `autoconnect_discovered_interfaces_disable_caps`, `interface_discovery_sources`, `default_gravity`, `autoconnect_interface_mode`, `autoconnect_interface_gravity`, `autoconnect_announces_to_internal`, `autoconnect_unverified_implementations` | | [Interface Discovery](interface-discovery.md) |
| `blackhole_sources`, `blackhole_update_interval` | | [Blackholes](#blackholes) |

Log levels run from `0` (critical only) to `8` (extreme); `7` adds path
logging. `logtimestamps = no` drops timestamps when an external logger adds its
own. `rnsd` writes upstream's log lines (`[2026-11-15 19:10:15] [Notice]
Started rnsd version …`) to stdout, or with `-s` to `logfile` in the config
directory. At the default level `4` it prints what upstream prints; this
implementation's own informational messages appear from level `5`
(Verbose), its debug messages from `6`.

## TCP interface MTU

`TCPClientInterface` and `TCPServerInterface` assume a 10 Mbps bitrate, as
upstream does, which gives a 16,384-byte hardware MTU, unless one of these
keys is set:

| Key | Meaning |
|-----|---------|
| `bitrate` | Interface bitrate in bits per second. The hardware MTU follows the upstream tiers, from 1,024 bytes at 62.5 kbps to 16,384 at 10 Mbps and 524,288 at 1 Gbps; below 62.5 kbps links stay at the 500-byte base MTU |
| `fixed_mtu` | Hardware MTU in bytes, at least 500; it overrides `bitrate` |

A server applies them to every client it accepts. The link MTU signalled in
link requests is the smaller of the two ends' hardware MTUs.

## TCP write batching

A TCP interface buffers outgoing frames while the driver handles what it
received and writes them out together once it has handled everything, so a
burst leaves in few writes. On a busy connection the peer can sit idle while a
long pass runs. `flush_after_us` (an rns-rs extension) also writes buffered
frames as soon as a new frame finds the oldest one has waited that many
microseconds. Builds with the parallel engine, the default for `rns-server`,
`rnsd` and `rns-ctl`, use 25 when the key is unset; other builds wait for the
end of the pass. `off` waits for the end of the pass in any build:

```ini
[[Backbone link]]
  type = TCPClientInterface
  enabled = yes
  target_host = 10.0.0.2
  target_port = 4242
  flush_after_us = 25
```

It raises throughput and lowers latency for request/response traffic, at the
cost of more, smaller writes, and so more CPU per packet. It only helps when
it is shorter than the driver's passes; in a loopback request benchmark 25 us
raised throughput by 45% for 11% more CPU per request, while 50 us changed
little. A server applies it to every client it accepts.

## Inbound queues

Inbound packets go through four independent queues, drained in priority order:
data, announces, path requests, then ingress-limited traffic. A packet is
dropped when its class queue is full. A lower-priority queue starts draining
only after every higher-priority queue before the same control-event barrier
is empty.

```ini
[reticulum]
  qlen_in_data = 1024
  qlen_in_announce = 128
  qlen_in_pr = 128
  qlen_in_il = 8
```

The values shown are the defaults. Each must be a positive integer.

## Stamps

Reticulum 1.6.0 adds proof-of-work stamps to destination announces, path
requests, and link requests. The `[stamps]` section configures them with the
same keys and semantics as Python Reticulum. The upstream manual's
"Protecting Open Networks" page (added in `65a7208a`) explains the stamp
types, values and costs; the keys and defaults below are the ones it lists:

```ini
[stamps]
  # Generation and emission are on by default since 1.6.1,
  # and enforcement and stamping every link request since 1.6.2.
  # always_stamp_lrs = yes
  # enforce_stamps = yes

  # destination_cost = 23.5
  # destination_value = 25.0
  # pr_cost = 15.8
  # pr_value = 15.8
  # lr_cost = 12.5
  # lr_stamp_timeout = 15
  # pr_stamp_timeout = 15
  # max_workers = 4
  # worker_niceness = 16
```

| Key | Default | Effect |
|-----|---------|--------|
| `stamp_destinations` | `yes` | Stamp announces emitted by this instance |
| `stamp_prs` | `yes` | Stamp path requests emitted by this instance, and unstamped ones forwarded for local clients |
| `always_stamp_lrs` | `yes` | Also stamp outbound link requests to destinations that announced no link cost, at `lr_cost` |
| `enforce_stamps` | `yes` | Drop announces and path requests whose stamp is missing or below the required cost, and enforce link request stamps. `no` turns both off (an rns-rs divergence, see below) |
| `destination_cost` | `23.5` | Required stamp value of received and transported announces |
| `destination_value` | `25` | Default target value of generated destination stamps |
| `pr_cost` | `15.8` | Required stamp value of received path requests |
| `pr_value` | `15.8` | Target value of generated path request stamps |
| `lr_cost` | `12.5` | Link request cost for local destinations that set none, and the cost `always_stamp_lrs` stamps at |
| `lr_stamp_timeout` | `15` | Seconds allowed for grinding a stamped link request key before the link fails |
| `pr_stamp_timeout` | `15` | Seconds allowed for grinding a path request stamp before the request is dropped |
| `max_workers` | unset | Most threads one stamp search uses, at least 1. Without it a search uses every core up to 12 and half of them beyond, as upstream's stamp jobs do |
| `worker_niceness` | `16` | Scheduling niceness (0-20) of stamp search threads on Linux, so grinding yields the CPU to the node's own work |

The three emission switches can only enable a feature: `no` keeps the
built-in default rather than forcing it off, as upstream applies them. Since upstream
`51fa8413` (1.6.1) `stamp_destinations` and `stamp_prs` default to on, so a
node stamps the announces and path requests it emits, and since `e2b846b6`
(1.6.2) `enforce_stamps` defaults to on: received announces, path requests
and link requests whose stamp is missing or below the required cost are
dropped. Since `38e36d44` (1.6.2) `always_stamp_lrs` defaults to on too, so
link requests to destinations that announced no cost are stamped at
`lr_cost`, the cost such destinations require. As in upstream, the config
file cannot turn the emission switches off; the runtime keys below can.

`enforce_stamps = no` is a deliberate divergence: upstream's config cannot
turn enforcement off, rns-rs's turns off both `global.stamps_enforced` and
`global.lr_stamps_enforced` from startup. While most of the network runs
Reticulum 1.6.0 or earlier, which do not stamp, an enforcing transport node
drops their announces and path requests and stops relaying for them: on
2026-12-02 the enforcing vps-us relayed about 35 links where it relayed
250-550 before, and 600+ again within ten minutes of enforcement being
turned off. Leave the option out to follow upstream. Link requests are
already stamped whenever the destination announced a non-zero cost
(`Transport.STAMP_LRS`, on again since upstream `a8cc6cb2`, which removed the
`stamp_lrs` option; a leftover `stamp_lrs` line is ignored). Costs and values
are fractional, as upstream reads them with `as_float` since `796ef2d4`.
They are clamped to 0-100 (`lr_cost` to 0-40), and the timeouts
are floored at 20 ms. `max_workers` and `worker_niceness` (upstream
`16621a78`) apply to builds with the parallel engine, which the `rns-server`,
`rnsd` and utility binaries use; the compact engine grinds on the calling
thread.
The published blackhole list destination (`publish_blackhole`) does not use
`lr_cost`: as upstream since `426673e9`, link requests to it cost 5.25.
An invalid boolean or number is a configuration error. The defaults are the
constants in `rns-core/src/constants.rs`, which mirror the upstream
`Transport` class attributes at the current parity target.

With these defaults a node validates inbound announce and path request stamps,
records announced link costs and stamps what it emits, but refuses nothing
for lack of a stamp. Stamped link request keys are ground on a worker thread
so the driver stays responsive. Discovery announces have their own per-interface
`discovery_stamp_value`, described in
[Interface Discovery](interface-discovery.md#advertised-locations).

Stamps for emitted announces and path requests follow the upstream stamper
queue. A single lazily started worker thread drains two bounded queues, path
requests before announces, each holding at most 32 jobs; a newer job for the
same destination (and interface, for path requests) replaces the queued one,
and a full queue drops the job with a debug log. With `stamp_destinations` an
announce for a destination without a persisted stamp returns at once and the
worker grinds the stamp, persists it under `storage/stamps/`, and emits the
announce; later announces for that destination reuse the stored stamp
synchronously. A persisted stamp is reused only while its value reaches the
destination's target: `destination_value`, or the higher value an application
requests with `Destination::set_value` (capped at 100). Raising either target
regenerates the stamp on the next announce. With `stamp_prs` the node's own
path requests, and unstamped requests forwarded on behalf of local clients,
wait for the worker; generated path request stamps are cached by destination
and tag (256 entries) so one grind serves a request relayed on several
interfaces. A path request whose stamp is not found within `pr_stamp_timeout`
is not sent. With `stamp_destinations` the built-in destinations (remote
management, the blackhole list and the probe responder) are stamped too,
and announce their link cost: their stamps are ground on the same worker
and persisted, and an announce waits for its stamp. None of this runs while
the switches are off.

A destination's first announce therefore goes out only once its stamp is
found, which at the default value of 25 takes from seconds to minutes
depending on the CPU; later announces reuse the persisted stamp, and a
program that announces and exits at once can exit before the first one is
sent, as upstream's can (`rnid -a` for an identity without a stored stamp,
for one). A client of a shared instance stamps its own announces and path
requests with its own `[stamps]` section, as upstream's do, and keeps its
destination stamps under the config directory's `storage/stamps`, next to the
instance's. A node with no stamp store, such as a client started with
`RnsNode::connect_shared` or a node started in code without a storage
directory, announces unstamped: it has nowhere to keep a stamp. Nodes that
enforce stamps, the default since 1.6.2, drop those announces.

The emission switches are also runtime config keys, so a running node can be
switched to unstamped emission and back without a restart.
`global.stamp_link_requests` (`Transport.STAMP_LRS`, on by default) has no
config option and can only be changed at runtime. `enforce_stamps` is split into two keys:
`global.stamps_enforced` (`Transport.STAMPS_ENFORCED`) drops received announces
and path requests whose stamp is below the required cost, and
`global.lr_stamps_enforced` does the same for link requests (see below):

```bash
rns-ctl config get global.stamp_destinations         # true by default
rns-ctl config set global.stamp_path_requests false
rns-ctl config set global.always_stamp_link_requests false
rns-ctl config set global.stamp_link_requests false
rns-ctl config set global.stamps_enforced false
rns-ctl config reset global.stamp_path_requests
```

The keys apply immediately and reset to the value from the `[stamps]`
section, or to the built-in default when the section does not enable them.

A node started in code with `RnsNode::start` reads no config file and takes
the same settings from `NodeConfig::stamps`, a `StampsSection` that defaults to
the values above; `RnsNode::from_config` fills it from the `[stamps]` section.
The runtime keys of such a node reset to the values in `NodeConfig::stamps`.
Upstream's `Reticulum(enable_stamping=True)` corresponds to setting
`stamp_destinations`, `stamp_prs` and `stamp_lrs`, and `enforce_stamps=True`
to `stamps_enforced` and `lr_stamps_enforced`.
A valid inbound stamp is observable on the receiving side:
`/api/identity/<hash>` (and the known-destinations RPC) report the recorded
`stamp_value` and the announced `lr_cost`, and every interface counts
validated inbound path request stamps as `stamped_path_requests` in
`/api/interfaces`, the RPC interface stats, and the management export.

Stamp values are fractional, as in upstream since rgit `78fb90ea`: the whole
part is the leading zero bit count of the stamp product and the fraction comes
in 1/256 steps, so a recorded value reads like `24.73046875`. Costs use the same
1/256 grid (upstream `cost_to_fp` rounds 15.8 to 15.80078125), and a stamp is
valid when its product is at most the target the mantissa table gives for the
cost. For a whole cost that is the legacy leading-zero check. With the default
announce cost of 23.5, roughly half the stamps that releases before `a8cc6cb2`
grind at their old target of 23 fall short. Such an announce is still accepted
while stamps are not enforced, but, as upstream, its stamp extension is left in
the app data and its link request cost is not recorded. Since upstream
`0cc6f5ae` its stamp value is still recorded, short as it is. Values persisted by
earlier versions as integers load unchanged.

A stamped announce carries the destination's link request cost: the value set
with `RnsNode::set_link_cost` (upstream `Destination.set_link_cost`, clamped to
`0..=40`), or `lr_cost` (12.5 by default). The cost is fractional and travels
in the last two bytes of the stamp extension, the 1/256 fraction followed by
the whole part, so 14.2 is announced and recalled as 14.19921875. Releases before upstream
`796ef2d4` (including the 1.6.0 development tips up to `a8cc6cb2`) use a
one-byte cost; the two formats do not read each other, so a stamped announce
from such a node is accepted as unstamped with the extension left in its app
data, and the reverse holds on the older node. Initiators that see a non-zero
announced cost grind their link request key to it. With
`always_stamp_lrs` (on by default since `38e36d44`), requests to destinations that announced no cost are ground
to the local `lr_cost`, fraction included; an announced cost of 0 still means
unstamped. Responders only check it when
`global.lr_stamps_enforced` (upstream `Transport.LR_STAMPS_ENFORCED`, on by
default since `e2b846b6`) is on, dropping link requests whose stamp is below the destination's
cost; the key applies immediately and, like the others, resets to the value
from the `[stamps]` section (`enforce_stamps`).
Upstream `796ef2d4` wrote this check inverted, dropping the valid requests;
`50e939ab` fixed it, so upstream now drops only the invalid ones, as rns-rs
does.

### Per-interface costs

Any interface section can override the announce and path request costs
required of traffic received on it (upstream `9b464382`):

```ini
[interfaces]
  [[Constrained Radio]]
    type = RNodeInterface
    enabled = yes
    destination_cost = 26.5
    pr_cost = 18
```

Both are fractional, clamped to 0-100, and fall back to `[stamps]
destination_cost` and `pr_cost` when absent. Interfaces spawned by a listener
(TCP and Backbone server clients, I2P, Auto and Weave peers) inherit them.
Discoverable interfaces announce their effective costs, and other nodes only
auto-connect to them when the costs are within their own `destination_value`
and `pr_value` (see [Interface Discovery](interface-discovery.md)).

## Destination type filtering

The `[filter]` section (upstream `825c2e19`) drops received announces by
destination type, the full destination name such as `lxmf.delivery`:

```ini
[filter]
  # Drop announces of these types.
  ignored_types = nomadnetwork.node, lxmf.propagation
  # Drop every type that is neither allowed here nor asked for by a local
  # application.
  required_only = yes
  allowed_types = lxmf.delivery
```

A type whose full name is not known can be given as its 10-byte name hash,
20 hexadecimal characters in angle brackets (upstream `e96c81c3`):

```ini
[filter]
  ignored_types = application.that.spams, <c4ace368262d845c9dd3>
```

Only the first 20 characters inside the brackets are read. If they are not
hexadecimal, they are hashed as a name, as upstream does.

The check runs when an announce arrives, before it is validated, forwarded or
remembered, so a filtered destination gets no path through this node. Path
responses are announces too. With `required_only`, the announces that get
through are the allowed types, the types a local application asked for, and
the destinations of this node's own local clients (or, on a client, of its
shared instance). Ignored types are dropped in every case.

`hop_limiter` in the same section (default `128`) drops every inbound packet
whose hop count has reached the limit, before any other check, and counts it
per interface as `hop_limiter_hits` (in `rnstatus -j`). It is clamped to
0-128, so `0` drops all inbound packets. Paths with more hops than the limit
are removed from the path table (upstream `f96cef7e`), so lowering it also
drops longer paths learned before. Upstream moved the option here from
`[reticulum]` in `01aef5bc`; a `hop_limiter` left in `[reticulum]` is no longer
read and logs a warning.

```ini
[filter]
  hop_limiter = 14
```

An interface section can set its own `hop_limiter` (upstream `bb63dd44`),
checked before the instance-wide one, to limit hops on some interfaces only.
It is clamped to 0-128, and `0` leaves the interface without a limit of its
own, as upstream. Peers spawned by a TCP server, Backbone, I2P or Weave
interface inherit it; Auto and local client peers do not, as upstream.

```ini
[interfaces]
  [[Public Backbone]]
    type = BackboneInterface
    listen_on = 0.0.0.0
    port = 4242
    hop_limiter = 8
```

Applications ask for the types they need with
`RnsNode::wants_destination_type` (upstream
`Reticulum.wants_destination_type`) and can drop one again with
`unwants_destination_type`. A shared instance client also registers
them with its shared instance over RPC, using the shared instance's RPC key
from `storage/transport_identity`, and withdraws them when it shuts down.
Like upstream's on Linux, the rns-rs RPC client reaches a shared instance on
the abstract socket `\0rns/<instance_name>/rpc`, and uses TCP on
`instance_control_port` only where that socket is not there. It therefore
works with a Python shared instance on its Linux default, which serves RPC
only on that socket, as well as with one set to `shared_instance_type = tcp`.
`rncp` and `rnx` clients, the `rnsh` initiator and remote management in
`rnstatus` and `rnpath` register their types, as the Python utilities do.
A node with `discover_interfaces` registers
`rnstransport.discovery.interface`, so `required_only` keeps discovery
announces (upstream `884f109b`).
Python clients from `825c2e19` on register theirs with an rns-rs shared
instance the same way. `RnsNode::required_announces_only` applies
`required_only` to a single client's own transport; it does nothing on a node
that is not a shared instance client.

Log lines about these types name a type by its full name when the node has
seen one for its hash: in `ignored_types` or `allowed_types`, from an
application asking for it, or in a `known_destination_types` file in the
configuration directory (next to `config`; upstream `c90a5d58`), read once at
startup with one full name per line and lines starting with `#` skipped.
Failing that, they use a flagged name (upstream `3f55e9eb`): one from a
`flagged_destination_types` file in the same format, or an `ignored_types`
entry. Otherwise they show the type's hash. At debug level the node logs each
`ignored_types` entry as blocked and, when `required_only = yes` comes before
`allowed_types` in the file, each `allowed_types` entry as allowed, as
upstream applies the options in file order.

The upstream manual describes these modes in the "Filtering & QoS" section of
its "Protecting Open Networks" page (since `29e5a997`). It states that some
1.6.x release will make `required_only` the default for non-transport
instances, so applications should register the types they need now; the
default here stays off until upstream makes that change.

## Backbone write stalls

A Backbone peer that stops reading is dropped once its queued data has not
drained for 12 seconds, as upstream (`DP_EC_DEAD_TIME`). `write_stall_timeout`,
an rns-rs extension, sets that time in seconds for a listener's peers or a
client:

```ini
  [[Public Backbone]]
    type = BackboneInterface
    listen_on = 0.0.0.0
    port = 4242
    write_stall_timeout = 30
```

A longer value keeps peers on slow or lossy links that drain in bursts; a
shorter one frees a dead peer's buffer sooner. Before 2026-11-17 a value above
12 had no effect, since the 12-second check dropped the peer first. Separately,
the kernel drops a peer that leaves sent data unacknowledged for 24 seconds
(`TCP_USER_TIMEOUT`, as upstream).

## Announce rate control

On a transport node, the announces received for one destination are only
rebroadcast at a target rate. An interface section sets its own controls with
the same keys as Python Reticulum:

```ini
  [[Public Gateway]]
    type = BackboneInterface
    enabled = yes
    listen_on = 0.0.0.0
    port = 4242
    announce_rate_target = 600
    announce_rate_grace = 3
    announce_rate_penalty = 120
    announce_cap = 5
```

| Key | Effect |
|-----|--------|
| `announce_rate_target` | Seconds between rebroadcasts of one destination's announces; whole seconds above 0 |
| `announce_rate_grace` | Rate violations allowed before the penalty applies; 0 or more |
| `announce_rate_penalty` | Seconds added to the target for a destination over its grace; 0 or more |
| `announce_cap` | Percent of the interface bitrate allocated to announces, above 0 and at most 100 (default 2) |

Out-of-range values are ignored and a value that is not a number is a
configuration error. When an interface sets a target, its grace and penalty
are 0 unless it sets them too. An interface without a target uses the
instance-wide `default_ar_target`, `default_ar_grace` and `default_ar_penalty`
from `[reticulum]` (a target of 3600 s and a grace of 5 unless set). Clients a
listener accepts use the listener's values. The same keys can be changed at
runtime per interface.

## Blackholes

A blackholed identity's announces are dropped, and the node refuses to
transport traffic for its destinations or keep links to them. Identities are
blackholed and lifted with `rnpath`, as upstream:

```text
rnpath -B <identity hash> [--duration <hours>] [--reason <text>]
rnpath -U <identity hash>
rnpath -b
```

Blackholing an identity that already is blackholed leaves the entry as it is.
A new entry also drops the paths to that identity's destinations, and paths
saved to such destinations are not restored at startup. Blackholing a
transport node's identity tears down the connections it synthesized a tunnel
over, and a connection whose tunnel synthesis comes from a blackholed
transport node is torn down at once (upstream `350b7e26`). The entries
made on this node persist in `storage/blackhole/local`, in upstream's
msgpack format (identity hash to `source`, `until` and `reason`), so the list
survives restarts and moves with the configuration directory between
implementations. Shared instance clients, including Python applications and
utilities, use upstream's `blackholed_identities`, `is_blackholed`,
`blackhole_identity` and `unblackhole_identity` calls; older rns-rs clients'
`blackholed`, `blackhole` and `unblackhole` calls are still served.

With `publish_blackhole = yes` the node publishes its list on the
`rnstransport.info.blackhole` destination, in upstream's format, for other
nodes to read with `rnpath -R <transport identity> -p` or subscribe to.

To subscribe, list the transport identities whose published lists this node
should apply:

```ini
[reticulum]
  blackhole_sources = 521c87a83afb8f29e4455e77930b973b, 9fd2e0d1d4e5a8f3b6c7d8e9f0a1b2c3
  # Minutes between fetches from each source; at least 2, default 60.
  blackhole_update_interval = 60
```

As upstream's blackhole updater does, a shared or standalone instance with
sources checks them every minute, starting 20 seconds after startup. For a
source whose list is due, it waits for a path to the source's
`rnstransport.info.blackhole` destination, links to it and requests `/list`.
Entries this node does not have yet are added with the source recorded,
paths to their identities are dropped, and the list is saved to
`storage/blackhole/<source identity hash>`. At startup the node loads the
saved lists of the sources still configured; the list of a source removed
from `blackhole_sources` is kept on disk but no longer applied.

## Ingress control

The upstream manual's "Protecting Open Networks" page (renamed from the
stamps page in `9d67be9a`) explains announce caps, per-destination announce
rates, held announces for new destinations, blackholes and fast-flap blocking
together. As it describes, announces held on an interface are dropped when
that interface goes away, so a client that floods new destinations and
disconnects gets none of them into the path table.

A `TCPServerInterface` accepts any number of concurrent clients, as upstream
does. Each connected client gets its own spawned interface and receive buffer,
so an operator of a public node may want to bound it with the rns-rs key
`max_connections` (a non-negative integer, where 0 means no limit; any other
value is logged and the interface is skipped). A client over the limit is
accepted and closed at once. A `BackboneInterface` listener is already
limited to 500 clients by default, as upstream (`client_limit`); see the
operator runbook.

```ini
  [[TCP Server]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 0.0.0.0
    listen_port = 4965
    max_connections = 500
```

Any interface section accepts the Python-compatible ingress-control keys.
This example sets custom thresholds and timings:

```ini
  [[TCP Server]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 0.0.0.0
    listen_port = 4965
    ingress_control = Yes
    ic_max_held_announces = 256
    ic_burst_hold = 60
    ic_burst_freq_new = 3.5
    ic_burst_freq = 12
    ic_pr_burst_freq_new = 3.5
    ic_pr_burst_freq = 12
    egress_control = No
    ec_pr_freq = 5
    ic_new_time = 7200
    ic_burst_penalty = 300
    ic_held_release_interval = 30
```

Defaults:

| Key | Default | Meaning |
|-----|---------|---------|
| `ic_burst_hold` | `15` s | How long a bursting interface is held |
| `ic_burst_penalty` | `15` s | Extra hold added per repeated burst |
| `ic_held_release_interval` | `5` s | Interval between releasing held announces |
| `ic_burst_freq_new` | `3` /s | Announce rate that marks a new interface as bursting |
| `ic_burst_freq` | `10` /s | Announce rate that marks an established interface as bursting |
| `ic_pr_burst_freq_new` | `3` /s | Path-request rate threshold for new interfaces |
| `ic_pr_burst_freq` | `8` /s | Path-request rate threshold for established interfaces |
| `ic_max_held_announces` | `64` | Unique announces held per interface while it bursts |
| `ic_new_time` | `7200` s | How long an interface counts as new |
| `ec_pr_freq` | `5` /s | Path-request rate that egress control allows |

The example's other values differ from these defaults on purpose. In the
`[reticulum]` section, `ic_max_held_announces = 0` keeps the default, as
upstream reads it; on an interface, `0` holds no announces.

While an interface bursts, an announce for a new destination is held if fewer
than `ic_max_held_announces` are held. Otherwise it is dropped, and an announce
for a destination already held replaces the held one. Both count as filtered
announces (`afrxc` in `rnstatus -A`). Outside a burst the limit drops nothing
(upstream `819076c3`), so on an interface with `ic_max_held_announces = 0`
announces are only dropped while it bursts. A held announce counts as a
received announce at once, and its bytes as filtered; when it is released
they count again, as received or filtered traffic (upstream `29dc449a`).

Ingress control is on by default for Auto, Backbone, TCP client/server, UDP,
and I2P interfaces, and off for the others (local, serial, KISS, RNode,
Pipe, and Weave). Dynamic interfaces spawned by a server inherit the full
ingress-control config of their parent.

## Linux socket marking

A node can apply one nonzero `SO_MARK` to every IP socket it owns, for routing
or firewall policy:

```ini
[reticulum]
  underlay_mark = 51820
```

The mark is set before outbound TCP connects and before UDP sends, and kept
across reconnects. It covers TCP client/server, UDP, Auto, Backbone, I2P SAM,
TCP-backed RNode, probe/STUN, and direct-UDP sockets created by `rns-net`.
Startup fails if the mark cannot be applied, so the process needs the Linux
capability for `SO_MARK` or equivalent privilege.

Only sockets owned by `rns-net` are marked. DNS resolver traffic, subprocesses
behind a `PipeInterface`, and external carriers such as an I2P router are not.
A full-tunnel application must add its own bypass rules for those, or refuse
the configuration. `rntun` does this; see the
[design document](rntun-design.md).

## Hooks

Hooks declared in a `[hooks]` section are loaded at startup from the path
given there:

```ini
[hooks]
  [[log_announce]]
    path = /opt/rns/hooks/log_announce.wasm
    type = wasm
    attach_point = AnnounceReceived
    priority = 5
    enabled = Yes
```

See [Hooks](hooks.md) for attach points, verdicts, and runtime management.

## `rns-server.json`

When the node runs under `rns-server`, a second file in the same directory
holds the product config: control-plane bind and auth, log retention,
statistics retention and database path, the hooks directory, and optional
overrides for the role binaries. It is edited through the API or UI and
described in the [operator runbook](rns-server-operator-runbook.md#files-and-paths).
