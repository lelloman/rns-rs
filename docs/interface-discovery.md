# Interface Discovery

## Discovery sources

By default a node with `discover_interfaces = yes` accepts interfaces
discovered from any network. `interface_discovery_sources` limits it to the
network identities listed, as upstream does:

```ini
[reticulum]
  discover_interfaces = yes
  interface_discovery_sources = 521c87a83afb8f29e4455e77930b973b
```

Discovery announces from other network identities are ignored. Interfaces
already stored from a network that is not a source are left out of the
discovered interface list (`rnstatus -d` and `-D`, and the
`discovered_interfaces` RPC call) and removed by the periodic discovery cleanup, so they are no longer
auto-connected.

Discovered interfaces are stored under `storage/discovery/interfaces`, one
file per interface, in upstream's format (same keys, ids as hex strings,
named by upstream's discovery hash), so either implementation can read the
other's records. Records written by releases before that format are read
too, and moved to upstream's file names when listed.

## What a discoverable interface announces

These per-interface keys work as upstream's:

```ini
[interfaces]
  [[Public Backbone]]
    type = BackboneInterface
    enabled = yes
    discoverable = yes
    reachable_on = node.example.com
    network_name = mynet
    passphrase = secret
    publish_ifac = yes
    discovery_encrypt = no
```

- On an instance with transport disabled, an interface is made discoverable
  only with `static_transport_identity = yes` in `[reticulum]`, so that the
  transport identity it announces is not an ephemeral one. Without it, the
  interface comes up without discovery (and keeps its configured mode) and
  the node logs upstream's warning, which says to add that option. Upstream
  requires it since `606a1691`; before, a discoverable interface turned the
  static transport identity on by itself.
- `publish_ifac = yes` puts the interface's IFAC network name and passphrase
  in its discovery announces, so nodes that discover it can join. Without it
  they are left out, as upstream does; before this, rns-rs announced them
  whenever the interface had IFAC configured.
- With a `network_identity` set in `[reticulum]`, discovery announces come
  from that identity, so nodes discovering the interface see which network
  it belongs to (its `network_id`), while the announce still names the
  node's own transport identity (`transport_id`, kept in
  `storage/transport_identity`). Without one, they come from the transport
  identity.
  A node with a `network_identity` that is not a shared instance client also
  announces the identity's `rnstransport.network` and
  `rnstransport.network.instance.<network identity hash>` destinations with
  its other management destinations, answers path requests for them and
  accepts links to them, on which requests go unanswered.
- `discovery_encrypt = yes` encrypts the announce to the `network_identity`
  set in `[reticulum]`, so only nodes holding that identity can read it. A
  node with a `network_identity` decrypts such announces from its network and
  ignores the ones it cannot decrypt. Without a `network_identity`, an
  interface with `discovery_encrypt` sends no announce and logs an error.
- An RNode announces its own `frequency`, `bandwidth`, `spreadingfactor` and
  `codingrate`. A KISS or Weave interface announces `discovery_frequency`,
  `discovery_bandwidth` and `discovery_modulation` instead.

Announces always carry the latitude, longitude and height fields, empty when
no location is configured: upstream discards discovery announces without
them.

## Auto-connecting discovered interfaces

Discovery only listens for and stores discovered interfaces. How they are
connected is chosen at startup with `[reticulum] autoconnect_policy`; it cannot
change while the node runs.

### `autoconnect_policy = upstream` (default)

Upstream's behaviour. Nothing is auto-connected unless
`autoconnect_discovered_interfaces` is set:

```ini
[reticulum]
  discover_interfaces = yes
  autoconnect_discovered_interfaces = 4

[interfaces]
  [[Bootstrap Hub]]
    type = TCPClientInterface
    enabled = yes
    target_host = hub.example.com
    target_port = 4242
    bootstrap_only = yes
```

- A discovered Backbone interface that qualifies is connected as it is heard,
  until `autoconnect_discovered_interfaces` auto-connected interfaces exist. At
  startup the stored discoveries are connected the same way, best first.
  Interfaces from the configuration file always connect and do not count
  against the limit.
- As upstream, the limit is capped at 12, with a warning, and a limit above
  6 logs a warning that it is excessive.
  `autoconnect_discovered_interfaces_disable_caps = yes` turns both off, but
  only when it comes before `autoconnect_discovered_interfaces` in the
  `[reticulum]` section, since upstream reads the options in file order.
- From the first auto-connect on, a monitor runs every 5 seconds. An
  auto-connected interface that has been down for 12 seconds is detached. When
  more than a quarter of the slots are free, one random available transport
  discovery is connected.
- `bootstrap_only` interfaces are torn down while as many auto-connected
  interfaces as the limit are online, and attached again when none is. They
  are reattached from the configuration file, so the node must run from one
  with interface management enabled.
- Upstream's address rules apply: only Backbone interfaces are auto-connected,
  never to `127.0.0.1`, `0.0.0.0`, Yggdrasil or onion addresses, nor to an
  endpoint a configured client or another auto-connected interface already
  reaches.

The `backbone_peer_pool_*` settings are ignored under this policy, with a
warning.

### How many to auto-connect

As upstream's manual advises, auto-connecting dozens of interfaces gives no
benefit and wastes the limited resources of transport node operators: a
deeper, more branched topology is much more efficient than a flat fan-out
where everyone connects to everyone. In almost all situations 2-3
auto-connected interfaces are enough:

- A device that connects directly to the distributed backbone, such as a
  phone, needs one or two, or a fixed node you like plus one auto-connect as
  a redundant backup.
- A transport node at home, serving the devices in it: 2 or 3.
- A fast boundary node in front of a large internal network with hundreds of
  active destinations, or a general-purpose transport node on the public
  internet: five to six.
- Up to 12 only in extreme cases, and only on a node prepared to process
  serious traffic. 12 is also the cap rns-rs applies, as upstream does, unless
  `autoconnect_discovered_interfaces_disable_caps` lifts it (see above).

### `autoconnect_policy = pool`

The rns-rs Backbone peer pool. `backbone_peer_pool_max_connected` caps active
outbound Backbone connections, configured and discovered together
(configured peers rank higher), and peers that keep failing are cooled down
for a while. With the pool on, discovered peers are pool candidates as soon
as `discover_interfaces` is on. `autoconnect_discovered_interfaces` and
`bootstrap_only` are ignored under this policy, with a warning.

### Mode, gravity and costs

Auto-connected interfaces use gateway mode when transport is enabled and full
mode otherwise. Two optional `[reticulum]` settings provide finer control:

```ini
[reticulum]
  default_gravity = 0
  autoconnect_interface_mode = boundary
  autoconnect_interface_gravity = -2
  autoconnect_announces_to_internal = yes
```

`default_gravity` supplies the gravity for any statically configured interface
without its own `gravity` option. `autoconnect_interface_mode` selects the mode
assigned to automatically connected discovered interfaces. It accepts the same
mode names and aliases as `interface_mode`. `autoconnect_interface_gravity`
sets their pathing affinity; positive values increase affinity and negative
values decrease it. `autoconnect_announces_to_internal = yes` allows announces
received through those interfaces to propagate to internal-mode interfaces,
even when their selected mode would normally block that direction. These
settings apply to auto-connected interfaces under either policy, not to
configured interfaces.

With `stamp_destinations` on, the default since Reticulum 1.6.1, a
discovery announce also carries the discovery destination's announce stamp,
as upstream's `InterfaceAnnouncer` announces through `Destination.announce`;
the first one waits for the stamper. Nodes that enforce stamps, the default
since 1.6.2, drop discovery announces without one. Receivers before 1.6.0 do
not remove the stamp from the app data, so they cannot read stamped discovery
announces, from rns-rs or from upstream.

Discovery announces carry the announce and path request stamp costs the
interface requires (its `destination_cost` and `pr_cost`, or the `[stamps]`
defaults), as upstream does since `9b464382`. A discovered interface is only
auto-connected when those costs are within this node's own `destination_value`
and `pr_value`, so that the node can produce stamps the remote accepts; an
interface that announces no costs requires none. Like upstream, auto-connect
requires Reticulum 1.6.1 or later for `RNS` announcers (1.5.7 before 1.6.2); rns-rs announcers are
trusted whatever their version.

## Advertised locations

Discoverable Backbone and TCP server interfaces can advertise a static
location with `latitude`, `longitude`, and `height`. Alternatively,
`location_cmd` can resolve a changing location immediately before every due
announce:

```ini
[interfaces]
  [[Mobile Backbone]]
    type = BackboneInterface
    enabled = yes
    interface_mode = internal
    listen_ip = 0.0.0.0
    listen_port = 4242
    discoverable = yes
    discovery_name = Mobile Backbone
    discovery_lxmf_address = 0123456789abcdef0123456789abcdef
    reachable_on = backbone.example.net
    location_cmd = ~/bin/reticulum-location
```

`discovery_stamp_value` sets the proof-of-work target for the stamp carried
by each discovery announce. It may be fractional, as upstream reads it with
`as_float` since `796ef2d4`, and so may `required_discovery_value` in
`[reticulum]`. The default is 16, matching upstream; higher values
make announces costlier to forge and costlier to generate. Each due announce
grinds a fresh stamp on a worker thread, so a high value costs CPU at every
announce interval. Received discovery announces must carry a stamp of at
least `required_discovery_value` (16 unless set) or they are ignored.

`discovery_lxmf_address` is an optional 32-character hexadecimal LXMF
destination hash for contacting the interface operator. Remote systems retain
and display it in detailed discovery information, making it possible to
coordinate interconnections and network coverage. Invalid or incorrectly sized
values are ignored.

On Unix, `location_cmd` must name an executable regular file. A leading `~/`
is expanded to the current home directory. The executable is started directly,
without a shell or arguments, inherits the node environment, and receives null
standard input and standard error. Windows does not support `location_cmd` and
suppresses the affected announce.

The command must exit successfully within five seconds and write no more than
4096 bytes of UTF-8 standard output. Its output is exactly one line containing
three comma-separated numbers:

```text
45.4642,9.1900,122.5
```

The fields are latitude (`-90..=90` degrees), longitude (`-180..=180`
degrees), and height above mean sea level (`-4000..=1000000` metres). All
three values must be finite. Command coordinates override static coordinates
for that announce only; they do not modify the configured values. A missing,
invalid, oversized, timed-out, or unsuccessful command suppresses that
announce without a static fallback. Resolution is retried at the normal
announce interval.

Backbone and TCP server discovery settings can also be changed at runtime.
The nullable keys are `backbone.<name>.location_cmd` and
`tcp_server.<name>.location_cmd`; setting either key to `null` clears the
command, and resetting it restores the startup value.
