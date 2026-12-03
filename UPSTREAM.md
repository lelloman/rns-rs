# Upstream Reticulum Tracking

This repository is a Rust implementation of the Python Reticulum project.

The current upstream reference baseline is:

- Project: Reticulum
- Normative repository: `rns://7649a50d84610232d1416b41d2896aff/reticulum/reticulum`
- GitHub release mirror: `https://github.com/markqvist/Reticulum`
- Checkout selection: `.local/reticulum-upstream.path` or `RETICULUM_UPSTREAM_DIR`
- Version: `1.6.2`
- Version metadata commit: `49772431bb792d4676331e7bba92f5e9ae8c81a8`
- Release tag: `1.6.2` (signed, tag object
  `68605d43dcab8fabec3ef3f59a3723beba520a09`)
- Normative commit: `88bbf939a8e2a3b61f2504d011cfd685c9de290c`
- Commit date: `2026-12-02 16:37:01 +0100`
- Subject: `Prepare release`

The normative baseline is the signed Reticulum 1.6.2 release `88bbf939`,
the tip of both `rgit/master` and the GitHub mirror, accepted on
2026-12-03 from the untagged `b572537e`. The range has four commits:

- A link's packet callbacks run on one thread, in arrival order, behind a
  2048-packet queue that drops the oldest (`b2c2f590`). rns-rs ports it
  as `Callbacks::link_packet_handler`: a link's `LinkPacketHandler` runs on
  the link's own thread behind the same queue, with drops counted in the
  link's `inbound_dropped`. Without a handler, packets still reach
  `on_link_data` on the driver thread.
- Tests, changelog and the regenerated manual (`b87d4c54`, `fb450ed1`,
  `88bbf939`).

Stamp enforcement from the previous range is unchanged, including rns-rs's
documented divergence: `[stamps] enforce_stamps = no` turns it off, which
upstream's config cannot. CI's live interop matrix now pins 1.6.2 beside
1.6.1.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.2-rgit-parity.md`](docs/upstream-parity/reticulum-1.6.2-rgit-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.2-rgit-audit.md`](docs/upstream-parity/reticulum-1.6.2-rgit-audit.md).

The previous baseline was the canonical `rgit/master` tip `b572537e`,
Reticulum 1.6.2 (untagged), accepted on 2026-12-02 from `c40791e5`. It was
not on the GitHub mirror, whose tip was still `f55c0c6e`. The range has
eight commits:

- Stamps are enforced by default (`e2b846b6`): announces and path requests
  without a sufficient stamp, and link requests below the destination's
  link cost, are dropped. Unlike upstream, whose config cannot turn this
  off, rns-rs's `[stamps] enforce_stamps = no` does (a deliberate
  divergence, see `docs/configuration.md`), as do the runtime keys
  `global.stamps_enforced` and `global.lr_stamps_enforced`. Link requests to destinations that
  announce no cost are stamped (`38e36d44`).
- Discovery stamps are ground against the non-expanded workblock
  (`077f2eb1`), and 20-round stamps from older announcers are still
  accepted until 1.6.3 (`bc848250`).
- Discovered interfaces are auto-connected from `RNS` 1.6.1 announcers and
  later (`5f8e3b3d`).
- Tests, version and changelog (`67212372`, `49772431`, `b572537e`).

Enforcement exposed that rns-rs sent discovery announces without the
destination stamp upstream adds since 1.6.1; they carry it now. CI's live
interop matrix kept only 1.6.1, the one pinned release that stamped by
default.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.2-parity.md`](docs/upstream-parity/reticulum-1.6.2-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.2-audit.md`](docs/upstream-parity/reticulum-1.6.2-audit.md).

The previous baseline was the canonical `rgit/master` tip `c40791e5`,
accepted on 2026-11-29 as a same-version Reticulum 1.6.1 advancement from
`20bd15cd`. It was not on the GitHub mirror, whose tip was still
`f55c0c6e`. The range has two commits:

- A destination does not emit two announces in the same second
  (`bd1024ff`): one that is not a path response, made in the second of the
  destination's latest announce, is retried 2.5 s later, and further ones
  are dropped while that retry waits. rns-rs applies the same rule to its
  node API, stamper, path responses, built-in and discovery announces and
  the ESP32 firmware.
- A resource is registered with its link and marked advertised before its
  advertisement is sent (`c40791e5`). rns-rs already does so.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-rgit-5-parity.md`](docs/upstream-parity/reticulum-1.6.1-rgit-5-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-rgit-5-audit.md`](docs/upstream-parity/reticulum-1.6.1-rgit-5-audit.md).

The previous baseline was the canonical `rgit/master` tip `20bd15cd`,
accepted on 2026-11-29 as a same-version Reticulum 1.6.1 advancement from
`606a1691`. It was not on the GitHub mirror, whose tip was still
`f55c0c6e`. The range has one commit:

- The Python Android KISS interface supports UV-K1 radios (USB vendor
  `0x36B7`, on the CDC-ACM driver with small USB buffers), goes offline and
  reconnects on a write error instead of raising, and cannot start two
  reconnect loops. rns-rs has no Android Python interfaces; its native KISS
  interface already goes offline on a write error and reconnects only from
  its reader.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-rgit-4-parity.md`](docs/upstream-parity/reticulum-1.6.1-rgit-4-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-rgit-4-audit.md`](docs/upstream-parity/reticulum-1.6.1-rgit-4-audit.md).

The previous baseline was the canonical `rgit/master` tip `606a1691`,
accepted on 2026-11-21 as a same-version Reticulum 1.6.1 advancement from
`f55c0c6e`. It was not on the GitHub mirror, whose tip was still
`f55c0c6e`. The range has one commit:

- An instance with transport disabled makes an interface configured
  `discoverable` discoverable only with `static_transport_identity = yes`;
  otherwise the interface is set up without discovery, keeping its
  configured mode, and a warning naming it says to add that option. A
  discoverable interface no longer turns on the static transport
  identity.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-rgit-3-parity.md`](docs/upstream-parity/reticulum-1.6.1-rgit-3-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-rgit-3-audit.md`](docs/upstream-parity/reticulum-1.6.1-rgit-3-audit.md).

The previous baseline was the GitHub `master` tip `f55c0c6e`, upstream's
security hot-patch of the 1.6.1 release, accepted on 2026-11-20 as a
same-version Reticulum 1.6.1 advancement from `cff4d03f`. It was an ancestor
of the canonical `rgit/master` tip, which had already moved to `606a1691`;
that commit was left for the next audit. The range has two commits:

- rngit's media conversion hands an encoder only input whose first 64 bytes
  carry a PNG, JPEG, GIF, TIFF, WebP or BMP signature, names that format to
  ImageMagick and GraphicsMagick (`png:-`, not `-`), and does not convert
  input over 32 MiB, closing ImageMagick's arbitrary file read through
  crafted media.
- The security notice for it.

Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-rgit-2-parity.md`](docs/upstream-parity/reticulum-1.6.1-rgit-2-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-rgit-2-audit.md`](docs/upstream-parity/reticulum-1.6.1-rgit-2-audit.md).

The previous baseline was the signed `1.6.1` release, the canonical
`rgit/master` tip `cff4d03f`, accepted on 2026-11-20 as a same-version
Reticulum 1.6.1 advancement from `884f109b`. The GitHub mirror agrees with
rgit. The range has 34 commits:

- An announce waiting for rebroadcast is not sent back on the interfaces a
  copy of it arrived on, unless they are shared media.
- Auto-connected discovered interfaces are capped at 12, with warnings
  above 6, unless `autoconnect_discovered_interfaces_disable_caps` comes
  first.
- Only AES-256-CBC links can be created or accepted.
- A split-mode client loads the instance's known destinations over RPC.
- `rnstatus -T` shows the remote transport status of tunnels, and
  `rnstatus -l -t` the traffic of relayed and own links.
- rngit takes `link_cost` and `stamp_value`.
- Instance-local paths survive culling and are not rediscovered through
  links; a local client's path response marks its path responsive and
  answers only the requester; a path replaced only because it was
  unresponsive is not rebroadcast.
- Interfaces carry a `lossless_medium` flag, unread.
- `rnpath` gains display and filter options, the path state marker and an
  analysis stub, now `Not yet implemented`; path tables carry `state`, and
  `link_distribution` is reported.
- Destination types can be named from `known_destination_types` and
  `flagged_destination_types` files.
- Listener backlogs are raised.

`unresponsive_path_recovery` (default `native`) keeps rns-rs's own path
updates, including its recovery of unresponsive paths, or decides every
path update as upstream with `upstream`, which also drops rns-rs's
filter of announce emission times more than a day in the future. The
announce cache is kept in upstream's `storage/cache/announces.db`; one in
rns-rs's former `cache/announces.db` is moved there at startup.
Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-rgit-parity.md`](docs/upstream-parity/reticulum-1.6.1-rgit-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-rgit-audit.md`](docs/upstream-parity/reticulum-1.6.1-rgit-audit.md).

The previous baseline was the canonical `rgit/master` tip `884f109b`, accepted
on 2026-11-16 as Reticulum 1.6.1 from `c850cdac`. Upstream bumped the version
without tagging it; the GitHub mirror agrees with rgit. The range has
seventeen commits:

- Held announces count as filtered traffic and again on release.
- Announces that cannot update a known path are prefiltered before holding
  and culled from the held queue.
- Tunnel synthesis happens before an interface is reported up, rejects
  repeated, established or wrongly sized syntheses, and carries a signed
  extension with the node's implementation, version, transport status and
  stamp costs, answered by a reverse synthesis; `rnstatus -T` shows the
  remote transport.
- Shared instance clients withdraw at exit within a bounded time.
- `[filter]` takes destination name hashes, and interfaces take a
  `hop_limiter`.
- Announces must leave room for transport insertion.
- Emitted announces and path requests are stamped by default.
- Interface discovery registers its destination type as wanted.

Reticulum before 1.6.1 ignores the extended tunnel synthesis, so it records no
tunnel from rns-rs clients. Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.1-parity.md`](docs/upstream-parity/reticulum-1.6.1-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.1-audit.md`](docs/upstream-parity/reticulum-1.6.1-audit.md).

The previous baseline was the canonical `rgit/master` tip `c850cdac`, accepted
on 2026-11-14 as a same-version Reticulum 1.6.0 advancement from `134dc677`.
The range has thirteen commits:

- The announce rate table is persisted across restarts.
- Traffic accounting moves into transport.
- Interfaces count filtered announces, with `rnstatus` support.
- Held announces count as received traffic, and the early drop once an
  interface's held announces are full is reverted.
- Tunnel and remote transport ids are reported, with `rnstatus -T`, and
  interfaces can be detached by tunnel id.
- Tunnel synthesis is restricted to TCP, Backbone and I2P connections, and is
  torn down on a bad signature or a blackholed transport node.
- Paths to blackholed identities are not restored at load.

rns-rs needed a prerequisite fix so that its dialing interfaces synthesize
tunnels at all. The GitHub mirror is at `3c4b271f`, behind the previous
baseline. Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.0-rgit-5-parity.md`](docs/upstream-parity/reticulum-1.6.0-rgit-5-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.0-rgit-5-audit.md`](docs/upstream-parity/reticulum-1.6.0-rgit-5-audit.md).

The previous baseline was the canonical `rgit/master` tip `134dc677`, accepted
on 2026-11-13 as a same-version Reticulum 1.6.0 advancement from `16621a78`.
The fifteen-commit range reworks the path pool and tunnel culling, drops
announces early once an interface's held announces are full, adds a
`blocked_ips` file and a `client_limit` for Backbone listeners, reports
`tunnel_id` and filtered traffic in interface stats with `rnstatus -F`, and
filters restored paths by destination type. The GitHub mirror is at
`3c4b271f`, contained in rgit. Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.0-rgit-4-parity.md`](docs/upstream-parity/reticulum-1.6.0-rgit-4-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.0-rgit-4-audit.md`](docs/upstream-parity/reticulum-1.6.0-rgit-4-audit.md).

The previous baseline was the canonical `rgit/master` tip `16621a78`, accepted
on 2026-11-11 as a same-version Reticulum 1.6.0 advancement from `c5d205ff`.
The four-commit range makes discovery receivers accept stamps against either
the unexpanded or the expanded workblock, ahead of announcers switching, adds
the `[stamps] max_workers` and `worker_niceness` options, and adds a
memory-hard workblock expansion that nothing uses yet, which is deferred until
upstream does. The GitHub mirror agrees with rgit. Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.0-rgit-3-parity.md`](docs/upstream-parity/reticulum-1.6.0-rgit-3-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.0-rgit-3-audit.md`](docs/upstream-parity/reticulum-1.6.0-rgit-3-audit.md).

The previous baseline was the canonical `rgit/master` tip `c5d205ff`, accepted
on 2026-11-09 as a same-version Reticulum 1.6.0 advancement from `5d38ce30`.
The 65-commit range contains upstream's 1.6.0 release: the annotated, signed
`1.6.0` tag is on `cb126089`, and the three commits after it change
documentation only, so the `RNS` tree `3448fb48deaf018bbe6e8a04795fa085bef2f2b9`
is the released one (root tree
`3fff894a0f6a2c273cc1b03c7c884ca17bb48684`). The GitHub mirror now agrees with
rgit, and CI runs live interop against the tagged release. The range brings
fractional stamp values with the `[stamps]` configuration and runtime keys,
per-interface stamp costs, link request cost signalling with the blackhole
destination's 5.25 cost, path rediscovery with stamped rediscovery requests,
destination type filtering in a new `[filter]` section that also takes
`hop_limiter`, resource `app_flag` signalling, storage and RPC fixes, and the
manual's "Protecting Open Networks" page. Stamp emission and enforcement stay
off by default, as upstream; upstream plans to enable them in 1.6.1 and 1.6.2.
The interface discovery options `publish_ifac`, `discovery_encrypt`,
`discovery_frequency` and `discovery_bandwidth` were implemented afterwards
(gap plan phase 2), and `bootstrap_only` with upstream's auto-connecting (gap
plan phase 3). Acceptance evidence is in
[`docs/upstream-parity/reticulum-1.6.0-rgit-2-parity.md`](docs/upstream-parity/reticulum-1.6.0-rgit-2-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.0-rgit-2-audit.md`](docs/upstream-parity/reticulum-1.6.0-rgit-2-audit.md).

The previous baseline was the canonical `rgit/master` tip `5d38ce30`, accepted
on 2026-10-28 as a same-version Reticulum 1.6.0 advancement from `9a01a20c`.
No signed 1.6.0 tag is published and upstream still marks the release pending,
so the version is asserted from `RNS/_version.py` at the target. The
twenty-commit range adds destination, path-request, and link-request stamps
with the link establishment cost carried in announces, stamped identity keys, a
transport hop limiter, slow-interface path linger with fast-first unused-pool
culling, and path-request stamp diagnostics. Natively every stamp emission flag
stays off and link request stamps are not enforced, matching the upstream
defaults; inbound stamps are validated, announced link costs are recorded, and
stamped link request keys are ground off the driver thread with the upstream
timeout. The asynchronous stamper queue was implemented in a follow-up after
promotion; per-destination link cost remains deferred behind its flag. The target `RNS` tree is
`8bd88056db225a1a6bd7b0e76a1b99f3e0c667df` and the root tree is
`dd5fb64d2e3778f7f20f70db461148885ee20082`. The GitHub mirror remains at
`e40191b3`, behind the canonical rgit tip, which is allowed. Acceptance
evidence is in
[`docs/upstream-parity/reticulum-1.6.0-rgit-parity.md`](docs/upstream-parity/reticulum-1.6.0-rgit-parity.md)
and the detailed audit is
[`docs/upstream-parity/reticulum-1.6.0-rgit-audit.md`](docs/upstream-parity/reticulum-1.6.0-rgit-audit.md).

The original 1.6.0 acceptance on 2026-10-25 covered the canonical `rgit/master`
tip `9a01a20c`, advanced from `ee82fa75`. That range added RNode phy-stat status
fields, path usage tracking and unused-pool culling, SQLite known-destination,
ratchet, and announce-cache stores with legacy import and file fallback,
expanded status metrics and `link_distribution`, `rnpath --usage`, native
discovery stamps, and a discovery hop-count gate. The Python GC and
`malloc_trim` commits are structurally covered or deferred; the native daemon
keeps jemalloc defaults. The target `RNS` tree is
`461df28e901e3dd8ed3877a375c28e11a9fd2a0e` and the root tree is
`5c1bcc90971538c5df028fd9a40dc2e3cd1a5d94`. The GitHub mirror remains at
`e40191b3`, behind the canonical rgit tip, which is allowed. That acceptance
is recorded in
[`docs/upstream-parity/reticulum-1.6.0-parity.md`](docs/upstream-parity/reticulum-1.6.0-parity.md)
and
[`docs/upstream-parity/reticulum-1.6.0-audit.md`](docs/upstream-parity/reticulum-1.6.0-audit.md).

The previous 1.5.7 baseline was the canonical `rgit/master` tip `ee82fa75`, accepted
on 2026-10-22 as a same-version Reticulum 1.5.7 advancement from `a29bfb51`. No
signed `1.5.7` tag is published; the version is asserted from `RNS/_version.py`
at the target. The advancement adds two Python-only commits: `ae67448e` fixes
rngit's `~/.config/rngit` configuration-directory selection, and `ee82fa75`
sets `reports_phy_stats` on the Python Android `RNodeInterface`. Both are
structurally covered: native `default_rngit_dir` already prefers
`~/.config/rngit`, and the native RNode reader records RSSI/SNR unconditionally
without a `reports_phy_stats` gate. The mappings add the
`default_rngit_dir_prefers_config_dir_over_legacy_path` and
`rnode_rx_metadata_reports_rssi_and_snr` regressions; no production Rust code
changed. The target `RNS` tree is
`45eccb7ec1009d9b24f3d17f42d5cf8848537cec` and the root tree is
`fde9c85ca4514cc3f1bd32280d19da870fad76a8`. The GitHub mirror remains at
`e40191b3`, behind the canonical rgit tip, which is allowed.

The original 1.5.7 acceptance on 2026-10-16 covered `a29bfb51` and advanced
five commits past the accepted 1.5.6 baseline: `f0875ac4` fixes a Python-only
Backbone egress-control TX stall-state deadlock, `cadee01f` updates the upstream
egress-control test, `2578750b` bumps `RNS/_version.py` from `1.5.6` to `1.5.7`,
`318b78b4` edits the upstream `Changelog.md`, and `a29bfb51` regenerates the
upstream `docs/manual/` output. At that commit the `RNS` tree was
`c8cde8d039e59ad1d60ec9ac28ac180b0ab5499c` and the root tree was
`24d4c393de9fd57b933836cea68891fd953ab060`. The only runtime change in that
earlier range is structurally covered: rns-rs builds a fresh Backbone writer,
with a fresh `TransmitBuffer` and `EgressController`, for every connection and
drops the stalled writer with its socket on teardown, so no egress drain or
stall state can survive a reconnect. The invariant is documented on
`BackboneClientWriter` and guarded by the
`fresh_egress_state_does_not_immediately_reescalate_after_teardown` regression.
The earlier 1.5.6 acceptance, which reviewed forty commits since the `1.5.5`
release baseline `3f95b472820ddfb27f736143fb0b4d0d3aa610f1` and landed the live
interface management, discovery auto-connect criteria, IFAC sanitization,
spawned announce-cap propagation, Backbone detach, `rnstatus` discovery filters,
and the 1.5.6 discovery fixes, remains recorded in its own parity document.

For the 2026-10-28 same-version advancement to `5d38ce30`, `cargo fmt --all
--check`, workspace `clippy --all-targets -D warnings`,
`bash scripts/lint-host.sh`, `cargo test --workspace --no-fail-fast` (2,961
passed), `cargo test --workspace --features rns-hooks` (3,020 passed),
`cargo test -p rns-net --features rns-hooks-native --lib` (1,192 passed),
`cargo test -p rns-ctl --features tls` (134 passed), the built-in hook E2E and
control API hook tests, the Python tool tests (19 passed), the `rns-ctl` web
smoke (4 passed), native-hook `rns-server`/`rns-ctl` release builds
(`0.6.1662-7e812d8` / `0.7.1662-7e812d8`), all five ARMv7 cross builds, the
packaged tarball, exact-target Python/Rust interop at `5d38ce30` (3/3
`python_interop` including the stamped link request case, 6/6
`utility_interop`), `cargo audit` for both lockfiles after trimming Wasmtime's
default features to drop the vulnerable zstd chain, the full Docker E2E matrix
(12 runs, 102 checks, 0 failures, rerun on the promoted tree `7e812d8`), and the impaired dual-VPS `--daily` smoke (55 checks, 0 failures, on `0.6.1662-7e812d8` at 2026-10-28T17:23Z) all passed.

For the 2026-10-25 1.6.0 promotion, `cargo test --workspace`,
`cargo test --workspace --features rns-hooks` (rns-net 1,167 passed),
`cargo test -p rns-ctl --features tls` (134 passed), `cargo fmt --all --check`,
`bash scripts/lint-host.sh`, the Python tool tests (19 passed), the `rns-ctl`
web smoke (4 passed), native-hook `rns-server`/`rns-ctl` release builds
(`0.6.1622-9174bd0` / `0.7.1622-9174bd0`), all five ARMv7 cross builds, the
packaged tarball, exact-target Python/Rust interop at `9a01a20` (2/2
`python_interop`, 6/6 `utility_interop`), the full Docker E2E matrix (12 runs,
102 checks, 0 failures), `cargo audit` for both lockfiles after updating
`ctutils` to 0.4.5, and the impaired dual-VPS `--daily` smoke all passed.
Physical hardware validation remains unclaimed.

For the 1.5.7 promotion on 2026-10-16, `cargo test --workspace` (2,833 passed),
`cargo test --workspace --features rns-hooks` (2,892 passed), `cargo test -p
rns-ctl --features tls` (133 passed), `cargo fmt --check`, `bash
scripts/lint-host.sh`, the Python tool tests (19 passed), the `rns-ctl` web
smoke (4 passed), native-hook `rns-server`/`rns-ctl` release builds
(`0.4.1567-3054d35` / `0.5.1567-3054d35`), all five ARMv7 cross builds,
exact-target Python/Rust interop at `a29bfb51` (2/2 `python_interop`, 6/6
`utility_interop`), the full Docker E2E matrix (11 runs, 102 checks, 0
failures), and the impaired dual-VPS `--daily` smoke all passed. Physical
hardware validation remains unclaimed.

For the 2026-10-22 rgit advancement, `cargo test --workspace` (2,888 passed),
`cargo fmt --all --check`, `bash scripts/lint-host.sh`, native-hook
`rns-server`/`rns-ctl` release builds (`0.6.1600-d06a2af` /
`0.7.1600-d06a2af`), and the impaired dual-VPS `--daily` smoke all passed.
Docker, cross-builds, and exact-target interop were not rerun because the native
runtime changed only by tests. Physical hardware validation remains unclaimed.

The complete `rns-net` library suite, the default workspace suite (2,545
passed), the `rns-hooks` feature suite (2,592 passed), formatting, host lint,
native and ARMv7 release/cross builds, the full Docker E2E matrix (11 runs, 102
checks, 0 failures), exact-target Python/Rust interop at `ddeb44b1` (1/1
`python_interop`, 6/6 `utility_interop`), and the impaired dual-VPS `--daily`
smoke all passed on 2026-09-30 for the 1.5.5 runtime baseline. For the 1.5.6
discovery fixes, `cargo test --workspace`, the `rns-hooks` feature suite (2,594
passed), `cargo fmt --check`, `bash scripts/lint-host.sh`, native-hook
`rns-server` and `rns-ctl` release builds, and the impaired dual-VPS `--daily`
smoke all passed on 2026-10-02. The 1.5.6 rgit documentation advancement
re-ran `cargo test --workspace`, the `rns-hooks` feature suite (2,594 passed),
`cargo fmt --check`, `bash scripts/lint-host.sh`, native-hook release builds,
and the impaired dual-VPS `--daily` smoke against the byte-identical runtime
tree; Docker, cross-build, and exact-target interop were not rerun. Historical
fixture provenance is unchanged. Physical hardware validation remains unclaimed.

The current disposition and acceptance record is in
[`docs/upstream-parity/reticulum-1.6.0-parity.md`](docs/upstream-parity/reticulum-1.6.0-parity.md),
with the detailed audit in
[`docs/upstream-parity/reticulum-1.6.0-audit.md`](docs/upstream-parity/reticulum-1.6.0-audit.md).
The 1.5.7 rgit acceptance remains in
[`docs/upstream-parity/reticulum-1.5.7-rgit-parity.md`](docs/upstream-parity/reticulum-1.5.7-rgit-parity.md),
and the original 1.5.7 release acceptance in
[`docs/upstream-parity/reticulum-1.5.7-parity.md`](docs/upstream-parity/reticulum-1.5.7-parity.md).
The earlier 1.5.6, 1.5.6 rgit, 1.5.5 release-tag, and 1.5.5 rgit acceptances
and all 1.5.4 records remain unchanged.

## Completed 1.5.0 rgit Development Porting Queue

The first 73 commits advanced the normative baseline through
`b3ef214e7257a1e5b674f8b1f002f05e78b090b8`. The first commit fixes
contradictory WiFi status lines in Python's `rnodeconf` utility and is
non-runtime here because this repository has no equivalent utility. The second
commit adds an optional operator LXMF destination hash to interface discovery,
suppresses unusable network-interface announcements without `reachable_on`,
and prevents autoconnection to onion, loopback, and unspecified endpoints.
Rust now validates and carries the 16-byte field through discovery wire data,
persistence, RPC, and `rnstatus`, with focused configuration, malformed-input,
wire-packing, persistence, RPC, CLI, and endpoint-safety regressions. The third
commit adds an upstream HMAC verification timing probe. Rust now routes token
tag verification through the HMAC implementation's constant-time verification
primitive, with every tag position and invalid length covered deterministically
instead of relying on noisy wall-clock thresholds. The following upstream
runtime commit makes that same `compare_digest` change and is directly covered
by the preceding Rust integration. The fifth commit repairs Python's fallback
lookup for packet RSSI, SNR, and quality metadata. Rust has no global fallback:
the inbound event owns RSSI/SNR and propagates them into the announced identity;
a focused regression now pins both values. The sixth commit prevents Python
link shutdown from skipping alternating resources when cancellation mutates
the iterated lists. Rust already cancels resources in place and cleans both
vectors afterward; a new bidirectional regression proves that every
simultaneous incoming and outgoing transfer is cancelled. The seventh commit
fixes Python's accidental RSSI guard around SNR propagation. Rust's RNode path
already records both metrics independently; that behavior is now isolated in a
testable helper with an explicit SNR-without-RSSI regression. The eighth commit
repairs Python's default-MTU lookup for a zero MTU signal. Rust now normalizes
zero signalling to the protocol MTU across link initiation, acceptance, and
proof confirmation; a full handshake regression covers both peers. The ninth
commit removes a discarded Python epoll batch. Rust already performs one wait
and processes its returned events, covered by the simultaneous two-client
Backbone multiplexing regression. The tenth commit prevents Python part slicing
from rebinding the full resource payload used on collision retries. Rust keeps
the original and generated parts in distinct bindings; a multipart regression
pins full-payload resource hashes and proofs. The eleventh commit prevents
Python pending-link cleanup from skipping entries while removing from the
iterated list. Rust already collects closed IDs before removal; a four-link
regression verifies every deregistration. The twelfth commit clears stale
Android BLE discovery state and is non-runtime here because this port has no
Android/Bluetooth RNode client. The thirteenth commit corrects a Python `rncp`
local-variable name in interrupt cleanup; Rust's statically checked, typed
transfer and link identifiers make that failure mode structurally absent. The
fourteenth commit applies custom retention limits to locally generated
destination ratchet history. Initially deferred, this path is now implemented
with local generation, count-based retention, persistent signed private rings,
ratcheted announcements/reconnect replay, and optional enforced decryption.
The 2026-10-03 follow-up is covered by `rns-crypto::ratchet` vectors pinned to this
1.5.6 baseline, `rns-net::local_ratchet` lifecycle/failure tests, a real shared-daemon
restart test, and live bidirectional Python tests including private-file exchange.
See [local destination ratchets](docs/local-ratchets.md) for the API,
storage contract, and bounded retention policy. Historical fixture provenance is
unchanged; new vectors live in `tests/fixtures/crypto/local_ratchet_1_5_6.json`.
The fifteenth commit prevents tunnel expiration from being rebound to a path
expiration during persistence. Rust uses distinct typed fields; the tunnel
round-trip regression now pins different expiry values through snapshot and
restore. The sixteenth commit changes only upstream's Speedtest example, for
which this repository has no equivalent utility, and is non-runtime here. The
seventeenth commit preserves Backbone read interest during outbound
backpressure. Rust already separates the read poll loop from its writer socket;
a new forced-`WouldBlock` full-duplex regression proves reads continue. The
eighteenth commit only parenthesizes the existing Python hangup bit test and is
non-runtime. The nineteenth commit prevents proof callbacks from running while
Python holds its receipt-list lock. Rust owns receipt state on the driver thread
and removes the tracked send before invoking `on_proof`; a focused regression
now proves that the callback can synchronously enqueue and dispatch another
outbound message. The twentieth commit adds only upstream TODO comments about
possible future receipt lock/list contention improvements and changes no
behavior. The twenty-first commit adds aggregate announce and path-request
burst counts to Backbone listeners. Rust now retains each dynamic interface's
parent listener and exposes the two counts from existing per-child
ingress-control state; mixed-parent and disconnect cleanup behavior is covered.
The twenty-second commit replaces FIFO inbound contention with bounded DATA,
ANNOUNCE, PATH REQUEST, and INGRESS-LIMITED queues. Rust now classifies frames
at the event boundary, drains them in upstream priority order without allowing
one class to consume another's capacity, retains control events as ordering
barriers, and reports queue height/pressure plus listener burst counts over the
existing RPC dictionary without changing public Rust status structs. The
twenty-third commit exposes those queue statistics in `rnstatus` and includes
Backbone child counts in active-burst descriptions. Rust supports both short
and long queue flags, displays the correct independent pressure for every
class, and aggregates the earliest active child timestamp for listener burst
duration. Focused tests deliberately use different class pressures to avoid
the upstream commit's announce/path copy-and-paste error. The twenty-fourth
commit documents the expanded `rnstatus` options; the native utility guide now
records the compatible flags, queue classes, filtering, and remote-management
requirements. The twenty-fifth commit changes upstream's Python package
assertion from 1.4.2 to 1.5.0. The baseline records that development version
without changing the independently versioned Rust crates. The twenty-sixth
commit changes only Python f-string quoting for older interpreter
compatibility. Rust already compiles the equivalent invalid-endpoint diagnostic
and retains its endpoint-safety regression. The twenty-seventh commit removes
obsolete Python queue code and routes the tagless path-request diagnostic to
the pathing log level. Rust has no obsolete queue block and now emits the
equivalent diagnostic through its dedicated pathing target. The twenty-eighth
commit lowers the default class capacities and makes data, announce,
path-request, and ingress-limited lengths independently configurable. Rust
accepts the four upstream keys, preserves its legacy scalar capacity setting
and public `NodeConfig`, and validates/enforces every class independently. Held
announces are released inside the single-owner engine and do not re-enter the
external announce queue. The twenty-ninth commit documents queue order,
defaults, configuration keys, and full-queue dropping. The native README now
records the same information while also noting Rust's control-event barriers.
The thirtieth commit corrects only Python's exception text for its inbound
worker. Rust has no per-packet exception boundary there and treats receiver
closure as a normal loop exit, so the mislabeled diagnostic is structurally
absent. The thirty-first commit adds only a TODO proposing future early
path-request filtering on non-transport nodes and changes no executable
behavior. The thirty-second commit corrects grammar only in upstream's
generated and source queue documentation; the native wording did not contain
the typo. The thirty-third commit corrects the path-request and ingress-limiter
queue labels in upstream documentation; both native labels were already
correct. The thirty-fourth commit moves successful authenticated link-path
rebalance diagnostics to the dedicated pathing log level; Rust now emits the
equivalent event on its pathing target. The thirty-fifth commit adds cumulative
per-class queue-drop counters to runtime statistics and displays nonzero counts
in `rnstatus`; Rust now tracks and exposes the same five fields. The
thirty-sixth commit adds path-request limiter cooldown hysteresis and preserves
ingress-limited classification across queued processing; Rust now retains both
invariants through its internal queue handoff. The thirty-seventh commit fixes
upstream's copied data-pressure keys in `rnstatus`; Rust already renders
announce and path-request pressure from their independent fields. The
thirty-eighth commit repairs a Python persistence-loop cache timestamp; Rust
maintains interface hashes incrementally and never performs the throttled scan.
The thirty-ninth commit fixes Python updating the wrong queued announce on a
newer duplicate; Rust already replaces the matched vector slot directly, now
covered with a trailing-entry regression. The fortieth commit stops upstream's
queue scan at the first duplicate; Rust's indexed lookup already has that
behavior, now covered even for pre-existing duplicate corruption. The
forty-first commit fixes membership testing against Python compound pending-PR
entries; Rust has no such transmit deque and keys tracking state directly by
destination hash. The forty-second commit refreshes Python Backbone aggregate
cache timestamps; Rust computes those child burst aggregates from live state
without caches. The forty-third commit fixes upstream's discovery-tag retention
slice to keep the newest entry; Rust's bounded FIFO already retains exactly the
configured capacity and now asserts the complete surviving set. The
forty-fourth commit ensures Python always releases its receive watchdog lock
after an exception. Rust has no receive watchdog lock: each malformed packet
returns an empty action set, and a recovery regression now proves that the same
link immediately accepts a subsequent valid packet. The forty-fifth commit
only adds the Python Link identity to that catch-all exception diagnostic;
Rust's typed receive error branches have no equivalent catch-all message. The
forty-sixth commit contains Python exceptions at the Transport inbound
boundary. Rust's typed parser rejects malformed frames without unwinding, and
the driver event-loop regression now proves a valid following frame is still
processed. The forty-seventh commit only renames Python's private inbound
implementation method; Rust's corresponding private driver boundary already
has an implementation-specific name and needs no rename. The forty-eighth
commit aligns Resource part matching with the requested window after the
completed height. Rust had the same off-by-one search and now starts at the
next part, covered at the inclusive tail of an out-of-order receive window. The
forty-ninth commit only corrects `EPOLL_IN` to `EPOLLIN` in a Python Backbone
warning; Rust has no equivalent diagnostic typo. The fiftieth commit reduces
Python's cached Backbone burst-stat throttle; Rust recomputes those aggregates
live and has no throttle to tune. The fifty-first commit lets Python's raw
channel writer use the full Link MDU. Rust already subtracts the channel and
stream headers exactly once from the Link MDU, now pinned by an exact-boundary
chunk test. The fifty-second commit applies the same correction to Python
`rnsh`; native `rnsh` already uses `Link MDU - channel envelope - stream header`
and now asserts the exact packed boundary. The fifty-third commit makes an
explicit false `link_mtu_discovery` setting effective. Native config now
supports both values without changing programmatic constructors and omits MTU
signalling when disabled. The fifty-fourth commit adds only Python API
documentation for the existing six-second per-hop timeout and first-hop
estimator; Rust already documents its corresponding constant and establishment
formula. The fifty-fifth commit only removes a Python `if True:` wrapper and
dedents its inbound body; Rust has no equivalent deprecated wrapper. The
fifty-sixth commit bases extra transported LRPROOF time on the outbound next-hop
interface. Rust now adds one MTU of outbound serialization time, covered with
different ingress and egress bitrates. The fifty-seventh commit guards the
calculation when bitrate is missing or zero; the native helper safely returns
no extra time for both cases, with explicit boundaries covered. The
fifty-eighth commit extends recursive discovery-path-request retention when a
slow interface is online. Rust now uses the slowest positive registered
bitrate to cover one MTU round trip plus the per-hop allowance, retains the
fixed 15-second floor, clamps implausibly low rates, and safely defaults when
no usable rate is known. Focused lifecycle tests pin the deadline and cleanup.
The fifty-ninth commit documents the optional LXMF operator address for
discoverable interfaces. The native interface-discovery guide now explains its
format, remote display, coordination purpose, and invalid-value behavior. The
sixtieth commit fixes Python's no-bitrate initialization for the new discovery
deadline. Rust's timeout helper already returns the fixed floor in this case,
and an end-to-end recursive-request regression now pins the recorded deadline.
The sixty-first commit closes Python's resource response file before moving it
on Windows. Native `rns-git` receives fully owned response bytes and never moves
an open transport temporary file; its fetch E2E materializes and validates the
resulting bundle. The sixty-second commit switches Python discovery tag
membership to sets. Rust already combines an indexed `BTreeSet` with exact FIFO
retention; its regression now proves duplicates do not refresh eviction order.
The sixty-third commit moves path-request ingress accounting after unique-tag
acceptance. Native accounting now follows the same boundary, so replayed tags
cannot inflate frequency or spuriously activate ingress limiting; a driver-level
regression first reproduced and then pinned the correction.
The sixty-fourth commit reduces path-request gate retention to 45 seconds,
temporarily lowers unique-tag retention to 8,192, and registers accepted
destinations as in-flight before subsequent processing. Rust now records that
private state in its single-owner engine, expires it at the exact boundary, and
refreshes it for locally generated requests; Python's lock snapshot and thread
exception containment have no native concurrency equivalent.
The sixty-fifth commit batches unique requests for a destination whose search
is already in flight. Rust now forwards only the first recursive search,
retains every distinct requesting interface behind the same destination, and
fans the matching path response back to all of them. Ingress-limited requests
remain excluded from batching, and the unique-tag retention limit is raised to
16,000 as upstream specifies. A retained gate timestamp does not suppress a
later request once the path is known; cached paths are answered immediately.
The sixty-sixth commit removes an `LOG_EXTREME` override from upstream's Python
link test so its fixture configuration controls logging. Native tests use
Rust's standard harness and contain no equivalent forced override; production
log-level parsing remains covered independently.
The sixty-seventh commit adds detailed byte counters and current rates for
announce and path-request traffic. Rust now accounts only accepted announces
and unique path requests, samples per-interface rates over one-second-or-longer
windows, aggregates dynamic children into Backbone listener rows, exposes the
fields through local and remote status responses, and renders independent RX/TX
flow shares plus detailed totals in `rnstatus`. Deterministic counter, sampling,
duplicate, listener, RPC, and CLI regressions cover the new behavior.
The sixty-eighth commit distinguishes all link-table entries from validated or
established active links in `rnstatus`. Rust preserves the existing total-count
query, adds an active-count query across transport forwarding entries and local
managed links, and labels the CLI output accurately. Pending, validated,
established, pluralization, zero-active, RPC, and driver-query cases are covered.
The sixty-ninth commit adds the calculated non-pathing data speed alongside its
percentage in detailed traffic totals. Native `rnstatus` now derives both from
the total minus announce and path-request current rates, clamps the result, and
covers directional values plus the detail-disabled case.
The seventieth commit tracks protocol, IFAC, and ordinary packet-filter
rejections per interface. Rust records malformed frames, IFAC mismatches and
unexpected flags, invalid announces, tagless path requests, duplicate/filter
hits, and pre-validation link traffic; prevents the latter from forwarding;
aggregates listener children; and exposes sortable `rnstatus` counters.
The seventy-first commit distinguishes a blackhole policy drop from an invalid
announce. Rust now derives the announced identity before emitting violation
accounting and suppresses both synchronous and asynchronous failure counts for
currently blackholed identities, with a tampered-announce regression.
The seventy-second commit moves a Python batching diagnostic inside the branch
that actually batches non-ingress-limited requests. Rust emits no equivalent
misleading diagnostic and already excludes ingress-limited requests from the
batch, so the change is structurally covered by the existing limiter regression.
The seventy-third commit adds aggregate announce and path-request frequencies
to status totals. Rust now sums the existing bounded per-interface frequency
estimators, exposes `arxf`, `atxf`, `prxf`, and `ptxf` through local and remote
status, and appends their human-readable values to detailed `rnstatus` totals.
The subsequent 69 commits through `d80245b6` add or refine protocol-violation
accounting, transport statistics, adaptive timeouts, inbound queueing,
interface MTU behavior, profiler reporting, link lookup/caching paths, queued
announces, and traffic-class handling. All 69 have final dispositions and
exactly one ordered local mapping: 30 are integrated, 24 are structurally
covered by native invariants, and 15 are non-runtime upstream changes.

The full inventory and evidence are maintained in
[`docs/upstream-parity/reticulum-1.5.0-rgit-audit.md`](docs/upstream-parity/reticulum-1.5.0-rgit-audit.md).

## Completed 1.4.2..1.4.2-rgit Porting Queue

The normative baseline advanced one commit from the signed `1.4.2` target
`b48b96e61676504e0a4e527b33b9a0b4495c6872` to rgit `master` commit
`4fc8e03d658ed87019b8ad6c7ce7827dc76f0e45`. The commit adds
`rnstatus -b/--blocked-ips` and conditionally lists addresses already exposed
through each interface's `blocked_ip_list` statistics field. Rust implements
the compatible statistics and CLI behavior in local commits `d91ac56` and
`f191fc3`. Focused regressions and exact-target Python/Rust interoperability
passed before promotion.

## Completed 1.4.1..1.4.2 Porting Queue

All six commits after the previous normative baseline
`b2188ce9a746a35b770b10bea1b7ccbe93b4e198` were audited through the signed
`1.4.2` tag target `b48b96e61676504e0a4e527b33b9a0b4495c6872`.
The driver already rejected sends to offline interfaces; a focused recursive
path-request regression now pins that invariant at the engine-to-writer
boundary. The applicable `rnsh` changes align initiator logging with the
upstream INFO default, add path/link/version/session and listener lifecycle
diagnostics, and reject remote re-identification after the permitted handshake
states. Version, changelog, cleanup-only and generated-documentation changes
were audited without changing independent Rust crate versions or vendoring
upstream artifacts.

Earlier baseline history includes Reticulum `1.2.5`, with release commit
`e8d161c0d50cc0416c98dcd1cee44807e7c52df1`. The upstream `1.2.4..1.2.5`
range was reviewed and the relevant path-request control, `rnstatus`, `rnpath`,
`rnid`, discovery, transport, and `rngit` changes were ported or explicitly
audited with the following local commits:

- `3bb19d7` Add path request control core
- `12a250d` Gate recursive path requests
- `a22d307` Add ingress control config defaults
- `0f5221c` Add rnstatus path request stats
- `37adc59` Validate rngit refs and SHAs
- `f9f106f` Harden rngit stats and work limits
- `8eea4e2` Reject slashed rngit release tags
- `93b97c2` Fix rngit rendering escapes
- `bba47af` Hide rngit git failure details from clients
- `1ca8cd6` Add rnid ASCII RSG output
- `e3211e5` Ignore initiator-closed remote links
- `d7cf58d` Show rnstatus per-peer rates
- `1c44a6f` Handle corrupt discovery persistence
- `9c01ad9` Sort pending announce retransmits
- `913aa49` Throttle recursive path requests
- `2a66180` Add rngit page git timeouts
- `2877408` Mark discovered transport entries as gateway

When integrating future upstream changes, compare this baseline against the new
Reticulum upstream commit, review protocol/runtime/utility changes, port or
explicitly defer each relevant item, run the interop and focused regression
tests, then update this file to the new baseline commit. Follow the documented
[audit-to-parity workflow and templates](docs/upstream-parity/README.md) so the
commit inventory, acceptance evidence, and unclaimed validation remain
consistent between promotions.

## Completed 1.4.0..1.4.1 Porting Queue

All 32 commits after the previous normative baseline
`122f17fad69a483503cc5c1d8d81046712d78c96` were audited through the signed
`1.4.1` tag target `b2188ce9a746a35b770b10bea1b7ccbe93b4e198`.
Applicable changes were integrated as isolated local commits with focused
regressions. The range adds boundary path-request searches, internal announce
controls, discovery auto-connect policy, signed interface gravity and status,
gravity-based path preference, authenticated link-path rebalancing, bounded
channel receive windows, request/response size limits, hardened I2P SAM failure
handling, separated rnsh initiator logs, and blackhole-aware discovery cleanup.

Python-only task ownership and Darwin interface construction fixes are
structurally inapplicable to the Rust architecture. Upstream test refactors,
version/changelog metadata and generated manuals were audited without vendoring
Python artifacts; native API and operator documentation covers the applicable
behavior. Rust crate versions remain independently versioned.

The commit-by-commit implementation rationale and test evidence is recorded in
[`docs/upstream-parity/reticulum-1.4.1-audit.md`](docs/upstream-parity/reticulum-1.4.1-audit.md).

## Completed 1.3.9..1.4.0 Porting Queue

The 28 commits after the previous normative baseline
`cf6010da591e9361e26672b6917081a153f1f2c3` were audited through the shared
rgit/GitHub tip `122f17fad69a483503cc5c1d8d81046712d78c96` on 2026-07-20.
The `1.4.0` tag points to `be36abd85715afd9dd7dccdda29d024d3d0f2353`;
the normative tip is the following generated release-artifact commit and has
the same runtime `RNS` tree as the tag.

Rust-applicable changes were ported with focused regression coverage. The range
adds one-way link keepalives, richer LRPROOF diagnostics, cached interface
hashes, invalid and valid discovery-stamp caches, Python-compatible low-priority
transport persistence, incremental known-destination cleanup, blocked Backbone
IP lists in interface statistics, and a default discovery work value of 16.
Existing ports for resource bounds, pathing logs, Backbone fast-flap protection,
bounded HDLC, and rnsh configuration separation were verified in-range. Python
exception-shape fixes, obsolete recombination cleanup, version metadata,
changelog text, and generated manual/release files do not require Rust runtime
ports. Rust crate versions remain independently versioned and were not bumped.

Key local commits for this range include:

- `ab0d8fa` Document Backbone fast-flap protection
- `e6729ba` Port upstream one-way link keepalive fix
- `9a58b89` Port upstream LRPROOF route diagnostics
- `29fcee3` Cache interface hashes for tunnel synthesis
- `a96b875` Cache invalid discovery stamps
- `4850e7f` Persist transport state at low priority
- `2a3bfb5` Clean known destinations at background priority
- `d91ac56` Expose blocked IP list in interface stats
- `efbd6ca` Cache valid discovery stamps
- `771762b` Raise default discovery stamp value to 16

The exact commit-by-commit disposition and acceptance record is in
[`docs/upstream-parity/reticulum-1.4.0-parity.md`](docs/upstream-parity/reticulum-1.4.0-parity.md).

## Completed 1.3.6..1.3.7 Porting Queue

The `/home/lelloman/Reticulum` checkout was advanced from rgit baseline
`c0bc19d9985759d3d5733c4810715a4a3bc7e67d` to rgit `master` commit
`4ba1750c0174a55b5eb37daf52f0db4ae6d6c601` on 2026-07-03. Upstream
`RNS/_version.py` reports `1.3.7` at this commit.

This range supersedes the `1.3.6` release after a local-instance transport
handling bug. Generated upstream manuals, upstream changelog text and Python
package version metadata were not vendored.

Upstream-to-local handling for this queue:

- `8768e163aeb7a8074f7863ec4ecfe0e961aad3a9`: changelog-only `1.3.6`
  release note, audited with no local code change.
- `eacff56fe297af90012929dd804305a00286806f`: local shared-instance link and
  proof hop handling cleanup, ported by threading local-hop rewrite context
  through link-table and reverse-proof routing.
- `4ba1750c0174a55b5eb37daf52f0db4ae6d6c601`: changelog-only `1.3.7`
  release note superseding `1.3.6`, audited with no local code change.

## Completed 1.3.6..rgit Porting Queue

The `/home/lelloman/Reticulum` checkout was advanced from upstream baseline
`48d17a86166b357a82b344311219486d805819b4` to rgit `master` commit
`c0bc19d9985759d3d5733c4810715a4a3bc7e67d` on 2026-06-28. Upstream
`RNS/_version.py` still reports `1.3.6` at this commit.

This range added the per-interface `announces_from_internal` option, refined
announce propagation for local, roaming and internal sources, switched
non-transport nodes to an ephemeral transport-facing identity by default, and
added the `local_hops_delta` option for masking locally originated zero-hop
traffic on external interfaces. Generated upstream manuals, images and README
wording changes were not vendored; local protocol notes were updated instead.

Upstream-to-local handling for this queue:

- `5355a9bb20c20bbd890c2c22ceaa1fcf32dbd6d6`: README-only specification
  note, audited by `3cc6c83` (`Audit upstream README specification note`).
- `d1813e1f`: `announces_from_internal`, ported by `29daab8` (`Port
  announces_from_internal option`).
- `276b7bb9`: generated/docs note for internal announce propagation, covered
  locally by `490e12e` (`Document internal announce propagation option`).
- `98817e3f`: announce propagation matrix and ephemeral transport identity,
  ported by `5b02bce` (`Port announce matrix and ephemeral transport identity`).
- `176092ebf961a365600fa90b0ea4d75dbd0073a5`: Python formatting-only
  interface cleanup, audited by `9be3f4d` (`Audit upstream interface cleanup`).
- `156ce9cd34420dd06985746bb530c8fff006316e`: README-only rephrase, audited
  by `e45d940` (`Audit upstream README rephrase`).
- `0a6f76e41b81705391c2efc7a7ae1a411393f7d3`: generated announce-matrix
  docs/images, audited by `f78213e` (`Audit upstream announce matrix docs`).
- `c99ec922aa6df4187c80cc9f111d11502d4c432d`: Python formatting-only
  transport cleanup, audited by `d8515ae` (`Audit upstream transport cleanup`).
- `c0bc19d9985759d3d5733c4810715a4a3bc7e67d`: `local_hops_delta` and
  related shared-instance forwarding behavior, ported by `71b05c2` (`Port local
  hops delta option`).

## Completed 1.3.5..1.3.6 Porting Queue

The `/home/lelloman/Reticulum` checkout was advanced from rgit baseline
`50c0a354c959fc24d0910db660972d7b6179a167` to
`48d17a86166b357a82b344311219486d805819b4` on 2026-06-22. The local
`rgit/master` tracking ref reported this commit, while the local GitHub
`origin/master` tracking ref reported
`422dc05549bf28f45e9b9c5172336a1ba4df0ec0`. No local `1.3.6` tag was
fetched, but upstream `RNS/_version.py` reports `1.3.6` at this commit.

This range added the per-interface `recursive_prs` option and the `internal`
interface mode. The Rust-applicable behavior was ported with broader local
coverage for recursive path request gating, internal-mode recursive path
discovery, announce propagation from and to internal interfaces, config parsing,
runtime config mutation and status display. Generated upstream manuals, image
artifacts, upstream changelog text and Python package version metadata were not
vendored. The concise local protocol documentation was updated instead.

Key local commits for this range include:

- `2205588` Add recursive path request interface option
- `2643f30` Add internal interface mode

## Completed 1.3.4..1.3.5 Porting Queue

The `/home/lelloman/Reticulum` checkout was advanced from rgit to upstream
`50c0a354c959fc24d0910db660972d7b6179a167` on 2026-06-01. The local
`rgit/master` tracking ref reported this commit, while the local GitHub
`origin/master` tracking ref still reported
`41790ca707723a96b0fd3fdacca5d99069f25ba3`.
No local `1.3.5` tag was fetched, but upstream `RNS/_version.py` reports
`1.3.5` at this commit.

This range contains the AutoInterface UDP listener replacement fix for fast
roaming between physical interfaces or WiFi APs, the Python version bump, and
release/generated-documentation cleanup. The Rust-applicable behavior was
ported as a dynamic AutoInterface supervisor: rns-rs now rescans link-local
interfaces, starts and stops per-interface workers, retries pending worker
bind/start failures, scopes peers and UDP writer targets by worker interface,
and emits `InterfaceDown` for peers owned by removed workers. Generated upstream
manuals, changelog text, Python package version metadata, and release artifacts
were not vendored.

Key local commits for this range include:

- `9e51447` test auto interface worker reconciliation
- `29cf11c` add polling auto interface supervisor
- `617904c` retry pending auto interface workers
- `64ada51` scope auto interface peers by worker

## Completed 1.3.3..1.3.4 Porting Queue

The `/home/lelloman/Reticulum` checkout was inspected at upstream
`20b1bfd01e4985d25b5b11fe605260195cd4bf05` on 2026-05-30. GitHub and rgit
reported the same `master` commit. rgit advertised tag `1.3.4` at tag object
`be936e7c6cd16652c3e026e2d29de8574abf97ef`; GitHub did not advertise that
tag during the check. Upstream `RNS/_version.py` reports `1.3.4` at this
commit.

This range covered shared-instance RPC MessagePack serialization, stale
known-destination ratchet cleanup, duplicate inbound announce path selection,
path-state cleanup for newly discovered destinations, shared-instance TCP
configuration conflict handling, and release/documentation/packaging churn.
Rust-applicable behavior was ported or confirmed covered; generated upstream
manuals, upstream changelog text, Python package version metadata, and
Python-only packaging/configuration details were not vendored.

Key local commits for this range include:

- `7a9f4b3` Use msgpack for shared instance RPC
- `20080dc` Clean stale destination ratchets
- `dcdddaa` Cover duplicate announce path selection

The detailed per-commit audit is recorded in the untracked working document
`docs/reticulum-upstream-1.3.4-analysis-2026-05-30.md`.


## Completed 1.3.0..1.3.3 Porting Queue

The `/home/lelloman/Reticulum` checkout was inspected at upstream
`20b1bfd01e4985d25b5b11fe605260195cd4bf05` on 2026-05-29. Upstream
`RNS/_version.py` reports `1.3.3`; no local `1.3.3` tag was fetched, and
`git describe` reports `1.3.3-11-g20b1bfd0`. This baseline therefore tracks the
exact upstream commit rather than a release tag.

This range covered `rngit` release-list formatting, release manifest commit
hashes, commit/tag signing and validation, commit-page signature status,
offline release verification shorthand, blackholed identity link teardown,
optional timestamp-free daemon logging, Windows-safe known-destination
replacement, and shared-instance RPC msgpack serialization. Rust-applicable
behavior was ported or confirmed already covered; generated upstream manuals,
Python version metadata, changelog text, and Python-only changes were not
vendored.

Key local commits for this range include:

- `74e4a2c` Show first release preview line
- `1921c60` Close links from blackholed identities
- `633f902` Record release manifest commit hash
- `25734c4` Add rngit commit signature helper
- `f4c4ad5` Validate rngit tag signatures
- `fb5d063` Show rngit commit signature status
- `fd97178` Allow disabling rnsd log timestamps
- `e2e2e18` Add release verify shorthand
- `be47d43` Replace known destinations safely on Windows
- `109c2ca` Use msgpack for shared instance RPC

No Cargo crate versions were bumped for upstream Python `RNS/_version.py`
release markers. The detailed per-commit audit is recorded in the untracked
working document `docs/reticulum-upstream-gap-2026-05-29.md`.


## Completed 1.2.9..1.3.0 Porting Queue

The `/home/lelloman/Reticulum` checkout was inspected at upstream
`aaadff547ddc544075c59482b3e0a21f31fed85d` on 2026-05-21. Upstream
`RNS/_version.py` reports `1.3.0` at this commit, but no local `1.3.0` tag was
fetched; `git describe` reports `1.2.9-27-gaaadff54`. This baseline therefore
tracks the exact upstream commit rather than a release tag.

This range covered known-destination iteration safety, channel send failure
semantics, `rnsh` timeout defaults, and a focused set of `rngit` fixes around
release artifact selection, operation-specific timeouts, work-document
not-found behavior, commit rendering, stats breadcrumbs, first-run config
startup, and documentation. Rust-applicable behavior was ported or confirmed
already covered; generated upstream manuals and upstream changelog text were
not vendored.

Key local commits for this range include:

- `33424cb` Cancel failed channel sends
- `0d10f11` Escape dash-leading commit messages
- `4231afe` Add stats page breadcrumb label
- `421b99d` Use operation-specific rngit timeouts
- `e01fa49` Document blackhole API semantics
- `56cf16f` Return not found for missing work docs
- `611a390` Cover missing release artifacts
- `937a781` Support wildcard release artifact fetches
- `96e27fa` Continue rngit after default config creation

No Cargo crate versions were bumped for upstream Python `RNS/_version.py`
release markers. The detailed per-commit audit is recorded in the untracked
working document `docs/reticulum-upstream-commit-analysis-2026-05-21.md`.

## Completed 1.2.7..1.2.9 Porting Queue

The `/home/lelloman/Reticulum` checkout was inspected at upstream
`6c989eb38ea731c7381668969c1cfdaf2b08ce67` on 2026-05-20. The RNS 1.2.8
boundary is integrated through upstream `9885a70a` (`Prepare release`), and the
RNS 1.2.9 queue is integrated through upstream `6c989eb3` (`Prepare release`).

This range was dominated by `rngit` release-manifest, repository-management, and
page-node behavior. Rust-applicable changes were ported or audited individually,
including identity/destination aliases, remote permission management, raw Micron
markdown blocks, `rnid` RSM metadata and manifest validation, signed release
manifest generation, verified release fetch, local/offline manifest workflows,
blocked identities, push-stat ignores, fork/mirror HEAD tracking, commit-link ref
preservation, atomic known-destination persistence, work-document signature
docs, and stats chart rendering for small positive values.

No Cargo crate versions were bumped for upstream Python `RNS/_version.py`
release markers. Generated upstream manual HTML/PDF/EPUB artifacts and upstream
`Changelog.md` release text were not vendored; local source docs were updated
where they describe implemented Rust behavior.

Key local commits for this range include:

- `017e630` Add rngit destination aliases
- `66d1ae5` Add rngit remote perms management
- `b1aef04` Render raw Micron markdown blocks
- `9fd8804` Add rnid file message signing
- `5ddb1da` Embed rnid signature metadata
- `d183456` Show rngit upstream sync time
- `873a379` Normalize rngit page paths
- `4391a21` Add rngit blocked identities
- `ca6cfe4` Generate signed rngit releases
- `c81c397` Fetch verified rngit releases
- `f365f61` Upload rngit release signatures
- `c3efe21` Clear rngit request progress
- `18f7ef5` Save fetched rngit manifests
- `38618f7` Track rngit mirror HEAD
- `39632d5` Validate release RSM structure in rnid
- `4cf42c4` Support local rngit release manifests
- `9e8dece` Preserve rngit page commit refs
- `192ceaa` Atomically save known destinations
- `e81ff98` Verify rngit release manifests offline
- `63be631` Document rngit work signatures
- `d2caef8` Render small rngit stats values

## Completed 1.2.5..1.2.7 Porting Queue

The `/home/lelloman/Reticulum` checkout was advanced to upstream
`b1f522277c99b076ea4b43e9048aec8962e0e4a2` on 2026-05-17.

The RNS 1.2.6 boundary is integrated through upstream `95502e2c` (`Prepare
release`). The 1.2.7 queue is integrated through upstream `b1f52227`
(`Prepare release`).

- [x] `0ebec014` Improved release page
  - Ported the remaining Rust-applicable rendering change: empty release
    artifact lists now use Micron emphasis.
  - Confirmed artifact ordering was already covered by `release::artifacts()`
    sorting by filename; added a page regression test to lock that behavior.
- [x] `e004e759` Added lock to interface discovery
  - Ported to `DiscoveredInterfaceStorage` with a process-wide storage mutex
    around discovery cache file reads, writes, removes, cleanup, and
    `store_received()` load-modify-store updates.
  - Added a concurrent `store_received()` regression to verify `heard_count`
    increments are not lost under simultaneous receives for the same discovery
    hash.
- [x] `32389002` Better remote monitor loop
  - Implemented upstream-compatible remote management client support for
    `rnstatus -R`, `rns-ctl status -R`, `rnpath -R`, and `rns-ctl path -R`.
    Remote status monitor mode reuses the active management link between
    refreshes.
  - Ported monitor-loop pacing: successful monitor iterations and monitor retry
    sleeps now subtract elapsed query/render time and keep the upstream 200 ms
    minimum sleep.
  - Added focused monitor sleep duration tests for both `rnstatus` and
    `rns-ctl status`.
- [x] `855ef7bf` Base256 encoding
  - Extended Rust base256 support from display-only helpers to byte
    encode/decode helpers in `rns-core`.
  - Ported `rnid` base256 RSG output/validation support, including
    character-aware ASCII wrapping so multi-byte base256 glyphs are not split.
  - Added focused base256 display, RSG unit, and CLI output-format tests.
- [x] `7d5fb6a1` Cleanup
  - Audited as not applicable to Rust behavior. The upstream commit only
    compacts Python helper formatting in `RNS/__init__.py` and refreshes
    generated manual artifacts.
- [x] `d0ceeacb` Allow setting title on workdoc edit
  - Audited as already implemented in Rust: `rngit work edit` accepts
    `--title`, includes it in the work edit request, and the server applies it.
  - Added a focused `work_cli` regression to lock the edit request payload for
    simultaneous title and content edits.
- [x] `bd0e1ad0` Better workdoc page handling
  - Ported work document page lookup semantics: missing `scope` now behaves as
    `all`, resolving an active document first and then a completed document.
  - Added page regression coverage for viewing a completed work document without
    an explicit scope.
- [x] `93ead774` Added workdoc downloads
  - Added the Nomad Network `/file/workdoc` resource endpoint and linked work
    document pages to it.
  - Reused the active/completed scope fallback logic for page rendering and
    downloads, including completed-document lookup when no scope is supplied.
  - Added focused page coverage for download links and work document resource
    responses. Rust resource metadata currently carries status only, so the
    upstream Python filename hint is not represented yet.
- [x] `018df10a` Fixed rngit remote helper startup hang on first config
  - Audited as already implemented in Rust. `git-remote-rns` loads or creates
    `client_config` before initializing the file logger and before constructing
    the Reticulum node, then exits with the first-run edit-config message.
- [x] `eeefb60c` Added signature validation of multiple file path inputs
  - Ported `rnid -V/--validate` to validate the first flag value plus any
    trailing positional paths, matching shell-expanded multi-file usage.
  - Added a CLI regression covering successful validation of two `.rsg` files
    in one invocation.
- [x] `5c5668a4` Added signature creation for multiple file path inputs
  - Ported `rnid -s/--sign` to sign the first flag value plus any trailing
    positional paths in one invocation.
  - Added a CLI regression covering two generated `.rsg` files and validating
    them in one batch.
- [x] `54c36f51` Added file encryption for multiple file path inputs
  - Ported `rnid -e/--encrypt` to encrypt the first flag value plus any
    trailing positional paths in one invocation.
  - Added a CLI regression covering two generated `.rfe` files and decrypting
    both outputs back to their original plaintext.
- [x] `eb5d46b2` Added file decryption for multiple file path inputs
  - Ported `rnid -d/--decrypt` to decrypt the first flag value plus any
    trailing positional paths in one invocation.
  - Added a CLI regression covering batch decryption back to the default output
    filenames after the plaintext originals are removed.
- [x] `9179b914` Added embedded message signing, validation and viewing to rnid
  - Added `rnid -S/--sign-message` for embedded signed `.rsm` messages, with
    binary output via `-w` and ASCII armored output through the existing RSG
    format flags.
  - Extended validation so `rnid -V` detects `.rsm` files, verifies the
    embedded message against the signed envelope, and prints the signed text.
  - Added CLI coverage for creating, validating, and displaying an embedded
    signed message. Editor-backed message entry is supported through `$EDITOR`
    for `-S` without an inline message.
- [x] `64ebdd0e` Cleanup
  - Audited as not applicable. The upstream change only removes a stale Python
    progress-reporting comment in the `rngit` remote helper.
- [x] `c86b9c97` Fixed missing none check in interface discovery sanitizer
  - Audited Rust parsing as already defensive: non-string and missing discovery
    names are treated as empty before sanitization and fall back to the
    interface type label.
  - Added a focused discovery parser regression for a Nil discovery name.
- [x] `35c7a89b` Fixed typo
  - Audited as not applicable. The upstream typo was in Python thanks-counter
    error logging that referenced undefined group/repo variables; Rust thanks
    handling does not have that logging path.
- [x] `4c93f6c7` Added local URL resolution to repo frontpage markdown readme renderer
  - Audited README local link resolution as already implemented and covered by
    the Rust repository page test.
  - Ported the same commit's empty stats wording change to "No development
    activity..." and updated the focused stats assertion.
- [x] `a049ec8b` Updated changelog
  - Audited as documentation-only. The upstream Reticulum changelog entry is
    represented here by this porting queue and the detailed analysis document,
    not mirrored into a Rust crate changelog.
- [x] `c186a1f6` Updated version
  - Audited as release metadata only. Rust crate versions are maintained
    independently from Python `RNS/_version.py`; no Cargo version bump was
    applied for this upstream release marker.
- [x] `d731b439` Repo page rendering
  - Audited as already covered by Rust rendering. Repository README content is
    appended once and normalized to a single trailing newline, so the upstream
    Python spacing cleanup has no Rust delta.
- [x] `1d7ddc3f` Implemented rngit work document signing
  - Added client-side signing for `rngit work create` and content-changing
    `rngit work edit` requests.
  - Added server-side validation for provided work document signatures against
    the identified link public key, and stored that public key with the document
    for later validation.
  - Exposed work document `signature` and `identity` metadata in view
    responses, plus signature status in CLI and Nomad Network page rendering.
  - Kept unsigned work documents accepted for compatibility with existing Rust
    clients and persisted data; invalid provided signatures are rejected.
- [x] `3dd4145e` Updated changelog
  - Audited as documentation-only. The upstream changelog refinement is covered
    by the explicit workdoc signing tracker entry above.
- [x] `95502e2c` Prepare release
  - Audited as generated upstream manual and release artifact updates for RNS
    1.2.6. No Rust runtime, protocol, CLI, or crate documentation source files
    map directly to this generated artifact commit.
- [x] `e49f3132` Redirect blob to tree page if target is a tree
  - Added object-type detection before blob rendering so directory paths
    requested through `/page/blob.mu` are served by the existing tree page
    renderer.
  - Added a regression covering a blob-page request for `src` that renders the
    directory listing instead of raw tree output.
- [x] `ff86a1d7` Updated readme
  - Audited as upstream hosted `README.mu` content only. rns-rs renders
    repository-provided README files but does not vendor Reticulum's
    self-hosted README.mu, so there is no Rust code or local documentation delta.
- [x] `eee93546` Updated readme
  - Audited as another upstream hosted `README.mu` link/content update for the
    Reticulum repository page. No rns-rs renderer, CLI, protocol, or vendored
    documentation change is required.
- [x] `cb3ef690` Updated readme
  - Audited as upstream hosted `README.mu` wording and self-hosted manual link
    conversion. rns-rs has no vendored copy of this page, and existing README
    rendering already consumes repository content at runtime.
- [x] `358f9c3b` Updated readme
  - Audited as upstream hosted `README.mu` formatting, dependency wording, and
    internal link updates. No local port is required because rns-rs does not
    ship Reticulum's repository README.mu content.
- [x] `ea27a8b8` Updated readme
  - Audited as a single upstream hosted `README.mu` link correction for
    `HKDF.py`. No local Rust or documentation source is affected.
- [x] `6333fb39` Updated readme
  - Audited as upstream hosted `README.mu` source/thanks link polish. This does
    not map to rns-rs because the changed page content is repository data, not
    local renderer behavior.
- [x] `42b56619` Updated readme
  - Ported the markdown-to-Micron link rendering change: Markdown links now
    render bold and underlined by default, matching upstream's updated
    `README.mu` presentation.
  - Added a reusable link-style helper with optional Micron color wrapping so
    callers can disable bold/underline or apply 3/6-digit color codes as in the
    upstream converter.
  - Updated Markdown, table-width, blob, and repository README rendering tests
    for the new link output and added direct coverage for the configurable link
    style.
- [x] `6ecc8933` Updated readme
  - Audited upstream hosted `README.mu` content changes as not locally vendored.
  - Confirmed the renderer-side newline change for non-Markdown README content
    is already covered by Rust's README output normalization, and added a
    regression for a `README.mu` without a trailing newline.
- [x] `c5add012` Updated readme
  - Audited as upstream hosted `README.mu` whitespace and content shaping only.
    rns-rs does not vendor that README content, so no local code or
    documentation change is required.
- [x] `256a4d0b` Cleanup
  - Ported the non-Markdown README rendering cleanup: repository README content
    is now trimmed at the end before appending the renderer newline.
  - Added regression coverage for README.mu content without a trailing newline
    and with excessive trailing blank lines.
- [x] `d69491eb` Updated readme
  - Audited as upstream hosted `README.mu` line-wrapping/content polish only.
    No rns-rs renderer, protocol, CLI, or vendored documentation change is
    required.
- [x] `e8b236c7` Updated readme
  - Audited as a follow-up upstream hosted `README.mu` wrapping adjustment for
    application examples. No local port is required.
- [x] `102eccb7` Updated readme
  - Audited as a single upstream hosted `README.mu` line-wrap correction. No
    local code or documentation source is affected.
- [x] `bdc79b90` Updated readme
  - Audited as upstream hosted `README.mu` application-example wrapping polish.
    No local port is required.
- [x] `c15f566c` Updated readme
  - Audited as upstream hosted `README.mu` support/testnet Micron formatting.
    rns-rs passes repository README.mu content through at runtime and does not
    vendor this page.
- [x] `bdac57ec` Readme formatting
  - Audited as upstream hosted `README.mu` emphasis and wording formatting
    only. No local port is required because the formatted page content is not
    vendored in rns-rs.
- [x] `d881c111` Added latest release management to rngit
  - Added persisted latest-release marker support under the release sidecar and
    made `latest` resolution prefer the configured marker before falling back
    to the newest published release.
  - Added the release management `latest` operation on the server and CLI
    (`rngit release --yes <remote> latest <tag>`), with release-permission
    enforcement and safe tag validation.
  - Updated release list responses to the upstream map shape containing
    `releases` and `latest`, while keeping the CLI compatible with legacy array
    responses.
  - Marked configured latest releases on Nomad Network release listings and
    covered explicit latest selection for pages, downloads, protocol listing,
    invalid tags, CLI parsing, and CLI request generation.
- [x] `1a7607cb` Improved shared instance RPC error handling
  - Audited as Python `Reticulum.py` shared-instance destination/identity
    retention RPC handling. rns-rs does not expose the same retention RPC
    methods, and its existing CLI RPC callers already handle `RpcClient::call`
    failures at command boundaries.
- [x] `f744e4d9` Updated logging
  - Audited as Python transport log-level cleanup for transported link request
    proof handling. No equivalent Rust log site exists in the current transport
    implementation, so no code change is required.
- [x] `869a8031` Updated logging
  - Audited as Python `BackboneInterface` invalid file descriptor deregistration
    log-level cleanup. The Rust Backbone implementation does not have an
    equivalent epoll deregistration warning path.
- [x] `7e46422c` Auto-set latest release on creation
  - Ported auto-latest behavior when a release is finalized: the release
    sidecar `latest` marker is updated to the newly published tag.
  - Kept auto-latest marker write failures non-fatal, matching upstream, while
    explicit `latest` management requests still report failures.
  - Added tests that finalized releases write/update the latest marker and that
    explicit latest management can override the automatically selected tag.
- [x] `5667a0bb` Better transfer completed feedback in rncp, thanks to neutral
  - Audited as upstream `rncp.py` user-facing receive/fetch feedback. rns-rs
    does not currently include an `rncp` utility, so no local port is available.
- [x] `d5b64a4a` Cleaned up log/print consistency for listener/initiator modes in rncp
  - Audited as upstream `rncp.py` logging consistency cleanup. No local port is
    available because rns-rs does not currently implement rncp.
- [x] `e7a317f0` Use canonical Transport interface list add/removes. Improved announce cache cleaning. Adjusted logging.
  - Ported the announce cache cleanup fix by treating packet hashes retained in
    tunnel paths as active cache entries, even when the live path table no
    longer contains the destination.
  - Added a transport regression for a detached tunnel path whose cached
    announce packet hash must survive active-cache cleanup.
  - Audited the interface add/remove locking portion as already covered by
    Rust's driver-owned interface registry and event-based registration path;
    there is no global Python-style `Transport.interfaces` list to mutate
    directly.
- [x] `f3f4d9bc` Cleanup
  - Audited as a follow-up `rncp.py` saved-file feedback/logging cleanup. No
    local port is available because rns-rs does not currently implement rncp.
- [x] `c92872a8` Added download stats to rngit
  - Added repository `download` and `release_download` counters to persisted
    rngit stats while preserving compatibility with existing stats files that
    lack those keys.
  - Recorded successful blob and work-document downloads as normal downloads,
    and successful release artifact downloads as release downloads.
  - Rendered combined download totals and a downloads chart on repository stats
    pages, with activity scoring counting downloads at the upstream view
    weight.
  - Added integration coverage for blob and release artifact downloads updating
    separate persisted counters and the rendered combined download total.
- [x] `03cfbc2e` Added half-block chart rendering
  - Ported stats chart rendering from full-block shade glyphs to upstream-style
    half-block charts with foreground/background gradient colors.
  - Covered the rendered stats page output so the new half-block glyphs and
    peak label are exercised through a real download chart.
- [x] `9b99b72f` Cleanup
  - Ported the follow-up half-block chart label cleanup by removing the point
    count suffix from the peak line.
  - Audited the full-block chart local-variable rename as not applicable
    because rns-rs only retains the active half-block renderer.
- [x] `ba8fca6f` Nicer stats page
  - Ported the updated stats summary layout with fetches, pushes, views, and
    downloads shown in upstream order, including today and peak columns.
  - Added the upstream category color palette, per-series secondary gradient
    colors, and the stronger download chart gradient.
  - Reworked the combined activity chart to include downloads and render stacked
    half-block category colors.
  - Updated stats page regression expectations for the new layout and chart
    legend behavior.
- [x] `12e45b64` Added work document proposals
  - Added the `proposed` work-document scope to storage, listing, viewing,
    Nomad Network work pages, downloads, and CLI list output.
  - Added proposal access parsing and config support, plus the `propose` work
    operation that requires a valid content signature and stores documents in
    the proposed scope.
  - Proposal creation now writes document-local interact/write permissions for
    the proposer, and edit handling can use those local permissions.
  - Added CLI `rngit work ... propose`, updated usage text, and added protocol
    coverage for signed proposals, proposed-scope listing, local edit
    permission, and unsigned proposal rejection.
- [x] `db7359f5` Preparation for create, fork and mirror functionality. Refactored and expanded permissions system. Added group .allowed files. Prepared dynamic permissions resolution. Basic functional scaffolding for create/fork/mirror.
  - Ported the upstream permission preparation by accepting sidecar permission
    files next to repositories and groups (`<repo>.allowed` and
    `<group>.allowed`) while preserving existing rns-rs paths
    (`<repo>/.allowed` and `<group>/group.allowed`).
  - Added executable `.allowed` support so a permission file can emit dynamic
    permission rules on stdout, matching the upstream dynamic-permission
    preparation.
  - Covered sidecar repository/group permissions in ACL tests and in the
    create-on-push server path.
  - Audited the new create/fork/mirror command scaffolding: the explicit
    `/git/create` path remains for `df0b4a51`, where upstream implements the
    stubbed create behavior; fork/mirror remain preparatory only in this commit.
- [x] `df0b4a51` Implemented rngit remote repo create
  - Added the upstream `/git/create` request path and registered it on the
    repository destination.
  - Implemented explicit remote repository creation for identified peers with
    create permission, requiring an existing group directory, initializing a
    bare Git repository, and writing a sidecar admin permission for the creator.
  - Added `rngit create <rns://destination/group/repo>` client command support
    with `--config`, `--rnsconfig`, and identity override parsing.
  - Covered successful creation, creator admin grant, anonymous rejection,
    missing-group rejection, duplicate rejection, invalid nested repository
    rejection, and create CLI parsing.
- [x] `03898147` Added fork and mirroring support to rngit CLI and node
  - Added upstream `/git/fork` and `/git/mirror` request paths and registered
    repository handlers for both operations.
  - Implemented remote clone handling that validates create access, fetches all
    refs from the supplied source URL into a bare repository, records
    `repository.rngit.type` and `repository.rngit.upstream.source`, and grants
    the caller admin permissions through the sidecar `.allowed` file.
  - Added `rngit fork <source> <target>` and `rngit mirror <source> <target>`
    CLI entry points with config, RNS config, and identity override parsing.
  - Covered fork/mirror handler success against local Git sources, metadata
    persistence, missing-source rejection, duplicate-target rejection, protocol
    request round-tripping, and CLI parsing.
- [x] `0c68f649` Added fork and mirror indications to rngit page node
  - Render repository-page provenance when `repository.rngit.type` is `fork` or
    `mirror` and `repository.rngit.upstream.source` is set in Git config.
  - Kept the Rust page renderer stateless by reading provenance directly from
    repository config instead of adding an upstream-style loaded repository map.
  - Added page coverage for both `Forked from ...` and `Mirrored from ...`
    repository headers.
- [x] `b76beb60` Added scaffolding for periodic upstream mirror sync and manual fork/mirror sync
  - Added upstream `/git/sync` request path and `rngit sync <repository>` CLI
    command plumbing.
  - Ported the scaffolded sync handler checks: identified peer, read/write
    access, repository existence, and fork/mirror metadata requirement. Like
    upstream in this commit, the handler returns success without performing the
    actual upstream fetch/update yet.
  - Mirror creation now records `repository.rngit.upstream.sync` alongside the
    existing mirror source metadata.
  - Covered sync CLI parsing, sync handler success/rejection paths, and mirror
    sync timestamp metadata.
- [x] `6c7f1d06` Implemented fork and mirror sync from upstreams
  - Implemented upstream sync by fetching `+refs/*:refs/*` from the stored
    `repository.rngit.upstream.source` into existing fork or mirror
    repositories.
  - Mirror sync updates `repository.rngit.upstream.sync` after a successful
    fetch, matching upstream timestamp behavior.
  - Updated the sync handler to report fork/mirror sync failures instead of
    returning success for the previous scaffold.
  - Added coverage that advances a local source repository after fork creation
    and verifies `rngit sync` updates the target bare repository.
- [x] `b2a4ceb8` Updated default config
  - Audited as upstream embedded default-config documentation for the new
    `propose` and `admin` permission shorthands.
  - No code change was needed: rns-rs already generates explicit
    `propose = none` and `admin = none` defaults, and its default config
    template is intentionally compact rather than carrying upstream's full
    explanatory comments.
- [x] `0f29ab62` Updated rngit documentation
  - Updated local `docs/rns-git.md` with rns-rs-specific coverage for
    `rngit create`, `fork`, `mirror`, and `sync`.
  - Documented sidecar and executable permission files, `propose`/`admin`
    permission keys, proposal work-document scope, and fork/mirror provenance.
  - Did not import upstream generated manual artifacts; rns-rs keeps concise
    Markdown documentation instead of generated Sphinx output.
- [x] `9307db16` Allow disabling mirroring interval
  - Audited as upstream periodic mirror scheduler configuration.
  - No local code change is required because rns-rs currently implements manual
    `rngit sync` only and has no background mirror interval loop to disable.
- [x] `15cd4268` Cleanup
  - Audited as whitespace-only alignment cleanup in upstream
    `ReticulumGitNode._work_propose` validation guards.
  - No local code change is required because rns-rs does not mirror upstream's
    Python alignment style and the underlying proposal validation behavior was
    unchanged.
- [x] `176567e3` Updated version
  - Audited as upstream Reticulum release metadata only, bumping Python
    `RNS/_version.py` from `1.2.6` to `1.2.7`.
  - No Cargo version bump was made because rns-rs crates are versioned and
    released independently from upstream Python Reticulum.
- [x] `af6e0c9e` Updated changelog
  - Audited as upstream `Changelog.md` release-note text for RNS 1.2.7.
  - No local changelog source was updated because rns-rs tracks upstream port
    status in this document and the detailed per-commit analysis document
    instead of vendoring Python Reticulum release notes.
- [x] `b1f52227` Prepare release
  - Audited as generated upstream Sphinx/manual release artifacts and binary
    manual exports that update documentation branding from RNS 1.2.6 to 1.2.7.
  - Did not vendor upstream generated HTML, PDF, or EPUB artifacts; rns-rs keeps
    source-level documentation in `docs/`, and the `rngit` workflow material was
    already ported in the earlier documentation commit.
  - Updated this upstream baseline metadata and the README upstream badge to
    Reticulum 1.2.7.
