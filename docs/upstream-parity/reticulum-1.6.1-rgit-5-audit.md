# Reticulum 1.6.1 rgit `c40791e5` Upstream Audit

## Scope and Baseline

- audit date: `2026-11-29`
- previous accepted version: `1.6.1` (rgit tip, see
  [the 1.6.1 rgit-4 parity record](reticulum-1.6.1-rgit-4-parity.md))
- previous normative commit: `20bd15cdf65e0c9227902d134b2e25220d0548d0`
- target version: `1.6.1` (unchanged; `RNS/_version.py` is not touched by the
  range)
- target tag or ref: rgit `master` tip, no tag
- target normative commit: `c40791e5737ff6eb8caf2583e5b067268f3f332a`
- target root tree: `c86a22ebe13b330b028e98e42a8745db21f21960`
- target `RNS` tree: `954fb681b499c43a5d0deaf4d1bd3a8e744f8c08`
- version assertion: `RNS.__version__ == "1.6.1"`
- audited range: `20bd15cdf65e0c9227902d134b2e25220d0548d0..c40791e5737ff6eb8caf2583e5b067268f3f332a`
- commits in range: `2` (no merge commits; 2 files changed, +20/-2)
- repositories checked: rgit (normative) and the GitHub mirror, both fetched
  fresh by `scripts/check_upstream_drift.py` on 2026-11-29 15:16 UTC (one
  attempt each). The GitHub tip is `f55c0c6e` (`behind`, two commits before
  the accepted baseline); the rgit tip is `c40791e5` (`ahead`). Neither
  commit is on the GitHub mirror.
- local branch and revision inspected: branch `upstream/c40791e5` from
  `dev@38a7100f`; the configured upstream checkout stays at the accepted
  baseline `20bd15cd` and the new objects were read with `git show`

The version (1.6.1) and the promotion target (`c40791e5`) are known, so the
audit carries the qualified name instead of `reticulum-next-audit.md`. This
is a same-version advancement, so the records are named `-rgit-5` and the
earlier 1.6.1 records stay unchanged.

## Audit Vocabulary

- **Needs port**: compatible behavior is absent or observably different.
- **Needs coordinated port**: related changes must be implemented together.
- **Needs decision**: architecture differs and the compatibility surface must
  be chosen explicitly.
- **Integrated**: applicable behavior is implemented with recorded evidence.
- **Structurally covered**: the Rust design already provides the behavior or
  avoids the upstream failure through a different invariant.
- **Documentation follow-up**: native documentation is required after the
  related behavior exists.
- **Deferred**: applicable work is deliberately postponed with rationale and
  impact recorded.
- **Non-runtime**: metadata, changelog, generated artifacts, or upstream-only
  tests require no independent Rust runtime change.

## Commit Inventory

Every commit in the audited range appears exactly once, in ancestry order.
The dispositions below are the ones proposed by the 2026-11-29 diff review;
the mapping commits and the evidence that ran are recorded as they land.

| # | Upstream commit | Date | Subject | Proposed disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `bd1024ff` | 2026-11-29 | Throttle and deduplicate timebase-equivalent announce emissions | Needs port | Pending |
| 2 | `c40791e5` | 2026-11-29 | Registration ordering | Structurally covered | Pending |

## Per-Commit Analysis

### 1. `bd1024ff` — Throttle and deduplicate timebase-equivalent announce emissions

**Upstream change:** Only `RNS/Destination.py` changes. A destination gains
`announce_timebase` (0 at creation) and `timebase_deferred_waiting` (False):

- `_announce` stores `int(time.time())`, the second written into the last
  five bytes of the random blob, as `announce_timebase` whenever it builds
  fresh announce data: for broadcasts, path responses, `send=False` builds
  and announces the stamper emits. A path response answered from the
  per-tag cache does not change it.
- `announce()` checks, before anything else and only when the announce is
  not a path response and is sent: if `int(time.time()) <=
  announce_timebase`, the emission is timebase-equivalent to the last
  announce built. Without a waiting deferral it logs at debug level, sets
  `timebase_deferred_waiting` and starts a daemon thread that sleeps 2.5 s
  and calls `announce()` again with the same arguments, then clears the
  flag in a `finally`. With a deferral already waiting it logs a warning and
  drops the emission. Either way the call returns `None`, as a sent
  announce does.
- The retry passes the same gate while the flag is still set: in a newer
  second it emits, otherwise it is dropped with the warning.

**Why it matters on the wire:** path selection only replaces a path with an
announce whose emission second is strictly newer than the path's timebase
(rns-rs `rns-core/src/transport/pathfinder.rs`, upstream `Transport.py`), so
a second announce in the same second is ignored by every node that heard the
first, while still costing announce bandwidth. Upstream now spaces such
emissions so the later one carries a newer second.

**Rust applicability:** applicable. rns-rs had no such state: every
announce was built and sent at once. Native destinations are plain values
rather than long-lived objects, and announces are built in several places,
all of which must share the state:

- the node API (`RnsNode::announce`, `try_announce`, `announce_queued`) and
  the stamper's deferred emission (`build_announce_packet`);
- the driver's path responses for destinations registered with their
  identity and the shared-instance reconnect replay
  (`Driver::build_shared_announce_raw`);
- the built-in destinations (`Transport.mgmt_destinations`: remote
  management, blackhole, probe and the network identity's destinations),
  whose periodic announce goes through `Destination.announce()` upstream;
- interface discovery (`InterfaceAnnouncer`, which calls
  `discovery_destination.announce(app_data=...)`);
- the ESP32 firmware's own `rns_esp32.transport` and `rns_esp32.control`
  destinations, announced periodically, on request and as path responses.

**Proposed port:** keep the timebase and the waiting flag per destination
hash, record it wherever an announce is freshly built, and apply the gate
where upstream's `announce()` is called without `path_response`. The retry
runs after 2.5 s on its own thread, as upstream's daemon job, and passes
the gate again before releasing the deferral.

### 2. `c40791e5` — Registration ordering

**Upstream change:** Only `RNS/Resource.py` changes. In `__advertise_job`
the advertisement packet is now sent after the resource sets its
activity timestamps, `status = ADVERTISED` and `retries_left`, and after
`link.register_outgoing_resource(self)`, instead of before them. On a fast
link the receiver could answer the advertisement with a request before the
sender was registered with its link, so `Link` found no outgoing resource
to serve it, or the sender's state was set back to `ADVERTISED` after the
request had moved it on. If sending raises, the resource is now already
registered and `cancel()` unregisters it.

**Rust applicability:** the link manager builds the advertisement and
returns it as an action. `ResourceSender::advertise` sets the status, the
activity and advertisement times and the retry budget before it packs the
advertisement, and the sender is pushed into the link's
`outgoing_resources` before the link manager returns the action to the
driver, which only then sends it (`start_resource_senders` for the first
segment, and the next-segment paths in `resource_handling/control.rs` and
`streams.rs`). The link manager is owned by the driver and handles one
event at a time, so no request can be processed between the two.

**Proposed handling:** structurally covered; a regression test should pin
the ordering.

## Integration Plan

1. `bd1024ff`: port the throttle as described, with focused tests in
   `rns-core`, the node API and the driver, and the ESP32 firmware build.
2. `c40791e5`: add the ordering regression test in the link manager.

## Promotion Gates

- [ ] Every upstream commit has a final disposition.
- [ ] Focused regressions pass for every applicable behavior change.
- [ ] Fixture provenance and byte stability are checked where applicable.
- [ ] Exact-target live Python/Rust interop passes.
- [ ] Workspace tests, feature suites, formatting, and lint pass.
- [ ] Required build, Docker, hardware, and manual gates are recorded honestly.
- [ ] Native documentation is updated for user-visible behavior.
- [ ] A final parity record is created from `PARITY-TEMPLATE.md`.
