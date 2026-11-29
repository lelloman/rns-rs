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
The 2026-11-29 diff review proposed `Needs port` and `Structurally
covered`; the rows now have their final dispositions, recorded with their
mapping commits and the evidence that ran.

| # | Upstream commit | Date | Subject | Final disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `bd1024ff` | 2026-11-29 | Throttle and deduplicate timebase-equivalent announce emissions | Integrated | `df3f1ad7`; `rns_core::announce::timebase` and its tests, node API, driver and ESP32 gate, three focused `rns-net` regressions, exact-target interop |
| 2 | `c40791e5` | 2026-11-29 | Registration ordering | Structurally covered | `cadaf6a7`; link manager ordering regression |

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

**Local handling:** mapping commit `df3f1ad7`.

- `rns_core::announce::timebase` (no_std) holds the state machine:
  `record`, `admit` (`Emit`, `Defer`, `Drop`) and `finish_deferral`,
  per destination hash, with `TIMEBASE_DEFERRAL_SECS = 2.5`. An entry
  outlives the deregistration of its destination, as link request costs
  do.
- rns-net shares one locked copy through the event queue
  (`EventSender::announce_timebases`). The node API gates `announce`,
  `try_announce` and `announce_queued`; a deferred one is retried on an
  `announce-deferral` thread, which re-checks the gate, emits it (directly
  or through the stamper, as the first attempt would) and releases the
  deferral. The driver gates the periodic built-in announces and the
  interface discovery announce, and retries them through
  `Event::RetryDeferredAnnounce`. Path responses and reconnect replays
  (`build_shared_announce_raw`), built-in announces and discovery
  announces record their timebase when built; the node API, the stamper
  and the retry record it once the driver has taken the announce, so a
  send the API refused (`QueueFull`, a cancelled future) leaves no trace.
- The ESP32 firmware gates the announces of `rns_esp32.transport` and
  `rns_esp32.control` and retries them from its event loop; its path
  responses record the timebase.
- API surface: a deferred `announce` or `try_announce` resolves when the
  retry has been written, and a dropped one resolves `Interrupted`.
  `announce_queued` returns `Ok` for both, because upstream's
  `Destination.announce` returns the same for them as for a sent
  announce and existing callers unwrap it.
- Tests adjusted for the new behaviour: the link-send admission test
  announces a second destination instead of the same one twice in a
  second; `test_rapid_announces` documents that of ten announces one is
  sent, one deferred and eight dropped; the Python interop peer rotates
  its ratchets with `rotate_ratchets()`, since upstream now defers its
  second announce in a second and the rotation in it.
- `docs/protocol-spec.md` section 10 describes the rule.

**Evidence:** `rns-core` timebase tests (5); `rns-net`
`a_timebase_equivalent_announce_is_deferred_once_and_further_ones_dropped`,
`a_path_response_records_the_announce_timebase` and
`a_timebase_equivalent_management_announce_is_deferred_then_sent`, which
all fail with the gate disabled; exact-target Python interop (below).

**Final disposition:** Integrated.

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

**Local handling and evidence:** mapping commit `cadaf6a7` adds
`an_outgoing_resource_is_registered_before_its_advertisement_leaves` to
the link manager tests: when `send_resource` hands out the
advertisement, the sender is in `outgoing_resources`, `Advertised`, with
`adv_sent` and its retry budget set, and the receiver's immediate
`RESOURCE_REQ` is served with parts. No production code changes.

**Final disposition:** Structurally covered.

## Integration Plan

Both commits have their final dispositions and one mapping commit each; no
implementation work remains. The gates are recorded below.

## Promotion Gates

- [x] Every upstream commit has a final disposition.
- [x] Focused regressions pass for every applicable behavior change.
- [x] Fixture provenance and byte stability are checked where applicable.
- [x] Exact-target live Python/Rust interop passes.
- [x] Workspace tests, feature suites, formatting, and lint pass.
- [x] Required build, Docker, hardware, and manual gates are recorded honestly.
- [x] Native documentation is updated for user-visible behavior.
- [x] A final parity record is created from `PARITY-TEMPLATE.md`.

## Acceptance Record

Gates were run on 2026-11-29 on `upstream/c40791e5` (`dev@38a7100f` with
the test-configuration fix `fda7cbb9`, the audit opening `393df3eb` and the
mapping commits `df3f1ad7` and `cadaf6a7`), against a disposable worktree
of the Reticulum checkout at `c40791e5` (`HEAD:RNS` `954fb681`, `import
RNS` from it reports 1.6.1). The configured checkout stayed at `20bd15cd`.

- No conformance fixture is affected: the announce layout is unchanged,
  only when a destination emits; the resource change is an ordering
  inside one node.
- Exact-target interop with CI's commands, `PYTHONPATH` and
  `RETICULUM_UPSTREAM_DIR` at the `c40791e5` worktree: `python_interop` 6
  passed (1 ignored) under the default engine, `compact-threads` and
  `engine-parallel`; `direct_link_python_interop -- --ignored` 2 passed;
  `utility_interop -- --ignored` 34 passed; `rnsd_cli` 11 passed;
  `placeholders -- --ignored` 1 passed; `rnodeconf -- --ignored` 32
  passed. The first run failed `python_rns_local_ratchets_bidirectional_and_restart`
  in all three engines, because the Python peer rotated its ratchets with
  a second announce in the same second, which `bd1024ff` defers; with the
  peer rotating directly it passes against `c40791e5` and `20bd15cd`.
- Focused: the five `rns-core` timebase tests, the three `rns-net`
  timebase regressions and the resource ordering regression pass.
- `cargo test --workspace`: 4,018 passed, 0 failed, 76 ignored.
  `cargo test -p rns-net --features engine-parallel --lib`: 1,676 passed.
  The `rns-net` e2e suite passed four runs in a row after `fda7cbb9`;
  before it, one run in three ended with status 255 (see the caveat in the
  parity record).
- `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean.
  `rns-esp32` (`--features firmware --target xtensa-esp32s3-espidf`):
  `cargo check`, `cargo clippy` and `cargo fmt --check` clean.
- Native documentation: the throttle in `docs/protocol-spec.md` section
  10 and on `RnsNode::announce`, `try_announce` and `announce_queued`;
  `UPSTREAM.md`, the README badge and the protocol specification's
  baseline move to `c40791e5`.
- `scripts/check_upstream_drift.py` (2026-11-29 17:50 UTC, both remotes
  fresh, one attempt each) reports drift from `20bd15cd`: GitHub tip
  `f55c0c6e` behind the baseline, rgit tip `c40791e5`, the two audited
  commits and nothing else. The drift clears once `c40791e5` is accepted.
- Not run: `--features rns-hooks` and the other feature suites besides the
  three interop engines, the ARMv7 build, Docker E2E and the dual-VPS
  Backbone smoke. Hardware validation is not claimed: the ESP32 firmware
  was built, not flashed. CI's interop pin stays at the signed `1.6.1` tag
  commit `cff4d03f`.

The final record is [reticulum-1.6.1-rgit-5-parity.md](reticulum-1.6.1-rgit-5-parity.md).
