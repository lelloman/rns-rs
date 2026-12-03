# Reticulum 1.6.2 rgit `88bbf939` Upstream Audit

## Scope and Baseline

- audit date: `2026-12-03`
- previous accepted version: `1.6.2` (untagged at acceptance, see
  [the 1.6.2 parity record](reticulum-1.6.2-parity.md))
- previous normative commit: `b572537e2b08984ff78ac4fcc586a85bafbf8038`
- target version: `1.6.2` (unchanged; upstream signed the `1.6.2` tag, tag
  object `68605d43dcab8fabec3ef3f59a3723beba520a09`, pointing at the range
  tip `88bbf939`)
- target tag or ref: `1.6.2` = `rgit:master` = GitHub `master` tip
  `88bbf939a8e2a3b61f2504d011cfd685c9de290c`
- target normative commit: `88bbf939a8e2a3b61f2504d011cfd685c9de290c`
- target root tree: `9ab799199ae124983a0aed230efc5d7a01d3654d`
- target `RNS` tree: `3219056197aa4f36dc01c5f3ad9dab4036386e22`
- version assertion: `RNS.__version__ == "1.6.2"`
- audited range: `b572537e2b08984ff78ac4fcc586a85bafbf8038..88bbf939a8e2a3b61f2504d011cfd685c9de290c`
- commits in range: `4` (no merge commits; 27 files changed, +403/-89)
- repositories checked: rgit (normative) and the GitHub mirror, both fetched
  fresh by `scripts/check_upstream_drift.py` on 2026-12-03 (GitHub 08:31:24
  UTC, rgit 08:31:31 UTC, one attempt each). Both tips are `88bbf939`
  (`ahead`), so the two remotes agree, and GitHub now carries the 1.6.2
  baseline as well.
- local branch and revision inspected: branch `upstream/88bbf939` from
  `dev@9fabeb2b`; the configured upstream checkout stays at the accepted
  baseline `b572537e` and the new objects were read with `git show`

The 1.6.2 baseline was accepted on 2026-12-02 at the untagged rgit tip
`b572537e`. Upstream then added four commits and signed the `1.6.2` tag on
the last of them, so these are the `1.6.2-rgit` records, as the signed
`1.6.1` release got `1.6.1-rgit`. `RNS/_version.py` is unchanged at 1.6.2
across the range. Only `RNS/Link.py` changes runtime code.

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
The 2026-12-03 diff review proposed `Structurally covered` for commit 1
and `Non-runtime` for the rest; on review commit 1 was ported instead. The
rows now have their final dispositions, recorded with their mapping
commits and the evidence that ran.

| # | Upstream commit | Date | Subject | Final disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `b2c2f590` | 2026-12-02 | Optimized packet-level link callback handling to use single, batched thread model | Integrated | `52cfd358`; `Callbacks::link_packet_handler` with per-link threads, the 2048 drop-oldest queue and `inbound_dropped`; three driver regressions, plus `link_data_reaches_the_application_in_arrival_order_on_the_driver_thread` for the default path |
| 2 | `fb450ed1` | 2026-12-02 | Updated changelog | Non-runtime | `67fdc891`; changelog cross-check below |
| 3 | `b87d4c54` | 2026-12-02 | Added link test cases | Non-runtime | `cd965a4c`; `link_packets_reach_the_receiver_complete_and_in_order` and `link_packets_reach_a_link_packet_handler_complete_and_in_order` (e2e, 64 packets each way) |
| 4 | `88bbf939` | 2026-12-02 | Prepare release | Non-runtime | `6d62964b`; signed tag recorded below, `UPSTREAM.md` tag line |

## Per-Commit Analysis

### 1. `b2c2f590` — Optimized packet-level link callback handling to use single, batched thread model

**Upstream change:** only `RNS/Link.py`. Before, every plain data packet
received on a link started a new daemon thread that ran the application's
packet callback (`Link.set_packet_callback`). Now each link has:

- a `pending_packets` deque bounded at `Link.PACKET_MAX_PENDING` (2048);
- one daemon callback thread, started on the first packet and ending when
  the link closes;
- a condition variable; and an `inbound_dropped` counter.

The receive path appends `(plaintext, packet)` under the condition and
notifies the thread. The thread takes the whole queue as a batch and runs
the callback on each entry in order. An exception from the callback is
logged and the thread carries on. When the queue is full, the append
discards the oldest entry (`deque(maxlen=…)`), increments `inbound_dropped`
and logs at debug. The receive path never waits for the callback, so the
proof (`PROVE_ALL`), keepalives, Resources and the rest of the link keep
working while the callback is busy.

Observable results: callbacks for one link now run on one thread, in
arrival order (thread-per-packet gave no order), and at most 2048 packets
wait for a slow callback, the oldest dropped first.

**Rust applicability:** the counterpart was `Callbacks::on_link_data`. The
driver calls it from `dispatch_link_actions`
(`rns-net/src/driver/dispatch/link_actions.rs`), on the driver thread,
once per `LinkManagerAction::LinkDataReceived`, in the order the link
manager produced them. That gave arrival order, but a callback that
blocked held up the driver and every other link, while upstream's (before
and after this commit) holds up nothing. Nothing was queued, so nothing
was bounded or dropped either. `Callbacks` takes `&mut self` and lives on
the driver thread, so `on_link_data` itself cannot move to another thread.

**Proposed handling:** the 2026-12-03 review first proposed
`Structurally covered`; on review it was changed to a port. A new
`Callbacks::link_packet_handler(link_id)` is asked on the driver thread
when a link's first data packet arrives, as upstream starts the thread
with the first packet. A returned `LinkPacketHandler` gets the link's
packets on a thread of the link's own (`rns-link-<id>`): the driver
appends to a queue bounded at 2048 and moves on; past the bound the
oldest is dropped, counted in `LinkInfoEntry::inbound_dropped` (and the
HTTP API's `/api/links`) and logged at debug. The thread takes the whole
queue as a batch, delivers it in order, logs a panicking packet and goes
on, and when the link closes delivers what is queued and ends. Without a
handler (the default) packets still go to `on_link_data` on the driver
thread, so existing applications are unchanged.

**Final handling:** `52cfd358`, as proposed, in
`rns-net/src/driver/link_packet_workers.rs`. Driver regressions:
`a_slow_link_packet_handler_holds_up_neither_the_driver_nor_other_links`
(a gated link holds 64 packets while a second link with a handler receives
all of its own, in order, on another thread, and a third link without one
still reaches `on_link_data`; released, the gated link delivers in order on
one thread),
`a_link_packet_queue_past_2048_drops_the_oldest_and_drains_on_close`
(2058 packets queued behind a held packet: `inbound_dropped` is 10, and
after close the newest 2048 are delivered in order and the handler is
dropped), and `a_panicking_link_packet_handler_goes_on_with_the_next_packets`.
`link_data_reaches_the_application_in_arrival_order_on_the_driver_thread`
pins the default path. The first two fail without the change (there is no
handler to call).

### 2. `fb450ed1` — Updated changelog

**Upstream change:** only `Changelog.md`. It adds the 1.6.2 bullet
"Optimized `Link` packet callback handling".

**Rust applicability:** upstream changelogs are not vendored.

**Proposed handling:** non-runtime. Cross-check the bullet against
`b2c2f590`.

**Changelog cross-check:** the bullet sits in the 1.6.2 section between the
discovery and Resource bullets and describes `b2c2f590` (this audit, commit
1), the only runtime commit after the accepted baseline. The section's other
bullets were checked against their commits in
[the 1.6.2 audit](reticulum-1.6.2-audit.md) (commit 8) and are unchanged.
`b87d4c54` (tests) and `88bbf939` (manual) get no bullet. The changelog is
not vendored.

### 3. `b87d4c54` — Added link test cases

**Upstream change:** only `tests/link.py`:

- `test_14_packet_callback`: 64 echoed packets arrive in order on one
  callback thread. An exception in the callback does not stop delivery.
  While the callback is blocked, a Resource still completes and the
  packets queue without drops, then all arrive in order once it returns.
- `test_15_packet_callback_overflow`: with the queue shrunk to 8, a flood
  drops the oldest packets. Delivered plus dropped equals sent, delivery
  stays in order, the newest packet is delivered, and delivery works after
  the overflow.
- The test responder now echoes packets that carry a marker.

**Rust applicability:** upstream test only. The queue, its thread and its
drop counter are covered by commit 1's driver regressions.

**Proposed handling:** non-runtime. The mapping commit adds the native
counterpart of the in-order case over a real link: packets sent over an
established link reach the receiver's `on_link_data` complete and in
order, both through `on_link_data` and through a `LinkPacketHandler`.

**Final handling:** `cd965a4c`. `link_packets_reach_the_receiver_complete_and_in_order`
sends 64 marker-prefixed sequenced packets from Alice to Bob and 64 back
over one link and checks each side receives all of them in order.
`link_packets_reach_a_link_packet_handler_complete_and_in_order` does the
same with a handler on both sides, checks every packet runs on an
`rns-link-` thread and that both sides report `inbound_dropped` 0. Both
passed three runs in a row. The exception, blocked-callback and overflow
cases are commit 1's driver regressions.

### 4. `88bbf939` — Prepare release

**Upstream change:** the regenerated HTML manual. 24 files change the
version string from 1.6.1 to 1.6.2, plus the `.buildinfo` hash and the
`objects.inv` inventory. No `RNS` file changes.

**Rust applicability:** the upstream manual is not vendored.

**Proposed handling:** non-runtime. The mapping commit records that
upstream signed the `1.6.2` tag on this commit.

**Tag:** the annotated `1.6.2` tag, object
`68605d43dcab8fabec3ef3f59a3723beba520a09`, points at this commit. Its
tagger date is 2026-12-02 15:37:27 UTC, and its message is the 1.6.2
changelog section, including the `fb450ed1` bullet. It is SSH-signed; the
signature has **not** been verified locally because no allowed-signers
file is configured. Both remotes carry the tag, so this commit is the
signed 1.6.2 release and the promotion target. The regenerated manual
changes nothing that rns-rs mirrors: its pages are not vendored, and the
1.6.2 version string already applies from `49772431`.

## Integration Plan

All four commits have their final dispositions and one mapping commit
each, in ancestry order (`52cfd358`, `67fdc891`, `cd965a4c`, `6d62964b`).
`02f5ee53`, without a trailer, adds the signed 1.6.2 release to CI's
interop matrix now that the GitHub mirror has it. No implementation work
remains; the gates are recorded below.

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

Gates were run on 2026-12-03 on `upstream/88bbf939` (`dev@9fabeb2b` with
the audit opening `87821e73`, the four mapping commits and `02f5ee53`),
against a disposable worktree of the Reticulum checkout at `88bbf939`
(`HEAD:RNS` `32190561`, `import RNS` from it reports 1.6.2). The
configured checkout stayed at `b572537e`. After `b2c2f590` was changed
from structurally covered to a port, every gate below except the fixture
generators (no fixture input changed) was rerun the same day on the
ported tree; the results are the rerun's.

- Fixtures: the five generators asserting the upstream version
  (`argparse_fixtures`, `default_config`, `example_config`,
  `discovery_record_fixtures`, `rnstatus_fixtures`) were rerun against the
  target. Every fixture is byte-identical; `rns-cli/src/upstream_parsers.rs`
  is byte-identical once rustfmt has run on the generator's output. No
  wire layout changes in the range.
- Exact-target interop with CI's commands, `PYTHONPATH` and
  `RETICULUM_UPSTREAM_DIR` at the `88bbf939` worktree: `python_interop` 6
  passed (1 ignored) under the default engine, `compact-threads` and
  `engine-parallel`; `direct_link_python_interop -- --ignored` 2 passed;
  `utility_interop -- --ignored` 34 passed; `rnsd_cli` 11 passed (it
  compares with upstream's rnsd, as it does on any Python with
  `Transport.STAMP_PRS`); `placeholders -- --ignored` 1 passed;
  `rnodeconf -- --ignored` 32 passed; `rns-git --lib` 233 passed (2
  ignored); `python_work_lifecycle_interop` passed. The counts match the
  1.6.2 acceptance at `b572537e`.
- Focused: the three link packet handler regressions, the default-path
  `link_data_reaches_the_application_in_arrival_order_on_the_driver_thread`,
  and both e2e ordering tests pass. The three handler regressions were
  run 30 times in a row and the e2e tests three; the handler
  regressions fail without the port, which has no handler to call.
- `cargo test --workspace`: 4,029 passed, 0 failed, 76 ignored.
  `cargo test -p rns-net --features engine-parallel --lib`: 1,684 passed.
- `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean. The
  first lint run flagged `clippy::type_complexity` in the new driver
  regression; `52cfd358` carries the fix (a local type alias).
- Native documentation: `Callbacks::link_packet_handler` and
  `LinkPacketHandler` document the per-link thread, the 2048-packet bound,
  `inbound_dropped` and close; `on_link_data` documents that it serves
  links without a handler, on the driver thread, in arrival order. `docs/development.md` and `docs/interoperability.md`
  list the 1.6.2 interop pin. `UPSTREAM.md`, the README badge and the
  protocol specification's baseline move to `88bbf939`.
- `scripts/check_upstream_drift.py --baseline 88bbf939…` with
  `RETICULUM_UPSTREAM_DIR` at the worktree (2026-12-03 10:03 UTC, both
  remotes fresh, one attempt each): both tips `88bbf939`, at the baseline,
  no commits ahead. The 12:45 UTC rerun found GitHub fresh at the
  baseline; the rgit fetch timed out establishing its link on both
  attempts, so rgit was reported from cache, at the baseline.
- Not run: `--features rns-hooks` and the other feature suites besides the
  three interop engines, the ARMv7 build, the ESP32 firmware build (no
  `rns-esp32` change in the range), Docker E2E and the dual-VPS Backbone
  smoke at this revision. Hardware validation is not claimed. CI's new
  1.6.2 interop pin runs on the promotion pull request.
