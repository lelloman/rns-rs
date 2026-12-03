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
The dispositions below are proposed from the 2026-12-03 diff review; each
row gets its final disposition with its mapping commit.

| # | Upstream commit | Date | Subject | Final disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `b2c2f590` | 2026-12-02 | Optimized packet-level link callback handling to use single, batched thread model | Pending (proposed: Structurally covered) | Pending |
| 2 | `fb450ed1` | 2026-12-02 | Updated changelog | Pending (proposed: Non-runtime) | Pending |
| 3 | `b87d4c54` | 2026-12-02 | Added link test cases | Pending (proposed: Non-runtime) | Pending |
| 4 | `88bbf939` | 2026-12-02 | Prepare release | Pending (proposed: Non-runtime) | Pending |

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

**Rust applicability:** the counterpart is `Callbacks::on_link_data`. The
driver calls it from `dispatch_link_actions`
(`rns-net/src/driver/dispatch/link_actions.rs`), on the driver thread,
once per `LinkManagerAction::LinkDataReceived`, in the order the link
manager produced them. That is already one thread and arrival order, for
every link. There is no per-link callback thread or queue, and nothing is
dropped between the link manager and the callback.

The remaining difference predates this commit: a callback that blocks
holds up the driver, while upstream's (before and after this commit)
holds up nothing. The native API keeps the callback on the driver thread,
like every other `Callbacks` method. An application that does slow work
queues it on its own threads, which is what upstream's queue now does for
the Python callback.

**Proposed handling:** structurally covered. The mapping commit adds a
driver regression that delivers link data across separate dispatches and
asserts the callback sees every packet, in order, on the dispatching
thread. It also documents on `on_link_data` that the callback runs on the
driver thread in arrival order and must return promptly.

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
drop counter have no native counterpart (commit 1).

**Proposed handling:** non-runtime. The mapping commit adds the native
counterpart of the in-order case over a real link: packets sent over an
established link reach the receiver's `on_link_data` complete and in
order.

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

1. `b2c2f590`: driver regression and `on_link_data` documentation.
2. `fb450ed1`: changelog cross-check.
3. `b87d4c54`: in-order link data regression over a real link.
4. `88bbf939`: record the signed tag.
5. Gates: exact-target interop against a `88bbf939` worktree, workspace
   tests, formatting, lint, then the parity record and promotion of
   `UPSTREAM.md` to `88bbf939`.

## Promotion Gates

- [ ] Every upstream commit has a final disposition.
- [ ] Focused regressions pass for every applicable behavior change.
- [ ] Fixture provenance and byte stability are checked where applicable.
- [ ] Exact-target live Python/Rust interop passes.
- [ ] Workspace tests, feature suites, formatting, and lint pass.
- [ ] Required build, Docker, hardware, and manual gates are recorded honestly.
- [ ] Native documentation is updated for user-visible behavior.
- [ ] A final parity record is created from `PARITY-TEMPLATE.md`.

## Acceptance Record

Not started.
