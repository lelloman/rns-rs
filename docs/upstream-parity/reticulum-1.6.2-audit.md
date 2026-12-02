# Reticulum 1.6.2 Upstream Audit

## Scope and Baseline

- audit date: `2026-12-02`
- previous accepted version: `1.6.1` (rgit tip, see
  [the 1.6.1 rgit-5 parity record](reticulum-1.6.1-rgit-5-parity.md))
- previous normative commit: `c40791e5737ff6eb8caf2583e5b067268f3f332a`
- target version: `1.6.2` (`49772431` sets `RNS/_version.py`; `b572537e`
  adds the changelog section `2026-12-02: RNS 1.6.2`)
- target tag or ref: rgit `master` tip, no tag (the newest upstream tag is
  still `1.6.1`)
- target normative commit: `b572537e2b08984ff78ac4fcc586a85bafbf8038`
- target root tree: `86eaddcdffd3c13e110be27c0c91a49b26dcce39`
- target `RNS` tree: `e834b01bbb13e1eedd35e9f7dad2950ef9b9f24c`
- version assertion: `RNS.__version__ == "1.6.2"`
- audited range: `c40791e5737ff6eb8caf2583e5b067268f3f332a..b572537e2b08984ff78ac4fcc586a85bafbf8038`
- commits in range: `8` (no merge commits; 6 files changed, +55/-41)
- repositories checked: rgit (normative) and the GitHub mirror, both fetched
  fresh by `scripts/check_upstream_drift.py` on 2026-12-02 (GitHub 07:38:28
  UTC, rgit 07:39:58 UTC, one attempt each). The GitHub tip is `f55c0c6e`
  (`behind`, before the accepted baseline); the rgit tip is `b572537e`
  (`ahead`). None of the eight commits is on the GitHub mirror.
- local branch and revision inspected: branch `upstream/b572537e` from
  `dev@44906719`; the configured upstream checkout stays at the accepted
  baseline `c40791e5` and the new objects were read with `git show`

The version (1.6.2) and the promotion target (`b572537e`) are known, so the
audit carries the versioned name instead of `reticulum-next-audit.md`. If a
signed `1.6.2` tag later lands on a different commit, it gets its own
`-rgit` records and these stay unchanged.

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
The dispositions below are the 2026-12-02 diff review's proposals; each row
gets its final disposition with its mapping commit.

| # | Upstream commit | Date | Subject | Proposed disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `077f2eb1` | 2026-11-30 | Default to non-expanded stamp workblocks | Needs port | pending |
| 2 | `bc848250` | 2026-11-30 | Legacy discovery stamp compatibility, goes away in 1.6.3 | Needs port | pending |
| 3 | `67212372` | 2026-11-30 | Updated stamps tests | Non-runtime | pending |
| 4 | `49772431` | 2026-11-30 | Updated version | Non-runtime | pending |
| 5 | `e2b846b6` | 2026-11-30 | Activated stamp enforcement | Needs port | pending |
| 6 | `38e36d44` | 2026-11-30 | Enabled link request stamping by default | Needs port | pending |
| 7 | `5f8e3b3d` | 2026-11-30 | Updated AUTOCONNECT_MIN_V | Needs port | pending |
| 8 | `b572537e` | 2026-12-01 | Updated changelog | Non-runtime | pending |

## Per-Commit Analysis

### 1. `077f2eb1` — Default to non-expanded stamp workblocks

**Upstream change:** two constants go from expanded to non-expanded
workblocks:

- `InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS` 20 → 0 in `RNS/Discovery.py`.
  The announcer grinds discovery stamps against
  `stamp_workblock(infohash, expand_rounds=0)`, which is the 32-byte infohash
  itself. The handler's transitional check (aaf08e61) tries the
  non-expanded workblock first and then falls back to
  `expand_rounds=InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS`, which is now
  also 0. So at this commit a stamp ground against the 20-round workblock,
  which every 1.6.1 announcer emits, is rejected. `bc848250` fixes that four
  minutes later.
- `RNS.Stamps.WORKBLOCK_EXPAND_ROUNDS` 3000 → 0: the default of
  `stamp_workblock`, `generate_stamp` and the other stamper primitives when
  the caller passes no `expand_rounds`. In RNS no caller relies on the
  default: destination, path request and link request stamps and
  `Identity` all pass `expand_rounds=0` explicitly, and Discovery passes its
  own constant. Only external callers that use the primitives without
  `expand_rounds` see the change.

**Rust applicability:** `rns_core::discovery::WORKBLOCK_EXPAND_ROUNDS` (20)
is the counterpart of the announcer constant. `rns-net`'s
`generate_discovery_stamp` grinds against it, and `rns-core`'s discovery
parser uses it as the fallback after the non-expanded check, exactly the two
uses upstream has. Rust's `stamp_workblock` and the `rns-net` stamp
generators take `expand_rounds` as a required argument, so there is no
default to change: that half is structurally covered by the API.

**Proposed handling:** set the constant to 0 in one mapping commit, which
also makes the fallback reject 20-round stamps, as upstream does at this
commit. Update the discovery tests that grind an "expanded" stamp, and
document the explicit-argument API as the counterpart of the primitive
default.

### 2. `bc848250` — Legacy discovery stamp compatibility, goes away in 1.6.3

**Upstream change:** adds
`InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS_LEGACY = 20`. The handler checks
the stamp against `WORKBLOCK_EXPAND_ROUNDS` (0) first and falls back to
`WORKBLOCK_EXPAND_ROUNDS_LEGACY`, so 20-round stamps from 1.6.1 and older
announcers are accepted again, with their value taken from the workblock
they are valid against. The subject says the fallback goes away in 1.6.3.

**Rust applicability:** the parser's fallback in
`rns_core::discovery` must use a new `WORKBLOCK_EXPAND_ROUNDS_LEGACY` (20).

**Proposed handling:** add the constant, use it in the fallback, and keep a
regression that accepts both a non-expanded and a 20-round stamp and reports
each one's value from the right workblock.

### 3. `67212372` — Updated stamps tests

**Upstream change:** only `tests/stamps.py`. The two tests that checked the
default workblock length against `WORKBLOCK_EXPAND_ROUNDS*256` now expect 32
bytes: with the default at 0, the workblock is the material itself.

**Rust applicability:** upstream test only. `rns-core`'s
`unexpanded_workblock_is_the_material` already pins that a 0-round workblock
is the material.

**Proposed handling:** non-runtime. The mapping commit strengthens the Rust
regression to match upstream's two cases: a generated stamp is valid against
the 32-byte non-expanded workblock, and the workblock is deterministic.

### 4. `49772431` — Updated version

**Upstream change:** `RNS/_version.py` 1.6.1 → 1.6.2.

**Rust applicability:** rns-rs reports its own implementation name and
version, so no runtime surface follows the upstream version. The fixture
generators assert the upstream version they were run against.

**Proposed handling:** non-runtime. Move the generators' assertions to 1.6.2,
rerun them against a disposable worktree at the target, and record whether
the fixtures are byte-identical.

### 5. `e2b846b6` — Activated stamp enforcement

**Upstream change:** `Transport.STAMPS_ENFORCED` and
`Transport.LR_STAMPS_ENFORCED` go from `False` to `True`. By default a node
now drops received announces and path requests whose stamp is missing or
below the required cost, and drops link requests whose stamp does not meet
the destination's link cost. The `[stamps] enforce_stamps` option and the
`enforce_stamps` constructor argument can still only switch enforcement on
(`if value == True`), so with the new default the configuration file has no
way to turn it off.

**Rust applicability:** `rns_core::constants::STAMPS_ENFORCED` and
`LR_STAMPS_ENFORCED` feed the `[stamps]` section defaults, the engine's
stamp requirements, the shared link request cost handle and the runtime
keys `global.stamps_enforced` and `global.lr_stamps_enforced`. The config
parser already mirrors the enable-only quirk
(`stamps_section_booleans_can_only_enable`), so `enforce_stamps = no` keeps
the new default. The runtime keys stay a native way to turn enforcement off,
as they were a way to turn it on.

**Proposed handling:** flip both constants. Update the default assertions in
`rns-core` constants, the config section, the runtime-config and node tests,
and anything else in the suite that relied on unstamped traffic being
accepted. Update `docs/configuration.md` and `docs/protocol-spec.md`, which
describe enforcement as off. Exact-target interop must pass with both sides
enforcing.

**Operational note:** once deployed, the VPS nodes will drop unstamped
announces, path requests and link requests from peers running older stacks,
as 1.6.2 Python nodes will.

### 6. `38e36d44` — Enabled link request stamping by default

**Upstream change:** `Transport.ALWAYS_STAMP_LRS` `False` → `True`. A link
request to a destination that announced no link cost is stamped at
`LR_COST` (12.5). With `LR_STAMPS_ENFORCED` on, a destination with no
announced cost of its own requires `LR_COST`, so the two belong together.

**Rust applicability:** `rns_core::constants::ALWAYS_STAMP_LRS` feeds the
`[stamps]` default, `global.always_stamp_link_requests` and the link stamp
selection in `driver/link_stamps.rs`.

**Proposed handling:** flip the constant, update the default assertions and
the documentation.

### 7. `5f8e3b3d` — Updated AUTOCONNECT_MIN_V

**Upstream change:** `InterfaceDiscovery.AUTOCONNECT_MIN_V` 1.5.7 → 1.6.1.
Discovered interfaces whose announcer reports `RNS` below 1.6.1 are no
longer auto-connected.

**Rust applicability:** the backbone peer pool's
`AUTOCONNECT_MIN_VERSION` in `driver/runtime_config/backbone_pool.rs`
(`[1, 5, 7]`); native discoverers are trusted separately.

**Proposed handling:** raise it to `[1, 6, 1]` and move the boundary in the
pool candidate test.

### 8. `b572537e` — Updated changelog

**Upstream change:** only `Changelog.md`. It adds the dated `2026-12-02: RNS
1.6.2` section, dates the 1.6.1 and 1.6.0 headings, and moves the unchanged
retrieval and signature instructions from 1.6.1 to 1.6.2.

**Rust applicability:** upstream changelogs are not vendored.

**Proposed handling:** non-runtime. Cross-check every 1.6.2 bullet against
its source commit.

**Changelog cross-check:** the section covers the release from the signed
`1.6.1` tag (`cff4d03f`) on, so its bullets come from this range and from the
1.6.1 rgit-2 to rgit-5 records:

| Bullet | Source commit | Record |
|---|---|---|
| Enabled enforcement of all network stamps | `e2b846b6` | this audit, commit 5 |
| Interface discovery stamps now use the same stamp workblock format as network stamps | `077f2eb1` (`InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS`) | this audit, commit 1 |
| All stamper primitives now default to the same stamp workblock format as network stamps | `077f2eb1` (`RNS.Stamps.WORKBLOCK_EXPAND_ROUNDS`) | this audit, commit 1 |
| Added throttling and deduplication of timebase-equivalent local announce emissions | `bd1024ff` | [1.6.1 rgit-5](reticulum-1.6.1-rgit-5-audit.md), commit 1 |
| Added legacy interface discovery stamp format compatibility | `bc848250` | this audit, commit 2 |
| Added requirement of explicit `static_transport_identity` configuration to allow discoverable interfaces on non-transport instances | `606a1691` | [1.6.1 rgit-3](reticulum-1.6.1-rgit-3-audit.md), commit 1 |
| Fixed a potential race condition in Resource initialization and registration | `c40791e5` | [1.6.1 rgit-5](reticulum-1.6.1-rgit-5-audit.md), commit 2 |

Commits after the tag that no bullet names: `38e36d44` (stamping link
requests to destinations without a cost, which the enforcement bullet
implies but does not state), `5f8e3b3d` (the autoconnect minimum version),
`67212372` and `49772431` (tests and version) from this range, and
`f55c0c6e` (security notice), `840eb369` (rngit media conversion input cap)
and `20bd15cd` (UV-K1 support) from the rgit-2 to rgit-4 records. The
introduction's claim that legacy stamp format support "will go away in the
future" matches `bc848250`'s subject (1.6.3). The changelog is not vendored.

## Integration Plan

In ancestry order, one mapping commit each:

1. `077f2eb1`: discovery workblock rounds to 0.
2. `bc848250`: legacy 20-round fallback.
3. `67212372`: strengthen the non-expanded workblock regression.
4. `49772431`: fixture generators at 1.6.2.
5. `e2b846b6`: enforcement on; suite and documentation.
6. `38e36d44`: always stamp link requests; documentation.
7. `5f8e3b3d`: autoconnect minimum version.
8. `b572537e`: changelog cross-check.

Then the promotion gates, the parity record and the `UPSTREAM.md` update.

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

Pending.
