# Reticulum 1.6.0 rgit `c5d205ff` Upstream Audit

## Scope and Baseline

- audit date: `2026-10-29` (commit 5 integrated `2026-10-30`; extended to
  commit 15 on `2026-10-30`, to commit 23 on `2026-10-31`, to commit 31 on
  `2026-11-01`, to commit 36 on `2026-11-02`, to commit 40 on
  `2026-11-03`, to commit 45 on `2026-11-04`, to commit 46 on
  `2026-11-05`, to commit 48 on `2026-11-06`, to commit 52 on
  `2026-11-07` and to commit 65 on `2026-11-09`)
- previous accepted version: `1.6.0`
- previous normative commit: `5d38ce3072e3cd9b4d5c05c21bf4940f866dfef5`
- target version: `1.6.0` (unchanged; upstream signed the `1.6.0` tag on
  `cb1260891d1b6da8f6e9b21542c4f0cc0725cac4`, commit 62)
- target tag or ref: `rgit:master` tip `c5d205ffea16ef4519150745edf644dd03e48e5f`
  (extended on 2026-11-09 from `acb38a8a1c85affa5ce8138bc6214871aa05b15b`,
  on 2026-11-07 from `eb826cde90e152d167415b42016efb0107c73035`,
  on 2026-11-06 from `3305fc1cbda16f51c5c1291032183a05823fe420`,
  on 2026-11-05 from `53dc223a031ff46ad311c395ee7a3ee97ebe2aef`,
  on 2026-11-04 from `ecd677ba7fe6ac0ad0bcc7ee8f33e84b2c725d15`,
  on 2026-11-03 from `d3874ddedbf485db3151be1234d35da10c498ef1`,
  on 2026-11-02 from `6927c3c589683041f027d9a04c598cb257d957a7`,
  on 2026-11-01 from `fe2fe94dd82030275bec150af87b4ec6292511c6`,
  on 2026-10-31 from `5b2b8afbdf0b71dc704515bec0d640be29ee4dfd`,
  on 2026-10-30 from `a8cc6cb239a3e9c44183b28eb1eaa1f88601e00b`,
  and on 2026-10-29 from the first tip `c0fe08c08d75ffbcc8ef34bd7ad90636954b4738`)
- target normative commit: `c5d205ffea16ef4519150745edf644dd03e48e5f` (provisional; rgit may advance before promotion)
- target root tree: `3fff894a0f6a2c273cc1b03c7c884ca17bb48684`
- target `RNS` tree: `3448fb48deaf018bbe6e8a04795fa085bef2f2b9` (identical at
  the signed `1.6.0` tag `cb126089`; commits 63 to 65 change documentation only)
- version assertion: `RNS.__version__ == "1.6.0"`
- audited range: `5d38ce3072e3cd9b4d5c05c21bf4940f866dfef5..c5d205ffea16ef4519150745edf644dd03e48e5f`
- commits in range: `65` (2 inventoried at the first tip, 3 added when rgit
  advanced the same day, 10 added on 2026-10-30, 8 added on 2026-10-31, 8
  added on 2026-11-01, 5 added on 2026-11-02, 4 added on 2026-11-03, 5
  added on 2026-11-04, 1 added on 2026-11-05, 2 added on 2026-11-06, 4
  added on 2026-11-07, 13 added on 2026-11-09)
- repositories checked: rgit (normative) and GitHub mirror
- local branch and revision inspected: local `dev` at `cbcce2e`; integrated
  on `worktree-agent-a301172e8aa4682a6` from `a2b603d`; commits 6 to 15
  integrated on `dev` from `7911858`; commits 16 to 23 on `dev` from
  `b857fed`; commits 24 to 31 on `dev` from `147c987`; commits 32 to 36
  inventoried on `dev` at `15d817e` and integrated on `dev` from `31a2493`;
  commits 37 to 40 inventoried on `dev` at `1d68ffe` and integrated on `dev`
  from `d4b6527`; commits 41 to 45 inventoried on `dev` at `cdeb528` and
  integrated on `dev` from `b0b793c`; commit 46 inventoried and mapped on
  `origin/master` `679854d`; commits 47 and 48 inventoried on
  `origin/master` `a029386`; commit 48 integrated on `dev` from `124d287`;
  commits 49 to 52 inventoried and integrated on `dev` from `c27c3cb`;
  commits 53 to 65 inventoried and integrated on `parity-53-65` from
  `origin/master` `32f6970`

Both refreshes succeeded at 2026-10-29T06:16Z. The GitHub `master` tip is
`e40191b3d193b46b7f2d8a44424a594cd758839b`, which is `behind` the accepted
baseline and is allowed mirror lag. The normative rgit `master` tip
`c0fe08c0` (committed 2026-10-28T16:47Z) is `ahead` of the baseline by two
commits. No new tag or version bump exists, so there is no promotion target
yet. The new example-config text announces the phased stamp rollout: 1.6.1
enables generation and emission by default and 1.6.2 activates enforcement.
By the evening refresh (2026-10-29T20:24Z) rgit had advanced to `a8cc6cb2`
(committed 2026-10-29T20:01Z) with three further commits, inventoried as 3 to
5 below; `RNS.__version__` is still `1.6.0`.

The 2026-10-30 refresh found rgit at `5b2b8afb` (committed
2026-10-30T12:41Z), ten commits past `a8cc6cb2`, inventoried as 6 to 15. The
GitHub mirror is still at `e40191b3`, behind the baseline. The new range
announces the 1.6.0 release in the changelog, still without a version bump or
tag, and changes the announce wire format: the link request cost in the stamp
extension grows from one byte to two to carry a fraction (commit 9).

The rgit refresh failed on the morning of 2026-10-31 (the rgit service did
not answer link requests) and succeeded at 2026-10-31T15:07Z, finding
`fe2fe94d` (committed 2026-10-31T12:46Z), eight commits past `5b2b8afb`,
inventoried as 16 to 23. The GitHub mirror is still at `e40191b3`.
`RNS.__version__` is still `1.6.0`. The range adds an application flag and a
deferred initial hashmap to resource advertisements (commit 16), fixes the
unused path pool cull (commit 20) and makes the known destinations
`packet_hash` column nullable with a schema version 3 migration (commits 21
and 23). A new rgit branch, `patch_fix_channel_outlet_race`, holds one commit
(`794e437f`, 2026-05-19) that is already an ancestor of the accepted
baseline, so it adds nothing to the range.

The 2026-11-01 refresh (both remotes fetched at 2026-11-01T07:41Z) found rgit
at `6927c3c5` (committed 2026-10-31T17:37Z), eight linear commits past
`fe2fe94d`, inventoried as 24 to 31. The GitHub mirror is still at
`e40191b3`, `RNS.__version__` is still `1.6.0`, and no rgit branch other than
`master` moved. Commit 25 replaces commit 23's `ALTER COLUMN ... DROP NOT
NULL` migration, which SQLite rejects, with a rebuild of pre-release
databases into the release format, and wraps persistence in per-row error
handling. Commit 27 adds the stamp value and link request cost to the
path-table RPC entries (`value`, `lr_cost`) that `rnpath` now formats
unconditionally, plus a `prettycost` helper used by `rnstatus` and
`rnpath`. The remaining commits are cleanups in `Storage.py`,
`Transport.py`, `Destination.py`, `Discovery.py` and `rnpath.py`.

The 2026-11-02 refresh (both remotes fetched at 2026-11-02T08:17Z) found rgit
at `d3874dde` (committed 2026-11-02T00:57Z), five linear commits past
`6927c3c5`, inventoried as 32 to 36. The GitHub mirror is still at
`e40191b3`, `RNS.__version__` is still `1.6.0`, and the other rgit branches
still point at their May 2026 tips. Commit 32 closes the RPC connection in a
`finally` block. Commits 33 and 34 add bounded (128-entry) caches of valid and
invalid announce validation results keyed by packet hash, re-checking cached
stamp values against the receiving interface's destination cost and clearing
both caches whenever the blackhole list changes; the local-client
rebroadcast, path-request answer and announce-handler paths now abort when
the destination's identity was culled meanwhile. Commit 35 adds destination
type filtering: a `[filter]` config section (`required_only`,
`ignored_types`, `allowed_types`) that drops announces by name hash at
ingress, three new shared-instance RPC calls (`wants_destination_type`,
`unwants_destination_type`, `unwants_all_destination_types`, each carrying a
`requester` and an unchecked `signature`), `Destination.name_hash`, and calls
to `wants_destination_type` from `rnstatus`, `rnpath`, `rncp`, `rnx`, `rnsh`,
`rngit` and the blackhole updater. Commit 36 adds two debug log lines. By
inspection, rns-rs answers the three unknown RPC calls with `None`
(`handle_rpc_request` falls through), so the Python utilities at `d3874dde`
keep working against an rns-rs shared instance; the live utility interop run
below confirms it.

The 2026-11-03 refresh (GitHub fetched at 2026-11-03T07:32:24Z, rgit at
07:32:34Z) found rgit at `ecd677ba` (committed 2026-11-02T21:51Z), four
linear commits past `d3874dde`, inventoried as 37 to 40. The GitHub mirror is
still at `e40191b3`, `RNS.__version__` is still `1.6.0`, and the other rgit
branches still point at their May 2026 tips. Commit 37 makes
`Stamps.cancel_work` return whether a job was cancelled and lets the
persistent Android runner stop on a cancelled job. Commit 38 shows the stamp
value in the valid announce and pathing log lines and makes `prettycost`
print `n` instead of `?` for a missing value. Commit 39 is the one behavior
change: an unstamped path request whose length is not 32 (legacy), 48 or the
stamped length is now dropped as a protocol violation. Before, every tagged
request up to the stamped length was processed, and only a 49 to 63 byte one
counted as a violation. Commit 40 adds a
`level` to `Interface.protocol_violation` and logs the tagless and invalid
size violations at the pathing level. rns-rs builds path requests at 32, 48 or
the stamped length, so Python at `ecd677ba` keeps accepting them, but its
`parse_path_request` still processes the other sizes the way upstream did
before commit 39.

The 2026-11-04 refresh (GitHub fetched at 2026-11-04T08:25:10Z, rgit at
08:25:14Z) found rgit at `53dc223a` (committed 2026-11-03T23:02Z), five
linear commits past `ecd677ba`, inventoried as 41 to 45. The GitHub mirror is
still at `e40191b3`, `RNS.__version__` is still `1.6.0`, and the other rgit
branches still point at their May 2026 tips. Commit 41 keys the announce
handlers by the name hash of their aspect filter, adds a `paused` flag, and
starts the handler threads from the job loop instead of from inbound
processing. Commit 42 sets `auto_vacuum=INCREMENTAL` on the announce cache
before `journal_mode=WAL`. SQLite ignores `auto_vacuum` once WAL has written
the database header, and rns-rs's `SqliteAnnounceCache::open` uses the old
order: both VPS announce caches report `auto_vacuum=0`, with 2,353 of 2,638
(relay-a) and 1,406 of 2,160 (relay-b) pages free, so the periodic
`incremental_vacuum` reclaims nothing. Reordering only helps a new file; an
existing one needs a one-time `VACUUM` after the mode is set. Commit 43
disables Python's statement cache and reads the stores under their flush
lock; commit 44 drops a comment; commit 45 guards `conn.close()` in the RPC
loop when `accept` fails.

The 2026-11-05 refresh (GitHub fetched at 2026-11-05T07:35:52Z, rgit at
07:36:07Z) found rgit at `3305fc1c` (committed 2026-11-04T12:18Z), one commit
past `53dc223a`, inventoried as 46. The GitHub mirror is still at `e40191b3`
and `RNS.__version__` is still `1.6.0`. Commit 46 lowers the three
destination type filter RPC failure logs in `Reticulum.py` from error to
debug.

The 2026-11-06 refresh (GitHub fetched at 2026-11-06T06:31:14Z, rgit at
06:31:25Z) found rgit at `eb826cde` (committed 2026-11-05T15:08Z), two
commits past `3305fc1c`, inventoried as 47 and 48. The GitHub mirror is
still at `e40191b3` and `RNS.__version__` is still `1.6.0`. Commit 47 skips
the startup ratchet directory walk when the SQLite known destinations store
is active and edits the changelog; commit 48 adds `enable_stamping` and
`enforce_stamps` arguments to the `Reticulum` constructor.

The 2026-11-07 refresh (GitHub fetched at 2026-11-07T06:59:40Z, rgit at
06:59:54Z) found rgit at `acb38a8a` (committed 2026-11-06T15:20Z), four
commits past `eb826cde`, inventoried as 49 to 52. The GitHub mirror is
still at `e40191b3` and `RNS.__version__` is still `1.6.0`. Commit 49 tunes
the Python stamp worker pools, commit 50 gives the published blackhole list
destination a 5.25 link cost, commit 51 moves destination stamp generation
behind a lock, and commit 52 stamps the path requests sent to rediscover a
path after a forwarded link request goes unanswered.

The 2026-11-08 daily refresh found rgit at `d4af18fd` and the 2026-11-09
refresh (GitHub fetched at 2026-11-09T08:12:05Z, rgit at 08:12:10Z) at
`c5d205ff` (committed 2026-11-08T13:17Z), thirteen commits past `acb38a8a`,
inventoried as 53 to 65. The GitHub mirror caught up and now agrees with
rgit. Upstream released 1.6.0: commit 62 ("Prepare release") carries the
annotated, signed `1.6.0` tag, and `RNS.__version__` is still `1.6.0`. Only
three of the thirteen commits change code: commit 54 reads `hop_limiter`
from the `[filter]` section instead of `[reticulum]` and allows `0`, commit
56 restores the missing `not` in `Link.validate_request` (the divergence
recorded at commit 1), and commit 60 cancels an announce whose destination
stamp generation fails or is aborted. The other ten add and revise the
manual's stamps page, renamed "Protecting" in commit 57, update the
changelog, and prepare the release.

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

Every commit in the audited range must appear exactly once.

| # | Upstream commit | Subject | Final disposition | Local evidence |
|---:|---|---|---|---|
| 1 | `d7749b0b06008800601d18cd7be6e87b648d619b` | Stamp config wiring, path request stamp timeout, destination stamp handling | Integrated | `bf5112d`; `[stamps]` and `hop_limiter` parsing and startup wiring, runtime hop limiter, engine `StampRequirements`, `pr_stamp_timeout` cancellation, `Destination::set_value` target restamping, defaults `STAMP_LRS = false` / 25 / 15, `global.stamp_link_requests`, docs; `lr_cost` and `enforce_stamps` feed the shared per-destination link cost table of `290d6cc` |
| 2 | `c0fe08c08d75ffbcc8ef34bd7ad90636954b4738` | Fixed typo | Non-runtime | `0d125f2`; comment-only typo in the `PR_STAMP_TIMEOUT` declaration, recorded on the native constant |
| 3 | `78fb90ea6f30baf7201a3fb79ec224bb5c1ca3c1` | Implemented fractional-value stamps | Integrated | `4d317ee`; `rns_crypto::stamp_value` with the verbatim `TAB` pinned by `TAB_DIGEST`/`PRM_DIGEST`, fixed-point `StampValue` replacing the integer value in validation, known destinations, path and link request stamps, discovery and the stamp store; floats on storage, RPC, API and `rnstatus`; integer values from earlier versions load as whole bits |
| 4 | `5f46fc6b4846b71929de62dc18c9fa0f3e9d651a` | Updated changelog | Non-runtime | `Changelog.md` adds the `hop_limiter` option, integrated under commit 1; not vendored and no runtime counterpart. Mapping landed. |
| 5 | `a8cc6cb239a3e9c44183b28eb1eaa1f88601e00b` | Cleanup, logging and parameter tuning | Integrated | `7993f1e`; fixed-point `StampCost` and `target_from_fp` behind `stamp_valid` and the key grinder, defaults 23.5 / 25 / 19.8 / 19.8 / 19.2, `STAMP_LRS = true`, `[stamps] always_stamp_lrs` and `global.always_stamp_link_requests`, docs; the link request cost fallback implemented the documented intent rather than the expression as written (a divergence until upstream fixed the line in commit 7); stamped link keys ground on a thread per core |
| 6 | `2c142973bfb9b0ce6f46fa781d7ade4b81c796f0` | Cleanup (path request stamp diagnostics) | Integrated | `c615075`; path request stamp diagnostics on the pathing target, with the new lenient-relay message |
| 7 | `34bb4ac88c8cf3a7b9ab2edc039213b878427eb8` | Cleanup (link request cost fallback) | Integrated | `2d5540b`; `outbound_link_stamp_cost` follows the corrected fallback, `LR_COST` only for a missing announced cost; ends the commit 5 divergence |
| 8 | `75465efad8aca353a622d934c2b54f001f72c164` | Fixed cap types | Structurally covered | `62e5f68`; `STAMP_COST_CAP` and `LINK_COST_CAP` were never floats in Rust (`u8` 100 and 40, `u32` 100 for `StampCost`) |
| 9 | `796ef2d44b4aec30eb74a1d9210a432ebb1b9440` | Refactoring for fractional-value stamp support | Integrated | `2ee3d65`; two-byte fractional link cost in the announce extension (`EXT_PAYLOAD_LENGTH` 18), fractional link costs through the API, cost table, known destinations, storage (`REAL` columns), RPC and API, `as_float` for `[stamps]`, `required_discovery_value` and `discovery_stamp_value`, fractional `Destination::set_value`; the responder check implements the intent of an inverted upstream test (divergence, see analysis) |
| 10 | `f57fa2655cabf928f2d7500b519442b6737b5e07` | Cleanup (defaults, default config, changelog) | Integrated | `8cfb5f7`; defaults `PR_COST`/`PR_VALUE` 15.8 and `LR_COST` 12.5, the `rnsd --exampleconfig` values, docs and the Docker suite; the default config's commented `[stamps]` section has no generated counterpart (rns-rs writes no default config) and is pinned by the config parse test |
| 11 | `da027e9c0f68f5980d6425ab78e80ef13632bbbf` | Fixed pre-init link_id access | Structurally covered | `8d6d562`; a Rust link exists only once its keys do (`complete_create_link` after the stamped grind), with a fixed `[u8; 16]` id, so there is no id-less link to format |
| 12 | `2e6963c388ee99a5f9a93dab95a0514ed927e96c` | Updated changelog | Non-runtime | `8177ac8`; `Changelog.md` 1.6.0 release notes (phased stamp rollout, storage, sharding) and "cost-aware interface discovery and auto-connects", integrated under commit 13; not vendored |
| 13 | `9b464382335bef878b282d19fea30d17bde8b847` | Added per-interface destination and PR cost configuration | Integrated | `d9207a4`; `InterfaceStampCosts` on `InterfaceInfo`, parsed from the interface options and inherited by spawned interfaces; announce and path request stamps validated at the receiving interface's cost; `DST_COST`/`PR_COST` in discovery announces, parsed, stored and exposed over RPC; auto-connect gated on them and on Reticulum 1.5.7 |
| 14 | `1a6e26ac2bdfc73e1cbaa7495e6cec04d25d8563` | Cleanup (whitespace) | Non-runtime | `4c97527`; trailing whitespace on a blank line of `Reticulum.py`'s interface option parsing |
| 15 | `5b2b8afbdf0b71dc704515bec0d640be29ee4dfd` | Fixed missing interface parameter inheritances | Structurally covered | `2bf64fa`; spawned interfaces inherit through `DynamicInterfaceTemplate` and the driver's parent-to-child copy, which already cover every parameter the commit adds that rns-rs configures per interface |
| 16 | `c147201470f04c3240540d904b7190ac49f5e072` | Added app_flag signalling to resource advertisements | Integrated | `9069f31`; Advertisement flag bit 6 (`AdvFlags::app_flag`) on every segment, delivered with the data (`DataReceived`, `ResourceReceived`, `ReceivedResourceFile`, `Callbacks::on_resource_received_with_app_flag`) and sent through `ResourceSendOptions`; advertisements over the link MDU are packed without their hashmap and the `HASHMAP_IS_EMPTY` (`0xFE`) request is implemented on both sides; the block-size rename in the MDU formulas changes no value |
| 17 | `9152bc1319de9eda8d675144bca38effa2e2911b` | Added app_flag getter | Integrated | `1a8e36f`; `ResourceAdvertisement::app_flag_set`; the flag reaches the AcceptApp decision through `ResourceAcceptQuery` and `Callbacks::on_resource_accept_query_with_app_flag` |
| 18 | `81b6ba364cd5d5e0c6befd0770781ab1e45b9b85` | Enabled new stamp job runner on Android | Structurally covered | `716022f`; rns-rs grinds stamps and stamped link keys natively on every target (rayon pool and per-core threads in `rns-net::stamps`), with no Python `multiprocessing` runner to select |
| 19 | `2ef855c892947fa7a4b5ecc2797c0d0281a6ce52` | Fixed log formatting | Structurally covered | `0815176`; `StampCost` displays the cost as a float (`as_f64`), never its fixed-point integer; pinned by `stamp_cost_displays_the_cost_not_its_fixed_point` |
| 20 | `1ee89ad8d681e2fa2d2d041f7360ca3a95876be5` | Fixed cull entry index | Structurally covered | `1ca1c95`; `cull_path_table` removes the selected entries by destination hash and next hop; `unused_pool_cull_removes_the_selected_destinations` pins that the pool shrinks to its target |
| 21 | `eab2983b9516a29d6699a3c54c36691e6113b0e3` | Fixed invalid schema constraint | Integrated | `fbe0cd3`; New `known_destinations` tables declare `packet_hash` nullable; rows without a packet hash load (`sqlite_new_schema_allows_a_missing_packet_hash`); rns-rs still writes 32 zero bytes |
| 22 | `d45a5860fdf57b35c4906c22920653476f065f7e` | Cleanup | Non-runtime | `fafc5b4`; Comment marking the `known_destinations` migrations as pre-release, to be folded into the final 1.6.0 schema; recorded at the native migration in `create_schema` |
| 23 | `fe2fe94dd82030275bec150af87b4ec6292511c6` | Pre-release migrations | Integrated | `0edfd8a`; Schema version 3: versions 1 and 2 are migrated by a table rebuild in one immediate transaction, since upstream's `ALTER COLUMN ... DROP NOT NULL` is not SQLite syntax (Python at `fe2fe94d` exits on every earlier database); the version is never lowered. Divergence: rns-rs completes the migration Python cannot |
| 24 | `f1fc51ba09ef2549cb7e3f33520316a30cd6d422` | Cleanup | Structurally covered | `create_schema` already runs the version read, the migration and the version write in one `BEGIN IMMEDIATE` transaction (commit 23, `b40b618`), rolled back on failure |
| 25 | `1d9067c3bdd9b874442f30f9cbed5481f128eb18` | Improved storage error handling | Integrated | `KnownDestinationsStore::save_all` writes each destination in its own savepoint; a constraint, type-mismatch or too-big error leaves that destination out, is logged once at error level and retried on the next save, while other errors still abort the save; ratchets are already written one row per call; `sqlite_save_skips_a_rejected_destination_and_saves_the_rest` |
| 26 | `c4ed59be2cc6b0c168f16b50ba315f3fe9dacde7` | Cleanup | Integrated | `SCHEMA_VERSION` 0 (the 1.6.0 release format); versions 1 to 3 are rebuilt into it with their rows kept (version 1 gains `lr_cost` first), where Python drops the table; versions above 3 are left alone; the stamp worker log line is renamed; `sqlite_rebuilds_a_v2_database_into_the_release_format`, `sqlite_rebuilds_a_v3_database_into_the_release_format`, `sqlite_keeps_a_version_above_the_pre_release_range`; runbook rollback note. Divergence: rows kept |
| 27 | `2117087710366f5dbc464fea9997ad850ffc8086` | Added stamp cost display to utilities | Integrated | Path table RPC entries carry `value` and `lr_cost` from the known destination (None when unknown), also in `GET /api/paths`; `rns_cli::format::prettycost`; `rnstatus` discovered interfaces print the stamp value with it after `Transport`, plus `Costs : Dst …, PR …` when both keys are reported; `rnpath -t` appends `(dv:…/lc:…)`; `query_path_table`, `path_table_pickle_carries_stamp_value_and_lr_cost`, `prettycost_quantizes_clamps_and_rounds_like_upstream`, rnstatus and rnpath display tests, live `python_rnpath_lists_rust_path_table` (Python `rnpath -t` at `6927c3c5` raised `KeyError: 'value'` against rns-rs before) |
| 28 | `af4504d6750c5db224f5228783c9a738458c874e` | Cleanup | Non-runtime | Debug message only; rns-rs does not log a destination stamp loaded from storage (`ensure_destination_stamp` reuses it silently and logs only a newly ground stamp) |
| 29 | `e64ce9956515fd9a2c09820f04750be333e6e52e` | Cleanup | Non-runtime | Debug message only; fixes the undefined `RNS.prettystampval` from commit 27; rns-rs has no per-discovery "Discovered … with stamp value" log |
| 30 | `22bf35d59da7ead0ade8ca016272ed247069039b` | Cleanup | Integrated | The insufficient discovery stamp diagnostic prints the value with `rns_crypto::stamp_value::pretty_cost` (`7.250`), which `rns_cli::format::prettycost` now shares; `insufficient_stamp_diagnostic_includes_calculated_value`, `pretty_cost_matches_upstream_prettycost` |
| 31 | `6927c3c589683041f027d9a04c598cb257d957a7` | Cleanup | Non-runtime | Quoting fix in upstream's `rnpath.py` f-string, which Python before 3.12 could not parse; the native `rnpath` output from commit 27 is unaffected |
| 32 | `263dc6bae573ca9cfa95e8eb52012835bd048d86` | RPC error handling | Structurally covered | `fab683a`; `handle_connection` owns the RPC stream and drops it on every return, error paths included; `rpc_connection_closes_after_a_failed_request` |
| 33 | `0cc6f5aef3f33c78d3e0f30fbaab170006613b48` | Announce validation caching | Integrated | `bdc8f5d`; a stamp below the required cost now records its value (`apply_stamp`), as upstream computes it before the check; `test_announce_stamp_below_required_value_is_kept_invalid_and_valued`. The positive cache is covered by `AnnounceSignatureCache`; the negative cache (performance only) is not ported; the culled-identity aborts have no counterpart |
| 34 | `ade030ada9480b1163b17444dc3efb2f11ad2948` | Announce validation caching | Structurally covered | `5a6f68d`; the signature cache skips only the signature check, and `apply_stamp` runs on every copy with its interface's cost; `enforced_announce_stamps_are_rechecked_on_a_signature_cache_hit` |
| 35 | `825c2e19934f14da4d135bbc65b8b5a4832cc06f` | Added basic destination type filtering | Integrated | `5b29f7b`; `DestinationTypeFilter` at announce ingress, `[filter]` (`required_only`, `ignored_types`, `allowed_types`), the three RPC calls, `RnsNode::wants_destination_type` and friends with shared instance registration and withdrawal on shutdown, registrations in `rncp`, `rnx`, `rnsh` and remote management; engine, config, RPC, driver and shared client tests; live filtering interop for Rust and Python `rncp`. Caveat: the TCP-only RPC client cannot register with a Python shared instance's Unix socket RPC |
| 36 | `d3874ddedbf485db3151be1234d35da10c498ef1` | Logging | Integrated | `75f6e55`; the two `required_announces_only` debug lines, logged when the driver applies the switch |
| 37 | `fa683e6c21190ea452a9e9d20f1ca59170db9782` | Android job cancel | Structurally covered | Mapping commit; rns-rs has no per-platform stamp runner, and its grinds (`generate_stamp_until`, `generate_stamped_link_keys`) stop every worker at their deadline on all targets, Android included; no upstream caller reads the new `cancel_work` result |
| 38 | `d5891fde146b5c489a504eeac17d97ac54043a61` | Cleanup | Integrated | `rns_cli::format::prettycost` prints a missing value as `n`, so `rnpath -t` shows `(dv:n/lc:n)` and `rnstatus` `Dst n, PR n`; the pathing "is now N hops away" line formats the value with `pretty_cost`, and the validated announce debug line carries `(v:…)`; `prettycost_quantizes_clamps_and_rounds_like_upstream`, the rnpath and rnstatus cost display tests, and `python_rnpath_lists_rust_path_table` accepting either marker |
| 39 | `cda4d72bb8c47aa6e6aee8d81a7d9b32d1e48d41` | Tightened PR protocol violations to drop | Integrated | `PATH_REQUEST_LEGACY_LENGTH` and `is_valid_path_request_length`; the driver's ingress check counts a protocol violation and drops a tagged path request of any other length, and `parse_path_request` processes only those lengths; `path_requests_of_invalid_length_are_dropped`, `path_requests_of_invalid_length_are_protocol_violations_and_dropped`, the short-tag case of `path_request_for_local_destination_requests_path_response` |
| 40 | `ecd677ba7fe6ac0ad0bcc7ee8f33e84b2c725d15` | Improved protocol violation logging | Integrated | The driver logs the tagless and invalid size path request violations on the `rns::pathing` target, and the excessive size one at debug; log only, by inspection |
| 41 | `e49fafecce95d8155bfcc54f7aff3df1a430d77a` | Optimized announce handler callback handling | Structurally covered | Mapping commit; rns-rs has no announce handler registry or aspect filters: the driver calls the node's single `Callbacks::on_announce` with each validated announce, and applications filter for themselves; matching by name hash selects the same announces as the old expected-hash match |
| 42 | `8a09c9b550b761d8d7a9b471125e23ca5bff1d9b` | Fixed pragma ordering | Integrated | `SqliteAnnounceCache::open` sets `auto_vacuum=INCREMENTAL` before WAL, converts an existing `NONE` cache once with `VACUUM` (rns-rs addition), and `clean` steps `incremental_vacuum` to completion; `sqlite_cache_uses_incremental_vacuum_and_reclaims_cleaned_pages`, `sqlite_cache_created_with_the_old_pragma_order_is_converted_once` |
| 43 | `ceac4a28bd45956f8b5d6c1b4834be48d0724bf9` | Disabled statement caching, fetch under lock | Structurally covered | Mapping commit; both SQLite stores hold their connection in a `Mutex<Connection>`, so every read already runs under the lock that flushes take, and neither uses `prepare_cached` |
| 44 | `9b6678b31748ab1597bf0f812b3a395466e568a3` | Cleanup | Non-runtime | Mapping commit; removes a stale locking comment from `remember_ratchet` |
| 45 | `53dc223a031ff46ad311c395ee7a3ee97ebe2aef` | Fixed RPC error handling | Structurally covered | Mapping commit; the Unix and TCP RPC accept loops log a failed `accept` and continue, and an accepted stream closes on drop, so there is no unset connection to close |
| 46 | `3305fc1cbda16f51c5c1291032183a05823fe420` | Adjusted loglevels | Structurally covered | Mapping commit; `DestinationTypeRequester::call_shared_instance` already logs a failed destination type filter RPC at debug, with the same message |
| 47 | `e9d82e698d266b198b5cfc7bb66315e505b0b6c6` | Cleanup | Structurally covered | Mapping commit; with the SQLite known destinations store, startup ratchet cleanup in rns-rs already runs on that store's `ratchets` table and never walks the legacy `storage/ratchets` directory; the changelog lines are non-runtime |
| 48 | `eb826cde90e152d167415b42016efb0107c73035` | Allow applications to enable stamp generation and stamp enforcement | Integrated | `NodeConfig::stamps` (a `StampsSection`) gives nodes started in code the `[stamps]` settings, applied as `from_config` applies the parsed section; new runtime key `global.stamps_enforced` for announce and path request enforcement; docs |
| 49 | `f15b34870a12f52b5f22239b69b2b20f9fa069b5` | Tuned stamp worker pooling | Structurally covered | Mapping commit; Python worker pool sizing only, with the same stamps; rns-rs has no pooling threshold (the parallel engine grinds on every core, the compact engine on one) and no per-platform runner |
| 50 | `426673e97433a95e2baf926b93730d2fdc6e9c69` | Set blackhole updater destination link cost | Integrated | `BLACKHOLE_LINK_COST` (5.25) registered for the published blackhole list destination, which its link responder requires when link request stamps are enforced, and announced since built-in destination announces are stamped (a gap from commit 1, fixed with it); docs |
| 51 | `c97e2158f5fb93de73268af93e3f542d72d274ea` | Cleanup | Structurally covered | Mapping commit; moves destination stamp generation behind a per-destination lock; rns-rs grinds announce stamps on the single stamper worker, keyed per destination, which reloads a persisted stamp before grinding |
| 52 | `acb38a8a1c85affa5ce8138bc6214871aa05b15b` | Pre-generate discovery PR ext_payload | Integrated | Link-table path rediscovery, missing since before the baseline, ported first: the four conditions, `PATH_REQUEST_MI` throttle, unresponsive marking, interface skip, the throttled rediscovery queue, path expiry on non-transport nodes, and rediscovery after own links that never activate; requests that skip an interface share one tag and one stamp across the other interfaces |
| 53 | `65a7208a9d6b956a4b30dcf36b4e42f804b7581f` | Updated documentation | Non-runtime | `566e28db`; every option name and default on the new page is parsed and set the same here (`stamp_defaults_match_upstream_parameters`); docs point at the page |
| 54 | `01aef5bc2a722984a8c56080fa5bc5e57dc22034` | Moved hop_limiter option to filter section | Integrated | `5fe1e44c`; `[filter] hop_limiter` clamped to `0..=PATHFINDER_M`, `[reticulum] hop_limiter` ignored with a warning, example config and docs; `hop_limiter_is_read_from_the_filter_section` |
| 55 | `29e5a997ace2cfe7e058c9111860b29bfd448a86` | Updated documentation | Non-runtime | `63c0ad65`; filtering modes and the type registration API exist since 35; docs record the planned `required_only` default |
| 56 | `50e939ab0e1deb04c23813157360d22926bba6e4` | Fixed logic inversion | Structurally covered | `d9d4e51e`; upstream now matches the native check; the divergence note and the test of the inverted expression are replaced |
| 57 | `9d67be9acb74e1039cd36fbd615ed2f270fbe547` | Updated documentation | Non-runtime | `db1a45cf`; held announces dropped with their interface, now pinned at the engine level (`test_deregister_interface_drops_its_held_announces`) |
| 58 | `dad1302b1ec82177d56c310b915a1a12c287806c` | Updated changelog | Non-runtime | Mapping commit; every new 1.6.0 changelog entry traced to an audited commit or to the 1.6.0 baseline |
| 59 | `1fee7af7f28e435421dbebd2cf4bd5257172bb58` | Bad at head math | Non-runtime | `d47ee922`; `one_fraction_step_is_about_0_27_percent_harder` |
| 60 | `baccc6d8a2cc38e0885869c2802aa0f32a32014a` | Cleanup | Structurally covered | `6335e6b2`; `announce_without_a_destination_stamp_is_cancelled` |
| 61 | `2960e6a41d8436a4d4306f81f02f542bd06aee49` | Cleanup | Non-runtime | Mapping commit; flips the per-step figure in the markdown and reStructuredText sources, made consistent at 0.27% by 62 |
| 62 | `cb1260891d1b6da8f6e9b21542c4f0cc0725cac4` | Prepare release | Non-runtime | Mapping commit; the signed `1.6.0` release tag; the `RNS` tree at the tag equals the audit tip's |
| 63 | `d4af18fd6fa3f1fe1c1676fee09e6fa7af22c8d6` | Fixed typos | Non-runtime | Mapping commit; Protecting page typos |
| 64 | `e0da9c381e361ad61cbfd63c72c59afb93584274` | Updated docs | Non-runtime | Mapping commit; Protecting page wording and a history note |
| 65 | `c5d205ffea16ef4519150745edf644dd03e48e5f` | Updated docs | Non-runtime | Mapping commit; generated manual and markdown for 64's wording |

## Per-Commit Analysis

### 1. `d7749b0b` — Stamp config wiring, path request stamp timeout, destination stamp handling

**Upstream change:**

- New `[stamps]` config section: `enforce_stamps` (sets both
  `STAMPS_ENFORCED` and `LR_STAMPS_ENFORCED`), `stamp_destinations`,
  `stamp_prs`, `stamp_lrs`, `destination_cost`, `destination_value`,
  `pr_cost`, `pr_value` (clamped to `0..=STAMP_COST_CAP`), `lr_cost` (clamped
  to `0..=LINK_COST_CAP`), and `lr_stamp_timeout` / `pr_stamp_timeout`
  (floats, floored at 0.020 s). The boolean options can only turn a feature on.
- New `[reticulum] hop_limiter`, clamped to `1..=PATHFINDER_M`, with a verbose
  log line at transport start when it differs from the default.
- Default changes: `STAMP_LRS` `True` → `False`; `DESTINATION_VALUE` 23 → 25.
- New `PR_STAMP_TIMEOUT = 15`: path request stamp generation runs under a
  watchdog that calls `cancel_work` on the job past the deadline, and emission
  is cancelled when no stamp results.
- `Destination` gains a per-destination target value (`set_value`, the
  `target_value` property, clamped to `DESTINATION_VALUE..=STAMP_COST_CAP`).
  `_announce` now reloads or regenerates the stamp when the held stamp's value
  is below the target, and both the store lookup and generation use the
  target value instead of `DESTINATION_COST` / `DESTINATION_VALUE`.
- `rnsd --exampleconfig` documents the new options; `using.rst` wording only.

**Rust applicability:** Applicable. On `dev` at `cbcce2e`:
`rns-net/src/common/config.rs` parses no `[stamps]` section or
`hop_limiter`; `rns-core/src/constants.rs` still has `STAMP_LRS = true`,
`DESTINATION_STAMP_VALUE = 23` and a constant `HOP_LIMITER`; the stamper's
`stamp_path_request` (`rns-net/src/stamper.rs`) has no timeout; and
`ensure_destination_stamp` (`rns-net/src/node.rs`) accepts any stored stamp
that meets `destination_cost` and has no per-destination target value. The
existing `global.stamp_destinations` / `global.stamp_path_requests` runtime
keys need reconciling with the new file options.

**Local handling and evidence:** `bf5112d`, by integration plan step:

1. *Constants.* `rns-core/src/constants.rs`: `STAMP_LRS = false`,
   `DESTINATION_STAMP_VALUE = 25`, new `PATH_REQUEST_STAMP_TIMEOUT = 15` and
   `STAMP_TIMEOUT_MIN = 0.020`; `HOP_LIMITER` stays as the default of the
   now runtime limiter. Evidence: `stamp_defaults_match_upstream_parameters`.
2. *Config.* `rns-net/src/common/config.rs` parses a `[stamps]` section into
   `StampsSection` and `[reticulum] hop_limiter`. The four switches are
   enable-only (`no` keeps the default; an invalid boolean is an error, as
   ConfigObj `as_bool` raises); `enforce_stamps` sets both
   `stamps_enforced` and `lr_stamps_enforced`; costs and values clamp to
   `0..=STAMP_COST_CAP`, `lr_cost` to `0..=LINK_COST_CAP`, integers outside
   `i64` saturate before clamping, the timeouts are floored at 20 ms (NaN
   floors too, as Python's `max(0.020, nan)`; `inf` means no deadline), and
   `hop_limiter` clamps to `1..=PATHFINDER_M`. `RnsNode::from_config*`
   applies the result at startup through `Driver::apply_stamp_config`:
   the transport engine takes a runtime `StampRequirements`
   (`STAMPS_ENFORCED`, `DESTINATION_COST`, `PR_COST`) used by announce stamp
   validation and path request enforcement instead of the compile-time
   constants; the stamper and the node's announce builder take
   `destination_value` and `pr_value`; `lr_cost` becomes the default of the
   per-destination link cost table (`rns_net::stamps::LinkRequestCosts`,
   from `290d6cc`) that the announce builder and the responder share, which
   is upstream `get_link_cost`'s `LR_COST` fallback, and `enforce_stamps`
   turns on that table's `LR_STAMPS_ENFORCED` check; `stamp_lrs` and
   `lr_stamp_timeout` drive stamped link request creation in
   `driver/link_stamps.rs`; and the driver keeps the whole section as
   `stamp_settings`. Reconciliation with the runtime keys: the existing
   `global.stamp_destinations` and `global.stamp_path_requests`, the new
   `global.stamp_link_requests` and `global.lr_stamps_enforced` (from
   `290d6cc`) start from, and reset to, the configured values rather than
   the compile-time constants. The hop
   limiter is a driver value checked right after decoding and before the
   packet filter (Transport.py:2009). Review finding: the 1.6.0 rgit mapping
   of `134db17c` counted decode failures for hop counts at or above
   `PATHFINDER_M` as hop limiter hits, but upstream `Packet.unpack` rejects
   those first (Packet.py:250) and `Transport.inbound` counts a protocol
   violation (Transport.py:2008); the decoder check now uses `PATHFINDER_M`
   and such frames count as protocol violations, so with the default limiter
   `hop_limiter_hits` stays zero as upstream. Evidence:
   `stamps_section_defaults_to_the_protocol_constants`,
   `stamps_section_parses_every_option`,
   `stamps_section_booleans_can_only_enable`,
   `stamps_section_clamps_costs_and_timeouts`,
   `stamps_options_outside_the_stamps_section_are_ignored`,
   `hop_limiter_parses_and_clamps_to_pathfinder_range`,
   `apply_stamp_config_sets_engine_stamper_runtime_defaults_and_hop_limiter`,
   `from_config_applies_the_stamps_section_and_hop_limiter`,
   `hop_limited_frame_counts_a_hop_limiter_hit_not_a_protocol_violation`
   (rewritten for the configurable limiter and the malformed boundary),
   `runtime_config_stamp_flags_default_off_and_apply_to_engine_and_shared_flag`
   (extended to the new key),
   `stamp_requirements_default_to_the_protocol_constants`,
   `enforced_announce_stamps_use_the_configured_destination_cost`,
   `enforced_path_request_stamps_use_the_configured_cost`,
   `create_link_is_not_stamped_unless_stamp_lrs_is_enabled`, and
   `create_link_uses_the_configured_link_stamp_timeout`.
3. *Path request stamp timeout.* `rns-net/src/stamps.rs` gains
   `generate_stamp_until`, whose rayon workers check a deadline every 1024
   nonces; `stamper::stamp_path_request` grinds under `PR_STAMP_TIMEOUT`
   (`Stamper::set_path_request_timeout`) and on expiry logs the upstream
   warning, emits nothing and caches nothing. The deadline is exact rather
   than upstream's one-second watchdog polling. Evidence:
   `stamp_generation_gives_up_at_the_deadline`,
   `path_request_timeout_defaults_to_upstream_and_is_settable`, and
   `path_request_stamp_timeout_cancels_emission`.
4. *Destination target value.* `Destination` gains `target_value` and
   `set_value` (capped at `STAMP_COST_CAP`); the effective target is
   `min(STAMP_COST_CAP, max(value, destination_value))`
   (`StampTargets::destination_target`). Rust keeps no in-memory stamp per
   destination, so `announce_needs_stamp`, `ensure_destination_stamp` and
   `build_announce_packet` load the persisted stamp at the target value and
   grind at it, which regenerates a persisted stamp below the target as
   Destination.py:319-323 does. `StampTargets.destination_cost` is removed:
   emission no longer uses `DESTINATION_COST`, and the inbound requirement
   lives in the engine. Evidence:
   `destination_target_value_is_clamped_between_default_and_cap` and
   `destination_stamp_below_target_value_is_regenerated`.
5. *Documentation.* `docs/configuration.md` replaces the "no configuration
   key" Stamps text with the `[stamps]` reference, the enable-only and clamp
   semantics, the target-value restamping and the three runtime keys, and
   lists `hop_limiter`; `docs/rnstatus.md` describes the configurable
   limiter; the `rnsd --exampleconfig` text documents every new option
   (evidence: `example_config_documents_and_parses_the_stamps_section`).
   The upstream `using.rst` change is wording only.

Interop consequences: `python_rns_stamped_link_request_interop` now enables
`global.stamp_link_requests` before creating the stamped link, since link
request stamping is opt-in; against `c0fe08c0` Python stamps its destination
at value 25, the new default.

Responder-side enforcement against the per-destination cost
(`Destination.set_link_cost`, `LR_STAMPS_ENFORCED`) landed alongside in
`290d6cc` and is recorded in the 1.6.0 rgit parity record; `bf5112d` wires
`[stamps] lr_cost` and `enforce_stamps` into it.
Shared-instance clients (`connect_shared*`) parse only the instance keys and
have no stamper, so they neither apply `[stamps]` nor stamp their own
announces; this predates the range and is recorded as a caveat.

**Final disposition:** Integrated.

### 2. `c0fe08c0` — Fixed typo

**Upstream change:** Corrects "requset" in the `PR_STAMP_TIMEOUT` comment.

**Rust applicability:** None; comment text only.

**Local handling and evidence:** `0d125f2` records on the
`PATH_REQUEST_STAMP_TIMEOUT` documentation that upstream only corrected the
comment spelling; value and use are unchanged.

**Final disposition:** Non-runtime.

### 3. `78fb90ea` — Implemented fractional-value stamps

**Upstream change:** `stamp_value` returns a fractional value. The integer
part is the leading zero count of the stamp product (the former value, kept as
`stamp_value_legacy`); the fraction comes from the next 33 bits, normalized
and right-bisected into the authoritative 256-entry mantissa table `TAB`
(`TAB[f] = floor(2^33 * 2^(f/256))`), which floors the value onto a 1/256 grid
so a stamp is never over-valued. `stamp_valid` and every generator now compare
against `target_from_fp(cost_to_fp(cost))`; `load_destination_stamp` checks
the stored stamp with `stamp_valid` instead of comparing values. New
fixed-point helpers (`cost_to_fp`, `cost_to_bytes`, `cost_from_bytes`,
`cost_int`, `cost_str`) are added. `tests/stamps.py` is new.

**Rust applicability:** Applicable where a value is computed, recorded or
reported: announce validation (`Identity.validate_announce` records
`stamp_value`, exposed by `recall_stamp_value` and the known-destinations
store), link request validation (`Link.validate_request` sets
`link.stamp_cost`), path request stamps, interface discovery (`Discovery.py`
uses `RNS.Stamps`, and `rnstatus` prints `str(i["value"])`) and
`Identity.get_value`. Decisions do not change: a value lies in
`[lz, lz + 1)`, so comparing it with a whole-number cost gives the legacy
result, and `target_from_fp(c * 256)` is `2^(256 - c)`, the legacy target
(validity now includes a product exactly equal to the target, one point in
`2^256`). No caller uses the cost/byte helpers yet; they are not ported until
one does.

**Local handling and evidence:** `4d317ee`. `rns-crypto/src/stamp_value.rs`
adds `TAB` copied verbatim, `value_of_product`/`stamp_value`, and
`StampValue`, an exact fixed-point value in 1/256 units with `whole()`
(legacy value), `meets(cost)` (whole-number cost comparison), and `f64`
conversions. It replaces the `u32` value in `rns-core` announce validation,
path request stamps and the link request handshake, the `rns-crypto` stamped
key generator and `Identity::get_value`, and in `rns-net` known destinations,
announce events, stamped link keys, discovery, the destination stamp store and
the backbone peer pool ordering. Values leave the process as floats: the
known-destinations msgpack file, SQLite (`REAL` in the existing `INTEGER`
affinity column, so no migration), the stamp store, discovery persistence, the
RPC known-destination and discovered-interface entries, the `rns-ctl` identity
API, and `rnstatus`, which prints them as Python `str()` does. Integer values
written by earlier versions load as whole bits. The Docker
`21_stamped_emission.sh` poll floors the JSON value before its integer
comparison; `docs/configuration.md` describes fractional values. Evidence:
`table_matches_upstream_digests`, `values_match_upstream_vectors` (30
`(stamp, value)` pairs produced by upstream `78fb90ea` `stamp_value` over a
fixed workblock, leading zero counts 0 to 16),
`value_stays_within_its_legacy_integer_step`,
`value_is_monotone_in_the_product`, `extreme_products`,
`float_conversions_round_trip_on_the_grid`,
`integer_stamp_values_from_earlier_versions_load_as_whole_bits`,
`save_load_known_destinations_roundtrip` and the SQLite round trip with
fractional values, the SQLite v1 migration loading an `INTEGER` value,
`discovered_stamp_value_prints_like_python_str`, and
`insufficient_stamp_diagnostic_includes_calculated_value`. Against `5f46fc6b`
Python stamped its destination at value 25.78125 and `python_interop` matched
it, and the link request key value, exactly; against the baseline the whole
parts match.

**Final disposition:** Integrated.

### 4. `5f46fc6b` — Updated changelog

**Upstream change:** `Changelog.md` gains "Added `hop_limiter` configuration
option".

**Rust applicability:** Documentation only; the option itself is commit 1.

**Local handling and evidence:** Non-runtime. The upstream `Changelog.md`
release note is not vendored and carries no acceptance weight; the
`hop_limiter` option it announces is dispositioned under commit 1 and
documented in `docs/configuration.md`. Mapping landed.

**Final disposition:** Non-runtime.

### 5. `a8cc6cb2` — Cleanup, logging and parameter tuning

**Upstream change:**

- Fractional default costs and targets: `DESTINATION_COST` 23 → 23.5,
  `DESTINATION_VALUE` 25.0, `PR_COST` and `PR_VALUE` 19 → 19.8, `LR_COST`
  11 → 19.2; `STAMP_COST_CAP` and `LINK_COST_CAP` become floats. The
  `[stamps]` cost options are still parsed with `as_int`.
- `STAMP_LRS` returns to `True`; new `ALWAYS_STAMP_LRS = False` with the
  `[stamps] always_stamp_lrs` option, replacing `stamp_lrs`, which is no
  longer parsed or documented.
- `Link.__init__` sets `self.stamp_cost = RNS.Identity.recall_link_cost(h)
  or RNS.Transport.LR_COST if RNS.Transport.ALWAYS_STAMP_LRS else None`.
- A notice when link request stamp generation times out; `generate_stamp`
  and `generate_stamped_key` return `None` for the value and log an abort
  instead of a value of 0 when generation is cancelled.
- The example config now says link requests are stamped from 1.6.0 when the
  destination announced a cost.

**Rust applicability:** Applicable, and wider than the subject suggests.
`stamp_valid` turns the fractional costs into fixed-point targets, so an
announce stamp of value 23.3 is no longer valid at the default cost (it is not
stripped from the app data or recorded) even with enforcement off, and path
request stamps below 19.8 are no longer counted as stamped. Generation
targets (`DESTINATION_VALUE`, `PR_VALUE`, an `ALWAYS_STAMP_LRS` link cost of
19.2) are fractional too. Rust costs and targets were `u8` throughout
(`StampRequirements`, `StampTargets`, the generators), so this needed
fixed-point costs and `target_from_fp`. The announced link cost stays an
integer byte: `get_link_cost` applies `int()`, so the default announces 19.

Interop consequence, as upstream: releases before this commit grind
destination stamps at their old `DESTINATION_VALUE` of 23 (the 1.6.0 release)
or 25 (`d7749b0b`). A value-23 grind lands below 23.5 about half the time,
and such an announce from a 1.6.0 node that opted into `stamp_destinations`
is accepted while stamps are not enforced, but keeps its stamp extension in
the app data and records no link cost.

The new `Link.__init__` expression parses as
`(recall_link_cost(h) or LR_COST) if ALWAYS_STAMP_LRS else None` (confirmed
with `ast`: an `IfExp` whose test is `ALWAYS_STAMP_LRS`). As written, a link
request is never stamped unless `always_stamp_lrs` is set, whatever cost the
destination announced, and `STAMP_LRS = True` has no effect by default. The
option's own comment ("stamp link requests even when no link cost is
announced") and the example config of the same commit ("Link requests will
be stamped already from 1.6.0 if a cost has been announced by the
destination") both describe
`recall_link_cost(h) or (LR_COST if ALWAYS_STAMP_LRS else None)`.

**Decision (2026-10-30):** port the documented intent, not the expression as
written. This is a deliberate divergence until upstream corrects or confirms
the line. On the wire it only changes who stamps: an rns-rs initiator stamps
its request to a destination that announced a cost, where an `a8cc6cb2`
Python initiator without `always_stamp_lrs` sends it unstamped. Both are
accepted while `LR_STAMPS_ENFORCED` is off, and an enforcing Python responder
validates the rns-rs stamp normally. Upstream corrected the line the same
day (commit 7, `34bb4ac8`), before it was reported, which ends the
divergence.

**Local handling and evidence:** `7993f1e`.

- `rns_crypto::stamp_value::StampCost` is a fixed-point cost in 1/256
  steps. `from_f64` rounds like `cost_to_fp` (19.8 → 5069/256) and clamps to
  `STAMP_COST_CAP`. `target()` is `target_from_fp` as a 256-bit big-endian
  number (only a zero cost has the 2^256 target, represented as "admits
  everything"), and `admits(product)` is the `stamp_valid` comparison. Unit
  tests pin nine costs and six fixed-point targets to values printed by
  upstream `a8cc6cb2`, check that whole costs reduce to the leading-zero
  check, and check that target and value agree off the exact-target boundary.
- `rns_core::stamp::stamp_valid`, `StampRequirements`, `StampTargets`,
  `Destination::effective_target_value`, the `[stamps]` section, the stamp
  store and every generator take `StampCost`; `StampValue::meets` compares
  fixed-point values (`value < get_link_cost()`). Path request stamps are
  validated against the target, as `path_request_stamp_valid` does, rather
  than through the value.
- Constants `DESTINATION_STAMP_COST` 23.5, `DESTINATION_STAMP_VALUE` 25,
  `PATH_REQUEST_STAMP_COST`/`_VALUE` 19.8, `LINK_REQUEST_STAMP_COST` 19.2,
  `STAMP_LRS = true`, `ALWAYS_STAMP_LRS = false`. Configured costs remain
  whole numbers (`as_int`); a leftover `stamp_lrs` line is ignored as
  upstream ignores it. `announced_link_cost` truncates the default to 19.
- `Driver::outbound_link_stamp_cost` implements the decision, including
  Python's falsy zero: an announced 0 falls back to `LR_COST` with
  `always_stamp_lrs`. `global.always_stamp_link_requests` switches it at
  runtime, and `global.stamp_link_requests` now defaults to true.
- Stamped link keys are ground on one thread per core
  (`available_parallelism`), as upstream grinds stamped keys in a process
  per core. The grind was single-threaded, which was harmless at the old
  default cost of 11 but averages 8.4 s at 19.2 on one core of the
  integration host (72k attempts/s), against a 15 s timeout. Attempts scale
  linearly (554k/s on 8 threads). The threads are dedicated rather than taken
  from the rayon pool: a first version on the pool let a grind running to its
  deadline stall path request and discovery stamps, which three driver tests
  caught.
- The aborted-generation logs of `generate_stamp`/`generate_stamped_key` have
  no counterpart: the Rust generators return `None` with no value, and the
  link stamp timeout was already logged (as a warning).
- Tests: `outbound_link_stamp_cost_prefers_the_announced_cost` (six cases
  plus the configured fallback),
  `create_link_is_stamped_without_an_announced_cost_when_always_stamp_lrs_is_set`,
  `create_link_is_not_stamped_when_stamp_lrs_is_off`,
  `runtime_config_stamp_link_requests_defaults_on_and_can_be_turned_off`,
  `stamps_section_ignores_the_removed_stamp_lrs_option`,
  `stamps_section_costs_are_whole_numbers`, the `StampCost` vectors above,
  and the updated config, runtime-config, stamper, e2e and Docker
  (`21_stamped_emission.sh`, now comparing fractional values with `jq`)
  expectations.
- `python_interop`: the Python helper grinds its destination stamp to at
  least the Rust cost rounded up (24), so the baseline's value-23 grind cannot
  fall below 23.5. The Python-initiated stamped link test sets
  `Transport.ALWAYS_STAMP_LRS` where it exists, because an `a8cc6cb2` Python
  initiator only stamps with it. Enabling it in the shared config instead made
  Python stamp every link at 19.2 and timed out the bidirectional test.

**Final disposition:** Integrated. The link request divergence ended with
commit 7.

### 6. `2c142973` — Cleanup (path request stamp diagnostics)

**Upstream change:** the transitional path request stamp diagnostics in
`Transport.inbound` move from `LOG_DEBUG` to `LOG_PATHING`. Every request
whose extension carries the marker now logs its value, as "Stamped path
request" or, when the flags byte is the `0xFF` sentinel of a stamp-aware
relay, as "Lenient-relayed path request", before the existing invalid or
unstamped-relay messages. "Unrecognized stamp payload" moves to
`LOG_PATHING` too.

**Rust applicability:** Applicable, logging only. The Rust messages were at
debug level and the value was only logged for valid stamps.

**Local handling and evidence:** `parse_path_request` logs on the pathing
target (Reticulum level 7) in upstream's order: the value as stamped or
lenient-relayed, then the reason the stamp fails. Unstamped requests stay at
trace. Covered by the existing path request tests; no behavior changed.

**Final disposition:** Integrated.

### 7. `34bb4ac8` — Cleanup (link request cost fallback)

**Upstream change:** `Link.__init__` replaces the `a8cc6cb2` expression with
`self.stamp_cost = recall_link_cost(h)` followed by
`if self.stamp_cost == None and ALWAYS_STAMP_LRS: self.stamp_cost = LR_COST`.

**Rust applicability:** Applicable. This is the documented intent that
commit 5 already implemented, with one difference: the fallback now tests
`== None` instead of Python truthiness, so a destination that announces cost
0 is not stamped even with `always_stamp_lrs`. rns-rs fell back to `LR_COST`
for an announced 0.

**Local handling and evidence:** `Driver::outbound_link_stamp_cost` returns
the announced cost whenever one was recalled, 0 included, and `LR_COST` only
when none was. `handle_create_link` still requires a non-zero cost and
`STAMP_LRS` before grinding. Tests:
`outbound_link_stamp_cost_prefers_the_announced_cost` (the zero cases now
expect cost 0) and
`create_link_is_not_stamped_when_zero_is_announced_even_with_always_stamp_lrs`.
The Python interop command that sets `ALWAYS_STAMP_LRS` stays, because an
`a8cc6cb2` Python initiator still needs it.

**Final disposition:** Integrated.

### 8. `75465efa` — Fixed cap types

**Upstream change:** `STAMP_COST_CAP` and `LINK_COST_CAP` return from the
floats `100.0` and `40.0` of `a8cc6cb2` to the integers 100 and 40.
`target_from_fp` asserts `fp <= STAMP_COST_CAP * COST_FP`, which an integer
cap keeps exact.

**Rust applicability:** Structurally covered. The Rust caps were never
floats: `constants::STAMP_COST_CAP` and `LINK_COST_CAP` are `u8` 100 and 40,
`rns_crypto::stamp_value::STAMP_COST_CAP` is `u32` 100, and a const assert
keeps the two cost caps equal.

**Final disposition:** Structurally covered; mapping only.

### 9. `796ef2d4` — Refactoring for fractional-value stamp support

**Upstream change:**

- **Wire format.** `Identity.LRCOSTLENGTH` 1 → 2, so `EXTPAYLOADLENGTH`
  17 → 18. `Destination.announce` ends the extension with
  `bytes([cost_bytes[1], cost_bytes[0]])` for `cost_to_bytes(get_link_cost())`:
  the 1/256 fraction, then the whole part as the trailing anchor.
  `validate_announce` reads the anchor's low seven bits and the byte before it
  as `cost_from_bytes`; a set anchor high bit or a cost above
  `STAMP_COST_CAP` still marks an unknown format.
- **Fractional link costs.** `Destination.set_link_cost` keeps
  `max(0, min(float(cost), LINK_COST_CAP))`, `get_link_cost` returns a float
  clamped to `STAMP_COST_CAP` instead of `int()`, `recall_link_cost` and
  `recall_value` document floats, and the SQLite `stamp_value` and `lr_cost`
  columns become `REAL` (also in the version 2 migration). `Examples/Link.py`
  sets 14.2.
- **Fractional targets and options.** `Destination.target_value` and
  `set_value` use `float()`, and the restamp check compares against
  `quantize_cost(target_value)` (new `Stamps.quantize_cost`). The `[stamps]`
  costs, `required_discovery_value` and `discovery_stamp_value` are read with
  `as_float`.
- **Responder check.** `Link.validate_request` becomes
  `if LR_STAMPS_ENFORCED and stamp_valid(peer_pub_bytes, owner.get_link_cost(),
  stamp_material): raise ValueError("Insufficient link request stamp value")`,
  replacing `value < owner.get_link_cost()`.
- **Discovery.** The redundant `value < required_value` line after the
  `stamp_valid` check is removed.
- **Logging.** Debug lines for incoming link request values and deferred key
  generation are removed; the link MTU signalling line moves to
  `LOG_PATHING`.

**Rust applicability:** Applicable, and the most invasive commit of the
range: the extension length is a wire format change, and every link cost was
a `u8`.

Interop consequence: the one-byte and two-byte extensions do not read each
other. A new parser takes the last 18 bytes of an old 17-byte extension, so
its marker check fails on the preceding app data byte (or the app data is
too short), and the announce is accepted as unstamped with the extension
left in its app data. The reverse holds on an old node. Stamped announces
therefore only interoperate between nodes at or after this commit. Releases
without destination stamping (1.5.x and earlier) are unaffected, and the
1.6.0 release does not emit destination stamps by default.

The new responder check is inverted as written: with `LR_STAMPS_ENFORCED`
it raises, and drops the request, exactly when the stamp *is* valid, and
accepts an insufficient one. The error message and the previous expression
both describe `not stamp_valid(...)`. Enforcement is off by default, so the
default behavior is unaffected.

**Decision (2026-10-30):** as for the commit 5 fallback, port the intent:
drop requests whose stamp is not valid for the destination's cost. This is a
deliberate divergence until upstream corrects or confirms the line. It is
not reported upstream: the maintainer has stated they do not want
LLM-assisted reports or contributions, so each audit rechecks the line
instead. `upstream_inverted_link_request_check_drops_valid_stamps`
(`rns-net/src/common/link_manager/tests.rs`) evaluates the upstream
expression on the same requests as the responder. On the wire it only matters to an enforcing
responder: an enforcing rns-rs node accepts sufficient stamps and drops
insufficient ones, where an enforcing `796ef2d4` Python node would do the
opposite.

**Local handling and evidence:**

- `constants::LR_COST_LENGTH = 2` (`EXT_PAYLOAD_LENGTH` 18).
  `rns_core::stamp::link_cost_ext_bytes` and `link_cost_from_ext_bytes`
  encode and decode the two bytes, and `ValidatedAnnounce::apply_stamp` reads
  `lr_cost` through the latter. `StampCost::from_fp_checked` rejects costs
  above the cap read off the wire.
- `lr_cost` is `Option<StampCost>` on `ValidatedAnnounce`, `ReceivedAnnounce`,
  the known destination state, events, `KnownDestination` and RPC entries.
  The file store writes a float, the SQLite columns are created (and added by
  the migration) as `REAL`, and both read integer costs of earlier versions
  as whole bits through `storage::stored_link_cost`. The RPC and the
  `/api/identity` JSON report a float.
- `LinkRequestCosts` holds `StampCost`; `RnsNode::set_link_cost` takes and
  returns `f64`, and `link_cost` returns `f64`. `rns_core::stamp::clamp_cost`
  mirrors `max(0, min(cost, cap))`, NaN to 0 and infinity to the cap, and is
  shared by `clamp_link_cost`, the `[stamps]` parser, `discovery_stamp_value`
  and `required_discovery_value`. `announced_link_cost` no longer truncates.
- `Destination::set_value` takes `f64`. The persisted stamp is reloaded only
  when `stamp_valid` at the effective target, which is the quantized target
  comparison.
- The responder check (`LinkManager`) drops a request when
  `link_request_stamp_valid` (new, `stamp_valid` over the request keys) is
  false, implementing the decision above.
- Discovery: `DiscoveryConfig::stamp_value`, the driver's required value,
  `generate_discovery_stamp` and `parse_interface_announce` take `StampCost`.
  The discovery runtime key `stamp_value` is a float (at most
  `STAMP_COST_CAP`). The removed `value < required_value` line had no Rust
  counterpart: validation was already `stamp_valid` only.
- The removed link debug lines have no Rust counterpart; Rust does not log
  the link MTU signalling.
- Tests: `link_cost_ext_bytes_round_trip_like_upstream` (bytes for 12.5 and
  14.2 as upstream builds them, the grid round trip, and the rejected
  encodings), `test_announce_stamp_with_one_byte_link_cost_is_not_stamped`,
  `link_cost_setter_clamps_like_upstream`, `stamps_section_costs_are_fractional`,
  the SQLite migration test (integer and out-of-range costs), and fractional
  costs in the existing link cost, stamper, storage, driver, e2e and Docker
  (`21_stamped_emission.sh` expects `lr_cost` 19.19921875) tests.
- `python_interop` reports Python's `Identity.LRCOSTLENGTH`. Against a
  one-byte release the Python-stamped test asserts the mixed-format behavior
  (accepted as unstamped, 17 extension bytes left in the app data, no link
  cost recorded) and the Rust-announced test skips. Both run in full against
  `796ef2d4` with fractional costs, 8.5 and 9.25.

**Final disposition:** Integrated, with the documented responder check
divergence.

### 10. `f57fa265` — Cleanup (defaults, default config, changelog)

**Upstream change:** `PR_COST` and `PR_VALUE` 19.8 → 15.8 and `LR_COST`
19.2 → 12.5. The default config gains a commented-out `[stamps]` section
listing the defaults (23.5, 25.0, 15.8, 15.8, 12.5, 15, 15) and `#####`
section separators; the `rnsd` example config shows the fractional
defaults. The changelog lists the stamp work, the stamper optimizations and
"various minor bugs".

**Rust applicability:** Applicable for the defaults and the example config.
The lower costs also shorten every grind: a stamped link request to a
destination that sets no cost now averages about 2^12.5 attempts, well below
the 15 s timeout even single-threaded. rns-rs generates no default config
file, so the new default config section has no counterpart; the changelog
is not vendored.

**Local handling and evidence:** `PATH_REQUEST_STAMP_COST` and
`PATH_REQUEST_STAMP_VALUE` are `cost_to_fp(15.8)` (4045/256) and
`LINK_REQUEST_STAMP_COST` is `cost_to_fp(12.5)` (3200/256), pinned in
`stamp_defaults_match_upstream_parameters`. `rnsd --exampleconfig` and
`docs/configuration.md` show the upstream defaults as fractional values, and
`parse_default_config` now includes the upstream default config's commented
`[stamps]` section and checks it leaves the defaults in place.
`21_stamped_emission.sh` expects the announced `lr_cost` of 12.5. The
dedicated link stamp threads of commit 5 stay: they cost nothing at the new
default and keep high per-destination costs fast.

**Final disposition:** Integrated.

### 11. `da027e9c` — Fixed pre-init link_id access

**Upstream change:** `Link.__str__` returns `"<pending link>"` while
`link_id` is still `None`. A stamped initiator link has no id until its
deferred keys are ground (commit 5's `STAMP_LRS` default), and logging such a
link raised.

**Rust applicability:** Structurally covered. The driver grinds stamped keys
before any link exists and only then calls `complete_create_link`, which
builds the link and its id together; ids are fixed `[u8; 16]` arrays and
never optional.

**Final disposition:** Structurally covered; mapping only.

### 12. `2e6963c3` — Updated changelog

**Upstream change:** `Changelog.md` gets the 1.6.0 release notes: the SQLite
storage backend, the memory rework, path table sharding, and the phased
network stamp rollout (1.6.0 verifies without enforcing and stamps link
requests to destinations that announce a cost, 1.6.1 enables emission,
1.6.2 enforcement). It adds "cost-aware interface discovery and
auto-connects" and moves the 1.5.7 entry below the verification
instructions. Still no version bump or tag.

**Rust applicability:** Non-runtime. The changelog is not vendored. The
rollout matches the defaults already integrated, and the cost-aware
discovery entry is the code of commit 13.

**Final disposition:** Non-runtime; mapping only.

### 13. `9b464382` — Added per-interface destination and PR cost configuration

**Upstream change:**

- Interface options `destination_cost` and `pr_cost` (`as_float`, clamped to
  `0..=STAMP_COST_CAP`) set `Interface._destination_cost` / `_pr_cost`. The
  `destination_cost` and `pr_cost` properties fall back to
  `Transport.DESTINATION_COST` / `PR_COST`. Spawned Auto, Backbone, I2P, TCP
  server and Weave interfaces copy them from their parent.
- `Identity.validate_announce` defaults `required_value` to
  `packet.receiving_interface.destination_cost` (else `DESTINATION_COST`), and
  `Transport.inbound` validates path request stamps at
  `packet.receiving_interface.pr_cost`.
- Discovery announces carry `DST_COST` (0xFB) and `PR_COST` (0xFA), the
  quantized costs of the announced interface. The handler parses them with
  `quantize_cost` into the `dst_cost` / `pr_cost` info keys. Auto-connect
  skips an interface whose `dst_cost` exceeds the local
  `quantize_cost(DESTINATION_VALUE)` or whose `pr_cost` exceeds
  `quantize_cost(PR_VALUE)`, a missing cost counting as 0.
  `AUTOCONNECT_MIN_V` rises from 1.5.2 to 1.5.7.
- Decode failures log "Could not decode discovered interface".

**Rust applicability:** Applicable. The costs are new configuration, the
validation sites move from node-wide to per-interface costs, and the
discovery fields are an additive wire change that older parsers ignore.

**Local handling and evidence:**

- `rns_core::transport::types::InterfaceStampCosts` (two optional
  `StampCost`s with fallback accessors) is a new `InterfaceInfo` field. The
  engine validates announce stamps at the receiving interface's
  `destination_cost` and path request stamps at its `pr_cost`, falling back to
  `StampRequirements`.
- `node::parse_interface_stamp_costs` reads the options (`as_float`,
  `clamp_cost`; a non-number is an interface configuration error, as
  ConfigObj raises). `InterfaceConfig`, `StartContext`, `StartedInterface`
  and `DynamicInterfaceTemplate` carry the costs, and backbone peer pool
  candidates keep them. Spawned interfaces inherit them through the
  template and through `handle_dynamic_interface_up_event`, the central
  parent-to-child copy that also serves Weave peers. `DiscoveryConfig` keeps
  the interface's costs for its announces.
- `InterfaceAnnouncer::pack_interface_info` adds `DST_COST` and `PR_COST` as
  floats, resolving costs the interface does not set against the node's
  current `StampRequirements` (set before each announce).
  `parse_interface_announce` reads them, and rejects an announce whose cost
  is not a finite number, as upstream's `quantize_cost` raises.
  `DiscoveredInterface::dst_cost` / `pr_cost` are persisted in the discovery
  store and reported over RPC (`dst_cost`, `pr_cost`).
- `discovered_costs_affordable` gates discovery-origin backbone peer pool
  candidates against the stamper's `destination_value` and
  `path_request_value`, with missing costs as 0.
  `AUTOCONNECT_MIN_VERSION` is 1.5.7 for `RNS`; rns-rs announcers remain
  exempt from the version check.
- The decode-failure wording has no Rust counterpart; the parser's
  rejections log their own reasons.
- Tests: `enforced_announce_stamps_use_the_receiving_interface_cost`,
  `enforced_path_request_stamps_use_the_receiving_interface_cost`,
  `interface_stamp_costs_are_fractional_and_clamped`, the static registration
  and dynamic inheritance tests (both now check the costs),
  `announcer_packs_the_interface_stamp_costs`,
  `parse_reads_announced_stamp_costs`, the discovery storage round trip,
  `discovered_peer_pool_requires_affordable_stamp_costs`, and the version
  bounds in `discovered_peer_pool_requires_verified_implementation_unless_overridden`.
  The cached discovered peers of two e2e peer pool tests announce 1.5.7
  instead of 1.5.5, which no longer qualifies.
- Docs: per-interface costs in `docs/configuration.md`, announced costs and
  the auto-connect gate in `docs/interface-discovery.md`.

**Final disposition:** Integrated.

### 14. `1a6e26ac` — Cleanup (whitespace)

**Upstream change:** removes trailing whitespace from a blank line after the
`ifac_size` option parsing in `Reticulum.py`.

**Rust applicability:** Non-runtime.

**Final disposition:** Non-runtime; mapping only.

### 15. `5b2b8afb` — Fixed missing interface parameter inheritances

**Upstream change:** configured I2P peers are spawned on a thread 1.5 s after
the parent starts, so they see the attributes `Reticulum.py` applies to the
parent after construction, and they now inherit `IN`/`OUT`, mode, bitrate,
`recursive_prs`, gravity, `HW_MTU`, `announces_to_internal` /
`announces_from_internal`, `announce_cap`, the ingress and egress control
parameters, the announce rate parameters and the stamp costs; a failing peer
is logged instead of aborting the others. Accepted I2P peers also take `IN`/
`OUT`, `announces_*`, `announce_cap` and `recursive_prs` from the parent,
and Weave peers `announces_*`, `announce_cap`, `recursive_prs` and the egress
control parameters. The changelog adds "path retainment prioritization for
slow interfaces" and this fix.

**Rust applicability:** Structurally covered. rns-rs does not copy fields
per interface class. Children of listener interfaces (I2P, TCP and Backbone
servers, Auto, local) are registered through `DynamicInterfaceTemplate`,
which applies mode, gravity, `recursive_prs`, `announces_*`, the stamp costs
and IFAC, while the factory hands them the parent's ingress control (which
includes the egress parameters). Children of registered parents (Weave
peers) also pass through `handle_dynamic_interface_up_event`, which copies
the same set plus `announce_cap` and the announce rate parameters. The
remaining fields have no per-interface configuration in rns-rs: I2P bitrate
and hardware MTU are fixed, `announce_cap` and the announce rate parameters
come from node-wide defaults or runtime keys, and I2P peers are always in and
out capable, as the upstream parent is once configured. The configured I2P
peers start with the interface, after its settings are known, so the 1.5 s
delay has no counterpart. The changelog's path retainment entry describes
behavior from the earlier, already audited range.

**Final disposition:** Structurally covered; mapping only.

### 16. `c1472014` — Added app_flag signalling to resource advertisements

**Upstream change** (`Examples/Resource.py`, `RNS/Link.py`, `RNS/Packet.py`,
`RNS/Resource.py`; no dependency on earlier unintegrated commits):

- `Resource(..., app_flag=False)` stores an application flag, packs it as bit 6
  of the advertisement flags (`self.a << 6`), passes it to every following
  segment, and sets `resource.app_flag` from the received advertisement. The
  example sets and logs it.
- `ResourceAdvertisement(..., mdu=None)` defaults to `Link.MDU`; the sender
  passes `self.link.mdu` for the first advertisement and its retries. When the
  packed advertisement exceeds that MDU, it is packed again with `m = b""`.
- A new request flag `HASHMAP_IS_EMPTY = 0xFE`. The receiver's adv-time
  hashmap update no longer cancels on zero hashes for segment 0, and
  `request_next` sends `0xFE` with no last map hash and no part hashes while
  `hashmap[0]` is unknown, then waits for an HMU. The sender treats `0xFE` as
  a hashmap request without the 4-byte last map hash, skips the search
  (`search_start = search_end = 0`, so `part_index` stays at the receiver's
  minimum consecutive height) and the alignment check, and sends that segment.
- `Link.MDU`, `link.update_mdu` and `Packet.ENCRYPTED_MDU` use
  `AES256_BLOCKSIZE` instead of `AES128_BLOCKSIZE`. Both are 16, so no value
  changes.

**Rust applicability:** Needs port. rns-rs ignored bit 6, and its receiver
answered an advertisement without a hashmap with `0xFF` and a zero last map
hash, which the upstream sender cannot match: a Python sender on a link with
an MDU below the advertisement size could not complete a transfer to rns-rs.
rns-rs senders also never deferred the hashmap, so on such a link their
advertisement exceeded the MDU.

**Implementation:**

- rns-core: `AdvFlags::app_flag` (bit 6), `RESOURCE_HASHMAP_IS_EMPTY`,
  `ResourceAdvertisement::pack_for_mdu`, `ResourceSender::advertisement_mdu`
  (default `LINK_MDU`) used by every advertisement, the `0xFE` request in
  `ResourceReceiver::request_next` and its handling in
  `ResourceSender::handle_request`/`build_hmu`, and `app_flag` on
  `ResourceAction::DataReceived` (carried through `AssemblyData`, so the
  assembly worker keeps it).
- rns-net: every sender, including stream segments, takes the flag and the
  link's current MDU (`configure_sender`). The flag reaches
  `LinkManagerAction::ResourceReceived`, disk-backed `ReceivedResourceFile`
  and split Resources (the last segment's flag, as Python reports the
  concluding segment's). New additive API: `ResourceSendOptions`,
  `NodeHandle::send_resource_with_options` and
  `send_resource_reader_with_options`, `LinkManager::send_resource_with_options`
  and `send_resource_stream_with_options`, and
  `Callbacks::on_resource_received_with_app_flag`, whose default forwards to
  `on_resource_received`, so existing callbacks are unchanged. Request and
  response Resources send the flag clear, as upstream.
- `docs/protocol-spec.md` documents bit 6, the deferred hashmap and `0xFE`.
- Not exposed: the rns-ctl HTTP/WebSocket resource events and send endpoint
  keep their fields; they can add the flag when a client needs it.

**Evidence:** `advertisement_too_large_for_link_mdu_defers_the_initial_hashmap`
(fails on the old receiver: the first request is `0xFF`),
`advertisement_within_link_mdu_keeps_its_hashmap`,
`app_flag_reaches_the_receiver`, `test_adv_flags_app_flag_is_bit_6`,
`resource_app_flag_is_advertised_and_delivered`,
`split_resource_segments_all_carry_the_app_flag`, and
`python_rns_bidirectional_tcp_interop`, which now sends a flagged Resource
each way: Python at `fe2fe94d` receives `app_flag = True` and its flagged
Resource arrives flagged; Python at the baseline sends the bit clear and has
no attribute for it. The deferred hashmap has no live Python case: a Python
advertisement fits the default link MDU (431 bytes) and only links with a
smaller negotiated MTU defer it.

**Final disposition:** Integrated.

### 17. `9152bc13` — Added app_flag getter

**Upstream change** (`RNS/Resource.py`): `ResourceAdvertisement.app_flag_set()`
returns bit 6 of the advertisement flags. Under `ACCEPT_APP`, `Link.py` passes
the unpacked `ResourceAdvertisement` to the application's resource callback,
so the getter lets an application decide acceptance by the flag.

**Rust applicability:** Needs port. rns-rs asks the application through
`Callbacks::on_resource_accept_query`, which carried the hash, the transfer
size and the metadata flag but not the application flag.

**Implementation:** `ResourceAdvertisement::app_flag_set`;
`LinkManagerAction::ResourceAcceptQuery` carries `app_flag` from the
receiver's advertised flags, and the driver calls the new
`Callbacks::on_resource_accept_query_with_app_flag`, whose default forwards
to `on_resource_accept_query`.

**Evidence:** `resource_accept_query_reports_the_app_flag` (both flag values,
from the advertisement getter to the accept query).

**Final disposition:** Integrated.

### 18. `81b6ba36` — Enabled new stamp job runner on Android

**Upstream change** (`RNS/Stamps.py`): `job_android` now dispatches to
`job_android_persistent` (forked worker processes sharing an `mmap` stop flag
and a manager dict) when `ANDROID_USE_PERSISTENT` is set, which it is, and
keeps the previous runner as `job_android_legacy`. Both runners use PyNaCl's
SHA-256 only when `ANDROID_PREFER_NACL` is set (also on). The persistent
runner's progress message names the stamp cost.

**Rust applicability:** Structurally covered. The Android runners choose how
Python spreads the grind across processes on that platform; the stamp,
workblock, target and validity are unchanged. rns-rs has no per-platform
runner: `rns_net::stamps::generate_stamp_until` grinds on the rayon pool and
`generate_stamped_link_keys` on one scoped thread per available core, on every
target including Android, with the same `rns_crypto` hash.

**Final disposition:** Structurally covered; mapping only.

### 19. `2ef855c8` — Fixed log formatting

**Upstream change** (`RNS/Stamps.py`): the persistent Android runner's
progress message added in commit 18 printed `stamp_cost`, the fixed-point
integer; it now prints `cost_from_fp(stamp_cost)`.

**Rust applicability:** Structurally covered. rns-rs carries costs as
`StampCost`, whose `Display` formats `as_f64()`, so any logged cost is the
fractional cost. The mapping adds `stamp_cost_displays_the_cost_not_its_fixed_point`
to pin that.

**Final disposition:** Structurally covered.

### 20. `1ee89ad8` — Fixed cull entry index

**Upstream change** (`RNS/Transport.py`): the unused path pool entries are
`(slow, path_expiry, destination_hash)` tuples. When the pool exceeded
`PATH_POOL_UNUSED_TARGET`, the cull appended `cull_entry[1]`, the expiry
timestamp, to `stale_paths`, so the removal loop never matched a destination
and the pool was not reduced. It now appends `cull_entry[2]`.

**Rust applicability:** Structurally covered. `cull_path_table` collects
`(slow, expires, destination, next_hop)` and removes the selected paths by
destination and next hop, so it never had the wrong-field removal; the
ordering (fast before slow, earliest expiry first) is already pinned by
`unused_pool_cull_removes_fast_interface_paths_before_slow_ones` and
`unused_path_pool_order_is_by_expiry_not_insertion`. The mapping adds
`unused_pool_cull_removes_the_selected_destinations`.

**Final disposition:** Structurally covered.

### 21. `eab2983b` — Fixed invalid schema constraint

**Upstream change** (`RNS/Storage.py`): the `known_destinations` table is
created with `packet_hash BLOB` instead of `BLOB NOT NULL`. Python stores
entries without a packet hash, such as legacy entries whose layout has none,
and those inserts failed against the constraint. Existing tables keep the
constraint until commit 23. The schema version stays 2.

**Rust applicability:** Needs port. rns-rs shares the file name and layout
(`storage_sqlite.rs`) and created the column `NOT NULL`, so a Python process
using an rns-rs-created database could not store such entries.

**Implementation:** `create_schema` declares `packet_hash BLOB`. rns-rs never
reads the column and keeps writing 32 zero bytes, which stays valid on tables
that still carry the constraint.

**Evidence:** `sqlite_new_schema_allows_a_missing_packet_hash` (the column has
no `NOT NULL` in a new database, and a Python-style row with a `NULL` packet
hash loads).

**Final disposition:** Integrated.

### 22. `d45a5860` — Cleanup

**Upstream change** (`RNS/Storage.py`): a comment above the version 2
migration: "Pre-release migrations, will be folded into finalized schema
befor 1.6.0 release". No executable line changes.

**Rust applicability:** Non-runtime. The mapping records the same note at
`create_schema`, since the native migrations mirror upstream's and must be
rechecked when upstream finalizes the schema.

**Final disposition:** Non-runtime.

### 23. `fe2fe94d` — Pre-release migrations

**Upstream change** (`RNS/Storage.py`): after the version 2 step, databases
below version 3 run `ALTER TABLE known_destinations ALTER COLUMN packet_hash
DROP NOT NULL`, and the version becomes 3. Any failure in the migrations is
now logged at `LOG_CRITICAL` with instructions to delete the
`known_destinations.db*` files, followed by `RNS.panic()`.

SQLite has no `ALTER COLUMN` (the statement is a syntax error on SQLite
3.45.1), so the step fails on every existing version 1 or 2 database:
Python at `fe2fe94d` exited with status 255 opening a version 2 database
built like Python's own. Only new databases (version 0) reach version 3.
Upstream marks these migrations as pre-release, to be folded into the final
1.6.0 schema (commit 22), so this is not reported, consistent with this
audit's other unreported upstream defects.

**Rust applicability:** Needs port, with a deliberate divergence. Following
the statement as written would make rns-rs fail on every existing database,
and staying at version 2 would make a shared file trip Python's failing step.
The native port implements the intended end state.

**Implementation:** `create_schema` runs in a `BEGIN IMMEDIATE` transaction.
Below version 3 it rebuilds `known_destinations` (create
`known_destinations_v3` with the nullable column, copy the named columns,
drop the old table, rename), which also restores Python's column order after
the version 2 `ADD COLUMN`. It writes `user_version` 3 only when the stored
version is lower, so a newer release's version is kept. The operator runbook
records the rollback behavior.

**Evidence:** `sqlite_migrates_v2_schema_by_rebuilding_without_not_null`
(rows, column order and the 32-byte packet hash preserved, constraint
dropped, reopen is a no-op), `sqlite_keeps_a_newer_schema_version`, and
`sqlite_migrates_v1_schema_and_adds_lr_cost` (now ends at version 3). Against
Python at `fe2fe94d` (`RNS.Storage.KnownDestinationsStore` from the
disposable worktree): a version 2 database exits with status 255; the same
database after the rns-rs migration opens at version 3 and loads its row; a
new rns-rs database opens at version 3.

**Final disposition:** Integrated (divergence: completes the migration
upstream's statement cannot run).

### 24. `f1fc51ba` — Cleanup (migration transaction)

**Upstream change** (`RNS/Storage.py`): the pre-release migrations of
`KnownDestinationsStore.__create_schema` run between an explicit `BEGIN` and
`COMMIT`, so the `ALTER TABLE` steps and the `user_version` write apply
together.

**Rust applicability:** Structurally covered. The commit 23 port already
wraps `migrate_schema` in a `BEGIN IMMEDIATE` transaction in
`create_schema` and rolls it back on any error, which is atomic and also
excludes a second process between the version read and the version write.

**Final disposition:** Structurally covered; mapping only.

### 25. `1d9067c3` — Improved storage error handling

**Upstream change** (`RNS/Storage.py`): `KnownDestinationsStore.apply` runs
each batched statement through `__wrap_exec`, which executes 4096-row chunks
in a `SAVEPOINT`. On `IntegrityError` or `DataError` it rolls the chunk back
and retries row by row, each in its own savepoint, collecting the rows that
still fail. Rejected known destinations and ratchets are quarantined and
logged once at `LOG_ERROR`; quarantined entries are skipped by later flushes
until `mark_dirty`, `mark_deleted`, `remember_ratchet` or `remove_ratchet`
touches them again. Other exceptions still roll back the whole transaction,
re-mark everything dirty and propagate. The returned count excludes
rejects. `RNS` is imported at module level instead of inside methods.

**Rust applicability:** Needs port. `save_all` replaces the stored snapshot
in one transaction, so a single destination that SQLite rejects (for
example a NaN timestamp, which SQLite binds as NULL against
`last_heard NOT NULL`) failed every later save and left the database
frozen at its last good snapshot.

**Implementation:** `save_all` writes each destination and its
`known_destination_meta` row in a savepoint. A failure whose SQLite code is
`ConstraintViolation`, `TypeMismatch` or `TooBig` (the codes Python maps to
`IntegrityError` and `DataError`) rolls back only that savepoint; the
destination is left out of the snapshot, logged once at error level, and
remembered in the store's rejected set so repeated failures are not logged
again. Any other error aborts the save as before. The count returned
excludes rejected destinations. rns-rs writes per destination rather than in
4096-row chunks, so there is no chunk retry. Divergence: rns-rs saves whole
snapshots, so a rejected destination is retried on every save instead of
waiting for an update to clear a quarantine; a valid update heals it either
way, and the log stays one line per rejection. Ratchets are written one row
per `RatchetStore::remember` call, so a rejected ratchet already fails alone.

**Evidence:** `sqlite_save_skips_a_rejected_destination_and_saves_the_rest`
(two of three destinations saved, the rejected one kept out across a second
save, then saved once valid and removed from the rejected set).

**Final disposition:** Integrated (divergence: retried every save rather
than quarantined until updated).

### 26. `c4ed59be` — Cleanup (release database format)

**Upstream change** (`RNS/Storage.py`, `RNS/Transport.py`): the
pre-release migrations are removed. `__create_schema` logs a warning and
drops `known_destinations` when `user_version` is above 0 ("Pre-release
database detected, rebuilding known destinations DB to release format",
marked to be removed in 1.6.1), recreates it with the final columns
(nullable `packet_hash`, `lr_cost` before `identity_hash`), and writes
`user_version` 0 in a `BEGIN`/`COMMIT` block that holds no migrations yet. A
failure there is logged at `LOG_CRITICAL` but no longer panics. The
`ratchets` table is kept. In `Transport.py` the "Loaded path table entry"
message moves to `LOG_EXTREME`, the reconstruction failure messages are
reformatted, and "Starting announce stamper worker" becomes "Starting stamp
worker".

This supersedes commit 23's version 3, and with it the `ALTER COLUMN`
statement SQLite rejects: Python at `6927c3c5` opens every earlier database.

**Rust applicability:** Needs port. rns-rs wrote version 3, which Python now
treats as pre-release and drops; staying there would also leave the two
implementations disagreeing about the release version.

**Implementation:** `SCHEMA_VERSION` is 0. A database at version 1, 2 or 3
is rebuilt in the existing `BEGIN IMMEDIATE` transaction: version 1 first
gains `lr_cost`, then every pre-release version is copied by column name into
`known_destinations_release` with the final schema, the old table dropped,
the new one renamed, and `user_version` set to 0. A new database stays at 0
without a write. A version above 3 is treated as written by a newer release
and left alone, so a later upstream migration is not undone; this needs a
recheck when 1.6.1 removes the pre-release cleanup. rns-rs already falls
back and logs when the store cannot be opened, so there is no panic to
remove. Of the `Transport.py` messages, only the stamper's has an rns-rs
counterpart (`rns_net::stamper`), now "Starting stamp worker"; rns-rs does
not log per path table entry when restoring transport state. The operator
runbook's rollback note describes version 0.

Divergence: upstream drops a pre-release table and relearns destinations
from announces; rns-rs keeps the rows. The result is the release format
either way, so Python opens an rns-rs database without rebuilding it.

**Evidence:** `sqlite_rebuilds_a_v2_database_into_the_release_format` (row,
32-byte packet hash and column order kept, constraint dropped, version 0,
reopen is a no-op), `sqlite_rebuilds_a_v3_database_into_the_release_format`,
`sqlite_keeps_a_version_above_the_pre_release_range`,
`sqlite_migrates_v1_schema_and_adds_lr_cost` (ends at version 0) and
`sqlite_new_schema_allows_a_missing_packet_hash` (a new database is at
version 0). Against Python at `6927c3c5` (`RNS.Storage.KnownDestinationsStore`
from a disposable worktree): a version 2 database migrated by rns-rs opens
at version 0 with its row and no rebuild warning; the same database opened
directly by Python is dropped to zero rows with the warning; new databases
from either side open on the other at version 0, and a database Python
rebuilt opens in rns-rs.

**Final disposition:** Integrated (divergence: pre-release rows are kept).

### 27. `21170877` — Added stamp cost display to utilities

**Upstream change:**

- `RNS/__init__.py`: `prettycost(value)` returns `"?"` for `None` or a
  non-number, otherwise `quantize_cost(value)` (rounded onto the 1/256 cost
  grid and clamped to `STAMP_COST_CAP`) with three decimals.
- `RNS/Reticulum.py`: each path table RPC entry gains `value` (the known
  destination's stamp value, entry 6) and `lr_cost` (entry 7), both `None`
  when the destination is not known.
- `RNS/Utilities/rnpath.py`: `rnpath -t` prints each path as
  `<hash> {hops:>3}h via <via> on <interface> expires in <compact time>
  (dv:<value>/lc:<lr_cost>)`, reading `path["value"]` and `path["lr_cost"]`
  directly; the usage suffix is computed but no longer printed.
- `RNS/Utilities/rnstatus.py`: a discovered interface's detail view prints
  `Stamp Value` after `Transport`, formatted with `prettycost`, followed by
  `Costs        : Dst <dst_cost>, PR <pr_cost>` when the info has both
  `dst_cost` and `pr_cost` keys; the table view's value column uses
  `prettycost` too.
- `RNS/Discovery.py`: the "Discovered … with stamp value" debug message
  calls `RNS.prettystampval`, which does not exist (fixed to `prettycost` by
  commit 29).

**Rust applicability:** Needs port. Python's `rnpath -t` against an rns-rs
shared instance raised `KeyError: 'value'` at `6927c3c5` (reproduced with
the new interop test), so the RPC keys are an interop requirement. The
display changes apply to the native `rnstatus` and `rnpath`.

**Implementation:**

- `PathTableEntry` gains `stamp_value` and `lr_cost`, filled by the driver's
  path table query from `known_destinations`. The RPC pickle always carries
  `value` and `lr_cost`, as floats or `None`, and `GET /api/paths` reports
  them as `value` and `lr_cost` (null when unknown).
- `rns_cli::format::prettycost` quantizes through `StampCost::from_f64`
  (upstream's `cost_to_fp`) and prints three decimals. Rust's `{:.3}`
  matches Python's formatting on all 25,601 grid values from 0 to 100,
  including the 800 exact ties, which both round half to even.
- `rnstatus`: the discovered interface detail view moves `Stamp Value` after
  `Transport`, prints it with `prettycost`, and adds the `Costs` line when
  the daemon reports both keys (a missing cost prints `?`, as upstream). The
  table view uses `prettycost`. An integer value from an older daemon prints
  as `24.000`.
- `rnpath`: the native table keeps its own columns (and the usage suffix)
  and appends upstream's `(dv:<value>/lc:<lr_cost>)`, with `?` when a daemon
  does not report a key.
- rns-rs has no "Discovered … with stamp value" log; see commit 29.

**Evidence:** `query_path_table` (unstamped announce reports value 0 and no
cost, a set value and cost are reported, both `None` once the destination
is no longer known), `path_table_pickle_carries_stamp_value_and_lr_cost`,
`prettycost_quantizes_clamps_and_rounds_like_upstream` (pinned to Python's
output), `discovered_stamp_value_prints_like_python_prettycost`,
`discovered_costs_need_both_keys_and_print_unknown_as_question_mark`,
`rnpath_path_costs_use_upstream_notation`. Live:
`python_rnpath_lists_rust_path_table` passes against Python at `6927c3c5`
(the line ends `(dv:<value>/lc:?)`) and at the baseline `5d38ce30`, and
fails with `KeyError: 'value'` against `6927c3c5` when the two RPC keys are
removed.

**Final disposition:** Integrated.

### 28. `af4504d6` — Cleanup (loaded stamp log)

**Upstream change** (`RNS/Destination.py`): the `LOG_DEBUG` message
"Loaded stamp with value … for …", logged when a destination finds a
persisted stamp at construction, formats the value with `RNS.prettycost`.

**Rust applicability:** Non-runtime. rns-rs has no counterpart message:
`ensure_destination_stamp` and the announce path reuse a persisted stamp
without logging and only log a newly generated one. Stamp handling is
unchanged.

**Final disposition:** Non-runtime; mapping only.

### 29. `e64ce995` — Cleanup (discovered interface log)

**Upstream change** (`RNS/Discovery.py`): the `LOG_DEBUG` message
"Discovered <type> <hops> hop(s) away with stamp value …" calls
`RNS.prettycost` instead of `RNS.prettystampval`. The latter does not
exist, so at commit 27 the f-string raised `NameError` in
`InterfaceDiscovery.interface_discovered` regardless of log level. Its outer
handler logged "Error processing discovered interface data" and returned, so
every discovered interface was dropped before being stored or
auto-connected; this commit fixes that.

**Rust applicability:** Non-runtime. rns-rs does not log each discovered
interface with its stamp value (it logs its own generated discovery stamp
and rejections; see commit 30), and the commit 27 defect never existed in
the port.

**Final disposition:** Non-runtime; mapping only.

### 30. `22bf35d5` — Cleanup (insufficient discovery stamp log)

**Upstream change** (`RNS/Discovery.py`): `InterfaceAnnounceHandler` logs
"Ignored discovered interface with insufficient stamp value …" with the
value formatted by `RNS.prettycost` instead of `str()`.

**Rust applicability:** Needs port. rns-rs logs the same diagnostic at debug
level when a discovery announce's stamp value is below the required value,
and printed the value with `StampValue`'s `Display` (`7.25`).

**Implementation:** `rns_crypto::stamp_value::pretty_cost` holds the
`prettycost` formatting (quantize and clamp through `StampCost::from_f64`,
three decimals) so `rns-net` can use it; `rns_cli::format::prettycost` from
commit 27 now calls it for its numeric case. `insufficient_stamp_diagnostic`
prints the value with it. The "previously discovered" variant carries no
value, as upstream's.

**Evidence:** `insufficient_stamp_diagnostic_includes_calculated_value` (now
`7.250`, matching `RNS.prettycost(7.25)` at `6927c3c5`) and
`pretty_cost_matches_upstream_prettycost`.

**Final disposition:** Integrated.

### 31. `6927c3c5` — Cleanup (rnpath quoting)

**Upstream change** (`RNS/Utilities/rnpath.py`): the path table line added
in commit 27 used double-quoted subscripts (`path["hops"]`) inside a
double-quoted f-string; they become single-quoted, and the commented-out
previous `print` is removed. Reusing the enclosing quote inside an f-string
is only valid from Python 3.12 (PEP 701), so from commit 27 to commit 30
`rnpath.py` would not compile on older interpreters. This follows from the
grammar; only Python 3.12 was available here, so it was not reproduced.

**Rust applicability:** Non-runtime. The output is unchanged, and the native
`rnpath` (commit 27) has no counterpart to the quoting.

**Final disposition:** Non-runtime; mapping only.

### 32. `263dc6ba` — RPC error handling

**Upstream change** (`RNS/Reticulum.py`): `rpc_loop` closes the client
connection in a `finally` block instead of at the end of the `try`, so a
request whose handling raises no longer leaves its connection open.

**Rust applicability:** Structurally covered. `handle_connection` takes the
stream by value and every return, including each `?` on a failed
authentication, decode, query or send, drops it, which closes the socket.

**Evidence:** `rpc_connection_closes_after_a_failed_request` (the driver is
gone, the `path_table` query fails with `BrokenPipe`, and the client reads
end of stream).

**Final disposition:** Structurally covered.

### 33. `0cc6f5ae` — Announce validation caching

**Upstream change:**

- `RNS/Identity.py`: `validate_announce` keeps two 128-entry caches keyed by
  packet hash. A cached invalid result returns its signal (`no_stamp`,
  `blackholed`) or `False`; an `invalid_stamp` result is re-validated when
  the receiving interface's destination cost is at or below the cached
  stamp value. A cached valid result skips validation and only re-remembers
  the destination when it is no longer known (a path culled meanwhile). To
  cache that value, the stamp value is now computed before the cost check,
  so an announce with an insufficient stamp that is accepted while stamps
  are not enforced is remembered with its real value instead of 0.
- `RNS/Transport.py`, `RNS/Discovery.py`: both caches are cleared whenever
  the blackhole list changes. The local-client rebroadcast, the answer to a
  waiting discovery path request and the announce handler callbacks now
  stop when `Identity.recall` returns nothing because the destination was
  culled in the meantime.

**Rust applicability:**

- The recorded value is observable: it reaches the known destination, the
  path table RPC `value`, `rnstatus`, `rnpath` and `recall_stamp_value`.
  rns-rs recorded 0 for an insufficient stamp. Needs port.
- The positive cache is covered by `AnnounceSignatureCache`, which skips
  only the signature check of an identical announce. The blackhole and
  stamp checks run on every copy, so nothing needs clearing when the
  blackhole list changes.
- The negative cache only saves the signature check of a repeated invalid
  announce; the outcome is the same. Not ported (performance only, no
  protocol invariant).
- The culled-identity aborts have no counterpart: the engine builds the
  local-client copy and the path request answer from the received packet,
  and announce callbacks receive the validated announce, without recalling
  an identity.

**Implementation:** `ValidatedAnnounce::apply_stamp` computes the stamp
value before the cost check and keeps it for an invalid stamp. The stamp
still stays in the app data and the link request cost is still not
recorded. `docs/configuration.md` says so.

**Evidence:** `test_announce_stamp_below_required_value_is_kept_invalid_and_valued`
(fails on the previous code with value 0).

**Final disposition:** Integrated. Divergence: no negative cache.

### 34. `ade030ad` — Announce validation caching

**Upstream change** (`RNS/Identity.py`): with stamps enforced, a cached
valid announce is re-checked against the receiving interface's destination
cost (or the caller's `required_value`), returning `no_stamp` or
`invalid_stamp` when it falls short, so an announce first accepted on a
cheap interface is still rejected on a dearer one.

**Rust applicability:** Structurally covered. `process_verified_announce`
applies the stamp to every copy with that copy's interface cost, whether
the signature check came from the cache or not.

**Evidence:** `enforced_announce_stamps_are_rechecked_on_a_signature_cache_hit`:
the same announce, its signature cached, is accepted again on a zero-cost
interface and rejected on one at the cost cap.

**Final disposition:** Structurally covered.

### 35. `825c2e19` — Added basic destination type filtering

**Upstream change:**

- `RNS/Transport.py`: `blocked_destination_types`,
  `allowed_destination_types`, `client_destination_types` (per type, the
  requesters asking for it) and `required_destinations_only`. In `inbound`,
  right after the hop and packet filters, an announce whose name hash is
  blocked is dropped; with `required_destinations_only`, it is dropped
  unless its type is allowed or wanted, or it arrived with zero hops from a
  local client or from the shared instance. A name hash shorter than 10
  bytes is a protocol violation. `block_destination_type` also removes the
  type's requesters; `_wants_destination_type` refuses a blocked type;
  `_unwants_destination_type` returns whether the requester had registered
  it and drops a type without requesters; `_unwants_all_destination_types`
  withdraws every type of a requester.
- `RNS/Reticulum.py`: the `[filter]` section (`required_only` with
  `as_bool`, `ignored_types` and `allowed_types` with `as_list`); RPC calls
  `wants_destination_type`, `unwants_destination_type` and
  `unwants_all_destination_types` carrying `requester` and an unchecked
  `signature`; `Reticulum.wants_destination_type` and friends, which on a
  shared instance client register locally and over RPC (returning the RPC
  answer, `False` on failure); `required_announces_only`, for shared
  instance clients only; `unwants_all_destination_types` in the exit
  handler; the get-RPC calls return `None` or `[]` on failure.
- `RNS/Destination.py`: `Destination.name_hash(full_name)`.
- `RNS/Discovery.py` and the utilities: the blackhole updater, `rnstatus`,
  `rnpath`, `rncp`, `rnx`, the `rnsh` initiator and `rngit` call
  `wants_destination_type` for the types they need.

**Rust applicability:** Needs port, in four parts: the ingress filter and
`[filter]` (configuration compatibility), the RPC calls (Python utilities
at `825c2e19` send them to an rns-rs shared instance; without them a
filtering rns-rs instance drops the announces those clients need), the
native API, and client registration (rns-rs utilities under a filtering
shared instance).

**Implementation:**

- `rns_core::transport::destination_filter`: `DestinationTypeFilter` and
  `destination_type(full_name)`, the name hash of the full name as given
  (Python splits at the dots and joins it back unchanged). The engine
  checks it in `handle_decoded_inbound_with_announce_queue` right after
  `prepare_decoded_packet` (hop and packet filters), before deduplication,
  forwarding, verification or queueing. The zero-hop exception uses the
  local client flag, since local client hops are not incremented here. A
  short announce is left to announce unpacking, which already reports a
  protocol violation.
- `[filter]` parses into `FilterSection`, applied when the node starts.
- The RPC handlers accept the three calls with a `requester` byte string and
  ignore `signature`, and answer `True` or `False`. The driver logs the
  registrations at debug level, as upstream.
- `RnsNode::wants_destination_type`, `unwants_destination_type`,
  `unwants_all_destination_types` and `required_announces_only`. The
  requester is a random identity hash per node (upstream's
  `Transport.application_identity`). `connect_shared_from_config` takes the
  shared instance's RPC key from `storage/transport_identity` (only an
  existing one; no identity is created) and the client withdraws its
  registrations on shutdown.
- `rncp` and `rnx` clients, the `rnsh` initiator, `remote_query` and
  `RemoteManagementClient` register their types. `remote_query` now uses
  `connect_shared_from_config`, which parses the same config.
  `RemoteManagementClient` registers both management types for `rnstatus`
  and `rnpath`; upstream `rnstatus` registers only
  `rnstransport.remote.management`.
- `docs/configuration.md` documents `[filter]`.

Not ported: the blackhole updater registration (rns-rs has no blackhole
updater) and `rngit` (no counterpart). The get-RPC error handling is client
side; rns-rs utilities already report RPC failures.

**Caveats:**

- rns-rs's RPC client speaks TCP only. Against a Python shared instance
  serving RPC on its default Linux abstract socket, registration fails (it
  is logged at debug level and returns `false`), so rns-rs clients under
  such an instance with `required_only` do not receive the types they
  need. Registration with an rns-rs shared instance, or a Python one using
  TCP, works.
- Registrations are kept in memory until withdrawn, as upstream; a client
  that is killed leaves them behind until the shared instance restarts.

**Evidence:** `destination_filter` unit tests,
`blocked_destination_types_are_dropped_at_ingress`,
`required_only_admits_allowed_wanted_and_own_local_destination_types`,
`filter_section_parses_every_option` (and its default and invalid-value
tests), `destination_type_rpc_calls_reach_the_driver`,
`destination_type_queries_register_and_withdraw_requirements`, and
`shared_client_registers_destination_types_with_the_shared_instance`
(against a real filtering shared instance, a blocked type is refused only
by the shared instance, and shutdown withdraws the registrations). Live:
`rust_rncp_client_registers_with_a_filtering_shared_instance` and
`python_rncp_client_registers_with_a_filtering_rust_instance` (Python at
`d3874dde`) send through a client daemon with `required_only`. The first
fails without `rncp`'s registration and the second without the daemon's
`wants_destination_type` handler. The Python test skips at the baseline,
which has no `wants_destination_type`. Without the filter, the harness
learns the listener path before any client runs; with it, the client daemon
does not.

**Final disposition:** Integrated, with the TCP RPC caveat.

### 36. `d3874dde` — Logging

**Upstream change** (`RNS/Reticulum.py`): `required_announces_only` logs
"Setting announce filtering to required only" or "… to all" at debug
level.

**Rust applicability:** Needs port (log parity for commit 35's switch).

**Implementation:** the driver logs the same two lines when it applies
`SetRequiredDestinationsOnly`, which only shared instance clients send.

**Final disposition:** Integrated; log text only.

### 37. `fa683e6c` — Android job cancel

**Upstream change** (`RNS/Stamps.py`): `cancel_work` returns `True` when it
cancelled a job and `False` when the job was unknown or cancelling raised.
The persistent Android runner from commit 18 now polls `active_jobs` and
raises its shared stop flag when the job was cancelled; before, cancelling a
job on Android set the flag in `active_jobs` that this runner never read, so
its workers ground on until they found a stamp.

**Rust applicability:** Structurally covered. rns-rs has no per-platform
runner (commit 18). Upstream cancels a job from the path request and link
request stamp watchdogs (`Transport.py:4006`, `Link.py:352`) and when a
pending link is torn down (`Link.py:758`). rns-rs bounds both grinds by a
deadline instead: `generate_stamp_until` and `generate_stamped_link_keys`
check it on every worker and stop them all when it passes, on every target.
A stamped link only exists once its keys are ground (`spawn_stamped_link_keys`
then `complete_create_link`), so there is no pending link to tear down while
the grind runs. The new return value has no reader upstream; the three
callers ignore it.

**Final disposition:** Structurally covered; mapping only.

### 38. `d5891fde` — Cleanup (cost display)

**Upstream change:** `RNS.prettycost` returns `n` instead of `?` for a
missing or non-numeric value (`RNS/__init__.py`). The pathing line
"Destination … (v:…) is now N hops away" formats the value with
`prettycost` instead of printing the raw float (`RNS/Transport.py`). The
valid announce log line (`RNS/Identity.py`, at `LOG_EXTREME`) is rewritten
as one f-string that adds `(v:<prettycost of the stamp value>)` after the
destination hash.

**Rust applicability:** Needs port. `prettycost` output is user visible in
`rnpath -t` and `rnstatus`, whose cost formatting follows upstream since
commit 27.

**Implementation:**
- `rns_cli::format::prettycost` returns `n` for `None`. `rnpath -t` prints
  `(dv:n/lc:n)` for a destination with neither value, and `rnstatus` prints
  `Dst n, PR n` and a stamp value of `n` for a discovered interface without
  them.
- The driver's pathing "is now N hops away" trace line formats the value
  with `rns_crypto::stamp_value::pretty_cost` (it already printed `(v:n)`
  for a missing or zero value, as upstream's `if destination_value` does).
- rns-rs has no counterpart to upstream's valid announce line; its
  `Announce:validated` debug line now carries `(v:…)` in the same format,
  `n` for a zero value.

**Evidence:** `prettycost_quantizes_clamps_and_rounds_like_upstream`, the
rnpath `path_costs` test and the rnstatus discovered value and cost tests.
`python_rnpath_lists_rust_path_table` accepts `?` and `n`, so it holds for
Python on both sides of the change.

**Final disposition:** Integrated; display only.

### 39. `cda4d72b` — Tightened PR protocol violations to drop

**Upstream change** (`RNS/Transport.py`): `Transport.inbound` used to count
a protocol violation for an unstamped path request longer than
`PR_LENGTH` (48) and not `PR_STAMPED_LENGTH` (64), then process it anyway,
with `parse_path_request` truncating the oversized tag to 16 bytes. Lengths
17 to 31 and 33 to 47 (a short tag, with or without a transport id) were
processed without a violation. Now any request whose length is not 64, 48 or
the new `PR_LEGACY_LENGTH` (32, destination hash and tag) counts a violation
and returns from `inbound`, so it is neither answered nor forwarded. A
request longer than 64 bytes was already dropped as excessive, and one of 16
bytes or fewer as tagless. Both TODOs say only the stamped length will be
allowed after the stamp transition.

**Rust applicability:** Needs port. rns-rs processed the same sizes as
upstream before: it counted the violation for 49 to 63 bytes in the driver
and processed the request with its tag cut to 16 bytes. rns-rs itself only
builds requests at 32, 48 or 64 bytes (`build_path_request_packet` with a
16-byte tag), so Python at `ecd677ba` keeps accepting them.

**Implementation:**
- `PATH_REQUEST_LEGACY_LENGTH` (32) and `is_valid_path_request_length` in
  `rns_core::constants`.
- The driver's ingress check (`events.rs`), where upstream's check in
  `inbound` sits, counts a protocol violation for any tagged path request of
  another length and drops the frame. It logs "Excessive path request size of
  N bytes" above 64 bytes and "Invalid path request size N" otherwise, at
  debug level, as upstream's `protocol_violation` does at this commit.
- `parse_path_request` processes only the three lengths, so the engine
  drops the other sizes even when it is called directly. The tag is always
  16 bytes now, and the truncation is gone.
- Unchanged: a 16-byte request is still dropped as tagless with a
  violation. rns-rs used to count a violation for one shorter than 16
  bytes too, which upstream drops silently (`if not len(packet.data) >= 16:
  return`). That predated the range and was aligned in a follow-up commit
  (`path_requests_shorter_than_a_destination_hash_are_dropped_silently`). An
  empty payload is still a malformed-packet violation, which this check
  never sees.

**Evidence:** `path_requests_of_invalid_length_are_dropped` (rns-core;
lengths 17, 31, 33, 47, 49 and 63 yield no action, 32 and 48 are forwarded),
`path_requests_of_invalid_length_are_protocol_violations_and_dropped`
(driver; each of 17, 31, 33, 47, 49, 63 and 65 bytes adds a violation and is
not recorded as an incoming path request, while 32 and 48 bytes are), and
the short-tag case of `path_request_for_local_destination_requests_path_response`,
which used to be answered with the tag unpadded and is now dropped. Each
test replaces one that pinned the old behavior:
`path_request_with_oversized_tag_is_truncated_and_forwarded` and
`excessive_path_request_data_counts_a_protocol_violation`.

**Final disposition:** Integrated.

### 40. `ecd677ba` — Improved protocol violation logging

**Upstream change:** `Interface.protocol_violation` takes an optional log
level, defaulting to debug (`RNS/Interfaces/Interface.py`). In
`Transport.inbound` the tagless path request violation and commit 39's
invalid size violation log at `LOG_PATHING`. The separate "Ignoring tagless
path request" pathing line is folded into the violation message.

**Rust applicability:** Needs port (log levels only). The driver's ingress
check is where rns-rs counts these violations, and the `rns::pathing` trace
target is its counterpart of `LOG_PATHING`.

**Implementation:** the driver logs "Protocol violation on interface N:
Tagless path request" and "… Invalid path request size N" on the pathing
target. The excessive size violation stays at debug, as upstream's default.
The engine keeps its own pathing trace lines for both cases, which are only
reached when `parse_path_request` is called directly, since the driver drops
these frames first.

**Evidence:** log only, checked by inspection; rns-rs has no log capture in
its tests. Counting and dropping are unchanged from commit 39 and pinned
there.

**Final disposition:** Integrated; log levels only.

### 41. `e49fafec` — Optimized announce handler callback handling

**Upstream change** (`RNS/Transport.py`): `Transport.announce_handlers` becomes
a dict keyed by `Destination.name_hash(aspect_filter)`, or `None` for a
handler without a filter. An inbound announce looks up only the handlers for
its own name hash plus the unfiltered ones, instead of rebuilding every
handler's expected destination hash from its aspect filter and the announced
identity. `register_announce_handler` stores the callback's parameter count
once (`_rns_transport_cb_signature_len`) instead of calling
`inspect.signature` per announce, and gives the handler a `paused` flag that
skips it while set. The identity and app data are recalled once per announce,
and only when some handler matches. The callback threads are no longer
started inline: they are appended to `Transport.pending_callbacks` and
started by the next `jobs()` pass.

**Rust applicability:** Structurally covered. rns-rs has no registry of
announce handlers and no aspect filters. A node has one
`Callbacks::on_announce`, which the driver calls with the validated
`AnnouncedIdentity` (destination, identity, public key, app data, hops,
interface) right after it remembers the destination
(`driver/dispatch.rs`), and each application filters for itself. The
upstream match by name hash is equivalent to the old expected-hash match for
a validated announce, whose destination hash is derived from that name hash
and identity, so no handler gains or loses announces. `paused` is a new
attribute on a Python handler object, with no counterpart in a single
callback. Deferring thread start to the job loop is Python's threading
model; the Rust callback runs on the driver thread and is not delayed.

**Final disposition:** Structurally covered; mapping only.

### 42. `8a09c9b5` — Fixed pragma ordering

**Upstream change** (`RNS/Storage.py`): `AnnounceCache` sets
`PRAGMA auto_vacuum=INCREMENTAL` before `journal_mode=WAL` instead of after
it. SQLite only changes `auto_vacuum` before the database header is written,
and switching a new file to WAL writes it, so the old order left every cache
at `auto_vacuum=NONE` and the `incremental_vacuum` after each clean freed
nothing. The fix applies to newly created caches; an existing one keeps
`NONE`.

**Rust applicability:** Needs port, and rns-rs had the same order in
`SqliteAnnounceCache::open`. On 2026-11-04 both VPS announce caches reported
`auto_vacuum=0`, with 2,353 of 2,638 (relay-a) and 1,406 of 2,160 (relay-b)
pages free. The known destinations store (`storage_sqlite.rs`) sets no
`auto_vacuum`, like upstream's `KnownDestinationsStore`, and is unaffected.

**Rust change:**

- `auto_vacuum=INCREMENTAL` now comes first, as upstream.
- Beyond upstream: a cache that still reports `auto_vacuum` other than
  incremental after the pragmas is converted once with `VACUUM`. A failure
  is logged and the cache keeps working. On a copy of the relay-a cache this
  took 0.02 s and shrank it from 10.8 MB to 0.8 MB with every row intact.
- `clean` read `PRAGMA incremental_vacuum` with `execute`, which fails
  ("Execute returned results") as soon as the pragma frees a page, since it
  returns a row per freed page. It never freed one before, so the error never
  showed; with the fix alone, every clean that removed entries would have
  returned an error. It now steps the pragma to completion.

**Evidence:** `sqlite_cache_uses_incremental_vacuum_and_reclaims_cleaned_pages`
(a new cache is incremental, and a clean of 63 of 64 4 KiB entries leaves no
free pages) and
`sqlite_cache_created_with_the_old_pragma_order_is_converted_once` (a file
built with the old order is converted on open and keeps its row). Both fail
on the old order.

**Final disposition:** Integrated, with the one-time conversion of existing
caches as an rns-rs addition.

### 43. `ceac4a28` — Disabled statement caching, fetch under lock

**Upstream change** (`RNS/Storage.py`): the known destinations store (both
read-only and read-write) and the announce cache open their connection with
`cached_statements=0`, turning off Python's per-connection statement cache.
The ratchet lookups in `remember_ratchet` and `recall_ratchet`, and the
announce cache `get`, now run their `SELECT` under the store's `_flush_lock`,
so a read on one thread no longer shares the connection with a flush running
on another.

**Rust applicability:** Structurally covered. `SqliteKnownDestinations` and
`SqliteAnnounceCache` each keep their connection in a `Mutex<Connection>`,
and every read and write goes through `lock()`, so no query runs alongside a
flush. Neither uses rusqlite's statement cache (`prepare_cached`); statements
are prepared per call.

**Final disposition:** Structurally covered; mapping only.

### 44. `9b6678b3` — Cleanup

**Upstream change** (`RNS/Storage.py`): removes the comment "Caller must hold
Identity.known_destinations_lock." above `KnownDestinationsStore.remember_ratchet`,
which commit 43 made stale by taking the store's own lock for the read.

**Rust applicability:** Non-runtime; a comment only.

**Final disposition:** Non-runtime; mapping only.

### 45. `53dc223a` — Fixed RPC error handling

**Upstream change** (`RNS/Reticulum.py`): `rpc_loop` sets `conn = None`
before `accept` and closes it in `finally` only when set. Before, a failed
`accept` left `conn` unbound on the first pass (or bound to the previous,
already closed connection), so the `finally` raised and ended the RPC
thread, after which local clients could no longer query the shared instance.

**Rust applicability:** Structurally covered. The Unix and TCP RPC accept
loops (`rpc_server_loop_unix` and the TCP loop in `rpc.rs`) match on
`accept()`: an error is logged, the loop sleeps 100 ms and continues, and an
accepted stream is closed by its drop when its handler returns. There is no
connection to close after a failed accept.

**Final disposition:** Structurally covered; mapping only.

### 46. `3305fc1c` — Adjusted loglevels

**Upstream change** (`RNS/Reticulum.py`): the `wants_destination_type`,
`unwants_destination_type` and `unwants_all_destination_types` client paths
log a failed shared instance RPC at `LOG_DEBUG` instead of `LOG_ERROR`. A
client that cannot reach the shared instance's RPC socket already falls back
to returning `False`; only the log level changes.

**Rust applicability:** Structurally covered. `call_shared_instance` in
`rns-net/src/shared_client.rs` has logged this failure with `log::debug!` and
the same message since commit 35 was integrated, because the TCP RPC client
cannot reach a Python shared instance's abstract Unix socket and the failure
is expected there.

**Final disposition:** Structurally covered; mapping only.

### 47. `e9d82e69` — Cleanup

**Upstream change** (`RNS/Identity.py`, `Changelog.md`): `_clean_ratchets`
returns at once when `Identity.known_destinations_store` is set. That
function walks the legacy `ratchets` directory at startup and deletes files
that are corrupt, expired or for unknown destinations. With the SQLite store
the ratchets live in its table, which `clean_known_destinations` already
expires through `expire_ratchets`, so the directory walk only touched
leftover files. The changelog extends the path table sharding paragraph and
adds "Significantly improved stamper performance on Android".

**Rust applicability:** Structurally covered. `RnsNode::from_config_dirs`
picks one ratchet store: the SQLite known destinations store when it opens,
or `FsRatchetStore` over `storage/ratchets` as the fallback. Startup
`cleanup` runs on whichever store was picked, so with SQLite it never walks
the legacy directory, which matches upstream now. It does prune the
`ratchets` table of expired rows and rows for unknown destinations at
startup, where upstream leaves the table to `expire_ratchets`; that
difference predates this commit, which does not touch the table. Legacy ratchet files are imported into SQLite when the
store opens (`sqlite_imports_legacy_ratchets`). The changelog has no
runtime counterpart.

**Final disposition:** Structurally covered; mapping only.

### 48. `eb826cde` — Allow applications to enable stamp generation and stamp enforcement

**Upstream change** (`RNS/Reticulum.py`): the constructor takes
`enable_stamping=False` and `enforce_stamps=False`. After the configuration
is loaded, `enable_stamping` sets `Transport.STAMP_DESTINATIONS`,
`STAMP_PRS` and `STAMP_LRS` to `True`, and `enforce_stamps` sets
`STAMPS_ENFORCED` and `LR_STAMPS_ENFORCED` to `True`. Like the `[stamps]`
options, the arguments only switch flags on; a `False` argument leaves the
configured value alone. Defaults are unchanged (`STAMP_LRS = True`, the rest
`False`).

**Rust applicability:** Applicable to nodes configured in code. A node
started from configuration files already reached the same flags: `[stamps] enforce_stamps` sets
`stamps_enforced` and `lr_stamps_enforced` in `StampsSection`, and
`stamp_destinations` and `stamp_prs` set their flags (`STAMP_LRS` is already
`true`). A node started programmatically with `RnsNode::start(NodeConfig)`
has no equivalent: `NodeConfig` carries no stamp settings, so it starts with
the `StampsSection` defaults. At runtime, `global.stamp_destinations`,
`global.stamp_path_requests`, `global.stamp_link_requests` and
`global.lr_stamps_enforced` (also `RnsNode::set_link_request_stamps_enforced`)
can switch generation and link request enforcement on, but nothing switches
announce and path request enforcement (`stamps_enforced`) on after startup.

rns-rs has two separate entry points, each with one source of settings:
`from_config` takes the built-in defaults overridden by the config file, and
`start` takes the defaults overridden by `NodeConfig`. Every other setting a
config file can set already had a `NodeConfig` counterpart, so the stamp
settings follow that pattern rather than upstream's constructor layering.

**Implementation:** `NodeConfig` gains `stamps: StampsSection`, defaulting to
`StampsSection::default()` (the upstream constants). `from_config` now fills
it from the parsed `[stamps]` section instead of the private
`NodeQueueConfig`, and node start applies it through the same
`apply_stamp_config` call, so the runtime keys of a code-configured node
reset to its `NodeConfig::stamps` values. Upstream's
`enable_stamping=True` corresponds to `stamp_destinations`, `stamp_prs` and
`stamp_lrs`, and `enforce_stamps=True` to `stamps_enforced` and
`lr_stamps_enforced`. The new runtime key `global.stamps_enforced` switches
announce and path request enforcement on a running node (immediate, resets
to the startup value) and keeps the configured `destination_cost` and
`pr_cost`. `docs/configuration.md` documents both.

**Evidence:** `start_applies_the_node_config_stamps` (a node started with
`NodeConfig::stamps` stamps destinations, enforces link request stamps,
records `lr_cost` 9, and reports `true` as both value and default for the
four stamp keys); `runtime_config_stamps_enforced_keeps_the_configured_costs`;
`global.stamps_enforced` added to
`runtime_config_stamp_flags_default_off_and_apply_to_engine_and_shared_flag`,
`runtime_config_list_contains_global_keys` and
`from_config_applies_the_stamps_section_and_hop_limiter`.

**Final disposition:** Integrated.

### 49. `f15b3487` — Tuned stamp worker pooling

**Upstream change** (`RNS/Stamps.py`): `POOLING_THRESHOLD_COST` drops from
15 to 14 and `KEYSTAMP_POOLING_THRESHOLD` from 12 to 10, so the Linux
runner uses its worker pool for cheaper stamps than before. On Android, the
persistent runner uses one worker instead of one per core when the workblock
is at most four 256-byte expansion chunks and the cost is below 8 (stamps)
or 6 (stamped keys). The workblock chunk length becomes the constant
`WORKBLOCK_EXPAND_CHUNK`, still 256, and one log line gets plural-aware
wording. The stamps produced, their values and the workblock are unchanged.

**Rust applicability:** Structurally covered. Like commits 18 and 37, this
only changes how the Python runners schedule work. rns-rs grinds natively
with no pooling threshold: with the parallel engine `rns-net::stamps`
searches on every core (the rayon pool or one thread per core), and with
the compact engine on the calling thread. Nothing selects a runner per
platform. The workblock expansion already uses 256-byte HKDF chunks.

**Final disposition:** Structurally covered; mapping only.

### 50. `426673e9` — Set blackhole updater destination link cost

**Upstream change** (`RNS/Transport.py`): the published blackhole list
destination, `rnstransport.info.blackhole`, calls `set_link_cost(5.25)` when
it is created. Its required link request cost drops from the `LR_COST`
default of 12.5 to 5.25, so fetching a blackhole list costs less. Like every
management destination it is announced through `Destination.announce`, so
with `STAMP_DESTINATIONS` the cost travels in its announce extension, and
with `LR_STAMPS_ENFORCED` its responder drops link requests stamped below it.

**Rust applicability:** Needs port for the responder; the announce side
depends on a gap that predates this commit. rns-rs registers the blackhole
destination with the link manager but kept the default cost.

**Implementation:** `rns_core::constants::BLACKHOLE_LINK_COST` is
`cost_to_fp(5.25)`. When `publish_blackhole` registers the destination,
`RnsNode::start` stores that cost in the shared link request cost table, the
same table `RnsNode::set_link_cost` writes, so the responder requires 5.25
and `RnsNode::link_cost` reports it. `docs/configuration.md` notes that this
destination does not use `lr_cost`.

**Announced cost:** rns-rs built its management announces (blackhole list,
remote management, probe responder) directly in `common::management`, with
no stamp extension, even when `stamp_destinations` was on. Upstream
announces them through `Destination.announce`, so it stamps them and
announces their link cost. An rns-rs node therefore did not announce the
5.25 cost, and nodes enforcing announce stamps dropped its management
announces. That gap dates from commit 1 (destination stamping) and is fixed
alongside this commit: with `stamp_destinations`, the driver builds these
announces through `build_builtin_announce` with the persisted stamp and the
destination's link cost in the extension. Without a persisted stamp the
announce is held back while the stamper grinds and persists one
(`DestinationStampJob`), then sent on `Event::DestinationStampReady`, as
upstream's `enqueue_stamped_announce` does; a path response for such a
destination is not sent until the stamp exists. Upstream's two network
identity destinations (`rnstransport.network`,
`rnstransport.network.instance.<hash>`) have no rns-rs counterpart and are
not affected.

**Evidence:** `published_blackhole_destination_requires_its_link_cost` (a
node started with `publish_blackhole` reports 5.25 for the blackhole
destination and the 12.5 default for others); the `BLACKHOLE_LINK_COST`
assertion in `constants::tests`;
`stamped_management_announces_wait_for_their_stamp_and_announce_their_link_cost`
(no announce until the stamps are ground, then valid stamps with link costs
5.25 for the blackhole list and 12.5 for remote management, and immediate
announces once persisted) and
`management_announces_stay_unstamped_without_stamp_destinations`.

**Final disposition:** Integrated.

### 51. `c97e2158` — Cleanup

**Upstream change** (`RNS/Destination.py`): the stamp half of `_announce`
moves into a new `_await_stamp` method, guarded by a new per-destination
`stamp_generation_lock`. The logic is unchanged: reload a persisted stamp,
else grind one at `target_value` and persist it. Two threads announcing the
same destination, such as the stamper worker and a direct `_announce` call,
now grind its stamp once instead of twice. One side effect: when the grind
fails, `_await_stamp` returns but `_announce` continues, so with no stamp
held the announce fails on concatenating `None`, where it used to return
quietly. Either way no announce is sent.

**Rust applicability:** Structurally covered. Announces for a destination
without a persisted stamp go to the stamper's single worker thread as jobs
keyed by destination hash; a newer job replaces a queued one, and the
worker's `ensure_destination_stamp` reloads a persisted stamp before
grinding, so a destination's stamp is ground once. `build_announce` grinds
inline only if the stamp disappears between the node API's check and the
build. A failed grind returns `SendError`, cancelling the announce, which
matches upstream's earlier behavior.

**Final disposition:** Structurally covered; mapping only.

### 52. `acb38a8a` — Pre-generate discovery PR ext_payload

**Upstream change** (`RNS/Transport.py`): this is about the path requests
`Transport` sends on its own to rediscover a path, not the relayed requests
of `path_request_handler`. When a forwarded link request in the link table
is never proven, the link table job may decide to rediscover the
destination's path: when the path is gone, when the request came from a
local client, or when the destination or initiator was one hop away (the
last two also mark the old path unresponsive and skip the interface the
request came in on). Those destinations are queued in
`pending_discovery_prs`, and `handle_disovery_path_requests` sends a path
request on every interface except the skipped one, with one new tag.
`stamp_path_request` gains `return_payload` and, when set, returns the tag
and extension payload instead of sending. With `STAMP_PRS`, the queue now
grinds one stamp for that tag up front and sends the same stamped request
on every interface. Before, each `request_path` call found no cached stamp
and queued one stamper job per interface, so the requests were stamped
too, but later and through the bounded stamper queue. A request with no
interface to skip still goes through plain `request_path`.

**Rust applicability:** Needs port, after a prerequisite. rns-rs did not
rediscover paths from the link table at all, so there was nothing to stamp.
`cull_link_table` removed an unproven entry at its proof timeout and emitted
`LinkClosed`, but it sent no path request and marked no path unresponsive
(`mark_path_unresponsive` had no caller outside tests). The pending link half
of the same job, which expires and re-requests the path when a link this
node initiated is never established on a non-transport node (Transport.py
842-865), was missing too. Both predate the 1.6.0 baseline and are outside
this audit range, so they were never inventoried. They are ported here,
followed by this commit's single-stamp emission.

**Implementation:** In `rns-core`, the table cull runs
`rediscover_unproven_link_paths` on the entries it is about to drop:
unvalidated, past their proof timeout. As upstream, a destination whose path
is gone is always rediscovered on every interface. Otherwise, unless this
node sent or accepted a path request for it within `PATH_REQUEST_MI` (20 s),
it is rediscovered on every interface when the link request came from a
local client (no hops taken), and on every interface except the one the
request arrived on when the destination was one hop away or the initiator
was one hop away. In those last two cases a transport node also marks the
path unresponsive (`mark_path_unresponsive`, which skips boundary interfaces
and fails over to an alternative path where there is one). A non-transport
node expires the path instead. Requests go to a queue bounded to
`MAX_QUEUED_DISCOVERY_PRS` (32), one per destination, and the engine tick
sends one every `DISCOVERY_PR_TX_THROTTLE` (0.5 s), the first one interval
after queueing, as `TransportAction::RediscoverPath`.

The driver turns that action into a path request. Without an interface to
skip it is a plain `handle_request_path`, as `Event::RequestPath` sends.
Otherwise it draws one new tag and sends the same request on every
out-capable interface except the skipped one. With `STAMP_PRS` the stamper
grinds one stamp for that tag and the stamped request goes to all of those
interfaces, as upstream now does. The stamper's path request target became
an enum, `PathRequestTarget` (`All`, `Interface`, `AllExcept`), in place of
an optional interface.

For links this node initiates, the link manager reports
`LinkManagerAction::PendingLinkFailed` when it removes an initiator link
that never became active. On a non-transport node the driver expires the
path to its destination and, unless it is a shared instance client
(`connected_to_shared_instance`, whose instance sends the request) or it
requested that path within `PATH_REQUEST_MI`, queues a rediscovery request
with no interface to skip. As upstream, the link table is checked on the
table cull interval (5 s); the link manager checks its own links every
tick, where upstream checks `pending_links` every second.

**Evidence:** `rns-core` transport tests
`unproven_link_to_a_vanished_path_rediscovers_it_everywhere`,
`unproven_link_to_a_one_hop_destination_skips_its_interface_and_marks_the_path`,
`unproven_link_from_a_local_initiator_skips_its_interface`,
`unproven_link_from_a_local_client_rediscovers_everywhere`,
`unproven_link_on_a_distant_path_is_left_alone`,
`recent_path_request_throttles_rediscovery_of_a_known_path`,
`rediscovery_on_a_boundary_interface_does_not_mark_the_path`,
`non_transport_rediscovery_expires_the_path` and
`rediscovery_queue_is_throttled_deduplicated_and_bounded`; driver tests
`rediscovery_skipping_an_interface_sends_one_request_on_the_others`,
`stamped_rediscovery_grinds_one_stamp_for_every_interface` (one stamp in the
cache, the same stamped request on both remaining interfaces),
`rediscovery_without_an_interface_to_skip_is_a_plain_path_request`,
`failed_own_link_on_a_non_transport_node_rediscovers_the_path` and
`failed_own_link_rediscovery_is_throttled_and_left_to_transport_and_shared_instances`;
link manager tests
`initiated_link_that_never_activates_is_reported_once_on_removal` and
`closing_an_established_link_is_not_a_failed_pending_link`.

**Final disposition:** Integrated, together with the link-table and pending
link path rediscovery it depends on.

### 53. `65a7208a` — Updated documentation

- New manual page `stamps.rst` ("Protecting Open Networks"), with markdown
  and generated HTML, plus index, reference and usage updates. No runtime
  file changes.
- It documents the stamp types (destination, path request and link request
  stamps; detached and identity-embedded primitives), the 1.6.0 / 1.6.1 /
  1.6.2 rollout, the ten `[stamps]` options with their defaults (23.5, 25.0,
  15.8, 15.8, 12.5, 15 s and 15 s), per-interface `destination_cost` and
  `pr_cost`, the destination value clamp, and the developer API
  (`set_value`, `set_link_cost`, `recall_stamp_value`, `recall_link_cost`,
  `Identity(value=)`).
- Each claim checked against rns-rs: every option is parsed under the same
  name (`build_stamps_section`), the defaults are the constants that
  `stamp_defaults_match_upstream_parameters` pins, the per-interface costs
  came with 13 (`9b464382`), the clamp is
  `destination_target_value_is_clamped_between_default_and_cap`, and the
  API exists (`RnsNode`, `recall_link_cost`, `recall_stamp_value`,
  `Identity` with a value).
- Mapping commit: `docs/configuration.md` points at the page and the
  defaults test cites it. Disposition: **Non-runtime**.

### 54. `01aef5bc` — Moved hop_limiter option to filter section

- `Reticulum.py`: `hop_limiter` is read from `[filter]` instead of
  `[reticulum]`, and clamped with `max(0, min(v, PATHFINDER_M))` instead of
  `max(1, ...)`. `Transport` drops a packet when `not packet.hops <
  HOP_LIMITER`, so `0` drops every inbound packet. A `[reticulum]
  hop_limiter` is ignored. Upstream's `rnsd` example config still lists the
  option under `[reticulum]`; its manual shows it under `[filter]`.
- rns-rs read `[reticulum] hop_limiter` clamped to `1..=PATHFINDER_M`.
- Ported: `parse_hop_limiter` reads `[filter] hop_limiter` with the new clamp
  into the same `ReticulumSection::hop_limiter` the driver applies, so
  `rns-net`'s public API is unchanged. The driver check
  (`hops >= hop_limiter`) already drops everything at `0`. A
  `[reticulum] hop_limiter` is no longer read; unlike upstream it logs a
  warning, so a node does not lose a configured limit silently. The `rnsd`
  example config gains a commented `[filter]` section with the option, and
  the configuration and `rnstatus` docs move it there. Neither VPS sets
  `hop_limiter`.
- Evidence: `hop_limiter_is_read_from_the_filter_section` (failed before the
  change: `[filter] hop_limiter = 16` read as 128),
  `example_config_documents_and_parses_the_stamps_and_filter_sections`.
- Disposition: **Integrated**.

### 55. `29e5a997` — Updated documentation

- The stamps page gains its "Filtering & QoS" section: ignored and
  required-only modes, the `[filter]` keys, `wants_destination_type`,
  `unwants_destination_type` and `required_announces_only`, and the plan to
  make `required_only` the default for non-transport instances during
  1.6.x. No runtime file changes.
- All of it exists here since 35 (`825c2e19`); `RnsNode` has all three
  calls. The page says a client's types are withdrawn when its shared
  instance connection is torn down; upstream does it from the client's exit
  handler (`unwants_all_destination_types` over RPC), as an rns-rs client
  withdraws its types on shutdown.
- Mapping commit: the destination type filtering docs point at the section,
  name `unwants_destination_type` and record the planned default, which
  stays off here until upstream changes it. Disposition: **Non-runtime**.

### 56. `50e939ab` — Fixed logic inversion

- `Link.validate_request`: `LR_STAMPS_ENFORCED and stamp_valid(...)` becomes
  `LR_STAMPS_ENFORCED and not stamp_valid(...)`, so with enforcement on, a
  link request whose stamp is not valid for the destination's link cost is
  dropped, instead of the valid ones.
- rns-rs has checked it this way since commit 1's port and kept upstream's
  inverted expression as a recorded, unreported divergence (commit 9's
  analysis). Upstream fixed it on its own, which ends the divergence.
- Mapping commit: the divergence note in `LinkManager` becomes a record of
  the fix, `upstream_inverted_link_request_check_drops_valid_stamps` (which
  modelled the removed expression) goes, and
  `enforced_link_cost_drops_requests_below_the_destination_cost` cites the
  corrected check. `enforced_link_cost_defaults_to_lr_cost_and_zero_disables`
  keeps the zero-cost case. Disposition: **Structurally covered**.

### 57. `9d67be9a` — Updated documentation

- The stamps page is renamed "Protecting Open Networks" (`protecting.rst`)
  and gains sections on ingress and burst control, blackhole management and
  fast-flap blocking; the interfaces page gets a section anchor. No runtime
  file changes.
- The three systems exist here (ingress control and held announces,
  blackholes with sources and publishing, Backbone fast-flap blocking). The
  one concrete claim beyond the configuration reference, that announces
  held for an interface are dropped and forgotten when it goes away, was
  tested only at the `IngressControl` level.
- Mapping commit: `test_deregister_interface_drops_its_held_announces` pins
  it at the engine level, and the ingress control docs point at the page.
  Disposition: **Non-runtime**.

### 58. `dad1302b` — Updated changelog

- `Changelog.md` only: the 1.6.0 "Changes" list gains fifteen entries and
  rewords two. No runtime file changes.
- The changelog is not acceptance evidence, so every new entry is traced to
  the commit that delivers it, each already audited:
  - memory-density optimized announce rate table and packet hashlist, and
    the reworded "Optimized ... handling" entries: accepted at the 1.6.0
    baseline, where the native rate table and hashlist provide the same
    optimizations with their own data structures
    (`reticulum-1.6.0-audit.md`);
  - improved filtering backend, the `[filter]` section, allow and ignore
    lists and required-only announces: 35 (`825c2e19`), and 54 for
    `hop_limiter` in `[filter]`;
  - cost and value display in `rnstatus` and `rnpath`: 27 (`21170877`);
  - `app_flag` signalling and link MTU aware resource advertisements: 16
    (`c1472014`, which also packs advertisements over the link MDU without
    their hashmap) and 17 (`9152bc13`);
  - inbound announce handling and announce handler callback performance:
    33 and 34 (`0cc6f5ae`, `ade030ad`) and 41 (`e49fafec`);
  - early filtering and malformed packet detection, and path request
    protocol violation handling: 1 (`d7749b0b`, the hop limiter ahead of
    the packet filter), 39 (`cda4d72b`) and 40 (`ecd677ba`);
  - invalid RPC error handling: 32 (`263dc6ba`) and 45 (`53dc223a`).
- Disposition: **Non-runtime**. This analysis is the mapping.

### 59. `1fee7af7` — Bad at head math

- One figure on the Protecting page: one quantized fractional step is about
  0.27% more work, not 0.4%. One step multiplies the expected work by
  2^(1/256), about 0.271%. No runtime file changes.
- The native target table `TAB[f] = floor(2^33 · 2^(f/256))` is built on that
  ratio.
- Mapping commit: `one_fraction_step_is_about_0_27_percent_harder` checks the
  ratio between every pair of entries and that a whole point doubles the
  work (23.5 to 24.5). Disposition: **Non-runtime**.

### 60. `baccc6d8` — Cleanup

- `Destination._announce` checks `_await_stamp()`: when destination stamp
  generation fails or is aborted, the announce is cancelled with the
  warning "Could not generate destination stamp ..., announce emission
  cancelled", and the generation failure itself drops to a debug log.
  Before, the result was ignored.
- rns-rs: the stamper's `stamp_announce` already cancels with that warning
  and sends nothing when no stamp can be produced, and the synchronous path
  (`build_announce_packet`) returns `SendError` instead of an unstamped
  announce. Destination targets are clamped below the protocol cap, so the
  reachable failure is a missing stamp store.
- Mapping commit: `announce_without_a_destination_stamp_is_cancelled`
  (nothing emitted without a store; the same job with one is stamped and
  sent). Disposition: **Structurally covered**.

### 61. `2960e6a4` — Cleanup

- One sentence of the Protecting page, the per-step difficulty figure, in two
  sources that end up disagreeing: `docs/markdown/protecting.md` goes back
  from 0.27% to 0.4% and `docs/source/protecting.rst` changes from 0.4% to
  0.27%. Commit 62 sets the markdown to 0.27% again, so the released manual
  says 0.27% everywhere, the figure pinned at commit 59.
- No runtime file changes. Disposition: **Non-runtime**. This analysis is
  the mapping.

### 62. `cb126089` — Prepare release

- Four generated or source manual files: the per-step figure in
  `protecting.md` returns to 0.27% (see 61) and the generated manual
  follows. No runtime file changes.
- This is the 1.6.0 release: upstream tagged it with the annotated tag
  `1.6.0` (tag object `f2580107`, tagged 2026-11-07 by Mark Qvist), which
  carries an SSH signature. The signature was not verified here (no allowed
  signers file is configured), so no signature validation is claimed.
  `RNS.__version__` is `1.6.0`, unchanged.
- The `RNS` package tree at the tag, `3448fb48deaf018bbe6e8a04795fa085bef2f2b9`,
  is identical at the audit tip `c5d205ff`: commits 63 to 65 change
  documentation only, so the released runtime and the audit target are the
  same code.
- Disposition: **Non-runtime**. This analysis is the mapping.

### 63. `d4af18fd` — Fixed typos

- Protecting page wording in all three manual forms: "Link Request Stamps
  *are* embedded stamps", a sentence that ended in "you" now ends with "a
  configuration might look something like", and `1.6.0` set as code. No
  runtime file changes and no changed claim.
- Disposition: **Non-runtime**. This analysis is the mapping.

### 64. `e0da9c38` — Updated docs

- `docs/source/protecting.rst`: "only using" for "using only using", "a
  few lines" for "one line" of code to receive only required announces
  (the example takes three), and "The grace option" for "A grace period"
  in the announce rate control paragraph, which names upstream's existing
  `announce_rate_grace` interface option. No changed behavior.
- Checking that option found a gap older than this range: upstream reads
  `announce_rate_target`, `announce_rate_grace` and `announce_rate_penalty`
  from each interface section (`Reticulum.py:1022-1031`), but the native
  config path applies only the instance-wide `default_ar_*` values. The
  three per-interface keys were settable through runtime config and RPC, not
  read from an interface section. Fixed after the range (see the
  Integration Plan); it does not change this commit's disposition.
- `docs/history/2026_09_18_Yes_I_am_Angry.md` gains a dated note about a
  third-party project's licensing; it is not Reticulum documentation.
- No runtime file changes. Disposition: **Non-runtime**. This analysis is
  the mapping.

### 65. `c5d205ff` — Updated docs

- The same three wording changes as 64, in `docs/markdown/protecting.md`
  and the generated manual. No runtime file changes.
- Disposition: **Non-runtime**. This analysis is the mapping.

## Integration Plan

All sixty-five commits have a final disposition. The `Link.py:311` precedence of commit 5 was
corrected upstream in commit 7 before it was reported. The inverted
`Link.validate_request` stamp check of commit 9 was never reported upstream;
upstream corrected it itself in commit 56, which ends the divergence. Remaining
before promotion: the gates below.

Gap found during this audit, outside the range and older than the 1.6.0
baseline: per-interface `announce_rate_target`, `announce_rate_grace` and
`announce_rate_penalty` (and `announce_cap`) were not read from interface
sections of the configuration file (see 64). Fixed after the range: the four
options are parsed as upstream does (`parse_interface_announce_limits`),
applied to configured interfaces and inherited by the clients a listener
spawns; with only a target set, grace and penalty are 0 for that interface
(`interface_announce_limits_parse_like_upstream`,
`configured_interface_announce_limits_override_the_defaults`, the dynamic
template test, and a live rnsd check through `rns-ctl status`).

Other interface options upstream reads that have no native equivalent, found
by the same comparison of `Reticulum.py` with the native interface parser:
the interface discovery options `publish_ifac`, `discovery_encrypt`,
`discovery_frequency`, `discovery_bandwidth` and `bootstrap_only`. They are
discovery features rather than configuration parsing, and remain open.

## Promotion Gates

- [x] Every upstream commit has a final disposition.
- [x] Focused regressions pass for every applicable behavior change.
- [x] Fixture provenance and byte stability are checked where applicable.
  No pinned fixture changed. Commit 9 changes the announce stamp extension;
  its two trailing bytes are pinned to the bytes upstream builds for 12.5 and
  14.2 (`link_cost_ext_bytes_round_trip_like_upstream`), and live interop
  covers both formats.
- [x] Exact-target live Python/Rust interop passes. Passed at `c0fe08c0`,
  `5f46fc6b`, `a8cc6cb2`, `796ef2d4`, `5b2b8afb`, `fe2fe94d`, `6927c3c5`,
  `d3874dde`, `ecd677ba`, `53dc223a`, `eb826cde`, `acb38a8a` and the current
  tip `c5d205ff` (4/4 and 12/12 with commits 53 to 65 integrated).
- [x] Workspace tests, feature suites, formatting, and lint pass. All suites
  listed in earlier parity records passed on the promoted tree `0a2f98d9`
  (see "Promotion gates" below).
- [x] Required build, Docker, hardware, and manual gates are recorded honestly.
  Release and ARMv7 builds, the tarball and the dual-VPS smoke passed; 8 of
  10 Docker matrix runs passed locally and the other two could not start on
  this workstation, so the CI `Docker E2E` job on the promotion pull request
  is their authority; physical hardware validation is not claimed.
- [x] Native documentation is updated for user-visible behavior.
- [x] A final parity record is created from `PARITY-TEMPLATE.md`:
  [reticulum-1.6.0-rgit-2-parity.md](reticulum-1.6.0-rgit-2-parity.md).
  Upstream released the signed `1.6.0` tag on commit 62 instead of a 1.6.1,
  and 1.6.0 already has signed-release and `-rgit` records, so this audit
  became `reticulum-1.6.0-rgit-2-audit.md`.

## Acceptance Record

Integration run on 2026-10-29 at `0d125f2` (on `a2b603d`), x86_64 host with
32 cores. Exact-target interop used a disposable worktree of `c0fe08c0`
(`import RNS` reports 1.6.0 from that tree); the accepted baseline
`5d38ce30` was exercised from the configured checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `cargo test -p rns-core --lib stamp`; `cargo test -p rns-net --lib` filtered to `config::tests`, `stamps::tests`, `stamper::`, `hop_limited`, `create_link`, `runtime_config_stamp`, `apply_stamp_config`, `destination_stamp_below`, `from_config_applies`; `cargo test -p rns-cli example_config` | All passed |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,002 passed, 0 failed, 11 ignored (about 90 s wall) |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,061 passed, 0 failed, 11 ignored |
| Formatting | `cargo fmt --all --check` | Clean |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Interop, baseline `5d38ce30` | `PYTHONPATH=<checkout> cargo test -p rns-net --test python_interop`; `PYTHONPATH=<checkout> cargo test -p rns-cli --test utility_interop -- --include-ignored` | 3/3 (Python stamped at value 24); 9/9 |
| Interop, target `c0fe08c0` | the same commands with `PYTHONPATH` at the `c0fe08c0` worktree | 3/3 (Python stamped at value 25; Rust cost-8 stamped link request in about 3 ms); 9/9 |
| Drift | `python3 scripts/check_upstream_drift.py --no-fetch --upstream-dir <checkout>` | Drift from cached refs: GitHub `e40191b3` behind, rgit `c0fe08c0` ahead by the two audited commits (the worktree has no `.local/reticulum-upstream.path`, hence `--upstream-dir`) |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

### Merged tree

Rerun on 2026-10-29 at `428c48a`, after the range landed on `dev` together
with the LINKCLOSE-on-timeout fix (`0e443a5`), the state snapshot
(`96be80f`), the per-destination link cost port (`290d6cc`) and the Docker
build change (`dce6ab6`), on the same host. The link cost port and this
range were reconciled in `bf5112d` and `428c48a` (see the per-commit
analysis).

| Gate | Command | Result |
|---|---|---|
| Formatting, lint | `cargo fmt --all --check`; both clippy commands; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,021 passed, 0 failed |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,080 passed, 0 failed |
| rns-net e2e, hooks | `cargo test -p rns-net --features rns-hooks --test e2e`, twice | 66 passed each run (about 39 s) |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 9/9 |
| Interop, target `c0fe08c0` | the same against the `c0fe08c0` worktree | 4/4; 9/9 |
| Drift | `python3 scripts/check_upstream_drift.py --no-fetch` | rgit ahead by the two audited commits |
| Docker | `tests/docker/rns-server/run.sh` | 84 passed, 0 failed |

A first pass on the merged tree, taken while a Docker image build loaded
the host, failed `test_stamped_path_request_is_counted_by_the_transport_and_answered`
once (the new 15 s path request stamp timeout cancelled the grind) and the
link cost interop test against `c0fe08c0` (Python no longer stamps link
requests by default); `428c48a` records both fixes.

Mapping check: `git log --format='%h %(trailers:key=Upstream-Commit,valueonly)'
a2b603d..0d125f2` lists `d7749b0b…` for `bf5112d` and `c0fe08c0…` for
`0d125f2`, one trailer each.

### Fractional stamp values

Run on 2026-10-29 at `4d317ee` (on `a0bbaf4`, tree-identical to `fb6bc90`), same host. Interop against
`5f46fc6b` used a disposable worktree of that commit.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `cargo test -p rns-crypto --lib stamp_value`; `cargo test -p rns-net --lib storage`; `cargo test -p rns-cli --bin rnstatus discovered` | 6/6; 29/29; 4/4 |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,030 passed, 0 failed, 11 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,089 passed, 0 failed |
| Interop, baseline `5d38ce30` | `python_interop` | 4/4 (Python value 24, whole parts match) |
| Interop, `5f46fc6b` | `python_interop`; `utility_interop -- --include-ignored` | 4/4 (Python value 25.78125, matched exactly); 9/9 |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

### Cleanup and parameter tuning

Run on 2026-10-30 at `7993f1e` (on `ea0727b`), same host. Interop against
`a8cc6cb2` used the disposable worktree of that commit.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `cargo test -p rns-crypto --lib stamp_value`; `cargo test -p rns-core`; `cargo test -p rns-net --features rns-hooks --lib` | All passed (rns-net lib 1,241) |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace`, twice | 3,037 passed, 0 failed, 11 ignored each run |
| Hooks feature suite | `cargo test --workspace --features rns-hooks`, twice | 3,096 passed, 0 failed, 11 ignored each run |
| Feature checks | `cargo check -p rns-cli -p rns-ctl --bins --no-default-features`, and with `--features iface-tcp,rns-hooks-native` | Clean |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4 (Python value 24); 9/9 |
| Interop, target `a8cc6cb2` | the same against the `a8cc6cb2` worktree | 4/4 (Python value 25.46875; Rust cost-8 stamped link request in about 1 ms); 9/9 |
| Upstream parse | `ast.parse` of `Link.py:311` | `IfExp` with test `ALWAYS_STAMP_LRS`, body `recall_link_cost(...) or LR_COST`, else `None` |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion; `21_stamped_emission.sh` changed and is unexercised |

The first full run after moving the link key grind onto the rayon pool failed
`own_path_request_with_stamp_prs_is_stamped_off_thread_then_broadcast`,
`stamp_path_request_action_sends_the_stamped_request_on_that_interface_only`,
`stamped_link_keys_give_up_at_deadline` and, in the hooks suite,
`discovery_announcer_emits_local_synthetic_announce`. Concurrent tests that
grind unattainable link costs to a deadline were holding every pool thread.
Dedicated threads fixed it; both suites then passed twice.

### Commits 6 to 15 (rgit tip `5b2b8afb`)

Run on 2026-10-30 at `2bf64fa` (on `7911858`), same host. Interop against
`796ef2d4` and `5b2b8afb` used the disposable worktree checked out at each
commit.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `cargo test -p rns-core`; `cargo test -p rns-net --lib`; `cargo test -p rns-net --test e2e` | All passed (rns-net lib 1,230; e2e 66) |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,046 passed, 0 failed, 11 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,105 passed, 0 failed, 11 ignored |
| Feature checks | `cargo check -p rns-cli -p rns-ctl --bins --no-default-features`, and with `--features iface-tcp,rns-hooks-native` | Clean |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4 (one-byte extension: the Python-stamped announce reads as unstamped with its 17 extension bytes in the app data, and the Rust-announced link cost test skips); 9/9 |
| Interop, `796ef2d4` | `python_interop` | 4/4 (two-byte extension, Rust cost-8.5 stamped link request, Python cost-9.25 request accepted by the enforcing Rust responder) |
| Interop, target `5b2b8afb` | `python_interop`; `utility_interop -- --include-ignored` | 4/4 (Python value 25.03515625); 9/9 |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

The first workspace run failed two e2e peer pool tests whose cached
discovered peers announced `RNS 1.5.5`, below the new auto-connect minimum
of 1.5.7; the commit 13 port updates them. The second run passed.

### Commits 16 to 23 (rgit tip `fe2fe94d`)

Run on 2026-10-31 at `0edfd8a` (on `018c7fa`), same host. Interop against
`fe2fe94d` used a disposable worktree of that commit at
`/tmp/rns-upstream-fe2fe94d`; the baseline `5d38ce30` was exercised from the
configured checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | per-commit tests named in the analyses; `cargo test -p rns-core`; `cargo test -p rns-net`; `cargo test -p rns-crypto` | All passed (rns-core lib 782, rns-net lib 1,237, e2e 66) |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,059 passed, 0 failed, 11 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,118 passed, 0 failed, 11 ignored |
| Feature checks | `cargo check -p rns-cli -p rns-ctl --bins --no-default-features`, and with `--features iface-tcp,rns-hooks-native` | Clean |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4 (Python sends the app flag clear and has no attribute for it); 9/9 |
| Interop, target `fe2fe94d` | the same against the `fe2fe94d` worktree | 4/4 (flagged Resources in both directions); 9/9 |
| Storage against upstream | `RNS.Storage.KnownDestinationsStore` at `fe2fe94d` on a version 2 database, on that database after the rns-rs migration, and on a new rns-rs database | exit 255; version 3 with its row; version 3 |
| Drift | `python3 scripts/check_upstream_drift.py --no-fetch` | rgit `fe2fe94d` ahead by the 23 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: `git log --format='%h %(trailers:key=Upstream-Commit,valueonly)'
018c7fa..0edfd8a` lists one trailer per commit, and each of the eight upstream
hashes appears in exactly one local commit.

### Commits 24 to 31 (rgit tip `6927c3c5`)

Run on 2026-11-01 at `e2cf9f1` (on `147c987`, which is `origin/master`
`ce78462` plus the inventory commit), same host. Interop against `6927c3c5`
used a disposable worktree of that commit at `/tmp/rns-upstream-6927c3c5`;
the baseline `5d38ce30` was exercised from the configured checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | per-commit tests named in the analyses | All passed |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,068 passed, 0 failed, 12 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,127 passed, 0 failed, 12 ignored |
| Feature checks | `cargo check -p rns-cli -p rns-ctl --bins --no-default-features`, and with `--features iface-tcp,rns-hooks-native` | Clean |
| Interop, baseline `5d38ce30` | `python_interop -- --include-ignored`; `utility_interop -- --include-ignored` | 4/4; 10/10 (the new `python_rnpath_lists_rust_path_table` skips its format check, as the baseline has no `prettycost`) |
| Interop, target `6927c3c5` | the same against the `6927c3c5` worktree | 4/4; 10/10 |
| `rnpath` against rns-rs | `python_rnpath_lists_rust_path_table` at `6927c3c5` with the two RPC keys removed | Fails with `KeyError: 'value'`, as predicted; passes with them |
| Storage against upstream | `RNS.Storage.KnownDestinationsStore` at `6927c3c5` on version 2 databases (before and after the rns-rs migration) and on new databases from either side | Dropped to zero rows with the rebuild warning; version 0 with its row and no warning; version 0 both ways |
| Drift | `python3 scripts/check_upstream_drift.py` (fetched 2026-11-01T08:18Z) | rgit `6927c3c5` ahead by the 31 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: `git log --format='%h %(trailers:key=Upstream-Commit,valueonly)'
147c987..e2cf9f1` lists one trailer per commit, and the eight hashes equal
`git rev-list fe2fe94d..6927c3c5`, each in exactly one local commit.

### Commits 32 to 36 (rgit tip `d3874dde`)

Run on 2026-11-02 at `75f6e55` (on `31a2493`, which is `origin/master`
`981667f` plus the inventory commit), same host. Formatting, lint and the
feature checks ran at `a320fba`, which differs from `75f6e55` only in
`docs/configuration.md`. Interop against `d3874dde` used a disposable
worktree of that commit; the baseline `5d38ce30` was exercised from the
configured checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | per-commit tests named in the analyses | All passed; the commit 33 and 35 behavior tests also failed against the code without the change (the commit 32 and 34 tests pin existing behavior) |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,085 passed, 1 failed, 13 ignored; see the note below |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,145 passed, 0 failed, 13 ignored |
| Feature checks | `cargo check -p rns-cli -p rns-ctl --bins --no-default-features`, and with `--features iface-tcp,rns-hooks-native` | Clean |
| Interop, baseline `5d38ce30` | `python_interop -- --include-ignored`; `utility_interop -- --include-ignored` | 4/4; 12/12 (`python_rncp_client_registers_with_a_filtering_rust_instance` skips, as the baseline has no `wants_destination_type`) |
| Interop, target `d3874dde` | the same against the `d3874dde` worktree | 4/4; 12/12 |
| Filtering against rns-rs | the two filtering `rncp` tests with `rncp`'s registration, or the daemon's `wants_destination_type` handler, removed | Both fail, as the path never reaches the client daemon; both pass with them |
| Drift | `python3 scripts/check_upstream_drift.py` (fetched 2026-11-02T08:54Z) | rgit `d3874dde` ahead by the 36 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

The one workspace failure was `test_single_bidirectional` in
`rns-net/tests/e2e.rs`, which could not start its transport node with
`AddrInUse`. The e2e port allocator hands out fixed ports from
`10000 + (pid % 200) * 100` without checking that they are free, and this
host has listeners in that range (a Java process on 127.0.0.1:17525, and
11434 and 12865). The `e2e` binary then passed 66/66 in three reruns. The
test touches nothing changed here; the allocator is a pre-existing harness
defect, not fixed in this integration.

Mapping check: `git log --format='%h %(trailers:key=Upstream-Commit,valueonly)'
31a2493..75f6e55` lists one trailer per commit, and the five hashes equal
`git rev-list 6927c3c5..d3874dde`, each in exactly one local commit.

### Commits 37 to 40 (rgit tip `ecd677ba`)

Run on 2026-11-03 at `d80a235` (on `d4b6527`, which is `origin/master`
`cf477b2`'s tree plus the inventory commit), same host. Interop against
`ecd677ba` used a disposable worktree of that commit (`import RNS` reports
1.6.0 and `RNS.prettycost(None)` returns `n` from it); the baseline
`5d38ce30` was exercised from the configured checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | per-commit tests named in the analyses | All passed; the three commit 39 tests also failed against `acc360c` (the code before commit 39) with only the new tests and constants copied in |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,086 passed, 0 failed, 13 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,145 passed, 0 failed, 13 ignored |
| Feature checks | `cargo check -p rns-net --no-default-features`; `cargo check -p rns-tun -p rns-tun-android` | Clean |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Interop, target `ecd677ba` | the same against the `ecd677ba` worktree | 4/4; 12/12 (`python_rnpath_lists_rust_path_table` with Python printing `n`) |
| Drift | `python3 scripts/check_upstream_drift.py` (fetched 2026-11-03T07:57Z) | rgit `ecd677ba` ahead by the 40 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: `git log --grep='Upstream-Commit: <hash>' origin/master..d80a235`
for each of `git rev-list d3874dde..ecd677ba` finds exactly one local
commit: `366feba`, `acc360c`, `c9ed6e1` and `d80a235`.

### Commits 41 to 45 (rgit tip `53dc223a`)

Run on 2026-11-04 at `999141c` (on `b0b793c`: `origin/master` `23f935e`
plus `cdeb528`, the inventory commit `4e90f04` and five performance commits
from another session, `a78dcc5` to `b0b793c`), same host. Interop against
`53dc223a` used a disposable worktree of that commit (`import RNS` reports
1.6.0 from it); the baseline `5d38ce30` was exercised from the configured
checkout.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `cargo test -p rns-net --lib announce_cache` | 11 passed; the two commit 42 tests also failed with the old pragma order and without the conversion |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy -p rns-net --all-targets --features rns-hooks -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,097 passed, 0 failed, 13 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,156 passed, 0 failed, 13 ignored |
| Feature checks | `cargo check -p rns-net --no-default-features`; `cargo check -p rns-tun -p rns-tun-android` | Clean |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Interop, target `53dc223a` | the same against the `53dc223a` worktree | 4/4; 12/12 |
| Conversion on live data | `PRAGMA auto_vacuum=INCREMENTAL; VACUUM` on a copy of the relay-a `cache/announces.db` | 0.02 s; 10.8 MB to 0.8 MB, 2,519 rows kept, `integrity_check` ok |
| Drift | `python3 scripts/check_upstream_drift.py` (fetched 2026-11-04T11:31Z) | rgit `53dc223a` ahead by the 45 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: `git log --grep='Upstream-Commit: <hash>' origin/master..999141c`
for each of `git rev-list ecd677ba..53dc223a` finds exactly one local
commit: `9e1d1c5`, `3beba6c`, `fd50c86`, `0ca01da` and `999141c`.

### Commits 46 to 48 (rgit tip `eb826cde`)

Run on 2026-11-06 at `53e35280` (`origin/dev`: `origin/master` `a029386e`
plus the mapping commits `124d2870` and `e8cfe134` and four performance
commits from another session), same host. Interop against `eb826cde` used a
disposable export of that commit (`import RNS` reports 1.6.0 from it); the
baseline `5d38ce30` was exercised from the configured checkout. Commit 46 had
no run of its own; this one covers it.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | `start_applies_the_node_config_stamps`, `from_config_applies_the_stamps_section_and_hop_limiter`, `runtime_config_stamp_flags_default_off_and_apply_to_engine_and_shared_flag` and `runtime_config_stamps_enforced_keeps_the_configured_costs`, within the workspace run | Passed (at `e8cfe134`) |
| Formatting, lint | `cargo fmt --all --check`; `bash scripts/lint-host.sh` | Clean (at `e8cfe134`) |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,128 passed, 0 failed, 13 ignored (at `e8cfe134`) |
| CI | GitHub Actions on `53e35280` | Passed |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Interop, target `eb826cde` | the same against the `eb826cde` export | 4/4; 12/12 |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: the `Upstream-Commit` trailers map `3305fc1c` to `0abfc4a9`,
`e9d82e69` to `124d2870` and `eb826cde` to `e8cfe134`, one local commit each.

### Commits 49 to 52 (rgit tip `acb38a8a`)

Run on 2026-11-07 at `28ffb507`: `origin/dev` `397089a2` plus the
`eb826cde` interop record `c27c3cb5`, the four mapping commits and
`28ffb507`, which stamps built-in destination announces (commit 50's
announced cost). Same host. Interop against `acb38a8a` used a disposable
export of that commit (`import RNS` reports 1.6.0 from it); the baseline
`5d38ce30` was exercised from the configured checkout. The workspace,
hooks and interop runs were made one commit earlier, before a test helper's
return type was given an alias for clippy; lint and the new tests were
rerun after it.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | the tests named in the analyses of commits 50 and 52 | Passed |
| Formatting, lint | `cargo fmt --all --check`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace --no-fail-fast` | 3,184 passed, 0 failed, 13 ignored |
| Hooks feature suite | `cargo test --workspace --features rns-hooks --no-fail-fast` | 3,250 passed, 0 failed, 13 ignored |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Interop, target `acb38a8a` | the same against the `acb38a8a` export | 4/4; 12/12 |
| Drift | `python3 scripts/check_upstream_drift.py --json` (fetched 2026-11-07T06:59Z) | rgit `acb38a8a` ahead by the 52 audited commits; GitHub `e40191b3` behind |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: the `Upstream-Commit` trailers map `f15b3487` to `eac35991`,
`426673e9` to `395bf7d2`, `c97e2158` to `b99fe100` and `acb38a8a` to
`9c573ff8`, one local commit each.

### Commits 53 to 65 (rgit tip `c5d205ff`)

Run on 2026-11-09 at `fe5b4a3e`: `origin/master` `32f69705` plus the
inventory commit `787d26f9` and the thirteen mapping commits. Same host.
Interop against `c5d205ff` used a disposable export of that commit at
`/tmp/ret-c5d205ff` (`import RNS` reports 1.6.0 from it); the baseline
`5d38ce30` was exercised from the configured checkout. The audit text
written after the run changes no code.

| Gate | Command | Result |
|---|---|---|
| Focused regressions | the tests named in the analyses of 53, 54, 56, 57, 59 and 60 | Passed; `hop_limiter_is_read_from_the_filter_section` failed before 54's change |
| Formatting, lint | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `bash scripts/lint-host.sh` | Clean |
| Workspace | `cargo test --workspace` | 3,206 passed, 0 failed |
| Hooks feature suite | `cargo test --workspace --features rns-hooks` | 3,272 passed, 0 failed |
| Interop, baseline `5d38ce30` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Interop, target `c5d205ff` | the same against the `c5d205ff` export | 4/4; 12/12 |
| Drift | `python3 scripts/check_upstream_drift.py --upstream-dir <checkout>` (fetched 2026-11-09T09:01Z) | GitHub and rgit both at `c5d205ff`, ahead by the 65 audited commits |
| Docker, release builds, VPS smoke, hardware | Not run | Pending for promotion |

Mapping check: the `Upstream-Commit` trailers map `65a7208a` to
`566e28db`, `01aef5bc` to `5fe1e44c`, `29e5a997` to `63c0ad65`, `50e939ab`
to `d9d4e51e`, `9d67be9a` to `db1a45cf`, `dad1302b` to `5625be8a`,
`1fee7af7` to `d47ee922`, `baccc6d8` to `6335e6b2`, `2960e6a4` to
`99819b31`, `cb126089` to `c96197da`, `d4af18fd` to `f1f281b3`, `e0da9c38`
to `9a1e9110` and `c5d205ff` to `fe5b4a3e`, one local commit each, and no
upstream hash appears twice in the history.

### Promotion gates (2026-11-09)

Run on the promoted tree `0a2f98d9`: `origin/master` `39357f14` with the
per-interface announce limits fix `807c62ba` and the `rusqlite` upgrade
`0a2f98d9`. Same host.

| Gate | Command | Result |
|---|---|---|
| Workspace | `cargo test --workspace` | 3,208 passed, 0 failed |
| Hooks feature suite | `cargo test --workspace --features rns-hooks` | 3,274 passed, 0 failed |
| Native hooks | `cargo test -p rns-net --features rns-hooks-native --lib` | 1,352 passed, 0 failed |
| Compact engine threads | `cargo test -p rns-net --features compact-threads-timers,compact-threads-work,compact-threads-services,compact-threads-io` | 1,408 passed, 0 failed |
| `rns-ctl` TLS | `cargo test -p rns-ctl --features tls` | 134 passed, 0 failed |
| Built-in hooks | `e2e_hooks builtin`; `test_hook_api_loads_reloads_lists_and_unloads_builtin_hook` | 4/4; passed (the E2E target first failed to compile: two feature-gated `InterfaceConfig` literals lacked the new field, fixed in `807c62ba`) |
| No-default-features | the three CI `cargo check` commands | Passed |
| Formatting, lint | `cargo fmt --all --check`; workspace clippy; `bash scripts/lint-host.sh` | Clean |
| Python tools, web UI | `compileall`, 19 unit tests; `node --test rns-ctl/assets/app.smoke.test.js` | Passed |
| RustSec | `cargo audit`; `cargo audit --file rns-esp32/Cargo.lock` | RUSTSEC-2026-0459 in `libsqlite3-sys` 0.38.2, fixed by the `rusqlite` 0.41 upgrade; then clean |
| Interop, target `c5d205ff` | `python_interop`; `utility_interop -- --include-ignored` | 4/4; 12/12 |
| Release builds | `cargo build --release -p rns-server -p rns-ctl --features rns-hooks-native` | `rns-server 0.6.1890-0a2f98d9`, `rns-ctl 0.8.1890-0a2f98d9` |
| ARMv7 | the five CI ARMv7 build-smoke commands | Passed |
| Tarball | `scripts/package-rns-server-tarball.sh` | `dist/rns-server-linux-x86_64.tar.gz` |
| Docker | `./tests/docker/run-all.sh` | 8 of 10 runs passed (109 checks passed, 0 failed, 31 skipped); the 30-node scale run could not bind host port 8095 (held by an unrelated service) and the NAT hole punching network's 172.22.0.0/24 overlaps an unrelated Docker network; CI `Docker E2E` covers both |
| Dual-VPS smoke | `scripts/manual-backbone-smoke.sh --daily` with the release binary | 55 passed, 0 failed |
