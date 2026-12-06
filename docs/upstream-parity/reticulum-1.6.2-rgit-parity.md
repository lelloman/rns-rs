# Reticulum 1.6.2 rgit `88bbf939` Parity Record

## Baseline

| Field | Value |
|---|---|
| Previous accepted version | `1.6.2` (rgit `b572537e`, untagged at acceptance) |
| Previous normative commit | `b572537e2b08984ff78ac4fcc586a85bafbf8038` |
| Accepted version | `1.6.2` (unchanged; `49772431` sets `RNS/_version.py`) |
| Normative tag or ref | signed `1.6.2` tag (object `68605d43`) = rgit `master` = GitHub `master` |
| Normative commit | `88bbf939a8e2a3b61f2504d011cfd685c9de290c` |
| Root tree | `9ab799199ae124983a0aed230efc5d7a01d3654d` |
| `RNS` tree | `3219056197aa4f36dc01c5f3ad9dab4036386e22` |
| Version assertion | `RNS.__version__ == "1.6.2"` |
| Audited range | `b572537e2b08984ff78ac4fcc586a85bafbf8038..88bbf939a8e2a3b61f2504d011cfd685c9de290c` (4 commits) |
| Acceptance date | `2026-12-03` |
| Detailed audit | [reticulum-1.6.2-rgit-audit.md](reticulum-1.6.2-rgit-audit.md) |

Upstream signed the `1.6.2` tag on `88bbf939`, four commits after the
accepted untagged `b572537e`, so these are the `1.6.2-rgit` records and
the [1.6.2 records](reticulum-1.6.2-parity.md) stay unchanged. Both remotes
carry the tag. Its SSH signature was not verified locally (no
allowed-signers file is configured).

## Upstream Commit Audit

Each commit has a final disposition and one non-empty mapping commit
carrying an `Upstream-Commit` trailer: 1 Integrated, 3 Non-runtime.

| Area | Upstream commits | Final handling |
|---|---|---|
| Link packet callbacks | 1 (`b2c2f590`) | Integrated (`a558e287`): upstream now runs a link's packet callbacks on one thread, in arrival order, behind a 2048-packet drop-oldest queue. A `LinkPacketHandler` from the new `Callbacks::link_packet_handler` gets a link's packets the same way, on the link's own thread, with drops counted in `LinkInfoEntry::inbound_dropped`; without one, packets reach `on_link_data` on the driver thread as before. |
| Tests | 1 (`b87d4c54`) | Non-runtime (`b26aab01`): an e2e counterpart of upstream's in-order test, 64 sequenced packets each way over a link, through `on_link_data` and through a handler. |
| Changelog, release | 2 (`fb450ed1`, `88bbf939`) | Non-runtime (`7f05cc8a`, `8d38b886`): the changelog bullet is cross-checked against `b2c2f590`; the regenerated manual is not vendored, and the signed tag is recorded. |

`8603a4a5` (no trailer) adds the signed 1.6.2 release to CI's interop
matrix beside 1.6.1.

## Compatibility Evidence

| Surface | Evidence |
|---|---|
| Wire and crypto | No change in the range. |
| Transport and interfaces | No change in the range. |
| Links, channels, and resources | A slow link packet handler holds up neither the driver nor other links; past 2048 queued packets the oldest are dropped and counted; a panicking handler goes on; packets reach a handler and `on_link_data` complete and in order, in driver regressions and e2e over a real link in both directions. |
| Utilities and APIs | `Callbacks::link_packet_handler` and `LinkPacketHandler` are new, and links report `inbound_dropped` (also in `/api/links`); the five version-asserting fixture generators reproduce every fixture byte for byte at the target. |
| Live interop | Exact-target Python interop at `88bbf939` passed in all three engines, with the direct-link, utility, rnsd, placeholder, rnodeconf and rns-git suites (see the audit). |

## Acceptance Record

Gates were run on 2026-12-03 on `upstream/88bbf939` at `8603a4a5`, and
rerun the same day after the `b2c2f590` port; see the audit's acceptance
record for details.

| Gate | Result |
|---|---|
| Focused regression suites | Passed: the three link packet handler regressions (30 runs in a row), the default-path ordering regression, and the e2e ordering tests through `on_link_data` and through a handler (three runs). |
| Fixture regeneration/provenance | Five generators rerun against `88bbf939`: every fixture byte-identical. |
| Exact-target Python/Rust interop | Passed against a `88bbf939` worktree: `python_interop` 6 passed per engine (default, `compact-threads`, `engine-parallel`), direct-link 2, utility 34, rnsd 11, placeholders 1, rnodeconf 32, `rns-git --lib` 233, work lifecycle 1. |
| Workspace and feature suites | `cargo test --workspace`: 4,029 passed, 0 failed, 76 ignored; `rns-net --features engine-parallel --lib`: 1,684 passed. Other feature suites not run. |
| Formatting and lint | `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean. |
| Release/cross builds | Not run: no `rns-esp32` or platform code changed; ARMv7 left to CI. |
| Docker E2E | Not run; left to the promotion pull request's CI. |
| Hardware/manual validation | Not claimed. |

## Caveats and Deferred Validation

- A link's packets go to its own thread only when the application gives
  the link a `LinkPacketHandler`. The default stays `on_link_data` on the
  driver thread, because `Callbacks` cannot leave it: a slow
  `on_link_data` still holds up the driver, as before this range.
- The stamp enforcement divergence from the [1.6.2 record](reticulum-1.6.2-parity.md)
  stands: `[stamps] enforce_stamps = no` turns enforcement off, which
  upstream's config cannot.
- The legacy 20-round discovery stamp fallback goes away in upstream 1.6.3
  according to `bc848250`'s subject; rns-rs follows when that lands.
- The local upstream checkout (`/home/lelloman/Reticulum`) stays at
  `b572537e` until this lands; it moves to `88bbf939` then, for the daily
  drift check.

## Promotion Result

Reticulum is accepted at `1.6.2`, normative commit
`88bbf939a8e2a3b61f2504d011cfd685c9de290c`, the signed `1.6.2` release.
[UPSTREAM.md](../../UPSTREAM.md) records this baseline and links this
record; the detailed work record is
[reticulum-1.6.2-rgit-audit.md](reticulum-1.6.2-rgit-audit.md).
