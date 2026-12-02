# Reticulum 1.6.2 Parity Record

## Baseline

| Field | Value |
|---|---|
| Previous accepted version | `1.6.1` (rgit `c40791e5`, past the signed tag at `cff4d03f`) |
| Previous normative commit | `c40791e5737ff6eb8caf2583e5b067268f3f332a` |
| Accepted version | `1.6.2` (`49772431` sets `RNS/_version.py`) |
| Normative tag or ref | rgit `master` tip, untagged; not on the GitHub mirror when accepted |
| Normative commit | `b572537e2b08984ff78ac4fcc586a85bafbf8038` |
| Root tree | `86eaddcdffd3c13e110be27c0c91a49b26dcce39` |
| `RNS` tree | `e834b01bbb13e1eedd35e9f7dad2950ef9b9f24c` |
| Version assertion | `RNS.__version__ == "1.6.2"` |
| Audited range | `c40791e5737ff6eb8caf2583e5b067268f3f332a..b572537e2b08984ff78ac4fcc586a85bafbf8038` (8 commits) |
| Acceptance date | `2026-12-02` |
| Detailed audit | [reticulum-1.6.2-audit.md](reticulum-1.6.2-audit.md) |

The range bumps the version to 1.6.2 and dates its changelog section, but
no `1.6.2` tag exists yet. If a signed tag later lands on a different
commit, it gets its own `-rgit` records and these stay unchanged. The
GitHub mirror's tip was still `f55c0c6e`.

## Upstream Commit Audit

Each commit has a final disposition and one non-empty mapping commit
carrying an `Upstream-Commit` trailer: 5 Integrated, 3 Non-runtime.

| Area | Upstream commits | Final handling |
|---|---|---|
| Stamp enforcement | 2 (`e2b846b6`, `38e36d44`) | Integrated (`57ad188b`, `13022d59`): `STAMPS_ENFORCED`, `LR_STAMPS_ENFORCED` and `ALWAYS_STAMP_LRS` default on. As upstream, the config file can only enable `always_stamp_lrs`; `enforce_stamps = no` turning enforcement off is a later divergence (see the caveats), and the runtime keys turn either off. Follow-ups without a trailer: `269bfc48` (remote management applies `[stamps]`), `a52c22e9` (discovery announces carry the destination stamp), `99d9d69e` (interop harnesses), `b5055c32` (CI pins). |
| Discovery stamps | 2 (`077f2eb1`, `bc848250`) | Integrated (`87ef4ebe`, `0a59ccfa`): discovery stamps are ground against the non-expanded workblock, and 20-round stamps are still accepted, valued against their own workblock, until upstream drops the fallback. |
| Interface discovery | 1 (`5f8e3b3d`) | Integrated (`129ca56e`): `RNS` announcers below 1.6.1 are no longer auto-connected. |
| Tests, version, changelog | 3 (`67212372`, `49772431`, `b572537e`) | Non-runtime (`f2075037`, `ef9bb446`, `e5cd70f3`): a non-expanded stamp regression; the fixture generators assert 1.6.2 and reproduce every fixture byte for byte; the changelog cross-check is in the audit. |

## Compatibility Evidence

| Surface | Evidence |
|---|---|
| Wire and crypto | Formats unchanged. Discovery stamps keep their size and place and are ground against a different workblock; both workblocks are accepted. Discovery announces now carry the announce stamp extension, as upstream's have since 1.6.1. |
| Transport and interfaces | A default engine drops unstamped announces and path requests; the driver stamps link requests to destinations without a cost; the autoconnect pool's version boundary is 1.6.0 rejected, 1.6.1 accepted. |
| Links, channels, and resources | Link requests are stamped and enforced by default; workspace suites with test-only unenforced constructors for tests not about stamps. |
| Utilities and APIs | `[stamps]` defaults follow the constants; `enforce_stamps = no` turns enforcement off, a divergence added after acceptance (upstream keeps it on); `global.stamps_enforced`, `global.lr_stamps_enforced` and `global.always_stamp_link_requests` turn it off at runtime. Documented in `docs/configuration.md`. |
| Live interop | Exact-target Python interop at `b572537e` passed in all three engines, with the direct-link, utility, rnsd, placeholder, rnodeconf and rns-git suites, and the same suite passed at `c40791e5` (see the audit). |

## Acceptance Record

Gates were run on 2026-12-02 on `upstream/b572537e` at `b5055c32`; see the
audit's acceptance record for details.

| Gate | Result |
|---|---|
| Focused regression suites | Passed: discovery workblock and legacy fallback, the default-enforcement engine and config tests, link request stamping, the autoconnect boundary and the discovery announce stamp; the fallback, boundary and discovery stamp regressions each fail without their change. |
| Fixture regeneration/provenance | Five generators rerun against `b572537e`: every fixture byte-identical. |
| Exact-target Python/Rust interop | Passed against a `b572537e` worktree: `python_interop` 6 passed per engine (default, `compact-threads`, `engine-parallel`), direct-link 2, utility 34, rnsd 11, placeholders 1, rnodeconf 32, `rns-git --lib` 233, work lifecycle 1. Same results against `c40791e5`. |
| Workspace and feature suites | `cargo test --workspace`: 4,022 passed, 0 failed, 76 ignored; `rns-net --features engine-parallel --lib`: 1,679 passed. Other feature suites not run. |
| Formatting and lint | `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean. |
| Release/cross builds | `rns-esp32` firmware check, clippy and fmt clean; ARMv7 not run. |
| Docker E2E | Not run; left to the promotion pull request's CI. |
| Hardware/manual validation | Not claimed: the ESP32 firmware was built, not flashed. |

## Caveats and Deferred Validation

- Deployed nodes drop unstamped announces, path requests and link requests,
  as 1.6.2 Python nodes do. Peers on Python 1.6.0 or earlier, which do not
  stamp by default, are cut off unless the node turns enforcement off.
  Accepted divergence (after acceptance, 2026-12-02): `[stamps]
  enforce_stamps = no` turns it off from the config, which upstream's
  cannot; the runtime keys also can. An enforcing vps-us relayed about 90%
  fewer links than with enforcement off.
- Receivers before 1.6.0 do not remove the stamp from announce app data, so
  they cannot read stamped discovery announces, from rns-rs or upstream.
- CI's interop matrix keeps only the signed 1.6.1 tag commit `cff4d03f`;
  1.4.2, 1.5.4, 1.5.5 and 1.6.0 were dropped, and 1.6.2 joins when the
  GitHub mirror has it. Until then 1.6.2 is verified from a local checkout.
- The legacy 20-round discovery stamp fallback goes away in upstream 1.6.3
  according to `bc848250`'s subject; rns-rs follows when that lands.
- The local upstream checkout (`/home/lelloman/Reticulum`) stays at
  `c40791e5` until this lands; it moves to `b572537e` then, for the daily
  drift check.

## Promotion Result

Reticulum is accepted at `1.6.2`, normative commit
`b572537e2b08984ff78ac4fcc586a85bafbf8038`, the canonical `rgit/master`
tip. [UPSTREAM.md](../../UPSTREAM.md) records this baseline and links this
record; the detailed work record is
[reticulum-1.6.2-audit.md](reticulum-1.6.2-audit.md).
