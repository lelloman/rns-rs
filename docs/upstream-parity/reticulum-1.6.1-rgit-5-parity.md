# Reticulum 1.6.1 rgit `c40791e5` Parity Record

## Baseline

| Field | Value |
|---|---|
| Previous accepted version | `1.6.1` (rgit `20bd15cd`, past the signed tag at `cff4d03f`) |
| Previous normative commit | `20bd15cdf65e0c9227902d134b2e25220d0548d0` |
| Accepted version | `1.6.1` (unchanged; `RNS/_version.py` is not touched by the range) |
| Normative tag or ref | rgit `master` tip, untagged; not on the GitHub mirror when accepted |
| Normative commit | `c40791e5737ff6eb8caf2583e5b067268f3f332a` |
| Root tree | `c86a22ebe13b330b028e98e42a8745db21f21960` |
| `RNS` tree | `954fb681b499c43a5d0deaf4d1bd3a8e744f8c08` |
| Version assertion | `RNS.__version__ == "1.6.1"` |
| Audited range | `20bd15cdf65e0c9227902d134b2e25220d0548d0..c40791e5737ff6eb8caf2583e5b067268f3f332a` (2 commits) |
| Acceptance date | `2026-11-29` |
| Detailed audit | [reticulum-1.6.1-rgit-5-audit.md](reticulum-1.6.1-rgit-5-audit.md) |

The range is two rgit-only commits on top of `20bd15cd`, without a version
bump or a tag, so this is a same-version rgit advancement and uses the
`-rgit-5` record names; the earlier 1.6.1 records stay unchanged. The GitHub
mirror's tip was still `f55c0c6e`. No fixture is involved.

## Upstream Commit Audit

Each commit has a final disposition and one non-empty mapping commit
carrying an `Upstream-Commit` trailer: 1 Integrated, 1 Structurally
covered.

| Area | Upstream commits | Final handling |
|---|---|---|
| Announce emission | 1 (`bd1024ff`) | Integrated (`df3f1ad7`): every local destination keeps the timebase of its latest announce, path responses included; an announce that is not a path response in a second not past it is retried after 2.5 s, and further ones are dropped while that retry waits. Applied to the node API, the stamper, the driver's path responses, built-in and discovery announces, and the ESP32 firmware. |
| Resources | 1 (`c40791e5`) | Structurally covered (`cadaf6a7`): the link manager registers the sender and marks it advertised before it returns the advertisement to the driver; a regression test pins the order. |

## Compatibility Evidence

| Surface | Evidence |
|---|---|
| Wire and crypto | Announce and resource formats unchanged. When a destination emits now follows upstream: no two non-path-response announces of one destination in the same second. |
| Transport and interfaces | Driver regressions for path-response timebases and deferred management announces; `test_rapid_announces` e2e. |
| Links, channels, and resources | Link manager resource ordering regression; workspace suites. |
| Utilities and APIs | `RnsNode::announce` and `try_announce` wait for a deferred retry and resolve `Interrupted` for a dropped announce; `announce_queued` returns `Ok` for both, as upstream's caller sees no difference. Documented on the methods and in `docs/protocol-spec.md` section 10. |
| Live interop | Exact-target Python interop at `c40791e5` passed in all three engines, with the utility, rnsd, placeholder and rnodeconf suites (see the audit). |

## Acceptance Record

Gates were run on 2026-11-29 on `upstream/c40791e5`; see the audit's
acceptance record for details.

| Gate | Result |
|---|---|
| Focused regression suites | Passed: five `rns-core` timebase tests, three `rns-net` timebase regressions (each fails with the gate disabled) and the resource ordering regression. |
| Fixture regeneration/provenance | Not applicable: no wire format changes. |
| Exact-target Python/Rust interop | Passed against a `c40791e5` worktree: `python_interop` 6 passed per engine (default, `compact-threads`, `engine-parallel`), direct-link 2, utility 34, rnsd 11, placeholders 1, rnodeconf 32. |
| Workspace and feature suites | `cargo test --workspace`: 4,018 passed, 0 failed, 76 ignored; `rns-net --features engine-parallel --lib`: 1,676 passed. Other feature suites not run. |
| Formatting and lint | `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean. |
| Release/cross builds | `rns-esp32` firmware check, clippy and fmt clean; ARMv7 not run. |
| Docker E2E | Not run; left to the promotion pull request's CI. |
| Hardware/manual validation | Not claimed: the ESP32 firmware was built, not flashed. |

## Caveats and Deferred Validation

- Upstream keeps the timebase on each `Destination` object, so a new object
  starts from 0; rns-rs keeps it per destination hash, so a destination
  registered again continues from the timebase it last emitted. That can
  defer one announce made within the same second of a re-registration.
- Upstream's `announce()` returns `None` for a sent, deferred or dropped
  announce. rns-rs's confirmed APIs must report what was written, so a
  dropped announce resolves `Interrupted` there; `announce_queued` keeps
  upstream's silence.
- The promotion found that `panic_on_interface_error` from `36717857` was
  still set by leftover configuration in in-process test nodes, which could
  end the e2e test binary with status 255; `fda7cbb9` turns it off there.
- CI's 1.6.1 interop pin stays at the signed tag commit `cff4d03f`.
- The local upstream checkout (`/home/lelloman/Reticulum`) stays at
  `20bd15cd` until this lands; it moves to `c40791e5` then, for the daily
  drift check.

## Promotion Result

Reticulum is accepted at `1.6.1`, normative commit
`c40791e5737ff6eb8caf2583e5b067268f3f332a`, the canonical `rgit/master`
tip. [UPSTREAM.md](../../UPSTREAM.md) records this baseline and links this
record; the detailed work record is
[reticulum-1.6.1-rgit-5-audit.md](reticulum-1.6.1-rgit-5-audit.md).
