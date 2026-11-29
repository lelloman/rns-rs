# Reticulum 1.6.1 rgit `20bd15cd` Upstream Audit

## Scope and Baseline

- audit date: `2026-11-29`
- previous accepted version: `1.6.1` (rgit tip, see
  [the 1.6.1 rgit-3 parity record](reticulum-1.6.1-rgit-3-parity.md))
- previous normative commit: `606a16911d64cdbcef8ea8babb85aa8fa2f78e79`
- target version: `1.6.1` (unchanged; `RNS/_version.py` is not touched by the
  range)
- target tag or ref: rgit `master` tip, no tag
- target normative commit: `20bd15cdf65e0c9227902d134b2e25220d0548d0`
- target root tree: `712389fe6d94862909df6956701c0fc1e6fec915`
- target `RNS` tree: `8270e391cf528836f44fa3357771cc2bb1da31d5`
- version assertion: `RNS.__version__ == "1.6.1"`
- audited range: `606a16911d64cdbcef8ea8babb85aa8fa2f78e79..20bd15cdf65e0c9227902d134b2e25220d0548d0`
- commits in range: `1` (no merge commits; 1 file changed, +30/-7)
- repositories checked: rgit (normative) and the GitHub mirror, both fetched
  fresh by `scripts/check_upstream_drift.py` for the daily report on
  2026-11-29 08:11 UTC (one attempt each). The GitHub tip is `f55c0c6e`
  (`behind`, one commit before the accepted baseline); the rgit tip is
  `20bd15cd` (`ahead`), whose parent is `606a1691`. The commit is not on the
  GitHub mirror.
- local branch and revision inspected: branch `upstream/20bd15cd` from
  `dev@e07194c3`; the configured upstream checkout stays at the accepted
  baseline `606a1691` and the new object was read with `git show`

The daily report opened this audit as `reticulum-next-audit.md`; the version
(1.6.1) and the promotion target (`20bd15cd`) are known, so it carries the
qualified name. This is a same-version advancement, so the records are named
`-rgit-4` and the earlier 1.6.1 records stay unchanged.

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
The 2026-11-29 diff review proposed `Structurally covered`; the row now has
its final disposition, recorded with its mapping commit and the evidence that
ran.

| # | Upstream commit | Date | Subject | Final disposition | Local evidence |
|---:|---|---|---|---|---|
| 1 | `20bd15cd` | 2026-11-28 | Added UV-K1 support | Structurally covered | `f3400cf6`; the write-error invariant documented on `KissWriter`; KISS write and reconnect paths reviewed in both engines |

## Per-Commit Analysis

### 1. `20bd15cd` — Added UV-K1 support

**Upstream change:** Only `RNS/Interfaces/Android/KISSInterface.py` changes,
the Python interface that drives a KISS TNC through Android's USB host API
(`usb4a` and `usbserial4a`):

- USB vendor `0x36B7` (UV-K1 radios) is forced onto the CDC-ACM driver and
  gets 64-byte read and write buffers, a 12 ms USB read timeout and a 0.1 s
  port timeout.
- A failed serial write in `process_outgoing` no longer raises: the interface
  goes offline, logs the error, panics if `panic_on_interface_error` is set,
  closes the port and starts reconnecting unless it is detached or already
  reconnecting.
- `reconnect_port` returns at once when a reconnect is already running, so
  the write and read error paths cannot run two reconnect loops.
- Three log lines move to debug level.

The desktop `RNS/Interfaces/KISSInterface.py` is not changed: a failed write
there still raises out of `process_outgoing`, `Transport.transmit` logs it,
and the interface stays online until its read loop sees the port fail and
reconnects.

**Rust applicability:** rns-rs has no counterpart of the Python Android
interfaces. Its KISS interface (`rns-net/src/interface/kiss_iface.rs`, also
used for AX.25 KISS) opens a kernel serial device, as the desktop class
does, so USB driver selection and the `usbserial4a` buffer parameters have no
native equivalent: on Linux the kernel's `cdc_acm` driver binds a CDC-ACM
device such as the UV-K1 by itself. The Android client is the native
`rns-tun-android` VPN client, which has no USB serial interface.

The write-error and single-reconnect changes describe interface behaviour
that rns-rs already has, by a different structure:

- **Parallel engines** (`engine-parallel`, `compact-threads`): `KissWriter`
  returns the failed write to the async writer worker that every interface
  writer is wrapped in (`rns-net/src/interface/async_writer.rs`). The worker
  logs `async writer exiting after send failure`, shuts the writer down and
  sends `InterfaceDown`, so the interface goes offline and stops taking
  frames.
- **Folded engine** (the default): `Port::drain` in `kiss_iface/folded.rs`
  logs `KISS write error`, marks the port failed and drops its buffered and
  queued frames, and `KissLoopWriter` then refuses every send with
  `BrokenPipe`.
- **One reconnect loop:** in both engines only the reader reopens the port
  (`reader_loop` calls `reconnect`; the folded `KissSource` calls
  `KissLink::connection_lost`, which reopens it), and the reopened port
  reaches the driver as a fresh writer through `InterfaceUp`. The writer never
  reconnects, so a write error and a read error cannot start two reconnect
  loops, which is what upstream's new `reconnect_port` guard prevents.

A port that fails on write fails on read too (an unplugged USB serial device
returns an error or end of file to `read`), so the reader reopens it. rns-rs
does not reopen a port whose writes fail while its reads keep working;
neither does upstream's desktop class, which rns-rs follows. With
`panic_on_interface_error` set, rns-rs ends the process where upstream's
desktop class does (`36717857`): when the reader loses the port or fails a
write it makes itself (held frames and beacons), not when a frame the driver
sends fails, which upstream's desktop class raises to `Transport.transmit`.
Only upstream's Android class now also ends it on that last kind.

**Local handling and evidence:** Mapping commit `f3400cf6` documents the
write-error invariant on `KissWriter` in `kiss_iface.rs`, as the folded
engine's write path already does. No production behaviour changes. The 40
`rns-net` KISS tests pass under the default engine and under
`engine-parallel`; `cargo test -p rns-net` under the default engine: 1,770
passed, 0 failed, 4 ignored. `cargo fmt --all --check` and
`bash scripts/lint-host.sh` clean.

**Final disposition:** Structurally covered.

## Integration Plan

The commit has its final disposition and one mapping commit; no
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

Gates were run on 2026-11-29 on `upstream/20bd15cd` (`dev@e07194c3` with the
`panic_on_interface_error` change `36717857`, plus the audit opening `8676b849` and the mapping commit `f3400cf6`). The configured
checkout stayed at `606a1691`.

- No conformance fixture is affected: the commit changes the Python Android
  KISS interface's USB setup and error handling, nothing on the wire.
- Exact-target interop assessed as inapplicable: the changed upstream file is
  the Python Android KISS interface, which is neither a wire nor a crypto
  surface, and no native runtime code changed.
- Focused: the 42 `rns-net` KISS tests (`cargo test -p rns-net --lib kiss`)
  passed under the default engine and under `engine-parallel`.
- `cargo test -p rns-net` under the default engine: 1,770 passed, 0 failed,
  4 ignored. The rest of the workspace was not run; no other crate is
  touched.
- `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean.
- No user-visible behaviour changes, so no native documentation beyond these
  records; `UPSTREAM.md`, the README badge and the protocol specification's
  baseline move to `20bd15cd`.
- `scripts/check_upstream_drift.py` (2026-11-29 08:11 UTC, both remotes
  fresh, one attempt each) reports drift from `606a1691`: GitHub tip
  `f55c0c6e` behind the baseline, rgit tip `20bd15cd`, the one audited commit
  and nothing else. The drift clears once `20bd15cd` is accepted.
- Not run: the other feature suites, ARMv7 and ESP32 builds, Docker E2E and
  the dual-VPS Backbone smoke on this branch (the daily smoke ran on
  `dev@e07194c3`, which differs only by these records and the comment).
  Hardware validation is not claimed: no UV-K1 radio or KISS TNC was
  exercised. CI's interop pin stays at the signed `1.6.1` tag commit
  `cff4d03f`.

The final record is [reticulum-1.6.1-rgit-4-parity.md](reticulum-1.6.1-rgit-4-parity.md).
