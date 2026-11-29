# Reticulum 1.6.1 rgit `20bd15cd` Parity Record

## Baseline

| Field | Value |
|---|---|
| Previous accepted version | `1.6.1` (rgit `606a1691`, past the signed tag at `cff4d03f`) |
| Previous normative commit | `606a16911d64cdbcef8ea8babb85aa8fa2f78e79` |
| Accepted version | `1.6.1` (unchanged; `RNS/_version.py` is not touched by the range) |
| Normative tag or ref | rgit `master` tip, untagged; not on the GitHub mirror when accepted |
| Normative commit | `20bd15cdf65e0c9227902d134b2e25220d0548d0` |
| Root tree | `712389fe6d94862909df6956701c0fc1e6fec915` |
| `RNS` tree | `8270e391cf528836f44fa3357771cc2bb1da31d5` |
| Version assertion | `RNS.__version__ == "1.6.1"` |
| Audited range | `606a16911d64cdbcef8ea8babb85aa8fa2f78e79..20bd15cdf65e0c9227902d134b2e25220d0548d0` (1 commit) |
| Acceptance date | `2026-11-29` |
| Detailed audit | [reticulum-1.6.1-rgit-4-audit.md](reticulum-1.6.1-rgit-4-audit.md) |

The range is one rgit-only commit on top of `606a1691`, without a version
bump or a tag, so this is a same-version rgit advancement and uses the
`-rgit-4` record names; the earlier 1.6.1 records stay unchanged. The GitHub
mirror's tip was still `f55c0c6e`. No fixture is involved.

## Upstream Commit Audit

The commit has a final disposition and one non-empty mapping commit
carrying an `Upstream-Commit` trailer: 1 Structurally covered.

| Area | Upstream commits | Final handling |
|---|---|---|
| Python Android KISS interface | 1 (`20bd15cd`) | Structurally covered: rns-rs has no Android Python interfaces, and its native KISS interface opens a kernel serial device, so the UV-K1 USB driver choice and buffer parameters have no counterpart. A native KISS write error already takes the interface offline in every engine, and only the reader reopens the port, so two reconnect loops cannot run. The mapping commit records that invariant on `KissWriter`. |

## Compatibility Evidence

| Surface | Evidence |
|---|---|
| Wire and crypto | Unchanged; the commit has no wire or cryptographic change. |
| Transport and interfaces | Code review of the KISS write and reconnect paths in both engines (see the audit); `rns-net` KISS tests under the default engine and `engine-parallel`. |
| Links, channels, and resources | Unchanged. |
| Utilities and APIs | Unchanged. |
| Live interop | Not applicable: the changed upstream file is the Python Android KISS interface, which is neither a wire nor a crypto surface, and no native runtime code changed. |

## Acceptance Record

Gates were run on 2026-11-29 on `upstream/20bd15cd`; see the audit's
acceptance record for details.

| Gate | Result |
|---|---|
| Focused regression suites | Passed: the 42 `rns-net` KISS tests under the default engine and under `engine-parallel`. No new regression: the mapping commit changes a doc comment only. |
| Fixture regeneration/provenance | Not applicable: no fixture covers the KISS interface's error handling and the range changes no wire format. |
| Exact-target Python/Rust interop | Not applicable, as recorded above. |
| Workspace and feature suites | `cargo test -p rns-net` under the default engine: 1,770 passed, 0 failed, 4 ignored. The rest of the workspace and the other feature suites were not run; no other crate is touched. |
| Formatting and lint | `cargo fmt --all --check` and `bash scripts/lint-host.sh` clean. |
| Release/cross builds | Not run; the change is a doc comment. |
| Docker E2E | Not run; left to the promotion pull request's CI. |
| Hardware/manual validation | Not claimed: no UV-K1 radio or KISS TNC was exercised. |

## Caveats and Deferred Validation

- rns-rs does not reopen a KISS port whose writes fail while its reads keep
  working; upstream's desktop class, which rns-rs follows, does not either.
  Only the Android class now reconnects from the write path.
- With `panic_on_interface_error` set, a KISS frame the driver fails to send
  does not end the process, as with upstream's desktop class; only
  upstream's Android class now ends it then. The reader losing the port, or
  failing a held frame or beacon it writes, ends it in both (`36717857`).
- CI's 1.6.1 interop pin stays at the signed tag commit `cff4d03f`.
- The local upstream checkout (`/home/lelloman/Reticulum`) stays at
  `606a1691` until this lands; it moves to `20bd15cd` then, for the daily
  drift check.

## Promotion Result

Reticulum is accepted at `1.6.1`, normative commit
`20bd15cdf65e0c9227902d134b2e25220d0548d0`, the canonical `rgit/master`
tip. [UPSTREAM.md](../../UPSTREAM.md) records this baseline and links this
record; the detailed work record is
[reticulum-1.6.1-rgit-4-audit.md](reticulum-1.6.1-rgit-4-audit.md).
