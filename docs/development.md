# Development

This page is the checklist for working on rns-rs: the commands CI runs, how
the test layers fit together, and where benchmarks and release procedures
live. Read [CONTRIBUTING.md](../CONTRIBUTING.md) first for authorship and
license rules.

## Standard checks

Run these before opening a pull request. CI runs the same set.

```bash
cargo test --workspace            # all workspace members
cargo fmt --check                 # formatting
bash scripts/lint-host.sh         # clippy, warnings are errors, native hooks enabled
```

The lint script enables `rns-hooks` coverage but deliberately avoids a
workspace-wide `--all-features`: that would turn on `rns-crypto/espidf`, which
pulls in `esp-idf-sys` and fails on a normal host. ESP32 validation is a
separate lane under `rns-esp32/`.

## Test layers

### Unit and integration tests

```bash
cargo test                        # default workspace members
cargo test -p rns-core            # one crate
cargo test --workspace --features rns-hooks    # with native hooks, as CI does
cargo test -p rns-ctl --features tls
```

The `rns-hooks` WASM examples must be built before the hook integration tests
can load them:

```bash
./rns-hooks/build-examples.sh
cargo test -p rns-net --features rns-hooks-wasm,rns-hooks-builtin --test e2e_hooks builtin
```

### Conformance vectors

The crypto, protocol, transport, link, resource, IFAC and `conformance_1_4_0`
fixtures under `tests/fixtures/` were generated from a pinned Reticulum 1.4.0
checkout and keep that provenance on purpose. To regenerate them:

```bash
RETICULUM_UPSTREAM_DIR=/path/to/Reticulum python3 tests/generate_vectors.py
```

The other fixture sets (argparse, `rnstatus`, `rnid`, discovery records and
others) have their own `tests/generate_*.py` scripts, each pinned to the
upstream release it reads.

### Live Python interop

These need a Python Reticulum checkout on `PYTHONPATH`. CI runs them against
Reticulum 1.6.1 and 1.6.2, each pinned by commit and `RNS` tree hash. Since 1.6.2 rns-rs
enforces stamps by default, as upstream does, so releases that do not stamp
by default (1.6.0 and earlier) are no longer pinned.

```bash
export RETICULUM_UPSTREAM_DIR=/path/to/Reticulum
export PYTHONPATH=$RETICULUM_UPSTREAM_DIR
cargo test -p rns-net --test python_interop -- --nocapture
cargo test -p rns-net --test direct_link_python_interop -- --ignored --nocapture
cargo test -p rns-cli --test utility_interop -- --ignored --nocapture
cargo test -p rns-cli --test rnsd_cli -- --nocapture
cargo test -p rns-cli --test placeholders -- --ignored --nocapture
cargo test -p rns-rnodeconf --test rnodeconf -- --ignored --nocapture
cargo test -p rns-git --lib -- --nocapture
cargo test -p rns-git --test e2e python_work_lifecycle_interop -- --ignored --nocapture
```

CI also runs `python_interop` under each engine (`--features compact-threads`
and `--features engine-parallel`); the `Reticulum Interop` job in
`.github/workflows/ci.yml` has the full list.

rns-git's Python-peer tests skip themselves when `RNS` cannot be imported,
unless `RETICULUM_UPSTREAM_DIR` is set, in which case they fail.

### Docker end-to-end suites

Twenty-one numbered suites under `tests/docker/suites/` exercise multi-node
behaviour on generated chain, mesh, and star topologies: health, announces
over one and many hops, packet delivery, proofs, identity recall, path tables,
convergence, scale, link lifecycle, channels, resource transfer, concurrent
links, node restart, burst traffic, sentinel blacklisting, and stamped
announce and path request emission through the runtime `global.stamp_*`
switches. Separate
directories add shared-client reconnection, links between sibling clients of a
shared instance and from a directly adjacent peer (issue #183, run with the
daemon's transport both disabled and enabled), `rns-server`
supervision, NAT traversal for Direct Link, and the privileged Linux `rntun`
suite with real TUN devices. The shared-instance-links test also builds a
Python image with `rns==1.6.0` from PyPI (override with `RNS_VERSION`), so it
needs network access on first run.

The matrix runner prints the wall time of every round in its summary. Rounds
are the expensive unit: starting a topology and tearing it down costs more than
most suites, so every suite that needs five nodes shares one chain-5 round,
suites that skip themselves do not trigger the inter-suite settle, and
containers get a two-second stop timeout (`COMPOSE_STOP_TIMEOUT`). The
`rns-server` image shares the cargo caches of the main test image, so only its
first build compiles the dependencies.

```bash
./tests/docker/run-all.sh                                 # full matrix
./tests/docker/run.sh --topology chain-3 --suite 01       # one suite on one topology
./tests/docker/run.sh --topology chain-5 --suite 03,08    # several suites, comma-separated
./tests/docker/nat-punch/run.sh
./tests/docker/nat-matrix/run.sh [case ...]               # needs a privileged container
./tests/docker/rns-server/run.sh
./tests/docker/shared-client-reconnect/run.sh
./tests/docker/shared-instance-links/run.sh
./tests/docker/rntun/run.sh                               # needs privileged containers
```

### Soak test

A long-running mixed mesh of Rust and upstream nodes under continuous
announce, probe, `rncp` and `rnx` load, tracking stalls, memory growth and
path table churn. See [Mixed-Mesh Soak Test](soak-test.md).

```bash
scripts/mixed_mesh_soak.py --duration 24h --workdir /var/tmp/rns-soak
```

### Python tooling tests

The operator scripts have their own tests, run by CI with
`python -m unittest discover -s tests -p 'test_*.py'`.

## What CI runs

| Job | Command or scope |
|-----|------------------|
| Cargo Test | WASM example build, interface-selection and no-std `cargo check`, `cargo test --workspace` (on a pull request, the crates the change reaches), `rns-net` tests on the compact engine |
| Cargo Test (rns-hooks) | Workspace tests with `--features rns-hooks`, `rns-hooks` with both backends, hook integration tests under each engine |
| Cargo Test (rns-ctl tls) | `cargo test -p rns-ctl --features tls` |
| Reticulum Interop | Live interop against five pinned Python versions |
| Docker E2E | `./tests/docker/run-all.sh` |
| Rustfmt, Clippy | `cargo fmt --check`, `bash scripts/lint-host.sh` |
| ARMv7 Build Smoke | Cross-builds of `rnsd` and `rns-ctl` with and without native hooks, and of `rns-server` with built-in hooks |
| rns-ctl-web-smoke | `node --test rns-ctl/assets/app.smoke.test.js` for the built-in UI |
| Android Client | `./gradlew testDebugUnitTest assembleDebug` in `rns-tun-android/` |
| ESP32 Lockfile | `rns-esp32/Cargo.lock` is up to date |
| ESP32 Host Clippy and Tests | Clippy on `rns-esp32`'s host-side library and tests, its host `cargo test` |
| ESP32 Firmware Clippy | `cargo clippy --features firmware --target xtensa-esp32s3-espidf --release` in `rns-esp32/` |
| Python Tools | Compile and unit-test `scripts/` and `tests/` |
| Upstream Badge | The README badge version matches `- Version:` in `UPSTREAM.md` |
| RustSec audit | `cargo audit` on the workspace and ESP32 lock files, weekly and on manifest or lock file changes. `deny.toml` configures `cargo-deny` for local runs; no job runs it |
| Fuzz | Coverage-guided fuzzing of the parsers of untrusted input, nightly and on changes to `fuzz/` |
| Coverage, Miri (rns-core) | Nightly: line coverage against per-crate floors (`scripts/coverage-floor.py`), Miri over `rns-core` |
| Mutants (rns-core) | Weekly mutation testing of `rns-core`, a report rather than a gate |

Workflows live in `.github/workflows/`: `ci.yml`, `rustsec.yml`, `fuzz.yml`,
`nightly.yml` (Coverage, Miri, Mutants), `esp32-release.yml` and
`esp32-lockfile-update.yml` (a weekly pull request with `cargo update` for
`rns-esp32/Cargo.lock`, which Dependabot cannot update).

### Which jobs a pull request runs

Every job runs on a push to `master`, on the nightly schedule and on a
manual run (`workflow_dispatch`). On a pull request, the first job
(`Select Jobs`, `scripts/ci_changes.py`) reads the files the pull request
changes and runs a heavy job only when the change can affect it. Rustfmt,
Clippy, Python Tools and Upstream Badge always run. If `Select Jobs` fails,
the run fails and every gated job runs.

A changed file inside a crate's directory changes that crate, and so every
crate that depends on it through a path dependency (normal, dev, build or
optional; the WASM hook examples count as dependencies of `rns-hooks`).
Cargo Test tests that set with `-p`, or the whole workspace when it is every
crate; its no-std, selected-interface and compact-engine steps run when the
set has `rns-core` or `rns-crypto`, `rns-cli` or `rns-ctl`, and `rns-net`.

| Job | Runs when the change reaches |
|-----|------------------------------|
| Cargo Test (rns-hooks) | A dependency of the hook crates, `rns-net`, `rns-cli`, `rns-ctl` or `rns-server` |
| Reticulum Interop | A dependency of `rns-net`, `rns-cli`, `rns-rnodeconf` or `rns-git` |
| Docker E2E | A dependency of `rns-ctl`, `rns-cli`, `rns-tun` or `rns-server`, or `tests/docker/` |
| ARMv7 Build Smoke | A dependency of `rns-cli`, `rns-ctl` or `rns-server` |
| Cargo Test (rns-ctl tls) | A dependency of `rns-ctl` |
| Android Client | Anything `rns-tun-android` depends on, including itself (Gradle files included) |
| ESP32 Lockfile | `rns-esp32/`, `vendor/`, or the manifest of a crate the firmware depends on |
| ESP32 Host Clippy and Tests, ESP32 Firmware Clippy | What runs ESP32 Lockfile, or any change to a crate the firmware depends on |
| rns-ctl-web-smoke | `rns-ctl/assets/` |

"A dependency of X" includes X itself. Paths outside the crates:

- `.github/workflows/ci.yml`, `scripts/ci_changes.py`, `Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml` and `.cargo/` run everything.
- `tests/fixtures/` counts as a change to the crates that read the fixtures,
  `bench/` (except its `.md` files) as one to `rns-bench`, and
  `docs/interface-discovery.md` as one to `rns-net`, which embeds it. When
  crate code starts reading another file outside its directory, add it to
  `EXTERNAL_INPUTS` in the script; `tests/test_ci_changes.py` fails until it
  is there.
- Other `.md` files, `docs/`, `scripts/`, `tests/*.py`, `fuzz/`,
  `tools/vps-history-dashboard/`, the other workflows, `deny.toml`, `LICENSE`
  and `.gitignore` run only the always-on jobs.
- Any other path runs everything.

`python3 scripts/ci_changes.py --range BASE HEAD` shows what a range
selects. To force the full suite on a pull request, add the `full-ci` label
and push (the label is read when a run starts), or start the CI workflow
manually on the branch. The Reticulum Interop matrix skips its steps rather
than the job, so each version still reports a check.

## Benchmarks

The benchmark runner measures verified application work between two Rust
processes over loopback TCP, optionally through a rate-limited relay. It is
an exploratory tool, not a regression gate.

```bash
./scripts/bench doctor
./scripts/bench run --profile smoke
./scripts/bench run --suite resource-mixed --profile mixed-quick
./scripts/bench report target/bench-results/<run-id>
```

[bench/README.md](../bench/README.md) documents profiles, scenarios, the
relay and three-node harnesses, and profiling. The `*-findings.md` files next
to it record individual investigations (compression, interface builds, link
packet packing, ratchet search, Resource preparation, release profile) with
their measurements. Criterion microbenchmarks live in each crate's
`benches/`.

## Upstream tracking workflow

When upstream Reticulum moves, the daily report flags drift, and the change is
audited commit by commit before `UPSTREAM.md` is promoted. The procedure, the
commit message trailer, and the templates are in the
[parity README](upstream-parity/README.md). The drift checker is
`scripts/check_upstream_drift.py`.

## Releases

- Workspace crates go to crates.io following the
  [publish runbook](crates-io-publish-runbook.md). Each crate is tagged
  `<crate>-v<version>` at the exact published commit.
- `rns-server` deployment tarballs come from
  `scripts/package-rns-server-tarball.sh`.
- The ESP32 firmware image is built by a GitHub Actions workflow on a matching
  tag; see the [ESP32 release runbook](esp32-release-runbook.md).
- The [2026 dependency upgrade audit](dependency-upgrades-2026.md) is the
  latest tree-wide dependency review.

## Repository layout

| Path | Contents |
|------|----------|
| `rns-*/` | Workspace crates, one directory each |
| `rns-hooks/examples/`, `rns-hooks/sdk/` | Example hooks and the guest SDK crates |
| `tools/rns-bench/`, `tools/vps-history-dashboard/` | Benchmark binary and the node history dashboard |
| `bench/` | Benchmark profiles, scenarios, harnesses, and findings |
| `tests/docker/` | End-to-end suites, topologies, and per-feature Docker scenarios |
| `tests/fixtures/` | Conformance vectors |
| `scripts/` | Lint, bench wrappers, packaging, drift check, daily report, smoke tests |
| `docs/` | This wiki |
| `vendor/` | Vendored `maybe-async-cfg`, excluded from the workspace |
| `data/`, `dist/`, `.local/` | Ignored by git: operator reports and databases, built bundles, local scratch |
