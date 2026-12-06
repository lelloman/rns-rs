# rns-server Operator Runbook

## Scope

`rns-server` is the default single-node product entrypoint for a supervised RNS
node. It owns:

- process lifecycle for `rnsd`
- hook sidecar lifecycle for `rns-sentineld` and `rns-statsd`
- persisted `rns-server.json` config
- the embedded `rns-ctl` HTTP API and built-in UI
- process readiness, recent lifecycle events, and durable process logs

Deployment uses one binary. At runtime, hook-enabled `rns-server` builds self-spawn `rnsd`, `rns-sentineld`, and `rns-statsd` from the same executable via `/proc/self/exe`, with `current_exe()` fallback. The packaged build uses native hooks and native sidecars.

## Build And Package

For a local release-style bundle:

```bash
bash scripts/package-rns-server-tarball.sh
```

That script builds the single deployable `rns-server` binary and writes a tarball under `dist/`.

For a direct local build without packaging:

```bash
cargo build --release --bin rns-server
```

If you want native dynamic-library hooks enabled in the node runtime:

```bash
cargo build --release --bin rns-server --features rns-hooks-native
```

`rns-hooks` is a compatibility alias for the native backend:

```bash
cargo build --release --bin rns-server --features rns-hooks
```

If you need the WASM hook backend:

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --bin rns-server --features rns-hooks-wasm
```

## Files And Paths

At runtime, `rns-server` resolves a config directory and uses it for:

- `config`
  The Reticulum runtime config consumed by `rnsd` and the sidecars.
- `rns-server.json`
  Product config managed through the API/UI.
- `logs/*.log`
  Durable stdout/stderr tails for supervised processes.
- `rns-sentineld.ready`, `rns-statsd.ready`
  Explicit readiness files written by the sidecars.
- `stats.db`
  Default SQLite path for `rns-statsd` unless overridden.
- `http-token`
  The generated control-plane bearer token (mode `0600`), when no token is
  configured and auth is enabled.

## Startup

Example startup:

```bash
rns-server start --config /path/to/node --http-host 127.0.0.1 --http-port 8080
```

Development startup from the workspace:

```bash
cargo run --bin rns-server -- start --config /path/to/node --http-host 127.0.0.1 --http-port 8080
```

Release-style startup from a local build:

```bash
cargo build --release --bin rns-server
./target/release/rns-server start --config /path/to/node --http-host 127.0.0.1 --http-port 8080
```

If you want native dynamic-library hooks enabled:

```bash
cargo build --release --bin rns-server --features rns-hooks-native
./target/release/rns-server start --config /path/to/node --http-host 127.0.0.1 --http-port 8080
```

If you use the packaged tarball, the runtime entrypoint is still just:

```bash
rns-server start --config /path/to/node --http-host 127.0.0.1 --http-port 8080
```

Useful flags:

- `--config PATH`
  Config directory containing `config` and `rns-server.json`.
- `--http-host HOST`
  Embedded control-plane bind host.
- `--http-port PORT`
  Embedded control-plane port.
- `--http-token TOKEN`
  Fixed bearer token for the control plane. Without it (and without
  `--disable-auth`), a token is generated at startup and written to
  `<config dir>/http-token` with mode `0600`; it is not written to `logs/*.log`.
- `--disable-auth`
  Disable control-plane auth.
- `--no-http`
  Disable the embedded control plane.
- `--dry-run`
  Print the launch plan and exit.
- `--stats-db PATH`
  SQLite path for `rns-statsd`, in place of `<config dir>/stats.db`.
- `--rnsd-bin PATH`, `--sentineld-bin PATH`, `--statsd-bin PATH`
  Advanced overrides that run a role from an external binary instead of
  self-spawning it (see [Self-Spawn Runtime](#self-spawn-runtime)).
- `-v`, `-q`
  Raise or lower the log level; repeat for more.

## VPS Experiment Targets

The VPS experiment now uses two operator targets:

| Target | SSH alias | Role |
| --- | --- | --- |
| `vps-eu` | `vps-eu` | Existing European VPS, formerly documented and scripted as `vps` |
| `vps-us` | `vps-us` | New US VPS for the doubled experiment |

Keep both machines configured with the same runtime layout unless a test case
explicitly calls out a regional difference:

- config root: `/var/lib/rns-node`
- embedded control plane: `127.0.0.1:18080`
- public Reticulum listener: configured by the node `config`
- installed binary: `/usr/local/bin/rns-server`

Recommended local SSH config:

```sshconfig
Host vps-eu
  HostName <eu-address>
  User root

Host vps-us
  HostName <us-address>
  User root
```

When an operation needs to run against both machines, loop over the target names
and keep the output labelled:

```bash
for host in vps-eu vps-us; do
  echo "== $host =="
  ssh "root@$host" 'systemctl status rns-server --no-pager'
  ssh "root@$host" '/usr/local/bin/rns-server --version; /usr/local/bin/rns-ctl --version'
done
```

### VPS Binary Deployment

Build clean release binaries from the commit you want to deploy:

```bash
cargo build --release -p rns-server -p rns-ctl --features rns-hooks-native
target/release/rns-server --version
target/release/rns-ctl --version
```

Only `rns-server` and `rns-ctl` are installed. `rns-server` spawns `rnsd`,
`rns-sentineld` and `rns-statsd` from its own executable, so do not install
those binaries separately or enable standalone `rnsd.service` /
`rns-ctl.service` units: on 2026-09-23 a leftover standalone `rnsd` took the
node's ports after a reboot. Use `rns-ctl -c /var/lib/rns-node` for status,
path and probe commands; standalone `rnstatus`, `rnpath` and `rnprobe` are not
installed.

The `rns-server.service` unit must set `KillMode=mixed`. On stop, the
supervisor asks `rnsd` to drain (up to 3 seconds) and then stops its children
itself with `SIGTERM`. `rnsd` saves its known destinations and transport state
(path table, packet hashes, tunnels, announce rates, accepted emissions) as it
exits, so it gets 30 seconds before `SIGKILL`; the sidecars get 2. Until
2026-11-27 `rnsd` also got 2, was killed before it finished saving, and each
restart loaded the transport state of the last 12-hourly save. With systemd's default `KillMode=control-group`, `SIGTERM` also
reaches `rnsd` directly, and it shuts down on its own within a second, before
it can finish draining or report its status. The supervisor then logs `rnsd
drain timed out before supervisor shutdown`; on 2026-11-05 this happened on
both hosts. With `mixed`, only the supervisor gets `SIGTERM`, and systemd
still sends `SIGKILL` to any process left in the unit once the supervisor has
exited or `TimeoutStopUSec` expires. Both VPS nodes set it in a drop-in:

```bash
ssh root@vps-eu 'mkdir -p /etc/systemd/system/rns-server.service.d
  printf "[Service]\nKillMode=mixed\n" > /etc/systemd/system/rns-server.service.d/killmode.conf
  systemctl daemon-reload; systemctl show rns-server -p KillMode'
```

Install the binaries on both VPS experiment nodes and restart the service.
Keep exactly one rollback copy, named after the commit being replaced:

```bash
for host in vps-eu vps-us; do
  echo "== $host =="
  scp target/release/rns-server target/release/rns-ctl "root@$host:/tmp/"
  ssh "root@$host" 'set -e; cd /usr/local/bin
    old=$(./rns-server --version | sed -E "s/.*-([0-9a-f]+)$/\1/")
    rm -f rns-server.prev-* rns-ctl.prev-*
    cp -p rns-server "rns-server.prev-$old"; cp -p rns-ctl "rns-ctl.prev-$old"
    install -m 0755 /tmp/rns-server rns-server
    install -m 0755 /tmp/rns-ctl rns-ctl
    rm -f /tmp/rns-server /tmp/rns-ctl
    systemctl restart rns-server'
  ssh "root@$host" '/usr/local/bin/rns-server --version; systemctl is-active rns-server'
done
```

The supervised processes usually report ready within 30 seconds, but on a
busy node it can take longer: on 2026-11-21 vps-eu needed about 100 seconds.
While it starts, `rnsd` logs nothing new, its threads wait and connections
queue on the listener, which looks like a hang but is not one. Wait up to four
minutes before treating a start as failed; `rnsd.log` shows `Transport
Instance will respond to probe requests` once startup is complete. Then check
the processes and the interfaces:

```bash
for host in vps-eu vps-us; do
  echo "== $host =="
  ssh "root@$host" 'curl -s 127.0.0.1:18080/api/processes; echo
    rns-ctl status -c /var/lib/rns-node | grep -c "Status    : Up"'
done
```

To roll back, install `rns-server.prev-<sha>` and `rns-ctl.prev-<sha>` over the
current binaries and restart the service. Builds that include the link
request cost (the stamp series after the 1.6.0 promotion) migrate the SQLite
known-destinations store to `user_version` 2 by adding an `lr_cost` column.
The migration is one-way: an older binary opens the migrated database but its
positional inserts fail against the extra column, so known destinations stop
being persisted and a `failed to persist known destinations` warning is
logged until the newer binary is reinstalled. The node keeps running. Expect
this when rolling back across that boundary, or restore the pre-upgrade
`storage/` copy together with the old binary.

Builds that include the upstream `c4ed59be` port use Python's 1.6.0 release
format, `user_version` 0. They rebuild a pre-release table (versions 1 to 3)
once, keeping its rows, which also drops `NOT NULL` from `packet_hash`.
(Python itself drops a pre-release table and relearns it from announces.)
Rolling back from there to a version 2 or version 3 build is safe: those
builds name their insert columns and treat version 0 as a new database, so
they only write their own version back, and the next upgrade rebuilds the
table again without losing rows.

After deploying, run the manual backbone smoke test below.

### Backbone Fast-Flap Protection

Backbone listeners automatically block clients that repeatedly connect for a
short time and disconnect. This pattern is commonly caused by clients attempting
to rotate interfaces while flooding announces or path requests, broken client
implementations, or generic network scanners. Rejecting a blocked address before
allocating a dynamic interface reduces log noise and avoids needless interface
turnover; the normal ingress rate limits still apply independently.

Fast-flap protection is enabled by default. These optional settings show the
defaults and can be placed in any listening `BackboneInterface` section:

```ini
[[Backbone Listener]]
  type = BackboneInterface
  enabled = yes
  listen_ip = 0.0.0.0
  listen_port = 4242

  # Set to no to disable both tracking and blocking.
  block_fast_flapping = yes

  # Minutes an address remains blocked after its most recent short connection.
  fast_flapping_block_time = 720

  # A connection lasting at least this many seconds is not a fast flap.
  fast_flapping_threshold = 20

  # Number of short connections allowed; the next one triggers blocking.
  fast_flapping_grace = 5
```

With the defaults, the sixth connection lasting less than 20 seconds blocks the
remote address for 12 hours from that connection. A connection lasting exactly
20 seconds is not counted. Setting `block_fast_flapping = no` disables both new
tracking and rejection based on previously recorded flaps for that listener.
`rnstatus`, or `rns-ctl status` on the VPS nodes, reports the current number of
blocked addresses as `Blocked` under the listener. Pass `-b` or
`--blocked-ips` to list the blocked addresses below that count, for example
`rns-ctl status -c /var/lib/rns-node -b`.

A listener accepts at most `client_limit` concurrent clients (default 500, as
upstream; `0` also means 500). The limit counts every client of that listener,
whatever its address: there is deliberately no per-address limit, since many
users can share one address behind NAT. A connection over the limit is
accepted and closed at once, before any other check. The rns-rs key
`max_connections` takes precedence when set (`0` there means no limit), and
can be changed at runtime with `rns-ctl`:

```ini
[[Backbone Listener]]
  type = BackboneInterface
  enabled = yes
  listen_port = 4242
  client_limit = 500
```

Addresses can also be blocked permanently with a `blocked_ips` file in the
node's configuration directory (next to `config`; for `rns-server`, the
`--config` directory, not the state directory), as upstream Reticulum reads
it:

```text
# One IPv4 or IPv6 address per line. Lines starting with # are skipped,
# and anything else (ranges, host names, trailing comments) is ignored.
203.0.113.7
2001:db8::1
```

The file is read once at startup and applies to every listening
`BackboneInterface` with fast-flap blocking enabled; a listener with
`block_fast_flapping = no` ignores it, as upstream does. These addresses never
expire and appear in the `-b` list. Clearing one with `rns-ctl backbone`
forgets it until the next start. Addresses are compared by value, so
`2001:DB8::1` in the file matches a peer upstream would report as
`2001:db8::1`, and an IPv4 entry matches its IPv4-mapped IPv6 form; scoped
IPv6 addresses (`fe80::1%eth0`) are not accepted.

### Manual Backbone Smoke Test

After deploying routing, path discovery or backbone config changes, run the live
manual smoke test from a workstation:

```bash
cargo build --release -p rns-server -p rns-ctl --features rns-hooks-native
scripts/manual-backbone-smoke.sh
```

The script starts two disposable local `rns-server` nodes, connects one only to
`vps-eu` and the other only to `vps-us`, then verifies announce propagation,
identity recall, bidirectional packets, link establishment and channel messages
through the live backbone fabric. See
[docs/manual-backbone-smoke.md](manual-backbone-smoke.md) for options and
failure interpretation.

### Daily VPS Report and Upstream Drift

Daily VPS checks include both per-host stats snapshots and the live manual
backbone smoke test using its `--daily` stress profile. That profile adds
Resource boundaries, concurrent Resources and links, controlled network
impairment, and forced Backbone reconnection coverage. The shared daily report
database lives on `vps-eu` at
`/var/lib/rns-node/vps_daily_reports.db`, with a working copy at
`data/vps_daily_reports.db` on whichever workstation is running the report.
Pull the shared database first, collect and review both host snapshots locally,
run the smoke test from the same workstation, then check whether upstream
Reticulum moved. Push the reviewed database back to `vps-eu` so the next
workstation starts from the latest history.

Each snapshot also records rolling 24-hour packet and byte totals from the live
stats database, grouped by packet type (`announce`, `data`, `linkrequest`, and
`proof`) and direction (`rx` and `tx`). These rows live in
`packet_traffic_24h` and make traffic-mix trends available to the historical
dashboard. Counts cover packet observations on all interfaces, so they measure
node traffic handled rather than unique end-user payload. A row with
`query_ok = 0` and counts of `-1` means the remote query failed; it must not be
treated as zero traffic.

Run each per-host snapshot command to completion before starting another
snapshot for the same host or the same local report database. The collector
performs several remote SSH queries, including reads from the live
`/var/lib/rns-node/stats.db`, and some of those remote queries can wait for up
to 180 seconds before returning their fallback values. Starting a second
collector while the first is still running can create duplicate rows for the
same host and date. If a collector appears stuck, first check for an existing
process with:

```bash
pgrep -af vps_daily_report.py
pgrep -af "ssh root@vps-"
```

Wait for any existing collector to finish unless it is clearly wedged. If the
operator intentionally stops a collector, inspect the local database before
continuing and keep only the newest complete row per host in report summaries.

The upstream Reticulum checkout location is workstation-local. Store it in the
gitignored file `.local/reticulum-upstream.path`; the first non-empty,
non-comment line must be the absolute path to the local upstream Reticulum
repository, for example:

```text
/home/operator/Reticulum
```

The accepted Reticulum baseline is the `Normative commit` recorded in
`UPSTREAM.md`; the pointed checkout is only the local repository used to fetch
and inspect upstream. Before reporting a delta, require the checkout's `HEAD`
to equal that recorded commit. This catches a stale or accidentally advanced
checkout instead of misreporting its distance from the remotes as unintegrated
work. Run `scripts/check_upstream_drift.py`; it fetches both remotes
independently (with one retry each), classifies each tip as `at_baseline`,
`behind`, `ahead`, or `diverged`, and deduplicates commits reachable from either
tip but not the baseline. A remote is allowed to be behind: the currently
accepted rgit commit can precede its GitHub mirror, so requiring the baseline to be an ancestor of both tips
would incorrectly fail a current checkout.

The command reports a per-remote fetch timestamp and error. If either refresh
fails, it labels the overall result `incomplete`, clearly marks the affected tip
as cached, continues inspecting the other remote, and exits 1. Never report a
cached tip as current after a failed refresh. The command otherwise exits 0
after a successful inspection, including when drift is reported, and exits 1
for configuration, checkout, fetch, or Git errors. Use
`--fail-on-drift` in automation to return 2 when unintegrated commits exist.
Use `--json` for stable machine-readable output and `--no-fetch` only when the
existing remote-tracking refs are intentionally being inspected offline.
`--no-fetch` labels the complete comparison as cached; it is diagnostic output,
not evidence that either upstream is current.

#### Drift-to-Parity Workflow

The daily operational flow is:

1. Complete and review both VPS snapshots and the live Backbone smoke test.
2. Compare the accepted `UPSTREAM.md` normative commit with both upstream
   remote tips.
   If either fetch fails, mark upstream freshness unknown and stop the parity
   decision; cached refs may be included only as explicitly stale context.
3. If both logs are empty, report that upstream parity is current and stop.
4. If either log contains commits, report the baseline, both remote tips, the
   union of commits ahead, and whether the two remotes agree.
5. Create or update the single active
   `docs/upstream-parity/reticulum-next-audit.md` from
   [the audit template](upstream-parity/AUDIT-TEMPLATE.md). This is the start of
   parity-update work; do not wait for implementation to begin the inventory.
6. Give every commit a disposition and record local implementation commits and
   focused evidence as the work proceeds. Follow the full
   [audit-to-parity workflow](upstream-parity/README.md).
7. Once the upstream version and exact promotion target are known, rename the
   active audit to `reticulum-X.Y.Z-audit.md`.
8. After all promotion gates are complete, create
   `reticulum-X.Y.Z-parity.md` from
   [the parity template](upstream-parity/PARITY-TEMPLATE.md), then update
   `UPSTREAM.md` and the README badge. The parity record is the final acceptance
   authority; the audit remains the detailed work record.

If an active `reticulum-next-audit.md` already exists, extend it with newly
observed commits rather than starting another dated analysis file. Never create
the final parity record merely because commits are visible upstream: promotion
requires completed dispositions and recorded acceptance results.

Create the active audit without overwriting an existing one:

```bash
ACTIVE_AUDIT=docs/upstream-parity/reticulum-next-audit.md
test -e "$ACTIVE_AUDIT" || cp docs/upstream-parity/AUDIT-TEMPLATE.md "$ACTIVE_AUDIT"
```

The daily report or handoff summary should include this block whenever upstream
has moved:

```text
Upstream parity: behind
Accepted baseline: <40-character commit>
GitHub tip: <40-character commit>
rgit tip: <40-character commit>
Commits ahead: <deduplicated count>
Active audit: docs/upstream-parity/reticulum-next-audit.md
```

Refresh the local refs first when an internet connection is available; the
version check compares the remote binaries against the local `origin/master` and
`origin/dev` refs by default. Build the local smoke-test binary before running
the live fabric check (the smoke test runs `rns-server` and uses `rns-ctl`):

```bash
git fetch origin
cargo build --release -p rns-server -p rns-ctl --features rns-hooks-native

mkdir -p data
if ssh root@vps-eu 'test -f /var/lib/rns-node/vps_daily_reports.db'; then
  scp root@vps-eu:/var/lib/rns-node/vps_daily_reports.db data/vps_daily_reports.db
fi

python3 scripts/vps_daily_report.py --host vps-eu --ssh-target root@vps-eu --stdout-summary
python3 scripts/vps_daily_report.py --host vps-us --ssh-target root@vps-us --stdout-summary

sqlite3 -header -column data/vps_daily_reports.db "
WITH latest AS (
  SELECT *,
         ROW_NUMBER() OVER (PARTITION BY host ORDER BY capture_ts_utc DESC) AS rn
  FROM daily_checks
  WHERE report_date = date('now') AND host IN ('vps-eu', 'vps-us')
)
SELECT host,
       capture_ts_utc,
       health_state,
       announce_24h,
       idle_timeout_events_24h
FROM latest
WHERE rn = 1
ORDER BY host;
"

scripts/manual-backbone-smoke.sh --daily

scripts/check_upstream_drift.py

# write data/daily-report-YYYY-MM-DD.md from the template below

scp data/vps_daily_reports.db root@vps-eu:/var/lib/rns-node/vps_daily_reports.db
```

Treat the daily VPS check as incomplete if the smoke test fails, even when both
SQLite snapshots were collected successfully. On smoke failure, rerun with
`scripts/manual-backbone-smoke.sh --daily --keep` if another reproduction is
needed; failure diagnostics and disposable local node state are preserved
automatically.

Treat a snapshot field value of `-1` as "remote query failed or timed out", not
as a valid zero count. In particular, `announce_24h = -1` means the collector
could not read the host's live `stats.db` announce counters within the remote
timeout, so the daily report should call out that the host stats snapshot is
incomplete even if the row was inserted. Do not push the shared DB until both
host snapshots have been reviewed, the smoke test has passed, and any duplicate
same-day rows are understood.

Peer health is reported as two counts over every public interface:
`backbone_up_count` and `named_peer_up_count` out of `named_peer_total_count`
(configured peers up out of configured total). Despite its name,
`backbone_up_count` counts the inbound clients connected to this node's own
Backbone listener: the `BackboneInterfacePeer` interfaces named
`Client on <listener>` (`BackboneInterface/<n>` on builds before 0.6.2247),
which the collector stores with `interface_kind = 'backbone_discovered'`. It
follows how many other nodes choose to connect here, for example through
interface discovery. It does not count the Backbone peers this node discovers
and auto-connects to. Those are outbound, like the configured peers.
`established_sessions_4242` counts established TCP sessions whose remote port
is 4242, so this node's outbound connections to other Backbone listeners.
`ss` drops the state column when filtering by state, so the collector's
`awk` sees the remote address in `$4`; inbound sessions on the local listener
are not in this count.

When reading `rns-ctl --config /var/lib/rns-node status -j` on a host
beside the report:
- `unupcount` is the number of paths that have never been used. It is not
  the number of unresponsive paths. A path's responsiveness is the `state`
  of its entry in `rns-ctl --config /var/lib/rns-node path -t -j`
  (0 unknown, 1 unresponsive, 2 responsive).
- The byte totals (`rxb`, `txb`, `ptxb` and the others) add up the
  interfaces connected now. When a peer disconnects, its share leaves the
  total, so totals can fall without a restart. Compare per-interface rates,
  or the rolling 24-hour counters in the report, not differences between
  two totals. The `--stdout-summary` output also lists any configured
peers that are down in `named_peers_down`. Rows captured before 2026-10-27 have
`named_peer_total_count = -1` (not collected), and their two up-counts skip one
public interface, so they can read one lower than the true value.

Each snapshot also checks the LXMF propagation node that runs beside
`rns-server` (`lxmf-server.service`, from lxmf-rs) and stores one row in
`lxmf_checks`: whether the unit is enabled and active, `/readyz` on its control
plane (port 37529), systemd's restart count, out-of-memory kills and ready
timeouts in the last 24 hours, the cgroup's memory and swap against
`MemoryMax` and `MemorySwapMax`, the `lxmd` version, and the store size, peer
count and heap in use from the latest `LXMFMEM` log line. `lxmf_state`
summarizes them:

- `ok`: active, ready, no kills or ready timeouts in 24 hours, swap below 90%
  of its cap.
- `degraded`: active, but not ready, killed or timed out in the last 24 hours,
  or swap at 90% of its cap or more.
- `down`: the unit is enabled but not running. `lxmf-server` requires
  `rns-server`, so stopping `rns-server` for a deploy or rollback stops it, and
  starting `rns-server` does not start it again. After every `rns-server`
  deploy on a host with an enabled LXMF node, run
  `systemctl start lxmf-server` and check `/readyz`.
- `disabled`: disabled and stopped on purpose (vps-us, since 2026-11-18).
- `absent`: no such unit.

`-1` means unknown here too. The LXMF state does not change `health_state`,
which stays about `rns-server`.

The `primary_peer_name` and `primary_peer_up` columns are legacy and are no
longer collected; new rows store `''` and `0`. The collector used to label the
first public interface in the node's status list as the "primary" peer, but
that order changes as interfaces reconnect, so the label carried no
operational meaning. Do not report it or compare it across days. Historical
values are preserved as captured. The migration only clamps negative
historical packet-freshness ages to zero and recomputes their summary
maximum.

The snapshot records `/usr/local/bin/rns-server --version` and
`/usr/local/bin/rns-ctl --version`, then reconstructs the expected binary
versions for the configured refs using each package's `major.minor`, the git
commit count, and the short commit hash. Use `--master-ref` and `--dev-ref` if
the local baseline refs differ from `origin/master` and `origin/dev`.

For a quick drift check after collecting both hosts:

```bash
sqlite3 -header -column data/vps_daily_reports.db "
WITH latest AS (
  SELECT *,
         ROW_NUMBER() OVER (PARTITION BY host ORDER BY capture_ts_utc DESC) AS rn
  FROM daily_checks
  WHERE report_date = date('now') AND host IN ('vps-eu', 'vps-us')
)
SELECT host,
       rns_server_version,
       rns_server_master_version,
       rns_server_matches_master AS server_master,
       rns_server_dev_version,
       rns_server_matches_dev AS server_dev,
       rns_ctl_version,
       rns_ctl_master_version,
       rns_ctl_matches_master AS ctl_master,
       rns_ctl_dev_version,
       rns_ctl_matches_dev AS ctl_dev
FROM latest
WHERE rn = 1
ORDER BY host;
"
```

The report database stores the stable host key in the `host` column, so use the
aliases above instead of raw IP addresses. This daily report database is
separate from each node's live `/var/lib/rns-node/stats.db`, which is read by
the report script but is not copied between hosts.

#### Daily Report Output Template

Write the reviewed result to `data/daily-report-YYYY-MM-DD.md` using the
structure below. Replace every `<...>` placeholder and keep one value column per
host. Keep the `Upstream parity` block whenever commits are visible or a refresh
failed; when upstream is current, say so and omit the block. The report must be
able to stand alone: a reader should not need the shell session to understand
what was checked or what it means.

````markdown
# Daily VPS report — <YYYY-MM-DD>

Completed according to `docs/rns-server-operator-runbook.md`. Fresh EU snapshot:
<HH:MM:SS> UTC; fresh US snapshot: <HH:MM:SS> UTC. Both nodes were healthy with
all three supervised children ready and all discovered public interfaces up
(<EU up>/<EU total> and <US up>/<US total>). Each host has a single same-day
snapshot with no duplicate rows. <State plainly whether the run deployed,
restarted, or reconfigured anything; if not, say so.>

## Host snapshots

| Metric | vps-eu | vps-us |
| --- | ---: | ---: |
| Public interfaces up | <up/total> | <up/total> |
| Announcements recorded, rolling 24h | <n> | <n> |
| Announcements recorded, last 1h | <n> | <n> |
| Packet observations RX / TX, rolling 24h | <rx> / <tx> | <rx> / <tx> |
| Observed traffic RX / TX, decimal GB | <rx> / <tx> | <rx> / <tx> |
| Memory used / total, MB | <used> / <total> | <used> / <total> |
| Memory available, MB | <n> | <n> |
| Swap used, MB | <n> | <n> |
| Load, 1 / 5 / 15 minutes | <l1> / <l5> / <l15> | <l1> / <l5> / <l15> |
| Provider drops / disconnects, 24h | <n> / <n> | <n> / <n> |
| Idle timeouts, 24h | <n> | <n> |
| Maximum packet-freshness age, seconds | <n> | <n> |
| Outbound port-4242 sessions | <n> | <n> |
| Active blacklist entries | <active> (<total> total) | <active> (<total> total) |
| Inbound Backbone clients connected | <n> | <n> |
| Configured peers up / total | <up>/<total> | <up>/<total> |
| Service uptime | <...> | <...> |
| Transport uptime | <...> | <...> |
| Installed commit (server and ctl) | <short sha> | <short sha> |

<Note that packet totals count observations across interfaces, whether all 16
traffic queries succeeded or a `-1` sentinel was recorded, and the
`integrity_check` and `vps_history_dashboard.py --check` results. Name any
configured peer that was down.>

## LXMF propagation node

| Metric | vps-eu | vps-us |
| --- | ---: | ---: |
| State (`lxmf_state`) | <ok/degraded/down/disabled> | <...> |
| Unit enabled / active / ready | <...> | <...> |
| Active since | <...> | <...> |
| Restarts; OOM kills and ready timeouts, 24h | <n>; <n> / <n> | <...> |
| Memory / cap, MB | <n> / <n> | <...> |
| Swap / cap, MB | <n> / <n> | <...> |
| Stored messages | <n> | <...> |
| Peers | <n> | <...> |
| Heap in use, MB | <n> | <...> |
| lxmd version | <...> | <...> |

<Explain any state other than `ok` or an intended `disabled`: what killed or
stopped the node, and whether it needs action.>

## Version drift

<State each host's installed server and ctl versions, which of `origin/master`
and `origin/dev` each matches, and the commit the local smoke binary was built
from. Say explicitly whether any deployed binary was replaced.>

## Live Backbone daily stress test

<State PASS/FAIL and the impairment profile, then the four Resource sizes with
timings, the Link stress result, and the forced reconnect result. Record the
disposable node workdir and where the passing output was captured.>

## Upstream parity

```text
Upstream parity: <current|drift|behind|incomplete>
Accepted baseline: <40-character commit>
GitHub tip: <40-character commit> (<state>; <fresh|cached>)
rgit tip: <40-character commit> (<state>; <fresh|cached>)
Commits ahead: <deduplicated count>
Active audit: docs/upstream-parity/reticulum-next-audit.md
```

<State whether both refreshes succeeded, whether the commit inventory changed,
and whether the active audit was extended or recreated. State mapping-commit and
promotion status.>

## Publication

<State the pre-collection database contents, the review outcome, and that the
database was uploaded to `vps-eu`. Give the matching local and remote SHA-256
and the local working copy path.>
````

### Historical VPS Dashboard

Use the local, read-only HTML dashboard to inspect trends in the accumulated
daily report database:

```bash
python3 scripts/vps_history_dashboard.py
```

Then open `http://127.0.0.1:8765/`. The dashboard supports 30-day, 90-day and
full-history windows, explicit date and host filters, metric charts, coverage
and health summaries, packet-type traffic trends, data-quality warnings,
version drift and a daily detail table. It automatically normalizes the older
`root@vps-eu` and `root@vps-us`
keys to their stable host names and selects the newest capture when a host has
more than one row for a report date. Query-failure sentinel values are treated
as missing data, not zeroes.

The server binds only to localhost by default and opens SQLite in read-only
mode. Use a different database or port when needed:

```bash
python3 scripts/vps_history_dashboard.py \
  --db-path data/vps_daily_reports.db \
  --port 9000
```

Validate database compatibility and coverage without starting HTTP:

```bash
python3 scripts/vps_history_dashboard.py --check
```

## Control Plane

Key endpoints:

- `GET /health`
- `GET /api/node`
- `GET /api/config`
- `GET /api/config/schema`
- `GET /api/config/status`
- `GET /api/processes`
- `GET /api/process_events`
- `GET /api/processes/:name/logs`
- `POST /api/config/validate`
- `POST /api/config`
- `POST /api/config/apply`
- `POST /api/processes/:name/start`
- `POST /api/processes/:name/stop`
- `POST /api/processes/:name/restart`

The built-in UI is served from `/`.

## Self-Spawn Runtime

By default, child processes are started by re-executing the running `rns-server` binary with hidden internal role flags. Hook-enabled builds manage:

- `rnsd`
- `rns-sentineld`
- `rns-statsd`

Advanced override fields in `rns-server.json` (`rnsd_bin`, `sentineld_bin`, `statsd_bin`) can still point a role at an external binary, but that is not the default operating mode.

Role binary paths are set in the configuration file and are not changeable through the API. To change one, edit `rns-server.json` and restart `rns-server`. The same applies to `hooks_dir` (see below).

## Native Hooks Directory

Native hooks are loaded only from the configured hooks directory when they are requested through the HTTP API (`POST /api/hook/load`, `POST /api/hook/reload`, `rns-ctl hook load|reload --type native`). The directory is `<config dir>/hooks` unless `hooks_dir` is set in `rns-server.json` (relative values resolve against the config directory). A runtime request must name an absolute path to a regular file that, after resolving symlinks, lies inside that directory; other paths are refused with `native hook path must be inside the configured hooks directory`.

Hooks listed in the node's `config` file under `[hooks]` are loaded at startup from the path given there and are not subject to the hooks directory.

When the API caller omits the hook `type`, it defaults to `wasm` (or `builtin` on builds without the WASM backend). Native hooks must be requested with `type: "native"`.

## Config Apply Semantics

`rns-server` classifies config changes into explicit actions:

- `none`
  Candidate matches the current effective config.
- `reload_control_plane`
  Embedded HTTP auth changes reload in place.
- `restart_children`
  One or more managed child processes must restart.
- `restart_children_and_reload_control_plane`
  Child restart plus embedded auth reload.
- `restart_server`
  Embedded HTTP bind or enablement changes still require restarting `rns-server`.
- `restart_children_and_server`
  Child restart plus full `rns-server` restart requirement.

Use `POST /api/config/validate` before save/apply to inspect the exact plan.

The keys `rnsd_bin`, `sentineld_bin`, `statsd_bin`, and `hooks_dir` are read-only through the config API. A submitted config that omits them keeps the current file values; a submitted config that sets a different value is rejected with `read-only key: <key> ...`.

## Observability

Use the UI or API first. Shell access should not be required for routine diagnosis.

- `GET /api/processes`
  Current status, readiness, PID, restart count, last error, and durable log metadata.
- `GET /api/process_events`
  Recent lifecycle transitions.
- `GET /api/processes/:name/logs`
  Recent buffered lines plus durable log metadata.

Durable log files live under the resolved config dir:

- `logs/rnsd.log`
- `logs/rns-sentineld.log`
- `logs/rns-statsd.log`

`rns-server` bounds these files by default. Each active process log rotates at
64 MiB and retains four archives (`.1` through `.4`), limiting durable logging
to approximately 320 MiB per supervised process. Configure the policy in
`rns-server.json`:

```json
{
  "logs": {
    "max_file_size_mb": 64,
    "max_archives": 4
  }
}
```

`max_file_size_mb` must be between 1 and 10240. `max_archives` must be between
0 and 100; zero keeps only the active file. Changing either setting requires an
`rns-server` restart. If an active log created by an older release already
exceeds the configured limit, it is removed on the next write instead of being
retained as an oversized archive.

Routine received-announcement messages are emitted at `DEBUG`, not `INFO`, so
the default logging level records operational transitions without producing a
line for every announce.

### Statistics Database Retention

`rns-statsd` independently enforces optional time and size limits on raw
historical data. The defaults retain at most 30 days and bound `stats.db` to
4096 MiB:

```json
{
  "stats": {
    "max_age_days": 30,
    "max_size_mb": 4096
  }
}
```

Set either limit to `null` to disable that policy independently:

```json
{
  "stats": {
    "max_age_days": null,
    "max_size_mb": 8192
  }
}
```

When both limits are enabled, raw records must satisfy both. Maintenance runs
every 15 minutes. Age enforcement removes history older than the configured
cutoff. If the database exceeds its size ceiling, the globally oldest raw
records are removed until live database pages are below 90% of the ceiling.
The extra headroom avoids continuous pruning at the boundary. Cumulative packet
counters and current identity, destination, and name summaries are preserved.

Pruning covers `seen_announces`, `packet_samples`, `process_samples`,
`provider_drop_samples`, and `link_event_samples`. Timestamp indexes keep API
queries and maintenance bounded. SQLite WAL checkpointing and incremental
vacuum reclaim disk space; an existing database without auto-vacuum performs a
one-time full compaction after its first successful prune. During that initial
compaction the stats API may briefly report that the database is busy.

`max_age_days` accepts 1 through 3650 or `null`. `max_size_mb` accepts 64 through
1048576 or `null`. Changing either setting restarts `rns-statsd`.

## Troubleshooting

If the node is up but not converged:

1. Check `GET /api/config/status`.
2. Inspect `pending_action`, `pending_targets`, and `blocking_reason`.
3. Inspect `/api/processes` for `ready_state`, `status_detail`, and `last_error`.
4. Inspect `/api/process_events` and per-process logs.

Common cases:

- Sidecar stuck in `waiting`
  Check the corresponding `rns-sentineld.ready` or `rns-statsd.ready` file
  and the process log for RPC/provider bridge wait messages.
- `control_plane_reload_required`
  Apply the saved config.
- `control_plane_restart_required`
  Restart `rns-server`.
- Child restart still pending
  Wait for the process to return to `ready` and recheck `/api/config/status`.

## Release Smoke Checklist

Before shipping a build:

1. `cargo test -p rns-server`
2. `cargo test -p rns-cli`
3. `cargo test -p rns-ctl config_`
4. `node --test rns-ctl/assets/app.smoke.test.js`
5. `bash tests/docker/rns-server/run.sh`
6. Build a tarball with `bash scripts/package-rns-server-tarball.sh`
