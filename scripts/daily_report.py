#!/usr/bin/env python3
"""Run the daily audit of a set of rns-server nodes and write its report.

Everything about the nodes (names, SSH targets, addresses, where the shared
history lives) comes from a TOML file; see docs/daily-report.example.toml.

  run      collect every node, smoke test, check upstream, write the report
  render   write the report again from what was already recorded
  publish  check the result and upload the shared history database
  smoke    run only the live smoke test against the configured nodes

`run` can be repeated after a failure: it skips the steps that already
succeeded for that date, so it never collects a node twice.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import sqlite3
import subprocess
import sys
import tomllib
from typing import Any, Iterator


ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
NOTES_START = "<!-- notes:start -->"
NOTES_END = "<!-- notes:end -->"
NOTES_PLACEHOLDER = (
    "TODO: explain the flagged items above and anything else unusual, "
    "or write that nothing needs attention."
)
SMOKE_PASSED = "==> Smoke test passed"
TRAFFIC_TYPES = ("announce", "data", "linkrequest", "proof")
COUNT_COLUMNS = (
    "announce_total",
    "announce_1h",
    "announce_24h",
    "provider_bridge_dropped_24h",
    "provider_bridge_disconnected_24h",
    "idle_timeout_events_24h",
)


class ReportError(Exception):
    """A problem the operator has to act on."""


# --- configuration and state -------------------------------------------------


def load_config(path: pathlib.Path) -> dict[str, Any]:
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ReportError(f"cannot read config {path}: {exc}") from exc
    nodes = raw.get("nodes", [])
    if not nodes:
        raise ReportError(f"{path}: at least one [[nodes]] entry is required")
    for node in nodes:
        if not node.get("name"):
            raise ReportError(f"{path}: every node needs a name")
        node.setdefault("ssh", node["name"])
    names = [node["name"] for node in nodes]
    if len(set(names)) != len(names):
        raise ReportError(f"{path}: node names must be unique")
    shared = raw.get("shared_db")
    if shared is not None and not (shared.get("ssh") and shared.get("path")):
        raise ReportError(f"{path}: [shared_db] needs ssh and path")
    smoke = raw.get("smoke", {})
    smoke_nodes = smoke.get("nodes", names[:2])
    by_name = {node["name"]: node for node in nodes}
    if len(smoke_nodes) != 2 or any(
        not by_name.get(name, {}).get("backbone_host") for name in smoke_nodes
    ):
        raise ReportError(f"{path}: the smoke test needs two nodes with a backbone_host")
    data_dir = pathlib.Path(raw.get("data_dir", "data")).expanduser()
    if not data_dir.is_absolute():
        data_dir = ROOT / data_dir
    return {
        "nodes": nodes,
        "shared_db": shared,
        "smoke_nodes": [by_name[name] for name in smoke_nodes],
        "data_dir": data_dir,
        "db": data_dir / raw.get("db_name", "vps_daily_reports.db"),
    }


class Day:
    """The files and recorded state of one report date."""

    def __init__(self, config: dict[str, Any], date: str) -> None:
        data = config["data_dir"]
        self.date = date
        self.report = data / f"daily-report-{date}.md"
        self.smoke_log = data / f"backbone-smoke-{date}-daily.log"
        self.drift = data / f"upstream-drift-{date}.json"
        self.state_path = data / f"daily-report-{date}.state.json"
        self.state: dict[str, Any] = {}
        if self.state_path.is_file():
            self.state = json.loads(self.state_path.read_text())

    def save(self, **values: Any) -> None:
        self.state.update(values)
        write_atomic(self.state_path, json.dumps(self.state, indent=2, sort_keys=True) + "\n")


def write_atomic(path: pathlib.Path, text: str) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text)
    os.replace(temporary, path)


def sha256(path: pathlib.Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


@contextlib.contextmanager
def exclusive(config: dict[str, Any]) -> Iterator[None]:
    """Keep two runs, or a run and a hand-started collector, apart."""
    config["data_dir"].mkdir(parents=True, exist_ok=True)
    with (config["data_dir"] / ".daily-report.lock").open("w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReportError("another daily report command is running") from None
        found = subprocess.run(
            ["pgrep", "-af", r"^\S*python\S* (\S*/)?vps_daily_report\.py"],
            text=True,
            capture_output=True,
        )
        if found.stdout.strip():
            raise ReportError(f"a collector is already running:\n{found.stdout.strip()}")
        yield


def step(message: str) -> None:
    print(f"==> {message}", flush=True)


def call(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, cwd=ROOT, **kwargs)
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()
        raise ReportError(f"command failed ({proc.returncode}): {shlex.join(cmd)}\n{detail}".rstrip())
    return proc


# --- shared database ----------------------------------------------------------


def remote_sha(shared: dict[str, str]) -> str | None:
    path = shlex.quote(shared["path"])
    out = call(
        ["ssh", shared["ssh"], f"if test -f {path}; then sha256sum {path}; else echo absent; fi"],
        capture_output=True,
    ).stdout.split()
    if not out:
        raise ReportError("could not read the shared database checksum")
    return None if out[0] == "absent" else out[0]


def captures(path: pathlib.Path) -> set[str]:
    with contextlib.closing(open_db(path)) as conn:
        return {row[0] for row in conn.execute("SELECT capture_ts_utc FROM daily_checks")}


def pull_database(config: dict[str, Any], day: Day) -> None:
    """Start from the shared history and record what it held beforehand."""
    db = config["db"]
    shared = config["shared_db"]
    if shared:
        digest = remote_sha(shared)
        if digest and (not db.is_file() or sha256(db) != digest):
            incoming = db.with_name(db.name + ".incoming")
            call(["scp", "-q", f"{shared['ssh']}:{shared['path']}", str(incoming)])
            if sha256(incoming) != digest:
                raise ReportError("the downloaded database does not match the shared one")
            if db.is_file():
                unpublished = sorted(captures(db) - captures(incoming))
                if unpublished:
                    raise ReportError(
                        f"{db} has snapshots the shared database lacks: "
                        f"{', '.join(unpublished)}. Publish or remove them first; "
                        f"the shared copy is in {incoming}"
                    )
            os.replace(incoming, db)
    else:
        digest = None
    before: dict[str, Any] = {"shared_sha256": digest, "rows": 0, "last_date": None}
    if db.is_file():
        with contextlib.closing(open_db(db)) as conn:
            before["rows"], before["last_date"] = conn.execute(
                "SELECT COUNT(*), MAX(report_date) FROM daily_checks"
            ).fetchone()
    day.save(before=before)


def open_db(path: pathlib.Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


# --- steps ---------------------------------------------------------------------


def node_rows(config: dict[str, Any], date: str) -> dict[str, list[sqlite3.Row]]:
    rows: dict[str, list[sqlite3.Row]] = {node["name"]: [] for node in config["nodes"]}
    if not config["db"].is_file():
        return rows
    with contextlib.closing(open_db(config["db"])) as conn:
        for name in rows:
            rows[name] = conn.execute(
                "SELECT * FROM daily_checks WHERE host = ? AND report_date = ? "
                "ORDER BY capture_ts_utc DESC",
                (name, date),
            ).fetchall()
    return rows


def collect(config: dict[str, Any], day: Day) -> list[str]:
    problems = []
    for node in config["nodes"]:
        name = node["name"]
        if node_rows(config, day.date)[name]:
            step(f"{name}: already collected for {day.date}")
            continue
        step(f"{name}: collecting")
        cmd = [
            sys.executable,
            str(SCRIPTS / "vps_daily_report.py"),
            *("--host", name, "--ssh-target", node["ssh"]),
            *("--db-path", str(config["db"]), "--date", day.date),
        ]
        for key in ("config_dir", "http_port", "lxmf_unit", "lxmf_control_port", "lxmf_log"):
            if key in node:
                cmd += [f"--{key.replace('_', '-')}", str(node[key])]
        try:
            call(cmd, capture_output=True)
        except ReportError as exc:
            problems.append(f"{name}: collection failed: {exc}")
    return problems


def smoke_command(config: dict[str, Any], extra: list[str]) -> list[str]:
    cmd = [str(SCRIPTS / "manual-backbone-smoke.sh")]
    for side, node in zip("ab", config["smoke_nodes"]):
        cmd += [f"--{side}-name", node["name"], f"--{side}-host", node["backbone_host"]]
        cmd += [f"--{side}-port", str(node.get("backbone_port", 4242))]
    return cmd + extra


def smoke(config: dict[str, Any], day: Day) -> list[str]:
    previous = day.state.get("smoke")
    if previous and previous["exit_code"] == 0:
        step("smoke test: already passed")
        return []
    if day.smoke_log.is_file():
        # Keep the evidence of a failed or interrupted attempt.
        number = 1
        while (kept := day.smoke_log.with_suffix(f".attempt-{number}.log")).exists():
            number += 1
        day.smoke_log.rename(kept)
    step("smoke test: running (a few minutes)")
    version = call([str(ROOT / "target/release/rns-server"), "--version"], capture_output=True)
    with day.smoke_log.open("w") as log:
        code = subprocess.run(
            smoke_command(config, ["--daily"]), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT
        ).returncode
    if code == 0 and SMOKE_PASSED not in day.smoke_log.read_text():
        code = 1
    day.save(smoke={"exit_code": code, "binary": version.stdout.strip()})
    return [] if code == 0 else [f"smoke test failed (exit {code}), see {day.smoke_log}"]


def check_drift(day: Day) -> list[str]:
    step("upstream: checking for drift")
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "check_upstream_drift.py"), "--json"],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError:
        result = {"status": "error", "error": proc.stderr.strip() or "no output"}
    write_atomic(day.drift, json.dumps(result, indent=2, sort_keys=True) + "\n")
    if result["status"] in ("error", "incomplete"):
        return [f"upstream freshness unknown: {drift_problem(result)}"]
    return []


def drift_problem(result: dict[str, Any]) -> str:
    return result.get("error") or "; ".join(result.get("incomplete_reasons", []))


# --- evaluation ----------------------------------------------------------------


def load_day(config: dict[str, Any], day: Day) -> dict[str, Any]:
    nodes = {}
    with contextlib.closing(open_db(config["db"])) as conn:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        total = conn.execute("SELECT COUNT(*) FROM daily_checks").fetchone()[0]

        def details(row: sqlite3.Row) -> dict[str, Any]:
            key = (row["capture_ts_utc"],)
            traffic = {
                (r["packet_type"], r["direction"]): r
                for r in conn.execute(
                    "SELECT * FROM packet_traffic_24h WHERE capture_ts_utc = ?", key
                )
            }
            public = conn.execute(
                "SELECT interface_name, interface_kind, status FROM interface_snapshots "
                "WHERE capture_ts_utc = ? AND public_candidate = 1",
                key,
            ).fetchall()
            return {
                "row": row,
                "traffic": traffic,
                "public_up": sum(1 for r in public if r["status"]),
                "public_total": len(public),
                "down": [r["interface_name"] for r in public if not r["status"]],
                "lxmf": conn.execute(
                    "SELECT * FROM lxmf_checks WHERE capture_ts_utc = ?", key
                ).fetchone(),
            }

        for node in config["nodes"]:
            name = node["name"]
            rows = conn.execute(
                "SELECT * FROM daily_checks WHERE host = ? AND report_date = ? "
                "ORDER BY capture_ts_utc DESC",
                (name, day.date),
            ).fetchall()
            previous = conn.execute(
                "SELECT * FROM daily_checks WHERE host = ? AND report_date < ? "
                "ORDER BY report_date DESC, capture_ts_utc DESC LIMIT 1",
                (name, day.date),
            ).fetchone()
            nodes[name] = {
                "config": node,
                "snapshots": len(rows),
                "now": details(rows[0]) if rows else None,
                "before": details(previous) if previous else None,
            }
    return {"nodes": nodes, "integrity": integrity, "total_rows": total}


def traffic_sum(item: dict[str, Any], direction: str, field: str, kinds=TRAFFIC_TYPES) -> int:
    """Sum over packet types; -1 when any of them is unknown."""
    values = [item["traffic"].get((kind, direction)) for kind in kinds]
    if any(value is None or not value["query_ok"] for value in values):
        return -1
    return sum(value[field] for value in values)


def missing_values(data: dict[str, Any]) -> list[str]:
    """Values a remote query failed to return, and rows that are not single."""
    found = []
    for name, node in data["nodes"].items():
        if node["now"] is None:
            found.append(f"{name}: no snapshot")
            continue
        if node["snapshots"] != 1:
            found.append(f"{name}: {node['snapshots']} snapshots for the same date")
        row = node["now"]["row"]
        found += [f"{name}: {column} is unknown" for column in COUNT_COLUMNS if row[column] < 0]
        for direction in ("rx", "tx"):
            if traffic_sum(node["now"], direction, "packets") < 0:
                found.append(f"{name}: {direction} packet traffic is unknown")
    return found


def flags(data: dict[str, Any], day: Day, drift: dict[str, Any] | None) -> list[str]:
    """Things a reader should look at. Judging them is the author's job."""
    found = missing_values(data)
    for name, node in data["nodes"].items():
        if node["now"] is None:
            continue
        now, row = node["now"], node["now"]["row"]
        if row["health_state"] != "healthy":
            found.append(f"{name}: health is `{row['health_state']}`")
        if now["down"]:
            found.append(f"{name}: public interfaces down: {', '.join(now['down'])}")
        if row["packet_freshness_max_age_seconds"] > 120:
            found.append(f"{name}: packet freshness age {row['packet_freshness_max_age_seconds']} s")
        for column, label in (
            ("provider_bridge_dropped_24h", "provider drops"),
            ("provider_bridge_disconnected_24h", "provider disconnects"),
            ("idle_timeout_events_24h", "idle timeouts"),
        ):
            if row[column] > 0:
                found.append(f"{name}: {row[column]} {label} in 24h")
        if row["rns_server_version"].split()[-1].split("-")[-1] != (
            row["rns_ctl_version"].split()[-1].split("-")[-1]
        ):
            found.append(f"{name}: rns-server and rns-ctl are from different commits")
        expected = node["config"].get("lxmf_state", "ok")
        state = now["lxmf"]["lxmf_state"] if now["lxmf"] else "not checked"
        if state != expected:
            found.append(f"{name}: LXMF node is `{state}`, expected `{expected}`")
        if node["before"] is None:
            continue
        old = node["before"]["row"]
        if row["rns_server_active_since_utc"] != old["rns_server_active_since_utc"]:
            found.append(f"{name}: rns-server restarted since the {old['report_date']} report")
        if row["rns_server_version"] != old["rns_server_version"]:
            found.append(
                f"{name}: version changed from {old['rns_server_version']} "
                f"to {row['rns_server_version']}"
            )
        for column, label, floor in (
            ("announce_24h", "announcements (24h)", 1000),
            ("swap_used_mb", "swap used (MB)", 50),
            ("mem_used_mb", "memory used (MB)", 100),
            ("backbone_up_count", "inbound Backbone clients", 4),
            ("established_sessions_4242", "outbound Backbone sessions", 4),
        ):
            a, b = old[column], row[column]
            if a >= 0 and b >= 0 and abs(b - a) >= floor and abs(b - a) > 0.25 * max(a, 1):
                found.append(f"{name}: {label} went from {a:,} to {b:,}")
    if data["integrity"] != "ok":
        found.append(f"database integrity check: {data['integrity']}")
    result = day.state.get("smoke")
    if not result:
        found.append("smoke test has not been run")
    elif result["exit_code"] != 0:
        found.append("smoke test FAILED: the daily check is incomplete")
    if drift is None:
        found.append("upstream drift has not been checked")
    elif drift["status"] != "current":
        found.append(f"upstream parity: {drift['status']}")
    return found


# --- rendering -----------------------------------------------------------------


def number(value: float, digits: int = 0) -> str:
    return "unknown" if value < 0 else f"{value:,.{digits}f}"


def table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "| --- |" + " ---: |" * (len(header) - 1)]
    return "\n".join(lines + ["| " + " | ".join(row) + " |" for row in rows])


def change(now: float, before: float | None) -> str:
    if before is None or now < 0 or before < 0:
        return "–"
    delta = round(now - before, 2)
    return "=" if delta == 0 else f"{delta:+,g}" if abs(delta) < 100000 else f"{delta:+,.0f}"


def node_table(data: dict[str, Any]) -> str:
    """One value and one change column per node."""
    nodes = data["nodes"]
    present = {name: node for name, node in nodes.items() if node["now"]}
    header = ["Metric"]
    for name in present:
        header += [name, "change"]
    rows: list[list[str]] = []

    def numeric(label: str, get, digits: int = 0) -> None:
        line = [label]
        for node in present.values():
            value = get(node["now"])
            old = get(node["before"]) if node["before"] else None
            line += [number(value, digits), change(value, old)]
        rows.append(line)

    def text(label: str, get) -> None:
        line = [label]
        for node in present.values():
            line += [str(get(node["now"])), ""]
        rows.append(line)

    def column(name: str):
        return lambda item: item["row"][name]

    text("Snapshot", lambda i: i["row"]["capture_ts_utc"][11:])
    text("Health", column("health_state"))
    text(
        "Children ready (rnsd / statsd / sentineld)",
        lambda i: " / ".join(
            "yes" if i["row"][f"child_{c}_ready"] else "NO"
            for c in ("rnsd", "rns_statsd", "rns_sentineld")
        ),
    )
    text("Public interfaces up", lambda i: f"{i['public_up']}/{i['public_total']}")
    text(
        "Configured peers up",
        lambda i: f"{i['row']['named_peer_up_count']}/{number(i['row']['named_peer_total_count'])}",
    )
    numeric("Inbound Backbone clients", column("backbone_up_count"))
    numeric("Outbound port-4242 sessions", column("established_sessions_4242"))
    numeric("Announcements recorded, 24h", column("announce_24h"))
    numeric("Announcements recorded, last 1h", column("announce_1h"))
    for direction in ("rx", "tx"):
        up = direction.upper()
        numeric(f"Packets {up}, 24h", lambda i, d=direction: traffic_sum(i, d, "packets"))
        numeric(
            f"Traffic {up}, 24h, decimal GB",
            lambda i, d=direction: gigabytes(traffic_sum(i, d, "bytes")),
            2,
        )
    numeric("Memory used, MB", column("mem_used_mb"))
    numeric("Memory available, MB", column("mem_available_mb"))
    numeric("Swap used, MB", column("swap_used_mb"))
    text("Load, 1 / 5 / 15 minutes", lambda i: " / ".join(f"{i['row'][f'load{n}']:.2f}" for n in (1, 5, 15)))
    numeric("Provider drops, 24h", column("provider_bridge_dropped_24h"))
    numeric("Provider disconnects, 24h", column("provider_bridge_disconnected_24h"))
    numeric("Idle timeouts, 24h", column("idle_timeout_events_24h"))
    numeric("Maximum packet-freshness age, s", column("packet_freshness_max_age_seconds"))
    numeric("Active blacklist entries", column("blacklist_active_entries"))
    numeric("Blacklist entries, total", column("blacklist_total_entries"))
    text("rns-server running since", column("rns_server_active_since_utc"))
    text("Transport uptime", column("transport_uptime"))
    return table(header, rows)


def gigabytes(count: int) -> float:
    return -1 if count < 0 else round(count / 1e9, 2)


def traffic_table(data: dict[str, Any]) -> str:
    present = {name: node for name, node in data["nodes"].items() if node["now"]}
    names = list(present)
    header = ["Traffic, 24h", *names]
    if len(names) == 2:
        header += [f"{names[1]} as share of {names[0]}", "previous share"]
    rows = []
    for kind in TRAFFIC_TYPES:
        for direction in ("rx", "tx"):
            # Announces and data are dominated by size, the others by count.
            field = "bytes" if kind in ("announce", "data") else "packets"
            get = lambda item: traffic_sum(item, direction, field, (kind,))  # noqa: E731
            values = [get(node["now"]) for node in present.values()]
            shown = [number(v / 1e6 if v >= 0 else v, 0) if field == "bytes" else number(v) for v in values]
            unit = "MB" if field == "bytes" else "packets"
            line = [f"{kind} {direction.upper()}, {unit}", *shown]
            if len(names) == 2:
                line.append(share(values))
                old = [node["before"] for node in present.values()]
                line.append(share([get(item) for item in old]) if all(old) else "–")
            rows.append(line)
    return table(header, rows)


def share(values: list[int]) -> str:
    return f"{100 * values[1] / values[0]:.0f}%" if values[0] > 0 and values[1] >= 0 else "–"


def lxmf_table(data: dict[str, Any]) -> str:
    present = {
        name: node["now"]["lxmf"]
        for name, node in data["nodes"].items()
        if node["now"] and node["now"]["lxmf"]
    }
    if not present:
        return "Not checked."
    items = (
        ("State", lambda r: r["lxmf_state"]),
        ("Unit", lambda r: f"{r['unit_enabled']}, {'active' if r['active'] else 'inactive'}"),
        ("Ready", lambda r: {1: "yes", 0: "NO"}.get(r["ready"], "–")),
        ("Active since", lambda r: r["active_since_utc"] or "–"),
        (
            "Restarts; OOM kills / ready timeouts, 24h",
            lambda r: f"{number(r['restarts'])}; {number(r['oom_kills_24h'])} / {number(r['ready_timeouts_24h'])}",
        ),
        ("Memory / cap, MB", lambda r: f"{dash(r['memory_mb'])} / {dash(r['memory_max_mb'])}"),
        ("Swap / cap, MB", lambda r: f"{dash(r['swap_mb'])} / {dash(r['swap_max_mb'])}"),
        ("Stored messages; peers", lambda r: f"{dash(r['store_messages'])}; {dash(r['peers'])}"),
        ("Heap in use, MB", lambda r: dash(r["heap_inuse_mb"])),
        ("Version", lambda r: r["lxmd_version"]),
    )
    return table(
        ["Metric", *present], [[label, *(get(r) for r in present.values())] for label, get in items]
    )


def dash(value: float) -> str:
    return "–" if value < 0 else f"{value:,g}"


def version_section(data: dict[str, Any], day: Day) -> str:
    lines = []
    for name, node in data["nodes"].items():
        if not node["now"]:
            continue
        row = node["now"]["row"]
        matches = [
            row[f"{ref}_ref"]
            for ref in ("master", "dev")
            if row[f"rns_server_matches_{ref}"] and row[f"rns_ctl_matches_{ref}"]
        ]
        verdict = f"matches {' and '.join(matches)}" if matches else "matches neither ref"
        lines.append(f"- {name}: `{row['rns_server_version']}`, `{row['rns_ctl_version']}`; {verdict}.")
    if lines:
        lines.append(
            f"- Expected: `{row['rns_server_master_version']}` ({row['master_ref']}), "
            f"`{row['rns_server_dev_version']}` ({row['dev_ref']})."
        )
    binary = day.state.get("smoke", {}).get("binary")
    lines.append(f"- Local smoke binary: {f'`{binary}`' if binary else 'not recorded'}.")
    lines.append("- The report tooling does not deploy, restart or reconfigure nodes.")
    return "\n".join(lines)


def smoke_section(day: Day) -> str:
    result = day.state.get("smoke")
    if not result:
        return "Not run."
    text = day.smoke_log.read_text() if day.smoke_log.is_file() else ""
    passes = len(re.findall(r"(?m)^PASS:", text))
    verdict = "PASS" if result["exit_code"] == 0 else f"**FAIL** (exit {result['exit_code']})"
    lines = [f"{verdict}, {passes} checks passed. Output: `{day.smoke_log.name}`.", ""]
    for label in ("Network impairment", "Link iterations", "Link concurrency", "Forced reconnect cycles", "Workdir"):
        match = re.search(rf"(?m)^{label}[^:]*: (.+)$", text)
        if match:
            lines.append(f"- {label}: {match.group(1)}")
    timings = re.findall(
        r"(?m)^PASS: (\d+) concurrent (\d+)-byte resources completed in (\d+)ms", text
    )
    if timings:
        rows = [[f"{int(size):,}", count, f"{int(ms):,}"] for count, size, ms in timings]
        lines += ["", table(["Resource bytes", "concurrent", "time, ms"], rows)]
    return "\n".join(lines)


def drift_section(drift: dict[str, Any] | None) -> str:
    if drift is None:
        return "Not checked."
    if drift["status"] == "error":
        return f"Upstream parity: **unknown**. {drift_problem(drift)}"
    lines = [
        "```text",
        f"Upstream parity: {drift['status']}",
        f"Accepted baseline: {drift['baseline']}",
    ]
    for label, key in (("GitHub", "github"), ("rgit", "rgit")):
        remote = drift[key]
        state = "fresh" if remote["fresh"] else "cached"
        done = remote["fetch"].get("completed_at_utc") or "not fetched"
        lines.append(f"{label} tip: {remote['tip'] or 'unavailable'} ({remote['relation']}; {state}; {done})")
    lines.append(f"Commits ahead: {drift['commits_ahead']}")
    lines += [f"  {item['commit']} {item['subject']}" for item in drift["commits"]]
    if drift["comparison_status"] == "drift" or drift["active_audit_exists"]:
        lines.append(
            f"Active audit: {drift['active_audit']} "
            f"({'exists' if drift['active_audit_exists'] else 'required'})"
        )
    lines.append("```")
    if drift["status"] == "incomplete":
        lines.append(f"\nCached tips are not current: {drift_problem(drift)}")
    return "\n".join(lines)


def publication_section(config: dict[str, Any], day: Day, data: dict[str, Any]) -> str:
    before = day.state.get("before")
    lines = []
    if before:
        origin = f" (shared copy SHA-256 `{before['shared_sha256']}`)" if before["shared_sha256"] else ""
        lines.append(
            f"- Before collection: {before['rows']:,} snapshots, "
            f"latest {before['last_date'] or 'none'}{origin}."
        )
    lines.append(f"- Now: {data['total_rows']:,} snapshots. Integrity check: {data['integrity']}.")
    published = day.state.get("published")
    if published:
        lines.append(
            f"- Uploaded {published['at_utc']}; SHA-256 `{published['sha256']}`, local and shared."
        )
        if published.get("accepted"):
            lines.append(f"- Published although incomplete: {published['accepted']}")
    elif config["shared_db"]:
        lines.append("- **Not uploaded yet.**")
    return "\n".join(lines)


def existing_notes(path: pathlib.Path) -> str:
    if path.is_file():
        text = path.read_text()
        if NOTES_START in text and NOTES_END in text:
            return text.split(NOTES_START, 1)[1].split(NOTES_END, 1)[0].strip()
        raise ReportError(f"{path} was not written by this tool (no notes markers); move it away first")
    return NOTES_PLACEHOLDER


def render(config: dict[str, Any], day: Day) -> list[str]:
    """Write the report, keeping the author's notes. Returns the flags."""
    notes = existing_notes(day.report)
    data = load_day(config, day)
    drift = json.loads(day.drift.read_text()) if day.drift.is_file() else None
    found = flags(data, day, drift)
    sections = [
        f"# Daily node report — {day.date}",
        "Generated by `scripts/daily_report.py`; only the notes are written by hand.",
        "## Needs a look",
        "\n".join(f"- {item}" for item in found) or "Nothing was flagged.",
        "## Notes",
        f"{NOTES_START}\n{notes}\n{NOTES_END}",
        "## Node snapshots",
        "`change` compares with each node's previous report. Packet totals count "
        "observations on all interfaces, not unique packets.",
        node_table(data),
        traffic_table(data),
        "## LXMF propagation node",
        lxmf_table(data),
        "## Version drift",
        version_section(data, day),
        "## Live Backbone daily stress test",
        smoke_section(day),
        "## Upstream parity",
        drift_section(drift),
        "## Publication",
        publication_section(config, day, data),
    ]
    write_atomic(day.report, "\n\n".join(sections) + "\n")
    return found


# --- commands --------------------------------------------------------------------


def command_run(config: dict[str, Any], day: Day, args: argparse.Namespace) -> int:
    if day.state.get("published"):
        raise ReportError(f"the {day.date} report is already published")
    existing_notes(day.report)  # refuse early rather than after the long steps
    step("git: fetching origin")
    call(["git", "fetch", "--quiet", "origin"])
    if not args.skip_build:
        step("cargo: building the smoke test binaries")
        call(
            ["cargo", "build", "--release", "-p", "rns-server", "-p", "rns-ctl"]
            + ["--features", "rns-hooks-native"]
        )
    if "before" not in day.state:
        step("database: starting from the shared history")
        pull_database(config, day)
    problems = collect(config, day) + smoke(config, day) + check_drift(day)
    if not config["db"].is_file():
        raise ReportError("\n".join(problems))
    found = render(config, day)
    print(f"\nReport: {day.report}")
    for item in found:
        print(f"  look at: {item}")
    if problems:
        raise ReportError("incomplete, fix and run again:\n" + "\n".join(problems))
    print("Next: edit the Notes section, then run `publish`.")
    return 0


def command_render(config: dict[str, Any], day: Day, args: argparse.Namespace) -> int:
    render(config, day)
    print(day.report)
    return 0


def blockers(config: dict[str, Any], day: Day, accepted: str | None) -> list[str]:
    found = []
    if not day.report.is_file() or existing_notes(day.report) in ("", NOTES_PLACEHOLDER):
        found.append("the Notes section of the report is not written")
    if day.state.get("smoke", {}).get("exit_code") != 0:
        found.append("the smoke test has not passed")
    if "before" not in day.state:
        found.append("the shared database was not pulled by `run`")
    data = load_day(config, day)
    if data["integrity"] != "ok":
        found.append(f"database integrity check: {data['integrity']}")
    found += [f"{name}: no snapshot" for name, node in data["nodes"].items() if not node["now"]]
    if not accepted:
        found += [item for item in missing_values(data) if not item.endswith(": no snapshot")]
    return found


def command_publish(config: dict[str, Any], day: Day, args: argparse.Namespace) -> int:
    shared = config["shared_db"]
    if not shared:
        raise ReportError("the config has no [shared_db] to publish to")
    if day.state.get("published"):
        raise ReportError(f"the {day.date} report is already published")
    found = blockers(config, day, args.accept_incomplete)
    if found:
        raise ReportError("not published:\n" + "\n".join(f"- {item}" for item in found))
    local = sha256(config["db"])
    remote = remote_sha(shared)
    if remote != local:  # equal after an upload whose bookkeeping was interrupted
        if remote != day.state["before"]["shared_sha256"]:
            raise ReportError("not published: the shared database changed since it was pulled")
        upload(config["db"], shared, local, remote)
    day.save(
        published={
            "sha256": local,
            "at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "accepted": args.accept_incomplete,
        }
    )
    render(config, day)
    print(f"Published, SHA-256 {local}\nReport: {day.report}")
    return 0


def upload(db: pathlib.Path, shared: dict[str, str], local: str, expected: str | None) -> None:
    """Copy beside the target, then swap it in only if nothing else changed."""
    target = shlex.quote(shared["path"])
    incoming = shlex.quote(shared["path"] + ".incoming")
    call(["scp", "-q", str(db), f"{shared['ssh']}:{shared['path']}.incoming"])
    unchanged = (
        f'test "$(sha256sum < {target})" = "{expected}  -"' if expected else f"test ! -e {target}"
    )
    call(
        [
            "ssh",
            shared["ssh"],
            f'test "$(sha256sum < {incoming})" = "{local}  -" && {unchanged} && mv {incoming} {target}',
        ],
        capture_output=True,
    )
    if remote_sha(shared) != local:
        raise ReportError("the shared database does not match the local one after upload")


def command_smoke(config: dict[str, Any], day: Day, args: argparse.Namespace) -> int:
    return subprocess.run(smoke_command(config, args.options), cwd=ROOT).returncode


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--config", required=True, type=pathlib.Path, help="TOML file describing the nodes")
    parser.add_argument("--date", help="report date, YYYY-MM-DD (default: today, UTC)")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="collect, test, check upstream and write the report")
    run.add_argument("--skip-build", action="store_true", help="use the binaries already in target/release")
    run.set_defaults(handler=command_run)
    commands.add_parser("render", help="write the report again").set_defaults(handler=command_render)
    publish = commands.add_parser("publish", help="upload the reviewed database")
    publish.add_argument(
        "--accept-incomplete",
        metavar="REASON",
        help="publish despite failed queries or duplicate rows; the reason goes in the report",
    )
    publish.set_defaults(handler=command_publish)
    only_smoke = commands.add_parser("smoke", help="run only the smoke test")
    only_smoke.add_argument("options", nargs=argparse.REMAINDER, help="passed to manual-backbone-smoke.sh")
    only_smoke.set_defaults(handler=command_smoke)
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    date = args.date or today
    if dt.date.fromisoformat(date).isoformat() != date:
        raise ReportError("--date must be YYYY-MM-DD")
    if args.command == "run" and date > today:
        raise ReportError("--date is in the future")
    config = load_config(args.config)
    with contextlib.nullcontext() if args.command == "smoke" else exclusive(config):
        return args.handler(config, Day(config, date), args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (ReportError, ValueError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
