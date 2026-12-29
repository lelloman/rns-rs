#!/usr/bin/env python3
"""Collect a daily VPS snapshot into a local SQLite database."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import shlex
import sqlite3
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "vps_daily_reports.db"
DEFAULT_CONFIG_DIR = "/var/lib/rns-node"
DEFAULT_HTTP_PORT = 18080
DEFAULT_MASTER_REF = "origin/master"
DEFAULT_DEV_REF = "origin/dev"
MEMSTATS_RE = re.compile(r"MEMSTATS\s+(.*)$")
KV_RE = re.compile(r"([a-zA-Z0-9_]+)=([^\s]+)")
PACKAGE_VERSION_RE = re.compile(r'(?m)^version\s*=\s*"(\d+)\.(\d+)\.[^"]+"')
MODE_NAMES = {
    0: "Disabled",
    1: "Full",
    2: "Access Point",
    3: "Point-to-Point",
    4: "Roaming",
    5: "Boundary",
    6: "Gateway",
    7: "Internal",
}
EXPECTED_PACKET_TYPES = ("announce", "data", "linkrequest", "proof")
EXPECTED_PACKET_DIRECTIONS = ("rx", "tx")
PACKET_TRAFFIC_QUERY_FAILED = "__PACKET_TRAFFIC_QUERY_FAILED__"
DEFAULT_LXMF_UNIT = "lxmf-server"
DEFAULT_LXMF_CONTROL_PORT = 37529
DEFAULT_LXMF_LOG = "/var/lib/lxmf-server/logs/lxmd.log"
# lxmf-server prefixes its children's lines with the stream, e.g. "[stdout] ".
LXMFMEM_RE = re.compile(r"\[(\d{4}-\d{2}-\d{2}T[0-9:.]+)Z?\s[^\]]*\]\s+LXMFMEM\s+(.*)$")
# lxmd's cgroup swap counts as "near its cap" at this fraction of MemorySwapMax.
LXMF_SWAP_PRESSURE_FRACTION = 0.9


def run(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    return proc.stdout


def run_ssh(host: str, script: str) -> str:
    remote = f"bash -lc {shlex.quote(script)}"
    return run(["ssh", host, remote])


def run_git(args: list[str]) -> str:
    return run(["git", "-C", str(ROOT), *args]).strip()


def expected_binary_version(binary_name: str, ref: str, manifest_path: str) -> str:
    manifest = run_git(["show", f"{ref}:{manifest_path}"])
    match = PACKAGE_VERSION_RE.search(manifest)
    if not match:
        raise RuntimeError(f"could not parse package version from {ref}:{manifest_path}")
    major, minor = match.groups()
    commit_count = run_git(["rev-list", "--count", ref])
    commit_hash = run_git(["rev-parse", "--short", ref])
    return f"{binary_name} {major}.{minor}.{commit_count}-{commit_hash}"


def expected_binary_versions(master_ref: str, dev_ref: str) -> dict[str, object]:
    return {
        "master_ref": master_ref,
        "dev_ref": dev_ref,
        "rns_server_master_version": expected_binary_version(
            "rns-server", master_ref, "rns-server/Cargo.toml"
        ),
        "rns_server_dev_version": expected_binary_version(
            "rns-server", dev_ref, "rns-server/Cargo.toml"
        ),
        "rns_ctl_master_version": expected_binary_version(
            "rns-ctl", master_ref, "rns-ctl/Cargo.toml"
        ),
        "rns_ctl_dev_version": expected_binary_version(
            "rns-ctl", dev_ref, "rns-ctl/Cargo.toml"
        ),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Collect a VPS daily snapshot into SQLite.")
    parser.add_argument(
        "--host",
        required=True,
        help="Report host key. Also used as the SSH target unless --ssh-target is set.",
    )
    parser.add_argument(
        "--ssh-target",
        help="SSH target to connect to. Defaults to --host; --host is still stored in the report.",
    )
    parser.add_argument(
        "--db-path",
        default=str(DEFAULT_DB),
        help="Local SQLite DB path for collected daily snapshots",
    )
    parser.add_argument(
        "--config-dir",
        default=DEFAULT_CONFIG_DIR,
        help="Remote rns-server config root",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=DEFAULT_HTTP_PORT,
        help="Remote embedded control-plane port",
    )
    parser.add_argument(
        "--date",
        help="Override report date (YYYY-MM-DD). Default: current UTC date on capture.",
    )
    parser.add_argument(
        "--master-ref",
        default=DEFAULT_MASTER_REF,
        help="Local git ref used as the master version baseline",
    )
    parser.add_argument(
        "--dev-ref",
        default=DEFAULT_DEV_REF,
        help="Local git ref used as the dev version baseline",
    )
    parser.add_argument(
        "--lxmf-unit",
        default=DEFAULT_LXMF_UNIT,
        help="systemd unit of the co-located LXMF propagation node",
    )
    parser.add_argument(
        "--lxmf-control-port",
        type=int,
        default=DEFAULT_LXMF_CONTROL_PORT,
        help="Remote lxmf-server control-plane port (serves /readyz)",
    )
    parser.add_argument(
        "--lxmf-log",
        default=DEFAULT_LXMF_LOG,
        help="Remote lxmd log file, read for the latest LXMFMEM line",
    )
    parser.add_argument(
        "--stdout-summary",
        action="store_true",
        help="Print the inserted snapshot summary as JSON",
    )
    return parser.parse_args()


def parse_kv(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip()
    return result


def parse_utc(value: str) -> dt.datetime:
    return dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S UTC").replace(
        tzinfo=dt.timezone.utc
    )


def pretty_duration(seconds: object) -> str:
    """Format seconds like rns-cli's prettytime()."""
    if not isinstance(seconds, (int, float)):
        raise ValueError("status JSON transport_uptime must be a number")
    if seconds <= 0:
        return "now"
    total = int(seconds)
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs and not days:
        parts.append(f"{secs}s")
    return " ".join(parts) or "now"


def parse_memstats(lines: str) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for line in lines.splitlines():
        match = MEMSTATS_RE.search(line)
        if not match:
            continue
        ts_match = re.search(r"\[([0-9T:\-]+)Z", line)
        if not ts_match:
            continue
        sample_ts = (
            dt.datetime.strptime(ts_match.group(1), "%Y-%m-%dT%H:%M:%S")
            .replace(tzinfo=dt.timezone.utc)
            .strftime("%Y-%m-%d %H:%M:%S UTC")
        )
        values = {k: v for k, v in KV_RE.findall(match.group(1))}
        rows.append(
            {
                "sample_ts_utc": sample_ts,
                "rss_mb": float(values.get("rss_mb", "0")),
                "smaps_anon_mb": float(values.get("smaps_anon_mb", "0")),
                "ann_q_bytes": int(float(values.get("ann_q_bytes", "0"))),
                "ann_q_ifaces": int(float(values.get("ann_q_ifaces", "0"))),
                "ann_q_nonempty": int(float(values.get("ann_q_nonempty", "0"))),
                "ann_q_iface_drop": int(float(values.get("ann_q_iface_drop", "0"))),
            }
        )
    return rows


def parse_packet_traffic(lines: list[str]) -> list[dict[str, object]]:
    """Parse 24-hour packet totals, preserving query failure separately from zero."""
    query_ok = PACKET_TRAFFIC_QUERY_FAILED not in lines
    parsed: dict[tuple[str, str], tuple[int, int]] = {}
    if query_ok:
        for line in lines:
            if not line:
                continue
            parts = line.split("|", 3)
            if len(parts) != 4:
                raise ValueError(f"invalid packet traffic row: {line!r}")
            packet_type, direction, packets_raw, bytes_raw = parts
            packets = int(packets_raw)
            byte_count = int(bytes_raw)
            if packets < 0 or byte_count < 0:
                raise ValueError(f"negative packet traffic row: {line!r}")
            parsed[(packet_type, direction)] = (packets, byte_count)

    keys = set(parsed)
    keys.update(
        (packet_type, direction)
        for packet_type in EXPECTED_PACKET_TYPES
        for direction in EXPECTED_PACKET_DIRECTIONS
    )
    return [
        {
            "packet_type": packet_type,
            "direction": direction,
            "packets": parsed.get((packet_type, direction), (0, 0))[0]
            if query_ok
            else -1,
            "bytes": parsed.get((packet_type, direction), (0, 0))[1]
            if query_ok
            else -1,
            "query_ok": query_ok,
        }
        for packet_type, direction in sorted(keys)
    ]


def repair_packet_freshness_history(conn: sqlite3.Connection) -> int:
    repaired = conn.execute(
        "UPDATE packet_freshness SET age_seconds = 0 WHERE age_seconds < 0"
    ).rowcount
    conn.execute(
        """
        UPDATE daily_checks
        SET packet_freshness_max_age_seconds = (
            SELECT MAX(age_seconds)
            FROM packet_freshness
            WHERE packet_freshness.capture_ts_utc = daily_checks.capture_ts_utc
        )
        WHERE EXISTS (
            SELECT 1 FROM packet_freshness
            WHERE packet_freshness.capture_ts_utc = daily_checks.capture_ts_utc
        )
        """
    )
    return repaired


def ensure_schema(conn: sqlite3.Connection) -> int:
    existing = {
        row[1]
        for row in conn.execute("PRAGMA table_info(daily_checks)").fetchall()
    }
    expected_core = {
        "capture_ts_utc",
        "report_date",
        "host",
        "rns_server_active",
        "announce_24h",
        "health_state",
    }
    if existing and not expected_core.issubset(existing):
        conn.executescript(
            """
            DROP TABLE IF EXISTS memstats_samples;
            DROP TABLE IF EXISTS packet_freshness;
            DROP TABLE IF EXISTS daily_checks;
            """
        )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS daily_checks (
            capture_ts_utc TEXT PRIMARY KEY,
            report_date TEXT NOT NULL,
            host TEXT NOT NULL,
            config_dir TEXT NOT NULL,
            host_uptime TEXT NOT NULL,
            load1 REAL NOT NULL,
            load5 REAL NOT NULL,
            load15 REAL NOT NULL,
            mem_used_mb INTEGER NOT NULL,
            mem_total_mb INTEGER NOT NULL,
            mem_available_mb INTEGER NOT NULL,
            swap_used_mb INTEGER NOT NULL,
            swap_total_mb INTEGER NOT NULL,
            rns_server_active INTEGER NOT NULL,
            rns_server_active_since_utc TEXT,
            rns_server_version TEXT NOT NULL,
            rns_ctl_version TEXT NOT NULL,
            master_ref TEXT NOT NULL,
            dev_ref TEXT NOT NULL,
            rns_server_master_version TEXT NOT NULL,
            rns_server_dev_version TEXT NOT NULL,
            rns_server_matches_master INTEGER NOT NULL,
            rns_server_matches_dev INTEGER NOT NULL,
            rns_ctl_master_version TEXT NOT NULL,
            rns_ctl_dev_version TEXT NOT NULL,
            rns_ctl_matches_master INTEGER NOT NULL,
            rns_ctl_matches_dev INTEGER NOT NULL,
            control_plane_port INTEGER NOT NULL,
            public_listener_present INTEGER NOT NULL,
            rpc_listener_present INTEGER NOT NULL,
            control_listener_present INTEGER NOT NULL,
            child_rnsd_ready INTEGER NOT NULL,
            child_rns_statsd_ready INTEGER NOT NULL,
            child_rns_sentineld_ready INTEGER NOT NULL,
            established_sessions_4242 INTEGER NOT NULL,
            transport_uptime TEXT NOT NULL,
            primary_peer_name TEXT NOT NULL,
            primary_peer_up INTEGER NOT NULL,
            backbone_up_count INTEGER NOT NULL,
            named_peer_up_count INTEGER NOT NULL,
            blacklist_total_entries INTEGER NOT NULL,
            blacklist_reject_nonzero_entries INTEGER NOT NULL,
            blacklist_active_entries INTEGER NOT NULL,
            blacklist_connected_entries INTEGER NOT NULL,
            provider_bridge_dropped_24h INTEGER NOT NULL,
            provider_bridge_disconnected_24h INTEGER NOT NULL,
            idle_timeout_events_24h INTEGER NOT NULL,
            announce_total INTEGER NOT NULL,
            announce_latest_utc TEXT,
            announce_1h INTEGER NOT NULL,
            announce_24h INTEGER NOT NULL,
            packet_freshness_max_age_seconds INTEGER NOT NULL,
            health_state TEXT NOT NULL
        )
        """
    )
    columns = {
        row[1]
        for row in conn.execute("PRAGMA table_info(daily_checks)").fetchall()
    }
    for column, definition in {
        "master_ref": "TEXT NOT NULL DEFAULT ''",
        "dev_ref": "TEXT NOT NULL DEFAULT ''",
        "rns_server_master_version": "TEXT NOT NULL DEFAULT ''",
        "rns_server_dev_version": "TEXT NOT NULL DEFAULT ''",
        "rns_server_matches_master": "INTEGER NOT NULL DEFAULT 0",
        "rns_server_matches_dev": "INTEGER NOT NULL DEFAULT 0",
        "rns_ctl_master_version": "TEXT NOT NULL DEFAULT ''",
        "rns_ctl_dev_version": "TEXT NOT NULL DEFAULT ''",
        "rns_ctl_matches_master": "INTEGER NOT NULL DEFAULT 0",
        "rns_ctl_matches_dev": "INTEGER NOT NULL DEFAULT 0",
        "named_peer_total_count": "INTEGER NOT NULL DEFAULT -1",
    }.items():
        if column not in columns:
            conn.execute(f"ALTER TABLE daily_checks ADD COLUMN {column} {definition}")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS memstats_samples (
            capture_ts_utc TEXT NOT NULL,
            sample_ts_utc TEXT NOT NULL,
            rss_mb REAL NOT NULL,
            smaps_anon_mb REAL NOT NULL,
            ann_q_bytes INTEGER NOT NULL,
            ann_q_ifaces INTEGER NOT NULL,
            ann_q_nonempty INTEGER NOT NULL,
            ann_q_iface_drop INTEGER NOT NULL,
            PRIMARY KEY (capture_ts_utc, sample_ts_utc),
            FOREIGN KEY (capture_ts_utc) REFERENCES daily_checks(capture_ts_utc) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS packet_freshness (
            capture_ts_utc TEXT NOT NULL,
            packet_type TEXT NOT NULL,
            direction TEXT NOT NULL,
            updated_at_utc TEXT,
            age_seconds INTEGER NOT NULL,
            PRIMARY KEY (capture_ts_utc, packet_type, direction),
            FOREIGN KEY (capture_ts_utc) REFERENCES daily_checks(capture_ts_utc) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS packet_traffic_24h (
            capture_ts_utc TEXT NOT NULL,
            packet_type TEXT NOT NULL,
            direction TEXT NOT NULL,
            packets INTEGER NOT NULL,
            bytes INTEGER NOT NULL,
            query_ok INTEGER NOT NULL,
            PRIMARY KEY (capture_ts_utc, packet_type, direction),
            FOREIGN KEY (capture_ts_utc) REFERENCES daily_checks(capture_ts_utc) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS interface_snapshots (
            capture_ts_utc TEXT NOT NULL,
            interface_id INTEGER NOT NULL,
            interface_name TEXT NOT NULL,
            interface_kind TEXT NOT NULL,
            public_candidate INTEGER NOT NULL,
            status INTEGER NOT NULL,
            mode INTEGER NOT NULL,
            mode_name TEXT NOT NULL,
            bitrate_bps INTEGER,
            rxb INTEGER NOT NULL,
            txb INTEGER NOT NULL,
            rx_packets INTEGER NOT NULL,
            tx_packets INTEGER NOT NULL,
            ia_freq REAL NOT NULL,
            oa_freq REAL NOT NULL,
            started_epoch REAL,
            uptime_seconds REAL,
            ifac_size INTEGER,
            PRIMARY KEY (capture_ts_utc, interface_id, interface_name),
            FOREIGN KEY (capture_ts_utc) REFERENCES daily_checks(capture_ts_utc) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS lxmf_checks (
            capture_ts_utc TEXT PRIMARY KEY,
            unit TEXT NOT NULL,
            unit_enabled TEXT NOT NULL,
            active INTEGER NOT NULL,
            active_since_utc TEXT,
            ready INTEGER NOT NULL,
            restarts INTEGER NOT NULL,
            oom_kills_24h INTEGER NOT NULL,
            ready_timeouts_24h INTEGER NOT NULL,
            memory_mb INTEGER NOT NULL,
            memory_max_mb INTEGER NOT NULL,
            swap_mb INTEGER NOT NULL,
            swap_max_mb INTEGER NOT NULL,
            lxmd_version TEXT NOT NULL,
            lxmfmem_ts_utc TEXT,
            store_messages INTEGER NOT NULL,
            peers INTEGER NOT NULL,
            heap_inuse_mb REAL NOT NULL,
            lxmf_state TEXT NOT NULL,
            FOREIGN KEY (capture_ts_utc) REFERENCES daily_checks(capture_ts_utc) ON DELETE CASCADE
        )
        """
    )
    return repair_packet_freshness_history(conn)


def interface_kind(name: str, display_name: str = "", iface_type: str = "") -> str:
    # Builds since 0.6.2247 name local clients upstream's way,
    # "LocalInterface[rns/default]", and list each inbound backbone client as
    # a BackboneInterfacePeer ("Client on <listener>"); earlier ones named
    # those "LocalInterface" and "BackboneInterface/<n>".
    if name == "LocalInterface" or display_name.startswith(
        ("Shared Instance[", "LocalInterface[")
    ):
        return "local"
    # "backbone_discovered" is a historical name: these are the inbound
    # clients of this node's own Backbone listener, not discovered peers.
    if name.startswith("BackboneInterface/") or iface_type == "BackboneInterfacePeer":
        return "backbone_discovered"
    return "configured_public"


def parse_interface_snapshots(
    response: dict[str, object],
    capture_dt: dt.datetime,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    interfaces = response.get("interfaces")
    if not isinstance(interfaces, list):
        raise ValueError("status JSON interfaces must be a list")
    capture_epoch = capture_dt.timestamp()
    for iface in interfaces:
        if not isinstance(iface, dict):
            raise ValueError("status JSON interface entries must be objects")
        if not isinstance(iface.get("name"), str) or not iface["name"]:
            raise ValueError("status JSON interface name must be a non-empty string")
        # `name` is upstream's display name, e.g. "TCPInterface[Peer/host:port]";
        # `short_name` the interface's own name, which history is keyed on.
        short_name = iface.get("short_name")
        name = short_name if isinstance(short_name, str) and short_name else iface["name"]
        iface_type = iface.get("type")
        kind = interface_kind(
            name, iface["name"], iface_type if isinstance(iface_type, str) else ""
        )
        started_epoch = iface.get("started")
        uptime_seconds = None
        if isinstance(started_epoch, (int, float)) and started_epoch > 0:
            uptime_seconds = max(0.0, capture_epoch - float(started_epoch))
        mode = int(iface.get("mode") or 0)
        rows.append(
            {
                "interface_id": int(iface.get("id") or 0),
                "interface_name": name,
                "interface_kind": kind,
                "public_candidate": int(kind != "local"),
                "status": int(bool(iface.get("status"))),
                "mode": mode,
                "mode_name": MODE_NAMES.get(mode, "Unknown"),
                "bitrate_bps": iface.get("bitrate"),
                "rxb": int(iface.get("rxb") or 0),
                "txb": int(iface.get("txb") or 0),
                "rx_packets": int(iface.get("rx_packets") or 0),
                "tx_packets": int(iface.get("tx_packets") or 0),
                "ia_freq": float(iface.get("ia_freq") or 0.0),
                "oa_freq": float(iface.get("oa_freq") or 0.0),
                "started_epoch": float(started_epoch)
                if isinstance(started_epoch, (int, float))
                else None,
                "uptime_seconds": uptime_seconds,
                "ifac_size": iface.get("ifac_size"),
            }
        )
    return rows


def status_from_json(
    response: dict[str, object], capture_dt: dt.datetime
) -> tuple[dict[str, object], list[dict[str, object]]]:
    if not isinstance(response, dict):
        raise ValueError("status JSON must be an object")
    if "transport_uptime" not in response:
        raise ValueError("status JSON is missing transport_uptime")
    rows = parse_interface_snapshots(response, capture_dt)
    backbone = [row for row in rows if row["interface_kind"] == "backbone_discovered"]
    configured = [row for row in rows if row["interface_kind"] == "configured_public"]
    status = {
        "transport_uptime": pretty_duration(response["transport_uptime"]),
        # The legacy "primary peer" was just the first public interface in the
        # status list, which reorders as interfaces reconnect. It is no longer
        # collected; the columns stay for history and new rows store ''/0.
        "primary_peer_name": "",
        "primary_peer_up": False,
        "backbone_up_count": sum(1 for row in backbone if row["status"]),
        "named_peer_up_count": sum(1 for row in configured if row["status"]),
        "named_peer_total_count": len(configured),
        "named_peers_down": sorted(
            row["interface_name"] for row in configured if not row["status"]
        ),
    }
    return status, rows


def systemd_mb(value: str | None) -> int:
    """A systemd byte property in whole MB; -1 when unset, infinite or missing."""
    if value is None or not value.isdigit():
        return -1
    return int(value) // (1024 * 1024)


def int_or(value: str | None, default: int = -1) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def parse_lxmfmem(line: str) -> dict[str, object]:
    match = LXMFMEM_RE.search(line.strip())
    if not match:
        return {"lxmfmem_ts_utc": None, "store_messages": -1, "peers": -1, "heap_inuse_mb": -1.0}
    fields = dict(KV_RE.findall(match.group(2)))
    stamp = match.group(1).replace("T", " ")
    return {
        "lxmfmem_ts_utc": f"{stamp} UTC",
        "store_messages": int_or(fields.get("store")),
        "peers": int_or(fields.get("peers")),
        "heap_inuse_mb": float(fields.get("heap_inuse_mb", -1.0)),
    }


def classify_lxmf(lxmf: dict[str, object]) -> str:
    """One word for the LXMF node: absent, disabled, down, degraded or ok.

    A unit that is disabled and stopped is an operator decision, not an
    outage. An enabled unit that is not running is down: it is not brought
    back when rns-server, which it requires, is restarted.
    """
    if lxmf["unit_enabled"] in ("", "not-found"):
        return "absent"
    if not lxmf["active"]:
        return "disabled" if lxmf["unit_enabled"] != "enabled" else "down"
    swap_max = int(lxmf["swap_max_mb"])
    swap_pressure = swap_max > 0 and int(lxmf["swap_mb"]) >= swap_max * LXMF_SWAP_PRESSURE_FRACTION
    if (
        lxmf["ready"] != 1
        or int(lxmf["oom_kills_24h"]) != 0
        or int(lxmf["ready_timeouts_24h"]) != 0
        or swap_pressure
    ):
        return "degraded"
    return "ok"


def collect_lxmf(ssh_host: str, unit: str, control_port: int, log_path: str) -> dict[str, object]:
    quoted_unit = shlex.quote(unit)
    script = f"""
set -uo pipefail
echo "ENABLED=$(systemctl is-enabled {quoted_unit} 2>/dev/null || true)"
systemctl show {quoted_unit} -p ActiveState -p ActiveEnterTimestamp -p NRestarts \\
  -p MemoryCurrent -p MemoryMax -p MemorySwapCurrent -p MemorySwapMax 2>/dev/null || true
if [ "$(systemctl is-active {quoted_unit} 2>/dev/null)" = active ]; then
  echo "READYZ=$(curl -s -o /dev/null -w '%{{http_code}}' -m 10 http://127.0.0.1:{control_port}/readyz || true)"
fi
echo "LXMD_VERSION=$(/usr/local/bin/lxmd --version 2>/dev/null || true)"
count_journal() {{
  local output status
  output=$(timeout 180s journalctl -u {quoted_unit} --since '24 hours ago' --no-pager --grep "$1" -q 2>/dev/null)
  status=$?
  case "$status" in
    0|1) if [ -n "$output" ]; then printf '%s\\n' "$output" | wc -l; else echo 0; fi ;;
    *) echo -1 ;;
  esac
}}
echo "OOM_KILLS_24H=$(count_journal 'killed by the OOM killer')"
echo "READY_TIMEOUTS_24H=$(count_journal 'did not become ready')"
echo "LXMFMEM=$(grep -a LXMFMEM {shlex.quote(log_path)} 2>/dev/null | tail -n 1)"
"""
    kv = parse_kv(run_ssh(ssh_host, script))
    readyz = kv.get("READYZ")
    lxmf: dict[str, object] = {
        "unit": unit,
        "unit_enabled": kv.get("ENABLED", ""),
        "active": int(kv.get("ActiveState") == "active"),
        "active_since_utc": kv.get("ActiveEnterTimestamp") or None,
        "ready": -1 if readyz is None else int(readyz == "200"),
        "restarts": int_or(kv.get("NRestarts")),
        "oom_kills_24h": int_or(kv.get("OOM_KILLS_24H")),
        "ready_timeouts_24h": int_or(kv.get("READY_TIMEOUTS_24H")),
        "memory_mb": systemd_mb(kv.get("MemoryCurrent")),
        "memory_max_mb": systemd_mb(kv.get("MemoryMax")),
        "swap_mb": systemd_mb(kv.get("MemorySwapCurrent")),
        "swap_max_mb": systemd_mb(kv.get("MemorySwapMax")),
        "lxmd_version": kv.get("LXMD_VERSION", ""),
    }
    lxmf.update(parse_lxmfmem(kv.get("LXMFMEM", "")))
    lxmf["lxmf_state"] = classify_lxmf(lxmf)
    return lxmf


def log_counts_script(config_dir: str, processes: dict[str, dict[str, object]]) -> str:
    """Shell script counting sidecar log messages of the last 24 hours.

    rns-server writes its children's output to one file per process, not to the
    journal. Each line starts with a Unix timestamp. Rotated files are read too.
    A log that is missing or unreadable gives -1 (unknown); a sidecar that does
    not run on the node has nothing to count.
    """

    def logs(*names: str) -> str:
        paths = [
            processes[name].get("durable_log_path")
            or f"{config_dir.rstrip('/')}/logs/{name}.log"
            for name in names
            if name in processes
        ]
        return " ".join(shlex.quote(str(path)) for path in paths)

    return f"""
set -uo pipefail
cutoff=$(( $(date +%s) - 86400 ))
count_log() {{
  local pattern="$1" log file files=()
  shift
  for log in "$@"; do
    [ -r "$log" ] || {{ echo -1; return; }}
    for file in "$log" "$log".[0-9]*; do
      if [ -e "$file" ] && [ "$(stat -c %Y "$file")" -ge "$cutoff" ]; then files+=("$file"); fi
    done
  done
  [ "${{#files[@]}}" -gt 0 ] || {{ echo 0; return; }}
  timeout 180s awk -v cutoff="$cutoff" -v pattern="$pattern" \
    '$1 + 0 >= cutoff && index($0, pattern) {{ n++ }} END {{ print n + 0 }}' "${{files[@]}}" || echo -1
}}
echo "PROVIDER_DROPPED_24H=$(count_log 'provider bridge dropped' {logs('rns-statsd')})"
echo "PROVIDER_DISCONNECTED_24H=$(count_log 'provider bridge disconnected' {logs('rns-statsd', 'rns-sentineld')})"
echo "IDLE_TIMEOUT_24H=$(count_log 'repeated idle timeouts' {logs('rns-sentineld')})"
"""


def classify(snapshot: dict[str, object]) -> str:
    statsd_expected = bool(snapshot.get("child_rns_statsd_present"))
    sentineld_expected = bool(snapshot.get("child_rns_sentineld_present"))
    services_ok = (
        snapshot["rns_server_active"]
        and snapshot["child_rnsd_ready"]
        and (not statsd_expected or snapshot["child_rns_statsd_ready"])
        and (not sentineld_expected or snapshot["child_rns_sentineld_ready"])
    )
    listeners_ok = (
        snapshot["public_listener_present"]
        and snapshot["rpc_listener_present"]
        and snapshot["control_listener_present"]
    )
    # Disconnects are reported but do not degrade the node: both sidecars
    # reconnect by themselves. If rns-statsd does not, the packet counters go
    # stale, which the packet freshness age shows.
    bridge_ok = snapshot["provider_bridge_dropped_24h"] == 0
    traffic_ok = snapshot["announce_24h"] > 0
    public_interfaces_total = int(snapshot.get("public_interfaces_total") or 0)
    public_interfaces_up = int(snapshot.get("public_interfaces_up") or 0)
    if not services_ok or not listeners_ok or not bridge_ok or not traffic_ok:
        return "degraded"
    if public_interfaces_total > 0 and public_interfaces_up == 0:
        return "degraded"
    if public_interfaces_total > 0 and public_interfaces_up < public_interfaces_total:
        return "healthy_with_partial_connectivity"
    if snapshot["idle_timeout_events_24h"] > 0:
        return "healthy_with_blacklist_pressure"
    return "healthy"


def collect_snapshot(
    host: str,
    ssh_target: str | None,
    config_dir: str,
    http_port: int,
    report_date_override: str | None,
    version_refs: dict[str, object],
    lxmf_unit: str = DEFAULT_LXMF_UNIT,
    lxmf_control_port: int = DEFAULT_LXMF_CONTROL_PORT,
    lxmf_log: str = DEFAULT_LXMF_LOG,
) -> tuple[
    dict[str, object],
    list[dict[str, object]],
    list[dict[str, object]],
    list[dict[str, object]],
    list[dict[str, object]],
    dict[str, object],
]:
    ssh_host = ssh_target or host
    quoted_config = shlex.quote(config_dir)
    basic_script = f"""
set -euo pipefail
capture_ts=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
read -r load1 load5 load15 _ < /proc/loadavg
read -r mem_total mem_used _ _ _ mem_available < <(free -m | awk '/^Mem:/ {{print $2, $3, $4, $5, $6, $7}}')
read -r swap_total swap_used _ < <(free -m | awk '/^Swap:/ {{print $2, $3, $4}}')
echo "CAPTURE_TS=${{capture_ts}}"
echo "HOST_UPTIME=$(uptime -p | sed 's/^up //')"
echo "LOAD1=${{load1}}"
echo "LOAD5=${{load5}}"
echo "LOAD15=${{load15}}"
echo "MEM_TOTAL_MB=${{mem_total}}"
echo "MEM_USED_MB=${{mem_used}}"
echo "MEM_AVAILABLE_MB=${{mem_available}}"
echo "SWAP_TOTAL_MB=${{swap_total}}"
echo "SWAP_USED_MB=${{swap_used}}"
echo "RNS_SERVER_ACTIVE=$(systemctl is-active rns-server || true)"
echo "RNS_SERVER_ACTIVE_ENTER=$(systemctl show -p ActiveEnterTimestamp --value rns-server || true)"
echo "RNS_SERVER_VERSION=$(/usr/local/bin/rns-server --version)"
echo "RNS_CTL_VERSION=$(/usr/local/bin/rns-ctl --version)"
listeners=$(ss -ltnH | awk '{{print $4}}')
if printf '%s\\n' "$listeners" | grep -qx '0.0.0.0:4242'; then echo 'LISTENER_PUBLIC=1'; else echo 'LISTENER_PUBLIC=0'; fi
# rnsd's RPC: TCP on older builds, an abstract Unix socket (upstream's on
# Linux) on current ones.
if printf '%s\\n' "$listeners" | grep -qx '127.0.0.1:37429' || ss -xlH 2>/dev/null | grep -qE '@rns/[^ ]*/rpc'; then echo 'LISTENER_RPC=1'; else echo 'LISTENER_RPC=0'; fi
if printf '%s\\n' "$listeners" | grep -qx '127.0.0.1:{http_port}'; then echo 'LISTENER_CONTROL=1'; else echo 'LISTENER_CONTROL=0'; fi
# With a state filter ss drops the State column, so $4 is the peer: this
# counts outbound sessions to remote port 4242, not inbound ones on our
# listener (those are backbone_up_count). Kept as is for history.
echo "ESTABLISHED_4242=$(ss -tn state established | awk '$4 ~ /:4242$/ || $5 ~ /:4242$/ {{count++}} END {{print count+0}}')"
"""
    basic = parse_kv(run_ssh(ssh_host, basic_script))
    interface_payload = json.loads(
        run_ssh(ssh_host, f"/usr/local/bin/rns-ctl --config {quoted_config} status -j")
    )
    blacklist = json.loads(
        run_ssh(
            ssh_host,
            f"/usr/local/bin/rns-ctl --config {quoted_config} backbone blacklist list --json",
        )
    )
    process_payload = json.loads(
        run_ssh(ssh_host, f"curl -fsS http://127.0.0.1:{http_port}/api/processes")
    )
    processes = {
        row["name"]: row
        for row in process_payload.get("processes", [])
        if isinstance(row, dict) and "name" in row
    }
    process_names = set(processes)

    log_counts = parse_kv(run_ssh(ssh_host, log_counts_script(config_dir, processes)))
    memstats = parse_memstats(
        run_ssh(
            ssh_host,
            r"timeout 180s journalctl -u rns-server --since '1 hour ago' --no-pager --grep 'MEMSTATS' -q | tail -n 12 || true",
        )
    )

    stats_db = f"{config_dir.rstrip('/')}/stats.db"
    ann_rows = run_ssh(
        ssh_host,
        f"""timeout 180s sqlite3 {shlex.quote(stats_db)} "
SELECT printf('%d\n%s\n%d\n%d',
       COUNT(*),
       COALESCE(datetime(MAX(seen_at_ms)/1000, 'unixepoch'), ''),
       COALESCE(SUM(CASE WHEN seen_at_ms >= (strftime('%s','now')-3600)*1000 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN seen_at_ms >= (strftime('%s','now')-86400)*1000 THEN 1 ELSE 0 END), 0))
FROM seen_announces;
" || printf '%s\n' -1 '' -1 -1""",
    ).splitlines()

    packet_lines = run_ssh(
        ssh_host,
        f"""timeout 180s sqlite3 {shlex.quote(stats_db)} "
SELECT packet_type || '|' || direction || '|' ||
       COALESCE(datetime(MAX(updated_at_ms)/1000, 'unixepoch'), '') || '|' ||
       CASE WHEN MAX(updated_at_ms) IS NULL THEN 999999
            ELSE MAX(0, strftime('%s','now') - CAST(MAX(updated_at_ms)/1000 AS INTEGER)) END
FROM packet_counters
GROUP BY packet_type, direction
ORDER BY packet_type, direction;
" || true""",
    ).splitlines()

    packet_traffic_lines = run_ssh(
        ssh_host,
        f"""timeout 180s sqlite3 -readonly {shlex.quote(stats_db)} "
SELECT packet_type || '|' || direction || '|' ||
       COALESCE(SUM(packets), 0) || '|' || COALESCE(SUM(bytes), 0)
FROM packet_samples
WHERE ts_ms >= (strftime('%s', 'now') - 86400) * 1000
GROUP BY packet_type, direction
ORDER BY packet_type, direction;
" || printf '%s\n' {PACKET_TRAFFIC_QUERY_FAILED!r}""",
    ).splitlines()
    packet_traffic_rows = parse_packet_traffic(packet_traffic_lines)

    capture_ts = basic["CAPTURE_TS"]
    capture_dt = parse_utc(capture_ts)
    packet_rows: list[dict[str, object]] = []
    for line in packet_lines:
        packet_type, direction, updated, age = line.split("|", 3)
        updated_utc = None
        age_seconds = int(age)
        if updated:
            updated_dt = dt.datetime.strptime(updated, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=dt.timezone.utc
            )
            updated_utc = updated_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        packet_rows.append(
            {
                "packet_type": packet_type,
                "direction": direction,
                "updated_at_utc": updated_utc,
                "age_seconds": age_seconds,
            }
        )

    status, interface_rows = status_from_json(interface_payload, capture_dt)
    public_interfaces = [row for row in interface_rows if row["public_candidate"]]

    snapshot: dict[str, object] = {
        "capture_ts_utc": capture_ts,
        "report_date": report_date_override or capture_dt.strftime("%Y-%m-%d"),
        "host": host,
        "config_dir": config_dir,
        "host_uptime": basic["HOST_UPTIME"],
        "load1": float(basic["LOAD1"]),
        "load5": float(basic["LOAD5"]),
        "load15": float(basic["LOAD15"]),
        "mem_used_mb": int(basic["MEM_USED_MB"]),
        "mem_total_mb": int(basic["MEM_TOTAL_MB"]),
        "mem_available_mb": int(basic["MEM_AVAILABLE_MB"]),
        "swap_used_mb": int(basic["SWAP_USED_MB"]),
        "swap_total_mb": int(basic["SWAP_TOTAL_MB"]),
        "rns_server_active": int(basic["RNS_SERVER_ACTIVE"] == "active"),
        "rns_server_active_since_utc": basic["RNS_SERVER_ACTIVE_ENTER"] or None,
        "rns_server_version": basic["RNS_SERVER_VERSION"],
        "rns_ctl_version": basic["RNS_CTL_VERSION"],
        "master_ref": version_refs["master_ref"],
        "dev_ref": version_refs["dev_ref"],
        "rns_server_master_version": version_refs["rns_server_master_version"],
        "rns_server_dev_version": version_refs["rns_server_dev_version"],
        "rns_server_matches_master": int(
            basic["RNS_SERVER_VERSION"] == version_refs["rns_server_master_version"]
        ),
        "rns_server_matches_dev": int(
            basic["RNS_SERVER_VERSION"] == version_refs["rns_server_dev_version"]
        ),
        "rns_ctl_master_version": version_refs["rns_ctl_master_version"],
        "rns_ctl_dev_version": version_refs["rns_ctl_dev_version"],
        "rns_ctl_matches_master": int(
            basic["RNS_CTL_VERSION"] == version_refs["rns_ctl_master_version"]
        ),
        "rns_ctl_matches_dev": int(
            basic["RNS_CTL_VERSION"] == version_refs["rns_ctl_dev_version"]
        ),
        "control_plane_port": http_port,
        "public_listener_present": int(basic["LISTENER_PUBLIC"] == "1"),
        "rpc_listener_present": int(basic["LISTENER_RPC"] == "1"),
        "control_listener_present": int(basic["LISTENER_CONTROL"] == "1"),
        "child_rnsd_present": int("rnsd" in process_names),
        "child_rns_statsd_present": int("rns-statsd" in process_names),
        "child_rns_sentineld_present": int("rns-sentineld" in process_names),
        "child_rnsd_ready": int(bool(processes.get("rnsd", {}).get("ready"))),
        "child_rns_statsd_ready": int(bool(processes.get("rns-statsd", {}).get("ready"))),
        "child_rns_sentineld_ready": int(bool(processes.get("rns-sentineld", {}).get("ready"))),
        "established_sessions_4242": int(basic["ESTABLISHED_4242"]),
        "transport_uptime": status["transport_uptime"],
        "primary_peer_name": status["primary_peer_name"],
        "primary_peer_up": int(status["primary_peer_up"]),
        "backbone_up_count": int(status["backbone_up_count"]),
        "named_peer_up_count": int(status["named_peer_up_count"]),
        "named_peer_total_count": int(status["named_peer_total_count"]),
        "named_peers_down": status["named_peers_down"],
        "blacklist_total_entries": len(blacklist),
        "blacklist_reject_nonzero_entries": sum(
            1 for row in blacklist if row.get("reject_count", 0) > 0
        ),
        "blacklist_active_entries": sum(
            1 for row in blacklist if row.get("blacklisted_remaining_secs") is not None
        ),
        "blacklist_connected_entries": sum(
            1 for row in blacklist if row.get("connected_count", 0) > 0
        ),
        "provider_bridge_dropped_24h": int(log_counts["PROVIDER_DROPPED_24H"]),
        "provider_bridge_disconnected_24h": int(log_counts["PROVIDER_DISCONNECTED_24H"]),
        "idle_timeout_events_24h": int(log_counts["IDLE_TIMEOUT_24H"]),
        "announce_total": int(ann_rows[0]),
        "announce_latest_utc": f"{ann_rows[1]} UTC" if ann_rows[1] else None,
        "announce_1h": int(ann_rows[2]),
        "announce_24h": int(ann_rows[3]),
        "packet_freshness_max_age_seconds": max(
            (row["age_seconds"] for row in packet_rows), default=999999
        ),
        "public_interfaces_total": len(public_interfaces),
        "public_interfaces_up": sum(1 for row in public_interfaces if row["status"]),
    }
    snapshot["health_state"] = classify(snapshot)
    lxmf = collect_lxmf(ssh_host, lxmf_unit, lxmf_control_port, lxmf_log)
    return snapshot, memstats, packet_rows, packet_traffic_rows, interface_rows, lxmf


def write_db(
    db_path: pathlib.Path,
    snapshot: dict[str, object],
    memstats: list[dict[str, object]],
    packet_rows: list[dict[str, object]],
    packet_traffic_rows: list[dict[str, object]],
    interface_rows: list[dict[str, object]],
    lxmf: dict[str, object] | None = None,
) -> int:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    repaired_freshness_rows = ensure_schema(conn)
    capture_ts = snapshot["capture_ts_utc"]
    with conn:
        conn.execute("DELETE FROM daily_checks WHERE capture_ts_utc = ?", (capture_ts,))
        conn.execute(
            """
            INSERT INTO daily_checks (
                capture_ts_utc, report_date, host, config_dir, host_uptime, load1, load5,
                load15, mem_used_mb, mem_total_mb, mem_available_mb, swap_used_mb,
                swap_total_mb, rns_server_active, rns_server_active_since_utc,
                rns_server_version, rns_ctl_version, master_ref, dev_ref,
                rns_server_master_version, rns_server_dev_version,
                rns_server_matches_master, rns_server_matches_dev,
                rns_ctl_master_version, rns_ctl_dev_version, rns_ctl_matches_master,
                rns_ctl_matches_dev, control_plane_port, public_listener_present,
                rpc_listener_present, control_listener_present, child_rnsd_ready,
                child_rns_statsd_ready, child_rns_sentineld_ready,
                established_sessions_4242, transport_uptime, primary_peer_name,
                primary_peer_up, backbone_up_count, named_peer_up_count,
                named_peer_total_count, blacklist_total_entries, blacklist_reject_nonzero_entries,
                blacklist_active_entries, blacklist_connected_entries,
                provider_bridge_dropped_24h, provider_bridge_disconnected_24h,
                idle_timeout_events_24h, announce_total, announce_latest_utc,
                announce_1h, announce_24h, packet_freshness_max_age_seconds,
                health_state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(
                snapshot[key]
                for key in [
                    "capture_ts_utc",
                    "report_date",
                    "host",
                    "config_dir",
                    "host_uptime",
                    "load1",
                    "load5",
                    "load15",
                    "mem_used_mb",
                    "mem_total_mb",
                    "mem_available_mb",
                    "swap_used_mb",
                    "swap_total_mb",
                    "rns_server_active",
                    "rns_server_active_since_utc",
                    "rns_server_version",
                    "rns_ctl_version",
                    "master_ref",
                    "dev_ref",
                    "rns_server_master_version",
                    "rns_server_dev_version",
                    "rns_server_matches_master",
                    "rns_server_matches_dev",
                    "rns_ctl_master_version",
                    "rns_ctl_dev_version",
                    "rns_ctl_matches_master",
                    "rns_ctl_matches_dev",
                    "control_plane_port",
                    "public_listener_present",
                    "rpc_listener_present",
                    "control_listener_present",
                    "child_rnsd_ready",
                    "child_rns_statsd_ready",
                    "child_rns_sentineld_ready",
                    "established_sessions_4242",
                    "transport_uptime",
                    "primary_peer_name",
                    "primary_peer_up",
                    "backbone_up_count",
                    "named_peer_up_count",
                    "named_peer_total_count",
                    "blacklist_total_entries",
                    "blacklist_reject_nonzero_entries",
                    "blacklist_active_entries",
                    "blacklist_connected_entries",
                    "provider_bridge_dropped_24h",
                    "provider_bridge_disconnected_24h",
                    "idle_timeout_events_24h",
                    "announce_total",
                    "announce_latest_utc",
                    "announce_1h",
                    "announce_24h",
                    "packet_freshness_max_age_seconds",
                    "health_state",
                ]
            ),
        )
        conn.executemany(
            """
            INSERT INTO memstats_samples (
                capture_ts_utc, sample_ts_utc, rss_mb, smaps_anon_mb,
                ann_q_bytes, ann_q_ifaces, ann_q_nonempty, ann_q_iface_drop
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    capture_ts,
                    row["sample_ts_utc"],
                    row["rss_mb"],
                    row["smaps_anon_mb"],
                    row["ann_q_bytes"],
                    row["ann_q_ifaces"],
                    row["ann_q_nonempty"],
                    row["ann_q_iface_drop"],
                )
                for row in memstats
            ],
        )
        conn.executemany(
            """
            INSERT INTO packet_freshness (
                capture_ts_utc, packet_type, direction, updated_at_utc, age_seconds
            ) VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    capture_ts,
                    row["packet_type"],
                    row["direction"],
                    row["updated_at_utc"],
                    row["age_seconds"],
                )
                for row in packet_rows
            ],
        )
        conn.executemany(
            """
            INSERT INTO packet_traffic_24h (
                capture_ts_utc, packet_type, direction, packets, bytes, query_ok
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    capture_ts,
                    row["packet_type"],
                    row["direction"],
                    row["packets"],
                    row["bytes"],
                    int(bool(row["query_ok"])),
                )
                for row in packet_traffic_rows
            ],
        )
        conn.executemany(
            """
            INSERT INTO interface_snapshots (
                capture_ts_utc, interface_id, interface_name, interface_kind,
                public_candidate, status, mode, mode_name, bitrate_bps, rxb, txb,
                rx_packets, tx_packets, ia_freq, oa_freq, started_epoch,
                uptime_seconds, ifac_size
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    capture_ts,
                    row["interface_id"],
                    row["interface_name"],
                    row["interface_kind"],
                    row["public_candidate"],
                    row["status"],
                    row["mode"],
                    row["mode_name"],
                    row["bitrate_bps"],
                    row["rxb"],
                    row["txb"],
                    row["rx_packets"],
                    row["tx_packets"],
                    row["ia_freq"],
                    row["oa_freq"],
                    row["started_epoch"],
                    row["uptime_seconds"],
                    row["ifac_size"],
                )
                for row in interface_rows
            ],
        )
        if lxmf is not None:
            columns = [
                "unit", "unit_enabled", "active", "active_since_utc", "ready",
                "restarts", "oom_kills_24h", "ready_timeouts_24h", "memory_mb",
                "memory_max_mb", "swap_mb", "swap_max_mb", "lxmd_version",
                "lxmfmem_ts_utc", "store_messages", "peers", "heap_inuse_mb",
                "lxmf_state",
            ]
            conn.execute(
                f"INSERT INTO lxmf_checks (capture_ts_utc, {', '.join(columns)}) "
                f"VALUES ({', '.join('?' * (len(columns) + 1))})",
                (capture_ts, *(lxmf[column] for column in columns)),
            )
    conn.close()
    return repaired_freshness_rows


def main() -> int:
    args = parse_args()
    version_refs = expected_binary_versions(args.master_ref, args.dev_ref)
    snapshot, memstats, packet_rows, packet_traffic_rows, interface_rows, lxmf = collect_snapshot(
        args.host,
        args.ssh_target,
        args.config_dir,
        args.http_port,
        args.date,
        version_refs,
        args.lxmf_unit,
        args.lxmf_control_port,
        args.lxmf_log,
    )
    db_path = pathlib.Path(args.db_path)
    repaired_freshness_rows = write_db(
        db_path,
        snapshot,
        memstats,
        packet_rows,
        packet_traffic_rows,
        interface_rows,
        lxmf,
    )
    if args.stdout_summary:
        public_interfaces = [row for row in interface_rows if row["public_candidate"]]
        print(
            json.dumps(
                {
                    "capture_ts_utc": snapshot["capture_ts_utc"],
                    "report_date": snapshot["report_date"],
                    "db_path": str(db_path),
                    "health_state": snapshot["health_state"],
                    "repaired_packet_freshness_rows": repaired_freshness_rows,
                    "version_refs": {
                        "master": snapshot["master_ref"],
                        "dev": snapshot["dev_ref"],
                    },
                    "rns_server_version": snapshot["rns_server_version"],
                    "rns_server_master_version": snapshot["rns_server_master_version"],
                    "rns_server_dev_version": snapshot["rns_server_dev_version"],
                    "rns_server_matches_master": bool(
                        snapshot["rns_server_matches_master"]
                    ),
                    "rns_server_matches_dev": bool(snapshot["rns_server_matches_dev"]),
                    "rns_ctl_version": snapshot["rns_ctl_version"],
                    "rns_ctl_master_version": snapshot["rns_ctl_master_version"],
                    "rns_ctl_dev_version": snapshot["rns_ctl_dev_version"],
                    "rns_ctl_matches_master": bool(snapshot["rns_ctl_matches_master"]),
                    "rns_ctl_matches_dev": bool(snapshot["rns_ctl_matches_dev"]),
                    "announce_24h": snapshot["announce_24h"],
                    "packet_traffic_24h": {
                        f"{row['packet_type']}_{row['direction']}": {
                            "packets": row["packets"],
                            "bytes": row["bytes"],
                            "query_ok": row["query_ok"],
                        }
                        for row in packet_traffic_rows
                    },
                    "idle_timeout_events_24h": snapshot["idle_timeout_events_24h"],
                    "lxmf": lxmf,
                    "backbone_up_count": snapshot["backbone_up_count"],
                    "named_peer_up_count": snapshot["named_peer_up_count"],
                    "named_peer_total_count": snapshot["named_peer_total_count"],
                    "named_peers_down": snapshot["named_peers_down"],
                    "interfaces_total": len(interface_rows),
                    "public_interfaces_total": len(public_interfaces),
                    "public_interfaces_up": sum(
                        1 for row in public_interfaces if row["status"]
                    ),
                    "discovered_backbone_interfaces": sum(
                        1
                        for row in public_interfaces
                        if row["interface_kind"] == "backbone_discovered"
                    ),
                },
                indent=2,
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
