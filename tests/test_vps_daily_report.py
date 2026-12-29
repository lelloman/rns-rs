#!/usr/bin/env python3
"""Regression tests for the VPS daily report collector."""

from __future__ import annotations

import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from vps_daily_report import (  # noqa: E402
    classify,
    classify_lxmf,
    ensure_schema,
    log_counts_script,
    parse_kv,
    parse_lxmfmem,
    parse_utc,
    pretty_duration,
    repair_packet_freshness_history,
    status_from_json,
    systemd_mb,
)


class StatusJsonTests(unittest.TestCase):
    def test_derives_summary_from_json_and_skips_local(self) -> None:
        status, rows = status_from_json(
            {
                "transport_uptime": 183845.9,
                "probe_responder": "0123456789abcdef",
                "interfaces": [
                    {"id": 1, "name": "LocalInterface", "status": True},
                    {"id": 2, "name": "Primary Backbone", "status": True},
                    {"id": 3, "name": "BackboneInterface/10001", "status": True},
                    {"id": 4, "name": "Named Peer", "status": False},
                ],
            },
            parse_utc("2026-08-14 12:00:00 UTC"),
        )

        self.assertEqual(status["transport_uptime"], "2d 3h 4m")
        self.assertEqual(status["primary_peer_name"], "")
        self.assertFalse(status["primary_peer_up"])
        self.assertEqual(status["backbone_up_count"], 1)
        self.assertEqual(status["named_peer_up_count"], 1)
        self.assertEqual(status["named_peer_total_count"], 2)
        self.assertEqual(status["named_peers_down"], ["Named Peer"])
        self.assertEqual([row["interface_kind"] for row in rows], [
            "local", "configured_public", "backbone_discovered", "configured_public"
        ])

    def test_keys_rows_on_short_name_with_upstream_display_names(self) -> None:
        status, rows = status_from_json(
            {
                "transport_uptime": 30,
                "interfaces": [
                    {
                        "name": "Shared Instance[rns/default]",
                        "short_name": "Reticulum",
                        "status": True,
                    },
                    {
                        "name": "LocalInterface[rns/default]",
                        "short_name": "LocalInterface",
                        "status": True,
                    },
                    {
                        "name": "BackboneInterface[BackboneInterface/10001/10.0.0.1:4242]",
                        "short_name": "BackboneInterface/10001",
                        "status": True,
                    },
                    {
                        "name": "TCPInterface[Named Peer/10.0.0.2:4242]",
                        "short_name": "Named Peer",
                        "status": False,
                    },
                ],
            },
            parse_utc("2026-08-14 12:00:00 UTC"),
        )
        self.assertEqual([row["interface_name"] for row in rows], [
            "Reticulum", "LocalInterface", "BackboneInterface/10001", "Named Peer"
        ])
        self.assertEqual([row["interface_kind"] for row in rows], [
            "local", "local", "backbone_discovered", "configured_public"
        ])
        self.assertEqual(status["named_peers_down"], ["Named Peer"])

    def test_classifies_current_local_and_inbound_backbone_interfaces(self) -> None:
        status, rows = status_from_json(
            {
                "transport_uptime": 30,
                "interfaces": [
                    {
                        "name": "LocalInterface[rns/default]",
                        "short_name": "0@\x00rns/default",
                        "type": "LocalClientInterface",
                        "status": True,
                    },
                    {
                        "name": "BackboneInterface[Node/0.0.0.0:4242]",
                        "short_name": "Node",
                        "type": "BackboneInterface",
                        "status": True,
                    },
                    {
                        "name": "BackboneInterface[Client on Node/10.0.0.3:49626]",
                        "short_name": "Client on Node",
                        "type": "BackboneInterfacePeer",
                        "status": True,
                    },
                    {
                        "name": "BackboneInterface[Peer (0fe90deb)/10.0.0.4:4242]",
                        "short_name": "Peer (0fe90deb)",
                        "type": "BackboneClientInterface",
                        "autoconnect_source": "46f82e43e9c7890d56de0b37fdae87c5",
                        "status": True,
                    },
                ],
            },
            parse_utc("2026-11-18 08:00:00 UTC"),
        )
        self.assertEqual([row["interface_kind"] for row in rows], [
            "local", "configured_public", "backbone_discovered", "configured_public"
        ])
        self.assertEqual(status["backbone_up_count"], 1)
        self.assertEqual(status["named_peer_total_count"], 2)

    def test_counts_every_interface_regardless_of_order(self) -> None:
        status, _ = status_from_json(
            {
                "transport_uptime": 30,
                "interfaces": [
                    {"name": "BackboneInterface/10001", "status": True},
                    {"name": "Down Peer", "status": False},
                    {"name": "BackboneInterface/10002", "status": True},
                    {"name": "Named Peer", "status": True},
                ],
            },
            parse_utc("2026-08-14 12:00:00 UTC"),
        )
        self.assertEqual(status["backbone_up_count"], 2)
        self.assertEqual(status["named_peer_up_count"], 1)
        self.assertEqual(status["named_peer_total_count"], 2)
        self.assertEqual(status["named_peers_down"], ["Down Peer"])

    def test_no_public_interfaces(self) -> None:
        status, _ = status_from_json(
            {"transport_uptime": 0, "interfaces": [{"name": "LocalInterface"}]},
            parse_utc("2026-08-14 12:00:00 UTC"),
        )
        self.assertEqual(status["transport_uptime"], "now")
        self.assertEqual(status["backbone_up_count"], 0)
        self.assertEqual(status["named_peer_total_count"], 0)
        self.assertEqual(status["named_peers_down"], [])

    def test_rejects_malformed_required_fields(self) -> None:
        capture = parse_utc("2026-08-14 12:00:00 UTC")
        for payload in ({}, {"transport_uptime": 1}, {"transport_uptime": 1, "interfaces": [1]}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                status_from_json(payload, capture)

    def test_pretty_duration_matches_cli(self) -> None:
        self.assertEqual(pretty_duration(-1), "now")
        self.assertEqual(pretty_duration(59.9), "59s")
        self.assertEqual(pretty_duration(90061), "1d 1h 1m")


class FreshnessRepairTests(unittest.TestCase):
    def test_clamps_negative_history_and_recomputes_summary_idempotently(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.executescript(
            """
            CREATE TABLE daily_checks (
                capture_ts_utc TEXT PRIMARY KEY,
                packet_freshness_max_age_seconds INTEGER NOT NULL
            );
            CREATE TABLE packet_freshness (
                capture_ts_utc TEXT NOT NULL,
                packet_type TEXT NOT NULL,
                direction TEXT NOT NULL,
                age_seconds INTEGER NOT NULL
            );
            INSERT INTO daily_checks VALUES ('one', -5), ('two', 77);
            INSERT INTO packet_freshness VALUES
                ('one', 'announce', 'rx', -5),
                ('one', 'data', 'tx', 12);
            """
        )
        self.assertEqual(repair_packet_freshness_history(conn), 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM packet_freshness").fetchone()[0], 2)
        self.assertEqual(conn.execute("SELECT age_seconds FROM packet_freshness ORDER BY age_seconds").fetchall(), [(0,), (12,)])
        self.assertEqual(conn.execute("SELECT packet_freshness_max_age_seconds FROM daily_checks WHERE capture_ts_utc='one'").fetchone()[0], 12)
        self.assertEqual(conn.execute("SELECT packet_freshness_max_age_seconds FROM daily_checks WHERE capture_ts_utc='two'").fetchone()[0], 77)
        self.assertEqual(repair_packet_freshness_history(conn), 0)



class LogCountTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config_dir = pathlib.Path(directory.name) / "node dir"
        self.logs = self.config_dir / "logs"
        self.logs.mkdir(parents=True)

    def write(self, name: str, *lines: tuple[int, str]) -> pathlib.Path:
        path = self.logs / name
        now = int(time.time())
        path.write_text(
            "".join(f"{now - age} [stderr] [x WARN  y] {text}\n" for age, text in lines)
        )
        return path

    def count(self, *names: str, **paths: str) -> dict[str, str]:
        processes = {name: {"durable_log_path": paths.get(name)} for name in names}
        script = log_counts_script(str(self.config_dir), processes)
        result = subprocess.run(
            ["bash", "-c", script], check=True, capture_output=True, text=True
        )
        self.assertEqual(result.stderr, "")
        return parse_kv(result.stdout)

    def test_counts_recent_lines_in_active_and_rotated_logs(self) -> None:
        disconnected = "provider bridge disconnected: failed to fill whole buffer"
        idle = "blacklisting 192.0.2.1 on Public for 60s (level 1): repeated idle timeouts"
        self.write("rns-statsd.log", (90000, disconnected), (60, disconnected), (5, "flushed"))
        self.write("rns-statsd.log.1", (90000, disconnected), (3600, disconnected))
        old = self.write("rns-statsd.log.2", (100, disconnected))
        os.utime(old, (time.time() - 90000,) * 2)
        self.write("rns-sentineld.log", (90000, idle), (50, idle), (40, idle), (30, disconnected))
        self.assertEqual(
            self.count("rnsd", "rns-statsd", "rns-sentineld"),
            {
                "PROVIDER_DROPPED_24H": "0",
                "PROVIDER_DISCONNECTED_24H": "3",
                "IDLE_TIMEOUT_24H": "2",
            },
        )

    def test_uses_the_log_path_the_node_reports(self) -> None:
        path = self.write("elsewhere.log", (10, "provider bridge dropped 7 event(s)"))
        counts = self.count("rns-statsd", **{"rns-statsd": str(path)})
        self.assertEqual(counts["PROVIDER_DROPPED_24H"], "1")

    def test_missing_log_is_unknown_and_absent_sidecar_is_zero(self) -> None:
        counts = self.count("rns-statsd")
        self.assertEqual(counts["PROVIDER_DROPPED_24H"], "-1")
        self.assertEqual(counts["PROVIDER_DISCONNECTED_24H"], "-1")
        self.assertEqual(counts["IDLE_TIMEOUT_24H"], "0")


class HealthTests(unittest.TestCase):
    def health(self, **overrides: int) -> str:
        snapshot: dict[str, object] = {
            "rns_server_active": 1,
            "child_rnsd_ready": 1,
            "public_listener_present": 1,
            "rpc_listener_present": 1,
            "control_listener_present": 1,
            "provider_bridge_dropped_24h": 0,
            "provider_bridge_disconnected_24h": 0,
            "idle_timeout_events_24h": 0,
            "announce_24h": 1,
        }
        return classify(snapshot | overrides)

    def test_a_recovered_disconnect_does_not_degrade_the_node(self) -> None:
        self.assertEqual(self.health(provider_bridge_disconnected_24h=1), "healthy")
        self.assertEqual(self.health(provider_bridge_dropped_24h=1), "degraded")
        self.assertEqual(
            self.health(idle_timeout_events_24h=1), "healthy_with_blacklist_pressure"
        )


def lxmf_row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "unit_enabled": "enabled",
        "active": 1,
        "ready": 1,
        "oom_kills_24h": 0,
        "ready_timeouts_24h": 0,
        "swap_mb": 50,
        "swap_max_mb": 200,
    }
    row.update(overrides)
    return row


class LxmfCheckTests(unittest.TestCase):
    def test_parses_the_latest_lxmfmem_line(self) -> None:
        parsed = parse_lxmfmem(
            "[2026-12-01T06:21:26Z INFO  lxmf_rs::router] LXMFMEM store=402343 "
            "store_peer_refs=1664817 peers=20 peer_ids=1685387 heap_mb=566.8 "
            "heap_inuse_mb=389.8 heap_free_mb=177.0"
        )
        self.assertEqual(
            parsed,
            {
                "lxmfmem_ts_utc": "2026-12-01 06:21:26 UTC",
                "store_messages": 402343,
                "peers": 20,
                "heap_inuse_mb": 389.8,
            },
        )

    def test_parses_a_line_with_lxmf_servers_stream_prefix(self) -> None:
        parsed = parse_lxmfmem(
            "[stdout] [2026-12-01T06:21:26Z INFO  lxmf_rs::router] LXMFMEM "
            "store=402343 peers=20 heap_inuse_mb=389.8"
        )
        self.assertEqual(parsed["lxmfmem_ts_utc"], "2026-12-01 06:21:26 UTC")
        self.assertEqual(parsed["store_messages"], 402343)

    def test_missing_lxmfmem_line_is_unknown_not_zero(self) -> None:
        parsed = parse_lxmfmem("")
        self.assertIsNone(parsed["lxmfmem_ts_utc"])
        self.assertEqual(parsed["store_messages"], -1)
        self.assertEqual(parsed["peers"], -1)

    def test_systemd_byte_properties(self) -> None:
        self.assertEqual(systemd_mb("629145600"), 600)
        self.assertEqual(systemd_mb("[not set]"), -1)
        self.assertEqual(systemd_mb("infinity"), -1)
        self.assertEqual(systemd_mb(None), -1)

    def test_classifies_operator_states_apart_from_outages(self) -> None:
        self.assertEqual(classify_lxmf(lxmf_row(unit_enabled="not-found", active=0)), "absent")
        self.assertEqual(classify_lxmf(lxmf_row(unit_enabled="disabled", active=0)), "disabled")
        # Enabled but stopped: what a stop of rns-server leaves behind.
        self.assertEqual(classify_lxmf(lxmf_row(active=0)), "down")
        self.assertEqual(classify_lxmf(lxmf_row()), "ok")

    def test_degraded_when_unready_killed_or_at_its_swap_cap(self) -> None:
        self.assertEqual(classify_lxmf(lxmf_row(ready=0)), "degraded")
        self.assertEqual(classify_lxmf(lxmf_row(oom_kills_24h=2)), "degraded")
        self.assertEqual(classify_lxmf(lxmf_row(ready_timeouts_24h=1)), "degraded")
        self.assertEqual(classify_lxmf(lxmf_row(swap_mb=199)), "degraded")
        self.assertEqual(classify_lxmf(lxmf_row(swap_mb=199, swap_max_mb=-1)), "ok")

    def test_schema_adds_lxmf_checks_to_an_existing_database(self) -> None:
        conn = sqlite3.connect(":memory:")
        ensure_schema(conn)
        ensure_schema(conn)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(lxmf_checks)")}
        self.assertIn("lxmf_state", columns)
        self.assertIn("store_messages", columns)


if __name__ == "__main__":
    unittest.main()
