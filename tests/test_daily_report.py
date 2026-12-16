from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import daily_report as report  # noqa: E402
from vps_daily_report import ensure_schema  # noqa: E402

TODAY = "2030-01-02"
YESTERDAY = "2030-01-01"
SMOKE_LOG = """Network impairment per backbone leg: latency 150ms, jitter 75ms, rate 2000kbps
PASS: 4 concurrent 1024-byte resources completed in 3158ms
PASS: something else
==> Smoke test passed
"""
DRIFT = {
    "status": "current",
    "comparison_status": "current",
    "baseline": "a" * 40,
    "commits": [],
    "commits_ahead": 0,
    "active_audit": "audit.md",
    "active_audit_exists": False,
    **{
        key: {
            "tip": "a" * 40,
            "relation": "at_baseline",
            "fresh": True,
            "fetch": {"completed_at_utc": "2030-01-02T07:00:00+00:00"},
        }
        for key in ("github", "rgit")
    },
}


def insert(conn: sqlite3.Connection, table: str, **values: object) -> None:
    """Insert a row, filling every other NOT NULL column with a neutral value."""
    row = {}
    for _, name, kind, required, default, key in conn.execute(f"PRAGMA table_info({table})"):
        if (required or key) and default is None:
            row[name] = "" if kind == "TEXT" else 0
    row.update(values)
    marks = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({marks})", list(row.values()))


def add_snapshot(db: pathlib.Path, host: str, date: str, time: str = "07:00:00", **values) -> None:
    capture = f"{date} {time}.{host} UTC"
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        defaults = {
            "health_state": "healthy",
            "rns_server_version": "rns-server 0.8.1-abc",
            "rns_ctl_version": "rns-ctl 0.12.1-abc",
            "rns_server_active_since_utc": "Sun",
            "announce_24h": 1000,
        }
        insert(
            conn,
            "daily_checks",
            **{**defaults, "capture_ts_utc": capture, "report_date": date, "host": host, **values},
        )
        insert(conn, "lxmf_checks", capture_ts_utc=capture, lxmf_state="disabled", ready=-1)
        for index, kind in enumerate(report.TRAFFIC_TYPES, start=1):
            for direction in ("rx", "tx"):
                insert(
                    conn,
                    "packet_traffic_24h",
                    capture_ts_utc=capture,
                    packet_type=kind,
                    direction=direction,
                    packets=10**index,
                    bytes=10**index,
                    query_ok=1,
                )


class DailyReportTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = pathlib.Path(directory.name)
        self.remote = self.tmp / "remote.db"
        self.config_path = self.tmp / "nodes.toml"
        self.config_path.write_text(
            f"""
data_dir = "{self.tmp / 'data'}"
[shared_db]
ssh = "fake"
path = "{self.remote}"
[[nodes]]
name = "node-a"
backbone_host = "192.0.2.10"
lxmf_state = "disabled"
[[nodes]]
name = "node-b"
backbone_host = "198.51.100.20"
lxmf_state = "disabled"
"""
        )
        # Run "remote" commands locally.
        stubs = self.tmp / "bin"
        stubs.mkdir()
        (stubs / "ssh").write_text('#!/bin/sh\nshift\nexec sh -c "$*"\n')
        (stubs / "scp").write_text('#!/bin/sh\nexec cp "${2#fake:}" "${3#fake:}"\n')
        for stub in stubs.iterdir():
            stub.chmod(0o755)
        patch = mock.patch.dict(os.environ, {"PATH": f"{stubs}:{os.environ['PATH']}"})
        patch.start()
        self.addCleanup(patch.stop)

        self.config = report.load_config(self.config_path)
        self.config["data_dir"].mkdir()
        with contextlib.closing(sqlite3.connect(self.remote)) as conn:
            ensure_schema(conn)
            conn.commit()
        for host in ("node-a", "node-b"):
            add_snapshot(self.remote, host, YESTERDAY)
        self.day = report.Day(self.config, TODAY)

    def complete_day(self) -> None:
        report.pull_database(self.config, self.day)
        for host in ("node-a", "node-b"):
            add_snapshot(self.config["db"], host, TODAY)
        self.day.smoke_log.write_text(SMOKE_LOG)
        self.day.save(smoke={"exit_code": 0, "binary": "rns-server 0.8.1-abc"})
        self.day.drift.write_text(json.dumps(DRIFT))

    def write_notes(self, text: str = "All quiet.") -> None:
        report.render(self.config, self.day)
        body = self.day.report.read_text().replace(report.NOTES_PLACEHOLDER, text)
        self.day.report.write_text(body)

    def publish(self, accept: str | None = None) -> None:
        args = report.parse_args(
            ["--config", str(self.config_path), "publish"]
            + (["--accept-incomplete", accept] if accept else [])
        )
        with contextlib.redirect_stdout(io.StringIO()):
            report.command_publish(self.config, self.day, args)

    def test_example_config_is_valid(self) -> None:
        config = report.load_config(ROOT / "docs" / "daily-report.example.toml")
        self.assertEqual([n["name"] for n in config["smoke_nodes"]], ["node-a", "node-b"])
        self.assertEqual(config["data_dir"], ROOT / "data")

    def test_pull_records_the_database_before_collection(self) -> None:
        self.complete_day()
        before = self.day.state["before"]
        self.assertEqual((before["rows"], before["last_date"]), (2, YESTERDAY))
        self.assertEqual(before["shared_sha256"], report.sha256(self.remote))

    def test_pull_keeps_unpublished_local_snapshots(self) -> None:
        self.complete_day()
        with self.assertRaisesRegex(report.ReportError, "snapshots the shared database lacks"):
            report.pull_database(self.config, self.day)
        self.assertEqual(len(report.node_rows(self.config, TODAY)["node-a"]), 1)

    def test_totals_are_summed_and_a_quiet_day_has_no_flags(self) -> None:
        self.complete_day()
        self.assertEqual(report.render(self.config, self.day), [])
        text = self.day.report.read_text()
        self.assertIn("| Packets RX, 24h | 11,110 | = | 11,110 | = |", text)
        self.assertIn("| 1,024 | 4 | 3,158 |", text)
        self.assertIn("2 snapshots, latest 2030-01-01", text)
        self.assertIn("PASS, 2 checks passed", text)

    def test_flags_unknown_values_restarts_and_changes(self) -> None:
        self.complete_day()
        with contextlib.closing(sqlite3.connect(self.config["db"])) as conn, conn:
            conn.execute(
                "UPDATE daily_checks SET announce_1h = -1, swap_used_mb = 300, "
                "rns_server_active_since_utc = 'Mon' WHERE host = 'node-b' AND report_date = ?",
                (TODAY,),
            )
            conn.execute(
                "UPDATE packet_traffic_24h SET query_ok = 0, packets = -1 "
                "WHERE direction = 'tx' AND capture_ts_utc LIKE ?",
                (f"{TODAY}%node-b%",),
            )
        found = "\n".join(report.render(self.config, self.day))
        self.assertIn("node-b: announce_1h is unknown", found)
        self.assertIn("node-b: tx packet traffic is unknown", found)
        self.assertIn("node-b: rns-server restarted", found)
        self.assertIn("swap used (MB) went from 0 to 300", found)
        self.assertNotIn("node-a", found)
        self.assertIn("| 11,110 | = | unknown | – |", self.day.report.read_text())

    def test_render_keeps_notes_and_refuses_foreign_reports(self) -> None:
        self.complete_day()
        self.write_notes("Swap is fine.")
        report.render(self.config, self.day)
        self.assertIn("Swap is fine.", self.day.report.read_text())
        self.day.report.write_text("hand-written")
        with self.assertRaisesRegex(report.ReportError, "not written by this tool"):
            report.render(self.config, self.day)

    def test_publish_uploads_and_records_the_checksum(self) -> None:
        self.complete_day()
        self.write_notes()
        self.publish()
        digest = report.sha256(self.config["db"])
        self.assertEqual(report.sha256(self.remote), digest)
        self.assertIn(digest, self.day.report.read_text())
        with self.assertRaisesRegex(report.ReportError, "already published"):
            self.publish()

    def test_publish_needs_notes_and_a_passing_smoke_test(self) -> None:
        self.complete_day()
        report.render(self.config, self.day)
        with self.assertRaisesRegex(report.ReportError, "Notes section"):
            self.publish()
        self.write_notes()
        self.day.save(smoke={"exit_code": 1, "binary": ""})
        with self.assertRaisesRegex(report.ReportError, "smoke test has not passed"):
            self.publish("accepting queries does not accept this")

    def test_publish_refuses_when_the_shared_copy_changed(self) -> None:
        self.complete_day()
        self.write_notes()
        add_snapshot(self.remote, "node-a", TODAY, "06:00:00")
        before = report.sha256(self.remote)
        with self.assertRaisesRegex(report.ReportError, "changed since it was pulled"):
            self.publish()
        # The same check guards the swap itself.
        with self.assertRaises(report.ReportError):
            report.upload(
                self.config["db"],
                self.config["shared_db"],
                report.sha256(self.config["db"]),
                "0" * 64,
            )
        self.assertEqual(report.sha256(self.remote), before)

    def test_duplicates_block_publishing_until_accepted(self) -> None:
        self.complete_day()
        add_snapshot(self.config["db"], "node-a", TODAY, "08:00:00")
        self.write_notes()
        with self.assertRaisesRegex(report.ReportError, "2 snapshots for the same date"):
            self.publish()
        self.publish("second run after a reboot")
        self.assertIn("second run after a reboot", self.day.report.read_text())

    def test_run_resumes_without_repeating_finished_steps(self) -> None:
        self.complete_day()
        with (
            mock.patch.object(report.subprocess, "run") as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(report.collect(self.config, self.day), [])
            self.assertEqual(report.smoke(self.config, self.day), [])
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
