import os
import sqlite3
import sys
import tempfile
import unittest
from collections import namedtuple
from datetime import datetime

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_COMMON = os.path.join(REPO_ROOT, "common")
sys.path.insert(0, _COMMON)
# Keep tests on the working-tree code even if the collector bootstrap runs.
os.environ.setdefault("OPENSNITCH_TRAFFIC_LIB", _COMMON)

from opensnitch_traffic import db  # noqa: E402

Event = namedtuple("Event", "exe comm uid rx tx")
# Events carrying the owning-application attribution (process-tree grouping).
EventApp = namedtuple("EventApp", "exe comm uid rx tx app")


def ts_for(year, month, day, hour=12, minute=0, second=0):
    return datetime(year, month, day, hour, minute, second).timestamp()


class DbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "usage.sqlite")
        self.conn = db.connect(self.db_path)
        self.store = db.Store(self.conn, retention_days=30)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_record_and_range_queries(self):
        ts = ts_for(2026, 12, 20, 10, 0, 5)
        events = [
            Event("/usr/bin/firefox", "firefox", 1000, 1500, 500),
            Event("/usr/bin/firefox", "firefox", 1000, 500, 100),
            Event("/usr/bin/curl", "curl", 1000, 0, 0),
            Event("/usr/bin/curl", "curl", 1000, 200, 300),
        ]
        written = self.store.record_events(events, ts, interval_seconds=1.0)
        self.assertEqual(written, 3)

        rows = db.query_range_by_app(self.conn, "2026-12-20", "2026-12-20")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["exe"], "/usr/bin/firefox")
        self.assertEqual(rows[0]["rx_bytes"], 2000)
        self.assertEqual(rows[0]["tx_bytes"], 600)
        self.assertEqual(rows[0]["total_bytes"], 2600)
        self.assertEqual(rows[1]["exe"], "/usr/bin/curl")
        self.assertEqual(rows[1]["total_bytes"], 500)

        totals = db.query_range_totals(self.conn, "2026-12-20", "2026-12-20")
        self.assertEqual(totals, {"rx_bytes": 2200, "tx_bytes": 900, "total_bytes": 3100})

        daily = db.query_app_daily(self.conn, "/usr/bin/firefox", "2026-12-01", "2026-12-31")
        self.assertEqual(len(daily), 1)
        self.assertEqual(daily[0]["day"], "2026-12-20")
        self.assertEqual(daily[0]["total_bytes"], 2600)

        # A different day outside the range returns nothing.
        self.assertEqual(db.query_range_by_app(self.conn, "2026-12-21", "2026-12-21"), [])

    def test_minute_bucket_accumulates_and_splits_days(self):
        ts1 = ts_for(2026, 12, 20, 23, 59, 10)
        ts2 = ts_for(2026, 12, 21, 0, 0, 30)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 100, 10)], ts1)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 200, 20)], ts2)

        rows = db.query_range_by_app(self.conn, "2026-12-20", "2026-12-21")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rx_bytes"], 300)
        self.assertEqual(rows[0]["tx_bytes"], 30)

        day20 = db.query_range_totals(self.conn, "2026-12-20", "2026-12-20")
        day21 = db.query_range_totals(self.conn, "2026-12-21", "2026-12-21")
        self.assertEqual(day20["total_bytes"], 110)
        self.assertEqual(day21["total_bytes"], 220)

        minutes = self.conn.execute(
            "SELECT COUNT(*) AS n FROM usage_minute"
        ).fetchone()["n"]
        self.assertEqual(minutes, 2)

    def test_live_rates_and_staleness(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        self.store.record_events(
            [Event("/usr/bin/app", "app", 1000, 2048, 1024)], ts, interval_seconds=2.0
        )
        live = db.query_live(self.conn, now=ts + 1, stale_after=3.0)
        self.assertEqual(live["/usr/bin/app"]["rx_rate"], 1024.0)
        self.assertEqual(live["/usr/bin/app"]["tx_rate"], 512.0)

        # After the sample goes stale, rates disappear.
        self.assertEqual(db.query_live(self.conn, now=ts + 10, stale_after=3.0), {})
        totals = db.query_live_totals(self.conn, now=ts + 1, stale_after=3.0)
        self.assertEqual(totals["total_rate"], 1536.0)

        # A newer sample from another app zeroes the old app rate.
        self.store.record_events(
            [Event("/usr/bin/other", "other", 1000, 500, 500)], ts + 5
        )
        live = db.query_live(self.conn, now=ts + 5, stale_after=3.0)
        self.assertNotIn("/usr/bin/app", live)
        self.assertEqual(live["/usr/bin/other"]["rx_rate"], 500.0)

    def test_prune_keeps_daily_history(self):
        old_ts = ts_for(2026, 1, 1, 10, 0, 0)
        new_ts = ts_for(2026, 12, 20, 10, 0, 0)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 40, 20)], old_ts)
        # Trigger a prune pass with a timestamp far in the future.
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 1, 1)], new_ts)
        old_minutes = self.conn.execute(
            "SELECT COUNT(*) AS n FROM usage_minute WHERE bucket < ?",
            (db.minute_bucket(new_ts) - 30 * 86400,),
        ).fetchone()["n"]
        self.assertEqual(old_minutes, 0)
        old_daily = db.query_range_totals(self.conn, "2026-01-01", "2026-01-01")
        self.assertEqual(old_daily["total_bytes"], 60)

    def test_month_bounds(self):
        self.assertEqual(db.month_bounds_for_day("2026-12-21"), ("2026-12-01", "2026-12-31"))
        self.assertEqual(db.month_bounds_for_day("2024-02-10"), ("2024-02-01", "2024-02-29"))
        self.assertEqual(db.month_bounds_for_day("2026-01-05"), ("2026-01-01", "2026-01-31"))

    def test_empty_range_returns_zero(self):
        self.assertEqual(
            db.query_range_totals(self.conn, "2026-12-20", "2026-12-20"),
            {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0},
        )

    def test_formatting(self):
        self.assertEqual(db.human_bytes(0), "0 B")
        self.assertEqual(db.human_bytes(1023), "1023 B")
        self.assertEqual(db.human_bytes(1024), "1.00 KiB")
        self.assertEqual(db.human_bytes(1024 * 1024 - 1), "1.00 MiB")
        self.assertEqual(db.human_bytes(1024 * 1024 * 3), "3.00 MiB")
        self.assertEqual(db.human_bytes(1024 * 1024 * 1024 - 1), "1.00 GiB")
        self.assertEqual(db.format_rate(1536), "1.50 KiB/s".replace("1.50", "1.5"))

    def test_readonly_connection_reads_but_cannot_write(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 10, 20)], ts)
        ro = db.connect_readonly(self.db_path)
        try:
            totals = db.query_range_totals(ro, "2026-12-20", "2026-12-20")
            self.assertEqual(totals["total_bytes"], 30)
            with self.assertRaises(Exception):
                ro.execute(
                    "INSERT INTO usage_daily VALUES ('x','y','z','',0,1,1)"
                )
        finally:
            ro.close()

    def test_app_column_groups_subprocesses_under_app(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        events = [
            EventApp("/usr/bin/git", "git", 1000, 100, 50, "/usr/bin/git"),
            EventApp(
                "/usr/lib/git-core/git-remote-http", "git-remote-http",
                1000, 200, 50, "/usr/bin/git",
            ),
        ]
        self.store.record_events(events, ts, interval_seconds=1.0)

        # One app-level row: git owns both subprocess rows.
        rows = db.query_range_by_app(self.conn, "2026-12-20", "2026-12-20")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["exe"], "/usr/bin/git")
        self.assertEqual(rows[0]["app"], "/usr/bin/git")
        self.assertEqual(rows[0]["total_bytes"], 400)  # 150 + 250

        # Two per-subprocess rows under the same app.
        procs = db.query_app_processes(self.conn, "/usr/bin/git", "2026-12-20", "2026-12-20")
        self.assertEqual(len(procs), 2)
        by_exe = {p["exe"]: p for p in procs}
        self.assertEqual(by_exe["/usr/bin/git"]["total_bytes"], 150)
        self.assertEqual(by_exe["/usr/lib/git-core/git-remote-http"]["total_bytes"], 250)

    def test_app_defaults_to_exe_without_grouping(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 10, 20)], ts)
        rows = db.query_range_by_app(self.conn, "2026-12-20", "2026-12-20")
        self.assertEqual(rows[0]["app"], "/usr/bin/app")
        procs = db.query_app_processes(self.conn, "/usr/bin/app", "2026-12-20", "2026-12-20")
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["exe"], "/usr/bin/app")

    def test_app_row_label_uses_owning_app_not_subprocess_comm(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        events = [
            EventApp("/usr/bin/git", "git", 1000, 100, 50, "/usr/bin/git"),
            EventApp(
                "/usr/lib/git-core/git-remote-https", "git-remote-https",
                1000, 200, 50, "/usr/bin/git",
            ),
            EventApp(
                "/usr/bin/openvpn", "openvpn", 0, 10, 10,
                "/usr/lib/nm-openvpn-service",
            ),
            EventApp("curl", "sqcli", 1000, 1, 1, "unknown"),
        ]
        self.store.record_events(events, ts, interval_seconds=1.0)
        rows = db.query_range_by_app(self.conn, "2026-12-20", "2026-12-20")
        labels = {row["app"]: row["comm"] for row in rows}
        self.assertEqual(labels["/usr/bin/git"], "git")
        self.assertEqual(labels["/usr/lib/nm-openvpn-service"], "nm-openvpn-service")
        self.assertEqual(labels["unknown"], "unknown")

    def test_query_all_app_processes_one_query_for_the_tree(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        events = [
            EventApp("/usr/bin/git", "git", 1000, 100, 50, "/usr/bin/git"),
            EventApp(
                "/usr/lib/git-core/git-remote-http", "git-remote-http",
                1000, 200, 50, "/usr/bin/git",
            ),
            EventApp("/usr/bin/curl", "curl", 1000, 10, 5, "/usr/bin/curl"),
        ]
        self.store.record_events(events, ts, interval_seconds=1.0)
        rows = db.query_all_app_processes(self.conn, "2026-12-20", "2026-12-20")
        self.assertEqual(len(rows), 3)
        by_app = {}
        for row in rows:
            by_app.setdefault(row["app"], []).append(row["exe"])
        self.assertEqual(sorted(by_app["/usr/bin/git"]), sorted([
            "/usr/bin/git", "/usr/lib/git-core/git-remote-http",
        ]))
        self.assertEqual(by_app["/usr/bin/curl"], ["/usr/bin/curl"])

    def test_live_processes_per_subprocess(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        events = [
            EventApp("/usr/bin/git", "git", 1000, 2048, 1024, "/usr/bin/git"),
            EventApp(
                "/usr/lib/git-core/git-remote-http", "git-remote-http",
                1000, 1024, 0, "/usr/bin/git",
            ),
        ]
        self.store.record_events(events, ts, interval_seconds=1.0)
        # App-level live rates sum both subprocesses.
        live = db.query_live(self.conn, now=ts + 1, stale_after=3.0)
        self.assertEqual(live["/usr/bin/git"]["rx_rate"], 3072.0)
        # Per-subprocess live rows stay separate.
        procs = db.query_live_processes(self.conn, "/usr/bin/git", now=ts + 1)
        self.assertEqual(len(procs), 2)

    def test_migration_adds_app_column_to_legacy_db(self):
        # Simulate a database created before the app column existed.
        tmp = tempfile.TemporaryDirectory()
        legacy_path = os.path.join(tmp.name, "legacy.sqlite")
        try:
            legacy = sqlite3.connect(legacy_path)
            legacy.executescript(
                """
                CREATE TABLE usage_daily (
                    day TEXT NOT NULL,
                    exe TEXT NOT NULL,
                    comm TEXT NOT NULL DEFAULT '',
                    uid INTEGER NOT NULL DEFAULT -1,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, exe, comm, uid)
                ) WITHOUT ROWID;
                CREATE TABLE usage_live (
                    exe TEXT NOT NULL,
                    comm TEXT NOT NULL DEFAULT '',
                    uid INTEGER NOT NULL DEFAULT -1,
                    rx_rate REAL NOT NULL DEFAULT 0,
                    tx_rate REAL NOT NULL DEFAULT 0,
                    updated INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (exe, comm, uid)
                ) WITHOUT ROWID;
                INSERT INTO usage_daily VALUES ('2026-12-20', '/usr/bin/old', 'old', 1000, 100, 50);
                """
            )
            legacy.commit()
            legacy.close()

            # Opening it for writing runs the migration.
            conn = db.connect(legacy_path)
            try:
                columns = {
                    row[1] for row in conn.execute("PRAGMA table_info(usage_daily)")
                }
                self.assertIn("app", columns)
                # Legacy rows are treated as top-level (app == exe).
                rows = db.query_range_by_app(conn, "2026-12-20", "2026-12-20")
                self.assertEqual(rows[0]["exe"], "/usr/bin/old")
                self.assertEqual(rows[0]["app"], "/usr/bin/old")
                self.assertEqual(rows[0]["total_bytes"], 150)
            finally:
                conn.close()
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
