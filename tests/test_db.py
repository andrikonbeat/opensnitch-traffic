import os
import sys
import tempfile
import unittest
from collections import namedtuple
from datetime import datetime

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "common"))

from opensnitch_traffic import db  # noqa: E402

Event = namedtuple("Event", "exe comm uid rx tx")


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
        self.assertEqual(db.human_bytes(1024 * 1024 * 3), "3.00 MiB")
        self.assertEqual(db.format_rate(1536), "1.50 KiB/s".replace("1.50", "1.5"))

    def test_readonly_connection_reads_but_cannot_write(self):
        ts = ts_for(2026, 12, 20, 10, 0, 0)
        self.store.record_events([Event("/usr/bin/app", "app", 1000, 10, 20)], ts)
        ro = db.connect_readonly(self.db_path)
        try:
            totals = db.query_range_totals(ro, "2026-12-20", "2026-12-20")
            self.assertEqual(totals["total_bytes"], 30)
            with self.assertRaises(Exception):
                ro.execute("INSERT INTO usage_daily VALUES ('x','y','z',0,1,1)")
        finally:
            ro.close()


if __name__ == "__main__":
    unittest.main()
