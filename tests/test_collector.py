import os
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "collector"))
sys.path.insert(0, os.path.join(REPO_ROOT, "common"))

import opensnitch_trafficd as daemon  # noqa: E402
from opensnitch_traffic import db  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_parses_trace_blocks(self):
        parser = daemon.NethogsTraceParser()
        self.assertEqual(parser.feed_line("\nRefreshing:\n"), [])
        self.assertIsNone(parser.feed_line("/usr/bin/firefox/123/1000\t1500\t2500\n"))
        self.assertIsNone(parser.feed_line("unknown TCP/0/0\t10\t20\n"))
        self.assertIsNone(parser.feed_line("garbage without tabs\n"))
        samples = parser.feed_line("Refreshing:")
        self.assertEqual(len(samples), 1)
        sample = samples[0]
        self.assertEqual(sample.name, "/usr/bin/firefox")
        self.assertEqual(sample.pid, 123)
        self.assertEqual(sample.uid, 1000)
        self.assertEqual(sample.tx, 1500)
        self.assertEqual(sample.rx, 2500)

    def test_path_with_slashes_and_floats(self):
        sample = daemon.NethogsTraceParser.parse_sample_line(
            "/opt/My App/run/42/1000\t1.5e+06\t2.25e+06"
        )
        self.assertIsNotNone(sample)
        self.assertEqual(sample.name, "/opt/My App/run")
        self.assertEqual(sample.pid, 42)
        self.assertEqual(sample.tx, 1500000)
        self.assertEqual(sample.rx, 2250000)

    def test_skips_unknown_and_invalid(self):
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("unknown UDP/0/0\t1\t2"))
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("/bin/app/notapid/0\t1\t2"))
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("/bin/app/7/0\tx\t2"))

    def test_flush_returns_pending(self):
        parser = daemon.NethogsTraceParser()
        parser.feed_line("Refreshing:")
        parser.feed_line("/bin/app/7/1000\t5\t6")
        samples = parser.flush()
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0].pid, 7)
        self.assertEqual(parser.flush(), [])


class DeltaTrackerTests(unittest.TestCase):
    def setUp(self):
        self.resolver = lambda pid, fallback: "/usr/bin/app" if pid in (10, 11) else "/usr/bin/other"
        self.tracker = daemon.NethogsDeltaTracker(exe_resolver=self.resolver)

    def test_computes_deltas_and_aggregates(self):
        # First snapshot primes the tracker; no events are emitted.
        self.assertEqual(self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        ), [])

        # Second snapshot yields deltas since the first.
        events = self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 150, 300),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/usr/bin/app")
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 100)

        # Third snapshot yields deltas since the second.  pid 11 is unchanged,
        # so only pid 10 contributes to the aggregate.
        events = self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 200, 400),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 100)

    def test_resets_when_totals_decrease(self):
        # A backwards counter means nethogs restarted or the key was reused:
        # the tracker re-seeds and emits nothing (never counts the reset
        # value in full).
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        self.assertEqual(
            self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 10, 20)]),
            [],
        )
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 20, 40)])
        self.assertEqual(events[0].tx, 10)
        self.assertEqual(events[0].rx, 20)

    def test_reappearing_process_is_not_double_counted(self):
        # Process accumulates 100/200 while active...
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 150, 250)])
        # ...then goes idle and nethogs stops listing it...
        self.assertEqual(self.tracker.update([daemon.RawSample("/usr/bin/app", 20, 1000, 1, 1)]), [])
        # ...and comes back with its cumulative history intact: the history
        # must NOT be re-counted, only new bytes since then.
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 200, 300)])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 50)

    def test_reappearing_idle_process_counts_only_new_bytes(self):
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        # Process goes idle for several snapshots.
        for _ in range(3):
            self.tracker.update([daemon.RawSample("/usr/bin/other", 20, 1000, 1, 1)])
        # Process is listed again with the same cumulative value (no new
        # traffic yet): nothing must be emitted.
        self.assertEqual(self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)]), [])
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 110, 210)])
        self.assertEqual(events[0].tx, 10)
        self.assertEqual(events[0].rx, 10)

    def test_auto_backend_requires_nethogs(self):
        with mock.patch.object(daemon.shutil, "which", return_value=None):
            with self.assertRaises(daemon.BackendError):
                daemon.make_backend("auto")

    def test_auto_backend_uses_nethogs_when_available(self):
        with mock.patch.object(daemon.shutil, "which", return_value="/usr/bin/nethogs"):
            backend = daemon.make_backend("auto")
        self.assertIsInstance(backend, daemon.NethogsBackend)

    def test_ignores_pid_zero(self):
        self.assertEqual(
            self.tracker.update([daemon.RawSample("unknown TCP", 0, 0, 10, 10)]), []
        )


class BackendTests(unittest.TestCase):
    def test_nethogs_command_default_and_devices(self):
        self.assertEqual(
            daemon.NethogsBackend(interval=2).command(),
            ["nethogs", "-t", "-v", "2", "-d", "2", "-C"],
        )
        self.assertEqual(
            daemon.NethogsBackend(interval=1, devices=["eth0", "wg0"]).command()[-2:],
            ["eth0", "wg0"],
        )

    def test_missing_nethogs_raises_backend_error(self):
        backend = daemon.NethogsBackend(binary="/nonexistent/nethogs-binary")
        with self.assertRaises(daemon.BackendError):
            next(backend.iter_batches())

    def test_resolve_exe_fallback(self):
        self.assertEqual(daemon.resolve_exe(999999999, "/bin/fallback"), "/bin/fallback")
        self.assertNotEqual(daemon.resolve_exe(os.getpid(), "fallback"), "fallback")


class CollectorTests(unittest.TestCase):
    def test_collector_consumes_fake_backend_into_database(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "usage.sqlite")
        conn = db.connect(db_path)
        self.addCleanup(conn.close)
        store = db.Store(conn)

        class FakeBackend:
            def iter_batches(self, stop_event=None):
                yield daemon.Batch(
                    events=[daemon.Event("/usr/bin/app", "app", 1000, 500, 250)],
                    ts=1000.0,
                    elapsed=1.0,
                )
                yield daemon.Batch(
                    events=[daemon.Event("/usr/bin/app", "app", 1000, 100, 50)],
                    ts=1001.0,
                    elapsed=1.0,
                )

        collector = daemon.Collector(store, FakeBackend())
        collector.run()
        rows = db.query_range_by_app(conn, db.local_day(1000.0), db.local_day(1000.0))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rx_bytes"], 600)
        self.assertEqual(rows[0]["tx_bytes"], 300)
        live = db.query_live(conn, now=1001.0, stale_after=3.0)
        self.assertEqual(live["/usr/bin/app"]["rx_rate"], 100.0)
        self.assertEqual(live["/usr/bin/app"]["tx_rate"], 50.0)


if __name__ == "__main__":
    unittest.main()
