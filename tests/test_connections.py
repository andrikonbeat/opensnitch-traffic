"""Unit tests for the connection-log data layer (no GUI, no daemon)."""

import os
import sqlite3
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_DIR = os.path.join(ROOT, "plugin", "traffic")
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

import traffic_connections as tc  # noqa: E402


SCHEMA = """
CREATE TABLE connections (
    time text, node text, action text, protocol text,
    src_ip text, src_port text, dst_ip text, dst_host text, dst_port text,
    uid text, pid text, process text, process_args text, process_cwd text,
    rule text
)
"""


def sqlite_runner(conn):
    """Build a runner(sql, params) -> list[dict] over a sqlite3 connection."""
    def run(sql, params=()):
        cur = conn.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    return run


def make_db(rows):
    conn = sqlite3.connect(":memory:")
    conn.execute(SCHEMA)
    for row in rows:
        conn.execute(
            "INSERT INTO connections (time, node, action, protocol, src_ip,"
            " src_port, dst_ip, dst_host, dst_port, uid, pid, process,"
            " process_args, process_cwd, rule) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            row,
        )
    conn.commit()
    return conn


def _row(time, action, process, dst_host="", dst_ip="1.2.3.4", dst_port="443",
         protocol="tcp", rule="", uid="1000", pid="42"):
    return (time, "unix:/tmp/osui.sock", action, protocol, "127.0.0.1", "50000",
            dst_ip, dst_host, dst_port, uid, pid, process, "", "", rule)


class NormalizeTests(unittest.TestCase):
    def test_normalize_marks_allowed(self):
        row = {
            "time": "2026-12-28 10:00:00", "action": "allow", "protocol": "tcp",
            "src_ip": "127.0.0.1", "src_port": "50000", "dst_ip": "1.2.3.4",
            "dst_host": "example.com", "dst_port": "443", "uid": "1000",
            "pid": "42", "process": "/usr/bin/curl", "rule": "060-ui-allow-curl",
        }
        conn = tc.normalize_connection(row)
        self.assertTrue(conn["allowed"])
        self.assertEqual(conn["destination"], "example.com")
        self.assertEqual(conn["process"], "/usr/bin/curl")

    def test_normalize_deny_and_destination_fallback(self):
        row = {
            "time": "2026-12-28 10:00:00", "action": "deny", "protocol": "udp",
            "src_ip": "", "src_port": "", "dst_ip": "9.9.9.9", "dst_host": "",
            "dst_port": "53", "uid": "0", "pid": "1", "process": "/usr/bin/x",
            "rule": "900-deny-all",
        }
        conn = tc.normalize_connection(row)
        self.assertFalse(conn["allowed"])
        # No host -> fall back to IP.
        self.assertEqual(conn["destination"], "9.9.9.9")

    def test_normalize_handles_none(self):
        conn = tc.normalize_connection({"process": None, "dst_host": None,
                                        "dst_ip": None, "action": None})
        self.assertEqual(conn["process"], "")
        self.assertEqual(conn["destination"], "?")
        self.assertFalse(conn["allowed"])


class GroupByAppTests(unittest.TestCase):
    def test_groups_and_orders_by_recent(self):
        conns = [
            tc.normalize_connection({"time": "2026-12-28 10:05:00",
                                     "action": "allow", "process": "/usr/bin/git",
                                     "dst_host": "github.com", "dst_ip": "",
                                     "dst_port": "443", "protocol": "tcp"}),
            tc.normalize_connection({"time": "2026-12-28 10:01:00",
                                     "action": "deny", "process": "/usr/bin/curl",
                                     "dst_host": "", "dst_ip": "1.1.1.1",
                                     "dst_port": "80", "protocol": "tcp"}),
            tc.normalize_connection({"time": "2026-12-28 10:03:00",
                                     "action": "allow", "process": "/usr/bin/git",
                                     "dst_host": "example.com", "dst_ip": "",
                                     "dst_port": "443", "protocol": "tcp"}),
        ]
        groups = tc.group_by_app(conns)
        # git (newest 10:05) first, then curl (10:01).
        self.assertEqual([g["process"] for g in groups],
                         ["/usr/bin/git", "/usr/bin/curl"])
        git = groups[0]
        self.assertEqual(git["count"], 2)
        self.assertEqual(git["last_time"], "2026-12-28 10:05:00")
        self.assertTrue(git["last_allowed"])
        self.assertEqual(git["last_destination"], "github.com")

    def test_unknown_process_groups_under_placeholder(self):
        conns = [tc.normalize_connection({"time": "t", "action": "deny",
                                          "process": "", "dst_host": "",
                                          "dst_ip": "x", "dst_port": "",
                                          "protocol": ""})]
        groups = tc.group_by_app(conns)
        self.assertEqual(groups[0]["process"], "(unknown)")


class ConnectionStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = make_db([
            _row("2026-12-28 10:00:00", "allow", "/usr/bin/git",
                 dst_host="github.com", rule="060-ui-allow-git"),
            _row("2026-12-28 10:02:00", "deny", "/usr/bin/curl",
                 dst_host="evil.com", rule="900-deny-all"),
            _row("2026-12-28 10:03:00", "allow", "/usr/bin/git",
                 dst_host="github.com"),
        ])

    def tearDown(self):
        self.conn.close()

    def test_recent_returns_newest_first(self):
        store = tc.ConnectionStore(sqlite_runner(self.conn))
        rows = store.recent(limit=10)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["time"], "2026-12-28 10:03:00")
        self.assertEqual(rows[-1]["time"], "2026-12-28 10:00:00")

    def test_recent_respects_limit(self):
        store = tc.ConnectionStore(sqlite_runner(self.conn))
        self.assertEqual(len(store.recent(limit=2)), 2)

    def test_by_app_groups(self):
        store = tc.ConnectionStore(sqlite_runner(self.conn))
        groups = store.by_app()
        self.assertEqual([g["process"] for g in groups],
                         ["/usr/bin/git", "/usr/bin/curl"])
        self.assertEqual(groups[0]["count"], 2)

    def test_runner_failure_is_isolated(self):
        def bad_runner(sql, params=()):
            raise RuntimeError("db closed")
        store = tc.ConnectionStore(bad_runner)
        self.assertEqual(store.recent(), [])
        self.assertEqual(store.by_app(), [])

    def test_empty_db(self):
        conn = make_db([])
        try:
            store = tc.ConnectionStore(sqlite_runner(conn))
            self.assertEqual(store.recent(), [])
            self.assertEqual(store.by_app(), [])
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()