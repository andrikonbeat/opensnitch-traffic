"""SQLite storage and query helpers for per-application traffic accounting.

The collector (root) writes minute buckets, daily aggregates and a small live
table.  The OpenSnitch UI plugin opens the same database read-only.
"""

import os
import sqlite3
from datetime import datetime, timedelta

DEFAULT_DB_PATH = "/var/lib/opensnitch-traffic/usage.sqlite"
RETENTION_DAYS_DEFAULT = 35

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage_minute (
    bucket INTEGER NOT NULL,
    exe TEXT NOT NULL,
    comm TEXT NOT NULL DEFAULT '',
    uid INTEGER NOT NULL DEFAULT -1,
    app TEXT NOT NULL DEFAULT '',
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, exe, comm, uid)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS usage_daily (
    day TEXT NOT NULL,
    exe TEXT NOT NULL,
    comm TEXT NOT NULL DEFAULT '',
    uid INTEGER NOT NULL DEFAULT -1,
    app TEXT NOT NULL DEFAULT '',
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, exe, comm, uid)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_usage_daily_day ON usage_daily(day);
CREATE INDEX IF NOT EXISTS idx_usage_minute_bucket ON usage_minute(bucket);

CREATE TABLE IF NOT EXISTS usage_live (
    exe TEXT NOT NULL,
    comm TEXT NOT NULL DEFAULT '',
    uid INTEGER NOT NULL DEFAULT -1,
    app TEXT NOT NULL DEFAULT '',
    rx_rate REAL NOT NULL DEFAULT 0,
    tx_rate REAL NOT NULL DEFAULT 0,
    updated INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (exe, comm, uid)
) WITHOUT ROWID;
"""

# Tables that carry the per-process ``app`` attribution column.  Used by the
# lightweight ALTER migration for databases created before the column existed.
_APP_COLUMN_TABLES = ("usage_minute", "usage_daily", "usage_live")


def local_day(ts):
    """Return local calendar day (YYYY-MM-DD) for a UNIX timestamp."""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def minute_bucket(ts):
    """Return UNIX timestamp aligned down to the minute."""
    return int(ts // 60 * 60)


def month_bounds_for_day(day):
    """Return (first_day, last_day) for the month containing ``day``."""
    first = datetime.strptime(day, "%Y-%m-%d").replace(day=1)
    if first.month == 12:
        nxt = first.replace(year=first.year + 1, month=1)
    else:
        nxt = first.replace(month=first.month + 1)
    last = nxt - timedelta(days=1)
    return first.strftime("%Y-%m-%d"), last.strftime("%Y-%m-%d")


def ensure_data_dir(db_path):
    """Create the data directory with world-readable traversal permissions."""
    directory = os.path.dirname(os.path.abspath(db_path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, mode=0o755, exist_ok=True)
        try:
            os.chmod(directory, 0o755)
        except OSError:
            pass
    return directory


def _open(db_path, readonly=False):
    if readonly:
        uri = "file:{0}?mode=ro".format(db_path)
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    else:
        conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 2000")
    return conn


def connect(db_path=DEFAULT_DB_PATH):
    """Open (and initialize) the collector database for writing."""
    ensure_data_dir(db_path)
    conn = _open(db_path, readonly=False)
    init_db(conn)
    try:
        os.chmod(db_path, 0o644)
    except OSError:
        pass
    return conn


def connect_readonly(db_path=DEFAULT_DB_PATH):
    """Open an existing database read-only (used by the UI plugin)."""
    return _open(db_path, readonly=True)


def _migrate_app_column(conn):
    """Add the ``app`` column to databases created before it existed.

    ``app`` holds the executable of the top-level application that owns each
    process row, so the UI can roll subprocesses up under their application
    while still showing per-subprocess usage.  Older rows keep ``''`` and are
    treated as top-level (app == exe) by the queries.
    """
    for table in _APP_COLUMN_TABLES:
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info({0})".format(table))
        }
        if columns and "app" not in columns:
            conn.execute(
                "ALTER TABLE {0} ADD COLUMN app TEXT NOT NULL DEFAULT ''".format(table)
            )


def init_db(conn):
    conn.executescript(SCHEMA)
    _migrate_app_column(conn)
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.commit()


def _upsert_event(conn, bucket, day, exe, comm, uid, app, rx, tx, rx_rate, tx_rate, ts):
    conn.execute(
        """
        INSERT INTO usage_minute (bucket, exe, comm, uid, app, rx_bytes, tx_bytes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(bucket, exe, comm, uid) DO UPDATE SET
            rx_bytes = rx_bytes + excluded.rx_bytes,
            tx_bytes = tx_bytes + excluded.tx_bytes
        """,
        (bucket, exe, comm, uid, app, rx, tx),
    )
    conn.execute(
        """
        INSERT INTO usage_daily (day, exe, comm, uid, app, rx_bytes, tx_bytes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(day, exe, comm, uid) DO UPDATE SET
            rx_bytes = rx_bytes + excluded.rx_bytes,
            tx_bytes = tx_bytes + excluded.tx_bytes
        """,
        (day, exe, comm, uid, app, rx, tx),
    )
    conn.execute(
        """
        INSERT INTO usage_live (exe, comm, uid, app, rx_rate, tx_rate, updated)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(exe, comm, uid) DO UPDATE SET
            rx_rate = excluded.rx_rate,
            tx_rate = excluded.tx_rate,
            updated = excluded.updated
        """,
        (exe, comm, uid, app, rx_rate, tx_rate, ts),
    )


class Store:
    """Write-side helper used by the collector process."""

    def __init__(self, conn, retention_days=RETENTION_DAYS_DEFAULT):
        self.conn = conn
        self.retention_days = retention_days
        self._last_prune = 0

    def record_events(self, events, ts, interval_seconds=1.0, prune=True):
        """Persist per-process deltas observed during the last interval.

        Each event must provide ``exe``, ``comm``, ``uid``, ``rx`` and ``tx``;
        ``app`` (optional) names the top-level application that owns the
        process and defaults to ``exe`` when absent.  The live rate is stored
        in bytes per second.
        """
        interval = max(float(interval_seconds), 0.001)
        bucket = minute_bucket(ts)
        day = local_day(ts)
        written = 0
        with self.conn:
            for ev in events:
                rx = int(getattr(ev, "rx", 0) or 0)
                tx = int(getattr(ev, "tx", 0) or 0)
                if rx <= 0 and tx <= 0:
                    continue
                exe = getattr(ev, "exe", "") or getattr(ev, "comm", "") or "unknown"
                comm = getattr(ev, "comm", "") or os.path.basename(exe)
                uid = int(getattr(ev, "uid", -1))
                app = getattr(ev, "app", "") or exe
                _upsert_event(
                    self.conn,
                    bucket,
                    day,
                    exe,
                    comm,
                    uid,
                    app,
                    max(rx, 0),
                    max(tx, 0),
                    max(rx, 0) / interval,
                    max(tx, 0) / interval,
                    int(ts),
                )
                written += 1

            # Zero out stale live rates so the UI does not keep showing a
            # rate for an application that stopped transferring data.
            stale_before = int(ts) - max(int(interval * 2), 3)
            self.conn.execute(
                "UPDATE usage_live SET rx_rate = 0, tx_rate = 0 WHERE updated < ?",
                (stale_before,),
            )
            self.conn.execute(
                "DELETE FROM usage_live WHERE updated < ?", (int(ts) - 3600,)
            )

            if prune and (self._last_prune == 0 or int(ts) - self._last_prune >= 3600):
                self._last_prune = int(ts)
                cutoff = int(ts) - int(self.retention_days) * 86400
                self.conn.execute(
                    "DELETE FROM usage_minute WHERE bucket < ?", (cutoff,)
                )
        return written


def query_range_by_app(conn, start_day, end_day):
    """Aggregate usage per application between two local days, inclusive.

    Rows are grouped by the owning application (``app`` column).  Legacy rows
    without an ``app`` value are treated as top-level (their own ``exe``).
    Each result keeps the ``exe`` field pointing at the application root so
    existing consumers (rules, labels) keep working unchanged.
    """
    rows = conn.execute(
        """
        SELECT COALESCE(NULLIF(app, ''), exe) AS app,
               MAX(comm) AS comm,
               MAX(uid) AS uid,
               SUM(rx_bytes) AS rx_bytes,
               SUM(tx_bytes) AS tx_bytes,
               SUM(rx_bytes + tx_bytes) AS total_bytes
        FROM usage_daily
        WHERE day >= ? AND day <= ?
        GROUP BY COALESCE(NULLIF(app, ''), exe)
        ORDER BY total_bytes DESC, COALESCE(NULLIF(app, ''), exe) ASC
        """,
        (start_day, end_day),
    ).fetchall()
    return [
        {
            "exe": r["app"],
            "app": r["app"],
            # Name the app row after the owning application executable, not
            # whichever subprocess comm happens to sort last in the group.
            "comm": os.path.basename(r["app"] or "") or r["comm"] or "",
            "uid": r["uid"] if r["uid"] is not None else -1,
            "rx_bytes": int(r["rx_bytes"] or 0),
            "tx_bytes": int(r["tx_bytes"] or 0),
            "total_bytes": int(r["total_bytes"] or 0),
        }
        for r in rows
    ]


def query_app_processes(conn, app, start_day, end_day):
    """Return per-subprocess rows owned by ``app`` between two days.

    Each row is one distinct process executable (``exe``/``comm``/``uid``)
    that ran under the application root ``app``.  The application's own rows
    (``exe == app``) are included so the tree shows the root process too.
    """
    rows = conn.execute(
        """
        SELECT exe,
               MAX(comm) AS comm,
               MAX(uid) AS uid,
               SUM(rx_bytes) AS rx_bytes,
               SUM(tx_bytes) AS tx_bytes,
               SUM(rx_bytes + tx_bytes) AS total_bytes
        FROM usage_daily
        WHERE day >= ? AND day <= ?
          AND COALESCE(NULLIF(app, ''), exe) = ?
        GROUP BY exe, comm, uid
        ORDER BY total_bytes DESC, exe ASC
        """,
        (start_day, end_day, app),
    ).fetchall()
    return [
        {
            "exe": r["exe"],
            "comm": r["comm"] or os.path.basename(r["exe"] or ""),
            "uid": r["uid"] if r["uid"] is not None else -1,
            "rx_bytes": int(r["rx_bytes"] or 0),
            "tx_bytes": int(r["tx_bytes"] or 0),
            "total_bytes": int(r["total_bytes"] or 0),
        }
        for r in rows
    ]


def query_all_app_processes(conn, start_day, end_day):
    """Return every per-subprocess row between two days, with its app.

    One query for the whole tree: each row carries the owning application
    (``app``) so the UI can group subprocesses under their application
    without one query per app.
    """
    rows = conn.execute(
        """
        SELECT COALESCE(NULLIF(app, ''), exe) AS app,
               exe,
               MAX(comm) AS comm,
               MAX(uid) AS uid,
               SUM(rx_bytes) AS rx_bytes,
               SUM(tx_bytes) AS tx_bytes,
               SUM(rx_bytes + tx_bytes) AS total_bytes
        FROM usage_daily
        WHERE day >= ? AND day <= ?
        GROUP BY COALESCE(NULLIF(app, ''), exe), exe, comm, uid
        ORDER BY app ASC, total_bytes DESC, exe ASC
        """,
        (start_day, end_day),
    ).fetchall()
    return [
        {
            "app": r["app"],
            "exe": r["exe"],
            "comm": r["comm"] or os.path.basename(r["exe"] or ""),
            "uid": r["uid"] if r["uid"] is not None else -1,
            "rx_bytes": int(r["rx_bytes"] or 0),
            "tx_bytes": int(r["tx_bytes"] or 0),
            "total_bytes": int(r["total_bytes"] or 0),
        }
        for r in rows
    ]


def query_range_totals(conn, start_day, end_day):
    """Return total download/upload for an inclusive day range."""
    row = conn.execute(
        """
        SELECT COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
               COALESCE(SUM(tx_bytes), 0) AS tx_bytes
        FROM usage_daily
        WHERE day >= ? AND day <= ?
        """,
        (start_day, end_day),
    ).fetchone()
    rx = int(row["rx_bytes"] or 0)
    tx = int(row["tx_bytes"] or 0)
    return {"rx_bytes": rx, "tx_bytes": tx, "total_bytes": rx + tx}


def query_app_daily(conn, exe, start_day, end_day):
    """Return per-day totals for one executable, inclusive range."""
    rows = conn.execute(
        """
        SELECT day,
               SUM(rx_bytes) AS rx_bytes,
               SUM(tx_bytes) AS tx_bytes,
               SUM(rx_bytes + tx_bytes) AS total_bytes
        FROM usage_daily
        WHERE exe = ? AND day >= ? AND day <= ?
        GROUP BY day
        ORDER BY day ASC
        """,
        (exe, start_day, end_day),
    ).fetchall()
    return [
        {
            "day": r["day"],
            "rx_bytes": int(r["rx_bytes"] or 0),
            "tx_bytes": int(r["tx_bytes"] or 0),
            "total_bytes": int(r["total_bytes"] or 0),
        }
        for r in rows
    ]


def query_live(conn, now=None, stale_after=3.0):
    """Return current RX/TX rates (bytes/s) per application.

    Rows older than ``stale_after`` seconds are treated as idle and omitted.
    Rates of all subprocesses of an application are summed under its root
    (``app`` column; legacy rows fall back to their own ``exe``).
    """
    import time

    if now is None:
        now = time.time()
    cutoff = int(now - stale_after)
    rows = conn.execute(
        """
        SELECT COALESCE(NULLIF(app, ''), exe) AS app,
               SUM(CASE WHEN updated >= ? THEN rx_rate ELSE 0 END) AS rx_rate,
               SUM(CASE WHEN updated >= ? THEN tx_rate ELSE 0 END) AS tx_rate
        FROM usage_live
        GROUP BY COALESCE(NULLIF(app, ''), exe)
        """,
        (cutoff, cutoff),
    ).fetchall()
    result = {}
    for r in rows:
        rx_rate = float(r["rx_rate"] or 0.0)
        tx_rate = float(r["tx_rate"] or 0.0)
        if rx_rate <= 0 and tx_rate <= 0:
            continue
        result[r["app"]] = {"rx_rate": rx_rate, "tx_rate": tx_rate}
    return result


def query_live_processes(conn, app, now=None, stale_after=3.0):
    """Return per-subprocess live rates owned by ``app``.

    Used by the expandable tree to show what each subprocess of an
    application is transferring right now.
    """
    import time

    if now is None:
        now = time.time()
    cutoff = int(now - stale_after)
    rows = conn.execute(
        """
        SELECT exe,
               MAX(comm) AS comm,
               MAX(uid) AS uid,
               SUM(CASE WHEN updated >= ? THEN rx_rate ELSE 0 END) AS rx_rate,
               SUM(CASE WHEN updated >= ? THEN tx_rate ELSE 0 END) AS tx_rate
        FROM usage_live
        WHERE COALESCE(NULLIF(app, ''), exe) = ?
        GROUP BY exe, comm, uid
        """,
        (cutoff, cutoff, app),
    ).fetchall()
    result = []
    for r in rows:
        rx_rate = float(r["rx_rate"] or 0.0)
        tx_rate = float(r["tx_rate"] or 0.0)
        if rx_rate <= 0 and tx_rate <= 0:
            continue
        result.append({
            "exe": r["exe"],
            "comm": r["comm"] or os.path.basename(r["exe"] or ""),
            "uid": r["uid"] if r["uid"] is not None else -1,
            "rx_rate": rx_rate,
            "tx_rate": tx_rate,
        })
    return result


def query_all_live_processes(conn, now=None, stale_after=3.0):
    """Return per-subprocess live rates for every application (one query)."""
    import time

    if now is None:
        now = time.time()
    cutoff = int(now - stale_after)
    rows = conn.execute(
        """
        SELECT COALESCE(NULLIF(app, ''), exe) AS app,
               exe,
               MAX(comm) AS comm,
               MAX(uid) AS uid,
               SUM(CASE WHEN updated >= ? THEN rx_rate ELSE 0 END) AS rx_rate,
               SUM(CASE WHEN updated >= ? THEN tx_rate ELSE 0 END) AS tx_rate
        FROM usage_live
        GROUP BY COALESCE(NULLIF(app, ''), exe), exe, comm, uid
        """,
        (cutoff, cutoff),
    ).fetchall()
    result = []
    for r in rows:
        rx_rate = float(r["rx_rate"] or 0.0)
        tx_rate = float(r["tx_rate"] or 0.0)
        if rx_rate <= 0 and tx_rate <= 0:
            continue
        result.append({
            "app": r["app"],
            "exe": r["exe"],
            "comm": r["comm"] or os.path.basename(r["exe"] or ""),
            "uid": r["uid"] if r["uid"] is not None else -1,
            "rx_rate": rx_rate,
            "tx_rate": tx_rate,
        })
    return result


def query_live_totals(conn, now=None, stale_after=3.0):
    """Return aggregate RX/TX rates (bytes/s) across all applications."""
    live = query_live(conn, now=now, stale_after=stale_after)
    rx = sum(v["rx_rate"] for v in live.values())
    tx = sum(v["tx_rate"] for v in live.values())
    return {"rx_rate": rx, "tx_rate": tx, "total_rate": rx + tx}


def human_bytes(value, precision=2):
    """Format a byte amount with binary units (B, KiB, MiB, GiB, TiB)."""
    value = float(value or 0)
    sign = "-" if value < 0 else ""
    value = abs(value)
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    idx = 0
    while idx < len(units) - 1:
        if value >= 1024.0:
            value /= 1024.0
            idx += 1
            continue
        # Avoid showing values that round up to "1024.00 KiB": promote to the
        # next unit when the displayed precision would reach 1024.
        decimals = 0 if idx == 0 else precision
        if round(value, decimals) >= 1024.0:
            value /= 1024.0
            idx += 1
            continue
        break
    if idx == 0:
        return "{0}{1:.0f} {2}".format(sign, value, units[idx])
    return "{0}{1:.{2}f} {3}".format(sign, value, precision, units[idx])


def format_bytes(value, precision=2):
    """Alias kept for readability in UI code."""
    return human_bytes(value, precision)


def format_rate(value, precision=1):
    """Format bytes/s (or any byte amount per second)."""
    return "{0}/s".format(human_bytes(value, precision))
