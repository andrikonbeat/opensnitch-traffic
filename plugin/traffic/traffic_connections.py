"""Read OpenSnitch's connection log for the friendly connection view.

OpenSnitch's daemon reports every intercepted connection to the UI, which
stores them in the ``connections`` table of its (in-memory) database.  This
module reads that table so the Consumo tab can show *which apps are trying to
connect* and let the user allow/deny them, without touching raw rules.

The query logic is split from the database access so it can be unit tested:
``ConnectionStore`` takes a ``runner`` callable ``runner(sql, params) ->
list[dict]``.  In production the runner is ``qt_connection_runner()`` (QSqlQuery
against ``Database.instance()``); tests pass a sqlite3-backed runner.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

# Columns read from the connections table, in this order.
CONNECTION_COLUMNS = (
    "time", "action", "protocol", "src_ip", "src_port",
    "dst_ip", "dst_host", "dst_port", "uid", "pid",
    "process", "rule",
)

# Actions that mean the connection was allowed.
ALLOW_ACTIONS = ("allow", "accept")


def normalize_connection(row: Dict) -> Dict:
    """Normalize one raw connections-table row into a clean dict."""
    def _s(key):
        value = row.get(key)
        return "" if value is None else str(value)

    action = _s("action").strip().lower()
    dst_host = _s("dst_host")
    dst_ip = _s("dst_ip")
    return {
        "time": _s("time"),
        "action": action,
        "allowed": action in ALLOW_ACTIONS,
        "protocol": _s("protocol"),
        "src_ip": _s("src_ip"),
        "src_port": _s("src_port"),
        "dst_ip": dst_ip,
        "dst_host": dst_host,
        "dst_port": _s("dst_port"),
        "uid": _s("uid"),
        "pid": _s("pid"),
        "process": _s("process"),
        "rule": _s("rule"),
        # A human-readable destination: host when known, else IP.
        "destination": dst_host or dst_ip or "?",
    }


def group_by_app(connections: List[Dict]) -> List[Dict]:
    """Group connections by application (process path).

    Returns one entry per app, ordered by most recent activity then by name.
    Each entry carries the app's most recent action (so the UI can show whether
    it was allowed or denied) and its connections, newest first.
    """
    by_app: Dict[str, List[Dict]] = {}
    for conn in connections:
        app = conn.get("process") or "(unknown)"
        by_app.setdefault(app, []).append(conn)

    groups = []
    for app, conns in by_app.items():
        # connections arrive newest-first from the query; keep that order.
        latest = conns[0] if conns else {}
        groups.append({
            "process": app,
            "connections": conns,
            "count": len(conns),
            "last_time": latest.get("time", ""),
            "last_action": latest.get("action", ""),
            "last_allowed": latest.get("allowed", False),
            "last_destination": latest.get("destination", ""),
        })
    groups.sort(key=lambda g: (g["last_time"], g["process"]), reverse=True)
    return groups


class ConnectionStore:
    """Reads recent connections through an injectable SQL runner."""

    def __init__(self, runner: Callable[[str, tuple], List[Dict]]):
        self._runner = runner

    def recent(self, limit: int = 300) -> List[Dict]:
        """Return up to ``limit`` recent connections, newest first."""
        limit = max(int(limit), 1)
        columns = ", ".join(CONNECTION_COLUMNS)
        sql = (
            "SELECT {0} FROM connections ORDER BY time DESC LIMIT ?".format(columns)
        )
        try:
            rows = self._runner(sql, (limit,))
        except Exception:
            return []
        return [normalize_connection(row) for row in rows]

    def by_app(self, limit: int = 300) -> List[Dict]:
        """Recent connections grouped by application."""
        return group_by_app(self.recent(limit))


def qt_connection_runner(sql: str, params: tuple = ()) -> List[Dict]:
    """Production runner: run SQL against OpenSnitch's UI database.

    Uses the same in-memory (or file) database the StatsDialog reads, via the
    ``Database`` singleton.  Returns an empty list on any failure so the
    connection view degrades gracefully instead of crashing the UI.
    """
    from PyQt5.QtSql import QSqlQuery

    from opensnitch.database import Database

    db = Database.instance().get_db()
    if db is None:
        return []
    query = QSqlQuery(db)
    if not query.prepare(sql):
        return []
    for value in params:
        query.addBindValue(value)
    if not query.exec_():
        return []
    rows: List[Dict] = []
    record = query.record()
    fields = [record.fieldName(i) for i in range(record.count())]
    while query.next():
        rows.append({field: query.value(i) for i, field in enumerate(fields)})
    return rows


def connections_store() -> ConnectionStore:
    """Build a ConnectionStore backed by the live OpenSnitch database."""
    return ConnectionStore(qt_connection_runner)