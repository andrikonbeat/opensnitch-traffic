"""Qt widget and OpenSnitch glue for the per-application traffic monitor.

Can be used either as a tab inside the StatsDialog ``tabWidget`` or as a
standalone dialog window (``standalone=True``).
"""

from __future__ import annotations

import os
import sqlite3
import sys
from datetime import date, timedelta

from PyQt5 import QtCore, QtGui, QtWidgets

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

for _candidate in (
    os.environ.get("OPENSNITCH_TRAFFIC_LIB", ""),
    "/usr/local/lib/opensnitch-traffic",
    os.path.abspath(os.path.join(_HERE, "..", "..", "common")),
):
    if _candidate and os.path.isdir(os.path.join(_candidate, "opensnitch_traffic")):
        if _candidate not in sys.path:
            sys.path.insert(0, _candidate)
        break

import traffic_filters as filters  # noqa: E402
import traffic_rules as rule_helpers  # noqa: E402

from opensnitch_traffic import db as traffic_db  # noqa: E402

from opensnitch import proto as _proto  # noqa: E402

ui_pb2, _ui_pb2_grpc = _proto.import_()

COL_APP = 0
COL_DOWN = 1
COL_UP = 2
COL_TOTAL = 3
COL_RATE = 4
COL_STATE = 5
COL_ACTION = 6

HEADERS = [
    "Aplicación",
    "Descarga",
    "Subida",
    "Total",
    "Velocidad",
    "Estado",
    "Acción",
]

MODE_ORDER = ("live", "today", "yesterday", "month", "custom")


def resolve_db_path():
    """Return the SQLite path used by the UI (overridable for tests)."""
    return os.environ.get("OPENSNITCH_TRAFFIC_DB") or traffic_db.DEFAULT_DB_PATH


def choose_node_key(nodes_dict):
    """Pick the local OpenSnitch node address from the Nodes mapping."""
    if not nodes_dict:
        return None
    keys = sorted(str(key) for key in nodes_dict.keys())
    for key in keys:
        if key.startswith("unix:"):
            return key
    return keys[0]


def read_ui_rules(database, node_addr):
    """Read the in-memory UI rules table for ``node_addr`` as dict rows."""
    if database is None or not node_addr:
        return []
    query = database.get_rules(node_addr)
    if query is None:
        return []
    records = []
    try:
        while query.next():
            record = query.record()
            row = {}
            for index in range(record.count()):
                row[record.fieldName(index)] = query.value(index)
            normalized = rule_helpers.record_from_db_row(row)
            if normalized["name"]:
                records.append(normalized)
    except Exception:
        return records
    return records


class OpenSnitchBackend:
    """Thin wrapper around OpenSnitch's Nodes/Rules/Database singletons."""

    def __init__(self, reply_signal):
        self._reply_signal = reply_signal

    def node_addr(self):
        try:
            from opensnitch.nodes import Nodes

            return choose_node_key(Nodes.instance().get_nodes())
        except Exception:
            return None

    def rule_records(self):
        from opensnitch.database import Database

        node_addr = self.node_addr()
        db_rules = []
        if node_addr:
            try:
                db_rules = read_ui_rules(Database.instance(), node_addr)
            except Exception:
                db_rules = []
        disk_rules = rule_helpers.rules_from_disk()
        return rule_helpers.merge_rules(db_rules, disk_rules)

    def add_rule(self, rule):
        from opensnitch.nodes import Nodes
        from opensnitch.rules import Rules

        node_addr = self.node_addr()
        if not node_addr:
            return False, "No hay ningún nodo de OpenSnitch conectado."
        try:
            stored = Rules.instance().add_rules(node_addr, [rule])
            notification = ui_pb2.Notification(type=ui_pb2.CHANGE_RULE, rules=[rule])
            Nodes.instance().send_notification(node_addr, notification, self._reply_signal)
            if stored is False:
                return False, "La regla {0} no se pudo guardar en la interfaz.".format(rule.name)
            return True, "Regla {0} ({1}) enviada a OpenSnitch.".format(rule.name, rule.action)
        except Exception as exc:
            return False, "Error al crear la regla {0}: {1}".format(rule.name, exc)

    def delete_rule(self, rule_name):
        from opensnitch.nodes import Nodes

        node_addr = self.node_addr()
        if not node_addr:
            return False, "No hay ningún nodo de OpenSnitch conectado."
        try:
            nid, _notification = Nodes.instance().delete_rule(
                rule_name, node_addr, self._reply_signal
            )
            if nid is None:
                return False, "No se pudo borrar la regla {0}.".format(rule_name)
            return True, "Regla {0} eliminada de OpenSnitch.".format(rule_name)
        except Exception as exc:
            return False, "Error al borrar la regla {0}: {1}".format(rule_name, exc)


class _SummaryCard(QtWidgets.QFrame):
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setFrameShape(QtWidgets.QFrame.StyledPanel)
        # Prevent the card from expanding vertically in the grid layout and
        # keep it as short as possible (tight margins, no inter-label spacing).
        self.setSizePolicy(
            QtWidgets.QSizePolicy.Preferred, QtWidgets.QSizePolicy.Fixed
        )
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(8, 1, 8, 1)
        layout.setSpacing(0)
        self.title_label = QtWidgets.QLabel(title, self)
        font = self.title_label.font()
        font.setBold(True)
        font.setPointSizeF(font.pointSizeF() - 1)
        self.title_label.setFont(font)
        self.value_label = QtWidgets.QLabel("-", self)
        self.value_label.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        value_font = self.value_label.font()
        value_font.setPointSizeF(value_font.pointSizeF() - 1)
        self.value_label.setFont(value_font)
        # Only title + value: a third "detail" line used to sit between the
        # number and the bottom border and read as dead space.
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value):
        self.value_label.setText(value)


class TrafficDialog(QtWidgets.QWidget):
    """Per-application traffic monitor widget.

    When ``standalone`` is true it behaves as a top-level dialog window.
    Otherwise it is designed to be added as a tab inside StatsDialog's
    ``tabWidget``.
    """

    _notification_reply = QtCore.pyqtSignal(str, ui_pb2.NotificationReply)

    def __init__(self, parent=None, backend=None, db_path=None, standalone=False):
        super().__init__(parent)
        self._db_path = db_path or resolve_db_path()
        self._backend = backend or OpenSnitchBackend(self._notification_reply)
        self._records = []
        self._rows = []
        self._rows_by_exe = {}
        self._selected_exe = None
        self._busy = False
        self._missing_db_notified = False

        self._notification_reply.connect(self._on_notification_reply)

        self._timer = QtCore.QTimer(self)
        self._timer.timeout.connect(self._on_timer)

        self._build_ui()
        self._apply_mode_widgets()

        if standalone:
            self.setWindowTitle("Consumo de datos por aplicación")
            self.resize(980, 680)
            self.setWindowFlag(QtCore.Qt.WindowContextHelpButtonHint, False)

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)

        cards = QtWidgets.QGridLayout()
        cards.setSpacing(6)
        self.card_today = _SummaryCard("Hoy", self)
        self.card_month = _SummaryCard("Mes actual", self)
        self.card_range = _SummaryCard("Últimos 7 días", self)
        self.card_live = _SummaryCard("Velocidad actual", self)
        cards.addWidget(self.card_today, 0, 0)
        cards.addWidget(self.card_month, 0, 1)
        cards.addWidget(self.card_range, 0, 2)
        cards.addWidget(self.card_live, 0, 3)
        root.addLayout(cards)

        controls = QtWidgets.QHBoxLayout()
        controls.addWidget(QtWidgets.QLabel("Mostrar:", self))
        self.mode_combo = QtWidgets.QComboBox(self)
        for mode in MODE_ORDER:
            self.mode_combo.addItem(filters.MODE_LABELS[mode], mode)
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        controls.addWidget(self.mode_combo)

        # Date range is only meaningful in "Personalizado" mode; it is hidden
        # in the other modes (see _apply_mode_widgets) to keep this single
        # control row compact.
        self.from_label = QtWidgets.QLabel("Desde:", self)
        self.date_from = QtWidgets.QDateEdit(self)
        self.date_from.setCalendarPopup(True)
        self.date_from.setDisplayFormat("yyyy-MM-dd")
        self.date_from.setDate(QtCore.QDate.currentDate())
        self.date_from.dateChanged.connect(self._on_date_changed)
        controls.addWidget(self.from_label)
        controls.addWidget(self.date_from)

        self.to_label = QtWidgets.QLabel("Hasta:", self)
        self.date_to = QtWidgets.QDateEdit(self)
        self.date_to.setCalendarPopup(True)
        self.date_to.setDisplayFormat("yyyy-MM-dd")
        self.date_to.setDate(QtCore.QDate.currentDate())
        self.date_to.dateChanged.connect(self._on_date_changed)
        controls.addWidget(self.to_label)
        controls.addWidget(self.date_to)

        self.refresh_button = QtWidgets.QPushButton("Actualizar", self)
        self.refresh_button.clicked.connect(lambda: self.refresh(rescan_pids=True))
        controls.addWidget(self.refresh_button)

        # Action buttons for the selected application.
        self.primary_button = QtWidgets.QPushButton("Acción", self)
        self.primary_button.setEnabled(False)
        self.primary_button.clicked.connect(self._on_primary_clicked)
        controls.addWidget(self.primary_button)
        self.rules_button = QtWidgets.QPushButton("Reglas", self)
        self.rules_button.setEnabled(False)
        self.rules_button.setToolTip(
            "Ver las reglas de OpenSnitch que coinciden con la aplicación "
            "seleccionada"
        )
        self.rules_button.clicked.connect(self._on_view_rules_clicked)
        controls.addWidget(self.rules_button)

        # Tool buttons use short labels so the whole row of controls fits on a
        # single line; each keeps a full tooltip explaining what it opens.
        # Dependency map: live process tree (apps and the services they use).
        # Works without the opensnitchd daemon (reads /proc from the UI).
        self.deps_button = QtWidgets.QPushButton("Depend.", self)
        self.deps_button.setToolTip(
            "Mapa de dependencias: qué aplicaciones y servicios están en "
            "ejecución y cómo están vinculados"
        )
        self.deps_button.clicked.connect(self._on_show_dependencies)
        controls.addWidget(self.deps_button)

        # Connection monitor: which apps are trying to connect (needs the
        # opensnitchd daemon to be reporting connections).
        self.conns_button = QtWidgets.QPushButton("Conex.", self)
        self.conns_button.setToolTip(
            "Monitor de conexiones: qué aplicaciones intentan conectarse y "
            "permitir/bloquear cada una sin usar las reglas crudas de OpenSnitch"
        )
        self.conns_button.clicked.connect(self._on_show_connections)
        controls.addWidget(self.conns_button)

        # Profiles: switch between named allowlists (safe: deny-by-default stays).
        self.profiles_button = QtWidgets.QPushButton("Perf.", self)
        self.profiles_button.setToolTip(
            "Perfiles: guardar y cambiar entre listas de aplicaciones "
            "permitidas. No altera el deny-by-default ni las apps críticas."
        )
        self.profiles_button.clicked.connect(self._on_show_profiles)
        controls.addWidget(self.profiles_button)

        # The status label stretches, so when space is tight it shrinks first
        # and the buttons keep their full text.
        self.status_label = QtWidgets.QLabel("", self)
        self.status_label.setStyleSheet("color: palette(mid);")
        controls.addWidget(self.status_label, 1)
        root.addLayout(controls)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Vertical, self)
        root.addWidget(splitter, 1)

        # Expandable tree: one top-level row per application; expanding it
        # reveals its subprocesses with their own usage (consumption per
        # subprocess).  Subprocess rows are informational: state/action only
        # live on the application row.
        self.table = QtWidgets.QTreeWidget(self)
        self.table.setColumnCount(len(HEADERS))
        self.table.setHeaderLabels(HEADERS)
        self.table.setRootIsDecorated(True)
        self.table.setIndentation(18)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        self.table.clicked.connect(self._on_item_clicked)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        header = self.table.header()
        # COL_APP stretches to fill leftover width; the remaining columns are
        # Interactive so the user can drag their borders to any width and they
        # will NOT auto-resize as real-time data changes (which caused the
        # table to "jump").  Initial widths keep them readable out of the box.
        header.setSectionResizeMode(COL_APP, QtWidgets.QHeaderView.Stretch)
        initial_widths = {
            COL_DOWN: 110,
            COL_UP: 110,
            COL_TOTAL: 110,
            COL_RATE: 150,
            COL_STATE: 140,
            COL_ACTION: 110,
        }
        for col in range(1, len(HEADERS)):
            header.setSectionResizeMode(col, QtWidgets.QHeaderView.Interactive)
            self.table.setColumnWidth(col, initial_widths.get(col, 110))
        header.setStretchLastSection(False)
        splitter.addWidget(self.table)
        splitter.setStretchFactor(0, 1)

    # -------------------------------------------------------------- helpers
    def _mode(self):
        return self.mode_combo.currentData()

    def _resolve_range(self):
        mode = self._mode()
        if mode == "custom":
            return filters.resolve_range(
                mode,
                custom_start=self.date_from.date().toPyDate(),
                custom_end=self.date_to.date().toPyDate(),
            )
        return filters.resolve_range(mode)

    def _apply_mode_widgets(self):
        mode = self._mode()
        is_custom = mode == "custom"
        # Hide (not merely disable) the date pickers outside "Personalizado"
        # mode: they free ~300px so the whole control row fits on one line.
        self.date_from.setVisible(is_custom)
        self.date_to.setVisible(is_custom)
        self.from_label.setVisible(is_custom)
        self.to_label.setVisible(is_custom)
        if not is_custom:
            start, end = filters.resolve_range(mode)
            self.date_from.blockSignals(True)
            self.date_to.blockSignals(True)
            self.date_from.setDate(QtCore.QDate.fromString(start, "yyyy-MM-dd"))
            self.date_to.setDate(QtCore.QDate.fromString(end, "yyyy-MM-dd"))
            self.date_from.blockSignals(False)
            self.date_to.blockSignals(False)
        interval = 2000 if mode == "live" else 15000
        if self._timer.isActive():
            self._timer.start(interval)

    def _connect_db(self):
        return traffic_db.connect_readonly(self._db_path)

    def _load_records(self):
        try:
            records = self._backend.rule_records()
        except Exception:
            records = []
        self._records = records or []

    def _state_for(self, exe):
        return rule_helpers.classify_app(exe, self._records)

    # -------------------------------------------------------------- refresh
    def refresh(self, rescan_pids=False):
        if self._busy:
            return
        self._busy = True
        try:
            self._refresh_impl(rescan_pids=rescan_pids)
        finally:
            self._busy = False

    def _refresh_impl(self, rescan_pids=False):
        try:
            self._refresh_impl_inner(rescan_pids=rescan_pids)
        except Exception as exc:
            # Never let a refresh error crash OpenSnitch.
            try:
                self.status_label.setText("Error al cargar datos: {0}".format(exc))
            except Exception:
                pass

    def _refresh_impl_inner(self, rescan_pids=False):
        today_obj = date.today()
        today = today_obj.isoformat()
        start_day, end_day = self._resolve_range()
        mode = self._mode()
        self._load_records()

        month_start, month_end = filters.month_bounds(today)
        # Fixed "last 7 days" window (today + the 6 previous days).  This card
        # is a fixed summary and does NOT follow the "Mostrar" filter.
        week_start = (today_obj - timedelta(days=6)).isoformat()

        rows = []
        live = {}
        live_totals = {"rx_rate": 0.0, "tx_rate": 0.0, "total_rate": 0.0}
        proc_rows = []
        live_procs = []
        conn = None
        db_error = None
        try:
            conn = self._connect_db()
            today_totals = traffic_db.query_range_totals(conn, today, today)
            month_totals = traffic_db.query_range_totals(conn, month_start, month_end)
            week_totals = traffic_db.query_range_totals(conn, week_start, today)
            live = traffic_db.query_live(conn)
            live_totals = traffic_db.query_live_totals(conn)
            range_rows = traffic_db.query_range_by_app(conn, start_day, end_day)
            # Per-subprocess rows for the expandable tree (one query each).
            proc_rows = traffic_db.query_all_app_processes(conn, start_day, end_day)
            if mode == "live":
                live_procs = traffic_db.query_all_live_processes(conn)
        except (sqlite3.Error, OSError) as exc:
            db_error = exc
            today_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            month_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            week_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            range_rows = []

        self._fill_summary(
            today_totals, month_totals, week_totals, live_totals,
        )

        rows = self._build_rows(range_rows, live, mode, proc_rows, live_procs)
        self._rows = rows
        self._rows_by_exe = {row["exe"]: row for row in rows}
        self._fill_table(rows, mode)
        self._refresh_detail(conn=None, rescan_pids=rescan_pids, start_day=start_day, end_day=end_day)

        if db_error is not None:
            self.status_label.setText(
                "Sin datos del colector ({0}): {1}".format(self._db_path, db_error)
            )
        else:
            self.status_label.setText("Rango: {0} → {1}".format(start_day, end_day))

        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def _fill_summary(self, today_totals, month_totals, week_totals, live_totals):
        # All four cards are fixed/live summaries; none of them follows the
        # "Mostrar" filter (that only drives the table below).
        self.card_today.set_value(
            traffic_db.format_bytes(today_totals["total_bytes"])
        )
        self.card_month.set_value(
            traffic_db.format_bytes(month_totals["total_bytes"])
        )
        self.card_range.set_value(
            traffic_db.format_bytes(week_totals["total_bytes"])
        )
        self.card_live.set_value(
            traffic_db.format_rate(live_totals["total_rate"])
        )

    def _build_rows(self, range_rows, live, mode, proc_rows=None, live_procs=None):
        # Group per-subprocess rows under their owning application.
        procs_by_app = {}
        for proc in proc_rows or []:
            procs_by_app.setdefault(proc["app"], []).append(proc)
        live_procs_by_app = {}
        for proc in live_procs or []:
            live_procs_by_app.setdefault(proc["app"], []).append(proc)

        rows = []
        seen = set()
        for item in range_rows:
            exe = item["exe"]
            seen.add(exe)
            rates = live.get(exe, {}) if mode == "live" else {}
            rx_rate = float(rates.get("rx_rate", 0.0))
            tx_rate = float(rates.get("tx_rate", 0.0))
            rows.append({
                "exe": exe,
                "comm": item.get("comm") or os.path.basename(exe),
                "rx_bytes": int(item.get("rx_bytes", 0)),
                "tx_bytes": int(item.get("tx_bytes", 0)),
                "total_bytes": int(item.get("total_bytes", 0)),
                "rx_rate": rx_rate,
                "tx_rate": tx_rate,
                "rate": rx_rate + tx_rate,
                "state": self._state_for(exe),
                "procs": procs_by_app.get(exe, []),
                "live_procs": live_procs_by_app.get(exe, []),
            })
        if mode == "live":
            for exe, rates in live.items():
                if exe in seen:
                    continue
                rx_rate = float(rates.get("rx_rate", 0.0))
                tx_rate = float(rates.get("tx_rate", 0.0))
                rows.append({
                    "exe": exe,
                    "comm": os.path.basename(exe) or exe,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "total_bytes": 0,
                    "rx_rate": rx_rate,
                    "tx_rate": tx_rate,
                    "rate": rx_rate + tx_rate,
                    "state": self._state_for(exe),
                    "procs": procs_by_app.get(exe, []),
                    "live_procs": live_procs_by_app.get(exe, []),
                })
            rows.sort(key=lambda row: (-row["rate"], -row["total_bytes"], row["exe"]))
        else:
            rows.sort(key=lambda row: (-row["total_bytes"], row["exe"]))
        return rows

    def _fill_table(self, rows, mode):
        # Remember which applications were expanded and keep them expanded
        # across refreshes (the live timer rebuilds the tree constantly).
        expanded = set()
        for index in range(self.table.topLevelItemCount()):
            item = self.table.topLevelItem(index)
            if item is not None and item.isExpanded():
                expanded.add(item.data(COL_APP, QtCore.Qt.UserRole))
        selected = self._selected_exe
        self.table.blockSignals(True)
        try:
            self.table.clear()
            state_colors = {
                rule_helpers.STATE_ALLOWED: QtGui.QColor("#1a7f37"),
                rule_helpers.STATE_BLOCKED_UI: QtGui.QColor("#cf222e"),
                rule_helpers.STATE_BLOCKED_PROFILE: QtGui.QColor("#9a6700"),
            }
            for row in rows:
                item = self._make_app_item(row, mode, state_colors)
                self.table.addTopLevelItem(item)
                for proc in self._child_procs(row, mode):
                    item.addChild(self._make_proc_item(proc, mode))
                if row["exe"] in expanded and item.childCount() > 0:
                    item.setExpanded(True)
            if selected and selected in self._rows_by_exe:
                for index in range(self.table.topLevelItemCount()):
                    item = self.table.topLevelItem(index)
                    if item.data(COL_APP, QtCore.Qt.UserRole) == selected:
                        item.setSelected(True)
                        self.table.setCurrentItem(item)
                        break
        finally:
            self.table.blockSignals(False)

    def _child_procs(self, row, mode):
        # Subprocess rows for the expanded tree.  A single-process application
        # would only duplicate its parent row, so it gets no children.
        procs = row.get("live_procs") if mode == "live" else row.get("procs")
        if not procs:
            return []
        if len(procs) == 1 and procs[0].get("exe") == row["exe"]:
            return []
        return procs

    def _make_app_item(self, row, mode, state_colors):
        exe = row["exe"]
        item = QtWidgets.QTreeWidgetItem()
        item.setText(COL_APP, row["comm"])
        item.setData(COL_APP, QtCore.Qt.UserRole, exe)
        item.setToolTip(COL_APP, exe)
        item.setText(COL_DOWN, traffic_db.format_bytes(row["rx_bytes"]))
        item.setText(COL_UP, traffic_db.format_bytes(row["tx_bytes"]))
        item.setText(COL_TOTAL, traffic_db.format_bytes(row["total_bytes"]))
        if mode == "live":
            rate_text = "↓ {0}  ↑ {1}".format(
                traffic_db.format_rate(row["rx_rate"]),
                traffic_db.format_rate(row["tx_rate"]),
            )
        else:
            rate_text = "—"
        item.setText(COL_RATE, rate_text)
        for column in (COL_DOWN, COL_UP, COL_TOTAL, COL_RATE):
            item.setTextAlignment(
                column, QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter
            )
        state = row["state"]
        item.setText(COL_STATE, state.label)
        item.setForeground(
            COL_STATE, state_colors.get(state.state, QtGui.QColor("#57606a"))
        )
        item.setToolTip(COL_STATE, self._state_tooltip(state))
        action = state.primary_action
        item.setText(COL_ACTION, rule_helpers.ACTION_LABELS[action])
        item.setToolTip(
            COL_ACTION,
            "Haz clic para {0} esta aplicación (solo afecta conexiones nuevas)".format(
                rule_helpers.ACTION_LABELS[action].lower()
            ),
        )
        return item

    def _make_proc_item(self, proc, mode):
        # Subprocess row: usage only, no state/action (those belong to the
        # owning application).  Rendered muted so the tree reads clearly.
        muted = QtGui.QColor("#57606a")
        item = QtWidgets.QTreeWidgetItem()
        item.setText(COL_APP, proc.get("comm") or "")
        item.setToolTip(COL_APP, proc.get("exe", ""))
        item.setData(COL_APP, QtCore.Qt.UserRole, proc.get("app", ""))
        item.setForeground(COL_APP, muted)
        if mode == "live":
            item.setText(
                COL_RATE,
                "↓ {0}  ↑ {1}".format(
                    traffic_db.format_rate(proc.get("rx_rate", 0.0)),
                    traffic_db.format_rate(proc.get("tx_rate", 0.0)),
                ),
            )
        else:
            item.setText(COL_DOWN, traffic_db.format_bytes(proc.get("rx_bytes", 0)))
            item.setText(COL_UP, traffic_db.format_bytes(proc.get("tx_bytes", 0)))
            item.setText(COL_TOTAL, traffic_db.format_bytes(proc.get("total_bytes", 0)))
        for column in (COL_DOWN, COL_UP, COL_TOTAL, COL_RATE):
            item.setTextAlignment(
                column, QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter
            )
            item.setForeground(column, muted)
        return item

    def _state_tooltip(self, state):
        if state.state == rule_helpers.STATE_ALLOWED:
            if state.ui_allow:
                return "Permitida por regla de la interfaz: {0}".format(state.ui_allow)
            return "Permitida por regla del perfil: {0}".format(state.allow_rule or "")
        if state.state == rule_helpers.STATE_BLOCKED_UI:
            return "Bloqueada por regla de la interfaz: {0}".format(state.ui_deny or "")
        return "Bloqueada por el perfil por defecto (deny-by-default)"

    # --------------------------------------------------------------- detail
    def _current_exe(self):
        items = self.table.selectedItems()
        if not items:
            return None
        # A selected subprocess row belongs to its owning application.
        item = items[0]
        while item.parent() is not None:
            item = item.parent()
        return item.data(COL_APP, QtCore.Qt.UserRole)

    def _refresh_detail(self, conn=None, rescan_pids=False, start_day=None, end_day=None):
        """Enable/configure the action buttons for the selected application.

        The per-day breakdown, exe path and PIDs were removed from the UI;
        they duplicated the main table or added little value.  The
        critical-process warning is shown in the block/unblock confirmation
        dialog instead.
        """
        exe = self._selected_exe
        if not exe or exe not in self._rows_by_exe:
            self.primary_button.setEnabled(False)
            self.rules_button.setEnabled(False)
            return

        row = self._rows_by_exe[exe]
        state = row["state"]
        matched = rule_helpers.matching_rules(exe, self._records)

        action = state.primary_action
        self.primary_button.setText(rule_helpers.ACTION_LABELS[action])
        self.primary_button.setEnabled(True)
        self.rules_button.setEnabled(bool(matched))

    def _apply_action(self, exe, action, state):
        """Create or delete the rule for ``action``; returns (ok, message, changed)."""
        if action == rule_helpers.ACTION_BLOCK:
            deny_rule = rule_helpers.build_rule(exe, "deny", ui_pb2)
            ok, message = self._backend.add_rule(deny_rule)
            if not ok:
                return False, message, False
            messages = [message]
            if state.ui_allow:
                ok_del, del_message = self._backend.delete_rule(state.ui_allow)
                messages.append(del_message)
            return True, " ".join(messages), True

        if action == rule_helpers.ACTION_ALLOW:
            allow_rule = rule_helpers.build_rule(exe, "allow", ui_pb2)
            ok, message = self._backend.add_rule(allow_rule)
            return ok, message, ok

        if action == rule_helpers.ACTION_UNBLOCK:
            if not state.ui_deny:
                return (
                    False,
                    "La aplicación no tiene una regla de bloqueo creada desde esta interfaz.",
                    False,
                )
            ok, message = self._backend.delete_rule(state.ui_deny)
            return ok, message, ok

        return False, "Acción no soportada: {0}".format(action), False

    def state_for(self, exe):
        """Effective rule state for an application.

        Works for applications in the usage table and for ones seen only in
        the connection monitor (computed straight from the rules).
        """
        row = self._rows_by_exe.get(exe)
        if row is not None:
            return row["state"]
        return rule_helpers.classify_app(exe, self._records)

    def request_action(self, exe, action=None, comm=""):
        if not exe:
            return False
        row = self._rows_by_exe.get(exe)
        state = self.state_for(exe)
        if not comm and row is not None:
            comm = row.get("comm", "")
        if action is None:
            action = state.primary_action
        label = rule_helpers.ACTION_LABELS.get(action, action)
        warning = rule_helpers.critical_warning(exe, comm)
        lines = []
        if warning:
            lines.append("⚠ Atención: {0}.".format(warning))
            lines.append("")
        lines.append("¿{0} «{1}»?".format(label, comm or exe))
        lines.append("")
        lines.append(exe)
        lines.append("")
        if action in (rule_helpers.ACTION_BLOCK, rule_helpers.ACTION_UNBLOCK):
            lines.append(
                "Se aplicará una regla de OpenSnitch ({0}) que solo afecta a "
                "conexiones nuevas.".format(
                    "denegar" if action == rule_helpers.ACTION_BLOCK else "quitar denegación"
                )
            )
        else:
            lines.append(
                "Se creará una regla de permiso (060-ui-allow-*) para esta aplicación."
            )
        if not self._confirm("Confirmar {0}".format(label.lower()), "\n".join(lines)):
            return False
        ok, message, changed = self._apply_action(exe, action, state)
        self.status_label.setText(message)
        if not ok:
            self._warn("Consumo de datos", message)
        if changed:
            self.refresh(rescan_pids=True)
        return changed

    def _confirm(self, title, text):
        answer = QtWidgets.QMessageBox.question(
            self,
            title,
            text,
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        )
        return answer == QtWidgets.QMessageBox.Yes

    def _warn(self, title, text):
        QtWidgets.QMessageBox.warning(self, title, text)

    def _info(self, title, text):
        QtWidgets.QMessageBox.information(self, title, text)

    def _on_primary_clicked(self):
        exe = self._selected_exe
        if exe:
            self.request_action(exe)

    def _on_item_clicked(self, index):
        if not index.isValid() or index.column() != COL_ACTION:
            return
        if index.parent().isValid():
            # Subprocess rows carry no action; only application rows do.
            return
        item = self.table.topLevelItem(index.row())
        if item is None:
            return
        exe = item.data(COL_APP, QtCore.Qt.UserRole)
        row_data = self._rows_by_exe.get(exe)
        if row_data is not None:
            self.request_action(exe, row_data["state"].primary_action)

    def _on_selection_changed(self):
        exe = self._current_exe()
        if exe != self._selected_exe:
            self._selected_exe = exe
        self._refresh_detail(conn=None, rescan_pids=True)

    def _on_context_menu(self, position):
        item = self.table.itemAt(position)
        if item is None:
            return
        # Right-clicking a subprocess row acts on its owning application.
        while item.parent() is not None:
            item = item.parent()
        exe = item.data(COL_APP, QtCore.Qt.UserRole)
        row_data = self._rows_by_exe.get(exe)
        if row_data is None:
            return
        state = row_data["state"]
        menu = QtWidgets.QMenu(self)
        action = state.primary_action
        menu.addAction(
            "{0} «{1}»".format(rule_helpers.ACTION_LABELS[action], row_data["comm"]),
            lambda: self.request_action(exe, action),
        )
        menu.addAction("Ver reglas", lambda: self._show_rules(exe))
        menu.exec_(self.table.viewport().mapToGlobal(position))

    def _on_view_rules_clicked(self):
        if self._selected_exe:
            self._show_rules(self._selected_exe)

    def _on_show_dependencies(self):
        # Lazy import: the dependency dialog is only needed on demand.
        from traffic_depmap import DependencyMapDialog

        dialog = getattr(self, "_deps_dialog", None)
        if dialog is None:
            dialog = DependencyMapDialog(self)
            self._deps_dialog = dialog
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _on_show_connections(self):
        # Lazy import: the connection monitor is only needed on demand.
        from traffic_connview import ConnectionsDialog

        dialog = getattr(self, "_conns_dialog", None)
        if dialog is None:
            dialog = ConnectionsDialog(self)
            self._conns_dialog = dialog
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _on_show_profiles(self):
        # Lazy import: the profiles dialog is only needed on demand.
        from traffic_profileview import ProfilesDialog

        dialog = getattr(self, "_profiles_dialog", None)
        if dialog is None:
            dialog = ProfilesDialog(self)
            self._profiles_dialog = dialog
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _show_rules(self, exe):
        matched = rule_helpers.matching_rules(exe, self._records)
        state = self._state_for(exe)
        lines = ["Aplicación: {0}".format(exe), "Estado: {0}".format(state.label), ""]
        if matched:
            lines.append("Reglas que coinciden (en orden de prioridad):")
            for record in matched:
                source = record.get("source_file") or record.get("source") or ""
                lines.append(
                    "- {0} [{1}] {2}".format(
                        record.get("name") or "?",
                        record.get("action") or "?",
                        source,
                    )
                )
        else:
            lines.append("No hay reglas explícitas que coincidan: aplica el perfil por defecto.")
        self._info("Reglas de OpenSnitch", "\n".join(lines))

    def _on_notification_reply(self, _addr, reply):
        try:
            ok = reply.code == ui_pb2.OK
        except Exception:
            ok = False
        if ok:
            self.status_label.setText("OpenSnitch confirmó el cambio de regla.")
        else:
            self.status_label.setText(
                "OpenSnitch rechazó el cambio: {0}".format(getattr(reply, "data", ""))
            )

    # -------------------------------------------------------------- events
    def _on_mode_changed(self, _index):
        self._apply_mode_widgets()
        self.refresh(rescan_pids=False)

    def _on_date_changed(self, _date):
        if self._mode() == "custom":
            self.refresh(rescan_pids=False)

    def _on_timer(self):
        if not self.isVisible():
            return
        try:
            self.refresh(rescan_pids=False)
        except Exception:
            pass

    def showEvent(self, event):
        try:
            super().showEvent(event)
        except Exception:
            pass
        try:
            interval = 2000 if self._mode() == "live" else 15000
            self._timer.start(interval)
            QtCore.QTimer.singleShot(0, lambda: self.refresh(rescan_pids=True))
        except Exception:
            pass

    def hideEvent(self, event):
        try:
            self._timer.stop()
        except Exception:
            pass
        try:
            super().hideEvent(event)
        except Exception:
            pass
