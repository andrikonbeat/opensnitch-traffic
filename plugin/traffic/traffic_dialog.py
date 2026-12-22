"""Qt widget and OpenSnitch glue for the per-application traffic monitor.

Can be used either as a tab inside the StatsDialog ``tabWidget`` or as a
standalone dialog window (``standalone=True``).
"""

from __future__ import annotations

import os
import sqlite3
import sys
from datetime import date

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
import traffic_procscan as procscan  # noqa: E402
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

DETAIL_HEADERS = ["Fecha", "Descarga", "Subida", "Total"]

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
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(2)
        self.title_label = QtWidgets.QLabel(title, self)
        font = self.title_label.font()
        font.setBold(True)
        self.title_label.setFont(font)
        self.value_label = QtWidgets.QLabel("-", self)
        self.value_label.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        self.detail_label = QtWidgets.QLabel("", self)
        self.detail_label.setStyleSheet("color: palette(mid);")
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.detail_label)

    def set_value(self, value, detail=""):
        self.value_label.setText(value)
        self.detail_label.setText(detail)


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
        self._pids_cache = {}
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
        self.card_today = _SummaryCard("Hoy", self)
        self.card_month = _SummaryCard("Mes actual", self)
        self.card_range = _SummaryCard("Rango seleccionado", self)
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

        self.status_label = QtWidgets.QLabel("", self)
        self.status_label.setStyleSheet("color: palette(mid);")
        controls.addWidget(self.status_label, 1)
        root.addLayout(controls)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Vertical, self)
        root.addWidget(splitter, 1)

        self.table = QtWidgets.QTableWidget(self)
        self.table.setColumnCount(len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        self.table.cellClicked.connect(self._on_cell_clicked)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(COL_APP, QtWidgets.QHeaderView.Stretch)
        for col in range(1, len(HEADERS)):
            header.setSectionResizeMode(col, QtWidgets.QHeaderView.ResizeToContents)
        self.table.horizontalHeaderItem(COL_ACTION).setToolTip(
            "Haz clic en la celda de acción para bloquear, permitir o desbloquear la aplicación"
        )
        splitter.addWidget(self.table)

        detail = QtWidgets.QWidget(self)
        detail_layout = QtWidgets.QVBoxLayout(detail)
        detail_layout.setContentsMargins(0, 6, 0, 0)

        # Collapsible detail section (collapsed by default)
        detail_header = QtWidgets.QHBoxLayout()
        self.detail_toggle = QtWidgets.QToolButton(self)
        self.detail_toggle.setText("Ver detalle")
        self.detail_toggle.setCheckable(True)
        self.detail_toggle.setChecked(False)  # Collapsed by default
        self.detail_toggle.setArrowType(QtCore.Qt.RightArrow)
        self.detail_toggle.clicked.connect(self._on_detail_toggle)
        detail_header.addWidget(self.detail_toggle)
        detail_header.addStretch(1)
        detail_layout.addLayout(detail_header)

        self.detail_content = QtWidgets.QWidget(self)
        self.detail_content.setVisible(False)  # Hidden by default
        content_layout = QtWidgets.QVBoxLayout(self.detail_content)
        content_layout.setContentsMargins(20, 4, 0, 4)
        content_layout.setSpacing(4)

        self.detail_exe = QtWidgets.QLabel("", self)
        self.detail_exe.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        self.detail_exe.setWordWrap(True)
        content_layout.addWidget(self.detail_exe)

        self.detail_meta = QtWidgets.QLabel("", self)
        self.detail_meta.setWordWrap(True)
        self.detail_meta.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        content_layout.addWidget(self.detail_meta)

        self.warning_label = QtWidgets.QLabel("", self)
        self.warning_label.setWordWrap(True)
        self.warning_label.setStyleSheet("color: #b26a00; font-weight: bold;")
        self.warning_label.setVisible(False)
        content_layout.addWidget(self.warning_label)

        self.daily_table = QtWidgets.QTableWidget(self)
        self.daily_table.setColumnCount(len(DETAIL_HEADERS))
        self.daily_table.setHorizontalHeaderLabels(DETAIL_HEADERS)
        self.daily_table.verticalHeader().setVisible(False)
        self.daily_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.daily_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.daily_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.daily_table.setMaximumHeight(140)
        content_layout.addWidget(self.daily_table)

        detail_layout.addWidget(self.detail_content)

        # Action buttons (always visible, outside the collapsible section)
        buttons = QtWidgets.QHBoxLayout()
        self.primary_button = QtWidgets.QPushButton("Acción", self)
        self.primary_button.setEnabled(False)
        self.primary_button.clicked.connect(self._on_primary_clicked)
        buttons.addWidget(self.primary_button)
        self.rules_button = QtWidgets.QPushButton("Ver reglas", self)
        self.rules_button.setEnabled(False)
        self.rules_button.clicked.connect(self._on_view_rules_clicked)
        buttons.addWidget(self.rules_button)
        buttons.addStretch(1)
        detail_layout.addLayout(buttons)

        splitter.addWidget(detail)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 2)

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
        self.date_from.setEnabled(is_custom)
        self.date_to.setEnabled(is_custom)
        self.from_label.setEnabled(is_custom)
        self.to_label.setEnabled(is_custom)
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
        today = date.today().isoformat()
        start_day, end_day = self._resolve_range()
        mode = self._mode()
        self._load_records()

        month_start, month_end = filters.month_bounds(today)

        rows = []
        live = {}
        live_totals = {"rx_rate": 0.0, "tx_rate": 0.0, "total_rate": 0.0}
        conn = None
        db_error = None
        try:
            conn = self._connect_db()
            today_totals = traffic_db.query_range_totals(conn, today, today)
            month_totals = traffic_db.query_range_totals(conn, month_start, month_end)
            range_totals = traffic_db.query_range_totals(conn, start_day, end_day)
            live = traffic_db.query_live(conn)
            live_totals = traffic_db.query_live_totals(conn)
            range_rows = traffic_db.query_range_by_app(conn, start_day, end_day)
        except (sqlite3.Error, OSError) as exc:
            db_error = exc
            today_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            month_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            range_totals = {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 0}
            range_rows = []

        self._fill_summary(
            today_totals, month_totals, range_totals, live_totals,
            start_day, end_day, mode,
        )

        rows = self._build_rows(range_rows, live, mode)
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

    def _fill_summary(self, today_totals, month_totals, range_totals, live_totals,
                      start_day, end_day, mode):
        self.card_today.set_value(
            traffic_db.format_bytes(today_totals["total_bytes"]),
            "↓ {0}  ↑ {1}".format(
                traffic_db.format_bytes(today_totals["rx_bytes"]),
                traffic_db.format_bytes(today_totals["tx_bytes"]),
            ),
        )
        self.card_month.set_value(
            traffic_db.format_bytes(month_totals["total_bytes"]),
            "↓ {0}  ↑ {1}".format(
                traffic_db.format_bytes(month_totals["rx_bytes"]),
                traffic_db.format_bytes(month_totals["tx_bytes"]),
            ),
        )
        range_title = filters.MODE_LABELS.get(mode, "Rango")
        if mode == "custom":
            range_title = "Rango {0} → {1}".format(start_day, end_day)
        self.card_range.title_label.setText(range_title)
        self.card_range.set_value(
            traffic_db.format_bytes(range_totals["total_bytes"]),
            "↓ {0}  ↑ {1} ({2} → {3})".format(
                traffic_db.format_bytes(range_totals["rx_bytes"]),
                traffic_db.format_bytes(range_totals["tx_bytes"]),
                start_day,
                end_day,
            ),
        )
        self.card_live.set_value(
            traffic_db.format_rate(live_totals["total_rate"]),
            "↓ {0}  ↑ {1}".format(
                traffic_db.format_rate(live_totals["rx_rate"]),
                traffic_db.format_rate(live_totals["tx_rate"]),
            ),
        )

    def _build_rows(self, range_rows, live, mode):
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
                })
            rows.sort(key=lambda row: (-row["rate"], -row["total_bytes"], row["exe"]))
        else:
            rows.sort(key=lambda row: (-row["total_bytes"], row["exe"]))
        return rows

    def _fill_table(self, rows, mode):
        selected = self._selected_exe
        self.table.blockSignals(True)
        try:
            self.table.clearContents()
            self.table.setRowCount(len(rows))
            state_colors = {
                rule_helpers.STATE_ALLOWED: QtGui.QColor("#1a7f37"),
                rule_helpers.STATE_BLOCKED_UI: QtGui.QColor("#cf222e"),
                rule_helpers.STATE_BLOCKED_PROFILE: QtGui.QColor("#9a6700"),
            }
            for row_index, row in enumerate(rows):
                state = row["state"]
                app_item = QtWidgets.QTableWidgetItem(row["comm"])
                app_item.setData(QtCore.Qt.UserRole, row["exe"])
                app_item.setToolTip(row["exe"])
                self.table.setItem(row_index, COL_APP, app_item)

                self._set_numeric(row_index, COL_DOWN, traffic_db.format_bytes(row["rx_bytes"]))
                self._set_numeric(row_index, COL_UP, traffic_db.format_bytes(row["tx_bytes"]))
                self._set_numeric(row_index, COL_TOTAL, traffic_db.format_bytes(row["total_bytes"]))
                if mode == "live":
                    rate_text = "↓ {0}  ↑ {1}".format(
                        traffic_db.format_rate(row["rx_rate"]),
                        traffic_db.format_rate(row["tx_rate"]),
                    )
                else:
                    rate_text = "—"
                self._set_numeric(row_index, COL_RATE, rate_text)

                state_item = QtWidgets.QTableWidgetItem(state.label)
                state_item.setForeground(state_colors.get(state.state, QtGui.QColor("#57606a")))
                state_item.setToolTip(self._state_tooltip(state))
                self.table.setItem(row_index, COL_STATE, state_item)

                action = state.primary_action
                action_item = QtWidgets.QTableWidgetItem(rule_helpers.ACTION_LABELS[action])
                action_item.setToolTip(
                    "Haz clic para {0} esta aplicación (solo afecta conexiones nuevas)".format(
                        rule_helpers.ACTION_LABELS[action].lower()
                    )
                )
                self.table.setItem(row_index, COL_ACTION, action_item)

            if selected and selected in self._rows_by_exe:
                for row_index, row in enumerate(rows):
                    if row["exe"] == selected:
                        self.table.selectRow(row_index)
                        break
        finally:
            self.table.blockSignals(False)

    def _set_numeric(self, row_index, column, text):
        item = QtWidgets.QTableWidgetItem(text)
        item.setTextAlignment(QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter)
        self.table.setItem(row_index, column, item)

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
        row = items[0].row()
        app_item = self.table.item(row, COL_APP)
        if app_item is not None:
            return app_item.data(QtCore.Qt.UserRole)
        return None

    def _refresh_detail(self, conn, rescan_pids=False, start_day=None, end_day=None):
        exe = self._selected_exe
        if not exe or exe not in self._rows_by_exe:
            self.detail_exe.setText("")
            self.detail_meta.setText("")
            self.warning_label.setVisible(False)
            self.daily_table.setRowCount(0)
            self.primary_button.setEnabled(False)
            self.rules_button.setEnabled(False)
            return

        row = self._rows_by_exe[exe]
        state = row["state"]
        if start_day is None or end_day is None:
            start_day, end_day = self._resolve_range()

        # The table row already shows name/state/totals, so this section only
        # holds information that is not visible elsewhere: full executable
        # path, PIDs, matched rules and the per-day breakdown.
        self.detail_exe.setText(exe)
        pids = self._pids_cache.get(exe)
        if pids is None or rescan_pids:
            pids = procscan.find_pids_for_exe(exe)
            self._pids_cache[exe] = pids
        matched = rule_helpers.matching_rules(exe, self._records)
        meta_parts = [
            "PID(s): {0}".format(", ".join(str(pid) for pid in pids) if pids else "no está en ejecución"),
            "Reglas coincidentes: {0}".format(len(matched)),
        ]
        if state.allow_rule:
            meta_parts.append("Regla de permiso: {0}".format(state.allow_rule))
        if state.ui_deny:
            meta_parts.append("Regla de bloqueo: {0}".format(state.ui_deny))
        self.detail_meta.setText("  ·  ".join(meta_parts))

        warning = rule_helpers.critical_warning(exe, row["comm"])
        if warning:
            self.warning_label.setText("⚠ Atención: " + warning + ".")
            self.warning_label.setVisible(True)
        else:
            self.warning_label.setVisible(False)

        self._fill_daily(exe, start_day, end_day)

        action = state.primary_action
        self.primary_button.setText(rule_helpers.ACTION_LABELS[action])
        self.primary_button.setEnabled(True)
        self.rules_button.setEnabled(bool(matched))

    def _fill_daily(self, exe, start_day, end_day):
        self.daily_table.setRowCount(0)
        rows = []
        conn = None
        try:
            conn = self._connect_db()
            rows = traffic_db.query_app_daily(conn, exe, start_day, end_day)
        except (sqlite3.Error, OSError):
            rows = []
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
        self.daily_table.setRowCount(len(rows))
        for row_index, item in enumerate(rows):
            self.daily_table.setItem(row_index, 0, QtWidgets.QTableWidgetItem(item["day"]))
            for col, key in ((1, "rx_bytes"), (2, "tx_bytes"), (3, "total_bytes")):
                cell = QtWidgets.QTableWidgetItem(traffic_db.format_bytes(item[key]))
                cell.setTextAlignment(QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter)
                self.daily_table.setItem(row_index, col, cell)

    # -------------------------------------------------------------- actions
    def _on_detail_toggle(self):
        """Toggle the collapsible detail section."""
        expanded = self.detail_toggle.isChecked()
        self.detail_toggle.setArrowType(
            QtCore.Qt.DownArrow if expanded else QtCore.Qt.RightArrow
        )
        self.detail_content.setVisible(expanded)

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

    def request_action(self, exe, action=None):
        if not exe:
            return False
        row = self._rows_by_exe.get(exe)
        if row is None:
            return False
        state = row["state"]
        if action is None:
            action = state.primary_action
        label = rule_helpers.ACTION_LABELS.get(action, action)
        warning = rule_helpers.critical_warning(exe, row.get("comm", ""))
        lines = []
        if warning:
            lines.append("⚠ Atención: {0}.".format(warning))
            lines.append("")
        lines.append("¿{0} «{1}»?".format(label, row.get("comm") or exe))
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

    def _on_cell_clicked(self, row, column):
        if column != COL_ACTION:
            return
        app_item = self.table.item(row, COL_APP)
        if app_item is None:
            return
        exe = app_item.data(QtCore.Qt.UserRole)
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
        row = item.row()
        app_item = self.table.item(row, COL_APP)
        if app_item is None:
            return
        exe = app_item.data(QtCore.Qt.UserRole)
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
