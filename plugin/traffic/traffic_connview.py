"""Connection monitor dialog: which apps are trying to connect.

Reads OpenSnitch's connection log and shows, per application, where it is
connecting and whether the connection was allowed or denied, with one-click
allow/block that reuses the main Consumo tab's rule mechanism.  This is the
friendly alternative to OpenSnitch's raw rules/events.
"""

from __future__ import annotations

import os

from PyQt5 import QtCore, QtWidgets

import traffic_connections as conn_log
import traffic_rules

COL_APP = 0
COL_PROTO = 1
COL_COUNT = 2
COL_STATE = 3
COL_ACTION = 4
COL_TIME = 5

HEADERS = ["Aplicación / destino", "Proto", "Conexiones", "Estado", "Acción", "Hora"]


class ConnectionsDialog(QtWidgets.QDialog):
    """Expandable list of applications attempting connections."""

    def __init__(self, controller=None, store_factory=None):
        # controller: the TrafficDialog that owns request_action/state_for.
        # It is also the Qt parent in production; tests pass a non-widget fake,
        # so only use it as the Qt parent when it really is a widget.
        qt_parent = controller if isinstance(controller, QtWidgets.QWidget) else None
        super().__init__(qt_parent)
        self.setWindowTitle("Conexiones — aplicaciones intentando conectar")
        self.resize(820, 540)
        self._controller = controller
        # Injectable store factory (tests pass a fake); default reads the live DB.
        self._store_factory = store_factory or conn_log.connections_store

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)

        info = QtWidgets.QLabel(
            "Aplicaciones que intentaron conectarse (según el firewall). "
            "Desplegá una para ver a dónde conecta. Permitir/Bloquear crea una "
            "regla para esa aplicación.",
            self,
        )
        info.setWordWrap(True)
        root.addWidget(info)

        controls = QtWidgets.QHBoxLayout()
        self.refresh_button = QtWidgets.QPushButton("Actualizar", self)
        self.refresh_button.clicked.connect(self.refresh)
        controls.addWidget(self.refresh_button)
        controls.addStretch(1)
        self.status_label = QtWidgets.QLabel("", self)
        self.status_label.setStyleSheet("color: palette(mid);")
        controls.addWidget(self.status_label, 1)
        root.addLayout(controls)

        self.tree = QtWidgets.QTreeWidget(self)
        self.tree.setColumnCount(len(HEADERS))
        self.tree.setHeaderLabels(HEADERS)
        self.tree.setIndentation(18)
        self.tree.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.tree.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)
        header = self.tree.header()
        header.setSectionResizeMode(COL_APP, QtWidgets.QHeaderView.Stretch)
        for col in (COL_PROTO, COL_COUNT, COL_STATE, COL_ACTION, COL_TIME):
            header.setSectionResizeMode(col, QtWidgets.QHeaderView.Interactive)
        self.tree.setColumnWidth(COL_PROTO, 70)
        self.tree.setColumnWidth(COL_COUNT, 90)
        self.tree.setColumnWidth(COL_STATE, 150)
        self.tree.setColumnWidth(COL_ACTION, 100)
        self.tree.setColumnWidth(COL_TIME, 150)
        self.tree.clicked.connect(self._on_item_clicked)
        root.addWidget(self.tree, 1)

        self.refresh()

    # ------------------------------------------------------------------ data
    def refresh(self):
        expanded = self._expanded_apps()
        self.tree.clear()
        try:
            store = self._store_factory()
            groups = store.by_app(limit=400)
        except Exception:
            groups = []
        for group in groups:
            self.tree.addTopLevelItem(self._make_app_item(group))
        self._restore_expanded(expanded)
        self.status_label.setText(
            "{0} aplicaciones".format(len(groups)) if groups
            else "Sin conexiones registradas"
        )

    def _make_app_item(self, group):
        exe = group["process"]
        item = QtWidgets.QTreeWidgetItem()
        name = os.path.basename(exe) or exe
        item.setText(COL_APP, name)
        item.setToolTip(COL_APP, exe)
        item.setData(COL_APP, QtCore.Qt.UserRole, exe)
        item.setText(COL_COUNT, str(group["count"]))
        state = self._controller.state_for(exe) if self._controller is not None else None
        if state is not None:
            action_label = traffic_rules.ACTION_LABELS.get(
                state.primary_action, state.primary_action
            )
            item.setText(COL_STATE, state.label)
            item.setText(COL_ACTION, action_label)
            item.setToolTip(
                COL_ACTION,
                "Haz clic para {0} esta aplicación".format(action_label.lower()),
            )
        # Child rows: the individual connections (newest first).
        for conn in group["connections"]:
            child = QtWidgets.QTreeWidgetItem()
            dest = conn.get("destination") or "?"
            port = conn.get("dst_port")
            if port:
                dest = "{0}:{1}".format(dest, port)
            child.setText(COL_APP, dest)
            child.setToolTip(COL_APP, conn.get("dst_ip") or dest)
            child.setText(COL_PROTO, conn.get("protocol", ""))
            outcome = "Permitida" if conn.get("allowed") else "Bloqueada"
            child.setText(COL_STATE, outcome)
            child.setText(COL_TIME, conn.get("time", ""))
            item.addChild(child)
        if item.childCount() > 0:
            item.setExpanded(True)
        return item

    # ------------------------------------------------------- interaction
    def _on_item_clicked(self, index):
        if not index.isValid() or index.column() != COL_ACTION:
            return
        if index.parent().isValid():
            return  # connection detail rows carry no action
        item = self.tree.topLevelItem(index.row())
        if item is None:
            return
        exe = item.data(COL_APP, QtCore.Qt.UserRole)
        if not exe or self._controller is None:
            return
        changed = self._controller.request_action(exe, comm=item.text(COL_APP))
        if changed:
            self.refresh()

    def _on_context_menu(self, position):
        item = self.tree.itemAt(position)
        if item is None:
            return
        while item.parent() is not None:
            item = item.parent()
        exe = item.data(COL_APP, QtCore.Qt.UserRole)
        if not exe or self._controller is None:
            return
        state = self._controller.state_for(exe)
        menu = QtWidgets.QMenu(self)
        action_label = traffic_rules.ACTION_LABELS.get(
            state.primary_action, state.primary_action
        )
        menu.addAction(
            "{0} «{1}»".format(action_label, item.text(COL_APP)),
            lambda: (self._controller.request_action(exe, comm=item.text(COL_APP)),
                     self.refresh()),
        )
        menu.exec_(self.tree.viewport().mapToGlobal(position))

    # ------------------------------------------------------- expansion state
    def _expanded_apps(self):
        names = set()
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            if item.isExpanded():
                names.add(item.data(COL_APP, QtCore.Qt.UserRole))
        return names

    def _restore_expanded(self, names):
        if not names:
            return
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            if item.data(COL_APP, QtCore.Qt.UserRole) in names and item.childCount() > 0:
                item.setExpanded(True)