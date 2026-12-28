"""Dependency map dialog: running applications and the services they use.

Shows the live process tree grouped by application so the user can see which
apps/services are linked (and spot when an app depends on another service to
reach the internet).  Built from a /proc scan on the UI side, so it works
without the opensnitchd daemon.
"""

from __future__ import annotations

from PyQt5 import QtCore, QtWidgets

import traffic_deptree as deptree

COL_NAME = 0
COL_PID = 1
COL_UID = 2
COL_EXE = 3

HEADERS = ["Aplicación / servicio", "PID", "UID", "Ruta"]


class DependencyMapDialog(QtWidgets.QDialog):
    """Expandable tree of running applications and their subprocesses."""

    def __init__(self, parent=None, scanner=None):
        super().__init__(parent)
        self.setWindowTitle("Mapa de dependencias")
        self.resize(780, 540)
        # Injectable process scanner (tests pass a fake; default reads /proc).
        self._scanner = scanner or deptree.scan_processes

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)

        info = QtWidgets.QLabel(
            "Aplicaciones y servicios en ejecución, agrupados por aplicación. "
            "Desplegá una aplicación para ver los subprocesos de los que se "
            "sirve.",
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
        header = self.tree.header()
        header.setSectionResizeMode(COL_NAME, QtWidgets.QHeaderView.Stretch)
        for col in (COL_PID, COL_UID, COL_EXE):
            header.setSectionResizeMode(col, QtWidgets.QHeaderView.Interactive)
        self.tree.setColumnWidth(COL_PID, 80)
        self.tree.setColumnWidth(COL_UID, 70)
        self.tree.setColumnWidth(COL_EXE, 240)
        root.addWidget(self.tree, 1)

        self.refresh()

    # ------------------------------------------------------------------ data
    def refresh(self):
        """Rescan /proc and rebuild the tree, preserving expansion state."""
        expanded = self._expanded_names()
        self.tree.clear()
        try:
            procs = self._scanner()
        except Exception:
            procs = []
        trees = deptree.build_app_trees(procs)
        for node in trees:
            item = self._make_item(node)
            self.tree.addTopLevelItem(item)
            # Expand top-level applications by default so the app -> service
            # relationships are visible at a glance.
            if item.childCount() > 0:
                item.setExpanded(True)
        self._restore_expanded(expanded)
        self.status_label.setText("{0} aplicaciones".format(len(trees)))

    def _make_item(self, node):
        item = QtWidgets.QTreeWidgetItem()
        item.setText(COL_NAME, node.label)
        item.setToolTip(COL_NAME, node.exe or node.label)
        item.setData(COL_NAME, QtCore.Qt.UserRole, node.pid)
        item.setText(COL_PID, str(node.pid))
        item.setText(COL_UID, str(node.uid))
        item.setText(COL_EXE, node.exe)
        for col in (COL_PID, COL_UID):
            item.setTextAlignment(col, QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter)
        for child in node.children:
            item.addChild(self._make_item(child))
        return item

    # ------------------------------------------------------- expansion state
    def _expanded_names(self):
        names = set()

        def walk(item):
            if item.isExpanded():
                names.add(item.text(COL_NAME))
            for i in range(item.childCount()):
                walk(item.child(i))

        for i in range(self.tree.topLevelItemCount()):
            walk(self.tree.topLevelItem(i))
        return names

    def _restore_expanded(self, names):
        if not names:
            return

        def walk(item):
            if item.text(COL_NAME) in names and item.childCount() > 0:
                item.setExpanded(True)
            for i in range(item.childCount()):
                walk(item.child(i))

        for i in range(self.tree.topLevelItemCount()):
            walk(self.tree.topLevelItem(i))