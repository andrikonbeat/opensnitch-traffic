"""Profiles dialog: switch between named allowlists.

Each profile is a named set of allowed applications.  Activating one only
reconciles the UI-managed allow rules (060-ui-allow-*); the deny-by-default
action and the base /etc rules (VPN, DNS, terminals) are never touched, so
switching can never lock the user out.

The core operations (``_save_current_as``, ``_activate``, ``_delete``) are kept
separate from the UI prompts so they can be unit tested with a fake controller.
"""

from __future__ import annotations

from PyQt5 import QtCore, QtWidgets

import traffic_profiles as tp
import traffic_rules as rule_helpers


class ProfilesDialog(QtWidgets.QDialog):
    def __init__(self, controller=None, profiles_path=None):
        # controller: the TrafficDialog owning the backend + refresh().
        qt_parent = controller if isinstance(controller, QtWidgets.QWidget) else None
        super().__init__(qt_parent)
        self.setWindowTitle("Perfiles — lista de aplicaciones permitidas")
        self.resize(560, 420)
        self._controller = controller
        self._path = profiles_path or tp.default_profiles_path()

        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)

        info = QtWidgets.QLabel(
            "Cada perfil guarda qué aplicaciones están permitidas. Activar un "
            "perfil solo ajusta las reglas de la interfaz; el firewall sigue "
            "siendo deny-by-default y las apps críticas (VPN, DNS) nunca se tocan.",
            self,
        )
        info.setWordWrap(True)
        root.addWidget(info)

        self.list_widget = QtWidgets.QListWidget(self)
        root.addWidget(self.list_widget, 1)

        buttons = QtWidgets.QHBoxLayout()
        self.save_button = QtWidgets.QPushButton("Guardar actual…", self)
        self.save_button.clicked.connect(self._on_save_current)
        buttons.addWidget(self.save_button)
        self.activate_button = QtWidgets.QPushButton("Activar", self)
        self.activate_button.clicked.connect(self._on_activate)
        buttons.addWidget(self.activate_button)
        self.delete_button = QtWidgets.QPushButton("Borrar", self)
        self.delete_button.clicked.connect(self._on_delete)
        buttons.addWidget(self.delete_button)
        buttons.addStretch(1)
        root.addLayout(buttons)

        self.status_label = QtWidgets.QLabel("", self)
        self.status_label.setStyleSheet("color: palette(mid);")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        self.refresh()

    # ------------------------------------------------------------------ data
    def _backend(self):
        return getattr(self._controller, "_backend", None)

    def _records(self):
        backend = self._backend()
        if backend is None:
            return []
        try:
            return backend.rule_records()
        except Exception:
            return []

    def refresh(self):
        self.list_widget.clear()
        profiles = tp.load_profiles(self._path)
        for name in sorted(profiles):
            count = len(profiles[name].get("apps", []))
            item = QtWidgets.QListWidgetItem(
                "{0}  ({1} apps)".format(name, count)
            )
            item.setData(QtCore.Qt.UserRole, name)
            self.list_widget.addItem(item)
        if not profiles:
            self.status_label.setText(
                "No hay perfiles. Permití apps y usá «Guardar actual…»."
            )

    def _selected_name(self):
        item = self.list_widget.currentItem()
        return item.data(QtCore.Qt.UserRole) if item is not None else None

    # ------------------------------------------------------- core operations
    def _save_current_as(self, name):
        """Snapshot the current UI-allowed apps into profile ``name``."""
        name = (name or "").strip()
        if not name:
            return False
        apps = tp.snapshot_current(self._records())
        profiles = tp.load_profiles(self._path)
        profiles[name] = tp.new_profile_entry(apps)
        tp.save_profiles(profiles, self._path)
        self.status_label.setText(
            "Perfil «{0}» guardado con {1} apps.".format(name, len(apps))
        )
        self.refresh()
        return True

    def _activate(self, name):
        """Reconcile UI allow rules to match profile ``name``."""
        profiles = tp.load_profiles(self._path)
        profile = profiles.get(name)
        if profile is None:
            return False
        backend = self._backend()
        if backend is None:
            self.status_label.setText("Sin nodo de OpenSnitch conectado.")
            return False

        def add_allow(exe):
            from opensnitch import proto as _proto
            ui_pb2, _ = _proto.import_()
            rule = rule_helpers.build_rule(exe, "allow", ui_pb2)
            ok, message = backend.add_rule(rule)
            if not ok:
                raise RuntimeError(message)

        def delete_rule(rule_name):
            ok, message = backend.delete_rule(rule_name)
            if not ok:
                raise RuntimeError(message)

        added, deleted = tp.reconcile_allowlist(
            profile.get("apps", []), self._records(), add_allow, delete_rule
        )
        if self._controller is not None and hasattr(self._controller, "refresh"):
            self._controller.refresh(rescan_pids=True)
        self.status_label.setText(
            "Perfil «{0}» activado: {1} permitidas, {2} quitadas.".format(
                name, len(added), len(deleted)
            )
        )
        self.refresh()
        return True

    def _delete(self, name):
        profiles = tp.load_profiles(self._path)
        if name not in profiles:
            return False
        del profiles[name]
        tp.save_profiles(profiles, self._path)
        self.status_label.setText("Perfil «{0}» borrado.".format(name))
        self.refresh()
        return True

    # ------------------------------------------------------------ UI prompts
    def _on_save_current(self):
        name, ok = QtWidgets.QInputDialog.getText(
            self, "Guardar perfil", "Nombre del perfil:"
        )
        if ok and name.strip():
            self._save_current_as(name)

    def _on_activate(self):
        name = self._selected_name()
        if name:
            self._activate(name)

    def _on_delete(self):
        name = self._selected_name()
        if not name:
            return
        answer = QtWidgets.QMessageBox.question(
            self, "Borrar perfil",
            "¿Borrar el perfil «{0}»? (No borra las reglas activas)".format(name),
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        )
        if answer == QtWidgets.QMessageBox.Yes:
            self._delete(name)