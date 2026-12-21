"""Offscreen smoke tests for the traffic dialog and OpenSnitch plugin glue."""

import os
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_DIR = os.path.join(ROOT, "plugin", "traffic")
COMMON_DIR = os.path.join(ROOT, "common")
for _path in (PLUGIN_DIR, COMMON_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

try:
    from PyQt5 import QtWidgets

    import traffic_dialog
    import traffic_rules as rule_helpers
    import traffic as traffic_plugin
    from opensnitch_traffic import db as traffic_db

    _UI_AVAILABLE = True
except Exception as exc:  # pragma: no cover - environment without OpenSnitch/Qt
    _UI_AVAILABLE = False
    _UI_IMPORT_ERROR = exc


EXE_FIREFOX = "/usr/lib/firefox/firefox"
EXE_GHOSTTY = "/usr/bin/ghostty"


class FakeBackend:
    def __init__(self, records=None):
        self._records = records or []
        self.added = []
        self.deleted = []

    def node_addr(self):
        return "unix:/tmp/test.sock"

    def rule_records(self):
        return list(self._records)

    def add_rule(self, rule):
        self.added.append(rule)
        self._records = list(self._records) + [{
            "name": rule.name,
            "description": rule.description,
            "enabled": True,
            "precedence": True,
            "action": rule.action,
            "duration": rule.duration,
            "operator_type": rule.operator.type,
            "operator_operand": rule.operator.operand,
            "operator_data": rule.operator.data,
            "operator_sensitive": False,
            "operator_list": None,
            "source": "db",
            "source_file": "",
        }]
        return True, "added " + rule.name

    def delete_rule(self, name):
        self.deleted.append(name)
        self._records = [r for r in self._records if r.get("name") != name]
        return True, "deleted " + name


def _record(name, action, exe):
    return {
        "name": name,
        "description": rule_helpers.MANAGED_DESCRIPTION,
        "enabled": True,
        "precedence": True,
        "action": action,
        "duration": "always",
        "operator_type": "simple",
        "operator_operand": "process.path",
        "operator_data": exe,
        "operator_sensitive": False,
        "operator_list": None,
        "source": "db",
        "source_file": "",
    }


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available: {0}".format(
    "" if _UI_AVAILABLE else _UI_IMPORT_ERROR))
class TrafficDialogSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "usage.sqlite")
        conn = traffic_db.connect(self.db_path)
        store = traffic_db.Store(conn)
        now = time.time()
        store.record_events(
            [SimpleNamespace(exe=EXE_FIREFOX, comm="firefox", uid=1000, rx=9000, tx=1000)],
            now - 86400,
            interval_seconds=1.0,
            prune=False,
        )
        store.record_events(
            [
                SimpleNamespace(exe=EXE_FIREFOX, comm="firefox", uid=1000, rx=4096, tx=1024),
                SimpleNamespace(exe=EXE_GHOSTTY, comm="ghostty", uid=1000, rx=512, tx=0),
            ],
            now,
            interval_seconds=1.0,
        )
        conn.close()
        self.records = [
            _record("100-allow-ghostty", "allow", EXE_GHOSTTY),
        ]
        self.backend = FakeBackend(list(self.records))
        self.dialog = traffic_dialog.TrafficDialog(backend=self.backend, db_path=self.db_path)

    def tearDown(self):
        self.dialog.close()
        self.dialog.deleteLater()
        self.app.processEvents()
        self.tmpdir.cleanup()

    def test_refresh_live_mode_lists_apps_and_rates(self):
        self.dialog.refresh(rescan_pids=True)
        self.assertEqual(self.dialog.table.rowCount(), 2)
        # firefox has higher live rate -> first row
        first_exe = self.dialog.table.item(0, traffic_dialog.COL_APP).data(
            traffic_dialog.QtCore.Qt.UserRole
        )
        self.assertEqual(first_exe, EXE_FIREFOX)
        self.assertEqual(
            self.dialog.table.item(0, traffic_dialog.COL_ACTION).text(), "Permitir"
        )
        # ghostty is allowed by profile -> block action
        exe_by_row = {
            self.dialog.table.item(r, traffic_dialog.COL_APP).data(
                traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.rowCount())
        }
        ghostty_row = exe_by_row[EXE_GHOSTTY]
        self.assertEqual(
            self.dialog.table.item(ghostty_row, traffic_dialog.COL_ACTION).text(), "Bloquear"
        )
        self.assertEqual(
            self.dialog.table.item(ghostty_row, traffic_dialog.COL_STATE).text(), "Permitida"
        )
        self.assertIn("KiB", self.dialog.card_today.value_label.text())
        self.assertIn("/s", self.dialog.card_live.value_label.text())

    def test_selection_populates_detail_and_daily_breakdown(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.item(r, traffic_dialog.COL_APP).data(
                traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.rowCount())
        }
        self.dialog.table.selectRow(exe_by_row[EXE_FIREFOX])
        self.app.processEvents()
        self.assertIn(EXE_FIREFOX, self.dialog.detail_title.text())
        self.assertIn("Estado: Bloqueada (perfil)", self.dialog.detail_meta.text())
        self.assertEqual(self.dialog.primary_button.text(), "Permitir")
        self.assertEqual(self.dialog.daily_table.rowCount(), 1)

    def test_apply_action_block_creates_deny_and_removes_allow(self):
        self.backend._records.append(
            _record(rule_helpers.allow_rule_name(EXE_GHOSTTY), "allow", EXE_GHOSTTY)
        )
        records = self.backend.rule_records()
        state = rule_helpers.classify_app(EXE_GHOSTTY, records)
        self.assertEqual(state.ui_allow, rule_helpers.allow_rule_name(EXE_GHOSTTY))
        ok, _message, changed = self.dialog._apply_action(
            EXE_GHOSTTY, rule_helpers.ACTION_BLOCK, state
        )
        self.assertTrue(ok)
        self.assertTrue(changed)
        self.assertEqual(len(self.backend.added), 1)
        rule = self.backend.added[0]
        self.assertEqual(rule.name, rule_helpers.deny_rule_name(EXE_GHOSTTY))
        self.assertEqual(rule.action, "deny")
        self.assertEqual(self.backend.deleted, [rule_helpers.allow_rule_name(EXE_GHOSTTY)])

    def test_apply_action_allow_creates_allow_rule(self):
        state = rule_helpers.classify_app(EXE_FIREFOX, self.backend.rule_records())
        ok, _message, changed = self.dialog._apply_action(
            EXE_FIREFOX, rule_helpers.ACTION_ALLOW, state
        )
        self.assertTrue(ok and changed)
        rule = self.backend.added[0]
        self.assertEqual(rule.name, rule_helpers.allow_rule_name(EXE_FIREFOX))
        self.assertEqual(rule.action, "allow")

    def test_apply_action_unblock_deletes_deny(self):
        deny_name = rule_helpers.deny_rule_name(EXE_FIREFOX)
        self.backend._records.append(_record(deny_name, "deny", EXE_FIREFOX))
        state = rule_helpers.classify_app(EXE_FIREFOX, self.backend.rule_records())
        self.assertEqual(state.state, rule_helpers.STATE_BLOCKED_UI)
        ok, _message, changed = self.dialog._apply_action(
            EXE_FIREFOX, rule_helpers.ACTION_UNBLOCK, state
        )
        self.assertTrue(ok and changed)
        self.assertEqual(self.backend.deleted, [deny_name])

    def test_apply_action_unblock_without_ui_deny_fails(self):
        state = rule_helpers.classify_app(EXE_FIREFOX, self.backend.rule_records())
        ok, message, changed = self.dialog._apply_action(
            EXE_FIREFOX, rule_helpers.ACTION_UNBLOCK, state
        )
        self.assertFalse(ok)
        self.assertFalse(changed)
        self.assertIn("bloqueo", message)

    def test_request_action_confirmed(self):
        self.dialog.refresh(rescan_pids=True)
        self.dialog._confirm = lambda title, text: True
        changed = self.dialog.request_action(EXE_FIREFOX)
        self.assertTrue(changed)
        self.assertEqual(len(self.backend.added), 1)

    def test_request_action_declined(self):
        self.dialog.refresh(rescan_pids=True)
        self.dialog._confirm = lambda title, text: False
        changed = self.dialog.request_action(EXE_FIREFOX)
        self.assertFalse(changed)
        self.assertEqual(self.backend.added, [])

    def test_action_cell_click_blocks_allowed_app(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.item(r, traffic_dialog.COL_APP).data(
                traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.rowCount())
        }
        ghostty_row = exe_by_row[EXE_GHOSTTY]
        self.dialog.table.selectRow(ghostty_row)
        self.dialog._confirm = lambda title, text: True
        self.dialog._on_cell_clicked(ghostty_row, traffic_dialog.COL_ACTION)
        self.assertEqual(len(self.backend.added), 1)
        self.assertEqual(self.backend.added[0].action, "deny")

    def test_custom_range_filters_rows(self):
        index = self.dialog.mode_combo.findData("custom")
        self.dialog.mode_combo.setCurrentIndex(index)
        self.dialog.date_from.setDate(
            traffic_dialog.QtCore.QDate.fromString("2000-01-01", "yyyy-MM-dd")
        )
        self.dialog.date_to.setDate(
            traffic_dialog.QtCore.QDate.fromString("2000-01-02", "yyyy-MM-dd")
        )
        self.dialog.refresh(rescan_pids=False)
        self.assertEqual(self.dialog.table.rowCount(), 0)
        self.assertEqual(self.dialog.card_range.value_label.text(), "0 B")

    def test_missing_db_shows_message_without_crashing(self):
        dialog = traffic_dialog.TrafficDialog(
            backend=self.backend,
            db_path=os.path.join(self.tmpdir.name, "missing.sqlite"),
        )
        try:
            dialog.refresh(rescan_pids=False)
            self.assertEqual(dialog.table.rowCount(), 0)
            self.assertIn("Sin datos del colector", dialog.status_label.text())
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_critical_process_warning_shown_in_detail(self):
        conn = traffic_db.connect(self.db_path)
        traffic_db.Store(conn).record_events(
            [SimpleNamespace(exe="/usr/bin/opensnitchd", comm="opensnitchd", uid=0, rx=1024, tx=0)],
            time.time(),
            interval_seconds=1.0,
        )
        conn.close()
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.item(r, traffic_dialog.COL_APP).data(
                traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.rowCount())
        }
        self.assertIn("/usr/bin/opensnitchd", exe_by_row)
        self.dialog.table.selectRow(exe_by_row["/usr/bin/opensnitchd"])
        self.app.processEvents()
        self.assertIn("proceso crítico", self.dialog.warning_label.text())

    def test_context_menu_and_rules_dialog_do_not_crash(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.item(r, traffic_dialog.COL_APP).data(
                traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.rowCount())
        }
        self.dialog.table.selectRow(exe_by_row[EXE_GHOSTTY])
        self.dialog._selected_exe = EXE_GHOSTTY
        calls = []
        self.dialog._info = lambda title, text: calls.append((title, text))
        self.dialog._show_rules(EXE_GHOSTTY)
        self.assertEqual(len(calls), 1)
        self.assertIn("100-allow-ghostty", calls[0][1])


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available")
class NodeHelperTest(unittest.TestCase):
    def test_choose_node_prefers_unix(self):
        self.assertEqual(
            traffic_dialog.choose_node_key({"tcp:1.2.3.4:1": {}, "unix:/tmp/osui.sock": {}}),
            "unix:/tmp/osui.sock",
        )
        self.assertEqual(traffic_dialog.choose_node_key({"tcp:1.2.3.4:1": {}}), "tcp:1.2.3.4:1")
        self.assertIsNone(traffic_dialog.choose_node_key({}))

    def test_read_ui_rules_with_fake_query(self):
        class FakeRecord:
            def count(self):
                return 4

            def fieldName(self, index):
                return ["name", "action", "enabled", "operator_data"][index]

        class FakeQuery:
            def __init__(self):
                self._rows = [
                    ("050-ui-deny-x", "deny", "True", "/usr/bin/x"),
                    ("060-ui-allow-x", "allow", "True", "/usr/bin/x"),
                ]
                self._index = -1

            def next(self):
                self._index += 1
                return self._index < len(self._rows)

            def record(self):
                return FakeRecord()

            def value(self, index):
                return self._rows[self._index][index]

        class FakeDatabase:
            def get_rules(self, node):
                assert node == "unix:/tmp/x"
                return FakeQuery()

        records = traffic_dialog.read_ui_rules(FakeDatabase(), "unix:/tmp/x")
        self.assertEqual([r["name"] for r in records],
                         ["050-ui-deny-x", "060-ui-allow-x"])
        self.assertFalse(traffic_dialog.read_ui_rules(FakeDatabase(), None))


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available")
class PluginConfigureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def test_configure_adds_button_and_menu_entry(self):
        parent = QtWidgets.QDialog()
        layout = QtWidgets.QHBoxLayout(parent)
        layout.setObjectName("horizontalLayout_10")
        layout.addWidget(QtWidgets.QPushButton("hamburger", parent))
        actions_button = QtWidgets.QPushButton(parent)
        actions_button.setObjectName("actionsButton")
        menu = QtWidgets.QMenu(parent)
        menu.addAction("Quit")
        actions_button.setMenu(menu)
        layout.addWidget(actions_button)

        plugin = traffic_plugin.Traffic({"enabled": True})
        plugin.compile()
        plugin.configure(parent)
        plugin.configure(parent)  # idempotent

        button = parent.findChild(QtWidgets.QPushButton, "trafficButton")
        self.assertIsNotNone(button)
        self.assertEqual(button.text(), "Consumo")
        texts = [action.text() for action in menu.actions()]
        self.assertEqual(texts.count("Consumo"), 1)
        self.assertLess(texts.index("Consumo"), texts.index("Quit"))
        parent.close()
        parent.deleteLater()


if __name__ == "__main__":
    unittest.main()
