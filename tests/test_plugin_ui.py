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
# traffic_dialog's lib bootstrap prefers an installed lib dir over the repo
# copy; force it to the repo's common/ so tests exercise the working tree.
os.environ["OPENSNITCH_TRAFFIC_LIB"] = COMMON_DIR

try:
    from PyQt5 import QtWidgets

    import traffic_connview
    import traffic_connections
    import traffic_dialog
    import traffic_depmap
    import traffic_deptree
    import traffic_profileview
    import traffic_profiles
    import traffic_rules as rule_helpers
    import traffic as traffic_plugin
    from opensnitch_traffic import db as traffic_db

    _UI_AVAILABLE = True
except Exception as exc:  # pragma: no cover - environment without OpenSnitch/Qt
    _UI_AVAILABLE = False
    _UI_IMPORT_ERROR = exc


EXE_FIREFOX = "/usr/lib/firefox/firefox"
EXE_GHOSTTY = "/usr/bin/ghostty"
EXE_GIT = "/usr/bin/git"
EXE_GIT_HELPER = "/usr/lib/git-core/git-remote-http"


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

    def _select_row(self, index):
        # QTreeWidget has no selectRow; select the top-level item at `index`.
        item = self.dialog.table.topLevelItem(index)
        if item is not None:
            item.setSelected(True)
            self.dialog.table.setCurrentItem(item)

    def test_refresh_live_mode_lists_apps_and_rates(self):
        self.dialog.refresh(rescan_pids=True)
        self.assertEqual(self.dialog.table.topLevelItemCount(), 2)
        # firefox has higher live rate -> first row
        first_exe = self.dialog.table.topLevelItem(0).data(
            traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
        )
        self.assertEqual(first_exe, EXE_FIREFOX)
        self.assertEqual(
            self.dialog.table.topLevelItem(0).text(traffic_dialog.COL_ACTION), "Permitir"
        )
        # ghostty is allowed by profile -> block action
        exe_by_row = {
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        ghostty_row = exe_by_row[EXE_GHOSTTY]
        self.assertEqual(
            self.dialog.table.topLevelItem(ghostty_row).text(traffic_dialog.COL_ACTION), "Bloquear"
        )
        self.assertEqual(
            self.dialog.table.topLevelItem(ghostty_row).text(traffic_dialog.COL_STATE), "Permitida"
        )
        self.assertIn("KiB", self.dialog.card_today.value_label.text())
        self.assertIn("/s", self.dialog.card_live.value_label.text())

    def test_selection_enables_primary_button(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        self._select_row(exe_by_row[EXE_FIREFOX])
        self.app.processEvents()
        # firefox is blocked by profile -> primary action is "Permitir"
        self.assertEqual(self.dialog.primary_button.text(), "Permitir")
        self.assertTrue(self.dialog.primary_button.isEnabled())

    def test_rules_button_enabled_only_with_matching_rules(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        # ghostty has the "100-allow-ghostty" rule -> rules button enabled
        self._select_row(exe_by_row[EXE_GHOSTTY])
        self.app.processEvents()
        self.assertTrue(self.dialog.rules_button.isEnabled())
        # firefox has no matching rule -> rules button disabled
        self._select_row(exe_by_row[EXE_FIREFOX])
        self.app.processEvents()
        self.assertFalse(self.dialog.rules_button.isEnabled())

    def test_no_selection_disables_action_buttons(self):
        self.dialog.refresh(rescan_pids=True)
        self.dialog.table.clearSelection()
        self.app.processEvents()
        self.assertFalse(self.dialog.primary_button.isEnabled())
        self.assertFalse(self.dialog.rules_button.isEnabled())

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
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        ghostty_row = exe_by_row[EXE_GHOSTTY]
        self._select_row(ghostty_row)
        self.dialog._confirm = lambda title, text: True
        action_index = self.dialog.table.model().index(
            ghostty_row, traffic_dialog.COL_ACTION
        )
        self.dialog._on_item_clicked(action_index)
        self.assertEqual(len(self.backend.added), 1)
        self.assertEqual(self.backend.added[0].action, "deny")

    def test_custom_range_affects_table_not_summary_cards(self):
        # Snapshot the fixed "last 7 days" card before touching the filter.
        self.dialog.refresh(rescan_pids=False)
        week_value = self.dialog.card_range.value_label.text()
        self.assertNotEqual(week_value, "0 B")  # setUp seeds recent data

        index = self.dialog.mode_combo.findData("custom")
        self.dialog.mode_combo.setCurrentIndex(index)
        self.dialog.date_from.setDate(
            traffic_dialog.QtCore.QDate.fromString("2000-01-01", "yyyy-MM-dd")
        )
        self.dialog.date_to.setDate(
            traffic_dialog.QtCore.QDate.fromString("2000-01-02", "yyyy-MM-dd")
        )
        self.dialog.refresh(rescan_pids=False)

        # The filter drives the table...
        self.assertEqual(self.dialog.table.topLevelItemCount(), 0)
        # ...but the summary cards are fixed and must not follow it.
        self.assertEqual(self.dialog.card_range.value_label.text(), week_value)
        self.assertEqual(self.dialog.card_range.title_label.text(), "Últimos 7 días")

    def test_missing_db_shows_message_without_crashing(self):
        dialog = traffic_dialog.TrafficDialog(
            backend=self.backend,
            db_path=os.path.join(self.tmpdir.name, "missing.sqlite"),
        )
        try:
            dialog.refresh(rescan_pids=False)
            self.assertEqual(dialog.table.topLevelItemCount(), 0)
            self.assertIn("Sin datos del colector", dialog.status_label.text())
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_critical_process_warning_in_confirmation(self):
        conn = traffic_db.connect(self.db_path)
        traffic_db.Store(conn).record_events(
            [SimpleNamespace(exe="/usr/bin/opensnitchd", comm="opensnitchd", uid=0, rx=1024, tx=0)],
            time.time(),
            interval_seconds=1.0,
        )
        conn.close()
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        self.assertIn("/usr/bin/opensnitchd", exe_by_row)
        # The inline warning label was removed; the critical-process warning
        # is now surfaced in the block/unblock confirmation dialog instead.
        captured = {}

        def fake_confirm(title, text):
            captured["text"] = text
            return False  # decline so no rule is actually applied

        self.dialog._confirm = fake_confirm
        changed = self.dialog.request_action("/usr/bin/opensnitchd", rule_helpers.ACTION_BLOCK)
        self.assertFalse(changed)
        self.assertIn("proceso crítico", captured.get("text", ""))

    def test_context_menu_and_rules_dialog_do_not_crash(self):
        self.dialog.refresh(rescan_pids=True)
        exe_by_row = {
            self.dialog.table.topLevelItem(r).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): r
            for r in range(self.dialog.table.topLevelItemCount())
        }
        self._select_row(exe_by_row[EXE_GHOSTTY])
        self.dialog._selected_exe = EXE_GHOSTTY
        calls = []
        self.dialog._info = lambda title, text: calls.append((title, text))
        self.dialog._show_rules(EXE_GHOSTTY)
        self.assertEqual(len(calls), 1)
        self.assertIn("100-allow-ghostty", calls[0][1])

    def test_dependencies_button_opens_dependency_map(self):
        self.dialog.refresh(rescan_pids=True)
        self.dialog._on_show_dependencies()
        dialog = getattr(self.dialog, "_deps_dialog", None)
        self.assertIsInstance(dialog, traffic_depmap.DependencyMapDialog)
        self.assertTrue(dialog.isVisible())
        # Opening it again reuses the same dialog instance.
        self.dialog._on_show_dependencies()
        self.assertIs(self.dialog._deps_dialog, dialog)

    def test_connections_button_opens_monitor(self):
        self.dialog.refresh(rescan_pids=True)
        self.dialog._on_show_connections()
        dialog = getattr(self.dialog, "_conns_dialog", None)
        self.assertIsInstance(dialog, traffic_connview.ConnectionsDialog)
        self.assertTrue(dialog.isVisible())
        # No OpenSnitch DB in the test env -> renders empty without crashing.
        self.assertEqual(dialog.tree.topLevelItemCount(), 0)
        self.dialog._on_show_connections()
        self.assertIs(self.dialog._conns_dialog, dialog)

    def test_tool_buttons_not_squeezed_in_narrow_tab(self):
        # Regression: every control lives on a single row with short labels, so
        # at a narrow tab width none of the buttons may be squeezed below its
        # ideal size (which would clip its text).
        self.dialog.resize(700, 500)
        self.dialog.show()
        self.app.processEvents()
        try:
            for name in ("refresh_button", "primary_button", "rules_button",
                         "deps_button", "conns_button", "profiles_button"):
                button = getattr(self.dialog, name)
                self.assertGreaterEqual(
                    button.width(), button.sizeHint().width() - 2,
                    "{0} was squeezed; its text may be clipped".format(name),
                )
        finally:
            self.dialog.hide()

    def test_date_range_hidden_outside_custom_mode(self):
        # The date pickers are hidden in normal modes (to keep the single
        # control row compact) and shown only in "Personalizado".
        self.dialog.show()
        self.app.processEvents()
        try:
            self.assertEqual(self.dialog._mode(), "live")
            self.assertFalse(self.dialog.date_from.isVisible())
            self.assertFalse(self.dialog.from_label.isVisible())
            self.dialog.mode_combo.setCurrentIndex(
                self.dialog.mode_combo.findData("custom")
            )
            self.app.processEvents()
            self.assertTrue(self.dialog.date_from.isVisible())
            self.assertTrue(self.dialog.to_label.isVisible())
        finally:
            self.dialog.hide()

    def test_profiles_button_opens_dialog(self):
        old = os.environ.get("OPENSNITCH_TRAFFIC_PROFILES")
        os.environ["OPENSNITCH_TRAFFIC_PROFILES"] = os.path.join(
            self.tmpdir.name, "profiles.json"
        )
        try:
            self.dialog.refresh(rescan_pids=True)
            self.dialog._on_show_profiles()
            dialog = getattr(self.dialog, "_profiles_dialog", None)
            self.assertIsInstance(dialog, traffic_profileview.ProfilesDialog)
            self.assertTrue(dialog.isVisible())
            self.dialog._on_show_profiles()
            self.assertIs(self.dialog._profiles_dialog, dialog)
        finally:
            if old is None:
                os.environ.pop("OPENSNITCH_TRAFFIC_PROFILES", None)
            else:
                os.environ["OPENSNITCH_TRAFFIC_PROFILES"] = old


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
class PluginTabIntegrationTest(unittest.TestCase):
    """Reproduces the crash: StatsDialog._cb_tab_changed raises KeyError for
    unknown tab indexes and PyQt5 aborts the process on uncaught slot
    exceptions.  The plugin must harden the dialog so switching to Consumo
    (and the auto-refresh while it is active) never crashes."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def _build_fake_stats_dialog(self):
        parent = QtWidgets.QDialog()
        layout = QtWidgets.QVBoxLayout(parent)
        tab_widget = QtWidgets.QTabWidget(parent)
        for name in ("Events", "Nodes", "Rules"):
            tab_widget.addTab(QtWidgets.QWidget(), name)
        parent.tabWidget = tab_widget
        layout.addWidget(tab_widget)

        parent.TABLES = {
            i: {"cmdCleanStats": QtWidgets.QPushButton(parent)}
            for i in range(tab_widget.count())
        }
        parent.LAST_TAB = 0
        parent.LAST_SELECTED_ITEM = ""
        parent.TAB_MAIN = 0
        parent.TAB_NODES = 1
        parent.TAB_RULES = 2
        parent.TAB_NETSTAT = 8
        parent.comboAction = QtWidgets.QPushButton(parent)

        def _cb_tab_changed(index):
            # Mirrors StatsDialog: raises KeyError for unknown tabs.
            parent.comboAction.setVisible(index == parent.TAB_MAIN)
            parent.TABLES[index]["cmdCleanStats"].setVisible(True)
            parent.LAST_TAB = index

        parent._cb_tab_changed = _cb_tab_changed
        tab_widget.currentChanged.connect(parent._cb_tab_changed)

        def _refresh_active_table():
            # Mirrors StatsDialog: KeyError on unknown current index.
            model = parent._get_active_table().model()
            _ = model.query().lastQuery()

        def _get_active_table():
            return parent.TABLES[parent.tabWidget.currentIndex()]["view"]

        parent._refresh_active_table = _refresh_active_table
        parent._get_active_table = _get_active_table
        return parent, tab_widget

    def test_switching_to_consumo_tab_does_not_crash(self):
        parent, tab_widget = self._build_fake_stats_dialog()
        plugin = traffic_plugin.Traffic({"enabled": True})
        plugin._parent = parent
        plugin._add_tab(parent)
        idx = plugin._tab_index
        self.assertIsNotNone(idx)
        self.assertEqual(tab_widget.tabText(idx), "Consumo")

        # Entering the tab must not raise (the KeyError would abort PyQt).
        tab_widget.setCurrentIndex(idx)
        self.app.processEvents()
        self.assertEqual(parent.LAST_TAB, idx)

        # Auto-refresh helpers while our tab is active must be no-ops.
        parent._refresh_active_table()
        parent._get_active_table()
        self.app.processEvents()

        # Leaving the tab restores the normal behavior of other tabs.
        tab_widget.setCurrentIndex(0)
        self.app.processEvents()
        self.assertEqual(parent.LAST_TAB, 0)
        self.assertTrue(parent.TABLES[0]["cmdCleanStats"].isVisibleTo(parent))

    def test_excepthook_installed_and_logs_instead_of_abort(self):
        import io
        import contextlib

        import traffic as plugin_module

        saved = sys.excepthook
        try:
            plugin_module.install_qt_excepthook()
            self.assertIsNot(sys.excepthook, saved)
            buffer = io.StringIO()
            with contextlib.redirect_stderr(buffer):
                sys.excepthook(ValueError, ValueError("boom"), None)
            self.assertIn("boom", buffer.getvalue())
        finally:
            sys.excepthook = saved


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available")
class PluginConfigureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def test_configure_does_not_add_floating_button_or_menu(self):
        # The standalone toolbar button and menu entry were removed; the
        # plugin now integrates only as a tab.  Verify neither is recreated.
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
        self.assertIsNone(button)
        texts = [action.text() for action in menu.actions()]
        self.assertNotIn("Consumo", texts)
        parent.close()
        parent.deleteLater()


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available: {0}".format(
    "" if _UI_AVAILABLE else _UI_IMPORT_ERROR))
class SubprocessTreeTest(unittest.TestCase):
    """The Consumo table is an expandable app -> subprocess tree."""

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
            [
                SimpleNamespace(exe=EXE_GIT, comm="git", uid=1000, rx=100, tx=50,
                                app=EXE_GIT),
                SimpleNamespace(exe=EXE_GIT_HELPER, comm="git-remote-http", uid=1000,
                                rx=200, tx=50, app=EXE_GIT),
                SimpleNamespace(exe=EXE_FIREFOX, comm="firefox", uid=1000, rx=50, tx=10,
                                app=EXE_FIREFOX),
            ],
            now,
            interval_seconds=1.0,
        )
        conn.close()
        self.backend = FakeBackend([])
        self.dialog = traffic_dialog.TrafficDialog(
            backend=self.backend, db_path=self.db_path
        )

    def tearDown(self):
        self.dialog.close()
        self.dialog.deleteLater()
        self.app.processEvents()
        self.tmpdir.cleanup()

    def _refresh_today(self):
        index = self.dialog.mode_combo.findData("today")
        self.dialog.mode_combo.setCurrentIndex(index)
        self.dialog.refresh(rescan_pids=False)

    def _tree(self):
        return {
            self.dialog.table.topLevelItem(i).data(
                traffic_dialog.COL_APP, traffic_dialog.QtCore.Qt.UserRole
            ): self.dialog.table.topLevelItem(i)
            for i in range(self.dialog.table.topLevelItemCount())
        }

    def test_apps_group_their_subprocesses(self):
        self._refresh_today()
        tree = self._tree()
        self.assertEqual(set(tree), {EXE_GIT, EXE_FIREFOX})
        # git owns two process rows (itself + helper) -> expandable.
        git = tree[EXE_GIT]
        self.assertEqual(git.childCount(), 2)
        child_comms = {
            git.child(i).text(traffic_dialog.COL_APP) for i in range(git.childCount())
        }
        self.assertEqual(child_comms, {"git", "git-remote-http"})
        # A single-process app has no children (it would duplicate its row).
        self.assertEqual(tree[EXE_FIREFOX].childCount(), 0)

    def test_subprocess_row_shows_its_own_usage(self):
        self._refresh_today()
        git = self._tree()[EXE_GIT]
        by_comm = {
            git.child(i).text(traffic_dialog.COL_APP): git.child(i)
            for i in range(git.childCount())
        }
        helper = by_comm["git-remote-http"]
        # 200 rx + 50 tx = 250 total for the helper alone.
        self.assertEqual(helper.text(traffic_dialog.COL_TOTAL), "250 B")
        self.assertEqual(helper.text(traffic_dialog.COL_DOWN), "200 B")
        self.assertEqual(helper.text(traffic_dialog.COL_UP), "50 B")
        # Subprocess rows carry no state/action; those belong to the app.
        self.assertEqual(helper.text(traffic_dialog.COL_STATE), "")
        self.assertEqual(helper.text(traffic_dialog.COL_ACTION), "")
        # The app row aggregates both subprocesses.
        self.assertEqual(git.text(traffic_dialog.COL_TOTAL), "400 B")  # 150 + 250

    def test_expanded_state_survives_refresh(self):
        self._refresh_today()
        self._tree()[EXE_GIT].setExpanded(True)
        self.dialog.refresh(rescan_pids=False)
        self.assertTrue(self._tree()[EXE_GIT].isExpanded())

    def test_selecting_subprocess_selects_owning_app(self):
        self._refresh_today()
        git = self._tree()[EXE_GIT]
        git.setExpanded(True)
        helper = None
        for i in range(git.childCount()):
            if git.child(i).text(traffic_dialog.COL_APP) == "git-remote-http":
                helper = git.child(i)
        self.assertIsNotNone(helper)
        helper.setSelected(True)
        self.app.processEvents()
        # The action buttons act on the owning application (git).
        self.assertTrue(self.dialog.primary_button.isEnabled())


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available: {0}".format(
    "" if _UI_AVAILABLE else _UI_IMPORT_ERROR))
class DependencyMapDialogTest(unittest.TestCase):
    """The dependency map dialog renders the process tree from a scanner."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def _fake_scanner(self):
        def scan():
            return [
                traffic_deptree.ProcInfo(20, 1, "git", 1000, "/usr/bin/git"),
                traffic_deptree.ProcInfo(
                    21, 20, "git-remote-http", 1000,
                    "/usr/lib/git-core/git-remote-http",
                ),
                traffic_deptree.ProcInfo(
                    30, 1, "firefox", 1000, "/usr/lib/firefox/firefox"
                ),
            ]
        return scan

    def _make_dialog(self, scanner=None):
        return traffic_depmap.DependencyMapDialog(scanner=scanner or self._fake_scanner())

    def test_dialog_renders_apps_and_subprocesses(self):
        dialog = self._make_dialog()
        try:
            tree = dialog.tree
            self.assertEqual(tree.topLevelItemCount(), 2)
            by_name = {
                tree.topLevelItem(i).text(traffic_depmap.COL_NAME):
                    tree.topLevelItem(i)
                for i in range(tree.topLevelItemCount())
            }
            self.assertEqual(set(by_name), {"git", "firefox"})
            git = by_name["git"]
            self.assertEqual(git.childCount(), 1)
            helper = git.child(0)
            self.assertEqual(helper.text(traffic_depmap.COL_NAME), "git-remote-http")
            self.assertEqual(helper.text(traffic_depmap.COL_PID), "21")
            self.assertEqual(
                helper.text(traffic_depmap.COL_EXE),
                "/usr/lib/git-core/git-remote-http",
            )
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_top_level_apps_expanded_by_default(self):
        dialog = self._make_dialog()
        try:
            tree = dialog.tree
            git = next(
                tree.topLevelItem(i) for i in range(tree.topLevelItemCount())
                if tree.topLevelItem(i).text(traffic_depmap.COL_NAME) == "git"
            )
            self.assertTrue(git.isExpanded())
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_scan_failure_is_isolated(self):
        def bad_scanner():
            raise RuntimeError("boom")

        dialog = self._make_dialog(scanner=bad_scanner)
        try:
            self.assertEqual(dialog.tree.topLevelItemCount(), 0)
            self.assertIn("0 aplicaciones", dialog.status_label.text())
        finally:
            dialog.close()
            dialog.deleteLater()


class _FakeConnStore:
    """ConnectionStore stand-in returning canned app groups."""

    def __init__(self, groups):
        self._groups = groups

    def by_app(self, limit=400):
        return self._groups


class _FakeConnParent:
    """TrafficDialog stand-in for the connection monitor."""

    def __init__(self):
        self.actions = []

    def state_for(self, exe):
        # No rules -> blocked by profile -> primary action is "allow".
        return rule_helpers.classify_app(exe, [])

    def request_action(self, exe, comm="", action=None):
        self.actions.append((exe, comm, action))
        return True


def _conn_group(exe, name, dest, action, count=1):
    allowed = action in ("allow", "accept")
    return {
        "process": exe,
        "connections": [
            {
                "time": "2026-12-28 10:00:00", "action": action,
                "allowed": allowed, "protocol": "tcp", "src_ip": "127.0.0.1",
                "src_port": "50000", "dst_ip": "1.1.1.1", "dst_host": dest,
                "dst_port": "443", "uid": "1000", "pid": "42",
                "process": exe, "rule": "", "destination": dest,
            }
        ],
        "count": count,
        "last_time": "2026-12-28 10:00:00",
        "last_action": action,
        "last_allowed": allowed,
        "last_destination": dest,
    }


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available: {0}".format(
    "" if _UI_AVAILABLE else _UI_IMPORT_ERROR))
class ConnectionsDialogTest(unittest.TestCase):
    """The connection monitor renders apps trying to connect and allows acting."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def _make_dialog(self, groups):
        parent = _FakeConnParent()
        store = _FakeConnStore(groups)
        dialog = traffic_connview.ConnectionsDialog(
            controller=parent, store_factory=lambda: store
        )
        return dialog, parent

    def test_renders_apps_and_connection_details(self):
        dialog, parent = self._make_dialog([
            _conn_group("/usr/bin/curl", "curl", "evil.com", "deny"),
        ])
        try:
            tree = dialog.tree
            self.assertEqual(tree.topLevelItemCount(), 1)
            app = tree.topLevelItem(0)
            self.assertEqual(app.text(traffic_connview.COL_APP), "curl")
            self.assertEqual(app.data(traffic_connview.COL_APP,
                                        traffic_dialog.QtCore.Qt.UserRole),
                             "/usr/bin/curl")
            self.assertEqual(app.text(traffic_connview.COL_COUNT), "1")
            # No allow rules -> blocked by profile -> action is "Permitir".
            self.assertEqual(app.text(traffic_connview.COL_ACTION), "Permitir")
            # One connection child: destination:port.
            self.assertEqual(app.childCount(), 1)
            child = app.child(0)
            self.assertEqual(child.text(traffic_connview.COL_APP), "evil.com:443")
            self.assertEqual(child.text(traffic_connview.COL_STATE), "Bloqueada")
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_action_click_calls_parent_request_action(self):
        dialog, parent = self._make_dialog([
            _conn_group("/usr/bin/curl", "curl", "evil.com", "deny"),
        ])
        try:
            index = dialog.tree.model().index(0, traffic_connview.COL_ACTION)
            dialog._on_item_clicked(index)
            self.assertEqual(parent.actions, [("/usr/bin/curl", "curl", None)])
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_empty_store_renders_nothing(self):
        dialog, parent = self._make_dialog([])
        try:
            self.assertEqual(dialog.tree.topLevelItemCount(), 0)
            self.assertIn("Sin conexiones", dialog.status_label.text())
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_store_failure_is_isolated(self):
        def bad_factory():
            raise RuntimeError("db gone")

        parent = _FakeConnParent()
        dialog = traffic_connview.ConnectionsDialog(
            controller=parent, store_factory=bad_factory
        )
        try:
            self.assertEqual(dialog.tree.topLevelItemCount(), 0)
        finally:
            dialog.close()
            dialog.deleteLater()


class _FakeProfileBackend:
    def __init__(self, records):
        self._records = records
        self.added = []
        self.deleted = []

    def rule_records(self):
        return list(self._records)

    def add_rule(self, rule):
        self.added.append(rule)
        return True, "added " + rule.name

    def delete_rule(self, name):
        self.deleted.append(name)
        return True, "deleted " + name


class _FakeProfileController:
    def __init__(self, backend):
        self._backend = backend
        self.refreshed = 0

    def refresh(self, rescan_pids=False):
        self.refreshed += 1


def _allow_rec(exe):
    return {
        "name": "060-ui-allow-" + exe.split("/")[-1], "enabled": True,
        "action": "allow", "operator_type": "simple",
        "operator_operand": "process.path", "operator_data": exe,
    }


@unittest.skipUnless(_UI_AVAILABLE, "PyQt5/OpenSnitch not available: {0}".format(
    "" if _UI_AVAILABLE else _UI_IMPORT_ERROR))
class ProfilesDialogTest(unittest.TestCase):
    """The profiles dialog saves/activates/deletes named allowlists safely."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmpdir.name, "profiles.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make(self, records):
        backend = _FakeProfileBackend(records)
        controller = _FakeProfileController(backend)
        dialog = traffic_profileview.ProfilesDialog(
            controller=controller, profiles_path=self.path
        )
        return dialog, backend, controller

    def test_save_current_as_snapshots_allowed_apps(self):
        dialog, backend, controller = self._make([_allow_rec("/usr/bin/git")])
        try:
            self.assertTrue(dialog._save_current_as("Trabajo"))
            profiles = traffic_profiles.load_profiles(self.path)
            self.assertEqual(profiles["Trabajo"]["apps"], ["/usr/bin/git"])
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_activate_reconciles_ui_rules_only(self):
        # curl currently allowed by the UI; the profile allows git instead.
        dialog, backend, controller = self._make([_allow_rec("/usr/bin/curl")])
        try:
            traffic_profiles.save_profiles(
                {"Trabajo": {"apps": ["/usr/bin/git"], "created": ""}}, self.path
            )
            self.assertTrue(dialog._activate("Trabajo"))
            # curl's UI allow rule removed, git's added; controller refreshed.
            self.assertIn("060-ui-allow-curl", backend.deleted)
            self.assertEqual(len(backend.added), 1)
            self.assertEqual(backend.added[0].operator.data, "/usr/bin/git")
            self.assertEqual(controller.refreshed, 1)
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_delete_removes_profile_without_touching_rules(self):
        dialog, backend, controller = self._make([])
        try:
            traffic_profiles.save_profiles(
                {"A": {"apps": ["/usr/bin/x"], "created": ""}}, self.path
            )
            self.assertTrue(dialog._delete("A"))
            self.assertEqual(traffic_profiles.load_profiles(self.path), {})
            # Deleting a profile never touches active rules.
            self.assertEqual(backend.added, [])
            self.assertEqual(backend.deleted, [])
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_activate_missing_profile_is_noop(self):
        dialog, backend, controller = self._make([])
        try:
            self.assertFalse(dialog._activate("Nope"))
            self.assertEqual(backend.added, [])
        finally:
            dialog.close()
            dialog.deleteLater()


if __name__ == "__main__":
    unittest.main()
