"""OpenSnitch UI plugin: per-application traffic monitor ("Consumo").

Adds "Consumo" as a tab inside StatsDialog's main tabWidget (next to Events,
Nodes, Rules, Hosts, ...).  Registered through an action JSON file in
~/.config/opensnitch/actions/ and the [plugins] list in
~/.config/opensnitch/settings.conf.
"""

import os
import sys
import traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from PyQt5 import QtGui, QtWidgets

from opensnitch.plugins import PluginBase, PluginSignal

import traffic_dialog


class _NoopView:
    """Stand-in view used by _get_active_table while the Consumo tab is
    active, so StatsDialog helpers that expect a SQL table view never crash."""

    def model(self):
        class _NoopModel:
            def query(self):
                class _NoopQuery:
                    def lastQuery(self):
                        return ""

                return _NoopQuery()

        return _NoopModel()

    def refresh(self):
        pass


def install_qt_excepthook():
    """Keep PyQt5 from aborting the whole UI on an uncaught slot exception.

    Since PyQt 5.5 an unhandled Python exception inside a slot makes PyQt
    call qFatal(), which aborts the process.  Installing a non-default
    sys.excepthook makes PyQt log the traceback instead of crashing.
    """
    try:
        if sys.excepthook in (sys.__excepthook__, None):
            def _hook(exc_type, exc_value, exc_tb):
                traceback.print_exception(exc_type, exc_value, exc_tb)
            sys.excepthook = _hook
    except Exception:
        pass


class Traffic(PluginBase):
    name = "Traffic"
    version = 1
    author = "opensnitch-traffic"
    created = ""
    modified = ""
    description = "Per-application traffic usage monitor and block/unblock controls"

    TYPE = [PluginBase.TYPE_MAIN_DIALOG]

    BUTTON_TEXT = "Consumo"

    def __init__(self, cfg=None):
        self._cfg = cfg or {}
        self._parent = None
        self._tab = None
        self._tab_index = None
        self.enabled = True
        self.signal_in.connect(self.cb_signal)

    def cb_signal(self, signal):
        try:
            if signal.get("signal") == PluginSignal.ENABLE:
                self.enabled = True
            elif signal.get("signal") == PluginSignal.DISABLE:
                self.enabled = False
        except Exception:
            pass

    def compile(self):
        """Nothing to compile: the dialog/tab is built lazily on first open."""
        pass

    def configure(self, parent):
        self._parent = parent
        if parent is None:
            return
        self._add_tab(parent)

    def _add_tab(self, parent):
        """Add "Consumo" as the last tab of StatsDialog's main tabWidget."""
        tab_widget = getattr(parent, "tabWidget", None)
        if tab_widget is None:
            return
        # Avoid duplicates if configure() is called more than once.
        for i in range(tab_widget.count()):
            if tab_widget.tabText(i) == self.BUTTON_TEXT:
                return
        # Create without an explicit parent: addTab() re-parents the widget
        # to the tabWidget safely. Passing tab_widget as constructor parent
        # plus addTab() causes a double-parent Qt crash.
        tab = traffic_dialog.TrafficDialog(None, standalone=False)
        icon = QtGui.QIcon.fromTheme("network-transmit-receive")
        tab_widget.addTab(
            tab, icon if not icon.isNull() else QtGui.QIcon(), self.BUTTON_TEXT
        )
        self._tab = tab
        self._tab_index = tab_widget.indexOf(tab)
        install_qt_excepthook()
        self._harden_stats_dialog(parent, self._tab_index)

    def _harden_stats_dialog(self, parent, tab_index):
        """Guard StatsDialog internals that assume a SQL-backed table tab.

        StatsDialog._cb_tab_changed and its auto-refresh path index
        self.TABLES[<current index>] and would raise KeyError for our extra
        tab; an uncaught exception inside a Qt slot makes PyQt5 abort the
        whole UI.  Wrap those entry points so our tab is a safe no-op.
        """
        try:
            orig_tab_changed = getattr(parent, "_cb_tab_changed", None)
            tab_widget = parent.tabWidget
            if orig_tab_changed is not None:
                def safe_tab_changed(index):
                    if index == tab_index:
                        try:
                            parent.comboAction.setVisible(False)
                        except Exception:
                            pass
                        try:
                            if getattr(parent, "LAST_TAB", None) == parent.TAB_NETSTAT:
                                parent._unmonitor_node_netstat(
                                    getattr(parent, "LAST_SELECTED_ITEM", "")
                                )
                            elif getattr(parent, "LAST_TAB", None) == parent.TAB_NODES:
                                parent._unmonitor_deselected_node(
                                    getattr(parent, "LAST_SELECTED_ITEM", "")
                                )
                        except Exception:
                            pass
                        parent.LAST_TAB = index
                        return
                    try:
                        orig_tab_changed(index)
                    except Exception:
                        pass
                try:
                    tab_widget.currentChanged.disconnect(orig_tab_changed)
                except Exception:
                    pass
                tab_widget.currentChanged.connect(safe_tab_changed)

            orig_get_active = getattr(parent, "_get_active_table", None)
            if orig_get_active is not None:
                def safe_get_active():
                    try:
                        if parent.tabWidget.currentIndex() == tab_index:
                            return _NoopView()
                    except Exception:
                        pass
                    return orig_get_active()
                parent._get_active_table = safe_get_active

            orig_refresh_active = getattr(parent, "_refresh_active_table", None)
            if orig_refresh_active is not None:
                def safe_refresh_active():
                    try:
                        if parent.tabWidget.currentIndex() == tab_index:
                            return
                    except Exception:
                        pass
                    return orig_refresh_active()
                parent._refresh_active_table = safe_refresh_active
        except Exception:
            pass

    def run(self, args):
        """Switch to the Consumo tab if it is already loaded."""
        tab_widget = getattr(self._parent, "tabWidget", None)
        if tab_widget is not None and self._tab_index is not None:
            tab_widget.setCurrentIndex(self._tab_index)
