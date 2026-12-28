"""Unit tests for the dependency-map process-tree logic (no GUI, no daemon)."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_DIR = os.path.join(ROOT, "plugin", "traffic")
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

import traffic_deptree as deptree  # noqa: E402


def _proc(pid, ppid, name, uid=1000, exe=""):
    return deptree.ProcInfo(pid=pid, ppid=ppid, name=name, uid=uid, exe=exe)


class FindAppRootTests(unittest.TestCase):
    def _by_pid(self, *procs):
        return {p.pid: p for p in procs}

    def test_helper_groups_under_git(self):
        by_pid = self._by_pid(
            _proc(100, 50, "git-remote-http", exe="/usr/lib/git-core/git-remote-http"),
            _proc(50, 10, "git", exe="/usr/bin/git"),
            _proc(10, 1, "bash", exe="/usr/bin/bash"),
        )
        self.assertEqual(deptree.find_app_root(100, by_pid), 50)
        self.assertEqual(deptree.find_app_root(50, by_pid), 50)

    def test_top_level_maps_to_itself(self):
        by_pid = self._by_pid(
            _proc(200, 10, "python3.14", exe="/usr/bin/python3.14"),
            _proc(10, 1, "zsh", exe="/usr/bin/zsh"),
        )
        self.assertEqual(deptree.find_app_root(200, by_pid), 200)

    def test_shell_parent_stops_climbing(self):
        by_pid = self._by_pid(
            _proc(400, 10, "curl", exe="/usr/bin/curl"),
            _proc(10, 1, "bash", exe="/usr/bin/bash"),
        )
        self.assertEqual(deptree.find_app_root(400, by_pid), 400)

    def test_cycle_terminates(self):
        by_pid = self._by_pid(
            _proc(500, 600, "a", exe="/usr/bin/a"),
            _proc(600, 500, "b", exe="/usr/bin/b"),
        )
        # Must return (not hang); either pid is acceptable as a stable root.
        self.assertIn(deptree.find_app_root(500, by_pid), (500, 600))

    def test_unobservable_parent_stops(self):
        # Parent 999 is not in the map (gone/unobservable): stop at 700.
        by_pid = self._by_pid(_proc(700, 999, "app", exe="/usr/bin/app"))
        self.assertEqual(deptree.find_app_root(700, by_pid), 700)


class BuildAppTreesTests(unittest.TestCase):
    def test_chrome_subprocesses_nest_under_topmost_chrome(self):
        procs = [
            _proc(240, 999, "chrome", exe="/opt/google/chrome/chrome"),  # browser
            _proc(250, 240, "chrome", exe="/opt/google/chrome/chrome"),  # main
            _proc(300, 250, "chrome", exe="/opt/google/chrome/chrome"),  # renderer
        ]
        trees = deptree.build_app_trees(procs)
        self.assertEqual(len(trees), 1)
        root = trees[0]
        self.assertEqual(root.pid, 240)
        # 240 -> 250 -> 300 chain.
        self.assertEqual([c.pid for c in root.children], [250])
        self.assertEqual([c.pid for c in root.children[0].children], [300])
        self.assertEqual(deptree.count_nodes(root), 3)

    def test_separate_apps_are_separate_trees(self):
        procs = [
            _proc(20, 1, "git", exe="/usr/bin/git"),
            _proc(21, 20, "git-remote-http", exe="/usr/lib/git-core/git-remote-http"),
            _proc(30, 1, "firefox", exe="/usr/lib/firefox/firefox"),
        ]
        trees = deptree.build_app_trees(procs)
        labels = {t.label for t in trees}
        self.assertEqual(labels, {"git", "firefox"})
        git = next(t for t in trees if t.label == "git")
        self.assertEqual([c.pid for c in git.children], [21])

    def test_shell_parent_makes_child_its_own_tree(self):
        # A shell is a boundary: an app launched from a shell roots to itself,
        # while the shell session (top-level) stays its own tree.
        procs = [
            _proc(10, 1, "bash", exe="/usr/bin/bash"),
            _proc(20, 10, "git", exe="/usr/bin/git"),
        ]
        trees = deptree.build_app_trees(procs)
        labels = {t.label for t in trees}
        self.assertEqual(labels, {"bash", "git"})

    def test_shell_launched_app_is_not_duplicated_under_terminal_root(self):
        procs = [
            _proc(100, 1, "gnome-terminal-server", exe="/usr/libexec/gnome-terminal-server"),
            _proc(200, 100, "bash", exe="/usr/bin/bash"),
            _proc(300, 200, "curl", exe="/usr/bin/curl"),
        ]
        trees = deptree.build_app_trees(procs)
        seen = []

        def walk(node):
            seen.append(node.pid)
            for child in node.children:
                walk(child)

        for tree in trees:
            walk(tree)
        self.assertEqual(sorted(seen), [100, 200, 300])

    def test_top_level_apps_are_not_duplicated_under_systemd_root(self):
        procs = [
            _proc(1, 0, "systemd", exe="/usr/lib/systemd/systemd"),
            _proc(50, 1, "systemd", exe="/usr/lib/systemd/systemd"),
            _proc(60, 1, "firefox", exe="/usr/lib/firefox/firefox"),
        ]
        trees = deptree.build_app_trees(procs)
        seen = []

        def walk(node):
            seen.append(node.pid)
            for child in node.children:
                walk(child)

        for tree in trees:
            walk(tree)
        self.assertEqual(sorted(seen), [1, 50, 60])

    def test_trees_sorted_by_label(self):
        procs = [
            _proc(1, 1, "zsh", exe="/usr/bin/zsh"),  # shell parent of nothing
            _proc(10, 1, "zebra", exe="/usr/bin/zebra"),
            _proc(11, 1, "apple", exe="/usr/bin/apple"),
        ]
        trees = deptree.build_app_trees(procs)
        labels = [t.label for t in trees]
        self.assertEqual(labels, sorted(labels, key=str.lower))

    def test_cycle_does_not_hang(self):
        procs = [
            _proc(500, 600, "a", exe="/usr/bin/a"),
            _proc(600, 500, "b", exe="/usr/bin/b"),
        ]
        trees = deptree.build_app_trees(procs)
        # Returns a stable structure without hanging.
        self.assertTrue(len(trees) >= 1)

    def test_empty_input(self):
        self.assertEqual(deptree.build_app_trees([]), [])


class ScanProcessesTests(unittest.TestCase):
    def test_scan_with_injected_readers(self):
        def fake_listdir():
            return ["10", "11", "notapid", "12"]

        statuses = {
            10: (1, "chrome", 1000),
            11: (10, "chrome", 1000),
            12: (None, "", -1),  # vanished mid-scan
        }
        exes = {10: "/opt/google/chrome/chrome", 11: "/opt/google/chrome/chrome"}
        procs = deptree.scan_processes(
            listdir=fake_listdir,
            read_status_fn=lambda pid: statuses.get(pid, (None, "", -1)),
            read_exe_fn=lambda pid: exes.get(pid, ""),
        )
        pids = {p.pid for p in procs}
        self.assertEqual(pids, {10, 11})  # 12 skipped (gone), "notapid" ignored
        by_pid = {p.pid: p for p in procs}
        self.assertEqual(by_pid[10].ppid, 1)
        self.assertEqual(by_pid[11].name, "chrome")
        self.assertEqual(by_pid[10].exe, "/opt/google/chrome/chrome")

    def test_scan_reads_current_process(self):
        # Real /proc: the current process must appear with a valid ppid.
        procs = deptree.scan_processes()
        by_pid = {p.pid: p for p in procs}
        self.assertIn(os.getpid(), by_pid)
        me = by_pid[os.getpid()]
        self.assertGreater(me.ppid, 0)
        self.assertTrue(me.name)

    def test_read_status_missing_pid(self):
        self.assertEqual(deptree.read_status(999999999), (None, "", -1))


if __name__ == "__main__":
    unittest.main()