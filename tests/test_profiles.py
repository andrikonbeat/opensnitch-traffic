"""Unit tests for the allowlist-profiles data layer (no GUI, no daemon)."""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_DIR = os.path.join(ROOT, "plugin", "traffic")
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

import traffic_profiles as tp  # noqa: E402


def allow_rec(exe, name=None):
    name = name or ("060-ui-allow-" + exe.split("/")[-1])
    return {
        "name": name, "enabled": True, "action": "allow",
        "operator_type": "simple", "operator_operand": "process.path",
        "operator_data": exe,
    }


def deny_rec(exe):
    return {
        "name": "050-ui-deny-" + exe.split("/")[-1], "enabled": True,
        "action": "deny", "operator_type": "simple",
        "operator_operand": "process.path", "operator_data": exe,
    }


def base_rec(exe):
    # A base /etc allow rule (not UI-managed): must be ignored by profiles.
    return {
        "name": "120-allow-vpn", "enabled": True, "action": "allow",
        "operator_type": "simple", "operator_operand": "process.path",
        "operator_data": exe, "source": "disk",
    }


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "profiles.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip(self):
        profiles = {
            "Trabajo": {"apps": ["/usr/bin/git", "/usr/bin/curl"], "created": "x"},
            "Mínimo": {"apps": ["/usr/bin/firefox"], "created": "y"},
        }
        tp.save_profiles(profiles, self.path)
        loaded = tp.load_profiles(self.path)
        self.assertEqual(loaded, profiles)

    def test_load_missing_returns_empty(self):
        self.assertEqual(tp.load_profiles(os.path.join(self.tmp.name, "nope.json")), {})

    def test_load_corrupt_returns_empty(self):
        with open(self.path, "w") as fh:
            fh.write("{not json")
        self.assertEqual(tp.load_profiles(self.path), {})

    def test_save_creates_directory(self):
        nested = os.path.join(self.tmp.name, "sub", "dir", "profiles.json")
        tp.save_profiles({"A": {"apps": ["/x"], "created": ""}}, nested)
        self.assertTrue(os.path.isfile(nested))
        self.assertEqual(tp.load_profiles(nested), {"A": {"apps": ["/x"], "created": ""}})

    def test_new_profile_entry_dedupes_and_sorts(self):
        entry = tp.new_profile_entry(["/b", "/a", "/b", ""])
        self.assertEqual(entry["apps"], ["/a", "/b"])
        self.assertTrue(entry["created"])


class UiAllowRulesTests(unittest.TestCase):
    def test_only_ui_allow_rules(self):
        records = [
            allow_rec("/usr/bin/git"),
            deny_rec("/usr/bin/curl"),
            base_rec("/usr/bin/openvpn"),
        ]
        result = tp.ui_allow_rules(records)
        self.assertEqual(list(result.keys()), ["/usr/bin/git"])

    def test_disabled_ignored(self):
        rec = allow_rec("/usr/bin/git")
        rec["enabled"] = False
        self.assertEqual(tp.ui_allow_rules([rec]), {})

    def test_snapshot_current(self):
        records = [allow_rec("/usr/bin/zsh"), allow_rec("/usr/bin/git")]
        self.assertEqual(tp.snapshot_current(records), ["/usr/bin/git", "/usr/bin/zsh"])


class ReconcileTests(unittest.TestCase):
    class FakeBackend:
        def __init__(self, fail_add=None, fail_del=None):
            self.added = []
            self.deleted = []
            self.fail_add = fail_add
            self.fail_del = fail_del

        def add_allow(self, exe):
            if exe == self.fail_add:
                raise RuntimeError("add failed")
            self.added.append(exe)

        def delete_rule(self, name):
            if name == self.fail_del:
                raise RuntimeError("del failed")
            self.deleted.append(name)

    def test_adds_missing_and_deletes_extra(self):
        records = [allow_rec("/usr/bin/curl")]  # curl currently allowed
        backend = self.FakeBackend()
        added, deleted = tp.reconcile_allowlist(
            ["/usr/bin/git", "/usr/bin/firefox"], records,
            backend.add_allow, backend.delete_rule,
        )
        # Returned lists are executable paths; the backend saw the rule name.
        self.assertEqual(added, ["/usr/bin/firefox", "/usr/bin/git"])
        self.assertEqual(deleted, ["/usr/bin/curl"])
        self.assertEqual(backend.added, ["/usr/bin/firefox", "/usr/bin/git"])
        self.assertEqual(backend.deleted, ["060-ui-allow-curl"])

    def test_noop_when_already_matching(self):
        records = [allow_rec("/usr/bin/git")]
        backend = self.FakeBackend()
        added, deleted = tp.reconcile_allowlist(
            ["/usr/bin/git"], records, backend.add_allow, backend.delete_rule
        )
        self.assertEqual((added, deleted), ([], []))
        self.assertEqual(backend.added, [])
        self.assertEqual(backend.deleted, [])

    def test_base_rules_never_touched(self):
        # A base /etc allow rule must survive reconciliation untouched.
        records = [base_rec("/usr/bin/openvpn")]
        backend = self.FakeBackend()
        tp.reconcile_allowlist([], records, backend.add_allow, backend.delete_rule)
        self.assertEqual(backend.deleted, [])  # nothing deleted (base not UI rule)
        self.assertEqual(backend.added, [])

    def test_failures_are_isolated(self):
        records = [allow_rec("/usr/bin/curl"), allow_rec("/usr/bin/old")]
        backend = self.FakeBackend(fail_add="/usr/bin/new", fail_del="060-ui-allow-curl")
        # 'old' delete succeeds, 'curl' delete fails; 'new' add fails.
        added, deleted = tp.reconcile_allowlist(
            ["/usr/bin/new", "/usr/bin/keep"], records,
            backend.add_allow, backend.delete_rule,
        )
        self.assertIn("/usr/bin/old", deleted)
        self.assertNotIn("/usr/bin/curl", deleted)  # failed delete not recorded
        self.assertNotIn("/usr/bin/new", added)  # failed add not recorded
        self.assertIn("/usr/bin/keep", backend.added)


if __name__ == "__main__":
    unittest.main()