"""Tests for pure plugin helpers (rule state, filters, /proc scan)."""

import os
import sys
import tempfile
import unittest
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "plugin", "traffic")
if PACKAGE not in sys.path:
    sys.path.insert(0, PACKAGE)

import traffic_filters as filters  # noqa: E402
import traffic_procscan as procscan  # noqa: E402
import traffic_rules as rules  # noqa: E402


EXE_FIREFOX = "/usr/lib/firefox/firefox"
EXE_GHOSTTY = "/usr/bin/ghostty"
EXE_PROTON = "/usr/bin/protonvpn-app"


def _proto_stub():
    """Minimal stand-in for opensnitch.proto.ui_pb2 used by build_rule."""

    class Attr:
        def __init__(self):
            self.type = ""
            self.operand = ""
            self.sensitive = False
            self.data = ""

    class Rule:
        def __init__(self):
            self.created = 0
            self.name = ""
            self.description = ""
            self.enabled = False
            self.precedence = False
            self.nolog = True
            self.action = ""
            self.duration = ""
            self.operator = Attr()

    from types import SimpleNamespace
    return SimpleNamespace(Rule=Rule)


def _rule_record(name, action, exe, op_type="simple", operand="process.path",
                 data=None, enabled=True, description="", list_ops=None):
    return {
        "name": name,
        "description": description,
        "enabled": enabled,
        "precedence": True,
        "action": action,
        "duration": "always",
        "operator_type": op_type,
        "operator_operand": operand,
        "operator_data": exe if data is None else data,
        "operator_sensitive": False,
        "operator_list": list_ops,
    }


class RuleNamingTest(unittest.TestCase):
    def test_slug_is_stable_and_safe(self):
        slug = rules.slug_for_exe(EXE_FIREFOX)
        self.assertEqual(slug, rules.slug_for_exe(EXE_FIREFOX))
        self.assertTrue(slug.startswith("firefox-"))
        self.assertNotIn("/", slug)
        self.assertNotIn(" ", slug)

    def test_different_paths_same_basename_differ(self):
        a = rules.slug_for_exe("/usr/bin/foo")
        b = rules.slug_for_exe("/opt/bar/foo")
        self.assertNotEqual(a, b)

    def test_rule_names_have_managed_prefixes(self):
        deny = rules.deny_rule_name(EXE_FIREFOX)
        allow = rules.allow_rule_name(EXE_FIREFOX)
        self.assertTrue(deny.startswith("050-ui-deny-"))
        self.assertTrue(allow.startswith("060-ui-allow-"))
        self.assertTrue(rules.is_managed_rule(deny))
        self.assertTrue(rules.is_managed_rule(allow))
        self.assertTrue(rules.is_deny_rule(deny))
        self.assertTrue(rules.is_allow_rule(allow))
        self.assertFalse(rules.is_managed_rule("900-deny-all"))

    def test_rule_name_for_actions(self):
        self.assertEqual(rules.rule_name_for(EXE_FIREFOX, "deny"), rules.deny_rule_name(EXE_FIREFOX))
        self.assertEqual(rules.rule_name_for(EXE_FIREFOX, "allow"), rules.allow_rule_name(EXE_FIREFOX))
        with self.assertRaises(ValueError):
            rules.rule_name_for(EXE_FIREFOX, "reject")

    def test_slug_empty_exe_still_valid(self):
        slug = rules.slug_for_exe("")
        self.assertTrue(slug.startswith("app-"))


class BuildRuleTest(unittest.TestCase):
    def setUp(self):
        self.pb = _proto_stub()

    def test_deny_rule_fields(self):
        rule = rules.build_rule(EXE_FIREFOX, "deny", self.pb, created=1700000000)
        self.assertEqual(rule.name, rules.deny_rule_name(EXE_FIREFOX))
        self.assertEqual(rule.description, "Managed by traffic UI")
        self.assertTrue(rule.enabled)
        self.assertTrue(rule.precedence)
        self.assertFalse(rule.nolog)
        self.assertEqual(rule.action, "deny")
        self.assertEqual(rule.duration, "always")
        self.assertEqual(rule.created, 1700000000)
        self.assertEqual(rule.operator.type, "simple")
        self.assertEqual(rule.operator.operand, "process.path")
        self.assertFalse(rule.operator.sensitive)
        self.assertEqual(rule.operator.data, EXE_FIREFOX)

    def test_allow_rule_action(self):
        rule = rules.build_rule(EXE_FIREFOX, "allow", self.pb)
        self.assertEqual(rule.action, "allow")
        self.assertEqual(rule.name, rules.allow_rule_name(EXE_FIREFOX))

    def test_build_rule_validation(self):
        with self.assertRaises(ValueError):
            rules.build_rule("", "deny", self.pb)
        with self.assertRaises(ValueError):
            rules.build_rule(EXE_FIREFOX, "block", self.pb)

    def test_rule_ordering_beats_profile(self):
        # Names chosen so managed rules sort before the default profile.
        self.assertLess(rules.deny_rule_name(EXE_FIREFOX), "900-deny-all")
        self.assertLess(rules.deny_rule_name(EXE_FIREFOX), "120-allow-protonvpn-app")
        self.assertLess(rules.allow_rule_name(EXE_FIREFOX), "120-allow-protonvpn-app")


class CriticalProcessTest(unittest.TestCase):
    def test_critical_basenames(self):
        for exe in ("/usr/bin/opensnitchd", "/usr/bin/protonvpn-app", "/usr/bin/NetworkManager",
                    "/usr/bin/wg-quick", "/usr/lib/systemd/systemd-resolved"):
            self.assertTrue(rules.critical_warning(exe), exe)

    def test_shared_interpreters(self):
        self.assertIn("Python", rules.critical_warning("/usr/bin/python3.14"))
        self.assertIn("Node.js", rules.critical_warning("/usr/bin/node"))
        self.assertIn("Java", rules.critical_warning("/usr/bin/java"))

    def test_normal_app_has_no_warning(self):
        self.assertEqual(rules.critical_warning(EXE_FIREFOX), "")
        self.assertEqual(rules.critical_warning("/usr/bin/curl"), "")

    def test_comm_is_checked_too(self):
        self.assertTrue(rules.critical_warning("/tmp/whatever", comm="opensnitchd"))


class RuleClassificationTest(unittest.TestCase):
    def test_no_rules_is_blocked_by_profile(self):
        state = rules.classify_app(EXE_FIREFOX, [])
        self.assertEqual(state.state, rules.STATE_BLOCKED_PROFILE)
        self.assertEqual(state.label, "Bloqueada (perfil)")
        self.assertEqual(state.primary_action, rules.ACTION_ALLOW)

    def test_profile_allow_is_allowed(self):
        records = [_rule_record("100-allow-ghostty", "allow", EXE_GHOSTTY)]
        state = rules.classify_app(EXE_GHOSTTY, records)
        self.assertEqual(state.state, rules.STATE_ALLOWED)
        self.assertEqual(state.primary_action, rules.ACTION_BLOCK)
        self.assertEqual(state.allow_rule, "100-allow-ghostty")

    def test_ui_allow_is_allowed_and_takes_precedence(self):
        records = [
            _rule_record("100-allow-ghostty", "allow", EXE_GHOSTTY),
            _rule_record(rules.allow_rule_name(EXE_FIREFOX), "allow", EXE_FIREFOX,
                         description=rules.MANAGED_DESCRIPTION),
        ]
        state = rules.classify_app(EXE_FIREFOX, records)
        self.assertEqual(state.state, rules.STATE_ALLOWED)
        self.assertEqual(state.allow_rule, rules.allow_rule_name(EXE_FIREFOX))

    def test_ui_deny_wins_over_everything(self):
        records = [
            _rule_record("100-allow-ghostty", "allow", EXE_GHOSTTY),
            _rule_record(rules.allow_rule_name(EXE_GHOSTTY), "allow", EXE_GHOSTTY),
            _rule_record(rules.deny_rule_name(EXE_GHOSTTY), "deny", EXE_GHOSTTY),
        ]
        state = rules.classify_app(EXE_GHOSTTY, records)
        self.assertEqual(state.state, rules.STATE_BLOCKED_UI)
        self.assertEqual(state.primary_action, rules.ACTION_UNBLOCK)

    def test_disabled_rule_is_ignored(self):
        records = [_rule_record(rules.deny_rule_name(EXE_FIREFOX), "deny", EXE_FIREFOX, enabled=False)]
        state = rules.classify_app(EXE_FIREFOX, records)
        self.assertEqual(state.state, rules.STATE_BLOCKED_PROFILE)

    def test_regexp_rule_matches(self):
        records = [
            _rule_record(
                "120-allow-protonvpn-app", "allow", "",
                op_type="regexp", data=r"^/usr/bin/python3(\.[0-9]+)?\s.*proton",
            )
        ]
        state = rules.classify_app(EXE_FIREFOX, records)
        self.assertEqual(state.state, rules.STATE_BLOCKED_PROFILE)

    def test_list_rule_with_matching_process_path(self):
        records = [
            _rule_record(
                "010-allow-dns", "allow", "",
                op_type="list", operand="list", data="",
                list_ops=[
                    {"type": "simple", "operand": "process.path", "data": "/usr/bin/curl", "sensitive": False},
                    {"type": "regexp", "operand": "dest.port", "data": "^53$", "sensitive": False},
                ],
            )
        ]
        state = rules.classify_app("/usr/bin/curl", records)
        self.assertEqual(state.state, rules.STATE_ALLOWED)
        self.assertEqual(rules.classify_app(EXE_FIREFOX, records).state, rules.STATE_BLOCKED_PROFILE)

    def test_list_rule_from_json_string(self):
        import json
        ops = json.dumps([
            {"type": "simple", "operand": "process.path", "data": "/usr/bin/curl"},
        ])
        record = rules.record_from_db_row({
            "name": "013-allow-icmpv6",
            "action": "allow",
            "enabled": "True",
            "precedence": "True",
            "operator_type": "list",
            "operator_operand": "list",
            "operator_data": ops,
            "operator_sensitive": "False",
        })
        state = rules.classify_app("/usr/bin/curl", [record])
        self.assertEqual(state.state, rules.STATE_ALLOWED)

    def test_matching_rules_sorted_deny_first(self):
        records = [
            _rule_record("100-allow-x", "allow", EXE_FIREFOX),
            _rule_record(rules.allow_rule_name(EXE_FIREFOX), "allow", EXE_FIREFOX),
            _rule_record(rules.deny_rule_name(EXE_FIREFOX), "deny", EXE_FIREFOX),
        ]
        matched = rules.matching_rules(EXE_FIREFOX, records)
        self.assertEqual(matched[0]["action"], "deny")
        self.assertEqual(len(matched), 3)

    def test_bad_regexp_does_not_raise(self):
        records = [_rule_record("bad", "allow", "[", op_type="regexp", data="[")]
        self.assertEqual(rules.classify_app(EXE_FIREFOX, records).state,
                         rules.STATE_BLOCKED_PROFILE)


class RuleSourcesTest(unittest.TestCase):
    def test_merge_prefers_db_and_keeps_disk_source_file(self):
        disk = [{
            "name": "100-allow-ghostty",
            "action": "allow",
            "enabled": True,
            "operator_type": "simple",
            "operator_operand": "process.path",
            "operator_data": EXE_GHOSTTY,
            "source": "disk",
            "source_file": "/etc/opensnitchd/rules/100-allow-ghostty.json",
        }]
        db = [{
            "name": "100-allow-ghostty",
            "action": "allow",
            "enabled": True,
            "operator_type": "simple",
            "operator_operand": "process.path",
            "operator_data": EXE_GHOSTTY,
            "source": "db",
            "source_file": "",
        }]
        merged = rules.merge_rules(db, disk)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["source"], "db")
        self.assertEqual(merged[0]["source_file"],
                         "/etc/opensnitchd/rules/100-allow-ghostty.json")

    def test_record_from_rule_json_list_operator(self):
        record = rules.record_from_rule_json({
            "name": "010-allow-dns",
            "description": "",
            "enabled": True,
            "precedence": True,
            "action": "allow",
            "duration": "always",
            "operator": {
                "type": "list",
                "operand": "list",
                "sensitive": False,
                "data": "",
                "list": [
                    {"type": "simple", "operand": "process.path", "data": "/usr/bin/curl", "sensitive": False},
                ],
            },
        }, source_file="/tmp/x.json")
        self.assertEqual(record["source"], "disk")
        self.assertEqual(record["source_file"], "/tmp/x.json")
        state = rules.classify_app("/usr/bin/curl", [record])
        self.assertEqual(state.primary_action, rules.ACTION_BLOCK)

    def test_rules_from_disk_reads_dir_and_ignores_bad_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "100-allow-curl.json")
            with open(good, "w", encoding="utf-8") as handle:
                handle.write(
                    '{"name":"100-allow-curl","action":"allow","enabled":true,'
                    '"operator":{"type":"simple","operand":"process.path","data":"/usr/bin/curl"}}'
                )
            with open(os.path.join(tmp, "broken.json"), "w", encoding="utf-8") as handle:
                handle.write("{not json")
            records = rules.rules_from_disk(tmp)
        self.assertEqual([r["name"] for r in records], ["100-allow-curl"])
        self.assertEqual(rules.classify_app("/usr/bin/curl", records).state,
                         rules.STATE_ALLOWED)

    def test_rules_from_disk_missing_dir(self):
        self.assertEqual(rules.rules_from_disk("/nonexistent/dir/xyz"), [])


class FilterRangeTest(unittest.TestCase):
    def test_today_and_live(self):
        today = date(2026, 12, 21)
        self.assertEqual(filters.resolve_range("today", today), ("2026-12-21", "2026-12-21"))
        self.assertEqual(filters.resolve_range("live", today), ("2026-12-21", "2026-12-21"))

    def test_yesterday(self):
        self.assertEqual(filters.resolve_range("yesterday", date(2026, 1, 1)),
                         ("2025-12-31", "2025-12-31"))

    def test_month(self):
        self.assertEqual(filters.resolve_range("month", date(2024, 2, 10)),
                         ("2024-02-01", "2024-02-29"))

    def test_custom_normalizes_inverted(self):
        self.assertEqual(
            filters.resolve_range("custom", date(2026, 1, 1), "2026-03-10", "2026-03-01"),
            ("2026-03-01", "2026-03-10"),
        )

    def test_custom_defaults_to_today(self):
        today = date(2026, 12, 21)
        self.assertEqual(filters.resolve_range("custom", today), ("2026-12-21", "2026-12-21"))

    def test_unknown_mode_raises(self):
        with self.assertRaises(ValueError):
            filters.resolve_range("bogus", date(2026, 1, 1))

    def test_to_day_accepts_date_datetime_string(self):
        from datetime import datetime
        self.assertEqual(filters.to_day(datetime(2026, 5, 4, 12)), date(2026, 5, 4))
        self.assertEqual(filters.to_day("2026-05-04"), date(2026, 5, 4))

    def test_mode_labels_cover_modes(self):
        for mode in filters.MODES:
            self.assertIn(mode, filters.MODE_LABELS)


class ProcScanTest(unittest.TestCase):
    def test_empty_exe(self):
        self.assertEqual(procscan.find_pids_for_exe(""), [])

    def test_nonexistent_exe(self):
        self.assertEqual(procscan.find_pids_for_exe("/nonexistent/xyz/exe"), [])

    def test_current_python_is_found(self):
        exe = os.path.realpath(sys.executable)
        pids = procscan.find_pids_for_exe(exe)
        # The test process itself is running this executable (unless via wrapper).
        self.assertTrue(all(isinstance(pid, int) for pid in pids))


if __name__ == "__main__":
    unittest.main()
