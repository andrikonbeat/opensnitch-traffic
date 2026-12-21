"""Tests for scripts/opensnitch_settings.py (settings.conf [plugins] helper)."""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import opensnitch_settings as settings  # noqa: E402


BASE_SETTINGS = """[database]
file=file::memory:
type=0

[global]
default_action=0

[statsDialog]
general_filter_text=
"""


class SettingsHelperTest(unittest.TestCase):
    def test_add_to_existing_file_without_plugins_section(self):
        lines = BASE_SETTINGS.splitlines()
        new_lines, changed = settings.add_plugin(lines, "traffic")
        self.assertTrue(changed)
        self.assertEqual(settings.read_plugin_list(new_lines), ["traffic"])
        self.assertIn("default_action=0", new_lines)
        self.assertEqual(new_lines[new_lines.index("[plugins]") + 1], "list=traffic")

    def test_add_is_idempotent(self):
        lines = BASE_SETTINGS.splitlines()
        first, _ = settings.add_plugin(lines, "traffic")
        second, changed = settings.add_plugin(first, "traffic")
        self.assertFalse(changed)
        self.assertEqual(second, first)

    def test_add_appends_to_existing_plugins_list(self):
        lines = BASE_SETTINGS.splitlines() + ["", "[plugins]", "list=highlight"]
        new_lines, changed = settings.add_plugin(lines, "traffic")
        self.assertTrue(changed)
        self.assertEqual(settings.read_plugin_list(new_lines), ["highlight", "traffic"])

    def test_add_creates_list_key_in_existing_section(self):
        lines = BASE_SETTINGS.splitlines() + ["", "[plugins]"]
        new_lines, changed = settings.add_plugin(lines, "traffic")
        self.assertTrue(changed)
        self.assertEqual(settings.read_plugin_list(new_lines), ["traffic"])

    def test_add_to_empty_file(self):
        new_lines, changed = settings.add_plugin([], "traffic")
        self.assertTrue(changed)
        self.assertEqual(new_lines[0], "[plugins]")
        self.assertEqual(new_lines[1], "list=traffic")
        self.assertEqual(settings.read_plugin_list(new_lines), ["traffic"])

    def test_remove_keeps_other_plugins(self):
        lines = BASE_SETTINGS.splitlines() + ["", "[plugins]", "list=traffic, highlight"]
        new_lines, changed = settings.remove_plugin(lines, "traffic")
        self.assertTrue(changed)
        self.assertEqual(settings.read_plugin_list(new_lines), ["highlight"])
        self.assertIn("default_action=0", new_lines)

    def test_remove_last_plugin_removes_section(self):
        lines = (
            BASE_SETTINGS.splitlines()
            + ["", "[plugins]", "list=traffic", "", "[other]", "key=value"]
        )
        new_lines, changed = settings.remove_plugin(lines, "traffic")
        self.assertTrue(changed)
        self.assertNotIn("[plugins]", new_lines)
        self.assertEqual(settings.read_plugin_list(new_lines), [])
        self.assertIn("[other]", new_lines)
        self.assertIn("key=value", new_lines)

    def test_remove_missing_plugin_is_noop(self):
        lines = BASE_SETTINGS.splitlines()
        new_lines, changed = settings.remove_plugin(lines, "traffic")
        self.assertFalse(changed)
        self.assertEqual(new_lines, lines)

    def test_quoted_and_spaced_list_items(self):
        lines = ["[plugins]", 'list="traffic", highlight']
        self.assertEqual(settings.read_plugin_list(lines), ["traffic", "highlight"])

    def test_roundtrip_on_disk_preserves_other_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "opensnitch", "settings.conf")
            os.makedirs(os.path.dirname(path))
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(BASE_SETTINGS)
            lines = settings.load_lines(path)
            lines, _ = settings.add_plugin(lines, "traffic")
            settings.save_lines(path, lines)
            with open(path, "r", encoding="utf-8") as handle:
                content = handle.read()
            self.assertIn("default_action=0", content)
            self.assertIn("[plugins]\nlist=traffic", content)

    def test_cli_add_and_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "settings.conf")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(BASE_SETTINGS)
            script = os.path.join(SCRIPTS, "opensnitch_settings.py")
            result = subprocess.run(
                [sys.executable, script, "add", "traffic", "--file", path],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("add traffic", result.stdout)
            lines = settings.load_lines(path)
            self.assertEqual(settings.read_plugin_list(lines), ["traffic"])
            subprocess.run(
                [sys.executable, script, "remove", "traffic", "--file", path],
                capture_output=True,
                text=True,
                check=True,
            )
            lines = settings.load_lines(path)
            self.assertEqual(settings.read_plugin_list(lines), [])
            self.assertNotIn("[plugins]", lines)


if __name__ == "__main__":
    unittest.main()
