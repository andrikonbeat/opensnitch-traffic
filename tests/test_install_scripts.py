"""Sandboxed tests for install.sh and uninstall.sh using temporary prefixes.

The scripts run with OPENSNITCH_TRAFFIC_TEST=1 and overridden paths so no
root privileges, systemd changes or real system directories are touched.
"""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(ROOT, "install.sh")
UNINSTALL = os.path.join(ROOT, "uninstall.sh")

sys_path_added = False


class InstallUninstallScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        base = self.tmpdir.name
        self.lib_dir = os.path.join(base, "lib", "opensnitch-traffic")
        self.data_dir = os.path.join(base, "data", "opensnitch-traffic")
        self.unit_path = os.path.join(base, "systemd", "opensnitch-trafficd.service")
        self.plugin_dir = os.path.join(base, "site", "opensnitch", "plugins", "traffic")
        self.config_dir = os.path.join(base, "home", ".config", "opensnitch")
        self.rules_dir = os.path.join(base, "rules")
        os.makedirs(self.config_dir, exist_ok=True)
        os.makedirs(self.rules_dir, exist_ok=True)
        self.settings_path = os.path.join(self.config_dir, "settings.conf")
        with open(self.settings_path, "w", encoding="utf-8") as handle:
            handle.write("[global]\ndefault_action=0\n\n[statsDialog]\nlast_tab=0\n")
        self.env = dict(os.environ)
        self.env.update({
            "OPENSNITCH_TRAFFIC_TEST": "1",
            "TRAFFIC_LIB_DIR": self.lib_dir,
            "TRAFFIC_DATA_DIR": self.data_dir,
            "TRAFFIC_UNIT_PATH": self.unit_path,
            "TRAFFIC_PLUGIN_DIR": self.plugin_dir,
            "TRAFFIC_CONFIG_DIR": self.config_dir,
            "TRAFFIC_RULES_DIR": self.rules_dir,
        })

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run(self, script, *args):
        return subprocess.run(
            ["bash", script, "--no-systemd", *args],
            capture_output=True,
            text=True,
            env=self.env,
            cwd=ROOT,
        )

    def _settings_text(self):
        with open(self.settings_path, "r", encoding="utf-8") as handle:
            return handle.read()

    def test_install_and_uninstall_cycle(self):
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

        # Collector and shared library
        self.assertTrue(os.path.isfile(os.path.join(self.lib_dir, "opensnitch_trafficd.py")))
        self.assertTrue(os.access(os.path.join(self.lib_dir, "opensnitch_trafficd.py"), os.X_OK))
        self.assertTrue(os.path.isfile(os.path.join(self.lib_dir, "opensnitch_traffic", "db.py")))
        self.assertTrue(os.path.isdir(self.data_dir))
        # Plugin files
        for name in ("traffic.py", "traffic_dialog.py", "traffic_rules.py",
                     "traffic_filters.py", "traffic_procscan.py"):
            self.assertTrue(os.path.isfile(os.path.join(self.plugin_dir, name)), name)
        # Unit file
        self.assertTrue(os.path.isfile(self.unit_path))
        # Action json and settings registration
        self.assertTrue(os.path.isfile(os.path.join(self.config_dir, "actions", "traffic.json")))
        settings_text = self._settings_text()
        self.assertIn("[plugins]\nlist=traffic", settings_text)
        self.assertIn("last_tab=0", settings_text)

        # Seed managed and profile rules plus a data file
        with open(os.path.join(self.rules_dir, "050-ui-deny-firefox-1234.json"), "w") as handle:
            handle.write("{}")
        with open(os.path.join(self.rules_dir, "060-ui-allow-foo-5678.json"), "w") as handle:
            handle.write("{}")
        with open(os.path.join(self.rules_dir, "100-allow-ghostty.json"), "w") as handle:
            handle.write("{}")
        with open(os.path.join(self.data_dir, "usage.sqlite"), "w") as handle:
            handle.write("fake")

        result = self._run(UNINSTALL)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse(os.path.exists(self.lib_dir))
        self.assertFalse(os.path.exists(self.plugin_dir))
        self.assertFalse(os.path.exists(self.unit_path))
        self.assertFalse(os.path.exists(os.path.join(self.config_dir, "actions", "traffic.json")))
        self.assertFalse(os.path.exists(self.data_dir))
        self.assertFalse(os.path.exists(os.path.join(self.rules_dir, "050-ui-deny-firefox-1234.json")))
        self.assertFalse(os.path.exists(os.path.join(self.rules_dir, "060-ui-allow-foo-5678.json")))
        self.assertTrue(os.path.exists(os.path.join(self.rules_dir, "100-allow-ghostty.json")))
        settings_text = self._settings_text()
        self.assertNotIn("traffic", settings_text)
        self.assertNotIn("[plugins]", settings_text)
        self.assertIn("last_tab=0", settings_text)

    def test_unit_file_uses_effective_install_paths(self):
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        with open(self.unit_path, "r", encoding="utf-8") as handle:
            unit_text = handle.read()
        self.assertIn(self.lib_dir, unit_text)
        self.assertIn(self.data_dir, unit_text)
        self.assertNotIn("/usr/local/lib/opensnitch-traffic", unit_text)
        self.assertNotIn("/var/lib/opensnitch-traffic", unit_text)

    def test_install_skip_deps_warns_when_nethogs_is_missing(self):
        bindir = os.path.join(self.tmpdir.name, "bin")
        os.makedirs(bindir)
        # Minimal PATH: every external command install.sh needs except nethogs.
        for name in ("dirname", "id", "getent", "python3", "install", "rm", "sed", "mktemp"):
            target = shutil.which(name)
            self.assertIsNotNone(target, name)
            os.symlink(target, os.path.join(bindir, name))
        env = dict(self.env)
        env["PATH"] = bindir
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, "bash")
        result = subprocess.run(
            [bash_bin, INSTALL, "--no-systemd", "--skip-deps"],
            capture_output=True, text=True, env=env, cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("nethogs no está instalado", result.stderr)

    def test_install_is_idempotent(self):
        for _ in range(2):
            result = self._run(INSTALL, "--skip-deps")
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        settings_text = self._settings_text()
        self.assertEqual(settings_text.count("list=traffic"), 1)

    def test_install_preserves_existing_highlight_plugin(self):
        with open(self.settings_path, "w", encoding="utf-8") as handle:
            handle.write("[global]\ndefault_action=0\n\n[plugins]\nlist=highlight\n")
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("list=highlight, traffic", self._settings_text())
        result = self._run(UNINSTALL)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("list=highlight", self._settings_text())

    def test_uninstall_keep_data_and_keep_rules(self):
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        with open(os.path.join(self.data_dir, "usage.sqlite"), "w") as handle:
            handle.write("fake")
        deny_rule = os.path.join(self.rules_dir, "050-ui-deny-x-1.json")
        with open(deny_rule, "w") as handle:
            handle.write("{}")
        result = self._run(UNINSTALL, "--keep-data", "--keep-rules")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.data_dir, "usage.sqlite")))
        self.assertTrue(os.path.isfile(deny_rule))

    def test_uninstall_twice_is_safe(self):
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(self._run(UNINSTALL).returncode, 0)
        second = self._run(UNINSTALL)
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)

    def test_uninstall_removes_empty_settings_file_created_by_install(self):
        os.unlink(self.settings_path)
        result = self._run(INSTALL, "--skip-deps")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(os.path.isfile(self.settings_path))
        result = self._run(UNINSTALL)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse(os.path.exists(self.settings_path))

    def test_scripts_pass_bash_syntax_check(self):
        for script in (INSTALL, UNINSTALL):
            result = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
