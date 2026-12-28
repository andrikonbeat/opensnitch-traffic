import os
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_COMMON = os.path.join(REPO_ROOT, "common")
sys.path.insert(0, os.path.join(REPO_ROOT, "collector"))
sys.path.insert(0, _COMMON)
# The collector's bootstrap prefers an installed lib dir over the repo copy.
# Force it to the repo's common/ so tests always exercise the working tree
# code, never a stale /usr/local/lib/opensnitch-traffic install.
os.environ["OPENSNITCH_TRAFFIC_LIB"] = _COMMON

import opensnitch_trafficd as daemon  # noqa: E402
from opensnitch_traffic import db  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_parses_trace_blocks(self):
        parser = daemon.NethogsTraceParser()
        self.assertEqual(parser.feed_line("\nRefreshing:\n"), [])
        self.assertIsNone(parser.feed_line("/usr/bin/firefox/123/1000\t1500\t2500\n"))
        self.assertIsNone(parser.feed_line("unknown TCP/0/0\t10\t20\n"))
        self.assertIsNone(parser.feed_line("garbage without tabs\n"))
        samples = parser.feed_line("Refreshing:")
        self.assertEqual(len(samples), 1)
        sample = samples[0]
        self.assertEqual(sample.name, "/usr/bin/firefox")
        self.assertEqual(sample.pid, 123)
        self.assertEqual(sample.uid, 1000)
        self.assertEqual(sample.tx, 1500)
        self.assertEqual(sample.rx, 2500)

    def test_path_with_slashes_and_floats(self):
        sample = daemon.NethogsTraceParser.parse_sample_line(
            "/opt/My App/run/42/1000\t1.5e+06\t2.25e+06"
        )
        self.assertIsNotNone(sample)
        self.assertEqual(sample.name, "/opt/My App/run")
        self.assertEqual(sample.pid, 42)
        self.assertEqual(sample.tx, 1500000)
        self.assertEqual(sample.rx, 2250000)

    def test_skips_unknown_and_invalid(self):
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("unknown UDP/0/0\t1\t2"))
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("/bin/app/notapid/0\t1\t2"))
        self.assertIsNone(daemon.NethogsTraceParser.parse_sample_line("/bin/app/7/0\tx\t2"))

    def test_flush_returns_pending(self):
        parser = daemon.NethogsTraceParser()
        parser.feed_line("Refreshing:")
        parser.feed_line("/bin/app/7/1000\t5\t6")
        samples = parser.flush()
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0].pid, 7)
        self.assertEqual(parser.flush(), [])


class DeltaTrackerTests(unittest.TestCase):
    def setUp(self):
        self.resolver = lambda pid, fallback: "/usr/bin/app" if pid in (10, 11) else "/usr/bin/other"
        self.tracker = daemon.NethogsDeltaTracker(exe_resolver=self.resolver)

    def test_computes_deltas_and_aggregates(self):
        # First snapshot primes the tracker; no events are emitted.
        self.assertEqual(self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        ), [])

        # Second snapshot yields deltas since the first.
        events = self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 150, 300),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/usr/bin/app")
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 100)

        # Third snapshot yields deltas since the second.  pid 11 is unchanged,
        # so only pid 10 contributes to the aggregate.
        events = self.tracker.update(
            [
                daemon.RawSample("/usr/bin/app", 10, 1000, 200, 400),
                daemon.RawSample("/usr/bin/app", 11, 1000, 50, 60),
            ]
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 100)

    def test_resets_when_totals_decrease(self):
        # A backwards counter means nethogs restarted or the key was reused:
        # the tracker re-seeds and emits nothing (never counts the reset
        # value in full).
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        self.assertEqual(
            self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 10, 20)]),
            [],
        )
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 20, 40)])
        self.assertEqual(events[0].tx, 10)
        self.assertEqual(events[0].rx, 20)

    def test_reappearing_process_is_not_double_counted(self):
        # Process accumulates 100/200 while active...
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 150, 250)])
        # ...then goes idle and nethogs stops listing it...
        self.assertEqual(self.tracker.update([daemon.RawSample("/usr/bin/app", 20, 1000, 1, 1)]), [])
        # ...and comes back with its cumulative history intact: the history
        # must NOT be re-counted, only new bytes since then.
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 200, 300)])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].tx, 50)
        self.assertEqual(events[0].rx, 50)

    def test_reappearing_idle_process_counts_only_new_bytes(self):
        self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)])
        # Process goes idle for several snapshots.
        for _ in range(3):
            self.tracker.update([daemon.RawSample("/usr/bin/other", 20, 1000, 1, 1)])
        # Process is listed again with the same cumulative value (no new
        # traffic yet): nothing must be emitted.
        self.assertEqual(self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 100, 200)]), [])
        events = self.tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 110, 210)])
        self.assertEqual(events[0].tx, 10)
        self.assertEqual(events[0].rx, 10)

    def test_unknown_grouper_falls_back_to_exe(self):
        # When the process is gone before /proc can be read, the grouper
        # reports "unknown": the tracker must attribute the bytes to the
        # nethogs-reported executable instead of lumping them under "unknown".
        tracker = daemon.NethogsDeltaTracker(
            exe_resolver=lambda pid, fallback: fallback or "unknown",
            grouper=lambda pids: {pid: ("unknown", "unknown") for pid in pids},
        )
        tracker.update([daemon.RawSample("curl", 10, 1000, 10, 20)])
        events = tracker.update([daemon.RawSample("curl", 10, 1000, 30, 50)])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "curl")
        self.assertEqual(events[0].app, "curl")
        self.assertEqual(events[0].rx, 30)
        self.assertEqual(events[0].tx, 20)

    def test_auto_backend_requires_nethogs(self):
        with mock.patch.object(daemon.shutil, "which", return_value=None):
            with self.assertRaises(daemon.BackendError):
                daemon.make_backend("auto")

    def test_auto_backend_uses_nethogs_when_available(self):
        with mock.patch.object(daemon.shutil, "which", return_value="/usr/bin/nethogs"):
            backend = daemon.make_backend("auto")
        self.assertIsInstance(backend, daemon.NethogsBackend)

    def test_ignores_pid_zero(self):
        self.assertEqual(
            self.tracker.update([daemon.RawSample("unknown TCP", 0, 0, 10, 10)]), []
        )

    def test_grouper_merges_subprocesses_under_app_root(self):
        # Two Chrome PIDs (one reported with a full command line) mapped by the
        # grouper to the same application root must aggregate into one event.
        # The exe_resolver simulates /proc/<pid>/exe for both PIDs, as a live
        # system would provide.
        grouper = lambda pids: {
            10: ("/opt/google/chrome/chrome", "chrome"),
            11: ("/opt/google/chrome/chrome", "chrome"),
        }
        tracker = daemon.NethogsDeltaTracker(
            exe_resolver=lambda pid, fb: "/opt/google/chrome/chrome",
            grouper=grouper,
        )
        tracker.update([
            daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 0, 0),
            daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 0, 0),
        ])
        events = tracker.update([
            daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 100, 50),
            daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 200, 50),
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/opt/google/chrome/chrome")
        self.assertEqual(events[0].comm, "chrome")
        self.assertEqual(events[0].app, "/opt/google/chrome/chrome")
        self.assertEqual(events[0].rx, 100)  # 50 + 50
        self.assertEqual(events[0].tx, 300)  # 100 + 200

    def test_grouper_exception_falls_back_to_per_process(self):
        # A broken grouper must not break accounting.
        def bad_grouper(pids):
            raise RuntimeError("boom")
        tracker = daemon.NethogsDeltaTracker(
            exe_resolver=lambda pid, fb: "/usr/bin/app", grouper=bad_grouper
        )
        tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 0, 0)])
        events = tracker.update([daemon.RawSample("/usr/bin/app", 10, 1000, 10, 20)])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/usr/bin/app")

    def test_cli_no_app_grouping_flag(self):
        parser = daemon.build_arg_parser()
        self.assertFalse(parser.parse_args([]).no_app_grouping)
        self.assertTrue(parser.parse_args(["--no-app-grouping"]).no_app_grouping)

    def test_make_backend_passes_group_apps(self):
        with mock.patch.object(daemon.shutil, "which", return_value="/usr/bin/nethogs"):
            backend = daemon.make_backend("auto", group_apps=False)
        self.assertFalse(backend.group_apps)
        with mock.patch.object(daemon.shutil, "which", return_value="/usr/bin/nethogs"):
            backend = daemon.make_backend("auto")
        self.assertTrue(backend.group_apps)


class BackendTests(unittest.TestCase):
    def test_nethogs_command_default_and_devices(self):
        self.assertEqual(
            daemon.NethogsBackend(interval=2).command(),
            ["nethogs", "-t", "-v", "2", "-d", "2", "-C"],
        )
        self.assertEqual(
            daemon.NethogsBackend(interval=1, devices=["eth0", "wg0"]).command()[-2:],
            ["eth0", "wg0"],
        )

    def test_missing_nethogs_raises_backend_error(self):
        backend = daemon.NethogsBackend(binary="/nonexistent/nethogs-binary")
        with self.assertRaises(daemon.BackendError):
            next(backend.iter_batches())

    def test_resolve_exe_fallback(self):
        self.assertEqual(daemon.resolve_exe(999999999, "/bin/fallback"), "/bin/fallback")
        self.assertNotEqual(daemon.resolve_exe(os.getpid(), "fallback"), "fallback")

    def test_clean_executable_strips_command_line(self):
        # nethogs sometimes reports the full command line; keep only the exe.
        self.assertEqual(
            daemon.clean_executable("/opt/google/chrome/chrome --type=renderer --x=1"),
            "/opt/google/chrome/chrome",
        )
        self.assertEqual(daemon.clean_executable("npm view gentle-pi version"), "npm")
        self.assertEqual(daemon.clean_executable("/usr/bin/curl"), "/usr/bin/curl")
        self.assertEqual(daemon.clean_executable(""), "")
        self.assertEqual(daemon.clean_executable(None), "")
        self.assertEqual(daemon.clean_executable("  /bin/sh -c 'x'  "), "/bin/sh")

    def test_resolve_exe_cleans_command_line_fallback(self):
        # When /proc/<pid>/exe is unavailable, the command-line fallback must
        # be cleaned so Chrome subprocesses group under the real executable.
        self.assertEqual(
            daemon.resolve_exe(999999999, "/opt/google/chrome/chrome --type=renderer"),
            "/opt/google/chrome/chrome",
        )
        self.assertEqual(
            daemon.resolve_exe(999999999, "npm view pi-provider version"),
            "npm",
        )

    def test_tracker_groups_chrome_subprocesses_under_one_exe(self):
        # Two different PIDs of the same Chrome executable (one reported with
        # a full command line) must aggregate into a single event.
        tracker = daemon.NethogsDeltaTracker(
            exe_resolver=lambda pid, fb: daemon.resolve_exe(999999999, fb)
        )
        tracker.update([
            daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 0, 0),
            daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 0, 0),
        ])
        events = tracker.update([
            daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 100, 50),
            daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 200, 50),
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/opt/google/chrome/chrome")
        # rx: 50 + 50 = 100; tx: 100 + 200 = 300, both under the one exe.
        self.assertEqual(events[0].rx, 100)
        self.assertEqual(events[0].tx, 300)


class VpnTunnelAdjusterTests(unittest.TestCase):
    def setUp(self):
        self.adjuster = daemon.VpnTunnelAdjuster(processes=("openvpn", "windscribe"))

    def _set_tun(self, rx, tx):
        return mock.patch.object(
            daemon.VpnTunnelAdjuster, "_tun_counters", return_value={"tun0": (rx, tx)}
        )

    def test_first_sighting_seeds_without_subtracting(self):
        events = [daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=1000, tx=500)]
        with self._set_tun(100000, 50000):
            result = self.adjuster.adjust(events, ts=1)
        self.assertEqual(result[0].rx, 1000)
        self.assertEqual(result[0].tx, 500)

    def test_subtracts_tun_payload_from_vpn_process_only(self):
        vpn = daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=15000, tx=8000)
        app = daemon.Event(exe="/usr/lib/firefox/firefox", comm="firefox", uid=1000, rx=700, tx=300)
        other = daemon.Event(exe="/usr/bin/curl", comm="curl", uid=1000, rx=50, tx=10)
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([vpn], ts=1)  # seed
        with self._set_tun(110000, 56000):  # +10000 rx, +6000 tx payload
            result = self.adjuster.adjust([vpn, app, other], ts=2)
        by_exe = {e.exe: e for e in result}
        # VPN keeps only its own overhead: outer bytes minus tunnel payload.
        self.assertEqual(by_exe["/usr/sbin/openvpn"].rx, 5000)
        self.assertEqual(by_exe["/usr/sbin/openvpn"].tx, 2000)
        # Non-VPN events are untouched.
        self.assertEqual(by_exe["/usr/lib/firefox/firefox"].rx, 700)
        self.assertEqual(by_exe["/usr/lib/firefox/firefox"].tx, 300)
        self.assertEqual(by_exe["/usr/bin/curl"].rx, 50)
        self.assertEqual(by_exe["/usr/bin/curl"].tx, 10)

    def test_drops_vpn_event_when_payload_exceeds_outer_bytes(self):
        vpn = daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=500, tx=0)
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([vpn], ts=1)
        with self._set_tun(110000, 50000):  # payload rx 10000 > outer rx 500
            result = self.adjuster.adjust([vpn], ts=2)
        self.assertEqual(result, [])

    def test_counter_reset_reseeds_without_subtracting(self):
        vpn = daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=900, tx=100)
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([vpn], ts=1)
        with self._set_tun(500, 300):  # tun recreated: counters went backwards
            result = self.adjuster.adjust([vpn], ts=2)
        self.assertEqual(result[0].rx, 900)
        self.assertEqual(result[0].tx, 100)

    def test_comm_matches_patterns_too(self):
        # comm "windscribe" matches the pattern even with a generic exe name.
        vpn = daemon.Event(exe="/usr/bin/python", comm="windscribe", uid=0, rx=2000, tx=0)
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([vpn], ts=1)
        with self._set_tun(120000, 50000):  # +20000 payload > outer rx 2000
            result = self.adjuster.adjust([vpn], ts=2)
        # rx capped at 0, tx already 0 -> the whole event is dropped.
        self.assertEqual(result, [])

    def test_tun_payload_is_subtracted_once_across_multiple_vpn_processes(self):
        openvpn = daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=6000, tx=4000)
        windscribe = daemon.Event(
            exe="/opt/windscribe/Windscribe", comm="Windscribe", uid=1000, rx=4000, tx=1000
        )
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([openvpn, windscribe], ts=1)  # seed
        with self._set_tun(105000, 52000):  # +5000 rx / +2000 tx tunnel payload
            result = self.adjuster.adjust([openvpn, windscribe], ts=2)
        by_exe = {e.exe: e for e in result}
        # 5000 rx split 60/40 and 2000 tx split 80/20: subtracted exactly once.
        self.assertEqual(by_exe["/usr/sbin/openvpn"].rx, 3000)
        self.assertEqual(by_exe["/opt/windscribe/Windscribe"].rx, 2000)
        self.assertEqual(by_exe["/usr/sbin/openvpn"].tx, 2400)
        self.assertEqual(by_exe["/opt/windscribe/Windscribe"].tx, 600)

    def test_multiple_vpn_processes_drop_when_payload_exceeds_outer_bytes(self):
        openvpn = daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=300, tx=0)
        windscribe = daemon.Event(
            exe="/opt/windscribe/Windscribe", comm="Windscribe", uid=1000, rx=200, tx=0
        )
        with self._set_tun(100000, 50000):
            self.adjuster.adjust([openvpn, windscribe], ts=1)  # seed
        with self._set_tun(101000, 50000):  # +1000 rx > 300 + 200
            self.assertEqual(self.adjuster.adjust([openvpn, windscribe], ts=2), [])

    def test_disabled_patterns_return_events_unchanged(self):
        adjuster = daemon.VpnTunnelAdjuster(processes=())
        events = [daemon.Event(exe="/usr/sbin/openvpn", comm="openvpn", uid=0, rx=10, tx=5)]
        with self._set_tun(999, 999):
            result = adjuster.adjust(events, ts=1)
        self.assertIs(result, events)

    def test_cli_vpn_defaults(self):
        parser = daemon.build_arg_parser()
        args = parser.parse_args([])
        self.assertIn("openvpn", args.vpn_processes)
        self.assertFalse(args.no_vpn_adjust)
        args_off = parser.parse_args(["--no-vpn-adjust"])
        self.assertTrue(args_off.no_vpn_adjust)


def _fake_read_info(tree):
    """Build a read_info callable from a {pid: (ppid, exe, comm)} dict."""
    def read(pid):
        return tree.get(pid, (None, None, None))
    return read


class ProcessTreeGroupingTests(unittest.TestCase):
    def test_read_proc_info_current_process(self):
        ppid, exe, comm = daemon.read_proc_info(os.getpid())
        self.assertIsInstance(ppid, int)
        self.assertGreater(ppid, 0)
        self.assertTrue(comm)  # non-empty process name

    def test_read_proc_info_missing_pid(self):
        self.assertEqual(daemon.read_proc_info(999999999), (None, None, None))
        self.assertEqual(daemon.read_proc_info(0), (None, None, None))

    def test_git_helper_groups_under_git(self):
        tree = {
            100: (50, "/usr/lib/git-core/git-remote-http", "git-remote-http"),
            50: (10, "/usr/bin/git", "git"),
            10: (1, "/usr/bin/bash", "bash"),
        }
        result = daemon.group_by_app_tree([100], read_info=_fake_read_info(tree))
        self.assertEqual(result[100], ("/usr/bin/git", "git"))

    def test_top_level_process_maps_to_itself(self):
        # A python script whose parent is a shell roots to itself.
        tree = {
            200: (10, "/usr/bin/python3.14", "python3.14"),
            10: (1, "/usr/bin/bash", "bash"),
        }
        result = daemon.group_by_app_tree([200], read_info=_fake_read_info(tree))
        self.assertEqual(result[200], ("/usr/bin/python3.14", "python3.14"))

    def test_chrome_subprocesses_group_under_topmost_chrome(self):
        tree = {
            300: (250, "/opt/google/chrome/chrome", "chrome"),  # renderer
            250: (240, "/opt/google/chrome/chrome", "chrome"),  # main
            240: (999, "/opt/google/chrome/chrome", "chrome"),  # browser
            # 999 (desktop) is not observed.
        }
        result = daemon.group_by_app_tree(
            [300, 250], read_info=_fake_read_info(tree)
        )
        self.assertEqual(result[300], ("/opt/google/chrome/chrome", "chrome"))
        self.assertEqual(result[250], ("/opt/google/chrome/chrome", "chrome"))

    def test_shell_parent_stops_climbing(self):
        tree = {
            400: (10, "/usr/bin/curl", "curl"),
            10: (1, "/usr/bin/zsh", "zsh"),
        }
        result = daemon.group_by_app_tree([400], read_info=_fake_read_info(tree))
        self.assertEqual(result[400], ("/usr/bin/curl", "curl"))

    def test_cycle_does_not_hang(self):
        # A -> B -> A cycle must terminate.
        tree = {
            500: (600, "/usr/bin/a", "a"),
            600: (500, "/usr/bin/b", "b"),
        }
        result = daemon.group_by_app_tree([500], read_info=_fake_read_info(tree))
        self.assertIn(500, result)

    def test_unobservable_processes_fall_back_to_unknown(self):
        # When /proc is unreadable for everything, degrade to "unknown"
        # instead of raising (the tracker also wraps the grouper in try/except).
        result = daemon.group_by_app_tree([1], read_info=lambda pid: (None, None, None))
        self.assertEqual(result[1], ("unknown", "unknown"))

    def test_end_to_end_tracker_uses_real_grouper(self):
        # Wire the REAL group_by_app_tree into the tracker with a fake /proc and
        # confirm Chrome's main process + renderer collapse into one event.
        tree = {
            10: (1, "/opt/google/chrome/chrome", "chrome"),   # top-level
            11: (10, "/opt/google/chrome/chrome", "chrome"),  # renderer
        }
        with mock.patch.object(
            daemon, "read_proc_info",
            side_effect=lambda pid: tree.get(pid, (None, None, None)),
        ):
            tracker = daemon.NethogsDeltaTracker(
                exe_resolver=lambda pid, fb: tree.get(pid, (None, None, None))[1] or fb,
                grouper=lambda pids: daemon.group_by_app_tree(pids),
            )
            tracker.update([
                daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 0, 0),
                daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 0, 0),
            ])
            events = tracker.update([
                daemon.RawSample("/opt/google/chrome/chrome", 10, 1000, 100, 50),
                daemon.RawSample("/opt/google/chrome/chrome --type=renderer", 11, 1000, 200, 50),
            ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].exe, "/opt/google/chrome/chrome")
        self.assertEqual(events[0].rx, 100)
        self.assertEqual(events[0].tx, 300)

    def test_distinct_subprocesses_stay_separate_rows(self):
        # git + its git-remote-http helper: different executables, so each
        # keeps its own row (per-subprocess usage), both attributed to git.
        tree = {
            20: (10, "/usr/bin/git", "git"),
            21: (20, "/usr/lib/git-core/git-remote-http", "git-remote-http"),
            10: (1, "/usr/bin/bash", "bash"),
        }
        with mock.patch.object(
            daemon, "read_proc_info",
            side_effect=lambda pid: tree.get(pid, (None, None, None)),
        ):
            tracker = daemon.NethogsDeltaTracker(
                exe_resolver=lambda pid, fb: tree.get(pid, (None, None, None))[1] or fb,
                grouper=lambda pids: daemon.group_by_app_tree(pids),
            )
            tracker.update([
                daemon.RawSample("/usr/bin/git", 20, 1000, 0, 0),
                daemon.RawSample("git-remote-http", 21, 1000, 0, 0),
            ])
            events = tracker.update([
                daemon.RawSample("/usr/bin/git", 20, 1000, 10, 5),
                daemon.RawSample("git-remote-http", 21, 1000, 20, 5),
            ])
        self.assertEqual(len(events), 2)
        by_exe = {e.exe: e for e in events}
        self.assertEqual(by_exe["/usr/bin/git"].app, "/usr/bin/git")
        # RawSample order is (name, pid, uid, tx, rx): git got tx=10, rx=5.
        self.assertEqual(by_exe["/usr/bin/git"].tx, 10)
        self.assertEqual(by_exe["/usr/bin/git"].rx, 5)
        self.assertEqual(
            by_exe["/usr/lib/git-core/git-remote-http"].app, "/usr/bin/git"
        )
        self.assertEqual(by_exe["/usr/lib/git-core/git-remote-http"].tx, 20)
        self.assertEqual(by_exe["/usr/lib/git-core/git-remote-http"].rx, 5)


class CollectorTests(unittest.TestCase):
    def test_collector_consumes_fake_backend_into_database(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "usage.sqlite")
        conn = db.connect(db_path)
        self.addCleanup(conn.close)
        store = db.Store(conn)

        class FakeBackend:
            def iter_batches(self, stop_event=None):
                yield daemon.Batch(
                    events=[daemon.Event("/usr/bin/app", "app", 1000, 500, 250)],
                    ts=1000.0,
                    elapsed=1.0,
                )
                yield daemon.Batch(
                    events=[daemon.Event("/usr/bin/app", "app", 1000, 100, 50)],
                    ts=1001.0,
                    elapsed=1.0,
                )

        collector = daemon.Collector(store, FakeBackend())
        collector.run()
        rows = db.query_range_by_app(conn, db.local_day(1000.0), db.local_day(1000.0))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rx_bytes"], 600)
        self.assertEqual(rows[0]["tx_bytes"], 300)
        live = db.query_live(conn, now=1001.0, stale_after=3.0)
        self.assertEqual(live["/usr/bin/app"]["rx_rate"], 100.0)
        self.assertEqual(live["/usr/bin/app"]["tx_rate"], 50.0)


if __name__ == "__main__":
    unittest.main()
