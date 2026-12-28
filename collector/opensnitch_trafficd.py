#!/usr/bin/env python3
"""opensnitch-trafficd — root collector for per-application traffic usage.

Default backend: nethogs (packet capture per socket inode, TCP+UDP, loopback
excluded by default).  Optional backend: eBPF via BCC (socket-level bytes).
The collector writes minute buckets, daily aggregates and live rates into
SQLite so the OpenSnitch UI plugin can show realtime and historical usage.
"""

import argparse
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (
    os.environ.get("OPENSNITCH_TRAFFIC_LIB", ""),
    "/usr/local/lib/opensnitch-traffic",
    os.path.join(os.path.dirname(_HERE), "common"),
):
    if _candidate and os.path.isdir(os.path.join(_candidate, "opensnitch_traffic")):
        if _candidate not in sys.path:
            sys.path.insert(0, _candidate)
        break

from opensnitch_traffic import db as traffic_db  # noqa: E402

LOG = logging.getLogger("opensnitch-trafficd")

DEFAULT_DB = "/var/lib/opensnitch-traffic/usage.sqlite"

# Userspace VPN clients whose outer (encrypted) socket double counts the
# payload that also travels through the tun/tap interface.  Their events are
# adjusted so they only report their own overhead.
DEFAULT_VPN_PROCESSES = ("openvpn", "windscribe", "protonvpn")


class BackendError(RuntimeError):
    """Raised when the traffic capture backend cannot run."""


@dataclass
class Event:
    exe: str
    comm: str
    uid: int
    rx: int
    tx: int
    # Executable of the top-level application that owns this process.  Empty
    # for ungrouped backends; the store then defaults app to exe.
    app: str = ""


@dataclass
class Batch:
    events: list
    ts: float
    elapsed: float


@dataclass
class RawSample:
    name: str
    pid: int
    uid: int
    tx: int
    rx: int


def clean_executable(raw):
    """Extract a clean executable token from a nethogs process identifier.

    nethogs reports the process name, but for some processes (Chrome
    renderers, npm, git helpers, ...) it reports the *full command line*
    instead of just the executable.  Command-line arguments are stripped so
    the traffic groups under the real application instead of creating a
    separate garbage entry per subprocess.

    Examples::

        clean_executable("/opt/google/chrome/chrome --type=renderer --x=1")
        -> "/opt/google/chrome/chrome"
        clean_executable("npm view gentle-pi version")
        -> "npm"
        clean_executable("/usr/bin/curl")
        -> "/usr/bin/curl"
    """
    raw = (raw or "").strip()
    if not raw:
        return ""
    # The executable is the first whitespace-separated token; drop arguments.
    return raw.split()[0].strip("'\"")


def resolve_exe(pid, fallback=""):
    """Resolve the executable path for a live PID, with a safe fallback.

    Prefers the authoritative ``/proc/<pid>/exe``.  When that is unavailable
    (the process already exited between the nethogs snapshot and this read),
    the nethogs-reported name is cleaned of any command-line arguments so it
    still identifies the application rather than a full command line.
    """
    if pid and pid > 0:
        try:
            exe = os.readlink("/proc/{0}/exe".format(pid))
            if exe.endswith(" (deleted)"):
                exe = exe[: -len(" (deleted)")]
            if exe:
                return exe
        except OSError:
            pass
    return clean_executable(fallback) or "unknown"


# Processes that act as terminals or system supervisors.  A process whose
# parent is one of these is treated as a top-level application: we do not climb
# into the shell, init or a terminal multiplexer when grouping dependencies.
SHELL_SYSTEM_NAMES = frozenset({
    "sh", "bash", "zsh", "fish", "dash", "csh", "tcsh", "ksh", "ash",
    "login", "sshd", "systemd", "init", "su", "sudo", "screen", "tmux",
})


def read_proc_info(pid):
    """Return ``(ppid, exe, comm)`` for a live pid.

    Returns ``(None, None, None)`` when the process is gone or unreadable.
    """
    if not pid or pid <= 0:
        return None, None, None
    try:
        with open("/proc/{0}/status".format(pid), "r") as fh:
            content = fh.read()
    except OSError:
        return None, None, None
    ppid = None
    comm = None
    for line in content.splitlines():
        if line.startswith("PPid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    ppid = int(parts[1])
                except ValueError:
                    pass
        elif line.startswith("Name:"):
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                comm = parts[1].strip()
    if ppid is None:
        return None, None, None
    exe = ""
    try:
        exe = os.readlink("/proc/{0}/exe".format(pid))
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
    except OSError:
        pass
    return ppid, exe, comm


def _make_info_cache(read_info):
    cache = {}

    def info(pid):
        if pid not in cache:
            cache[pid] = read_info(pid)
        return cache[pid]

    return info


def find_app_root(pid, info):
    """Return the pid of the application root for ``pid``.

    ``info`` is a callable ``pid -> (ppid, exe, comm)``.  Climbs the process
    tree while the parent is an observed, non-shell, non-init process; the
    highest such process is the application root.  A process that is already
    top-level maps to itself.
    """
    current = pid
    seen = set()
    while True:
        if not current or current <= 0 or current in seen:
            return pid
        seen.add(current)
        ppid, _exe, _comm = info(current)
        if ppid is None or ppid <= 1:
            return current
        parent_ppid, parent_exe, parent_comm = info(ppid)
        parent_base = os.path.basename(parent_exe) if parent_exe else (parent_comm or "")
        if parent_base in SHELL_SYSTEM_NAMES:
            return current
        if parent_ppid is None and not parent_exe and not parent_comm:
            # Parent is gone/unobservable (typically a shell): stop here.
            return current
        current = ppid


def group_by_app_tree(pids, read_info=None):
    """Map each pid to its application root's ``(exe, comm)``.

    This is what keeps "dependencies encapsulated": helper subprocesses
    (``git-remote-http``, Chrome renderers, ``npm`` children, ...) are reported
    under the executable of the top-level application that owns them instead of
    appearing as separate rows.  Top-level applications map to themselves, so
    it is safe to apply to every event.
    """
    read_info = read_info or read_proc_info
    info = _make_info_cache(read_info)
    result = {}
    for start in pids:
        root = find_app_root(start, info)
        _ppid, exe, comm = info(root)
        if not exe and not comm:
            _ppid, exe, comm = info(start)
        if not comm:
            comm = os.path.basename(exe) if exe else "unknown"
        result[start] = (exe or "unknown", comm)
    return result


def uid_for_pid(pid):
    try:
        return os.stat("/proc/{0}".format(pid)).st_uid
    except OSError:
        return -1


class NethogsTraceParser:
    """Incremental parser for ``nethogs -t -v 2`` trace output.

    Each trace block starts with a ``Refreshing:`` line and contains lines of
    the form ``name/pid/uid<TAB>sent<TAB>received``.  ``feed_line`` returns
    the completed block of samples when the next ``Refreshing:`` line is seen.
    """

    def __init__(self):
        self._current = []

    def feed_line(self, line):
        line = line.rstrip("\r\n")
        if line.strip() == "Refreshing:":
            completed = self._current
            self._current = []
            return completed
        if not line.strip():
            return None
        sample = self.parse_sample_line(line)
        if sample is not None:
            self._current.append(sample)
        return None

    def flush(self):
        completed = self._current
        self._current = []
        return completed

    @staticmethod
    def parse_sample_line(line):
        parts = line.rsplit("\t", 2)
        if len(parts) != 3:
            return None
        ident, sent_raw, recv_raw = parts
        try:
            sent = float(sent_raw)
            recv = float(recv_raw)
            name, pid_raw, uid_raw = ident.rsplit("/", 2)
            pid = int(pid_raw)
            uid = int(uid_raw)
        except (TypeError, ValueError):
            return None
        if pid <= 0 or not name or name in ("unknown TCP", "unknown UDP", "unknown IP"):
            return None
        return RawSample(
            name=name,
            pid=pid,
            uid=uid,
            tx=max(int(round(sent)), 0),
            rx=max(int(round(recv)), 0),
        )


class NethogsDeltaTracker:
    """Convert cumulative nethogs totals into per-interval delta events.

    nethogs reports cumulative totals since it started, and it only lists a
    process while it has recent activity.  The tracker therefore follows a
    strict per-process policy to never double count:

    - First time a (pid, uid, name) key is seen: seed the tracker with the
      cumulative value and emit nothing.  That history was either already
      counted in earlier intervals or predates the collector.
    - Value went backwards (counter reset / new process reusing the same
      key): re-seed and emit nothing.
    - Processes that disappear from a snapshot keep their last seen value,
      so when they reappear their cumulative history is not re-counted.
    """

    def __init__(self, exe_resolver=None, grouper=None):
        self._prev = {}
        self._resolver = exe_resolver or resolve_exe
        # Optional callable ``pids -> {pid: (exe, comm)}`` that maps each
        # process to its application root (process-tree grouping).  When set,
        # helper subprocesses are reported under the owning application.
        self._grouper = grouper

    def _app_map(self, samples):
        if self._grouper is None:
            return {}
        try:
            pids = [s.pid for s in samples if s.pid > 0]
            if not pids:
                return {}
            return self._grouper(pids) or {}
        except Exception:
            # Grouping must never break accounting; fall back to per-process.
            return {}

    def update(self, samples):
        app_map = self._app_map(samples)
        aggregated = {}
        for sample in samples:
            if sample.pid <= 0:
                continue
            key = (sample.pid, sample.uid, sample.name)
            rx = max(int(sample.rx), 0)
            tx = max(int(sample.tx), 0)
            previous = self._prev.get(key)
            if previous is None or rx < previous[0] or tx < previous[1]:
                # Never seen before, or the counter was reset: seed only.
                self._prev[key] = (rx, tx)
                continue
            delta_rx = rx - previous[0]
            delta_tx = tx - previous[1]
            self._prev[key] = (rx, tx)
            if delta_rx <= 0 and delta_tx <= 0:
                continue
            # Per-subprocess accounting: each process keeps its own
            # executable, and the process-tree grouper attributes it to the
            # top-level application (``app``) that owns it.  Without a
            # grouper the process is its own application root.
            exe = self._resolver(sample.pid, sample.name) or sample.name
            comm = os.path.basename(exe) or os.path.basename(sample.name) or "unknown"
            grouped = app_map.get(sample.pid)
            # The grouper reports "unknown" when the process vanished before
            # /proc could be read; fall back to the nethogs-reported exe so
            # unrelated short-lived processes are not lumped under "unknown".
            if grouped and grouped[0] and grouped[0] != "unknown":
                app = grouped[0]
            else:
                app = exe
            agg_key = (exe, comm, sample.uid, app)
            acc = aggregated.setdefault(agg_key, [0, 0])
            acc[0] += delta_rx
            acc[1] += delta_tx

        # NOTE: keys absent from this snapshot are intentionally kept in
        # self._prev so their accumulated history is not counted again when
        # nethogs lists the process again.

        return [
            Event(exe=key[0], comm=key[1], uid=key[2], app=key[3],
                  rx=values[0], tx=values[1])
            for key, values in aggregated.items()
            if values[0] > 0 or values[1] > 0
        ]


class NethogsBackend:
    """Capture traffic using the external ``nethogs`` tool in trace mode."""

    def __init__(self, interval=1, devices=None, binary="nethogs", popen=None,
                 group_apps=True):
        self.interval = max(int(interval), 1)
        self.devices = list(devices or [])
        self.binary = binary
        self._popen = popen or subprocess.Popen
        self.group_apps = group_apps

    def command(self):
        cmd = [
            self.binary,
            "-t",
            "-v",
            "2",
            "-d",
            str(self.interval),
            "-C",
        ]
        cmd.extend(self.devices)
        return cmd

    def iter_batches(self, stop_event=None):
        cmd = self.command()
        LOG.info("starting traffic collector: %s", " ".join(cmd))
        try:
            proc = self._popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except FileNotFoundError as exc:
            raise BackendError(
                "nethogs no está instalado o no se encontró en PATH: {0}".format(exc)
            )
        except OSError as exc:
            raise BackendError("no se pudo ejecutar nethogs: {0}".format(exc))

        parser = NethogsTraceParser()
        grouper = (lambda pids: group_by_app_tree(pids)) if self.group_apps else None
        tracker = NethogsDeltaTracker(grouper=grouper)
        tail = deque(maxlen=6)
        last_ts = time.time()
        try:
            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                line = proc.stdout.readline()
                if line == "":
                    if stop_event is not None and stop_event.is_set():
                        break
                    rc = proc.poll()
                    details = " | ".join(tail)
                    raise BackendError(
                        "nethogs terminó inesperadamente (código {0}): {1}".format(rc, details)
                    )
                tail.append(line.rstrip())
                samples = parser.feed_line(line)
                if samples is None:
                    continue
                events = tracker.update(samples)
                now = time.time()
                elapsed = max(now - last_ts, 0.1)
                last_ts = now
                if events:
                    yield Batch(events=events, ts=now, elapsed=elapsed)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()


# Optional eBPF backend (BCC).  It counts socket-level bytes for TCP and UDP
# and attributes them to the current PID/comm.  It is opt-in because it does
# not filter loopback connections the way nethogs does.
EBPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct key_t {
    u32 pid;
    char comm[16];
};

struct val_t {
    u64 rx;
    u64 tx;
};

BPF_HASH(bytes, struct key_t, struct val_t, 65536);
BPF_HASH(pending_udp, u64, u64, 1024);

static inline void add_traffic(u64 rx, u64 tx) {
    u64 id = bpf_get_current_pid_tgid();
    struct key_t key = {};
    key.pid = id >> 32;
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
    struct val_t *val = bytes.lookup(&key);
    if (val == 0) {
        struct val_t zero = {};
        bytes.update(&key, &zero);
        val = bytes.lookup(&key);
    }
    if (val != 0) {
        val->rx += rx;
        val->tx += tx;
    }
}

int kretprobe__tcp_sendmsg(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    if (ret > 0) {
        add_traffic(0, ret);
    }
    return 0;
}

int kretprobe__tcp_recvmsg(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    if (ret > 0) {
        add_traffic(ret, 0);
    }
    return 0;
}

int kprobe__udp_sendmsg(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 size = PT_REGS_PARM3(ctx);
    pending_udp.update(&id, &size);
    return 0;
}

int kretprobe__udp_sendmsg(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 *size = pending_udp.lookup(&id);
    if (size == 0) {
        return 0;
    }
    int ret = PT_REGS_RC(ctx);
    if (ret >= 0) {
        add_traffic(0, *size);
    }
    pending_udp.delete(&id);
    return 0;
}

int kretprobe__udp_recvmsg(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    if (ret > 0) {
        add_traffic(ret, 0);
    }
    return 0;
}
"""


class EbpfBackend:
    """Socket-level eBPF accounting using BCC (requires root and python-bcc)."""

    def __init__(self, interval=1):
        self.interval = max(float(interval), 0.2)

    def iter_batches(self, stop_event=None):
        try:
            from bcc import BPF
        except Exception as exc:
            raise BackendError("python-bcc no está disponible: {0}".format(exc))
        try:
            bpf = BPF(text=EBPF_PROGRAM)
        except Exception as exc:
            raise BackendError("no se pudo cargar el programa eBPF: {0}".format(exc))

        LOG.info("starting eBPF traffic collector (socket-level bytes)")
        table = bpf["bytes"]
        last_ts = time.time()
        try:
            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                time.sleep(self.interval)
                items = list(table.items())
                if not items:
                    continue
                now = time.time()
                elapsed = max(now - last_ts, 0.1)
                last_ts = now
                aggregated = {}
                for key, val in items:
                    try:
                        table.delete(key)
                    except Exception:
                        pass
                    pid = int(key.pid)
                    raw_comm = key.comm
                    if isinstance(raw_comm, bytes):
                        comm = raw_comm.split(b"\x00", 1)[0].decode("utf-8", "replace")
                    else:
                        comm = str(raw_comm).split("\x00", 1)[0]
                    exe = resolve_exe(pid, comm)
                    comm = comm or os.path.basename(exe)
                    uid = uid_for_pid(pid)
                    rx = int(val.rx)
                    tx = int(val.tx)
                    if rx <= 0 and tx <= 0:
                        continue
                    acc = aggregated.setdefault((exe, comm, uid), [0, 0])
                    acc[0] += rx
                    acc[1] += tx
                if aggregated:
                    events = [
                        Event(exe=k[0], comm=k[1], uid=k[2], rx=v[0], tx=v[1])
                        for k, v in aggregated.items()
                    ]
                    yield Batch(events=events, ts=now, elapsed=elapsed)
        finally:
            try:
                bpf.cleanup()
            except Exception:
                pass


def make_backend(name, interval=1, devices=None, nethogs_bin="nethogs",
                 group_apps=True):
    if name == "nethogs":
        return NethogsBackend(interval=interval, devices=devices,
                              binary=nethogs_bin, group_apps=group_apps)
    if name == "ebpf":
        # Experimental: silently falls back to per-process accounting without
        # loopback filtering and with known double-counting issues.  Only use
        # it explicitly with --backend ebpf.  (Process-tree grouping is not
        # applied to this backend.)
        return EbpfBackend(interval=interval)
    if name == "auto":
        if shutil.which(nethogs_bin):
            return NethogsBackend(interval=interval, devices=devices,
                                  binary=nethogs_bin, group_apps=group_apps)
        raise BackendError(
            "nethogs no está instalado; el backend eBPF cuenta también el "
            "tráfico de loopback y duplica bytes, así que no se usa como "
            "fallback. Instalá nethogs (p. ej. 'sudo pacman -S nethogs') y "
            "reiniciá opensnitch-trafficd."
        )
    raise ValueError("backend desconocido: {0}".format(name))


class VpnTunnelAdjuster:
    """Subtract tun/tap payload bytes from userspace VPN client processes.

    Traffic sent through a userspace VPN tunnel is counted twice by nethogs:
    once on the application's socket on the tun interface (the payload) and
    once on the VPN client's outer socket (the encrypted form of the same
    bytes).  The kernel tun/tap interface counters equal the payload bytes,
    so subtracting their per-interval delta from the VPN process leaves only
    the VPN's own overhead (encapsulation, keepalives, control traffic).
    """

    def __init__(self, processes=DEFAULT_VPN_PROCESSES):
        self.patterns = tuple(
            p.strip().lower() for p in (processes or ()) if p and p.strip()
        )
        self._prev = {}

    @staticmethod
    def _tun_counters():
        """Return {iface: (rx_bytes, tx_bytes)} for every tun*/tap* link."""
        counters = {}
        try:
            names = os.listdir("/sys/class/net")
        except OSError:
            return counters
        for name in names:
            if not (name.startswith("tun") or name.startswith("tap")):
                continue
            try:
                with open("/sys/class/net/{0}/statistics/rx_bytes".format(name)) as fh:
                    rx = int(fh.read().strip())
                with open("/sys/class/net/{0}/statistics/tx_bytes".format(name)) as fh:
                    tx = int(fh.read().strip())
            except (OSError, ValueError):
                continue
            counters[name] = (rx, tx)
        return counters

    def _is_vpn_process(self, event):
        exe_base = os.path.basename(event.exe or "").lower()
        comm = (event.comm or "").lower()
        return exe_base in self.patterns or comm in self.patterns

    def tun_delta(self, ts=None):
        """Per-interval payload bytes across all tun/tap interfaces."""
        counters = self._tun_counters()
        tun_rx = tun_tx = 0
        for name, (rx, tx) in counters.items():
            previous = self._prev.get(name)
            if previous is None or rx < previous[0] or tx < previous[1]:
                # First sighting or counter reset: seed without subtracting.
                self._prev[name] = (rx, tx)
                continue
            tun_rx += rx - previous[0]
            tun_tx += tx - previous[1]
            self._prev[name] = (rx, tx)
        for name in [name for name in self._prev if name not in counters]:
            del self._prev[name]
        return tun_rx, tun_tx

    @staticmethod
    def _split_payload(amounts, budget):
        """Split ``budget`` bytes across ``amounts`` proportionally.

        The shares never exceed the amount they are taken from and their sum
        is exactly ``min(budget, sum(amounts))``, so the tunnel payload is
        subtracted once in total even with several VPN processes.
        """
        total = sum(amounts)
        if total <= 0 or budget <= 0:
            return [0] * len(amounts)
        target = min(int(budget), total)
        if target == total:
            return list(amounts)
        raw = [amount * target for amount in amounts]
        shares = [value // total for value in raw]
        remaining = target - sum(shares)
        order = sorted(
            range(len(amounts)), key=lambda index: (-(raw[index] % total), index)
        )
        for index in order[:remaining]:
            shares[index] += 1
        return [min(share, amount) for share, amount in zip(shares, amounts)]

    def adjust(self, events, ts=None):
        if not self.patterns or not events:
            return events
        vpn_positions = [
            index for index, event in enumerate(events)
            if self._is_vpn_process(event)
        ]
        if not vpn_positions:
            return events
        tun_rx, tun_tx = self.tun_delta(ts)
        if tun_rx <= 0 and tun_tx <= 0:
            return events
        vpn_events = [events[index] for index in vpn_positions]
        rx_shares = self._split_payload(
            [max(event.rx, 0) for event in vpn_events], tun_rx
        )
        tx_shares = self._split_payload(
            [max(event.tx, 0) for event in vpn_events], tun_tx
        )
        adjustments = {
            position: (rx_share, tx_share)
            for position, rx_share, tx_share in zip(
                vpn_positions, rx_shares, tx_shares
            )
        }
        adjusted = []
        for index, event in enumerate(events):
            if index not in adjustments:
                adjusted.append(event)
                continue
            rx_share, tx_share = adjustments[index]
            rx = max(event.rx - rx_share, 0)
            tx = max(event.tx - tx_share, 0)
            if rx <= 0 and tx <= 0:
                continue
            adjusted.append(Event(
                exe=event.exe, comm=event.comm, uid=event.uid, app=event.app,
                rx=rx, tx=tx
            ))
        return adjusted


class Collector:
    """Consumes backend batches and writes them into the traffic store."""

    def __init__(self, store, backend, vpn_adjuster=None):
        self.store = store
        self.backend = backend
        self.vpn_adjuster = vpn_adjuster

    def consume(self, batch):
        events = batch.events
        if self.vpn_adjuster is not None:
            events = self.vpn_adjuster.adjust(events, batch.ts)
        return self.store.record_events(
            events, batch.ts, interval_seconds=batch.elapsed
        )

    def run(self, stop_event=None):
        for batch in self.backend.iter_batches(stop_event=stop_event):
            self.consume(batch)


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="opensnitch_trafficd",
        description="Colector de consumo de datos por aplicación para OpenSnitch",
    )
    parser.add_argument("--db", default=os.environ.get("OPENSNITCH_TRAFFIC_DB", DEFAULT_DB))
    parser.add_argument(
        "--backend",
        choices=("auto", "nethogs", "ebpf"),
        default=os.environ.get("OPENSNITCH_TRAFFIC_BACKEND", "auto"),
    )
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--retention-days", type=int, default=traffic_db.RETENTION_DAYS_DEFAULT)
    parser.add_argument(
        "--devices",
        default=os.environ.get("OPENSNITCH_TRAFFIC_DEVICES", ""),
        help="lista separada por comas de interfaces para nethogs (vacío = todas las activas excepto loopback)",
    )
    parser.add_argument("--nethogs-bin", default="nethogs")
    parser.add_argument(
        "--vpn-processes",
        default=os.environ.get(
            "OPENSNITCH_TRAFFIC_VPN_PROCESSES",
            ",".join(DEFAULT_VPN_PROCESSES),
        ),
        help=(
            "nombres de proceso VPN (separados por coma) a los que se les "
            "resta el payload del túnel tun/tap; vacío desactiva el ajuste"
        ),
    )
    parser.add_argument(
        "--no-vpn-adjust",
        action="store_true",
        help="no restar el payload del túnel de los procesos VPN",
    )
    parser.add_argument(
        "--no-app-grouping",
        action="store_true",
        help=(
            "no agrupar el tráfico de subprocesos bajo la aplicación raíz "
            "(árbol de procesos); cada proceso aparece por separado"
        ),
    )
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    devices = [d.strip() for d in args.devices.split(",") if d.strip()]
    stop_event = threading.Event()

    def _stop(signum, frame):
        LOG.info("señal %s recibida, deteniendo colector", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    conn = None
    try:
        conn = traffic_db.connect(args.db)
        store = traffic_db.Store(conn, retention_days=args.retention_days)
        backend = make_backend(
            args.backend,
            interval=max(int(round(args.interval)), 1),
            devices=devices,
            nethogs_bin=args.nethogs_bin,
            group_apps=not args.no_app_grouping,
        )
        vpn_adjuster = None
        if not args.no_vpn_adjust:
            vpn_patterns = [
                p.strip() for p in args.vpn_processes.split(",") if p.strip()
            ]
            if vpn_patterns:
                vpn_adjuster = VpnTunnelAdjuster(processes=vpn_patterns)
                LOG.info(
                    "ajuste de túnel VPN activo para procesos: %s",
                    ", ".join(vpn_patterns),
                )
        Collector(store, backend, vpn_adjuster=vpn_adjuster).run(stop_event=stop_event)
    except BackendError as exc:
        LOG.error("%s", exc)
        return 1
    except sqlite3.Error as exc:
        LOG.error("error de base de datos: %s", exc)
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        if conn is not None:
            conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
