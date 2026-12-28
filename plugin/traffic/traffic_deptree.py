"""Process-tree helpers for the dependency map (UI side, no daemon needed).

The dependency map shows which applications/services are linked so the user
can spot when an app needs a dependency to reach the internet.  It is built by
scanning ``/proc`` from the UI: ``/proc/<pid>/status`` (Name/PPid/Uid) is
world-readable, so every process is visible even when its ``/proc/<pid>/exe``
is not (other users' processes).  This module has no PyQt dependency so the
tree logic can be unit tested without a GUI.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

# Processes that act as terminals or system supervisors.  A process whose
# parent is one of these is treated as a top-level application: we do not climb
# into the shell, init or a terminal multiplexer when grouping dependencies.
# Kept in sync with the collector's SHELL_SYSTEM_NAMES.
SHELL_SYSTEM_NAMES = frozenset({
    "sh", "bash", "zsh", "fish", "dash", "csh", "tcsh", "ksh", "ash",
    "login", "sshd", "systemd", "init", "su", "sudo", "screen", "tmux",
})


@dataclass
class ProcInfo:
    """One process snapshot row."""

    pid: int
    ppid: int
    name: str
    uid: int = -1
    exe: str = ""


@dataclass
class TreeNode:
    """A process node in the dependency tree."""

    pid: int
    name: str
    exe: str = ""
    uid: int = -1
    children: List["TreeNode"] = field(default_factory=list)

    @property
    def label(self) -> str:
        return self.name or (os.path.basename(self.exe) if self.exe else str(self.pid))


def read_status(pid: int) -> Tuple[Optional[int], str, int]:
    """Return ``(ppid, name, uid)`` for a live pid from /proc/<pid>/status.

    ``(None, "", -1)`` when the process is gone or unreadable.
    """
    try:
        with open("/proc/{0}/status".format(pid), "r") as handle:
            content = handle.read()
    except OSError:
        return None, "", -1
    ppid: Optional[int] = None
    name = ""
    uid = -1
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
                name = parts[1].strip()
        elif line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    uid = int(parts[1])
                except ValueError:
                    pass
    return ppid, name, uid


def read_exe(pid: int) -> str:
    """Best-effort ``/proc/<pid>/exe``; empty when not permitted/gone."""
    try:
        exe = os.readlink("/proc/{0}/exe".format(pid))
    except OSError:
        return ""
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]
    return exe


def scan_processes(
    listdir: Optional[Callable[[], List[str]]] = None,
    read_status_fn: Optional[Callable[[int], Tuple[Optional[int], str, int]]] = None,
    read_exe_fn: Optional[Callable[[int], str]] = None,
) -> List[ProcInfo]:
    """Snapshot every visible process from /proc.

    The reader callables are injectable for tests; by default they read the
    real /proc.  Processes that disappear mid-scan are skipped.
    """
    listdir = listdir or (lambda: os.listdir("/proc"))
    read_status_fn = read_status_fn or read_status
    read_exe_fn = read_exe_fn or read_exe
    procs: List[ProcInfo] = []
    try:
        entries = listdir()
    except OSError:
        return procs
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        ppid, name, uid = read_status_fn(pid)
        if ppid is None:
            continue
        procs.append(ProcInfo(pid=pid, ppid=ppid, name=name, uid=uid,
                              exe=read_exe_fn(pid)))
    return procs


def find_app_root(pid: int, by_pid: Dict[int, ProcInfo]) -> int:
    """Return the pid of the application root owning ``pid``.

    Climbs the PPid chain while the parent is an observed, non-shell,
    non-init process; the highest such process is the application root.  A
    process that is already top-level maps to itself.  Terminates on cycles.
    """
    def info(p: int) -> Tuple[Optional[int], str, str]:
        proc = by_pid.get(p)
        if proc is None:
            return None, "", ""
        return proc.ppid, proc.exe, proc.name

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


def build_app_trees(procs: List[ProcInfo]) -> List[TreeNode]:
    """Group ``procs`` into application-rooted dependency trees.

    Each top-level application becomes a tree root; its subprocesses hang
    beneath it as nested children.  A process belongs to exactly one tree
    (the one rooted at its application root), so apps launched from a shell
    or started by init are not duplicated under their technical parent.
    Trees are sorted by label for a stable display order.
    """
    by_pid: Dict[int, ProcInfo] = {p.pid: p for p in procs}
    app_roots: Dict[int, int] = {
        proc.pid: find_app_root(proc.pid, by_pid) for proc in procs
    }

    children: Dict[int, List[int]] = {}
    for proc in procs:
        root_pid = app_roots[proc.pid]
        if proc.pid == root_pid:
            continue
        # Only attach to a parent in the same application tree; a process
        # whose parent belongs to another app (e.g. a shell or init) would
        # otherwise be duplicated in both trees.
        if app_roots.get(proc.ppid) == root_pid:
            children.setdefault(proc.ppid, []).append(proc.pid)

    root_pids = [
        proc.pid for proc in procs if app_roots[proc.pid] == proc.pid
    ]

    trees: List[TreeNode] = []
    for root_pid in root_pids:
        node = _build_subtree(root_pid, by_pid, children, set())
        if node is not None:
            trees.append(node)
    trees.sort(key=lambda node: (node.label.lower(), node.pid))
    return trees


def _build_subtree(
    pid: int,
    by_pid: Dict[int, ProcInfo],
    children: Dict[int, List[int]],
    seen: set,
) -> Optional[TreeNode]:
    if pid in seen:
        return None  # cycle guard
    seen.add(pid)
    proc = by_pid.get(pid)
    node = TreeNode(
        pid=pid,
        name=proc.name if proc else "",
        exe=proc.exe if proc else "",
        uid=proc.uid if proc else -1,
    )
    for child_pid in sorted(children.get(pid, [])):
        child_node = _build_subtree(child_pid, by_pid, children, seen)
        if child_node is not None:
            node.children.append(child_node)
    return node


def count_nodes(node: TreeNode) -> int:
    """Total number of nodes in a tree (the node itself plus descendants)."""
    return 1 + sum(count_nodes(child) for child in node.children)