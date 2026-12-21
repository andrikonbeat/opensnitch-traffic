"""Small /proc helpers used by the UI detail panel."""

from __future__ import annotations

import os
from typing import List


def find_pids_for_exe(exe: str) -> List[int]:
    """Return current PIDs whose /proc/<pid>/exe resolves to ``exe``."""
    if not exe:
        return []
    pids: List[int] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            target = os.readlink("/proc/{0}/exe".format(entry))
        except OSError:
            continue
        if target.endswith(" (deleted)"):
            target = target[: -len(" (deleted)")]
        if target == exe:
            try:
                pids.append(int(entry))
            except ValueError:
                continue
    return sorted(pids)
