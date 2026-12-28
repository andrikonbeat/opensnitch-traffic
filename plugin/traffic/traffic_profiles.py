"""Preconfigured allowlist profiles (safe by design).

A profile is a *named set of allowed applications*.  Switching profiles only
reconciles the UI-managed allow rules (``060-ui-allow-*``): apps in the profile
get an allow rule, apps outside it lose theirs.  The firewall's deny-by-default
action and the base ``/etc/opensnitchd/rules`` (VPN, DNS, terminals, ...) are
never touched, so switching profiles can never lock the user out.

Profiles are persisted as JSON under the user's config directory.  The logic
here is pure (no PyQt, no gRPC): reconciliation receives ``add_allow`` /
``delete_rule`` callables so it can be unit tested with fakes.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Callable, Dict, List, Optional

import traffic_rules

PROFILES_DIR = os.path.join(
    os.path.expanduser("~"), ".config", "opensnitch-traffic"
)
PROFILES_FILE = os.path.join(PROFILES_DIR, "profiles.json")

_ALLOW_ACTIONS = ("allow", "accept")


def default_profiles_path() -> str:
    """Where profiles are stored (overridable for tests)."""
    return os.environ.get("OPENSNITCH_TRAFFIC_PROFILES") or PROFILES_FILE


def load_profiles(path: Optional[str] = None) -> Dict[str, Dict]:
    """Return ``{name: {"apps": [...], "created": iso}}``; {} when absent."""
    path = path or default_profiles_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    profiles = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(profiles, dict):
        return {}
    result: Dict[str, Dict] = {}
    for name, info in profiles.items():
        if not isinstance(info, dict):
            continue
        apps = [a for a in info.get("apps", []) if isinstance(a, str) and a]
        result[str(name)] = {
            "apps": apps,
            "created": str(info.get("created", "")),
        }
    return result


def save_profiles(profiles: Dict[str, Dict], path: Optional[str] = None) -> None:
    """Persist profiles as JSON, creating the config directory if needed."""
    path = path or default_profiles_path()
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, mode=0o755, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"profiles": profiles}, handle, indent=2, ensure_ascii=False)


def ui_allow_rules(records) -> Dict[str, str]:
    """Return ``{exe: rule_name}`` for enabled UI allow rules (060-ui-allow-*).

    Only simple ``process.path`` allow rules are considered; base /etc rules and
    deny rules are ignored.
    """
    result: Dict[str, str] = {}
    for rec in records or []:
        name = rec.get("name") or ""
        if not traffic_rules.is_allow_rule(name):
            continue
        if not rec.get("enabled", True):
            continue
        if (rec.get("action") or "").strip().lower() not in _ALLOW_ACTIONS:
            continue
        if (rec.get("operator_operand") or "").strip().lower() != "process.path":
            continue
        if (rec.get("operator_type") or "").strip().lower() != "simple":
            continue
        exe = (rec.get("operator_data") or "").strip()
        if exe:
            result[exe] = name
    return result


def snapshot_current(records) -> List[str]:
    """The applications currently allowed by UI rules, sorted."""
    return sorted(ui_allow_rules(records).keys())


def reconcile_allowlist(
    target_apps: List[str],
    records,
    add_allow: Callable[[str], object],
    delete_rule: Callable[[str], object],
):
    """Reconcile UI allow rules so they match ``target_apps``.

    ``add_allow(exe)`` and ``delete_rule(rule_name)`` are callables wired to the
    OpenSnitch backend.  Only ``060-ui-allow-*`` rules are ever added or
    removed.  Returns ``(added, deleted)`` lists of executable paths.
    """
    target = {exe for exe in (target_apps or []) if exe}
    current = ui_allow_rules(records)
    added: List[str] = []
    deleted: List[str] = []
    for exe, name in sorted(current.items()):
        if exe not in target:
            try:
                delete_rule(name)
                deleted.append(exe)
            except Exception:
                pass
    for exe in sorted(target):
        if exe not in current:
            try:
                add_allow(exe)
                added.append(exe)
            except Exception:
                pass
    return added, deleted


def new_profile_entry(apps: List[str]) -> Dict:
    """Build a profile entry with a creation timestamp."""
    return {
        "apps": sorted({exe for exe in apps if exe}),
        "created": datetime.now().isoformat(timespec="seconds"),
    }