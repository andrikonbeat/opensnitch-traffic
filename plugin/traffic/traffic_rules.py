"""Pure rule helpers for the OpenSnitch traffic monitor plugin.

This module has no PyQt dependency so it can be unit tested without a GUI or
a running OpenSnitch daemon.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

DENY_PREFIX = "050-ui-deny-"
ALLOW_PREFIX = "060-ui-allow-"
MANAGED_DESCRIPTION = "Managed by traffic UI"
RULES_DIR = "/etc/opensnitchd/rules"

# Processes that must never be blocked blindly: blocking them can break the
# network, the VPN or OpenSnitch itself.
CRITICAL_BASENAMES = {
    "opensnitchd",
    "opensnitch-ui",
    "opensnitch_ui",
    "protonvpn-app",
    "proton-vpn-daemon",
    "proton-vpn-service",
    "nm-protun-service",
    "nm-openvpn-service",
    "openvpn",
    "networkmanager",
    "nm-dispatcher",
    "wg",
    "wg-quick",
    "systemd-resolved",
    "systemd-timesyncd",
    "systemd-networkd",
    "sshd",
    "dbus-daemon",
}

_SHARED_INTERPRETERS = (
    (re.compile(r"^python(\d+(\.\d+)?)?$"), "Python"),
    (re.compile(r"^node$"), "Node.js"),
    (re.compile(r"^java$"), "Java"),
    (re.compile(r"^ruby(\d+(\.\d+)?)?$"), "Ruby"),
    (re.compile(r"^perl$"), "Perl"),
)

STATE_ALLOWED = "allowed"
STATE_BLOCKED_UI = "blocked_ui"
STATE_BLOCKED_PROFILE = "blocked_profile"

STATE_LABELS = {
    STATE_ALLOWED: "Permitida",
    STATE_BLOCKED_UI: "Bloqueada (UI)",
    STATE_BLOCKED_PROFILE: "Bloqueada (perfil)",
}

ACTION_BLOCK = "block"
ACTION_ALLOW = "allow"
ACTION_UNBLOCK = "unblock"

ACTION_LABELS = {
    ACTION_BLOCK: "Bloquear",
    ACTION_ALLOW: "Permitir",
    ACTION_UNBLOCK: "Desbloquear",
}


def slug_for_exe(exe: str) -> str:
    """Return a stable, filesystem-safe identifier for an executable path."""
    exe = (exe or "").strip()
    base = os.path.basename(exe) or "app"
    clean = re.sub(r"[^A-Za-z0-9]+", "-", base).strip("-").lower() or "app"
    digest = hashlib.sha1(exe.encode("utf-8", "replace")).hexdigest()[:8]
    return "{0}-{1}".format(clean[:32], digest)


def deny_rule_name(exe: str) -> str:
    return DENY_PREFIX + slug_for_exe(exe)


def allow_rule_name(exe: str) -> str:
    return ALLOW_PREFIX + slug_for_exe(exe)


def rule_name_for(exe: str, action: str) -> str:
    if action == "deny":
        return deny_rule_name(exe)
    if action == "allow":
        return allow_rule_name(exe)
    raise ValueError("unsupported rule action: {0}".format(action))


def is_managed_rule(name: str) -> bool:
    return bool(name) and (
        name.startswith(DENY_PREFIX) or name.startswith(ALLOW_PREFIX)
    )


def is_deny_rule(name: str) -> bool:
    return bool(name) and name.startswith(DENY_PREFIX)


def is_allow_rule(name: str) -> bool:
    return bool(name) and name.startswith(ALLOW_PREFIX)


def critical_warning(exe: str, comm: str = "") -> str:
    """Return a warning when the process is critical or a shared runtime."""
    base = os.path.basename(exe or "").strip()
    comm_l = (comm or "").strip().lower()
    base_l = base.lower()
    if base_l in CRITICAL_BASENAMES or comm_l in CRITICAL_BASENAMES:
        return (
            "proceso crítico para la red, la VPN o el propio OpenSnitch; "
            "bloquearlo puede dejar el equipo sin conexión o sin interfaz"
        )
    for pattern, label in _SHARED_INTERPRETERS:
        if pattern.match(base_l) or pattern.match(comm_l):
            return (
                "es un intérprete compartido de {0}; bloquearlo afecta a todas "
                "las aplicaciones que usan ese ejecutable (incluida la interfaz "
                "o la VPN si usan el mismo intérprete)"
            ).format(label)
    return ""


def build_rule(exe: str, action: str, ui_pb2, comm: str = "", created=None):
    """Build an OpenSnitch protobuf rule for ``exe``.

    ``action`` is ``deny`` or ``allow``.  Rules are namespaced so the plugin
    can find them again, and are always full-duration rules persisted by the
    daemon under /etc/opensnitchd/rules.
    """
    if action not in ("deny", "allow"):
        raise ValueError("unsupported rule action: {0}".format(action))
    if not exe:
        raise ValueError("executable path is required")

    rule = ui_pb2.Rule()
    rule.created = int(created if created is not None else time.time())
    rule.name = rule_name_for(exe, action)
    rule.description = MANAGED_DESCRIPTION
    rule.enabled = True
    rule.precedence = True
    rule.nolog = False
    rule.action = action
    rule.duration = "always"
    rule.operator.type = "simple"
    rule.operator.operand = "process.path"
    rule.operator.sensitive = False
    rule.operator.data = exe
    return rule


def _parse_operator_list(raw) -> List[dict]:
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, str) and raw.strip():
        try:
            data = json.loads(raw)
        except ValueError:
            return []
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    return []


def record_from_db_row(row: Dict) -> Dict:
    """Normalize a row exported from the UI database ``rules`` table."""
    operator_type = row.get("operator_type") or ""
    operator_operand = row.get("operator_operand") or ""
    operator_data = row.get("operator_data") or ""
    operator_list = None
    if operator_type == "list" or operator_operand == "list":
        operator_list = _parse_operator_list(operator_data)
        if operator_type == "list":
            operator_operand = "list"
    enabled = row.get("enabled", True)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() == "true"
    precedence = row.get("precedence", False)
    if isinstance(precedence, str):
        precedence = precedence.strip().lower() == "true"
    sensitive = row.get("operator_sensitive", False)
    if isinstance(sensitive, str):
        sensitive = sensitive.strip().lower() == "true"
    return {
        "name": row.get("name") or "",
        "description": row.get("description") or "",
        "enabled": bool(enabled),
        "precedence": bool(precedence),
        "action": (row.get("action") or "").strip().lower(),
        "duration": row.get("duration") or "",
        "operator_type": operator_type,
        "operator_operand": operator_operand,
        "operator_data": operator_data,
        "operator_sensitive": bool(sensitive),
        "operator_list": operator_list,
        "source": "db",
        "source_file": row.get("source_file") or "",
    }


def record_from_rule_json(data: Dict, source_file: str = "") -> Optional[Dict]:
    """Normalize a rule JSON file as loaded from /etc/opensnitchd/rules."""
    if not isinstance(data, dict) or not data.get("name"):
        return None
    operator = data.get("operator") or {}
    if not isinstance(operator, dict):
        operator = {}
    operator_type = operator.get("type") or ""
    operator_operand = operator.get("operand") or ""
    operator_list = None
    if operator_type == "list" or "list" in operator:
        operator_list = _parse_operator_list(
            operator.get("list") if operator.get("list") is not None
            else operator.get("data")
        )
        if operator_type == "list":
            operator_operand = "list"
    record = record_from_db_row(
        {
            "name": data.get("name") or "",
            "description": data.get("description") or "",
            "enabled": data.get("enabled", True),
            "precedence": data.get("precedence", False),
            "action": data.get("action") or "",
            "duration": data.get("duration") or "",
            "operator_type": operator_type,
            "operator_operand": operator_operand,
            "operator_data": operator.get("data") or "",
            "operator_sensitive": operator.get("sensitive", False),
            "source_file": source_file,
        }
    )
    record["source"] = "disk"
    record["operator_list"] = operator_list
    return record


def rules_from_disk(directory: str = RULES_DIR) -> List[Dict]:
    """Read readable rule JSON files from disk (profile rules)."""
    records: List[Dict] = []
    if not directory or not os.path.isdir(directory):
        return records
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        record = record_from_rule_json(data, source_file=path)
        if record is not None and record.get("name"):
            records.append(record)
    return records


def merge_rules(db_rules: Iterable[Dict], disk_rules: Iterable[Dict]) -> List[Dict]:
    """Merge UI database rules with readable disk rules, by rule name."""
    merged: Dict[str, Dict] = {}
    for record in disk_rules:
        name = record.get("name") or ""
        if name:
            merged[name] = record
    for record in db_rules:
        name = record.get("name") or ""
        if not name:
            continue
        current = merged.get(name)
        if current is not None and current.get("source_file"):
            if not record.get("source_file"):
                record = dict(record)
                record["source_file"] = current.get("source_file")
        merged[name] = record
    return sorted(merged.values(), key=lambda item: item.get("name") or "")


def _value_matches(op_type: str, data: str, exe: str, sensitive: bool = False) -> bool:
    op_type = (op_type or "").lower()
    if op_type == "simple":
        return (data or "") == (exe or "")
    if op_type == "regexp":
        pattern = data or ""
        if not pattern:
            return False
        flags = 0 if sensitive else re.IGNORECASE
        try:
            return re.search(pattern, exe or "", flags) is not None
        except re.error:
            return False
    return False


def record_matches_exe(record: Dict, exe: str) -> bool:
    """Return True if a rule's process condition can match ``exe``."""
    if not record.get("enabled", True):
        return False
    operator_type = (record.get("operator_type") or "").lower()
    operand = (record.get("operator_operand") or "").lower()
    data = record.get("operator_data") or ""
    sensitive = bool(record.get("operator_sensitive"))

    if operator_type == "list" or operand == "list":
        children = record.get("operator_list")
        if children is None:
            children = _parse_operator_list(data)
        path_children = [
            child for child in children
            if (child.get("operand") or "").lower() == "process.path"
        ]
        if not path_children:
            return False
        # List operators are an AND of conditions; other conditions (ports,
        # commands) are not known here, so require every process.path child
        # to match and treat the rule as a possible match.
        return all(
            _value_matches(
                child.get("type") or "",
                child.get("data") or "",
                exe,
                bool(child.get("sensitive", False)),
            )
            for child in path_children
        )

    if operand == "process.path":
        return _value_matches(operator_type, data, exe, sensitive)
    return False


@dataclass
class AppRuleState:
    """Rule state for one executable path."""

    ui_deny: Optional[str] = None
    ui_allow: Optional[str] = None
    profile_allows: List[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        if self.ui_deny:
            return STATE_BLOCKED_UI
        if self.ui_allow or self.profile_allows:
            return STATE_ALLOWED
        return STATE_BLOCKED_PROFILE

    @property
    def label(self) -> str:
        return STATE_LABELS.get(self.state, self.state)

    @property
    def allow_rule(self) -> Optional[str]:
        if self.ui_allow:
            return self.ui_allow
        if self.profile_allows:
            return self.profile_allows[0]
        return None

    @property
    def primary_action(self) -> str:
        state = self.state
        if state == STATE_BLOCKED_UI:
            return ACTION_UNBLOCK
        if state == STATE_ALLOWED:
            return ACTION_BLOCK
        return ACTION_ALLOW


def classify_app(exe: str, records: Iterable[Dict]) -> AppRuleState:
    """Compute the effective state of an application from rule records."""
    state = AppRuleState()
    if not exe:
        return state
    profile_allows: List[str] = []
    for record in records:
        if not record.get("enabled", True):
            continue
        name = record.get("name") or ""
        action = (record.get("action") or "").strip().lower()
        if not record_matches_exe(record, exe):
            continue
        if is_deny_rule(name):
            if action in ("deny", "reject"):
                state.ui_deny = name
        elif is_allow_rule(name):
            if action == "allow":
                state.ui_allow = name
        elif action in ("allow", "accept"):
            profile_allows.append(name)
    state.profile_allows = profile_allows
    return state


def matching_rules(exe: str, records: Iterable[Dict]) -> List[Dict]:
    """Return all enabled rules that match the executable."""
    matched: List[Dict] = []
    for record in records:
        if record.get("enabled", True) and record_matches_exe(record, exe):
            matched.append(record)
    matched.sort(
        key=lambda item: (
            0 if (item.get("action") or "").lower() in ("deny", "reject") else 1,
            item.get("name") or "",
        )
    )
    return matched
