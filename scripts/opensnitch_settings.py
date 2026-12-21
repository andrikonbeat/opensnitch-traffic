#!/usr/bin/env python3
"""Add or remove a plugin name from OpenSnitch's [plugins] list setting.

OpenSnitch stores the enabled plugins in ``~/.config/opensnitch/settings.conf``
as ``[plugins] list=<comma separated names>``.  This helper edits only that
line so the rest of the QSettings file is preserved byte for byte.
"""

import argparse
import os
import sys
import tempfile
from typing import List, Tuple

SECTION = "plugins"
KEY = "list"


def default_settings_path() -> str:
    return os.path.expanduser("~/.config/opensnitch/settings.conf")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _section_bounds(lines: List[str], section: str) -> Tuple[int, int]:
    """Return (header_index, end_index) for ``section`` or (-1, -1)."""
    header = "[{0}]".format(section).strip()
    start = -1
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if start != -1:
                return start, index
            if stripped == header:
                start = index
    if start == -1:
        return -1, -1
    return start, len(lines)


def _find_list_index(lines: List[str], start: int, end: int) -> int:
    for index in range(start + 1, end):
        stripped = lines[index].strip()
        if stripped.startswith(KEY + "="):
            return index
    return -1


def read_plugin_list(lines: List[str]) -> List[str]:
    start, end = _section_bounds(lines, SECTION)
    if start == -1:
        return []
    list_index = _find_list_index(lines, start, end)
    if list_index == -1:
        return []
    raw = lines[list_index].split("=", 1)[1]
    entries = []
    for item in raw.split(","):
        name = _strip_quotes(item)
        if name and name not in entries:
            entries.append(name)
    return entries


def _set_plugin_list(lines: List[str], entries: List[str]) -> List[str]:
    lines = list(lines)
    start, end = _section_bounds(lines, SECTION)
    if start == -1:
        if not lines:
            return ["[{0}]".format(SECTION), "{0}={1}".format(KEY, ", ".join(entries)), ""]
        if lines[-1].strip() != "":
            lines.append("")
        lines.append("[{0}]".format(SECTION))
        lines.append("{0}={1}".format(KEY, ", ".join(entries)))
        lines.append("")
        return lines
    list_index = _find_list_index(lines, start, end)
    new_line = "{0}={1}".format(KEY, ", ".join(entries))
    if list_index == -1:
        lines.insert(start + 1, new_line)
    else:
        lines[list_index] = new_line
    return lines


def _remove_empty_section(lines: List[str]) -> List[str]:
    start, end = _section_bounds(lines, SECTION)
    if start == -1:
        return lines
    body = [line for line in lines[start + 1:end] if line.strip() != ""]
    if body:
        return lines
    del lines[start:end]
    return lines


def add_plugin(lines: List[str], name: str) -> Tuple[List[str], bool]:
    entries = read_plugin_list(lines)
    if name in entries:
        return list(lines), False
    entries.append(name)
    return _set_plugin_list(lines, entries), True


def remove_plugin(lines: List[str], name: str) -> Tuple[List[str], bool]:
    entries = read_plugin_list(lines)
    if name not in entries:
        return list(lines), False
    entries = [entry for entry in entries if entry != name]
    if entries:
        return _set_plugin_list(lines, entries), True
    start, end = _section_bounds(lines, SECTION)
    list_index = _find_list_index(lines, start, end)
    lines = list(lines)
    if list_index != -1:
        del lines[list_index]
    return _remove_empty_section(lines), True


def load_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().splitlines()


def save_lines(path: str, lines: List[str]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    existing_mode = None
    if os.path.exists(path):
        try:
            existing_mode = os.stat(path).st_mode & 0o777
        except OSError:
            existing_mode = None
    content = "\n".join(lines)
    if content and not content.endswith("\n"):
        content += "\n"
    fd, tmp_path = tempfile.mkstemp(prefix=".settings-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, existing_mode if existing_mode is not None else 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("add", "remove"))
    parser.add_argument("plugin")
    parser.add_argument("--file", default=default_settings_path())
    args = parser.parse_args(argv)

    lines = load_lines(args.file)
    if args.action == "add":
        new_lines, changed = add_plugin(lines, args.plugin)
    else:
        new_lines, changed = remove_plugin(lines, args.plugin)
    if changed:
        save_lines(args.file, new_lines)
        print("{0}: {1} {2}".format(args.file, args.action, args.plugin))
    else:
        print("{0}: no changes needed for {1}".format(args.file, args.plugin))
    return 0


if __name__ == "__main__":
    sys.exit(main())
