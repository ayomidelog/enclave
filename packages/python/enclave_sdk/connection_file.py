"""Nearest ``enclave.toml`` discovery for zero-config connections."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ConnectionFile:
    """The connection fields an SDK reads from ``enclave.toml``."""

    socket: str | None = None
    mode: str | None = None
    project: str | None = None


_SECTION = re.compile(r"^\[([^\]]+)\]$")
_SETTING = re.compile(r"^([A-Za-z0-9_-]+)\s*=\s*(.+)$")


def read_connection_file(start_dir: str | None = None) -> ConnectionFile | None:
    """Find and read the nearest ``enclave.toml``, walking up from ``start_dir``.

    Only the ``[connection]`` (``socket``, ``mode``) and ``[project]``
    (``name``, ``id``) string values are read; everything else is ignored.
    Returns ``None`` when no file is found. Raises ``ValueError`` when
    ``[project] id`` and ``name`` disagree, matching the CLI.
    """
    directory = os.path.realpath(start_dir or os.getcwd())
    while True:
        candidate = os.path.join(directory, "enclave.toml")
        if os.path.isfile(candidate):
            with open(candidate, encoding="utf-8") as handle:
                return parse_connection_file(handle.read())
        parent = os.path.dirname(directory)
        if parent == directory:
            return None
        directory = parent


def parse_connection_file(text: str) -> ConnectionFile:
    """Parse the connection subset of an ``enclave.toml`` document."""
    socket: str | None = None
    mode: str | None = None
    project_name: str | None = None
    project_id: str | None = None
    section = ""
    for raw_line in text.splitlines():
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        section_match = _SECTION.match(line)
        if section_match:
            section = section_match.group(1).strip()
            continue
        setting_match = _SETTING.match(line)
        if not setting_match:
            continue
        value = _parse_string(setting_match.group(2).strip())
        if value is None:
            continue
        key = setting_match.group(1)
        if section == "connection" and key in ("socket", "mode"):
            if key == "socket":
                socket = value
            else:
                mode = value
        elif section == "project" and key in ("name", "id"):
            if key == "name":
                project_name = value
            else:
                project_id = value
    if (
        project_id is not None
        and project_name is not None
        and project_id != project_name
    ):
        raise ValueError(
            f"project.id {project_id!r} and project.name {project_name!r} "
            "disagree; keep one"
        )
    return ConnectionFile(
        socket=socket, mode=mode, project=project_id or project_name
    )


def _strip_comment(line: str) -> str:
    """Cut a ``#`` comment starting outside a double-quoted string."""
    in_string = False
    escaped = False
    for index, char in enumerate(line):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "#":
            return line[:index]
    return line


def _parse_string(raw: str) -> str | None:
    """Parse a double-quoted or literal TOML string, else ``None``."""
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        body = raw[1:-1]
        out: list[str] = []
        index = 0
        while index < len(body):
            char = body[index]
            if char == "\\" and index + 1 < len(body):
                escaped = body[index + 1]
                out.append(
                    {"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped)
                )
                index += 2
            else:
                out.append(char)
                index += 1
        return "".join(out)
    if len(raw) >= 2 and raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    return None
