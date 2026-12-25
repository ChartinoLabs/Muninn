"""Shared instance, port, and counter handling for NX-OS spanning-tree detail."""

import re
from collections.abc import Callable, Iterator
from typing import Annotated

from muninn.os import OS
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

InstanceName = Annotated[
    str, SchemaDoc("Spanning-tree instance including its VLAN or MST prefix.")
]
Fields = dict[str, object]
Reader = Callable[[Fields, str], None]


def _port_lines(rows: Iterator[str], port: re.Pattern[str]) -> Iterator[str]:
    """Rejoin reasons split mid-word by the terminal width."""
    for line in rows:
        if port.fullmatch(line.strip()) and line.count("(") > line.count(")"):
            tail = next(rows, "").rstrip()
            if not tail.endswith(")"):
                raise ValueError(f"Incomplete port state: {line} {tail}")
            space = " " if line[-1].isspace() or tail[0].isspace() else ""
            line = line.rstrip() + space + tail.lstrip()
        yield line


def read_fields(
    data: Fields, line: str, schema: type, patterns: tuple[tuple[str, str], ...]
) -> None:
    """Read named integer or string fields, optionally in a nested section."""
    for section, pattern in patterns:
        match = re.fullmatch(pattern, line)
        if not match:
            continue
        fields: Fields = {}
        target = schema.__annotations__[section] if section else schema
        for key, value in match.groupdict().items():
            if value is not None:
                add_field(fields, target, key, value, line)
        if section:
            insert(data, section, fields, line)
        else:
            for key, item in fields.items():
                insert(data, key, item, line)
        return
    raise ValueError(f"Unexpected spanning-tree detail: {line}")


def _read_port(match: re.Match[str], instance: str) -> tuple[str, Fields]:
    # The same block can use MST0000 in the heading and MST0 on a port.
    if re.sub(r"(?<=[A-Z])0+(?=\d)", "", match["tree"], count=1) != re.sub(
        r"(?<=[A-Z])0+(?=\d)", "", instance, count=1
    ):
        raise ValueError(f"Port in wrong instance: {match[0]}")
    status, _, reason = match["status"].partition("(")
    fields: Fields = {}
    if not placeholder(status.strip()):
        fields["status"] = status.strip()
    if not placeholder(reason.removesuffix(")")):
        fields["extra_status"] = reason.removesuffix(")")
    if "number" in match.groupdict() and not placeholder(match["number"]):
        if not match["number"].isdecimal():
            raise ValueError(f"Invalid port number: {match[0]}")
        fields["port_num"] = int(match["number"])
    if not placeholder(match.groupdict().get("annotation") or ""):
        fields["annotation"] = match["annotation"]
    return canonical_interface_name(match["port"], os=OS.CISCO_NXOS), fields


def instances(
    output: str,
    echo: str,
    header: re.Pattern[str],
    port: re.Pattern[str],
    read_instance: Reader,
    read_port: Reader,
) -> dict[str, Fields]:
    """Dispatch each row to the current instance or port."""
    trees: dict[str, Fields] = {}
    name = ""
    tree: Fields = {}
    current: Fields | None = None
    ports: dict[str, Fields] = {}
    # Rejoin wrapped text before stripping whitespace at line boundaries.
    joined = "\n".join(_port_lines(iter(output.splitlines()), port))
    for line in lines(joined, echo):
        if start := header.fullmatch(line):
            name = start[1]
            tree = {k: v for k, v in start.groupdict().items() if not placeholder(v)}
            insert(trees, name, tree, line)
            current = None
            ports = {}
        elif not name:
            raise ValueError(f"Missing spanning-tree instance: {line}")
        elif match := port.fullmatch(line):
            key, current = _read_port(match, name)
            insert(ports, key, current, line)
            tree["ports"] = ports
        elif current is not None:
            read_port(current, line)
        else:
            read_instance(tree, line)
    if not trees:
        raise ValueError("No spanning-tree instances")
    return trees
