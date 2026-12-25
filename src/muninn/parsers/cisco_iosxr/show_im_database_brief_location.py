"""Parse IOS-XR show im database brief location output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import (
    columns,
    integers,
    table_row,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NodeLocation
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_im_database_brief_location import (
        ShowImDatabaseBriefLocationResultWithNulls,
    )


class DatabaseEntry(TypedDict):
    """Interface handle, state, counts, and view codes."""

    handle: str
    state: NotRequired[str]
    mtu: NotRequired[int]
    p_count: NotRequired[int]
    c_count: NotRequired[int]
    views: NotRequired[list[str]]


class DatabaseNode(TypedDict):
    """Interface database as seen from a node."""

    node_id: str
    interfaces: dict[InterfaceName, DatabaseEntry]


class ShowImDatabaseBriefLocationResult(TypedDict):
    """Interface tables by node location."""

    nodes: dict[NodeLocation, DatabaseNode]


def _interface(line: str, starts: list[int]) -> tuple[str, DatabaseEntry]:
    # Use the ruler for blank fields. Wider names and states can shift the tail.
    fields = columns(line, *starts)
    if (
        "  " in fields[2]
        or any(" " in v for i, v in enumerate(fields) if i != 2)
        or any(v and not (v.isdecimal() or placeholder(v)) for v in fields[3:6])
    ):
        row = re.fullmatch(
            r"(\S+)\s+(\S+)\s+(.+?)\s+(\S+)\s+(\S+)\s+(\S+)"
            r"(?:\s+([A-Za-z][\w|-]*|--?|N/A))?",
            line,
        )
        if not row:
            raise ValueError(line)
        fields = list(row.groups(""))
    handle, interface, state, mtu, p, c, views = fields
    if not re.fullmatch(r"0x[\da-fA-F]+", handle) or not interface or not (p or c):
        raise ValueError(line)
    entry = cast(DatabaseEntry, integers(line, mtu=mtu, p_count=p, c_count=c))
    entry["handle"] = handle
    if state and not placeholder(state):
        entry["state"] = state
    if views and not placeholder(views):
        codes = [v for v in views.split("|") if not placeholder(v)]
        if not all(re.fullmatch(r"[\w-]+", code) for code in codes):
            raise ValueError(line)
        if codes:
            entry["views"] = codes
    return canonical_interface_name(interface, os=OS.CISCO_IOSXR), entry


def _interfaces(lines: Lines) -> dict[str, DatabaseEntry]:
    lines.require(
        r"Handle\s+\|\s+Name\s+\|\s+State\s+\|\s+MTU\s+\|#P\|#C\|\s+Views\s+\|"
    )
    rule = lines.require(r"(?:-+\|){7}")[0]
    starts = [m.end() for m in re.finditer(r"\|", rule)][:-1]
    interfaces: dict[str, DatabaseEntry] = {}
    while lines.line and not lines.line.startswith("Node "):
        line = table_row(lines, r"0x[\da-fA-F]+\s+\S+")
        name, entry = _interface(line, starts)
        check_new(interfaces, name, line)
        interfaces[name] = entry
    if not interfaces:
        raise ValueError("No interface database rows")
    return interfaces


@register(
    OS.CISCO_IOSXR,
    r"show im database brief location (?P<location>[^\s|]+)",
    doc_template="show im database brief location <location>",
)
class ShowImDatabaseBriefLocationParser(
    BaseParser[
        ShowImDatabaseBriefLocationResult, "ShowImDatabaseBriefLocationResultWithNulls"
    ]
):
    """Parse show im database brief location on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowImDatabaseBriefLocationResult:
        """Return im database brief location data from the CLI output."""
        lines = Lines(without_prompt(output))
        # The view legend precedes the first node, even for location all.
        if lines.take(r"View: .+"):
            lines.require(r"GDP - .+")
        nodes: dict[str, DatabaseNode] = {}
        while lines.line:
            header = lines.require(r"Node (\S+) \((0x[\da-fA-F]+)\)")
            check_new(nodes, header[1], header[0])
            nodes[header[1]] = DatabaseNode(
                node_id=header[2], interfaces=_interfaces(lines)
            )
        if not nodes:
            raise ValueError("No interface database nodes")
        return {"nodes": nodes}
