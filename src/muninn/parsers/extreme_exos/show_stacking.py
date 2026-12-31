"""Parse Extreme EXOS 'show stacking' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    boolean,
    heading,
    insert,
    lines,
    number,
    port,
    unframed,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_stacking import ShowStackingResultWithNulls

NodeMac = Annotated[str, SchemaDoc("Stack node MAC address.")]


class Node(TypedDict):
    """Stack node state and role."""

    this_node: NotRequired[bool]
    slot: NotRequired[int]
    stack_state: str
    role: NotRequired[str]
    flags: NotRequired[str]


class Selection(TypedDict):
    """Configured and current stack settings."""

    configured: NotRequired[str]
    current: NotRequired[str]


class StackPort(Selection):
    """Available ports and port selection."""

    native: NotRequired[bool]
    alternate: NotRequired[bool]


class ShowStackingResult(TypedDict, total=False):
    """Stack topology or standalone stacking options."""

    stack_topology: str
    active_topology: str
    nodes: dict[NodeMac, Node]
    ports: dict[InterfaceName, StackPort]
    stacking_support: Selection
    auto_discovery: Selection


_NODE = re.compile(rf"(\*?)({MAC_ADDRESS_COLON})\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?")


def _nodes(rows: list[str]) -> dict[str, Node]:
    data = unframed(
        heading(rows, "Node MAC Address Slot Stack State Role Flags"), r"-+(?:\s+-+){4}"
    )
    nodes: dict[str, Node] = {}
    for row in data:
        if re.match(
            r"(?:\* - Indicates this node|Flags:\s+\(C\) |\(O\) node)", row.strip()
        ):
            continue
        match = _NODE.fullmatch(row.strip())
        if not match:
            raise ValueError(f"Invalid stack node: {row}")
        node = Node(stack_state=match[4])
        role, flags = match[5], match[6]
        if not flags and match.start(5) >= rows[0].index("Flags") - 1:
            role, flags = None, role
        if populated(role):
            node["role"] = role
        if populated(match[3]):
            node["slot"] = number(match[3], row)
        if populated(flags):
            node["flags"] = flags
        if match[1]:
            node["this_node"] = True
        insert(nodes, match[2], node, row)
    if not nodes:
        raise ValueError("Missing stack nodes")
    return nodes


def _standalone(rows: list[str]) -> ShowStackingResult:
    data = unframed(
        heading(
            rows, "Stack Available Ports", "Port Native Alternate Configured Current"
        ),
        r"-+(?:\s+-+){3}",
    )
    ports: dict[str, StackPort] = {}
    result = ShowStackingResult(ports=ports)
    for row in data:
        if row.startswith("Flags: * - "):
            continue
        if match := re.fullmatch(r"(stacking-support|auto-discovery):\s*", row[:27]):
            if match[1].replace("-", "_") in result:
                raise ValueError(f"Duplicate stack setting: {row}")
            selection = _selection(row)
            if match[1] == "stacking-support":
                result["stacking_support"] = selection
            else:
                result["auto_discovery"] = selection
        else:
            name, entry = _stack_port(row)
            insert(ports, name, entry, row)
    if not ports:
        raise ValueError("Missing stack ports")
    return result


def _selection(row: str) -> Selection:
    selection = Selection()
    configured, current = row[27:43].strip(), row[43:].strip()
    if len(configured.split()) > 1 or len(current.split()) > 1:
        raise ValueError(f"Invalid stack setting: {row}")
    if populated(configured):
        selection["configured"] = configured
    if populated(current):
        selection["current"] = current
    return selection


def _stack_port(row: str) -> tuple[str, StackPort]:
    name = row[:8].strip()
    if not name.isdecimal() or len(row) < 27:
        raise ValueError(f"Invalid stack port: {row}")
    entry = StackPort(**_selection(row))
    if populated(native := row[8:16].strip()):
        entry["native"] = boolean(native, row)
    if populated(alternate := row[16:27].strip()):
        entry["alternate"] = boolean(alternate, row)
    return port(name), entry


@register(OS.EXTREME_EXOS, "show stacking")
class ShowStackingParser(BaseParser[ShowStackingResult, "ShowStackingResultWithNulls"]):
    """Parse 'show stacking'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowStackingResult:
        """Parse the output of 'show stacking'."""
        rows = lines(output)
        if len(rows) < 3:
            raise ValueError(f"Missing stack data: {rows}")
        if rows[0].startswith("Stack Topology"):
            stack = re.fullmatch(r"Stack Topology is a (.+)", rows[0])
            active = re.fullmatch(r"Active Topology is a (.+)", rows[1])
            if not stack or not active:
                raise ValueError(f"Invalid stack topology: {rows[:2]}")
            return {
                "stack_topology": stack[1],
                "active_topology": active[1],
                "nodes": _nodes(rows[2:]),
            }
        return _standalone(rows)
