"""Parse NX-OS 'show interface breakout' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder, port_cells
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_breakout import (
        ShowInterfaceBreakoutResultWithNulls,
    )


class BreakoutEntry(TypedDict, total=False):
    """Breakout mapping and port range as printed."""

    breakout_map: str
    breakout_ports: str


class ShowInterfaceBreakoutResult(TypedDict):
    """Breakout configuration by parent interface."""

    interfaces: dict[InterfaceName, BreakoutEntry]


@register(OS.CISCO_NXOS, "show interface breakout")
class ShowInterfaceBreakoutParser(
    BaseParser[ShowInterfaceBreakoutResult, "ShowInterfaceBreakoutResultWithNulls"]
):
    """Parse 'show interface breakout'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceBreakoutResult:
        """Read the CLI output."""
        interfaces: dict[str, BreakoutEntry] = {}
        for line in lines(output, r"show interface breakout"):
            if " ".join(line.split()) == "Parent Breakout Map Breakout Ports":
                continue
            parent, (mapping, ports) = port_cells(line, (27, 43))
            entry: BreakoutEntry = {}
            if not placeholder(mapping):
                entry["breakout_map"] = mapping
            if not placeholder(ports):
                row = re.fullmatch(rf"({INTERFACE_NAME})(-\d+)", ports)
                if not row:
                    raise ValueError(f"Invalid breakout row: {line}")
                start = canonical_interface_name(row[1], os=OS.CISCO_NXOS)
                entry["breakout_ports"] = start + row[2]
            insert(interfaces, parent, entry, line)
        if not interfaces:
            raise ValueError("No interface breakouts found")
        return {"interfaces": interfaces}
